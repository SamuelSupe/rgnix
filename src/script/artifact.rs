use super::{Compiler, PendingCompilation, decode_base64, has_wasm_magic};
use anyhow::{Context, Result, bail, ensure};
use openssl::{
    hash::MessageDigest,
    pkey::{Id, PKey},
    sign::Verifier,
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use url::Url;

pub const MAX_ARTIFACT_BYTES: usize = 2 * 1024 * 1024;
const MAX_SIGNATURE_BYTES: usize = 16 * 1024;
const MAX_CA_BUNDLE_BYTES: usize = 1024 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(15);
const FAILURE_RETRY_BACKOFF: Duration = Duration::from_secs(5);
const MAX_GLOBAL_INFLIGHT: usize = 16;
const MAX_NAMESPACE_INFLIGHT: usize = 2;
const MAX_OCI_BLOB_REDIRECTS: usize = 3;
pub const DEFAULT_MAX_MEMORY_ENTRIES: usize = 64;
pub const DEFAULT_MAX_MEMORY_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_DISK_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactPolicy {
    pub allowed_registries: Vec<String>,
    pub allowed_hosts: Vec<String>,
    pub cache_dir: Option<PathBuf>,
    pub ca_cert_path: Option<PathBuf>,
    pub max_memory_entries: usize,
    pub max_memory_bytes: usize,
    pub max_disk_bytes: u64,
}

impl Default for ArtifactPolicy {
    fn default() -> Self {
        Self {
            allowed_registries: Vec::new(),
            allowed_hosts: Vec::new(),
            cache_dir: None,
            ca_cert_path: None,
            max_memory_entries: DEFAULT_MAX_MEMORY_ENTRIES,
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            max_disk_bytes: DEFAULT_MAX_DISK_BYTES,
        }
    }
}

impl ArtifactPolicy {
    pub fn allow_all_for_tests(cache_dir: Option<PathBuf>, allowed_hosts: Vec<String>) -> Self {
        Self {
            allowed_hosts,
            cache_dir,
            ..Self::default()
        }
    }

    pub fn validate_url(&self, raw: &str) -> Result<ParsedArtifactUrl> {
        ensure!(
            !self.allowed_registries.is_empty() || !self.allowed_hosts.is_empty(),
            "artifact pulls require --allowed-artifact-registry or --allowed-artifact-host"
        );
        ensure!(
            !raw.is_empty()
                && raw.len() <= 2048
                && !raw.chars().any(|c| c.is_control() || c.is_whitespace()),
            "invalid artifact URL"
        );
        let parsed = if let Some(rest) = raw.strip_prefix("oci://") {
            let http_form = format!("https://{rest}");
            let url = Url::parse(&http_form).context("invalid OCI artifact reference")?;
            ParsedArtifactUrl {
                raw: raw.to_owned(),
                scheme: ArtifactScheme::Oci,
                url,
            }
        } else {
            let url = Url::parse(raw).context("invalid artifact URL")?;
            ensure!(
                url.scheme() == "https",
                "artifact URL must use https:// or oci://"
            );
            ParsedArtifactUrl {
                raw: raw.to_owned(),
                scheme: ArtifactScheme::Https,
                url,
            }
        };
        ensure!(
            parsed.url.username().is_empty() && parsed.url.password().is_none(),
            "artifact URL cannot embed credentials"
        );
        let host = parsed
            .url
            .host_str()
            .context("artifact URL missing host")?
            .to_ascii_lowercase();
        let default_port = parsed.url.port_or_known_default() == Some(443);
        let host_port = match parsed.url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.clone(),
        };
        let host_ok = self.allowed_hosts.iter().any(|allowed| {
            let allowed = allowed.trim().to_ascii_lowercase();
            if let Some(suffix) = allowed.strip_prefix("*.") {
                !suffix.is_empty()
                    && default_port
                    && (host == suffix || host.ends_with(&format!(".{suffix}")))
            } else {
                let has_explicit_port = allowed.rsplit_once(':').is_some_and(|(h, p)| {
                    !h.contains(':') && p.bytes().all(|b| b.is_ascii_digit()) && !p.is_empty()
                }) || (allowed.starts_with('[') && allowed.contains("]:"));
                if has_explicit_port {
                    host_port == allowed || (default_port && format!("{host}:443") == allowed)
                } else {
                    default_port && host == allowed
                }
            }
        });
        ensure!(
            !raw.contains('\\'),
            "artifact URL cannot contain backslashes"
        );
        let raw_path_part = raw
            .split_once("://")
            .and_then(|(_, rest)| rest.find('/').map(|i| &rest[i..]))
            .unwrap_or("")
            .split(['?', '#'])
            .next()
            .unwrap_or("");
        let lower_raw_path = raw_path_part.to_ascii_lowercase();
        ensure!(
            !raw_path_part
                .split('/')
                .any(|seg| matches!(seg, "." | ".."))
                && !lower_raw_path.contains("%2e")
                && !lower_raw_path.contains("%2f")
                && !lower_raw_path.contains("%5c"),
            "artifact URL path cannot contain dot-segments or encoded separators"
        );
        let canonical = match parsed.scheme {
            ArtifactScheme::Oci => format!(
                "oci://{}",
                parsed
                    .url
                    .as_str()
                    .strip_prefix("https://")
                    .unwrap_or(parsed.url.as_str())
            ),
            ArtifactScheme::Https => parsed.url.as_str().to_owned(),
        };
        let registry_ok = self.allowed_registries.iter().any(|prefix| {
            let prefix = prefix.trim();
            if prefix.is_empty() || prefix.contains('\\') {
                return false;
            }
            let prefix_canon = if let Some(rest) = prefix.strip_prefix("oci://") {
                Url::parse(&format!("https://{rest}")).ok().map(|u| {
                    format!(
                        "oci://{}",
                        u.as_str().strip_prefix("https://").unwrap_or(u.as_str())
                    )
                })
            } else {
                Url::parse(prefix).ok().map(|u| u.to_string())
            };
            let matches_prefix = |candidate: &str, p: &str| {
                candidate == p
                    || candidate.starts_with(p)
                        && (p.ends_with('/') || candidate.as_bytes().get(p.len()) == Some(&b'/'))
            };
            prefix_canon
                .as_deref()
                .is_some_and(|p| matches_prefix(&canonical, p))
        });
        ensure!(
            host_ok || registry_ok,
            "artifact host/registry is not permitted by platform allowlist"
        );
        Ok(parsed)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactScheme {
    Https,
    Oci,
}

#[derive(Clone, Debug)]
pub struct ParsedArtifactUrl {
    pub raw: String,
    pub scheme: ArtifactScheme,
    pub url: Url,
}

#[derive(Clone, Debug)]
pub enum PullAuth {
    Bearer(String),
    Basic { username: String, password: String },
}

#[derive(Clone, Debug)]
pub struct ArtifactRequest {
    pub namespace: String,
    pub url: String,
    pub sha256: [u8; 32],
    pub sha256_hex: String,
    pub max_bytes: usize,
    pub pull_auth: Option<PullAuth>,
    pub public_key_pem: Option<Vec<u8>>,
    pub inline_signature_b64: Option<String>,
}

type CachedBytes = (Arc<[u8]>, Option<Vec<u8>>);

enum Entry {
    Pending {
        previous: Option<CachedBytes>,
    },
    Ready {
        bytes: Arc<[u8]>,
        signature: Option<Vec<u8>>,
        last_used: u64,
    },
    Failed {
        at: Instant,
        message: String,
    },
}

const MAX_VERIFIED_SIG_CACHE: usize = 512;

type CacheKey = (String, [u8; 32]);

fn cache_scope(namespace: &str, authenticated: bool) -> String {
    if authenticated {
        format!("ns:{namespace}")
    } else {
        String::new()
    }
}

#[derive(Default)]
struct State {
    entries: HashMap<CacheKey, Entry>,
    verified_sigs: std::collections::HashSet<([u8; 32], [u8; 32], [u8; 32])>,
    seq: u64,
    inflight_total: usize,
    inflight_ns: HashMap<String, usize>,
}

impl State {
    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn verify_signature_cached(
        &mut self,
        artifact_sha256: [u8; 32],
        bytes: &[u8],
        public_key_pem: Option<&[u8]>,
        inline_sig_b64: Option<&str>,
        stored_sig: Option<&[u8]>,
    ) -> Result<()> {
        let Some(pem) = public_key_pem else {
            return Ok(());
        };
        let sig_tag: Option<[u8; 32]> = if let Some(inline) = inline_sig_b64 {
            Some(Sha256::digest(inline.as_bytes()).into())
        } else {
            stored_sig.map(|s| Sha256::digest(s).into())
        };
        if let Some(sig_hash) = sig_tag {
            let pk_hash: [u8; 32] = Sha256::digest(pem).into();
            let cache_key = (artifact_sha256, pk_hash, sig_hash);
            if self.verified_sigs.contains(&cache_key) {
                return Ok(());
            }
            verify_optional_signature(bytes, Some(pem), inline_sig_b64, stored_sig)?;
            if self.verified_sigs.len() >= MAX_VERIFIED_SIG_CACHE {
                self.verified_sigs.clear();
            }
            self.verified_sigs.insert(cache_key);
            return Ok(());
        }
        verify_optional_signature(bytes, Some(pem), inline_sig_b64, stored_sig)
    }

    fn insert_ready(
        &mut self,
        key: CacheKey,
        bytes: Arc<[u8]>,
        signature: Option<Vec<u8>>,
        policy: &ArtifactPolicy,
    ) {
        let seq = self.next_seq();
        self.entries.insert(
            key.clone(),
            Entry::Ready {
                bytes,
                signature,
                last_used: seq,
            },
        );
        self.evict_memory(&key, policy);
    }

    fn evict_memory(&mut self, keep: &CacheKey, policy: &ArtifactPolicy) {
        let failed_ttl = FAILURE_RETRY_BACKOFF.saturating_mul(4);
        self.entries.retain(|k, entry| match entry {
            Entry::Failed { at, .. } if k != keep => at.elapsed() < failed_ttl,
            _ => true,
        });
        let max_entries = policy.max_memory_entries.max(1);
        let max_bytes = policy.max_memory_bytes.max(1);
        loop {
            let mut ready_count = 0usize;
            let mut ready_bytes = 0usize;
            let mut victim: Option<(CacheKey, u64)> = None;
            for (k, entry) in &self.entries {
                if let Entry::Ready {
                    bytes, last_used, ..
                } = entry
                {
                    ready_count += 1;
                    ready_bytes = ready_bytes.saturating_add(bytes.len());
                    if k != keep
                        && victim
                            .as_ref()
                            .is_none_or(|(_, oldest)| *last_used < *oldest)
                    {
                        victim = Some((k.clone(), *last_used));
                    }
                }
            }
            if ready_count <= max_entries && ready_bytes <= max_bytes {
                break;
            }
            let Some((evict_key, _)) = victim else {
                break;
            };
            self.entries.remove(&evict_key);
        }
    }
}

struct CachedCaClient {
    path: PathBuf,
    digest: [u8; 32],
    client: reqwest::Client,
}

pub struct ArtifactStore {
    state: Mutex<State>,
    client: reqwest::Client,
    ca_client: Mutex<Option<CachedCaClient>>,
    preview_only: bool,
}

impl Default for ArtifactStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ArtifactStore {
    pub fn new() -> Self {
        crate::tls_policy::init_crypto_provider();
        let client = Self::build_client(None).unwrap_or_default();
        Self {
            state: Mutex::new(State::default()),
            client,
            ca_client: Mutex::new(None),
            preview_only: false,
        }
    }

    /// Isolated dry-run store for `/v1/validate-gateway`: never triggers live outbound
    /// network fetches or mutates live download/cache quotas.
    pub fn preview_only() -> Self {
        let mut store = Self::new();
        store.preview_only = true;
        store
    }

    fn build_client(ca_pem: Option<&[u8]>) -> Result<reqwest::Client> {
        crate::tls_policy::init_crypto_provider();
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(FETCH_TIMEOUT);
        if let Some(pem) = ca_pem {
            let certs = reqwest::Certificate::from_pem_bundle(pem)
                .context("invalid artifact CA certificate bundle")?;
            ensure!(!certs.is_empty(), "artifact CA bundle has no certificates");
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }
        builder.build().context("build artifact HTTPS client")
    }

    fn client_for(&self, policy: &ArtifactPolicy) -> Result<reqwest::Client> {
        let Some(path) = policy.ca_cert_path.as_deref() else {
            return Ok(self.client.clone());
        };
        let pem = crate::controls::read_bounded(path, MAX_CA_BUNDLE_BYTES)
            .with_context(|| format!("read artifact CA bundle {}", path.display()))?;
        let digest: [u8; 32] = Sha256::digest(&pem).into();
        let mut guard = self.ca_client.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = guard.as_ref()
            && cached.path == path
            && cached.digest == digest
        {
            return Ok(cached.client.clone());
        }
        let client = Self::build_client(Some(&pem))?;
        *guard = Some(CachedCaClient {
            path: path.to_path_buf(),
            digest,
            client: client.clone(),
        });
        Ok(client)
    }

    pub fn fetch_or_get(
        self: &Arc<Self>,
        req: ArtifactRequest,
        policy: &ArtifactPolicy,
        compiler: Option<&Arc<Compiler>>,
    ) -> Result<Arc<[u8]>> {
        let parsed = policy.validate_url(&req.url)?;
        ensure!(
            req.max_bytes > 0 && req.max_bytes <= MAX_ARTIFACT_BYTES,
            "invalid artifact size limit"
        );
        let authenticated = req.pull_auth.is_some();
        let ready_key: CacheKey = (cache_scope(&req.namespace, authenticated), req.sha256);
        let fetch_key: CacheKey = (format!("fetch:{}", req.namespace), req.sha256);
        let disk_scope = authenticated.then_some(req.namespace.as_str());
        // P20: Check in-memory LRU cache FIRST before touching the filesystem, and
        // memoize verified (artifact, pubkey, sig) tuples to avoid re-reading disk +
        // re-hashing SHA-256 + re-verifying Ed25519 on every reconcile.
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let next_seq = state.next_seq();
            let hit = match state.entries.get(&ready_key) {
                Some(Entry::Ready {
                    bytes, signature, ..
                }) => Some((bytes.clone(), signature.clone())),
                _ => None,
            };
            if let Some((bytes, signature)) = hit {
                ensure!(
                    bytes.len() <= req.max_bytes,
                    "artifact exceeds namespace max_wasm_bytes quota"
                );
                let verified = state.verify_signature_cached(
                    req.sha256,
                    &bytes,
                    req.public_key_pem.as_deref(),
                    req.inline_signature_b64.as_deref(),
                    signature.as_deref(),
                );
                if verified.is_ok() {
                    if let Some(Entry::Ready { last_used, .. }) = state.entries.get_mut(&ready_key)
                    {
                        *last_used = next_seq;
                    }
                    return Ok(bytes);
                }
                if req.public_key_pem.is_some() && req.inline_signature_b64.is_some() {
                    return Err(verified.unwrap_err());
                }
                // Missing or stale/unmatched companion signature for an already-cached
                // artifact (e.g., key rotation or another tenant's pubkey); fall through
                // to check disk cache or re-fetch from the caller's configured URL.
            }
        }

        if let Some(dir) = policy.cache_dir.as_deref()
            && let Some((bytes, disk_sig)) =
                read_disk_cache_scoped(dir, &req.sha256, &req.sha256_hex, disk_scope)?
        {
            ensure!(
                bytes.len() <= req.max_bytes,
                "artifact exceeds namespace max_wasm_bytes quota"
            );
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let verified = state.verify_signature_cached(
                req.sha256,
                &bytes,
                req.public_key_pem.as_deref(),
                req.inline_signature_b64.as_deref(),
                disk_sig.as_deref(),
            );
            if verified.is_ok() {
                state.insert_ready(ready_key.clone(), bytes.clone(), disk_sig, policy);
                return Ok(bytes);
            }
            if req.public_key_pem.is_some() && req.inline_signature_b64.is_some() {
                return Err(verified.unwrap_err());
            }
        }

        if self.preview_only {
            bail!(PendingCompilation(
                "artifact download disabled in read-only preview"
            ));
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let previous = match state.entries.get(&ready_key) {
            Some(Entry::Ready {
                bytes, signature, ..
            }) => Some((bytes.clone(), signature.clone())),
            _ => None,
        };
        match state.entries.get(&fetch_key) {
            Some(Entry::Pending { .. }) => {
                bail!(PendingCompilation(
                    "artifact download pending; update will retry when ready"
                ));
            }
            Some(Entry::Failed { at, message }) if at.elapsed() < FAILURE_RETRY_BACKOFF => {
                bail!("{message}");
            }
            _ => {}
        }

        ensure!(
            state.inflight_total < MAX_GLOBAL_INFLIGHT,
            PendingCompilation("artifact download queue full; update will retry")
        );
        let ns_count = state
            .inflight_ns
            .get(&req.namespace)
            .copied()
            .unwrap_or_default();
        ensure!(
            ns_count < MAX_NAMESPACE_INFLIGHT,
            PendingCompilation(
                "namespace artifact download concurrency exceeded; update will retry"
            )
        );
        state.inflight_total += 1;
        state
            .inflight_ns
            .insert(req.namespace.clone(), ns_count + 1);
        state
            .entries
            .insert(fetch_key.clone(), Entry::Pending { previous });
        drop(state);

        let store = self.clone();
        let cache_dir = policy.cache_dir.clone();
        let compiler = compiler.cloned();
        let policy = policy.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                store
                    .run_fetch(
                        parsed, req, ready_key, fetch_key, cache_dir, policy, compiler,
                    )
                    .await;
            });
        } else {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(Entry::Pending {
                previous: Some((bytes, sig)),
            }) = state.entries.remove(&fetch_key)
            {
                state.insert_ready(ready_key, bytes, sig, &policy);
            }
            state.inflight_total = state.inflight_total.saturating_sub(1);
            if let Some(count) = state.inflight_ns.get_mut(&req.namespace) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    state.inflight_ns.remove(&req.namespace);
                }
            }
            bail!("artifact download requires Tokio runtime");
        }

        bail!(PendingCompilation(
            "artifact download scheduled; update will retry when ready"
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_fetch(
        self: Arc<Self>,
        parsed: ParsedArtifactUrl,
        req: ArtifactRequest,
        ready_key: CacheKey,
        fetch_key: CacheKey,
        cache_dir: Option<PathBuf>,
        policy: ArtifactPolicy,
        compiler: Option<Arc<Compiler>>,
    ) {
        let disk_scope = req.pull_auth.is_some().then_some(req.namespace.as_str());
        let outcome = self
            .fetch_and_verify(&parsed, &req, &policy)
            .await
            .and_then(|(bytes, sig)| {
                if let Some(dir) = cache_dir.as_deref() {
                    write_disk_cache_scoped(
                        dir,
                        &req.sha256_hex,
                        disk_scope,
                        &bytes,
                        sig.as_deref(),
                        policy.max_disk_bytes,
                    )?;
                }
                Ok((bytes, sig))
            });

        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.inflight_total = state.inflight_total.saturating_sub(1);
            if let Some(count) = state.inflight_ns.get_mut(&req.namespace) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    state.inflight_ns.remove(&req.namespace);
                }
            }
            let previous = match state.entries.remove(&fetch_key) {
                Some(Entry::Pending { previous }) => previous,
                _ => None,
            };
            match outcome {
                Ok((bytes, signature)) => {
                    state.insert_ready(ready_key, Arc::from(bytes), signature, &policy);
                }
                Err(err) => {
                    if let Some((bytes, sig)) = previous {
                        state.insert_ready(ready_key, bytes, sig, &policy);
                    }
                    state.entries.insert(
                        fetch_key,
                        Entry::Failed {
                            at: Instant::now(),
                            message: format!("{err:#}"),
                        },
                    );
                }
            }
        }
        if let Some(compiler) = compiler {
            compiler
                .generation
                .fetch_add(1, std::sync::atomic::Ordering::Release);
            compiler.changed.notify_one();
        }
    }

    async fn fetch_and_verify(
        &self,
        parsed: &ParsedArtifactUrl,
        req: &ArtifactRequest,
        policy: &ArtifactPolicy,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        let client = self.client_for(policy)?;
        let (bytes, header_sig) = match parsed.scheme {
            ArtifactScheme::Https => {
                download_https(
                    &client,
                    parsed.url.as_str(),
                    req.pull_auth.as_ref(),
                    req.max_bytes,
                    policy,
                )
                .await?
            }
            ArtifactScheme::Oci => {
                download_oci(
                    &client,
                    parsed,
                    req.pull_auth.as_ref(),
                    req.max_bytes,
                    &req.sha256,
                    policy,
                )
                .await?
            }
        };
        let actual: [u8; 32] = Sha256::digest(&bytes).into();
        ensure!(actual == req.sha256, "artifact SHA-256 mismatch");
        ensure!(
            has_wasm_magic(&bytes),
            "downloaded artifact is not a valid Wasm binary"
        );

        let companion_sig = if req.public_key_pem.is_some()
            && req.inline_signature_b64.is_none()
            && header_sig.is_none()
            && parsed.scheme == ArtifactScheme::Https
        {
            let sig_url = companion_sig_url(&parsed.url);
            if policy.validate_url(&sig_url).is_ok() {
                download_signature(&client, &sig_url, req.pull_auth.as_ref(), policy)
                    .await
                    .ok()
            } else {
                None
            }
        } else {
            None
        };
        let sig = header_sig.or(companion_sig);
        verify_optional_signature(
            &bytes,
            req.public_key_pem.as_deref(),
            req.inline_signature_b64.as_deref(),
            sig.as_deref(),
        )?;
        // Never persist an unverified header/companion signature into shared cache
        // (prevents an unsigned fetch from poisoning `.wasm.sig` for signed tenants).
        let persisted_sig = if req.public_key_pem.is_some() && req.inline_signature_b64.is_none() {
            sig
        } else {
            None
        };
        Ok((bytes, persisted_sig))
    }
}

pub(crate) fn companion_sig_url(url: &Url) -> String {
    let mut sig = url.clone();
    let path = sig.path().to_owned();
    sig.set_path(&format!("{path}.sig"));
    sig.to_string()
}

fn uses_env_https_proxy(url: &Url) -> bool {
    let has_proxy = ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
        .iter()
        .any(|k| std::env::var(k).ok().is_some_and(|v| !v.trim().is_empty()));
    if !has_proxy {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let host_lower = host.trim_matches(['[', ']']).to_ascii_lowercase();
    let port = url.port_or_known_default();
    for var in ["NO_PROXY", "no_proxy"] {
        if let Ok(raw) = std::env::var(var) {
            for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if entry == "*" {
                    return false;
                }
                let entry_lower = entry.to_ascii_lowercase();
                let (e_host, e_port) = if let Some((h, p)) = entry_lower.rsplit_once(':')
                    && !h.contains(':')
                    && p.bytes().all(|b| b.is_ascii_digit())
                    && !p.is_empty()
                {
                    (h, p.parse::<u16>().ok())
                } else {
                    (entry_lower.as_str(), None)
                };
                if e_port.is_some() && e_port != port {
                    continue;
                }
                let e_host = e_host.trim_matches(['[', ']']).trim_start_matches('.');
                if !e_host.is_empty()
                    && (host_lower == e_host || host_lower.ends_with(&format!(".{e_host}")))
                {
                    return false;
                }
            }
        }
    }
    true
}

async fn resolve_and_pin_direct_client(
    url: &Url,
    policy: &ArtifactPolicy,
    label: &str,
) -> Result<Option<reqwest::Client>> {
    if uses_env_https_proxy(url) {
        return Ok(None);
    }
    let Some(host) = url.host_str() else {
        return Ok(None);
    };
    let norm = host.trim_matches(['[', ']']).trim_end_matches('.');
    if norm.parse::<std::net::IpAddr>().is_ok() {
        return Ok(None);
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((norm, port))
        .await
        .with_context(|| format!("{label} DNS lookup failed"))?
        .collect();
    ensure!(
        !addrs.is_empty(),
        "{label} DNS lookup returned no addresses"
    );
    for addr in &addrs {
        ensure!(
            !is_forbidden_redirect_ip(addr.ip()),
            "{label} resolved to forbidden IP {}",
            addr.ip()
        );
    }
    // Pin verified socket addresses so reqwest cannot re-resolve to an internal IP (DNS rebinding).
    let ca_pem = policy
        .ca_cert_path
        .as_deref()
        .map(|p| crate::controls::read_bounded(p, MAX_CA_BUNDLE_BYTES))
        .transpose()?;
    Ok(Some(build_pinned_client(ca_pem.as_deref(), norm, &addrs)?))
}

async fn send_ssrf_checked_get(
    client: &reqwest::Client,
    origin_url: &Url,
    auth: Option<&PullAuth>,
    policy: &ArtifactPolicy,
    label: &str,
) -> Result<reqwest::Response> {
    let mut current_url = origin_url.clone();
    let mut hops = 0usize;
    let mut pinned_client: Option<reqwest::Client> = None;
    loop {
        let send_auth = if same_origin(origin_url, &current_url) {
            auth
        } else {
            None
        };
        let active_client = pinned_client.as_ref().unwrap_or(client);
        let resp = oci_get(active_client, current_url.as_str(), send_auth, None)
            .await
            .with_context(|| format!("{label} fetch failed"))?;
        if matches!(resp.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            ensure!(
                hops < MAX_OCI_BLOB_REDIRECTS,
                "{label} exceeded {MAX_OCI_BLOB_REDIRECTS} redirects"
            );
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .with_context(|| format!("{label} redirect missing valid Location header"))?;
            current_url = validate_oci_blob_redirect(&current_url, location, policy)?;
            pinned_client = if policy.validate_url(current_url.as_str()).is_err() {
                resolve_and_pin_direct_client(&current_url, policy, &format!("{label} redirect"))
                    .await?
            } else {
                None
            };
            hops += 1;
            continue;
        }
        return Ok(resp);
    }
}

async fn download_https(
    client: &reqwest::Client,
    url: &str,
    auth: Option<&PullAuth>,
    max_bytes: usize,
    policy: &ArtifactPolicy,
) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    let origin = Url::parse(url).context("invalid HTTPS artifact URL")?;
    let resp = send_ssrf_checked_get(client, &origin, auth, policy, "HTTPS artifact").await?;
    ensure!(
        resp.status().is_success(),
        "artifact download returned HTTP {}",
        resp.status()
    );
    let header_sig = resp
        .headers()
        .get("x-artifact-signature")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| decode_base64(s).ok());
    let bytes = read_bounded_body(resp, max_bytes).await?;
    Ok((bytes, header_sig))
}

async fn download_signature(
    client: &reqwest::Client,
    url: &str,
    auth: Option<&PullAuth>,
    policy: &ArtifactPolicy,
) -> Result<Vec<u8>> {
    let origin = Url::parse(url).context("invalid signature URL")?;
    let resp = send_ssrf_checked_get(client, &origin, auth, policy, "artifact signature").await?;
    ensure!(resp.status().is_success(), "signature fetch failed");
    let raw = read_bounded_body(resp, MAX_SIGNATURE_BYTES).await?;
    if let Ok(text) = std::str::from_utf8(&raw)
        && let Ok(decoded) = decode_base64(text)
    {
        return Ok(decoded);
    }
    Ok(raw)
}

pub(crate) fn is_forbidden_redirect_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_documentation()
                || a == 0
                || a >= 240
                || (a == 100 && (b & 0b1100_0000) == 0b0100_0000)
                || (a == 192 && b == 0 && c == 0)
                || (a == 192 && b == 88 && c == 99)
                || (a == 198 && (b == 18 || b == 19))
        }
        std::net::IpAddr::V6(v6) => {
            let segs = v6.segments();
            // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48 embed IPv4 in low 32 bits.
            let nat64_forbidden = segs[0] == 0x0064
                && segs[1] == 0xff9b
                && ((segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0) || segs[2] == 1)
                && is_forbidden_redirect_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                )));
            let v4_compat = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || ((segs[0] & 0xfe00) == 0xfc00)
                || ((segs[0] & 0xffc0) == 0xfe80)
                || ((segs[0] & 0xffc0) == 0xfec0)
                || segs[0] == 0x2002
                || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
                || (segs[0] == 0x2001 && segs[1] == 0x0db8)
                || v4_compat
                || nat64_forbidden
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_forbidden_redirect_ip(std::net::IpAddr::V4(v4)))
        }
    }
}

pub(crate) fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str().map(str::to_ascii_lowercase) == b.host_str().map(str::to_ascii_lowercase)
        && a.port_or_known_default() == b.port_or_known_default()
}

pub(crate) fn validate_oci_blob_redirect(
    current: &Url,
    location: &str,
    policy: &ArtifactPolicy,
) -> Result<Url> {
    let target = current
        .join(location.trim())
        .context("invalid OCI blob redirect Location URL")?;
    ensure!(
        target.scheme() == "https",
        "OCI blob redirect target must use https://"
    );
    ensure!(
        target.username().is_empty() && target.password().is_none(),
        "OCI blob redirect target cannot embed credentials"
    );
    let host = target
        .host_str()
        .context("OCI blob redirect target missing host")?;
    ensure!(
        !host.is_empty()
            && !host.ends_with('.')
            && !target
                .as_str()
                .chars()
                .any(|c| c.is_control() || c.is_whitespace()),
        "invalid OCI blob redirect URL"
    );
    // Allow redirects explicitly covered by the platform allowlist (including test hosts),
    // and otherwise permit external HTTPS object-storage redirects (GHCR/ECR/GAR/DockerHub)
    // while blocking non-global/metadata IP literals and localhost variants to prevent SSRF.
    if policy.validate_url(target.as_str()).is_err() {
        let norm_host = host.trim_matches(['[', ']']).trim_end_matches('.');
        if let Ok(ip) = norm_host.parse::<std::net::IpAddr>() {
            ensure!(
                !is_forbidden_redirect_ip(ip),
                "OCI blob redirect to non-global IP {ip} is forbidden"
            );
        }
        let lower = norm_host.to_ascii_lowercase();
        ensure!(
            lower != "localhost" && !lower.ends_with(".localhost"),
            "OCI blob redirect to localhost is forbidden"
        );
    }
    Ok(target)
}

async fn download_oci(
    client: &reqwest::Client,
    parsed: &ParsedArtifactUrl,
    auth: Option<&PullAuth>,
    max_bytes: usize,
    expected_sha256: &[u8; 32],
    policy: &ArtifactPolicy,
) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    let authority = match parsed.url.port() {
        Some(port) => format!(
            "{}:{port}",
            parsed.url.host_str().context("missing OCI host")?
        ),
        None => parsed
            .url
            .host_str()
            .context("missing OCI host")?
            .to_owned(),
    };
    let path = parsed.url.path().trim_start_matches('/');
    let (repo, digest_hex) = path
        .split_once("@sha256:")
        .context("oci:// reference must specify @sha256:<64-hex-digest>")?;
    let (_, norm_ref_hex) = parse_sha256_hex(digest_hex)
        .context("oci:// reference must pin a valid 64-hex @sha256:<digest>")?;
    ensure!(
        !repo.is_empty() && !repo.contains([':', '@', '?', '#']),
        "invalid OCI repository path"
    );
    let reference = format!("sha256:{norm_ref_hex}");
    let manifest_url = format!("https://{authority}/v2/{repo}/manifests/{reference}");
    let manifest_parsed = Url::parse(&manifest_url)?;
    let mut token = auth.cloned();
    let resp = oci_get(
        client,
        &manifest_url,
        token.as_ref(),
        Some("application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.v2+json"),
    )
    .await?;
    let resp = if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
        let hdr = resp
            .headers()
            .get(reqwest::header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        if let Some(bearer) =
            exchange_oci_bearer(client, &manifest_parsed, hdr.as_deref(), auth, policy).await?
        {
            token = Some(PullAuth::Bearer(bearer));
            oci_get(
                client,
                &manifest_url,
                token.as_ref(),
                Some("application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.v2+json"),
            )
            .await?
        } else {
            resp
        }
    } else {
        resp
    };
    ensure!(
        resp.status().is_success(),
        "OCI manifest fetch failed with HTTP {}",
        resp.status()
    );
    let manifest_bytes = read_bounded_body(resp, 256 * 1024).await?;
    let manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes)?;
    let layers = manifest["layers"]
        .as_array()
        .context("OCI manifest has no layers")?;
    let layer = layers
        .iter()
        .find(|l| l["mediaType"].as_str().is_some_and(|m| m.contains("wasm")))
        .or_else(|| layers.first())
        .context("OCI manifest contains no artifact layer")?;
    let raw_blob_digest = layer["digest"]
        .as_str()
        .and_then(|d| d.strip_prefix("sha256:"))
        .context("OCI layer missing sha256:<digest>")?;
    let (layer_sha, norm_layer_hex) =
        parse_sha256_hex(raw_blob_digest).context("OCI layer digest is not valid sha256 hex")?;
    ensure!(
        &layer_sha == expected_sha256,
        "OCI manifest layer digest does not match expected artifact sha256"
    );
    let blob_digest = format!("sha256:{norm_layer_hex}");
    let registry_blob_url = Url::parse(&format!(
        "https://{authority}/v2/{repo}/blobs/{blob_digest}"
    ))?;
    let blob_resp = send_ssrf_checked_get(
        client,
        &registry_blob_url,
        token.as_ref(),
        policy,
        "OCI blob",
    )
    .await?;
    ensure!(
        blob_resp.status().is_success(),
        "OCI blob fetch failed with HTTP {}",
        blob_resp.status()
    );
    let bytes = read_bounded_body(blob_resp, max_bytes).await?;
    Ok((bytes, None))
}

fn build_pinned_client(
    ca_pem: Option<&[u8]>,
    host: &str,
    addrs: &[std::net::SocketAddr],
) -> Result<reqwest::Client> {
    crate::tls_policy::init_crypto_provider();
    // Pinned client is only constructed for direct (non-proxied) SSRF-checked targets.
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(FETCH_TIMEOUT)
        .no_proxy()
        .resolve_to_addrs(host, addrs);
    if let Some(pem) = ca_pem {
        let certs = reqwest::Certificate::from_pem_bundle(pem)
            .context("invalid artifact CA certificate bundle")?;
        ensure!(!certs.is_empty(), "artifact CA bundle has no certificates");
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder
        .build()
        .context("build pinned artifact redirect client")
}

async fn oci_get(
    client: &reqwest::Client,
    url: &str,
    auth: Option<&PullAuth>,
    accept: Option<&str>,
) -> Result<reqwest::Response> {
    let mut rb = client.get(url);
    if let Some(accept) = accept {
        rb = rb.header(reqwest::header::ACCEPT, accept);
    }
    rb = apply_auth(rb, auth);
    Ok(rb.send().await?)
}

pub(crate) fn parse_www_authenticate_params(rest: &str) -> Vec<(&str, &str)> {
    let bytes = rest.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b',' || bytes[i].is_ascii_whitespace()) {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        let key = rest[key_start..i].trim();
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let val_start = i;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let v = &rest[val_start..i];
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
            }
            v
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            rest[val_start..i].trim()
        };
        if !key.is_empty() {
            out.push((key, val));
        }
    }
    out
}

fn configured_trusted_oci_realms() -> Vec<String> {
    std::env::var("RGNIX_OCI_TRUSTED_REALMS")
        .ok()
        .map(|raw| {
            raw.split(|c: char| c == ',' || c.is_ascii_whitespace())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn matches_trusted_realm_entry(realm_url: &Url, entry: &str) -> bool {
    if realm_url.scheme() != "https" {
        return false;
    }
    let entry = entry.trim();
    if entry.is_empty() || entry.contains('\\') {
        return false;
    }
    if entry.starts_with("https://") {
        let Ok(entry_url) = Url::parse(entry) else {
            return false;
        };
        if !same_origin(&entry_url, realm_url) {
            return false;
        }
        let ep = entry_url.path();
        if ep.is_empty() || ep == "/" {
            return true;
        }
        let rp = realm_url.path();
        return rp == ep
            || (rp.starts_with(ep)
                && (ep.ends_with('/') || rp.as_bytes().get(ep.len()) == Some(&b'/')));
    }
    let Some(host) = realm_url.host_str() else {
        return false;
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let default_port = realm_url.port_or_known_default() == Some(443);
    let host_port = match realm_url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.clone(),
    };
    let allowed = entry.to_ascii_lowercase();
    if let Some(suffix) = allowed.strip_prefix("*.") {
        !suffix.is_empty()
            && default_port
            && (host == suffix || host.ends_with(&format!(".{suffix}")))
    } else {
        let has_explicit_port = allowed.rsplit_once(':').is_some_and(|(h, p)| {
            !h.contains(':') && p.bytes().all(|b| b.is_ascii_digit()) && !p.is_empty()
        }) || (allowed.starts_with('[') && allowed.contains("]:"));
        if has_explicit_port {
            host_port == allowed || (default_port && format!("{host}:443") == allowed)
        } else {
            default_port && host == allowed
        }
    }
}

#[cfg(test)]
pub(crate) fn realm_trusted_for_auth(registry_url: &Url, realm_url: &Url) -> bool {
    realm_trusted_for_auth_with(registry_url, realm_url, &configured_trusted_oci_realms())
}

pub(crate) fn realm_trusted_for_auth_with(
    registry_url: &Url,
    realm_url: &Url,
    extra_trusted_realms: &[String],
) -> bool {
    if same_origin(registry_url, realm_url) {
        return true;
    }
    if realm_url.scheme() != "https" {
        return false;
    }
    if extra_trusted_realms
        .iter()
        .any(|entry| matches_trusted_realm_entry(realm_url, entry))
    {
        return true;
    }
    let (Some(reg_host), Some(realm_host)) = (registry_url.host_str(), realm_url.host_str()) else {
        return false;
    };
    let reg = reg_host.trim_end_matches('.').to_ascii_lowercase();
    let realm = realm_host.trim_end_matches('.').to_ascii_lowercase();
    if reg == realm {
        return registry_url.port_or_known_default() == realm_url.port_or_known_default();
    }
    if realm_url.port_or_known_default() != Some(443) {
        return false;
    }
    // Explicit allowlist of well-known cross-host OCI token realms. Avoid generic
    // parent-domain matching (which would trust `attacker.azurecr.io` for `myorg.azurecr.io`).
    matches!(
        (reg.as_str(), realm.as_str()),
        (
            "registry-1.docker.io" | "index.docker.io" | "docker.io" | "registry.hub.docker.com",
            "auth.docker.io"
        ) | ("registry.gitlab.com", "gitlab.com")
    )
}

pub(crate) fn validate_oci_auth_realm_with(
    registry_url: &Url,
    realm: &str,
    policy: &ArtifactPolicy,
    extra_trusted_realms: &[String],
) -> Result<Url> {
    let realm = realm.trim();
    ensure!(
        !realm.is_empty()
            && realm.len() <= 2048
            && !realm.contains('\\')
            && !realm.chars().any(|c| c.is_control() || c.is_whitespace()),
        "invalid OCI auth realm URL"
    );
    let url = Url::parse(realm).context("invalid OCI auth realm URL")?;
    ensure!(url.scheme() == "https", "OCI auth realm must use https://");
    ensure!(
        url.username().is_empty() && url.password().is_none() && url.fragment().is_none(),
        "OCI auth realm cannot embed credentials or fragments"
    );
    let host = url.host_str().context("OCI auth realm missing host")?;
    ensure!(
        !host.is_empty() && !host.ends_with('.'),
        "invalid OCI auth realm host"
    );

    let is_same_origin = same_origin(registry_url, &url);
    let is_explicit_trusted = extra_trusted_realms
        .iter()
        .any(|entry| matches_trusted_realm_entry(&url, entry));
    let is_builtin_trusted = !is_same_origin
        && !is_explicit_trusted
        && realm_trusted_for_auth_with(registry_url, &url, &[]);
    let is_policy_allowed = policy.validate_url(realm).is_ok();
    ensure!(
        is_same_origin || is_explicit_trusted || is_builtin_trusted || is_policy_allowed,
        "OCI auth realm {realm:?} is not permitted for registry {}",
        registry_url.host_str().unwrap_or("")
    );

    if !is_same_origin && !is_explicit_trusted && !is_policy_allowed {
        let norm_host = host.trim_matches(['[', ']']).trim_end_matches('.');
        if let Ok(ip) = norm_host.parse::<std::net::IpAddr>() {
            ensure!(
                !is_forbidden_redirect_ip(ip),
                "OCI auth realm points to forbidden IP {ip}"
            );
        }
        let lower = norm_host.to_ascii_lowercase();
        ensure!(
            lower != "localhost" && !lower.ends_with(".localhost"),
            "OCI auth realm cannot point to localhost"
        );
    }
    Ok(url)
}

async fn exchange_oci_bearer(
    client: &reqwest::Client,
    registry_url: &Url,
    www_auth: Option<&str>,
    auth: Option<&PullAuth>,
    policy: &ArtifactPolicy,
) -> Result<Option<String>> {
    let Some(www_auth) = www_auth else {
        return Ok(None);
    };
    let rest = if www_auth.len() >= 7 && www_auth[..7].eq_ignore_ascii_case("bearer ") {
        &www_auth[7..]
    } else {
        ""
    };
    if rest.is_empty() {
        return Ok(None);
    }
    let mut realm = None;
    let mut service = None;
    let mut scope = None;
    for (k, v) in parse_www_authenticate_params(rest) {
        if k.eq_ignore_ascii_case("realm") {
            realm = Some(v);
        } else if k.eq_ignore_ascii_case("service") {
            service = Some(v);
        } else if k.eq_ignore_ascii_case("scope") {
            scope = Some(v);
        }
    }
    let Some(realm) = realm else {
        return Ok(None);
    };
    let extra_realms = configured_trusted_oci_realms();
    let mut url = validate_oci_auth_realm_with(registry_url, realm, policy, &extra_realms)?;
    let pinned_client = if !same_origin(registry_url, &url)
        && policy.validate_url(url.as_str()).is_err()
        && !extra_realms
            .iter()
            .any(|entry| matches_trusted_realm_entry(&url, entry))
    {
        resolve_and_pin_direct_client(&url, policy, "OCI auth realm").await?
    } else {
        None
    };
    {
        let mut pairs = url.query_pairs_mut();
        if let Some(s) = service {
            pairs.append_pair("service", s);
        }
        if let Some(s) = scope {
            pairs.append_pair("scope", s);
        }
    }
    let active_client = pinned_client.as_ref().unwrap_or(client);
    let mut rb = active_client.get(url.clone());
    if realm_trusted_for_auth_with(registry_url, &url, &extra_realms) {
        rb = apply_auth(rb, auth);
    }
    let resp = rb.send().await?;
    ensure!(
        resp.status().is_success(),
        "OCI token exchange returned HTTP {}",
        resp.status()
    );
    let body = read_bounded_body(resp, 64 * 1024).await?;
    let json: serde_json::Value = serde_json::from_slice(&body)?;
    Ok(json["token"]
        .as_str()
        .or_else(|| json["access_token"].as_str())
        .map(str::to_owned))
}

fn apply_auth(rb: reqwest::RequestBuilder, auth: Option<&PullAuth>) -> reqwest::RequestBuilder {
    match auth {
        Some(PullAuth::Bearer(token)) => rb.bearer_auth(token),
        Some(PullAuth::Basic { username, password }) => rb.basic_auth(username, Some(password)),
        None => rb,
    }
}

async fn read_bounded_body(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        ensure!(
            len <= max_bytes as u64,
            "artifact response Content-Length exceeds {max_bytes} bytes"
        );
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        ensure!(
            out.len().saturating_add(chunk.len()) <= max_bytes,
            "artifact stream exceeds {max_bytes} byte ceiling"
        );
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub fn parse_sha256_hex(input: &str) -> Result<([u8; 32], String)> {
    let normalized = input.trim().strip_prefix("sha256:").unwrap_or(input.trim());
    ensure!(
        normalized.len() == 64 && normalized.bytes().all(|b| b.is_ascii_hexdigit()),
        "artifact sha256 must be 64 hexadecimal characters"
    );
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&normalized[i * 2..i * 2 + 2], 16)?;
    }
    Ok((out, normalized.to_ascii_lowercase()))
}

pub fn verify_signature(bytes: &[u8], pub_pem: &[u8], sig: &[u8]) -> Result<()> {
    let pkey = PKey::public_key_from_pem(pub_pem).context("invalid PEM public key")?;
    let ok = if pkey.id() == Id::ED25519 {
        Verifier::new_without_digest(&pkey)?
            .verify_oneshot(sig, bytes)
            .unwrap_or(false)
    } else {
        Verifier::new(MessageDigest::sha256(), &pkey)?
            .verify_oneshot(sig, bytes)
            .unwrap_or(false)
    };
    ensure!(ok, "artifact cryptographic signature verification failed");
    Ok(())
}

fn verify_optional_signature(
    bytes: &[u8],
    pub_pem: Option<&[u8]>,
    inline_sig_b64: Option<&str>,
    companion_sig: Option<&[u8]>,
) -> Result<()> {
    let Some(pub_pem) = pub_pem else {
        return Ok(());
    };
    if let Some(b64) = inline_sig_b64 {
        let sig = decode_base64(b64).context("invalid inline artifact signature base64")?;
        return verify_signature(bytes, pub_pem, &sig);
    }
    if let Some(sig) = companion_sig {
        return verify_signature(bytes, pub_pem, sig);
    }
    anyhow::bail!("artifact signature required by signature.publicKeyRef but none provided")
}

fn cache_stem(sha256_hex: &str, namespace: Option<&str>) -> String {
    match namespace {
        Some(ns) => {
            let ns_hash: [u8; 32] = Sha256::digest(ns.as_bytes()).into();
            let ns_prefix: String = ns_hash[..8].iter().map(|b| format!("{b:02x}")).collect();
            format!("ns-{ns_prefix}-{sha256_hex}")
        }
        None => sha256_hex.to_owned(),
    }
}

fn cache_paths_scoped(
    cache_dir: &Path,
    sha256_hex: &str,
    namespace: Option<&str>,
) -> (PathBuf, PathBuf) {
    let dir = cache_dir.join("plugins");
    let stem = cache_stem(sha256_hex, namespace);
    let wasm = dir.join(format!("{stem}.wasm"));
    let sig = dir.join(format!("{stem}.wasm.sig"));
    (wasm, sig)
}

#[cfg(test)]
fn read_disk_cache(
    cache_dir: &Path,
    sha256: &[u8; 32],
    sha256_hex: &str,
) -> Result<Option<DiskArtifact>> {
    read_disk_cache_scoped(cache_dir, sha256, sha256_hex, None)
}

type DiskArtifact = (Arc<[u8]>, Option<Vec<u8>>);

fn read_disk_cache_scoped(
    cache_dir: &Path,
    sha256: &[u8; 32],
    sha256_hex: &str,
    namespace: Option<&str>,
) -> Result<Option<DiskArtifact>> {
    let (wasm_path, sig_path) = cache_paths_scoped(cache_dir, sha256_hex, namespace);
    let Ok(file) = std::fs::File::open(&wasm_path) else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(MAX_ARTIFACT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_ARTIFACT_BYTES || !has_wasm_magic(&bytes) {
        let _ = std::fs::remove_file(&wasm_path);
        return Ok(None);
    }
    let actual: [u8; 32] = Sha256::digest(&bytes).into();
    if &actual != sha256 {
        let _ = std::fs::remove_file(&wasm_path);
        return Ok(None);
    }
    let sig = std::fs::File::open(&sig_path).ok().and_then(|f| {
        let mut s = Vec::new();
        f.take(MAX_SIGNATURE_BYTES as u64 + 1)
            .read_to_end(&mut s)
            .ok()?;
        (s.len() <= MAX_SIGNATURE_BYTES).then_some(s)
    });
    Ok(Some((Arc::from(bytes), sig)))
}

pub fn parse_dockerconfigjson(bytes: &[u8], artifact_url: &str) -> Result<PullAuth> {
    let target_url = if let Some(rest) = artifact_url.strip_prefix("oci://") {
        Url::parse(&format!("https://{rest}")).context("invalid OCI artifact URL")?
    } else {
        Url::parse(artifact_url).context("invalid artifact URL")?
    };
    let host = target_url
        .host_str()
        .context("artifact URL missing host")?
        .to_ascii_lowercase();
    let default_port = target_url.port_or_known_default() == Some(443);
    let host_port = match target_url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.clone(),
    };
    let root: serde_json::Value =
        serde_json::from_slice(bytes).context("invalid .dockerconfigjson")?;
    let auths = root["auths"]
        .as_object()
        .or_else(|| root.as_object())
        .context(".dockerconfigjson missing auths object")?;

    let matches_registry = |key: &str| -> bool {
        let trimmed = key.trim().trim_end_matches('/').to_ascii_lowercase();
        let candidate = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
            .unwrap_or(&trimmed);
        let candidate_host = candidate.split('/').next().unwrap_or("");
        let candidate_has_port = candidate_host.rsplit_once(':').is_some_and(|(h, p)| {
            !h.contains(':') && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())
        }) || (candidate_host.starts_with('[')
            && candidate_host.contains("]:"));
        if candidate_has_port {
            if candidate_host == host_port
                || (default_port && candidate_host == format!("{host}:443"))
            {
                return true;
            }
        } else if default_port && candidate_host == host {
            return true;
        }
        let docker_hub =
            |h: &str| matches!(h, "index.docker.io" | "registry-1.docker.io" | "docker.io");
        default_port && docker_hub(candidate_host) && docker_hub(&host)
    };

    let entry = auths
        .iter()
        .find(|(k, _)| matches_registry(k))
        .map(|(_, v)| v)
        .with_context(|| {
            format!("no .dockerconfigjson credentials matched registry {host_port}")
        })?;

    if let Some(token) = entry["identitytoken"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
    {
        return Ok(PullAuth::Bearer(token.to_owned()));
    }
    if let (Some(u), Some(p)) = (entry["username"].as_str(), entry["password"].as_str())
        && !u.is_empty()
    {
        return Ok(PullAuth::Basic {
            username: u.to_owned(),
            password: p.to_owned(),
        });
    }
    if let Some(b64) = entry["auth"].as_str().filter(|s| !s.trim().is_empty()) {
        let decoded = decode_base64(b64).context("invalid base64 in .dockerconfigjson auth")?;
        let text = String::from_utf8(decoded).context(".dockerconfigjson auth must be UTF-8")?;
        let (u, p) = text
            .split_once(':')
            .context(".dockerconfigjson auth must be username:password")?;
        return Ok(PullAuth::Basic {
            username: u.to_owned(),
            password: p.to_owned(),
        });
    }
    anyhow::bail!(".dockerconfigjson entry for {host_port} has no usable credentials")
}

#[cfg(test)]
fn write_disk_cache(
    cache_dir: &Path,
    sha256_hex: &str,
    bytes: &[u8],
    sig: Option<&[u8]>,
    max_disk_bytes: u64,
) -> Result<()> {
    write_disk_cache_scoped(cache_dir, sha256_hex, None, bytes, sig, max_disk_bytes)
}

fn write_disk_cache_scoped(
    cache_dir: &Path,
    sha256_hex: &str,
    namespace: Option<&str>,
    bytes: &[u8],
    sig: Option<&[u8]>,
    max_disk_bytes: u64,
) -> Result<()> {
    let (wasm_path, sig_path) = cache_paths_scoped(cache_dir, sha256_hex, namespace);
    let stem = cache_stem(sha256_hex, namespace);
    let parent = wasm_path.parent().context("plugin cache dir missing")?;
    std::fs::create_dir_all(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
    write_atomic_readonly(parent, &wasm_path, bytes)?;
    if let Some(sig) = sig {
        write_atomic_readonly(parent, &sig_path, sig)?;
    }
    enforce_disk_cache_budget(parent, max_disk_bytes, &stem);
    Ok(())
}

fn enforce_disk_cache_budget(dir: &Path, max_disk_bytes: u64, keep_hex: &str) {
    let Ok(read_dir) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<(std::time::SystemTime, String, PathBuf, PathBuf, u64)> = Vec::new();
    let mut total: u64 = 0;
    for entry in read_dir.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(hex) = name.strip_suffix(".wasm") else {
            continue;
        };
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let sig_path = dir.join(format!("{hex}.wasm.sig"));
        let sig_len = std::fs::metadata(&sig_path).map_or(0, |m| m.len());
        let size = meta.len().saturating_add(sig_len);
        let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
        total = total.saturating_add(size);
        entries.push((mtime, hex.to_owned(), path, sig_path, size));
    }
    if total <= max_disk_bytes {
        return;
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (_, hex, wasm_path, sig_path, size) in entries {
        if total <= max_disk_bytes {
            break;
        }
        if hex == keep_hex {
            continue;
        }
        if std::fs::remove_file(&wasm_path).is_ok() {
            let _ = std::fs::remove_file(&sig_path);
            total = total.saturating_sub(size);
        }
    }
}

fn write_atomic_readonly(parent: &Path, target: &Path, data: &[u8]) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(data)?;
    tmp.flush()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o400))?;
    }
    tmp.persist(target).map_err(|e| e.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_blocks_empty_ssrf_and_permits_matching_registry_or_host() {
        let empty = ArtifactPolicy::default();
        assert!(
            empty
                .validate_url("https://artifacts.internal/a.wasm")
                .is_err()
        );

        let policy = ArtifactPolicy {
            allowed_registries: vec!["oci://registry.internal/edge/".into()],
            allowed_hosts: vec!["*.artifacts.internal".into()],
            ..ArtifactPolicy::default()
        };
        assert!(
            policy
                .validate_url("http://cdn.artifacts.internal/a.wasm")
                .is_err()
        );
        assert!(
            policy
                .validate_url("https://user:pass@cdn.artifacts.internal/a.wasm")
                .is_err()
        );
        assert!(
            policy
                .validate_url("https://169.254.169.254/latest/meta-data")
                .is_err()
        );
        assert!(
            policy
                .validate_url("https://cdn.artifacts.internal/plugins/v1.wasm")
                .is_ok()
        );
        assert!(
            policy
                .validate_url("oci://registry.internal/edge/router@sha256:0000000000000000000000000000000000000000000000000000000000000000")
                .is_ok()
        );
        assert!(
            policy
                .validate_url("oci://registry.internal/other/router@sha256:0000000000000000000000000000000000000000000000000000000000000000")
                .is_err()
        );
    }

    #[test]
    fn ed25519_signature_and_disk_cache_roundtrip() -> Result<()> {
        let key = PKey::generate_ed25519()?;
        let pub_pem = key.public_key_to_pem()?;
        let wasm = crate::script::compile("function on_request() return route.pass() end")?;
        let mut signer = openssl::sign::Signer::new_without_digest(&key)?;
        let sig = signer.sign_oneshot_to_vec(&wasm)?;
        verify_signature(&wasm, &pub_pem, &sig)?;
        let mut tampered = wasm.clone();
        tampered[0] ^= 0xff;
        assert!(verify_signature(&tampered, &pub_pem, &sig).is_err());

        let dir = tempfile::tempdir()?;
        let sha: [u8; 32] = Sha256::digest(&wasm).into();
        let hex = format!("{:x}", Sha256::digest(&wasm));
        write_disk_cache(dir.path(), &hex, &wasm, Some(&sig), DEFAULT_MAX_DISK_BYTES)?;
        let loaded = read_disk_cache(dir.path(), &sha, &hex)?.expect("disk cache hit");
        assert_eq!(&*loaded.0, &wasm);
        assert_eq!(loaded.1.as_deref(), Some(sig.as_slice()));
        Ok(())
    }

    #[test]
    fn disk_cache_fetch_validates_sha256_and_signature() -> Result<()> {
        let key = PKey::generate_ed25519()?;
        let pub_pem = key.public_key_to_pem()?;
        let wasm = crate::script::compile("function on_request() return route.pass() end")?;
        let sig = openssl::sign::Signer::new_without_digest(&key)?.sign_oneshot_to_vec(&wasm)?;
        let sig_b64 = crate::script::encode_base64(&sig);
        let dir = tempfile::tempdir()?;
        let (sha, hex) = parse_sha256_hex(&format!("{:x}", Sha256::digest(&wasm)))?;
        write_disk_cache(dir.path(), &hex, &wasm, None, DEFAULT_MAX_DISK_BYTES)?;

        let store = Arc::new(ArtifactStore::new());
        let policy = ArtifactPolicy::allow_all_for_tests(
            Some(dir.path().to_path_buf()),
            vec!["artifacts.internal".into()],
        );
        let req = ArtifactRequest {
            namespace: "app".into(),
            url: "https://artifacts.internal/router.wasm".into(),
            sha256: sha,
            sha256_hex: hex,
            max_bytes: MAX_ARTIFACT_BYTES,
            pull_auth: None,
            public_key_pem: Some(pub_pem),
            inline_signature_b64: Some(sig_b64),
        };
        let bytes = store.fetch_or_get(req, &policy, None)?;
        assert_eq!(&*bytes, &wasm);
        Ok(())
    }

    #[test]
    fn memory_and_disk_cache_evict_oldest_entries_when_over_budget() -> Result<()> {
        let wasm1 = crate::script::compile("function on_request() return route.pass() end")?;
        let wasm2 =
            crate::script::compile("function on_request() return resp.reply(200, \"a\") end")?;
        let wasm3 =
            crate::script::compile("function on_request() return resp.reply(200, \"b\") end")?;
        let (sha1, hex1) = parse_sha256_hex(&format!("{:x}", Sha256::digest(&wasm1)))?;
        let (sha2, hex2) = parse_sha256_hex(&format!("{:x}", Sha256::digest(&wasm2)))?;
        let (sha3, hex3) = parse_sha256_hex(&format!("{:x}", Sha256::digest(&wasm3)))?;

        // Memory LRU eviction: keep at most 2 entries; touch sha1 so sha2 is evicted when sha3 enters.
        let policy = ArtifactPolicy {
            allowed_hosts: vec!["artifacts.internal".into()],
            max_memory_entries: 2,
            ..ArtifactPolicy::default()
        };
        let mut state = State::default();
        let k1 = (String::new(), sha1);
        let k2 = (String::new(), sha2);
        let k3 = (String::new(), sha3);
        state.insert_ready(k1.clone(), Arc::from(wasm1.clone()), None, &policy);
        state.insert_ready(k2.clone(), Arc::from(wasm2.clone()), None, &policy);
        // Touch sha1 so it becomes fresher than sha2.
        let seq = state.next_seq();
        if let Some(Entry::Ready { last_used, .. }) = state.entries.get_mut(&k1) {
            *last_used = seq;
        }
        state.insert_ready(k3.clone(), Arc::from(wasm3.clone()), None, &policy);
        assert!(state.entries.contains_key(&k1));
        assert!(!state.entries.contains_key(&k2));
        assert!(state.entries.contains_key(&k3));

        // Disk budget eviction: budget allows only 2 files -> oldest is removed.
        let dir = tempfile::tempdir()?;
        let budget = (wasm1.len() + wasm2.len()) as u64;
        write_disk_cache(dir.path(), &hex1, &wasm1, None, budget)?;
        std::thread::sleep(Duration::from_millis(20));
        write_disk_cache(dir.path(), &hex2, &wasm2, None, budget)?;
        std::thread::sleep(Duration::from_millis(20));
        write_disk_cache(dir.path(), &hex3, &wasm3, None, budget)?;
        assert!(read_disk_cache(dir.path(), &sha1, &hex1)?.is_none());
        assert!(read_disk_cache(dir.path(), &sha3, &hex3)?.is_some());
        Ok(())
    }

    #[test]
    fn oci_blob_redirect_validation_blocks_ssrf_and_allows_presigned_https() {
        let policy = ArtifactPolicy {
            allowed_registries: vec!["oci://ghcr.io/org/".into()],
            ..ArtifactPolicy::default()
        };
        let origin = Url::parse("https://ghcr.io/v2/org/plugin/blobs/sha256:0000").unwrap();
        let cdn = validate_oci_blob_redirect(
            &origin,
            "https://pkg-containers.githubusercontent.com/blobs/123?sig=abc",
            &policy,
        )
        .expect("external HTTPS presigned CDN URL must be allowed");
        assert!(!same_origin(&origin, &cdn));

        assert!(
            validate_oci_blob_redirect(
                &origin,
                "http://pkg-containers.githubusercontent.com/b",
                &policy
            )
            .is_err()
        );
        assert!(
            validate_oci_blob_redirect(
                &origin,
                "https://169.254.169.254/latest/meta-data",
                &policy
            )
            .is_err()
        );
        assert!(
            validate_oci_blob_redirect(&origin, "https://127.0.0.1:8443/secret", &policy).is_err()
        );
        assert!(validate_oci_blob_redirect(&origin, "https://10.0.0.1/internal", &policy).is_err());
        assert!(
            validate_oci_blob_redirect(&origin, "https://user:pass@cdn.example.com/blob", &policy)
                .is_err()
        );
    }

    #[test]
    fn dockerconfigjson_matches_registry_and_docker_hub_aliases() -> Result<()> {
        let raw = serde_json::json!({
            "auths": {
                "ghcr.io": { "auth": crate::script::encode_base64(b"alice:ghp_secret") },
                "https://index.docker.io/v1/": { "username": "bob", "password": "pwd" },
                "registry.internal:5000": { "identitytoken": "tok-123" }
            }
        })
        .to_string();
        match parse_dockerconfigjson(
            raw.as_bytes(),
            "oci://ghcr.io/acme/router@sha256:0000000000000000000000000000000000000000000000000000000000000000",
        )? {
            PullAuth::Basic { username, password } => {
                assert_eq!(username, "alice");
                assert_eq!(password, "ghp_secret");
            }
            _ => panic!("expected basic auth"),
        }
        match parse_dockerconfigjson(
            raw.as_bytes(),
            "oci://registry-1.docker.io/acme/router@sha256:0000000000000000000000000000000000000000000000000000000000000000",
        )? {
            PullAuth::Basic { username, password } => {
                assert_eq!(username, "bob");
                assert_eq!(password, "pwd");
            }
            _ => panic!("expected basic auth for docker hub"),
        }
        match parse_dockerconfigjson(
            raw.as_bytes(),
            "oci://registry.internal:5000/edge/router@sha256:0000000000000000000000000000000000000000000000000000000000000000",
        )? {
            PullAuth::Bearer(tok) => assert_eq!(tok, "tok-123"),
            _ => panic!("expected bearer token"),
        }
        assert!(
            parse_dockerconfigjson(raw.as_bytes(), "oci://unknown.example/a@sha256:0000").is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn oci_download_follows_https_blob_redirect_without_leaking_auth_and_uses_custom_ca()
    -> Result<()> {
        use hyper::{Request, Response, service::service_fn};
        use hyper_util::rt::TokioIo;
        use openssl::ssl::{SslAcceptor, SslMethod};
        use tokio::net::TcpListener;

        let (cert, key, _) =
            crate::certificates::test_self_signed("127.0.0.1", &[], &["127.0.0.1"], 1);

        let dir = tempfile::tempdir()?;
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, cert.to_pem()?)?;

        let make_acceptor = || -> Result<SslAcceptor> {
            let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
            b.set_certificate(&cert)?;
            b.set_private_key(&key)?;
            Ok(b.build())
        };

        let wasm = crate::script::compile("function on_request() return route.pass() end")?;
        let (sha, hex) = parse_sha256_hex(&format!("{:x}", Sha256::digest(&wasm)))?;

        // Secondary CDN server (different port -> different origin): verifies NO Authorization header leaked.
        let cdn_listener = TcpListener::bind("127.0.0.1:0").await?;
        let cdn_addr = cdn_listener.local_addr()?;
        let cdn_acceptor = make_acceptor()?;
        let cdn_wasm = wasm.clone();
        let cdn_task = tokio::spawn(async move {
            while let Ok((stream, _)) = cdn_listener.accept().await {
                let acceptor = cdn_acceptor.clone();
                let body = cdn_wasm.clone();
                tokio::spawn(async move {
                    if let Ok(ssl) = openssl::ssl::Ssl::new(acceptor.context())
                        && let Ok(tls) = crate::proxy::hyper::tls::accept_ssl(
                            ssl,
                            stream,
                            Duration::from_secs(5),
                        )
                        .await
                    {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(
                                TokioIo::new(tls),
                                service_fn(move |req: Request<hyper::body::Incoming>| {
                                    let body = body.clone();
                                    async move {
                                        assert!(
                                            req.headers().get(http::header::AUTHORIZATION).is_none(),
                                            "registry Authorization header leaked across redirect origin"
                                        );
                                        Ok::<_, std::convert::Infallible>(
                                            Response::builder()
                                                .status(200)
                                                .body(http_body_util::Full::new(bytes::Bytes::from(
                                                    body,
                                                )))
                                                .unwrap(),
                                        )
                                    }
                                }),
                            )
                            .await;
                    }
                });
            }
        });

        // Primary OCI registry server: verifies Bearer auth on manifest + blob, returns 307 to CDN.
        let reg_listener = TcpListener::bind("127.0.0.1:0").await?;
        let reg_addr = reg_listener.local_addr()?;
        let reg_acceptor = make_acceptor()?;
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "layers": [{
                "mediaType": "application/vnd.module.wasm.content.layer.v1+wasm",
                "digest": format!("sha256:{hex}"),
                "size": wasm.len()
            }]
        })
        .to_string();
        let cdn_blob_url = format!("https://{cdn_addr}/presigned/blob?sig=xyz");
        let reg_task = tokio::spawn(async move {
            while let Ok((stream, _)) = reg_listener.accept().await {
                let acceptor = reg_acceptor.clone();
                let manifest = manifest.clone();
                let cdn_blob_url = cdn_blob_url.clone();
                tokio::spawn(async move {
                    if let Ok(ssl) = openssl::ssl::Ssl::new(acceptor.context())
                        && let Ok(tls) = crate::proxy::hyper::tls::accept_ssl(
                            ssl,
                            stream,
                            Duration::from_secs(5),
                        )
                        .await
                    {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(
                                TokioIo::new(tls),
                                service_fn(move |req: Request<hyper::body::Incoming>| {
                                    let manifest = manifest.clone();
                                    let cdn_blob_url = cdn_blob_url.clone();
                                    async move {
                                        assert_eq!(
                                            req.headers()
                                                .get(http::header::AUTHORIZATION)
                                                .and_then(|v| v.to_str().ok()),
                                            Some("Bearer reg-secret")
                                        );
                                        let resp = if req.uri().path().contains("/manifests/") {
                                            Response::builder()
                                                .status(200)
                                                .header(
                                                    "content-type",
                                                    "application/vnd.oci.image.manifest.v1+json",
                                                )
                                                .body(http_body_util::Full::new(
                                                    bytes::Bytes::from(manifest),
                                                ))
                                                .unwrap()
                                        } else {
                                            Response::builder()
                                                .status(307)
                                                .header("location", cdn_blob_url)
                                                .body(
                                                    http_body_util::Full::new(bytes::Bytes::new()),
                                                )
                                                .unwrap()
                                        };
                                        Ok::<_, std::convert::Infallible>(resp)
                                    }
                                }),
                            )
                            .await;
                    }
                });
            }
        });

        let store = ArtifactStore::new();
        let policy = ArtifactPolicy {
            allowed_hosts: vec![reg_addr.to_string(), cdn_addr.to_string()],
            ca_cert_path: Some(ca_path),
            ..ArtifactPolicy::default()
        };
        let url = format!("oci://{reg_addr}/org/router@sha256:{hex}");
        let parsed = policy.validate_url(&url)?;
        let req = ArtifactRequest {
            namespace: "app".into(),
            url,
            sha256: sha,
            sha256_hex: hex,
            max_bytes: MAX_ARTIFACT_BYTES,
            pull_auth: Some(PullAuth::Bearer("reg-secret".into())),
            public_key_pem: None,
            inline_signature_b64: None,
        };
        let (downloaded, sig) = store.fetch_and_verify(&parsed, &req, &policy).await?;
        reg_task.abort();
        cdn_task.abort();
        assert_eq!(downloaded, wasm);
        assert!(sig.is_none());
        Ok(())
    }

    #[test]
    fn oci_auth_realm_validation_and_presigned_companion_sig_url() {
        let ghcr_policy = ArtifactPolicy {
            allowed_registries: vec!["oci://ghcr.io/myorg/".into()],
            ..ArtifactPolicy::default()
        };
        let ghcr_reg = Url::parse("https://ghcr.io/v2/myorg/router/manifests/sha256:00").unwrap();
        // Same-origin token realm must succeed even though policy only has `oci://ghcr.io/myorg/`.
        assert!(
            validate_oci_auth_realm_with(&ghcr_reg, "https://ghcr.io/token", &ghcr_policy, &[])
                .is_ok()
        );
        // Untrusted third-party & metadata realms must be rejected.
        assert!(
            validate_oci_auth_realm_with(
                &ghcr_reg,
                "https://evil.example/token",
                &ghcr_policy,
                &[]
            )
            .is_err()
        );
        assert!(
            validate_oci_auth_realm_with(
                &ghcr_reg,
                "https://169.254.169.254/latest/meta-data",
                &ghcr_policy,
                &[]
            )
            .is_err()
        );

        // Built-in Docker Hub cross-host token realm works under `oci://registry-1.docker.io/org/`.
        let dh_policy = ArtifactPolicy {
            allowed_registries: vec!["oci://registry-1.docker.io/library/".into()],
            ..ArtifactPolicy::default()
        };
        let dh_reg =
            Url::parse("https://registry-1.docker.io/v2/library/mod/manifests/sha256:00").unwrap();
        assert!(
            validate_oci_auth_realm_with(&dh_reg, "https://auth.docker.io/token", &dh_policy, &[])
                .is_ok()
        );

        // Enterprise cross-host OAuth realm allowed & trusted for credentials when configured.
        let extra = vec!["auth.corp.internal".to_owned()];
        let corp_realm = Url::parse("https://auth.corp.internal/oauth/token").unwrap();
        assert!(
            validate_oci_auth_realm_with(&ghcr_reg, corp_realm.as_str(), &ghcr_policy, &extra)
                .is_ok()
        );
        assert!(realm_trusted_for_auth_with(&ghcr_reg, &corp_realm, &extra));

        // Companion `.sig` must be inserted on the URL path BEFORE presigned query params.
        let presigned = Url::parse(
            "https://bucket.s3.amazonaws.com/plugins/router.wasm?X-Amz-Signature=abc&X-Amz-Expires=300",
        )
        .unwrap();
        assert_eq!(
            companion_sig_url(&presigned),
            "https://bucket.s3.amazonaws.com/plugins/router.wasm.sig?X-Amz-Signature=abc&X-Amz-Expires=300"
        );
        let plain = Url::parse("https://cdn.example.com/plugins/router.wasm").unwrap();
        assert_eq!(
            companion_sig_url(&plain),
            "https://cdn.example.com/plugins/router.wasm.sig"
        );
    }

    #[tokio::test]
    async fn oci_bearer_exchange_under_oci_prefix_and_https_redirect_following() -> Result<()> {
        use hyper::{Request, Response, service::service_fn};
        use hyper_util::rt::TokioIo;
        use openssl::ssl::{SslAcceptor, SslMethod};
        use tokio::net::TcpListener;

        let (cert, key, _) =
            crate::certificates::test_self_signed("127.0.0.1", &[], &["127.0.0.1"], 1);
        let dir = tempfile::tempdir()?;
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, cert.to_pem()?)?;

        let make_acceptor = || -> Result<SslAcceptor> {
            let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
            b.set_certificate(&cert)?;
            b.set_private_key(&key)?;
            Ok(b.build())
        };

        let wasm = crate::script::compile("function on_request() return route.pass() end")?;
        let (sha, hex) = parse_sha256_hex(&format!("{:x}", Sha256::digest(&wasm)))?;

        // 1. OCI server returning 401 Bearer realm="https://<reg_addr>/token" under `oci://<reg_addr>/org/`.
        let reg_listener = TcpListener::bind("127.0.0.1:0").await?;
        let reg_addr = reg_listener.local_addr()?;
        let reg_acceptor = make_acceptor()?;
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "layers": [{
                "mediaType": "application/vnd.module.wasm.content.layer.v1+wasm",
                "digest": format!("sha256:{hex}"),
                "size": wasm.len()
            }]
        })
        .to_string();
        let reg_wasm = wasm.clone();
        let reg_task = tokio::spawn(async move {
            while let Ok((stream, _)) = reg_listener.accept().await {
                let acceptor = reg_acceptor.clone();
                let manifest = manifest.clone();
                let body = reg_wasm.clone();
                tokio::spawn(async move {
                    if let Ok(ssl) = openssl::ssl::Ssl::new(acceptor.context())
                        && let Ok(tls) = crate::proxy::hyper::tls::accept_ssl(
                            ssl,
                            stream,
                            Duration::from_secs(5),
                        )
                        .await
                    {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(
                                TokioIo::new(tls),
                                service_fn(move |req: Request<hyper::body::Incoming>| {
                                    let manifest = manifest.clone();
                                    let body = body.clone();
                                    async move {
                                        let path = req.uri().path();
                                        let auth = req
                                            .headers()
                                            .get(http::header::AUTHORIZATION)
                                            .and_then(|v| v.to_str().ok());
                                        let resp = if path == "/token" {
                                            Response::builder()
                                                .status(200)
                                                .body(http_body_util::Full::new(
                                                    bytes::Bytes::from(r#"{"token":"exchanged-tok"}"#),
                                                ))
                                                .unwrap()
                                        } else if path.contains("/manifests/") {
                                            if auth != Some("Bearer exchanged-tok") {
                                                Response::builder()
                                                    .status(401)
                                                    .header(
                                                        "www-authenticate",
                                                        format!(
                                                            "Bearer realm=\"https://{reg_addr}/token\",service=\"reg\",scope=\"repository:org/router:pull\""
                                                        ),
                                                    )
                                                    .body(http_body_util::Full::new(
                                                        bytes::Bytes::new(),
                                                    ))
                                                    .unwrap()
                                            } else {
                                                Response::builder()
                                                    .status(200)
                                                    .body(http_body_util::Full::new(
                                                        bytes::Bytes::from(manifest),
                                                    ))
                                                    .unwrap()
                                            }
                                        } else {
                                            Response::builder()
                                                .status(200)
                                                .body(http_body_util::Full::new(
                                                    bytes::Bytes::from(body),
                                                ))
                                                .unwrap()
                                        };
                                        Ok::<_, std::convert::Infallible>(resp)
                                    }
                                }),
                            )
                            .await;
                    }
                });
            }
        });

        let store = ArtifactStore::new();
        let oci_policy = ArtifactPolicy {
            allowed_registries: vec![format!("oci://{reg_addr}/org/")],
            ca_cert_path: Some(ca_path.clone()),
            ..ArtifactPolicy::default()
        };
        let oci_url = format!("oci://{reg_addr}/org/router@sha256:{hex}");
        let parsed_oci = oci_policy.validate_url(&oci_url)?;
        let oci_req = ArtifactRequest {
            namespace: "app".into(),
            url: oci_url,
            sha256: sha,
            sha256_hex: hex.clone(),
            max_bytes: MAX_ARTIFACT_BYTES,
            pull_auth: None,
            public_key_pem: None,
            inline_signature_b64: None,
        };
        let (oci_bytes, _) = store
            .fetch_and_verify(&parsed_oci, &oci_req, &oci_policy)
            .await?;
        reg_task.abort();
        assert_eq!(oci_bytes, wasm);

        // 2. HTTPS 302 redirect across origins must succeed and strip Authorization header.
        let cdn_listener = TcpListener::bind("127.0.0.1:0").await?;
        let cdn_addr = cdn_listener.local_addr()?;
        let cdn_acceptor = make_acceptor()?;
        let cdn_wasm = wasm.clone();
        let cdn_task = tokio::spawn(async move {
            while let Ok((stream, _)) = cdn_listener.accept().await {
                let acceptor = cdn_acceptor.clone();
                let body = cdn_wasm.clone();
                tokio::spawn(async move {
                    if let Ok(ssl) = openssl::ssl::Ssl::new(acceptor.context())
                        && let Ok(tls) = crate::proxy::hyper::tls::accept_ssl(
                            ssl,
                            stream,
                            Duration::from_secs(5),
                        )
                        .await
                    {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(
                                TokioIo::new(tls),
                                service_fn(move |req: Request<hyper::body::Incoming>| {
                                    let body = body.clone();
                                    async move {
                                        assert!(
                                            req.headers()
                                                .get(http::header::AUTHORIZATION)
                                                .is_none(),
                                            "HTTPS redirect leaked Authorization across origins"
                                        );
                                        Ok::<_, std::convert::Infallible>(
                                            Response::builder()
                                                .status(200)
                                                .body(http_body_util::Full::new(
                                                    bytes::Bytes::from(body),
                                                ))
                                                .unwrap(),
                                        )
                                    }
                                }),
                            )
                            .await;
                    }
                });
            }
        });

        let rel_listener = TcpListener::bind("127.0.0.1:0").await?;
        let rel_addr = rel_listener.local_addr()?;
        let rel_acceptor = make_acceptor()?;
        let target_url = format!("https://{cdn_addr}/objects/router.wasm");
        let rel_task = tokio::spawn(async move {
            while let Ok((stream, _)) = rel_listener.accept().await {
                let acceptor = rel_acceptor.clone();
                let target_url = target_url.clone();
                tokio::spawn(async move {
                    if let Ok(ssl) = openssl::ssl::Ssl::new(acceptor.context())
                        && let Ok(tls) = crate::proxy::hyper::tls::accept_ssl(
                            ssl,
                            stream,
                            Duration::from_secs(5),
                        )
                        .await
                    {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(
                                TokioIo::new(tls),
                                service_fn(move |_req: Request<hyper::body::Incoming>| {
                                    let target_url = target_url.clone();
                                    async move {
                                        Ok::<_, std::convert::Infallible>(
                                            Response::builder()
                                                .status(302)
                                                .header("location", target_url)
                                                .body(
                                                    http_body_util::Full::new(bytes::Bytes::new()),
                                                )
                                                .unwrap(),
                                        )
                                    }
                                }),
                            )
                            .await;
                    }
                });
            }
        });

        let https_policy = ArtifactPolicy {
            allowed_hosts: vec![rel_addr.to_string(), cdn_addr.to_string()],
            ca_cert_path: Some(ca_path),
            ..ArtifactPolicy::default()
        };
        let https_url = format!("https://{rel_addr}/releases/download/v1/router.wasm");
        let parsed_https = https_policy.validate_url(&https_url)?;
        let https_req = ArtifactRequest {
            namespace: "app".into(),
            url: https_url,
            sha256: sha,
            sha256_hex: hex,
            max_bytes: MAX_ARTIFACT_BYTES,
            pull_auth: Some(PullAuth::Bearer("origin-secret".into())),
            public_key_pem: None,
            inline_signature_b64: None,
        };
        let (https_bytes, _) = store
            .fetch_and_verify(&parsed_https, &https_req, &https_policy)
            .await?;
        rel_task.abort();
        cdn_task.abort();
        assert_eq!(https_bytes, wasm);
        Ok(())
    }
}
