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
const FETCH_TIMEOUT: Duration = Duration::from_secs(15);
const FAILURE_RETRY_BACKOFF: Duration = Duration::from_secs(5);
const MAX_GLOBAL_INFLIGHT: usize = 16;
const MAX_NAMESPACE_INFLIGHT: usize = 2;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactPolicy {
    pub allowed_registries: Vec<String>,
    pub allowed_hosts: Vec<String>,
    pub cache_dir: Option<PathBuf>,
}

impl ArtifactPolicy {
    pub fn allow_all_for_tests(cache_dir: Option<PathBuf>, allowed_hosts: Vec<String>) -> Self {
        Self {
            allowed_registries: Vec::new(),
            allowed_hosts,
            cache_dir,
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
        let host_port = match parsed.url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.clone(),
        };
        let host_ok = self.allowed_hosts.iter().any(|allowed| {
            let allowed = allowed.trim().to_ascii_lowercase();
            if let Some(suffix) = allowed.strip_prefix("*.") {
                host == suffix || host.ends_with(&format!(".{suffix}"))
            } else {
                host == allowed || host_port == allowed
            }
        });
        let registry_ok = self.allowed_registries.iter().any(|prefix| {
            let prefix = prefix.trim();
            !prefix.is_empty()
                && (raw == prefix
                    || raw.starts_with(prefix)
                        && (prefix.ends_with('/')
                            || raw.as_bytes().get(prefix.len()) == Some(&b'/')))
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

enum Entry {
    Pending,
    Ready {
        bytes: Arc<[u8]>,
        signature: Option<Vec<u8>>,
    },
    Failed {
        at: Instant,
        message: String,
    },
}

#[derive(Default)]
struct State {
    entries: HashMap<[u8; 32], Entry>,
    inflight_total: usize,
    inflight_ns: HashMap<String, usize>,
}

pub struct ArtifactStore {
    state: Mutex<State>,
    client: reqwest::Client,
}

impl Default for ArtifactStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ArtifactStore {
    pub fn new() -> Self {
        crate::tls_policy::init_crypto_provider();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(FETCH_TIMEOUT)
            .no_proxy()
            .build()
            .unwrap_or_default();
        Self {
            state: Mutex::new(State::default()),
            client,
        }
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
        if let Some(dir) = policy.cache_dir.as_deref()
            && let Some((bytes, disk_sig)) = read_disk_cache(dir, &req.sha256, &req.sha256_hex)?
        {
            ensure!(
                bytes.len() <= req.max_bytes,
                "artifact exceeds namespace max_wasm_bytes quota"
            );
            let verified = verify_optional_signature(
                &bytes,
                req.public_key_pem.as_deref(),
                req.inline_signature_b64.as_deref(),
                disk_sig.as_deref(),
            );
            if verified.is_ok() {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                state.entries.insert(
                    req.sha256,
                    Entry::Ready {
                        bytes: bytes.clone(),
                        signature: disk_sig,
                    },
                );
                return Ok(bytes);
            }
            if req.public_key_pem.is_some()
                && (req.inline_signature_b64.is_some() || disk_sig.is_some())
            {
                return Err(verified.unwrap_err());
            }
        }

        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match state.entries.get(&req.sha256) {
            Some(Entry::Ready { bytes, signature }) => {
                ensure!(
                    bytes.len() <= req.max_bytes,
                    "artifact exceeds namespace max_wasm_bytes quota"
                );
                if verify_optional_signature(
                    bytes,
                    req.public_key_pem.as_deref(),
                    req.inline_signature_b64.as_deref(),
                    signature.as_deref(),
                )
                .is_ok()
                {
                    return Ok(bytes.clone());
                }
                if req.public_key_pem.is_some()
                    && (req.inline_signature_b64.is_some() || signature.is_some())
                {
                    verify_optional_signature(
                        bytes,
                        req.public_key_pem.as_deref(),
                        req.inline_signature_b64.as_deref(),
                        signature.as_deref(),
                    )?;
                }
                // Missing companion signature for a cached artifact; re-fetch with signature.
            }
            Some(Entry::Pending) => {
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
        state.entries.insert(req.sha256, Entry::Pending);
        drop(state);

        let store = self.clone();
        let cache_dir = policy.cache_dir.clone();
        let compiler = compiler.cloned();
        let policy = policy.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                store
                    .run_fetch(parsed, req, cache_dir, policy, compiler)
                    .await;
            });
        } else {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.entries.remove(&req.sha256);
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

    async fn run_fetch(
        self: Arc<Self>,
        parsed: ParsedArtifactUrl,
        req: ArtifactRequest,
        cache_dir: Option<PathBuf>,
        policy: ArtifactPolicy,
        compiler: Option<Arc<Compiler>>,
    ) {
        let outcome = self
            .fetch_and_verify(&parsed, &req, &policy)
            .await
            .and_then(|(bytes, sig)| {
                if let Some(dir) = cache_dir.as_deref() {
                    write_disk_cache(dir, &req.sha256_hex, &bytes, sig.as_deref())?;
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
            match outcome {
                Ok((bytes, signature)) => {
                    state.entries.insert(
                        req.sha256,
                        Entry::Ready {
                            bytes: Arc::from(bytes),
                            signature,
                        },
                    );
                }
                Err(err) => {
                    state.entries.insert(
                        req.sha256,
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
        let (bytes, header_sig) = match parsed.scheme {
            ArtifactScheme::Https => {
                self.download_https(parsed.url.as_str(), req.pull_auth.as_ref(), req.max_bytes)
                    .await?
            }
            ArtifactScheme::Oci => {
                self.download_oci(parsed, req.pull_auth.as_ref(), req.max_bytes, policy)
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
            let sig_url = format!("{}.sig", parsed.raw);
            if policy.validate_url(&sig_url).is_ok() {
                self.download_signature(&sig_url, req.pull_auth.as_ref())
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
        Ok((bytes, sig))
    }

    async fn download_https(
        &self,
        url: &str,
        auth: Option<&PullAuth>,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        let mut rb = self.client.get(url);
        rb = apply_auth(rb, auth);
        let resp = rb.send().await.context("HTTPS artifact fetch failed")?;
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

    async fn download_signature(&self, url: &str, auth: Option<&PullAuth>) -> Result<Vec<u8>> {
        let mut rb = self.client.get(url);
        rb = apply_auth(rb, auth);
        let resp = rb.send().await?;
        ensure!(resp.status().is_success(), "signature fetch failed");
        let raw = read_bounded_body(resp, MAX_SIGNATURE_BYTES).await?;
        if let Ok(text) = std::str::from_utf8(&raw)
            && let Ok(decoded) = decode_base64(text)
        {
            return Ok(decoded);
        }
        Ok(raw)
    }

    async fn download_oci(
        &self,
        parsed: &ParsedArtifactUrl,
        auth: Option<&PullAuth>,
        max_bytes: usize,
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
        let (repo, reference) = if let Some((repo, digest)) = path.split_once("@sha256:") {
            (repo, format!("sha256:{digest}"))
        } else if let Some((repo, tag)) = path.split_once(':') {
            (repo, tag.to_owned())
        } else {
            bail!("oci:// reference must specify @sha256:<digest>");
        };
        ensure!(
            !repo.is_empty() && reference.starts_with("sha256:"),
            "oci:// reference must pin an immutable @sha256:<digest>"
        );
        let manifest_url = format!("https://{authority}/v2/{repo}/manifests/{reference}");
        let mut token = auth.cloned();
        let resp = self
            .oci_get(&manifest_url, token.as_ref(), Some("application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.v2+json"))
            .await?;
        let resp = if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
            let hdr = resp
                .headers()
                .get(reqwest::header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            if let Some(bearer) = self
                .exchange_oci_bearer(hdr.as_deref(), auth, policy)
                .await?
            {
                token = Some(PullAuth::Bearer(bearer));
                self.oci_get(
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
        let blob_digest = layer["digest"]
            .as_str()
            .filter(|d| d.starts_with("sha256:"))
            .context("OCI layer missing sha256 digest")?;
        let blob_url = format!("https://{authority}/v2/{repo}/blobs/{blob_digest}");
        let blob_resp = self.oci_get(&blob_url, token.as_ref(), None).await?;
        ensure!(
            blob_resp.status().is_success(),
            "OCI blob fetch failed with HTTP {}",
            blob_resp.status()
        );
        let bytes = read_bounded_body(blob_resp, max_bytes).await?;
        Ok((bytes, None))
    }

    async fn oci_get(
        &self,
        url: &str,
        auth: Option<&PullAuth>,
        accept: Option<&str>,
    ) -> Result<reqwest::Response> {
        let mut rb = self.client.get(url);
        if let Some(accept) = accept {
            rb = rb.header(reqwest::header::ACCEPT, accept);
        }
        rb = apply_auth(rb, auth);
        Ok(rb.send().await?)
    }

    async fn exchange_oci_bearer(
        &self,
        www_auth: Option<&str>,
        auth: Option<&PullAuth>,
        policy: &ArtifactPolicy,
    ) -> Result<Option<String>> {
        let Some(www_auth) = www_auth else {
            return Ok(None);
        };
        let rest = www_auth
            .strip_prefix("Bearer ")
            .or_else(|| www_auth.strip_prefix("bearer "))
            .unwrap_or("");
        if rest.is_empty() {
            return Ok(None);
        }
        let mut realm = None;
        let mut service = None;
        let mut scope = None;
        for part in rest.split(',') {
            let Some((k, v)) = part.trim().split_once('=') else {
                continue;
            };
            let v = v.trim().trim_matches('"');
            match k.trim() {
                "realm" => realm = Some(v),
                "service" => service = Some(v),
                "scope" => scope = Some(v),
                _ => {}
            }
        }
        let Some(realm) = realm else {
            return Ok(None);
        };
        policy.validate_url(realm)?;
        let mut url = Url::parse(realm)?;
        {
            let mut pairs = url.query_pairs_mut();
            if let Some(s) = service {
                pairs.append_pair("service", s);
            }
            if let Some(s) = scope {
                pairs.append_pair("scope", s);
            }
        }
        let mut rb = self.client.get(url);
        rb = apply_auth(rb, auth);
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

fn cache_paths(cache_dir: &Path, sha256_hex: &str) -> (PathBuf, PathBuf) {
    let dir = cache_dir.join("plugins");
    let wasm = dir.join(format!("{sha256_hex}.wasm"));
    let sig = dir.join(format!("{sha256_hex}.wasm.sig"));
    (wasm, sig)
}

type DiskArtifact = (Arc<[u8]>, Option<Vec<u8>>);

fn read_disk_cache(
    cache_dir: &Path,
    sha256: &[u8; 32],
    sha256_hex: &str,
) -> Result<Option<DiskArtifact>> {
    let (wasm_path, sig_path) = cache_paths(cache_dir, sha256_hex);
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

fn write_disk_cache(
    cache_dir: &Path,
    sha256_hex: &str,
    bytes: &[u8],
    sig: Option<&[u8]>,
) -> Result<()> {
    let (wasm_path, sig_path) = cache_paths(cache_dir, sha256_hex);
    let parent = wasm_path.parent().context("plugin cache dir missing")?;
    std::fs::create_dir_all(parent)?;
    write_atomic_readonly(parent, &wasm_path, bytes)?;
    if let Some(sig) = sig {
        write_atomic_readonly(parent, &sig_path, sig)?;
    }
    Ok(())
}

fn write_atomic_readonly(parent: &Path, target: &Path, data: &[u8]) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(data)?;
    tmp.flush()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o444))?;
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
            cache_dir: None,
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
        write_disk_cache(dir.path(), &hex, &wasm, Some(&sig))?;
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
        write_disk_cache(dir.path(), &hex, &wasm, None)?;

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
}
