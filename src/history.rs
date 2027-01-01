use crate::{
    config::bundle::{Bundle, SecretMode},
    model::RuntimeSnapshot,
    script::Compiler,
};
use anyhow::{Context, Result, bail, ensure};
use openssl::symm::{Cipher, decrypt_aead, encrypt_aead};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    sync::Arc,
};

pub const ENCRYPTED_HISTORY_FORMAT: &str = "rgnix-history-enc-v1";
pub const HISTORY_JOURNAL_AAD_PURPOSE: &str = "rgnix-history-journal-v1";

/// Stable encryption context supplied to [`HistoryCipher::encrypt_with_context`] and
/// [`HistoryCipher::decrypt_with_context`] so KMS/HSM implementations can bind AAD to the
/// history directory and purpose without breaking config-path migration.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct HistoryContext<'a> {
    pub directory: &'a Path,
    pub purpose: &'static str,
}

impl<'a> HistoryContext<'a> {
    pub fn new(directory: &'a Path) -> Self {
        Self {
            directory,
            purpose: HISTORY_JOURNAL_AAD_PURPOSE,
        }
    }
}

/// Plug-in cipher for encrypting and decrypting standalone `history.json` journals.
///
/// The built-in implementation is [`HistoryKeyRing`] (`rgnix-history-enc-v1`).
/// External callers (e.g., KMS/Vault/HSM envelope ciphers) can attach a custom
/// cipher via [`HistoryOptions::cipher`] or [`crate::ext::RuntimeExtensions::with_history_cipher`].
pub trait HistoryCipher: Send + Sync {
    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>>;
    fn decrypt(&self, encoded: &[u8]) -> Result<Vec<u8>>;

    /// Context-aware encryption hook allowing AAD binding to [`HistoryContext`].
    /// Defaults to [`HistoryCipher::encrypt`].
    fn encrypt_with_context(&self, plaintext: &[u8], _ctx: &HistoryContext<'_>) -> Result<Vec<u8>> {
        self.encrypt(plaintext)
    }

    /// Context-aware decryption hook allowing AAD verification against [`HistoryContext`].
    /// Defaults to [`HistoryCipher::decrypt`].
    fn decrypt_with_context(&self, encoded: &[u8], _ctx: &HistoryContext<'_>) -> Result<Vec<u8>> {
        self.decrypt(encoded)
    }

    fn is_encrypted(&self, encoded: &[u8]) -> bool {
        looks_like_encrypted_envelope(encoded)
    }
}

fn looks_like_encrypted_envelope(encoded: &[u8]) -> bool {
    if serde_json::from_slice::<EncryptedEnvelope>(encoded).is_ok() {
        return true;
    }
    serde_json::from_slice::<serde_json::Value>(encoded)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .is_some_and(|obj| {
            obj.get("format")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|f| f.contains("-history-"))
                && obj.get("ciphertext").is_some()
        })
}

fn looks_like_plaintext_journal(encoded: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(encoded)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .is_some_and(|obj| {
            obj.get("source").is_some_and(serde_json::Value::is_string)
                && obj
                    .get("revisions")
                    .is_some_and(serde_json::Value::is_array)
        })
}

#[derive(Clone, Default)]
pub struct HistoryOptions {
    pub migrate_from: Option<PathBuf>,
    pub secret_mode: SecretMode,
    pub key_file: Option<PathBuf>,
    pub max_secret_revisions: Option<usize>,
    pub cipher: Option<Arc<dyn HistoryCipher>>,
}

#[derive(Clone)]
pub struct HistoryKeyRing {
    active_key_id: String,
    keys: BTreeMap<String, [u8; 32]>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyRingJson {
    active_key_id: String,
    keys: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedEnvelope {
    pub format: String,
    pub key_id: String,
    pub nonce: String,
    pub ciphertext: String,
    pub tag: String,
}

fn decode_key_material(raw: &str) -> Result<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)?;
        }
        return Ok(out);
    }
    let decoded = openssl::base64::decode_block(trimmed).context("invalid base64 history key")?;
    ensure!(
        decoded.len() == 32,
        "history encryption key must decode to exactly 32 bytes (got {})",
        decoded.len()
    );
    Ok(decoded.try_into().unwrap())
}

impl HistoryKeyRing {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = crate::controls::read_bounded(path, 64 * 1024)?;
        if bytes.len() == 32 {
            let mut keys = BTreeMap::new();
            keys.insert("default".into(), bytes.try_into().unwrap());
            return Ok(Self {
                active_key_id: "default".into(),
                keys,
            });
        }
        let text = std::str::from_utf8(&bytes)
            .context("history key file must be 32 raw bytes, hex/base64, or UTF-8 JSON keyring")?;
        if text.trim_start().starts_with('{') {
            let parsed: KeyRingJson = serde_json::from_str(text)?;
            ensure!(
                !parsed.keys.is_empty() && parsed.keys.len() <= 32,
                "history keyring must contain 1..=32 keys"
            );
            let mut keys = BTreeMap::new();
            for (id, raw) in parsed.keys {
                ensure!(
                    !id.is_empty() && id.len() <= 64 && !id.chars().any(char::is_control),
                    "invalid history key_id {id:?}"
                );
                keys.insert(id, decode_key_material(&raw)?);
            }
            ensure!(
                keys.contains_key(&parsed.active_key_id),
                "history keyring active_key_id {:?} not found in keys",
                parsed.active_key_id
            );
            return Ok(Self {
                active_key_id: parsed.active_key_id,
                keys,
            });
        }
        let mut keys = BTreeMap::new();
        keys.insert("default".into(), decode_key_material(text)?);
        Ok(Self {
            active_key_id: "default".into(),
            keys,
        })
    }

    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let key = self
            .keys
            .get(&self.active_key_id)
            .context("active history encryption key missing")?;
        let nonce: [u8; 12] = rand::random();
        let mut tag = [0u8; 16];
        let ciphertext = encrypt_aead(
            Cipher::aes_256_gcm(),
            key,
            Some(&nonce),
            self.active_key_id.as_bytes(),
            plaintext,
            &mut tag,
        )
        .context("encrypt history journal")?;
        let env = EncryptedEnvelope {
            format: ENCRYPTED_HISTORY_FORMAT.into(),
            key_id: self.active_key_id.clone(),
            nonce: openssl::base64::encode_block(&nonce),
            ciphertext: openssl::base64::encode_block(&ciphertext),
            tag: openssl::base64::encode_block(&tag),
        };
        Ok(serde_json::to_vec(&env)?)
    }

    fn decrypt(&self, env: &EncryptedEnvelope) -> Result<Vec<u8>> {
        ensure!(
            env.format == ENCRYPTED_HISTORY_FORMAT,
            "unsupported encrypted history format {:?}",
            env.format
        );
        let key = self.keys.get(&env.key_id).with_context(|| {
            format!(
                "history encryption key_id {:?} not found in --history-key-file",
                env.key_id
            )
        })?;
        let nonce = openssl::base64::decode_block(&env.nonce).context("invalid envelope nonce")?;
        let ciphertext = openssl::base64::decode_block(&env.ciphertext)
            .context("invalid envelope ciphertext")?;
        let tag = openssl::base64::decode_block(&env.tag).context("invalid envelope tag")?;
        ensure!(
            nonce.len() == 12 && tag.len() == 16,
            "malformed AES-GCM nonce/tag"
        );
        decrypt_aead(
            Cipher::aes_256_gcm(),
            key,
            Some(&nonce),
            env.key_id.as_bytes(),
            &ciphertext,
            &tag,
        )
        .context("decrypt history journal (wrong key or tampered journal)")
    }
}

impl HistoryCipher for HistoryKeyRing {
    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        HistoryKeyRing::encrypt(self, plaintext)
    }

    fn decrypt(&self, encoded: &[u8]) -> Result<Vec<u8>> {
        let env: EncryptedEnvelope = serde_json::from_slice(encoded)
            .context("parse encrypted history envelope (rgnix-history-enc-v1)")?;
        HistoryKeyRing::decrypt(self, &env)
    }

    fn is_encrypted(&self, encoded: &[u8]) -> bool {
        serde_json::from_slice::<EncryptedEnvelope>(encoded).is_ok()
    }
}

fn resolve_cipher(options: &HistoryOptions) -> Result<Option<Arc<dyn HistoryCipher>>> {
    if let Some(cipher) = &options.cipher {
        return Ok(Some(cipher.clone()));
    }
    Ok(options
        .key_file
        .as_deref()
        .map(HistoryKeyRing::load)
        .transpose()?
        .map(|kr| Arc::new(kr) as Arc<dyn HistoryCipher>))
}

#[derive(Clone, Serialize, Deserialize)]
struct Revision {
    version: u64,
    bundle: Arc<Bundle>,
}
#[derive(Default, Serialize, Deserialize)]
struct Journal {
    source: PathBuf,
    revisions: Vec<Revision>,
}
pub struct History {
    directory: PathBuf,
    journal: Journal,
    cipher: Option<Arc<dyn HistoryCipher>>,
    max_secret_revisions: Option<usize>,
    _lock: File,
}
pub(crate) fn max_revisions() -> usize {
    crate::runtime::env_parse_clamped("RGNIX_HISTORY_MAX_REVISIONS", 9usize, 2, 128)
}

fn max_history_bytes() -> usize {
    crate::runtime::env_parse_clamped(
        "RGNIX_HISTORY_MAX_BYTES",
        64 * 1024 * 1024usize,
        8 * 1024 * 1024,
        1024 * 1024 * 1024,
    )
}

fn lock_timeout_ms() -> u64 {
    crate::runtime::env_parse_clamped("RGNIX_HISTORY_LOCK_TIMEOUT_MS", 250u64, 25, 30_000)
}

fn read(directory: &Path, cipher: Option<&dyn HistoryCipher>) -> Result<Option<Journal>> {
    let path = directory.join("history.json");
    if !path.exists() {
        return Ok(None);
    }
    let read_cap = max_history_bytes().saturating_mul(3) / 2;
    let bytes = crate::controls::read_bounded(&path, read_cap.max(96 * 1024 * 1024))?;
    let ctx = HistoryContext::new(directory);
    let plaintext = if let Some(cipher) = cipher {
        if cipher.is_encrypted(&bytes) || looks_like_encrypted_envelope(&bytes) {
            cipher.decrypt_with_context(&bytes, &ctx)?
        } else if looks_like_plaintext_journal(&bytes) {
            bail!(
                "history.json is unencrypted plaintext; refusing to bypass --history-key-file / HistoryCipher AEAD verification"
            );
        } else {
            cipher.decrypt_with_context(&bytes, &ctx)?
        }
    } else if looks_like_encrypted_envelope(&bytes) {
        bail!(
            "history.json is encrypted; provide --history-key-file or a configured history cipher to open it"
        );
    } else if !looks_like_plaintext_journal(&bytes) {
        bail!(
            "history.json is not a readable plaintext journal (it may be encrypted with a custom HistoryCipher; provide --history-key-file or a configured history cipher)"
        );
    } else {
        bytes
    };
    let journal: Journal = serde_json::from_slice(&plaintext)?;
    let max_rev = max_revisions();
    ensure!(
        journal.revisions.len() <= max_rev,
        "invalid history length (exceeds {max_rev})"
    );
    Ok(Some(journal))
}
fn encode_journal(
    directory: &Path,
    journal: &Journal,
    cipher: Option<&dyn HistoryCipher>,
) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(journal)?;
    let ctx = HistoryContext::new(directory);
    match cipher {
        Some(c) => c.encrypt_with_context(&raw, &ctx),
        None => Ok(raw),
    }
}

/// Re-encrypts (or migrates plaintext/legacy-encrypted) `history.json` under exclusive `flock`
/// using `from` to read and `to` to re-encode atomically.
pub fn rewrap_journal(
    directory: &Path,
    from: Option<&dyn HistoryCipher>,
    to: Option<&dyn HistoryCipher>,
) -> Result<serde_json::Value> {
    ensure!(
        directory.join("history.json").exists(),
        "history directory does not contain history.json"
    );
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(directory.join("lock"))?;
    acquire_lock(&lock)?;
    let journal =
        read(directory, from)?.context("history directory does not contain history.json")?;
    let encoded = encode_journal(directory, &journal, to)?;
    let max_bytes = max_history_bytes();
    ensure!(
        encoded.len() <= max_bytes,
        "rewrapped history journal exceeds {max_bytes} bytes"
    );
    crate::controls::write_atomic(&directory.join("history.json"), &encoded, Some(0o600), true)?;
    let versions: Vec<u64> = journal.revisions.iter().map(|r| r.version).collect();
    Ok(serde_json::json!({
        "kind": "history-rewrap",
        "history_dir": directory,
        "source": journal.source,
        "encrypted": to.is_some(),
        "revisions": versions.len(),
        "versions": versions,
    }))
}
fn canonical_or_parent(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Some(canon);
    }
    let parent = std::fs::canonicalize(path.parent()?).ok()?;
    Some(parent.join(path.file_name()?))
}
fn same_config_source(recorded: &Path, requested: &Path) -> bool {
    if recorded == requested {
        return true;
    }
    match (
        canonical_or_parent(recorded),
        canonical_or_parent(requested),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}
fn matches_source(recorded: &Path, requested: &Path, migrate_from: Option<&Path>) -> bool {
    same_config_source(recorded, requested)
        || migrate_from.is_some_and(|from| same_config_source(recorded, from))
}
fn mismatch_message(recorded: &Path, requested: &Path) -> String {
    format!(
        "history belongs to another configuration file (recorded {}, requested {}; migrate before switching the symlink with `rgnix migrate history --history-dir <dir> -c <config>`, or explicitly with `--from <previous>` / `--history-migrate-from <previous>`)",
        recorded.display(),
        requested.display()
    )
}
pub fn initial(
    source: &Path,
    directory: Option<&Path>,
    compiler: &Compiler,
) -> Result<RuntimeSnapshot> {
    initial_with_migration(source, directory, None, compiler)
}
pub fn initial_with_migration(
    source: &Path,
    directory: Option<&Path>,
    migrate_from: Option<&Path>,
    compiler: &Compiler,
) -> Result<RuntimeSnapshot> {
    initial_with_options(
        source,
        directory,
        &HistoryOptions {
            migrate_from: migrate_from.map(Path::to_path_buf),
            ..Default::default()
        },
        compiler,
    )
}
pub fn initial_with_options(
    source: &Path,
    directory: Option<&Path>,
    options: &HistoryOptions,
    compiler: &Compiler,
) -> Result<RuntimeSnapshot> {
    let cipher = resolve_cipher(options)?;
    if let Some(directory) = directory
        && let Some(journal) = read(directory, cipher.as_deref())?
    {
        ensure!(
            matches_source(&journal.source, source, options.migrate_from.as_deref()),
            "{}",
            mismatch_message(&journal.source, source)
        );
        if let Some(last) = journal.revisions.last() {
            let mut snapshot = last.bundle.compile(compiler, last.version)?;
            // A restart restores the committed revision. Watch for subsequent
            // edits, without immediately replacing it with uncommitted files.
            snapshot.defense_watch_baseline = snapshot.defense_file_digests();
            return Ok(snapshot);
        }
    }
    // Capture first so the compiled configuration and its durable assets agree.
    Bundle::load_with_secret_mode(source, compiler, 1, options.secret_mode)
}
pub(crate) fn acquire_lock(lock: &File) -> Result<()> {
    let fd = lock.as_raw_fd();
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(lock_timeout_ms());
    loop {
        if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() == std::io::ErrorKind::WouldBlock && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
            continue;
        }
        anyhow::bail!("history directory already in use");
    }
}

pub fn migrate(
    directory: &Path,
    source: &Path,
    previous: Option<&Path>,
) -> Result<serde_json::Value> {
    migrate_with_key(directory, source, previous, None)
}

pub fn migrate_with_key(
    directory: &Path,
    source: &Path,
    previous: Option<&Path>,
    key_file: Option<&Path>,
) -> Result<serde_json::Value> {
    let keyring = key_file.map(HistoryKeyRing::load).transpose()?;
    let cipher_ref = keyring.as_ref().map(|kr| kr as &dyn HistoryCipher);
    migrate_with_cipher(directory, source, previous, cipher_ref)
}

pub fn migrate_with_cipher(
    directory: &Path,
    source: &Path,
    previous: Option<&Path>,
    cipher: Option<&dyn HistoryCipher>,
) -> Result<serde_json::Value> {
    let logical = std::path::absolute(source)?;
    let previous = previous.map(std::path::absolute).transpose()?;
    std::fs::metadata(&logical)
        .with_context(|| format!("configuration file not found: {}", logical.display()))?;
    ensure!(
        directory.join("history.json").exists(),
        "history directory does not contain history.json"
    );
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(directory.join("lock"))?;
    acquire_lock(&lock)?;
    let mut journal =
        read(directory, cipher)?.context("history directory does not contain history.json")?;
    ensure!(
        matches_source(&journal.source, &logical, previous.as_deref()),
        "{}",
        mismatch_message(&journal.source, &logical)
    );
    let previous_source = journal.source.clone();
    let migrated = previous_source != logical;
    if migrated {
        journal.source = logical.clone();
        let encoded = encode_journal(directory, &journal, cipher)?;
        let max_bytes = max_history_bytes();
        ensure!(
            encoded.len() <= max_bytes,
            "migrated history journal exceeds {max_bytes} bytes"
        );
        crate::controls::write_atomic(
            &directory.join("history.json"),
            &encoded,
            Some(0o600),
            true,
        )?;
    }
    let versions: Vec<u64> = journal.revisions.iter().map(|r| r.version).collect();
    Ok(serde_json::json!({
        "kind": "history-migration",
        "compatible": true,
        "history_dir": directory,
        "previous_source": previous_source,
        "source": logical,
        "migrated": migrated,
        "encrypted": cipher.is_some(),
        "versions": versions,
    }))
}
fn verify_existing_dir_chmod(
    directory: &Path,
    chmod_result: std::io::Result<()>,
    mode: u32,
) -> Result<()> {
    match chmod_result {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            ensure!(
                mode & 0o007 == 0,
                "history directory {} must not be world-accessible (mode {:04o}): {err}",
                directory.display(),
                mode & 0o7777
            );
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

/// Purges inline TLS certificates, private keys, CAs, and local JWKS bytes from every retained
/// revision in a standalone `--history-dir` journal, converting them to live disk path references
/// while preserving configuration revision history for rollback.
pub fn purge_secrets(directory: &Path, key_file: Option<&Path>) -> Result<serde_json::Value> {
    let keyring = key_file.map(HistoryKeyRing::load).transpose()?;
    let cipher_ref = keyring.as_ref().map(|kr| kr as &dyn HistoryCipher);
    purge_secrets_with_cipher(directory, cipher_ref)
}

/// Like [`purge_secrets`], but accepts an arbitrary [`HistoryCipher`] (e.g., KMS/Vault envelope).
pub fn purge_secrets_with_cipher(
    directory: &Path,
    cipher: Option<&dyn HistoryCipher>,
) -> Result<serde_json::Value> {
    ensure!(
        directory.join("history.json").exists(),
        "history directory does not contain history.json"
    );
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(directory.join("lock"))?;
    acquire_lock(&lock)?;
    let mut journal =
        read(directory, cipher)?.context("history directory does not contain history.json")?;
    let mut purged_assets = 0usize;
    let mut affected_revisions = 0usize;
    for rev in &mut journal.revisions {
        let mut cloned = (*rev.bundle).clone();
        let n = cloned.purge_secret_assets();
        if n > 0 {
            purged_assets += n;
            affected_revisions += 1;
            rev.bundle = Arc::new(cloned);
        }
    }
    let encoded = encode_journal(directory, &journal, cipher)?;
    let max_bytes = max_history_bytes();
    ensure!(
        encoded.len() <= max_bytes,
        "purged history journal exceeds {max_bytes} bytes"
    );
    crate::controls::write_atomic(&directory.join("history.json"), &encoded, Some(0o600), true)?;
    Ok(serde_json::json!({
        "kind": "history-purge-secrets",
        "history_dir": directory,
        "encrypted": cipher.is_some(),
        "revisions_checked": journal.revisions.len(),
        "revisions_modified": affected_revisions,
        "purged_secret_assets": purged_assets,
    }))
}

impl History {
    pub fn open(directory: &Path, source: &Path) -> Result<Self> {
        Self::open_with_options(directory, source, &HistoryOptions::default())
    }
    pub fn open_with_migration(
        directory: &Path,
        source: &Path,
        migrate_from: Option<&Path>,
    ) -> Result<Self> {
        Self::open_with_options(
            directory,
            source,
            &HistoryOptions {
                migrate_from: migrate_from.map(Path::to_path_buf),
                ..Default::default()
            },
        )
    }
    pub fn open_with_options(
        directory: &Path,
        source: &Path,
        options: &HistoryOptions,
    ) -> Result<Self> {
        let cipher = resolve_cipher(options)?;
        let existed = directory.exists();
        std::fs::create_dir_all(directory)?;
        if !existed {
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))?;
        } else {
            let chmod_result =
                std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700));
            let mode = std::fs::metadata(directory)?.permissions().mode();
            verify_existing_dir_chmod(directory, chmod_result, mode)?;
        }
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(directory.join("lock"))?;
        acquire_lock(&lock)?;
        let existing = read(directory, cipher.as_deref())?;
        let had_existing = existing.is_some();
        let mut journal = existing.unwrap_or_else(|| Journal {
            source: source.into(),
            ..Default::default()
        });
        ensure!(
            matches_source(&journal.source, source, options.migrate_from.as_deref()),
            "{}",
            mismatch_message(&journal.source, source)
        );
        if had_existing && journal.source != source {
            // Migrate legacy canonicalized paths to the stable logical symlink path.
            journal.source = source.into();
            let encoded = encode_journal(directory, &journal, cipher.as_deref())?;
            crate::controls::write_atomic(
                &directory.join("history.json"),
                &encoded,
                Some(0o600),
                true,
            )?;
        }
        Ok(Self {
            directory: directory.into(),
            journal,
            cipher,
            max_secret_revisions: options.max_secret_revisions,
            _lock: lock,
        })
    }
    pub fn versions(&self) -> Vec<u64> {
        self.journal.revisions.iter().map(|r| r.version).collect()
    }
    pub fn restore(&self, compiler: &Compiler, version: u64) -> Result<RuntimeSnapshot> {
        self.journal
            .revisions
            .iter()
            .find(|r| r.version == version)
            .context("version is not retained")?
            .bundle
            .compile(compiler, version)
    }
    pub fn record(&mut self, snapshot: &RuntimeSnapshot) -> Result<()> {
        let bundle = snapshot
            .source_bundle
            .clone()
            .context("snapshot has no source bundle")?;
        let mut revisions = self.journal.revisions.clone();
        if let Some(last) = revisions.last() {
            if last.version == snapshot.version {
                return Ok(());
            }
            ensure!(
                snapshot.version > last.version,
                "refusing to record non-monotonic history revision {} behind {}",
                snapshot.version,
                last.version
            );
        }
        let max_bytes = max_history_bytes();
        let max_rev = max_revisions();
        let max_assets = max_bytes / 2;
        let max_config = max_bytes / 8;
        revisions.push(Revision {
            version: snapshot.version,
            bundle,
        });
        if let Some(keep_secrets) = self.max_secret_revisions {
            let cutoff = revisions.len().saturating_sub(keep_secrets);
            for rev in &mut revisions[..cutoff] {
                let mut cloned = (*rev.bundle).clone();
                if cloned.purge_secret_assets() > 0 {
                    rev.bundle = Arc::new(cloned);
                }
            }
        }
        while revisions.len() > 1
            && (revisions.len() > max_rev
                || revisions
                    .iter()
                    .map(|r| r.bundle.assets.values().map(Vec::len).sum::<usize>())
                    .sum::<usize>()
                    > max_assets
                || revisions
                    .iter()
                    .map(|r| r.bundle.config_bytes())
                    .sum::<usize>()
                    > max_config)
        {
            revisions.remove(0);
        }
        let mut journal = Journal {
            source: self.journal.source.clone(),
            revisions,
        };
        let mut encoded = encode_journal(&self.directory, &journal, self.cipher.as_deref())?;
        while encoded.len() > max_bytes && journal.revisions.len() > 1 {
            journal.revisions.remove(0);
            encoded = encode_journal(&self.directory, &journal, self.cipher.as_deref())?;
        }
        ensure!(
            encoded.len() <= max_bytes,
            "history journal exceeds {max_bytes} bytes"
        );
        crate::controls::write_atomic(
            &self.directory.join("history.json"),
            &encoded,
            Some(0o600),
            true,
        )?;
        self.journal = journal;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_return_conf(dir: &Path, name: &str, port: u16, body: &str) -> Result<PathBuf> {
        let path = dir.join(name);
        std::fs::write(
            &path,
            format!(
                "events {{}}\nhttp {{ server {{ listen 127.0.0.1:{port}; location / {{ return 200 {body}; }} }} }}\n"
            ),
        )?;
        Ok(path)
    }

    fn switch_symlink(target: &Path, link: &Path) -> Result<()> {
        let tmp = link.with_extension("next");
        std::os::unix::fs::symlink(target, &tmp)?;
        std::fs::rename(&tmp, link)?;
        Ok(())
    }

    fn seed_legacy_history(
        hist_dir: &Path,
        legacy_canon: &Path,
        compiler: &Compiler,
    ) -> Result<()> {
        let snap = initial(legacy_canon, Some(hist_dir), compiler)?;
        let mut h = History::open(hist_dir, legacy_canon)?;
        h.record(&snap)?;
        Ok(())
    }

    #[test]
    fn symlink_config_reload_and_restart_preserve_logical_source_path() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let hist_dir = dir.path().join("history");
        let v1 = write_return_conf(dir.path(), "v1.conf", 18080, "v1")?;
        let v2 = write_return_conf(dir.path(), "v2.conf", 18080, "v2")?;
        let link = dir.path().join("current.conf");
        std::os::unix::fs::symlink(&v1, &link)?;

        let logical = std::path::absolute(&link)?;
        assert_eq!(logical, link);

        let compiler = Compiler::new()?;
        let snap1 = initial(&logical, Some(&hist_dir), &compiler)?;
        let mut history = History::open(&hist_dir, &logical)?;
        history.record(&snap1)?;
        assert_eq!(history.versions(), vec![1]);
        assert!(matches!(
            &snap1.hosts[0].routes[0].action,
            crate::model::Action::Return { status: 200, text } if text == "v1"
        ));

        // Atomically switch symlink to v2 and reload through the logical path.
        switch_symlink(&v2, &link)?;

        let mut snap2 = Arc::new(Bundle::capture(&logical)?).compile(&compiler, 2)?;
        snap2.version = 2;
        assert!(matches!(
            &snap2.hosts[0].routes[0].action,
            crate::model::Action::Return { status: 200, text } if text == "v2"
        ));
        history.record(&snap2)?;
        assert_eq!(history.versions(), vec![1, 2]);
        drop(history);

        // Restarting with the same symlink path matches history.json and loads v2.
        let restarted = initial(&logical, Some(&hist_dir), &compiler)?;
        assert_eq!(restarted.version, 2);
        assert!(matches!(
            &restarted.hosts[0].routes[0].action,
            crate::model::Action::Return { status: 200, text } if text == "v2"
        ));
        let _reopened = History::open(&hist_dir, &logical)?;
        Ok(())
    }

    #[test]
    fn legacy_canonical_history_source_migrates_to_symlink_path_on_upgrade() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let hist_dir = dir.path().join("history");
        let v1 = write_return_conf(dir.path(), "v1.conf", 18084, "v1")?;
        let v2 = write_return_conf(dir.path(), "v2.conf", 18084, "v2")?;
        let other = write_return_conf(dir.path(), "other.conf", 18084, "other")?;
        let link = dir.path().join("active.conf");
        std::os::unix::fs::symlink(&v1, &link)?;

        let compiler = Compiler::new()?;
        // Simulate older binary writing canonicalized target path into history.json.
        seed_legacy_history(&hist_dir, &link.canonicalize()?, &compiler)?;

        // Upgrade to new binary using the original symlink argument: must accept & migrate.
        let logical = std::path::absolute(&link)?;
        let upgraded = initial(&logical, Some(&hist_dir), &compiler)?;
        assert_eq!(upgraded.version, 1);
        let migrated_history = History::open(&hist_dir, &logical)?;
        assert_eq!(migrated_history.journal.source, logical);
        drop(migrated_history);

        // Switching symlink to v2 and restarting must now match the migrated logical path.
        switch_symlink(&v2, &link)?;
        let restarted = initial(&logical, Some(&hist_dir), &compiler)?;
        assert_eq!(restarted.version, 1);
        let _reopened = History::open(&hist_dir, &logical)?;

        // A genuinely unrelated config file must still be rejected.
        let other_logical = std::path::absolute(&other)?;
        assert!(initial(&other_logical, Some(&hist_dir), &compiler).is_err());
        Ok(())
    }

    #[test]
    fn legacy_symlink_history_supports_pre_switch_and_explicit_post_switch_migration() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let v1 = write_return_conf(dir.path(), "v1.conf", 18085, "v1")?;
        let v2 = write_return_conf(dir.path(), "v2.conf", 18085, "v2")?;
        let other = write_return_conf(dir.path(), "other.conf", 18085, "other")?;
        let compiler = Compiler::new()?;

        // Case A: Offline pre-switch migration (`rgnix migrate history`) before switching active.conf.
        let hist_a = dir.path().join("hist_a");
        let link_a = dir.path().join("active_a.conf");
        std::os::unix::fs::symlink(&v1, &link_a)?;
        let legacy_canon = link_a.canonicalize()?;
        seed_legacy_history(&hist_a, &legacy_canon, &compiler)?;

        let report_a = migrate(&hist_a, &link_a, None)?;
        assert_eq!(report_a["migrated"], true);
        switch_symlink(&v2, &link_a)?;
        let logical_a = std::path::absolute(&link_a)?;
        assert_eq!(initial(&logical_a, Some(&hist_a), &compiler)?.version, 1);
        let _reopened_a = History::open(&hist_a, &logical_a)?;

        // Case B: Symlink already switched to v2 simultaneously with binary upgrade.
        let hist_b = dir.path().join("hist_b");
        let link_b = dir.path().join("active_b.conf");
        std::os::unix::fs::symlink(&v1, &link_b)?;
        seed_legacy_history(&hist_b, &legacy_canon, &compiler)?;
        switch_symlink(&v2, &link_b)?;
        let logical_b = std::path::absolute(&link_b)?;

        // Without verifiable migration, startup must still fail closed.
        let err = initial(&logical_b, Some(&hist_b), &compiler)
            .err()
            .expect("unmigrated switched symlink must fail");
        assert!(
            err.to_string()
                .contains("history belongs to another configuration file")
        );
        // Wrong `--from` must also be rejected.
        assert!(migrate(&hist_b, &link_b, Some(&other)).is_err());
        assert!(
            initial_with_migration(&logical_b, Some(&hist_b), Some(&other), &compiler).is_err()
        );

        // Verifiable startup migration with `--history-migrate-from v1.conf` succeeds & persists.
        let migrated_snap =
            initial_with_migration(&logical_b, Some(&hist_b), Some(&v1), &compiler)?;
        assert_eq!(migrated_snap.version, 1);
        let migrated_h = History::open_with_migration(&hist_b, &logical_b, Some(&v1))?;
        assert_eq!(migrated_h.journal.source, logical_b);
        drop(migrated_h);

        // Subsequent restarts with the original command (no --history-migrate-from) succeed.
        assert_eq!(initial(&logical_b, Some(&hist_b), &compiler)?.version, 1);
        let _reopened_b = History::open(&hist_b, &logical_b)?;

        // Case C: Offline post-switch migration with `--from v1.conf` even after v1.conf is removed.
        let hist_c = dir.path().join("hist_c");
        let link_c = dir.path().join("active_c.conf");
        std::os::unix::fs::symlink(&v1, &link_c)?;
        seed_legacy_history(&hist_c, &legacy_canon, &compiler)?;
        switch_symlink(&v2, &link_c)?;
        std::fs::remove_file(&v1)?;
        let report_c = migrate(&hist_c, &link_c, Some(&v1))?;
        assert_eq!(report_c["migrated"], true);
        let logical_c = std::path::absolute(&link_c)?;
        assert_eq!(initial(&logical_c, Some(&hist_c), &compiler)?.version, 1);
        Ok(())
    }

    #[test]
    fn record_retains_latest_revision_even_when_single_revision_exceeds_soft_budget() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let source = write_return_conf(dir.path(), "rgnix.conf", 18080, "ok")?;
        let hist_dir = dir.path().join("history");
        let mut history = History::open(&hist_dir, &source)?;
        let mut bundle = Bundle::capture(&source)?;
        // Exceed the 32 MiB soft assets budget with a single revision (33 MiB)
        // while keeping serialized history.json under the 64 MiB hard file cap.
        bundle
            .assets
            .insert("large-asset".into(), vec![b'a'; 33 * 1024 * 1024]);
        let mut snap = RuntimeSnapshot::empty(vec![]);
        snap.version = 1;
        snap.source_bundle = Some(Arc::new(bundle));
        history.record(&snap)?;
        assert_eq!(
            history.versions(),
            vec![1],
            "eviction loop must retain at least the latest revision instead of leaving history empty"
        );
        drop(history);
        let reopened = History::open(&hist_dir, &source)?;
        assert_eq!(reopened.versions(), vec![1]);
        Ok(())
    }

    #[test]
    fn existing_fsgroup_history_dir_tolerates_eperm_when_not_world_accessible() -> Result<()> {
        let dir = Path::new("/var/lib/rgnix/history");
        let eperm = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(verify_existing_dir_chmod(dir, Err(eperm()), 0o40770).is_ok());
        assert!(verify_existing_dir_chmod(dir, Err(eperm()), 0o42770).is_ok());
        assert!(verify_existing_dir_chmod(dir, Err(eperm()), 0o40700).is_ok());
        assert!(verify_existing_dir_chmod(dir, Err(eperm()), 0o40755).is_err());
        assert!(verify_existing_dir_chmod(dir, Err(eperm()), 0o40777).is_err());
        assert!(
            verify_existing_dir_chmod(
                dir,
                Err(std::io::Error::from(std::io::ErrorKind::ReadOnlyFilesystem)),
                0o40770
            )
            .is_err()
        );

        // Newly created history dir still receives strict 0700 permissions.
        let tmp = tempfile::tempdir()?;
        let source = write_return_conf(tmp.path(), "rgnix.conf", 18080, "ok")?;
        let fresh = tmp.path().join("fresh-history");
        let _h = History::open(&fresh, &source)?;
        assert_eq!(
            std::fs::metadata(&fresh)?.permissions().mode() & 0o777,
            0o700
        );
        Ok(())
    }

    #[test]
    fn history_reference_mode_encrypted_keyring_rotation_and_purge_secrets() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let compiler = Compiler::new()?;
        let (cert1, key1, _) =
            crate::certificates::test_self_signed("hist-v1.test", &["hist.test"], &[], 1);
        let (cert2, key2, _) =
            crate::certificates::test_self_signed("hist-v2.test", &["hist.test"], &[], 2);
        let cert1_pem = cert1.to_pem()?;
        let key1_pem = key1.private_key_to_pem_pkcs8()?;
        let cert2_pem = cert2.to_pem()?;
        let key2_pem = key2.private_key_to_pem_pkcs8()?;
        let cert_path = dir.path().join("tls.crt");
        let key_path = dir.path().join("tls.key");
        std::fs::write(&cert_path, &cert1_pem)?;
        std::fs::write(&key_path, &key1_pem)?;

        let conf_path = dir.path().join("rgnix.conf");
        let write_tls_conf = |body: &str| -> Result<()> {
            std::fs::write(
                &conf_path,
                format!(
                    "http {{ server {{ listen 127.0.0.1:18443 ssl; server_name hist.test; \
                     ssl_certificate {}; ssl_certificate_key {}; \
                     location / {{ return 200 \"{}\"; }} }} }}\n",
                    cert_path.display(),
                    key_path.display(),
                    body
                ),
            )?;
            Ok(())
        };

        // 1) Reference mode: no private key or cert material persisted in history.json,
        // and rolling back after key rotation serves the rotated live key from disk.
        write_tls_conf("v1")?;
        let ref_hist = dir.path().join("hist-ref");
        let ref_opts = HistoryOptions {
            secret_mode: SecretMode::Reference,
            ..Default::default()
        };
        let snap1 = initial_with_options(&conf_path, Some(&ref_hist), &ref_opts, &compiler)?;
        let mut h_ref = History::open_with_options(&ref_hist, &conf_path, &ref_opts)?;
        h_ref.record(&snap1)?;
        write_tls_conf("v2")?;
        let mut snap2 = Arc::new(Bundle::capture_with_secret_mode(
            &conf_path,
            SecretMode::Reference,
        )?)
        .compile(&compiler, 2)?;
        snap2.version = 2;
        h_ref.record(&snap2)?;
        let raw_ref = std::fs::read_to_string(ref_hist.join("history.json"))?;
        assert!(
            !raw_ref.contains("PRIVATE KEY") && !raw_ref.contains("BEGIN CERTIFICATE"),
            "reference mode must not persist PEM certificates or private keys into history.json"
        );

        // Rotate TLS cert & key on disk, then roll back to v1 -> must serve v1 body with rotated cert2!
        std::fs::write(&cert_path, &cert2_pem)?;
        std::fs::write(&key_path, &key2_pem)?;
        let rolled = h_ref.restore(&compiler, 1)?;
        assert!(matches!(
            &rolled.hosts[0].routes[0].action,
            crate::model::Action::Return { status: 200, text } if text == "v1"
        ));
        let cert_pem = rolled.certificates[0]
            .certificate
            .as_ref()
            .expect("TLS host present")
            .leaf
            .to_pem()?;
        assert_eq!(
            cert_pem, cert2_pem,
            "rollback in reference mode must load live rotated certificate from disk"
        );

        // 2) Encrypted history with multi-key JSON keyring rotation and tamper detection.
        let enc_hist = dir.path().join("hist-enc");
        let keyring_path = dir.path().join("history.keys.json");
        let k1 = "11".repeat(32);
        let k2 = "22".repeat(32);
        std::fs::write(
            &keyring_path,
            serde_json::json!({
                "active_key_id": "k1",
                "keys": { "k1": k1 }
            })
            .to_string(),
        )?;
        let enc_opts = HistoryOptions {
            secret_mode: SecretMode::Inline,
            key_file: Some(keyring_path.clone()),
            ..Default::default()
        };
        let enc_s1 = initial_with_options(&conf_path, Some(&enc_hist), &enc_opts, &compiler)?;
        let mut h_enc = History::open_with_options(&enc_hist, &conf_path, &enc_opts)?;
        h_enc.record(&enc_s1)?;
        let raw_enc1 = std::fs::read_to_string(enc_hist.join("history.json"))?;
        assert!(raw_enc1.contains(ENCRYPTED_HISTORY_FORMAT));
        assert!(raw_enc1.contains("\"key_id\":\"k1\"") || raw_enc1.contains("\"key_id\": \"k1\""));
        assert!(!raw_enc1.contains("PRIVATE KEY"));
        assert!(!raw_enc1.contains("ssl_certificate"));
        drop(h_enc);

        // Opening encrypted history without key_file must fail closed.
        assert!(History::open(&enc_hist, &conf_path).is_err());

        // Rotate active_key_id to k2 while keeping k1 for decryption -> reads k1, re-encrypts with k2.
        std::fs::write(
            &keyring_path,
            serde_json::json!({
                "active_key_id": "k2",
                "keys": { "k1": k1, "k2": k2 }
            })
            .to_string(),
        )?;
        let mut h_rot = History::open_with_options(&enc_hist, &conf_path, &enc_opts)?;
        assert_eq!(h_rot.versions(), vec![1]);
        write_tls_conf("v3")?;
        let mut enc_s2 = Arc::new(Bundle::capture(&conf_path)?).compile(&compiler, 2)?;
        enc_s2.version = 2;
        h_rot.record(&enc_s2)?;
        drop(h_rot);
        let raw_enc2 = std::fs::read_to_string(enc_hist.join("history.json"))?;
        assert!(raw_enc2.contains("\"key_id\":\"k2\"") || raw_enc2.contains("\"key_id\": \"k2\""));

        // Tampering with ciphertext must fail AEAD authentication.
        let mut env_json: serde_json::Value = serde_json::from_str(&raw_enc2)?;
        let ct = env_json["ciphertext"].as_str().unwrap();
        let flipped = format!(
            "{}{}",
            if ct.starts_with('A') { 'B' } else { 'A' },
            &ct[1..]
        );
        env_json["ciphertext"] = serde_json::Value::String(flipped);
        std::fs::write(enc_hist.join("history.json"), env_json.to_string())?;
        assert!(History::open_with_options(&enc_hist, &conf_path, &enc_opts).is_err());

        // 3) max_secret_revisions + offline purge_secrets CLI operation.
        let purge_hist = dir.path().join("hist-purge");
        let purge_opts = HistoryOptions {
            secret_mode: SecretMode::Inline,
            max_secret_revisions: Some(1),
            ..Default::default()
        };
        let mut h_p = History::open_with_options(&purge_hist, &conf_path, &purge_opts)?;
        for (v, body) in [(1, "r1"), (2, "r2"), (3, "r3")] {
            write_tls_conf(body)?;
            let mut s = Arc::new(Bundle::capture(&conf_path)?).compile(&compiler, v)?;
            s.version = v;
            h_p.record(&s)?;
        }
        // Only the latest revision retains inline secret assets; older 2 were stripped automatically.
        let inline_secret_revs = h_p
            .journal
            .revisions
            .iter()
            .filter(|r| {
                r.bundle
                    .assets
                    .values()
                    .any(|b| b.windows(11).any(|w| w == b"PRIVATE KEY"))
            })
            .count();
        assert_eq!(inline_secret_revs, 1);
        // Rolling back to v1 still works via live disk paths recorded in secret_asset_paths.
        let r1 = h_p.restore(&compiler, 1)?;
        assert!(matches!(
            &r1.hosts[0].routes[0].action,
            crate::model::Action::Return { status: 200, text } if text == "r1"
        ));
        drop(h_p);

        // Explicit purge_secrets strips the remaining latest revision's inline secret assets too.
        let report = purge_secrets(&purge_hist, None)?;
        assert!(report["purged_secret_assets"].as_u64().unwrap_or(0) >= 2);
        let raw_purged = std::fs::read_to_string(purge_hist.join("history.json"))?;
        assert!(!raw_purged.contains("PRIVATE KEY"));
        let loaded = initial_with_options(&conf_path, Some(&purge_hist), &purge_opts, &compiler)?;
        assert_eq!(loaded.version, 3);

        // 4) migrate_with_key migrates an encrypted history.json journal cleanly.
        let enc_mig_dir = dir.path().join("hist-enc-mig");
        let old_conf = write_return_conf(dir.path(), "old-enc.conf", 18111, "enc-old")?;
        let new_conf = write_return_conf(dir.path(), "new-enc.conf", 18111, "enc-new")?;
        let enc_key_path = dir.path().join("mig-key.json");
        std::fs::write(
            &enc_key_path,
            serde_json::json!({ "active_key_id": "k1", "keys": { "k1": k1 } }).to_string(),
        )?;
        let mig_opts = HistoryOptions {
            key_file: Some(enc_key_path.clone()),
            ..Default::default()
        };
        let mut h_em = History::open_with_options(&enc_mig_dir, &old_conf, &mig_opts)?;
        let mut em_snap = Arc::new(Bundle::capture(&old_conf)?).compile(&compiler, 1)?;
        em_snap.version = 1;
        h_em.record(&em_snap)?;
        drop(h_em);

        // Without key_file, migrating an encrypted journal fails closed.
        assert!(migrate(&enc_mig_dir, &new_conf, Some(&old_conf)).is_err());
        // With key_file, migration succeeds and re-encrypts the journal under the new path.
        let mig_rep = migrate_with_key(
            &enc_mig_dir,
            &new_conf,
            Some(&old_conf),
            Some(&enc_key_path),
        )?;
        assert_eq!(mig_rep["migrated"], true);
        assert_eq!(mig_rep["encrypted"], true);
        assert_eq!(mig_rep["versions"], serde_json::json!([1]));
        let h_after = History::open_with_options(&enc_mig_dir, &new_conf, &mig_opts)?;
        assert_eq!(h_after.versions(), vec![1]);

        // 5) Plaintext downgrade attack: opening an unencrypted history.json when key_file is
        //    configured must fail closed instead of silently trusting unauthenticated plaintext.
        let plain_dir = dir.path().join("hist-plain-downgrade");
        let mut h_plain = History::open(&plain_dir, &old_conf)?;
        let mut ps = Arc::new(Bundle::capture(&old_conf)?).compile(&compiler, 1)?;
        ps.version = 1;
        h_plain.record(&ps)?;
        drop(h_plain);
        let err = History::open_with_options(&plain_dir, &old_conf, &mig_opts)
            .err()
            .expect("plaintext history.json must fail closed when keyring is configured");
        assert!(
            format!("{err:#}").contains("unencrypted"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn custom_binary_history_cipher_supports_aad_rewrap_migrate_and_purge() -> Result<()> {
        /// Opaque binary cipher (non-JSON, does not contain "-history-") that binds AAD to
        /// `ctx.directory` and `ctx.purpose` using AES-256-GCM.
        struct BinaryKmsCipher {
            key: [u8; 32],
            magic: [u8; 4],
            extra_padding: usize,
        }
        impl BinaryKmsCipher {
            fn aad(ctx: &HistoryContext<'_>) -> Vec<u8> {
                format!("{}::{}", ctx.purpose, ctx.directory.display()).into_bytes()
            }
        }
        impl HistoryCipher for BinaryKmsCipher {
            fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
                self.encrypt_with_context(plaintext, &HistoryContext::new(Path::new("")))
            }
            fn decrypt(&self, encoded: &[u8]) -> Result<Vec<u8>> {
                self.decrypt_with_context(encoded, &HistoryContext::new(Path::new("")))
            }
            fn encrypt_with_context(
                &self,
                plaintext: &[u8],
                ctx: &HistoryContext<'_>,
            ) -> Result<Vec<u8>> {
                let nonce: [u8; 12] = rand::random();
                let mut tag = [0u8; 16];
                let ct = encrypt_aead(
                    Cipher::aes_256_gcm(),
                    &self.key,
                    Some(&nonce),
                    &Self::aad(ctx),
                    plaintext,
                    &mut tag,
                )?;
                let mut out = Vec::with_capacity(4 + 12 + 16 + ct.len() + self.extra_padding);
                out.extend_from_slice(&self.magic);
                out.extend_from_slice(&nonce);
                out.extend_from_slice(&tag);
                out.extend_from_slice(&ct);
                out.resize(out.len() + self.extra_padding, 0);
                Ok(out)
            }
            fn decrypt_with_context(
                &self,
                encoded: &[u8],
                ctx: &HistoryContext<'_>,
            ) -> Result<Vec<u8>> {
                ensure!(
                    encoded.len() >= 32 + self.extra_padding && encoded[..4] == self.magic,
                    "unexpected binary cipher magic"
                );
                let nonce = &encoded[4..16];
                let tag = &encoded[16..32];
                let ct = &encoded[32..encoded.len() - self.extra_padding];
                decrypt_aead(
                    Cipher::aes_256_gcm(),
                    &self.key,
                    Some(nonce),
                    &Self::aad(ctx),
                    ct,
                    tag,
                )
                .context("binary KMS AAD/AEAD verification failed")
            }
        }

        let dir = tempfile::tempdir()?;
        let compiler = Compiler::new()?;
        let (cert, key, _) =
            crate::certificates::test_self_signed("kms.test", &["kms.test"], &[], 1);
        let cert_path = dir.path().join("tls.crt");
        let key_path = dir.path().join("tls.key");
        std::fs::write(&cert_path, cert.to_pem()?)?;
        std::fs::write(&key_path, key.private_key_to_pem_pkcs8()?)?;

        let conf1 = dir.path().join("v1.conf");
        let conf2 = dir.path().join("v2.conf");
        for (p, body) in [(&conf1, "k1"), (&conf2, "k2")] {
            std::fs::write(
                p,
                format!(
                    "http {{ server {{ listen 127.0.0.1:18490 ssl; server_name kms.test; \
                     ssl_certificate {}; ssl_certificate_key {}; \
                     location / {{ return 200 \"{body}\"; }} }} }}\n",
                    cert_path.display(),
                    key_path.display()
                ),
            )?;
        }

        let hist_dir = dir.path().join("hist-bin");
        let cipher_a = Arc::new(BinaryKmsCipher {
            key: [0xAA; 32],
            magic: *b"KMS1",
            extra_padding: 0,
        });
        let cipher_b = Arc::new(BinaryKmsCipher {
            key: [0xBB; 32],
            magic: *b"KMS2",
            extra_padding: 0,
        });

        let opts_a = HistoryOptions {
            cipher: Some(cipher_a.clone()),
            ..Default::default()
        };
        let snap1 = initial_with_options(&conf1, Some(&hist_dir), &opts_a, &compiler)?;
        let mut h = History::open_with_options(&hist_dir, &conf1, &opts_a)?;
        h.record(&snap1)?;
        drop(h);

        // Raw file is binary (starts with KMS1), NOT JSON.
        let raw = std::fs::read(hist_dir.join("history.json"))?;
        assert_eq!(&raw[..4], b"KMS1");

        // Opening without cipher fails closed with clear custom-cipher guidance.
        let no_cipher_err = History::open(&hist_dir, &conf1).err().expect("must fail");
        assert!(format!("{no_cipher_err:#}").contains("HistoryCipher"));

        // Copying encrypted history.json into a different directory fails AAD verification.
        let stolen_dir = dir.path().join("hist-stolen");
        std::fs::create_dir_all(&stolen_dir)?;
        std::fs::write(stolen_dir.join("history.json"), &raw)?;
        assert!(History::open_with_options(&stolen_dir, &conf1, &opts_a).is_err());

        // Rewrap from cipher_a -> cipher_b under flock.
        let rewrap = rewrap_journal(&hist_dir, Some(cipher_a.as_ref()), Some(cipher_b.as_ref()))?;
        assert_eq!(rewrap["encrypted"], true);
        assert_eq!(rewrap["versions"], serde_json::json!([1]));
        let raw_b = std::fs::read(hist_dir.join("history.json"))?;
        assert_eq!(&raw_b[..4], b"KMS2");

        // migrate_with_cipher and purge_secrets_with_cipher work end-to-end with cipher_b.
        let mig = migrate_with_cipher(&hist_dir, &conf2, Some(&conf1), Some(cipher_b.as_ref()))?;
        assert_eq!(mig["migrated"], true);
        assert_eq!(mig["encrypted"], true);

        let purged = purge_secrets_with_cipher(&hist_dir, Some(cipher_b.as_ref()))?;
        assert_eq!(purged["encrypted"], true);
        assert!(purged["purged_secret_assets"].as_u64().unwrap_or(0) >= 2);

        let opts_b = HistoryOptions {
            cipher: Some(cipher_b.clone()),
            ..Default::default()
        };
        let loaded = initial_with_options(&conf2, Some(&hist_dir), &opts_b, &compiler)?;
        assert_eq!(loaded.version, 1);

        // Oversized rewrapped envelope exceeding max_history_bytes() must be rejected before write.
        let giant_cipher = BinaryKmsCipher {
            key: [0xCC; 32],
            magic: *b"KMS3",
            extra_padding: max_history_bytes() + 1024,
        };
        assert!(
            rewrap_journal(&hist_dir, Some(cipher_b.as_ref()), Some(&giant_cipher)).is_err(),
            "oversized rewrap must fail closed"
        );
        // Existing journal remains intact and readable with cipher_b.
        assert_eq!(
            History::open_with_options(&hist_dir, &conf2, &opts_b)?.versions(),
            vec![1]
        );
        Ok(())
    }
}
