use super::{Policy, ZoneConfig};
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::PathBuf,
    sync::{
        Arc, RwLock, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
#[cfg(not(unix))]
use tokio::io::{AsyncWriteExt, BufWriter};

const META_LIMIT: u64 = 64 * 1024;
const RAM_ENTRY_LIMIT: usize = 64 * 1024;
const RAM_ZONE_LIMIT: u64 = 32 * 1024 * 1024;
const SUFFIX: &str = ".rgnix-cache";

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
            Decoded::B64 { b64 } => openssl::base64::decode_block(&b64).map_err(de::Error::custom),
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
    fn matches(&self, headers: &HeaderMap) -> bool {
        self.vary.iter().all(|(name, values)| {
            headers
                .get_all(name)
                .iter()
                .map(|v| v.as_bytes())
                .eq(values.iter().map(Vec::as_slice))
        })
    }
    fn same_vary_fields(&self, other: &Self) -> bool {
        self.vary
            .iter()
            .map(|(name, _)| name)
            .eq(other.vary.iter().map(|(name, _)| name))
    }
    fn replaces(&self, old: &Self) -> bool {
        self.vary == old.vary || !self.same_vary_fields(old)
    }
    fn resource_ids(&self) -> impl Iterator<Item = &str> {
        let primary = self.resource.as_deref();
        let client = self
            .client_resource
            .as_deref()
            .filter(|c| Some(*c) != primary);
        primary.into_iter().chain(client)
    }
    fn id(&self) -> String {
        format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&(&self.key, &self.vary, self.generation)).unwrap())
        )
    }
}

// All workers share the exact last access time. The eviction index can remain
// coarsely bucketed without shortening the configured inactivity window.
pub(crate) struct EntryAccess {
    readers: AtomicUsize,
    last: AtomicU64,
}
impl EntryAccess {
    fn new(now_ms: u64) -> Self {
        Self {
            readers: AtomicUsize::new(0),
            last: AtomicU64::new(now_ms),
        }
    }

    pub fn touch(&self, now_ms: u64, inactive_ms: u64) -> bool {
        let last = self.last.load(Ordering::Relaxed);
        if now_ms.saturating_sub(last) >= inactive_ms {
            return false;
        }
        if now_ms > last {
            self.last.fetch_max(now_ms, Ordering::Relaxed);
        }
        true
    }
}

struct Entry {
    seq: u64,
    fill_order: u64,
    retired: bool,
    unlinked: bool,
    headers: Arc<HeaderMap>,
    access: Arc<EntryAccess>,
    metadata: Arc<Metadata>,
    body: Option<Bytes>,
    path: PathBuf,
    size: u64,
    accessed: u64,
    index_size: u64,
}
type LruKey = (bool, u64, u64, String);
#[derive(Default)]
struct Index {
    entries: HashMap<String, Vec<Entry>>,
    by_resource: HashMap<String, HashSet<String>>,
    // Ordered eviction index: retired entries (false < true) first, then oldest accessed, then seq.
    lru: BTreeSet<LruKey>,
    next_seq: u64,
    used: u64,
    reserved: u64,
    index_used: u64,
    ram_used: u64,
    locks: HashMap<String, Weak<tokio::sync::Mutex<()>>>,
    active_fills: BTreeSet<u64>,
    invalidated: HashMap<String, u64>,
    invalidated_order: BTreeSet<(u64, String)>,
    invalidated_resources: HashMap<String, u64>,
    invalidated_res_order: BTreeSet<(u64, String)>,
    global_invalidated: u64,
}
impl Index {
    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        seq
    }
    fn index_resources(&mut self, key: &str, metadata: &Metadata) {
        for resource in metadata.resource_ids() {
            self.by_resource
                .entry(resource.to_owned())
                .or_default()
                .insert(key.to_owned());
        }
    }
    fn cleanup_resources(&mut self, key: &str, resources: Vec<String>) {
        for resource in resources {
            let still_present = self.entries.get(key).is_some_and(|list| {
                list.iter()
                    .any(|e| e.metadata.resource_ids().any(|r| r == resource))
            });
            if !still_present && let Some(keys) = self.by_resource.get_mut(&resource) {
                keys.remove(key);
                if keys.is_empty() {
                    self.by_resource.remove(&resource);
                }
            }
        }
    }
    fn remove_replaced(&mut self, metadata: &Metadata, unlink: &mut Vec<PathBuf>) -> bool {
        let mut removed = false;
        let mut dropped_resources = Vec::new();
        if let Some(entries) = self.entries.get_mut(&metadata.key) {
            let lru = &mut self.lru;
            let used = &mut self.used;
            let index_used = &mut self.index_used;
            let ram_used = &mut self.ram_used;
            entries.retain(|entry| {
                if !metadata.replaces(&entry.metadata)
                    || (entry.unlinked && entry.access.readers.load(Ordering::Relaxed) > 0)
                {
                    return true;
                }
                removed = true;
                lru.remove(&(
                    !entry.retired,
                    entry.accessed,
                    entry.seq,
                    metadata.key.clone(),
                ));
                *used -= entry.size;
                *index_used -= entry.index_size;
                if let Some(b) = &entry.body {
                    *ram_used -= b.len() as u64;
                }
                if !entry.unlinked {
                    unlink.push(entry.path.clone());
                }
                dropped_resources.extend(entry.metadata.resource_ids().map(str::to_owned));
                false
            });
        }
        if !dropped_resources.is_empty() {
            self.cleanup_resources(&metadata.key, dropped_resources);
        }
        removed
    }
    fn invalidate_key_entries(&mut self, key: &str, unlink: &mut Vec<PathBuf>) -> bool {
        let mut changed = false;
        let mut dropped_resources = Vec::new();
        {
            let Index {
                entries,
                lru,
                used,
                index_used,
                ram_used,
                ..
            } = self;
            if let Some(list) = entries.get_mut(key) {
                list.retain_mut(|entry| {
                    if entry.access.readers.load(Ordering::Relaxed) == 0 {
                        changed = true;
                        lru.remove(&(!entry.retired, entry.accessed, entry.seq, key.to_owned()));
                        *used -= entry.size;
                        *index_used -= entry.index_size;
                        if let Some(b) = &entry.body {
                            *ram_used -= b.len() as u64;
                        }
                        if !entry.unlinked {
                            unlink.push(entry.path.clone());
                        }
                        dropped_resources.extend(entry.metadata.resource_ids().map(str::to_owned));
                        false
                    } else {
                        if !entry.retired {
                            changed = true;
                            lru.remove(&(true, entry.accessed, entry.seq, key.to_owned()));
                            entry.retired = true;
                            lru.insert((false, entry.accessed, entry.seq, key.to_owned()));
                        }
                        #[cfg(unix)]
                        if !entry.unlinked {
                            // Unlink the directory entry immediately so restart never resurrects
                            // invalidated data while active readers keep streaming their open fd.
                            entry.unlinked = true;
                            unlink.push(entry.path.clone());
                        }
                        true
                    }
                });
                if list.is_empty() {
                    entries.remove(key);
                }
            }
        }
        if !dropped_resources.is_empty() {
            self.cleanup_resources(key, dropped_resources);
        }
        changed
    }
}
fn unlink_paths(paths: Vec<PathBuf>) {
    for path in paths {
        let _ = std::fs::remove_file(path);
    }
}

async fn unlink_paths_async(paths: Vec<PathBuf>) {
    crate::io_uring::fs::unlink_paths(paths).await;
}

pub(crate) struct Zone {
    pub config: ZoneConfig,
    max_size: AtomicU64,
    keys_size: AtomicU64,
    inactive_ms: AtomicU64,
    index: RwLock<Index>,
    generation: AtomicU64,
    order: AtomicU64,
    _owner: File,
}

pub(crate) struct FillToken {
    zone: Arc<Zone>,
    order: u64,
}
impl Drop for FillToken {
    fn drop(&mut self) {
        let mut index = self.zone.index.write().unwrap_or_else(|e| e.into_inner());
        let was_min = index.active_fills.first().copied() == Some(self.order);
        index.active_fills.remove(&self.order);
        if !was_min {
            return;
        }
        if let Some(&min_active) = index.active_fills.first() {
            // P27: Pop only expired entries in O(k log L) instead of scanning all L entries.
            while let Some((seq, _)) = index.invalidated_order.first() {
                if *seq >= min_active {
                    break;
                }
                let (seq, key) = index.invalidated_order.pop_first().unwrap();
                if index.invalidated.get(&key).copied() == Some(seq) {
                    index.invalidated.remove(&key);
                }
            }
            while let Some((seq, _)) = index.invalidated_res_order.first() {
                if *seq >= min_active {
                    break;
                }
                let (seq, key) = index.invalidated_res_order.pop_first().unwrap();
                if index.invalidated_resources.get(&key).copied() == Some(seq) {
                    index.invalidated_resources.remove(&key);
                }
            }
            if index.global_invalidated < min_active {
                index.global_invalidated = 0;
            }
        } else {
            index.invalidated.clear();
            index.invalidated_order.clear();
            index.invalidated_resources.clear();
            index.invalidated_res_order.clear();
            index.global_invalidated = 0;
        }
    }
}

#[derive(Clone)]
pub(crate) struct MemoryHit {
    pub access: Arc<EntryAccess>,
    pub headers: Arc<HeaderMap>,
    pub metadata: Arc<Metadata>,
    pub body: Bytes,
}

impl Drop for Zone {
    fn drop(&mut self) {
        let mut unlink = Vec::new();
        {
            let mut index = self.index.write().unwrap_or_else(|e| e.into_inner());
            for entries in index.entries.values_mut() {
                for entry in entries {
                    if entry.retired && !entry.unlinked {
                        entry.unlinked = true;
                        unlink.push(entry.path.clone());
                    }
                }
            }
        }
        unlink_paths(unlink);
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;

            // A concurrent fork can retain the descriptor until it execs and closes it.
            unsafe { libc::flock(self._owner.as_raw_fd(), libc::LOCK_UN) };
        }
    }
}

pub(crate) struct Hit {
    pub headers: Arc<HeaderMap>,
    pub lease: ReaderLease,
    pub metadata: Arc<Metadata>,
    pub file: tokio::fs::File,
    pub fresh: bool,
}
pub(crate) struct ReaderLease {
    access: Arc<EntryAccess>,
    zone: Weak<Zone>,
    key: String,
    seq: u64,
}
impl Drop for ReaderLease {
    fn drop(&mut self) {
        if self.access.readers.fetch_sub(1, Ordering::AcqRel) == 1
            && let Some(zone) = self.zone.upgrade()
        {
            zone.reap_retired(&self.key, self.seq);
        }
    }
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}
pub(crate) fn digest(key: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let sum = Sha256::digest(key.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in sum {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

impl Zone {
    pub fn open(config: &ZoneConfig) -> Result<Arc<Self>> {
        std::fs::create_dir_all(&config.path)
            .with_context(|| format!("cache directory {}", config.path.display()))?;
        let owner = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(config.path.join(".rgnix-owner"))?;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // Independent processes cannot coordinate the in-memory index or its disk budget.
            ensure!(
                unsafe { libc::flock(owner.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
                "cache directory {} is already owned by another process",
                config.path.display()
            );
        }
        let zone = Arc::new(Self {
            config: config.clone(),
            max_size: AtomicU64::new(config.max_size),
            keys_size: AtomicU64::new(config.keys_size),
            inactive_ms: AtomicU64::new(config.inactive.as_millis().min(u64::MAX as u128) as u64),
            index: RwLock::new(Index::default()),
            generation: AtomicU64::new(1),
            order: AtomicU64::new(1),
            _owner: owner,
        });
        let mut batch = Vec::new();
        zone.load(&config.path, &mut batch)?;
        if !batch.is_empty() {
            let mut unlink = Vec::new();
            {
                let mut index = zone.index.write().unwrap_or_else(|e| e.into_inner());
                for entry in batch {
                    if index
                        .entries
                        .get(&entry.metadata.key)
                        .is_some_and(|entries| {
                            entries.iter().any(|old| {
                                entry.metadata.replaces(&old.metadata)
                                    && old.metadata.stored > entry.metadata.stored
                            })
                        })
                    {
                        unlink.push(entry.path);
                    } else {
                        let mut entry = entry;
                        index.remove_replaced(&entry.metadata, &mut unlink);
                        entry.seq = index.alloc_seq();
                        index.used += entry.size;
                        index.index_used += entry.index_size;
                        index.lru.insert((
                            !entry.retired,
                            entry.accessed,
                            entry.seq,
                            entry.metadata.key.clone(),
                        ));
                        let meta = entry.metadata.clone();
                        let entry_key = entry.metadata.key.clone();
                        index
                            .entries
                            .entry(entry_key.clone())
                            .or_default()
                            .push(entry);
                        index.index_resources(&entry_key, &meta);
                    }
                }
                zone.evict(&mut index, 0, 0, &mut unlink);
                zone.generation.fetch_add(1, Ordering::Release);
            }
            unlink_paths(unlink);
        }
        Ok(zone)
    }

    pub fn max_size(&self) -> u64 {
        self.max_size.load(Ordering::Relaxed)
    }

    pub fn keys_size(&self) -> u64 {
        self.keys_size.load(Ordering::Relaxed)
    }

    pub fn update_config(&self, config: &ZoneConfig) {
        let new_max = config.max_size;
        let new_keys = config.keys_size;
        let new_inactive = config.inactive.as_millis().min(u64::MAX as u128) as u64;
        let prev_max = self.max_size.swap(new_max, Ordering::Relaxed);
        let prev_keys = self.keys_size.swap(new_keys, Ordering::Relaxed);
        let prev_inactive = self.inactive_ms.swap(new_inactive, Ordering::Relaxed);
        if prev_max == new_max && prev_keys == new_keys && prev_inactive == new_inactive {
            return;
        }
        let mut unlink = Vec::new();
        {
            let mut index = self.index.write().unwrap_or_else(|e| e.into_inner());
            if new_max < prev_max || new_keys < prev_keys {
                self.evict(&mut index, 0, 0, &mut unlink);
            }
            self.generation.fetch_add(1, Ordering::Release);
        }
        unlink_paths(unlink);
    }

    fn load(&self, directory: &std::path::Path, out: &mut Vec<Entry>) -> Result<()> {
        for entry in std::fs::read_dir(directory)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir()
                && entry
                    .file_name()
                    .to_str()
                    .is_some_and(|s| s.len() <= 2 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                self.load(&entry.path(), out)?;
                continue;
            }
            if !kind.is_file() {
                continue;
            }
            let name = entry.file_name();
            if name.to_str().is_some_and(|n| n.starts_with(".rgnix-fill-")) {
                let _ = std::fs::remove_file(entry.path());
                continue;
            }
            let Some(id) = name.to_str().and_then(|n| n.strip_suffix(SUFFIX)) else {
                continue;
            };
            if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let path = entry.path();
            let loaded = (|| -> Result<_> {
                let mut file = File::open(&path)?;
                let size = file.metadata()?.len();
                ensure!(
                    size >= 8 && size <= self.config.max_size,
                    "invalid cache length"
                );
                file.seek(SeekFrom::End(-8))?;
                let mut bytes = [0; 8];
                file.read_exact(&mut bytes)?;
                let length = u64::from_le_bytes(bytes);
                ensure!(
                    length <= META_LIMIT && length <= size - 8,
                    "invalid cache metadata length"
                );
                file.seek(SeekFrom::End(-8 - length as i64))?;
                let mut bytes = vec![0; length as usize];
                file.read_exact(&mut bytes)?;
                let meta: Metadata = serde_json::from_slice(&bytes)?;
                let valid_digest =
                    |value: &str| value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit());
                ensure!(
                    meta.length == size - length - 8
                        && meta.id() == id
                        && meta.key.len() == 64
                        && meta.resource.as_deref().is_some_and(valid_digest)
                        && meta.client_resource.as_deref().is_some_and(valid_digest),
                    "invalid cache metadata"
                );
                let headers = Arc::new(meta.headers()?);
                http::StatusCode::from_u16(meta.status)?;
                for (name, _) in &meta.vary {
                    HeaderName::from_bytes(name.as_bytes())?;
                }
                let accessed = entry
                    .metadata()?
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map_or(meta.stored, |d| d.as_millis() as u64);
                ensure!(
                    now().saturating_sub(accessed) < self.config.inactive.as_millis() as u64,
                    "inactive cache entry"
                );
                Ok(Entry {
                    seq: 0,
                    fill_order: 0,
                    retired: false,
                    unlinked: false,
                    headers,
                    access: Arc::new(EntryAccess::new(accessed)),
                    metadata: Arc::new(meta),
                    body: None,
                    path: path.clone(),
                    size,
                    accessed,
                    index_size: length + 256,
                })
            })();
            match loaded {
                Ok(entry) => out.push(entry),
                Err(_) => {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
        Ok(())
    }

    fn evict(&self, index: &mut Index, disk: u64, memory: u64, unlink: &mut Vec<PathBuf>) -> bool {
        self.evict_with_replacement(index, disk, memory, 0, 0, None, unlink)
    }

    #[allow(clippy::too_many_arguments)]
    fn evict_with_replacement(
        &self,
        index: &mut Index,
        disk: u64,
        memory: u64,
        replaced_disk: u64,
        replaced_memory: u64,
        replacing: Option<&Metadata>,
        unlink: &mut Vec<PathBuf>,
    ) -> bool {
        let max_size = self.max_size();
        let keys_size = self.keys_size();
        // Never wipe existing entries for a request that cannot fit even an empty zone.
        if index.reserved.saturating_add(disk) > max_size || memory > keys_size {
            return false;
        }
        let fits = |index: &Index| {
            index
                .used
                .saturating_sub(replaced_disk)
                .saturating_add(index.reserved)
                .saturating_add(disk)
                <= max_size
                && index
                    .index_used
                    .saturating_sub(replaced_memory)
                    .saturating_add(memory)
                    <= keys_size
        };
        if fits(index) {
            return true;
        }
        let is_replaced = |key: &str, entry: &Entry| {
            replacing.is_some_and(|meta| {
                meta.key == key
                    && meta.replaces(&entry.metadata)
                    && !(entry.unlinked && entry.access.readers.load(Ordering::Relaxed) > 0)
            })
        };
        // Pre-check whether evicting all unpinned entries can satisfy the request
        // (except when shrinking a zone with disk == 0 && memory == 0, where partial
        // eviction is still desirable to bring usage back down).
        if disk > 0 || memory > 0 {
            let need_disk = index
                .used
                .saturating_sub(replaced_disk)
                .saturating_add(index.reserved)
                .saturating_add(disk)
                .saturating_sub(max_size);
            let need_mem = index
                .index_used
                .saturating_sub(replaced_memory)
                .saturating_add(memory)
                .saturating_sub(keys_size);
            let mut avail_disk = 0u64;
            let mut avail_mem = 0u64;
            for (key, list) in &index.entries {
                for entry in list {
                    if entry.access.readers.load(Ordering::Relaxed) == 0 && !is_replaced(key, entry)
                    {
                        avail_disk = avail_disk.saturating_add(entry.size);
                        avail_mem = avail_mem.saturating_add(entry.index_size);
                        if avail_disk >= need_disk && avail_mem >= need_mem {
                            break;
                        }
                    }
                }
                if avail_disk >= need_disk && avail_mem >= need_mem {
                    break;
                }
            }
            if avail_disk < need_disk || avail_mem < need_mem {
                return false;
            }
        }
        let mut to_remove = Vec::new();
        let mut dropped_resources = Vec::new();
        for lru_key in &index.lru {
            if fits(index) {
                break;
            }
            let (_, _, seq, ref key) = *lru_key;
            let Some(entries) = index.entries.get_mut(key) else {
                to_remove.push(lru_key.clone());
                continue;
            };
            let Some(pos) = entries.iter().position(|e| e.seq == seq) else {
                to_remove.push(lru_key.clone());
                continue;
            };
            if entries[pos].access.readers.load(Ordering::Relaxed) > 0
                || is_replaced(key, &entries[pos])
            {
                continue;
            }
            let entry = entries.swap_remove(pos);
            if entries.is_empty() {
                index.entries.remove(key);
            }
            index.used -= entry.size;
            index.index_used -= entry.index_size;
            if let Some(b) = &entry.body {
                index.ram_used -= b.len() as u64;
            }
            if !entry.unlinked {
                unlink.push(entry.path);
            }
            dropped_resources.push((entry.metadata, entry.fill_order));
            to_remove.push(lru_key.clone());
        }
        if !to_remove.is_empty() {
            self.generation.fetch_add(1, Ordering::Release);
        }
        for k in to_remove {
            index.lru.remove(&k);
        }
        for (metadata, order) in dropped_resources {
            let resources = metadata.resource_ids().map(str::to_owned).collect();
            index.cleanup_resources(&metadata.key, resources);
            // An older in-flight response must not become current just because
            // the newer entry that established the fill order was evicted.
            self.invalidate_before(index, &metadata.key, order);
        }
        fits(index)
    }

    fn reap_retired(&self, key: &str, seq: u64) {
        let mut unlink = Vec::new();
        {
            let mut index = self.index.write().unwrap_or_else(|e| e.into_inner());
            let mut dropped_resources = Vec::new();
            {
                let Index {
                    entries,
                    lru,
                    used,
                    index_used,
                    ram_used,
                    ..
                } = &mut *index;
                if let Some(list) = entries.get_mut(key) {
                    if let Some(pos) = list.iter().position(|entry| {
                        entry.seq == seq
                            && entry.retired
                            && entry.access.readers.load(Ordering::Acquire) == 0
                    }) {
                        let entry = list.swap_remove(pos);
                        lru.remove(&(!entry.retired, entry.accessed, entry.seq, key.to_owned()));
                        *used -= entry.size;
                        *index_used -= entry.index_size;
                        if let Some(body) = &entry.body {
                            *ram_used -= body.len() as u64;
                        }
                        if !entry.unlinked {
                            unlink.push(entry.path);
                        }
                        dropped_resources.extend(entry.metadata.resource_ids().map(str::to_owned));
                    }
                    if list.is_empty() {
                        entries.remove(key);
                    }
                }
            }
            if !dropped_resources.is_empty() {
                index.cleanup_resources(key, dropped_resources);
            }
        }
        unlink_paths(unlink);
    }

    pub async fn lookup(self: &Arc<Self>, key: &str, headers: &HeaderMap) -> Option<Hit> {
        let now_ms = now();
        let inactive_ms = self.inactive_ms();
        let fast = {
            let index = self.index.read().unwrap_or_else(|e| e.into_inner());
            let entry = index
                .entries
                .get(key)?
                .iter()
                .find(|e| !e.retired && e.metadata.matches(headers))?;
            if !entry.access.touch(now_ms, inactive_ms) {
                return None;
            }
            if entry.accessed / 1000 == now_ms / 1000 {
                entry.access.readers.fetch_add(1, Ordering::AcqRel);
                Some((
                    entry.metadata.clone(),
                    entry.headers.clone(),
                    entry.path.clone(),
                    ReaderLease {
                        access: entry.access.clone(),
                        zone: Arc::downgrade(self),
                        key: key.to_owned(),
                        seq: entry.seq,
                    },
                ))
            } else {
                None
            }
        };
        let (metadata, cached_headers, path, lease) = match fast {
            Some(hit) => hit,
            None => {
                let mut index = self.index.write().unwrap_or_else(|e| e.into_inner());
                let (old_lru, new_lru, result) = {
                    let entry = index
                        .entries
                        .get_mut(key)?
                        .iter_mut()
                        .find(|e| !e.retired && e.metadata.matches(headers))?;
                    if !entry.access.touch(now_ms, inactive_ms) {
                        return None;
                    }
                    let old_accessed = entry.accessed;
                    let update_lru = old_accessed / 1000 != now_ms / 1000;
                    if update_lru {
                        entry.accessed = now_ms;
                    }
                    entry.access.readers.fetch_add(1, Ordering::AcqRel);
                    (
                        update_lru
                            .then(|| (!entry.retired, old_accessed, entry.seq, key.to_owned())),
                        update_lru.then(|| (!entry.retired, now_ms, entry.seq, key.to_owned())),
                        (
                            entry.metadata.clone(),
                            entry.headers.clone(),
                            entry.path.clone(),
                            ReaderLease {
                                access: entry.access.clone(),
                                zone: Arc::downgrade(self),
                                key: key.to_owned(),
                                seq: entry.seq,
                            },
                        ),
                    )
                };
                if let (Some(old), Some(new)) = (old_lru, new_lru) {
                    index.lru.remove(&old);
                    index.lru.insert(new);
                }
                result
            }
        };
        let file = tokio::fs::File::from_std(crate::io_uring::fs::open_read_only(path).await.ok()?);
        let fresh = now() < metadata.expires;
        Some(Hit {
            headers: cached_headers,
            lease,
            metadata,
            file,
            fresh,
        })
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn lookup_in_memory(&self, key: &str, headers: &HeaderMap) -> Option<(u64, MemoryHit)> {
        let now_ms = now();
        let inactive_ms = self.inactive_ms();
        {
            let index = self.index.read().unwrap_or_else(|e| e.into_inner());
            let epoch = self.generation.load(Ordering::Acquire);
            let entry = index
                .entries
                .get(key)?
                .iter()
                .find(|e| !e.retired && e.metadata.matches(headers))?;
            let body = entry.body.as_ref()?;
            if now_ms >= entry.metadata.expires || !entry.access.touch(now_ms, inactive_ms) {
                return None;
            }
            if entry.accessed / 1000 == now_ms / 1000 {
                return Some((
                    epoch,
                    MemoryHit {
                        access: entry.access.clone(),
                        headers: entry.headers.clone(),
                        metadata: entry.metadata.clone(),
                        body: body.clone(),
                    },
                ));
            }
        }
        let mut index = self.index.write().unwrap_or_else(|e| e.into_inner());
        let epoch = self.generation.load(Ordering::Acquire);
        let (old_lru, new_lru, result) = {
            let entry = index
                .entries
                .get_mut(key)?
                .iter_mut()
                .find(|e| !e.retired && e.metadata.matches(headers))?;
            let body = entry.body.clone()?;
            if now_ms >= entry.metadata.expires || !entry.access.touch(now_ms, inactive_ms) {
                return None;
            }
            let old_accessed = entry.accessed;
            let update_lru = old_accessed / 1000 != now_ms / 1000;
            if update_lru {
                entry.accessed = now_ms;
            }
            (
                update_lru.then(|| (!entry.retired, old_accessed, entry.seq, key.to_owned())),
                update_lru.then(|| (!entry.retired, now_ms, entry.seq, key.to_owned())),
                MemoryHit {
                    access: entry.access.clone(),
                    headers: entry.headers.clone(),
                    metadata: entry.metadata.clone(),
                    body,
                },
            )
        };
        if let (Some(old), Some(new)) = (old_lru, new_lru) {
            index.lru.remove(&old);
            index.lru.insert(new);
        }
        Some((epoch, result))
    }

    pub fn inactive_ms(&self) -> u64 {
        self.inactive_ms.load(Ordering::Relaxed)
    }

    /// Refreshes access time for a live, non-inactive, non-expired cached variant.
    /// Returns `false` if the entry is missing, retired, expired, or already past
    /// `inactive` TTL (preventing worker hot-caches from resurrecting inactive entries).
    pub fn touch_in_memory(&self, key: &str, headers: &HeaderMap) -> bool {
        let now_ms = now();
        let inactive_ms = self.inactive_ms();
        {
            let index = self.index.read().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = index
                .entries
                .get(key)
                .and_then(|v| v.iter().find(|e| !e.retired && e.metadata.matches(headers)))
            else {
                return false;
            };
            if now_ms >= entry.metadata.expires || !entry.access.touch(now_ms, inactive_ms) {
                return false;
            }
            if entry.accessed / 5000 == now_ms / 5000 {
                return true;
            }
        }
        let mut index = self.index.write().unwrap_or_else(|e| e.into_inner());
        let update = {
            let Some(entry) = index.entries.get_mut(key).and_then(|v| {
                v.iter_mut()
                    .find(|e| !e.retired && e.metadata.matches(headers))
            }) else {
                return false;
            };
            if now_ms >= entry.metadata.expires || !entry.access.touch(now_ms, inactive_ms) {
                return false;
            }
            let old_accessed = entry.accessed;
            if old_accessed / 5000 == now_ms / 5000 {
                return true;
            }
            entry.accessed = now_ms;
            (
                (!entry.retired, old_accessed, entry.seq, key.to_owned()),
                (!entry.retired, now_ms, entry.seq, key.to_owned()),
            )
        };
        index.lru.remove(&update.0);
        index.lru.insert(update.1);
        true
    }

    pub fn key_lock(&self, key: &str) -> Option<Arc<tokio::sync::Mutex<()>>> {
        if let Some(lock) = self
            .index
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .locks
            .get(key)
            .and_then(Weak::upgrade)
        {
            return Some(lock);
        }
        let mut index = self.index.write().unwrap_or_else(|e| e.into_inner());
        if let Some(lock) = index.locks.get(key).and_then(Weak::upgrade) {
            return Some(lock);
        }
        let max_locks = self.keys_size() / 256;
        if index.locks.len() as u64 >= max_locks {
            index.locks.retain(|_, lock| lock.strong_count() > 0);
            if index.locks.len() as u64 >= max_locks {
                return None;
            }
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        index.locks.insert(key.into(), Arc::downgrade(&lock));
        Some(lock)
    }

    fn next_order(&self) -> u64 {
        self.order.fetch_add(1, Ordering::Relaxed)
    }

    pub fn begin_fill(self: &Arc<Self>) -> FillToken {
        let mut index = self.index.write().unwrap_or_else(|e| e.into_inner());
        let order = self.next_order();
        index.active_fills.insert(order);
        FillToken {
            zone: self.clone(),
            order,
        }
    }

    fn invalidate_before(&self, index: &mut Index, key: &str, order: u64) {
        if index
            .active_fills
            .first()
            .is_none_or(|&first| first >= order)
        {
            return;
        }
        let limit = ((self.keys_size() / 256) as usize).max(64);
        if let Some(previous) = index.invalidated.get_mut(key) {
            let old = *previous;
            if order > old {
                *previous = order;
                index.invalidated_order.remove(&(old, key.to_owned()));
                index.invalidated_order.insert((order, key.to_owned()));
            }
        } else if index.invalidated.len() < limit {
            index.invalidated.insert(key.to_owned(), order);
            index.invalidated_order.insert((order, key.to_owned()));
        } else {
            index.global_invalidated = index.global_invalidated.max(order);
        }
    }

    pub fn invalidate(&self, key: &str) {
        let mut unlink = Vec::new();
        {
            let mut index = self.index.write().unwrap_or_else(|e| e.into_inner());
            let changed = index.invalidate_key_entries(key, &mut unlink);
            self.invalidate_before(&mut index, key, self.next_order());
            if changed {
                self.generation.fetch_add(1, Ordering::Release);
            }
        }
        unlink_paths(unlink);
    }

    pub fn invalidate_resource(&self, resource: &str) {
        let mut unlink = Vec::new();
        {
            let mut index = self.index.write().unwrap_or_else(|e| e.into_inner());
            let keys: Vec<String> = index
                .by_resource
                .get(resource)
                .map(|set| set.iter().cloned().collect())
                .unwrap_or_default();
            let mut changed = false;
            for key in keys {
                changed |= index.invalidate_key_entries(&key, &mut unlink);
            }
            if !index.active_fills.is_empty() {
                let seq = self.next_order();
                let max_inval = ((self.keys_size() / 256) as usize).max(64);
                if index.invalidated_resources.len() >= max_inval
                    && !index.invalidated_resources.contains_key(resource)
                {
                    index.global_invalidated = index.global_invalidated.max(seq);
                } else {
                    if let Some(old) = index.invalidated_resources.insert(resource.to_owned(), seq)
                    {
                        index
                            .invalidated_res_order
                            .remove(&(old, resource.to_owned()));
                    }
                    index
                        .invalidated_res_order
                        .insert((seq, resource.to_owned()));
                }
            }
            if changed {
                self.generation.fetch_add(1, Ordering::Release);
            }
        }
        unlink_paths(unlink);
    }

    #[cfg(test)]
    pub async fn writer(
        self: &Arc<Self>,
        metadata: Metadata,
        lock: Option<tokio::sync::OwnedMutexGuard<()>>,
    ) -> Result<Writer> {
        self.writer_with_fill(metadata, lock, None).await
    }

    pub async fn writer_with_fill(
        self: &Arc<Self>,
        metadata: Metadata,
        lock: Option<tokio::sync::OwnedMutexGuard<()>>,
        fill: Option<FillToken>,
    ) -> Result<Writer> {
        let meta_serialized_len = serde_json::to_vec(&metadata)?.len() as u64;
        ensure!(
            meta_serialized_len <= META_LIMIT,
            "cache metadata too large"
        );
        // Reserve actual serialized metadata size (+ 20 bytes headroom for `length` growing
        // from `0` to up to 20 decimal digits on finish) + 8-byte footer instead of fixed 64 KiB.
        let initial_reserve = meta_serialized_len.saturating_add(20).min(META_LIMIT) + 8;
        let fill = fill.unwrap_or_else(|| self.begin_fill());
        let mut unlink = Vec::new();
        let reserved_ok = {
            let mut index = self.index.write().unwrap_or_else(|e| e.into_inner());
            let ok = self.evict(&mut index, initial_reserve, 0, &mut unlink);
            if ok {
                index.reserved += initial_reserve;
            }
            ok
        };
        let reservation = Arc::new(FillReservation {
            zone: self.clone(),
            bytes: AtomicU64::new(if reserved_ok { initial_reserve } else { 0 }),
        });
        // A cancelled unlink must drop the owner of every byte already reserved.
        let mut writer = Writer {
            zone: self.clone(),
            metadata,
            temporary: None,
            file: None,
            body: Some(Vec::new()),
            reservation: reservation.clone(),
            headroom: 0,
            lock,
            fill: Some(fill),
            expected: None,
        };
        unlink_paths_async(unlink).await;
        if !reserved_ok {
            anyhow::bail!("cache disk budget exhausted");
        }
        let path = self.config.path.clone();
        let temporary = tokio::task::spawn_blocking(move || {
            tempfile::Builder::new()
                .prefix(".rgnix-fill-")
                .tempfile_in(path)
        })
        .await??;
        // Small upstream frames share a bounded write buffer; publication still
        // waits for the body, metadata and footer to reach the underlying file.
        let reopened = temporary.reopen()?;
        #[cfg(unix)]
        {
            writer.file = Some(WriterSink::Positional {
                file: Arc::new(FillFile {
                    file: reopened,
                    _reservation: reservation,
                }),
                offset: 0,
                buf: Vec::with_capacity(64 * 1024),
            });
        }
        #[cfg(not(unix))]
        {
            writer.file = Some(WriterSink::Tokio(BufWriter::with_capacity(
                64 * 1024,
                tokio::fs::File::from_std(reopened),
            )));
        }
        writer.temporary = Some(temporary);
        Ok(writer)
    }
    #[cfg(test)]
    pub(crate) fn test_budget(&self) -> (u64, u64) {
        let index = self.index.read().unwrap();
        (index.used, index.reserved)
    }
    #[cfg(test)]
    pub(crate) fn test_entry_paths(&self, key: &str) -> Vec<PathBuf> {
        let index = self.index.read().unwrap();
        index
            .entries
            .get(key)
            .map(|v| v.iter().map(|e| e.path.clone()).collect())
            .unwrap_or_default()
    }
    #[cfg(test)]
    pub(crate) fn test_age_entries(&self, key: &str, delta_ms: u64) {
        let mut index = self.index.write().unwrap();
        let Index { entries, lru, .. } = &mut *index;
        if let Some(list) = entries.get_mut(key) {
            for e in list {
                lru.remove(&(!e.retired, e.accessed, e.seq, key.to_owned()));
                let last = e.access.last.load(Ordering::Relaxed);
                e.access
                    .last
                    .store(last.saturating_sub(delta_ms), Ordering::Relaxed);
                e.accessed = e.accessed.saturating_sub(delta_ms);
                lru.insert((!e.retired, e.accessed, e.seq, key.to_owned()));
            }
        }
    }
    #[cfg(test)]
    pub(crate) fn test_accessed_times(&self, key: &str) -> Vec<u64> {
        let index = self.index.read().unwrap();
        index
            .entries
            .get(key)
            .map(|v| v.iter().map(|e| e.accessed).collect())
            .unwrap_or_default()
    }
}

struct FillReservation {
    zone: Arc<Zone>,
    bytes: AtomicU64,
}
impl FillReservation {
    fn grow(&self, additional: u64) {
        self.bytes.fetch_add(additional, Ordering::Relaxed);
    }
    fn take(&self) -> u64 {
        self.bytes.swap(0, Ordering::Relaxed)
    }
}
impl Drop for FillReservation {
    fn drop(&mut self) {
        let held = *self.bytes.get_mut();
        if held > 0 {
            self.zone
                .index
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .reserved -= held;
        }
    }
}

#[cfg(unix)]
struct FillFile {
    file: std::fs::File,
    // Close the file descriptor before releasing reserved disk bytes on cancelled writes.
    _reservation: Arc<FillReservation>,
}
#[cfg(unix)]
impl std::borrow::Borrow<std::fs::File> for FillFile {
    fn borrow(&self) -> &std::fs::File {
        &self.file
    }
}

enum WriterSink {
    #[cfg(not(unix))]
    Tokio(BufWriter<tokio::fs::File>),
    #[cfg(unix)]
    Positional {
        file: Arc<FillFile>,
        offset: u64,
        buf: Vec<u8>,
    },
}

impl WriterSink {
    async fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        match self {
            #[cfg(not(unix))]
            Self::Tokio(writer) => writer.write_all(bytes).await,
            #[cfg(unix)]
            Self::Positional { file, offset, buf } => {
                const CHUNK: usize = 64 * 1024;
                if !buf.is_empty() && buf.len().saturating_add(bytes.len()) >= CHUNK {
                    let flushed = Bytes::from(std::mem::replace(buf, Vec::with_capacity(CHUNK)));
                    let len = flushed.len() as u64;
                    crate::io_uring::fs::write_all_at(file.clone(), *offset, flushed).await?;
                    *offset += len;
                }
                if bytes.len() >= CHUNK {
                    let data = Bytes::copy_from_slice(bytes);
                    let len = data.len() as u64;
                    crate::io_uring::fs::write_all_at(file.clone(), *offset, data).await?;
                    *offset += len;
                } else {
                    buf.extend_from_slice(bytes);
                }
                Ok(())
            }
        }
    }

    async fn flush(&mut self) -> std::io::Result<()> {
        match self {
            #[cfg(not(unix))]
            Self::Tokio(writer) => writer.flush().await,
            #[cfg(unix)]
            Self::Positional { file, offset, buf } => {
                if !buf.is_empty() {
                    let flushed = Bytes::from(std::mem::take(buf));
                    let len = flushed.len() as u64;
                    crate::io_uring::fs::write_all_at(file.clone(), *offset, flushed).await?;
                    *offset += len;
                }
                Ok(())
            }
        }
    }
}

pub(crate) struct Writer {
    zone: Arc<Zone>,
    metadata: Metadata,
    temporary: Option<tempfile::NamedTempFile>,
    file: Option<WriterSink>,
    body: Option<Vec<u8>>,
    reservation: Arc<FillReservation>,
    headroom: u64,
    lock: Option<tokio::sync::OwnedMutexGuard<()>>,
    fill: Option<FillToken>,
    pub expected: Option<u64>,
}
impl Writer {
    pub async fn write(&mut self, bytes: &[u8]) -> Result<()> {
        let size = bytes.len() as u64;
        if size <= self.headroom {
            self.headroom -= size;
        } else {
            let extra = size - self.headroom;
            let batch_want = extra.max((64 * 1024).min(self.zone.max_size() / 4).max(extra));
            let mut unlink = Vec::new();
            let granted = {
                let mut index = self.zone.index.write().unwrap_or_else(|e| e.into_inner());
                let granted = if batch_want > extra
                    && self.zone.evict(&mut index, batch_want, 0, &mut unlink)
                {
                    Some(batch_want)
                } else if self.zone.evict(&mut index, extra, 0, &mut unlink) {
                    Some(extra)
                } else {
                    None
                };
                if let Some(granted) = granted {
                    index.reserved += granted;
                    self.reservation.grow(granted);
                    self.headroom = granted - extra;
                }
                granted
            };
            unlink_paths_async(unlink).await;
            if granted.is_none() {
                anyhow::bail!("cache disk budget exhausted");
            }
        }
        if let Some(buf) = &mut self.body {
            if buf.len().saturating_add(bytes.len()) <= RAM_ENTRY_LIMIT {
                buf.extend_from_slice(bytes);
            } else {
                self.body = None;
            }
        }
        self.file.as_mut().unwrap().write_all(bytes).await?;
        self.metadata.length += size;
        Ok(())
    }
    pub async fn finish(mut self) -> Result<()> {
        ensure!(
            self.expected
                .is_none_or(|expected| expected == self.metadata.length),
            "incomplete cached response"
        );
        let bytes = serde_json::to_vec(&self.metadata)?;
        ensure!(bytes.len() as u64 <= META_LIMIT, "cache metadata too large");
        let file = self.file.as_mut().unwrap();
        file.write_all(&bytes).await?;
        file.write_all(&(bytes.len() as u64).to_le_bytes()).await?;
        file.flush().await?;
        self.file.take();
        let mut path = self.zone.config.path.clone();
        let id = self.metadata.id();
        let mut end = id.len();
        for level in &self.zone.config.levels {
            path.push(&id[end - level..end]);
            end -= level;
        }
        let has_levels = !self.zone.config.levels.is_empty();
        let zone = self.zone.clone();
        let meta = Arc::new(self.metadata.clone());
        let headers = Arc::new(meta.headers()?);
        let temporary = self.temporary.take().unwrap();
        let body = self.body.take();
        let fill = self.fill.take();
        let fill_order = fill.as_ref().map_or(0, |f| f.order);
        let reservation = self.reservation.clone();
        let index_size = bytes.len() as u64 + 256;
        let size = meta.length + bytes.len() as u64 + 8;
        // The blocking job owns the reservation even if its caller is cancelled during publication.
        tokio::task::spawn_blocking(move || -> Result<()> {
            let _fill = fill;
            if has_levels {
                std::fs::create_dir_all(&path)?;
            }
            let mut unlink = Vec::new();
            let result = (|| -> Result<()> {
                let mut index = zone.index.write().unwrap_or_else(|e| e.into_inner());
                let reserved = reservation.take();
                index.reserved -= reserved;
                let superseded = index.global_invalidated > fill_order
                    || index
                        .invalidated
                        .get(&meta.key)
                        .is_some_and(|&inv| inv > fill_order)
                    || meta.resource_ids().any(|res| {
                        index
                            .invalidated_resources
                            .get(res)
                            .is_some_and(|&inv| inv > fill_order)
                    })
                    || index.entries.get(&meta.key).is_some_and(|entries| {
                        entries.iter().any(|entry| {
                            !entry.retired
                                && meta.replaces(&entry.metadata)
                                && (entry.fill_order > fill_order
                                    || (entry.fill_order == 0
                                        && entry.metadata.stored > meta.stored))
                        })
                    });
                if superseded {
                    return Ok(());
                }
                let mut retired_updates = Vec::new();
                let mut dropped_resources = Vec::new();
                let mut removed_idle_vary = false;
                {
                    let Index {
                        entries,
                        lru,
                        used,
                        index_used,
                        ram_used,
                        ..
                    } = &mut *index;
                    if let Some(list) = entries.get_mut(&meta.key) {
                        list.retain_mut(|entry| {
                            if meta.same_vary_fields(&entry.metadata) {
                                return true;
                            }
                            if entry.access.readers.load(Ordering::Acquire) == 0 {
                                removed_idle_vary = true;
                                lru.remove(&(
                                    !entry.retired,
                                    entry.accessed,
                                    entry.seq,
                                    meta.key.clone(),
                                ));
                                *used -= entry.size;
                                *index_used -= entry.index_size;
                                if let Some(b) = &entry.body {
                                    *ram_used -= b.len() as u64;
                                }
                                if !entry.unlinked {
                                    unlink.push(entry.path.clone());
                                }
                                dropped_resources
                                    .extend(entry.metadata.resource_ids().map(str::to_owned));
                                return false;
                            }
                            if !entry.retired {
                                // A lease may still be opening this path. Keep the body and
                                // name intact, but remove the metadata so a crash before the
                                // last reader exits cannot restore the obsolete selector.
                                if let Err(error) = File::options()
                                    .write(true)
                                    .open(&entry.path)
                                    .and_then(|file| file.set_len(entry.metadata.length))
                                {
                                    log::warn!("retiring cache metadata: {error}");
                                    unlink.push(entry.path.clone());
                                }
                                entry.retired = true;
                                retired_updates.push((entry.accessed, entry.seq));
                            }
                            true
                        });
                        if list.is_empty() {
                            entries.remove(&meta.key);
                        }
                    }
                }
                if !dropped_resources.is_empty() {
                    index.cleanup_resources(&meta.key, dropped_resources);
                }
                if !retired_updates.is_empty() || removed_idle_vary {
                    zone.invalidate_before(&mut index, &meta.key, fill_order);
                    zone.generation.fetch_add(1, Ordering::Release);
                }
                for (accessed, seq) in retired_updates {
                    index.lru.remove(&(true, accessed, seq, meta.key.clone()));
                    index.lru.insert((false, accessed, seq, meta.key.clone()));
                }
                ensure!(
                    !index
                        .entries
                        .get(&meta.key)
                        .is_some_and(|entries| entries.iter().any(|entry| !entry.unlinked
                            && meta.replaces(&entry.metadata)
                            && entry.access.readers.load(Ordering::Acquire) > 0)),
                    "cache variant is still being read"
                );
                let (replaced_disk, replaced_index) =
                    index
                        .entries
                        .get(&meta.key)
                        .map_or((0u64, 0u64), |entries| {
                            entries
                                .iter()
                                .filter(|entry| {
                                    meta.replaces(&entry.metadata)
                                        && !(entry.unlinked
                                            && entry.access.readers.load(Ordering::Relaxed) > 0)
                                })
                                .fold((0u64, 0u64), |(d, i), e| (d + e.size, i + e.index_size))
                        });
                path.push(format!("{id}{SUFFIX}"));
                ensure!(
                    zone.evict_with_replacement(
                        &mut index,
                        size,
                        index_size,
                        replaced_disk,
                        replaced_index,
                        Some(&meta),
                        &mut unlink,
                    ),
                    "cache budget exhausted"
                );
                temporary.persist(&path).map_err(|e| e.error)?;
                index.remove_replaced(&meta, &mut unlink);
                let seq = index.alloc_seq();
                let accessed = now();
                index.used += size;
                index.index_used += index_size;
                let mem_body = body.and_then(|buf| {
                    let b_len = buf.len() as u64;
                    (index.ram_used.saturating_add(b_len) <= RAM_ZONE_LIMIT).then(|| {
                        index.ram_used += b_len;
                        Bytes::from(buf)
                    })
                });
                let meta_key = meta.key.clone();
                index.lru.insert((true, accessed, seq, meta_key.clone()));
                index
                    .entries
                    .entry(meta_key.clone())
                    .or_default()
                    .push(Entry {
                        seq,
                        fill_order,
                        retired: false,
                        unlinked: false,
                        headers,
                        access: Arc::new(EntryAccess::new(accessed)),
                        metadata: meta.clone(),
                        body: mem_body,
                        path,
                        size,
                        accessed,
                        index_size,
                    });
                index.index_resources(&meta_key, &meta);
                zone.generation.fetch_add(1, Ordering::Release);
                Ok(())
            })();
            drop(zone);
            unlink_paths(unlink);
            result
        })
        .await??;
        self.lock.take();
        Ok(())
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
        let expires = expires.to_str().ok()?;
        ttl = Some(if let Some(absolute) = expires.strip_prefix('@') {
            Duration::from_millis(
                absolute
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
    if serde_json::to_vec(&meta).ok()?.len() as u64 > META_LIMIT {
        return None;
    }
    Some(meta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header;
    fn config(directory: &std::path::Path) -> ZoneConfig {
        ZoneConfig {
            name: "test".into(),
            path: directory.into(),
            keys_size: 128 * 1024,
            max_size: 256 * 1024,
            inactive: Duration::from_secs(600),
            levels: vec![1, 2],
        }
    }
    fn policy() -> Policy {
        let mut policy = Policy::default();
        policy.valid.insert(200, Duration::from_secs(60));
        policy
    }
    #[test]
    fn cancelling_during_eviction_releases_initial_and_growth_reservations() -> Result<()> {
        use futures::FutureExt;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()?
            .block_on(async {
                for initial in [true, false] {
                    let dir = tempfile::tempdir()?;
                    let zone = Zone::open(&config(dir.path()))?;
                    let h = HeaderMap::new();
                    let meta = |key: &str| metadata(&policy(), digest(key), &h, 200, &h).unwrap();
                    let old_meta = meta("old");
                    let old_meta_len = serde_json::to_vec(&old_meta)?.len() as u64;
                    let mut old = zone.writer(old_meta, None).await?;
                    let size = if initial {
                        // Fill close to max_size so starting `next`'s initial metadata reservation
                        // triggers eviction of `old`.
                        zone.max_size() - old_meta_len - 32
                    } else {
                        // Leave enough room for `next`'s initial metadata reservation, then overflow
                        // on its growth write to trigger eviction of `old`.
                        220 * 1024
                    };
                    old.write(&vec![8; size as usize]).await?;
                    old.finish().await?;
                    let mut next = if initial {
                        None
                    } else {
                        Some(zone.writer(meta("next"), None).await?)
                    };

                    // Keep unlink queued on the only blocking worker until the fill is dropped.
                    let (release, wait) = std::sync::mpsc::channel();
                    let (started, ready) = tokio::sync::oneshot::channel();
                    let busy = tokio::task::spawn_blocking(move || {
                        let _ = started.send(());
                        let _ = wait.recv_timeout(Duration::from_secs(5));
                    });
                    ready.await?;
                    if let Some(writer) = &mut next {
                        assert!(writer.write(&vec![0; 48 * 1024]).now_or_never().is_none());
                    } else {
                        assert!(zone.writer(meta("next"), None).now_or_never().is_none());
                    }
                    drop(next);
                    release.send(())?;
                    busy.await?;
                    tokio::task::spawn_blocking(|| ()).await?;
                    assert_eq!(zone.test_budget(), (0, 0), "initial = {initial}");
                    let mut check = zone.writer(meta("check"), None).await?;
                    check.write(&vec![0; 150 * 1024]).await?;
                    check.finish().await?;
                }
                Ok(())
            })
    }
    #[tokio::test]
    async fn complete_variants_survive_restart_but_partial_fills_never_publish() {
        let directory = tempfile::tempdir().unwrap();
        let config = config(directory.path());
        let zone = Zone::open(&config).unwrap();
        let key = digest("/document");
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::VARY,
            HeaderValue::from_static("Accept-Language"),
        );
        let mut request = HeaderMap::new();
        request.insert(
            http::header::ACCEPT_LANGUAGE,
            HeaderValue::from_static("en"),
        );
        let meta = metadata(&policy(), key.clone(), &request, 200, &headers).unwrap();
        let mut partial = zone.writer(meta.clone(), None).await.unwrap();
        partial.write(b"partial").await.unwrap();
        drop(partial);
        assert!(zone.lookup(&key, &request).await.is_none());
        let mut writer = zone.writer(meta, None).await.unwrap();
        writer.expected = Some(8);
        writer.write(b"complete").await.unwrap();
        writer.finish().await.unwrap();
        assert!(zone.lookup(&key, &request).await.unwrap().fresh);
        let mut other = request.clone();
        other.insert(
            http::header::ACCEPT_LANGUAGE,
            HeaderValue::from_static("fr"),
        );
        assert!(zone.lookup(&key, &other).await.is_none());
        #[cfg(unix)]
        let inherited_owner = {
            assert!(Zone::open(&config).is_err());
            zone._owner.try_clone().unwrap()
        };
        drop(zone);
        let restored = Zone::open(&config).unwrap();
        #[cfg(unix)]
        drop(inherited_owner);
        let mut hit = restored.lookup(&key, &request).await.unwrap();
        use tokio::io::AsyncReadExt;
        let mut body = vec![0; hit.metadata.length as usize];
        hit.file.read_exact(&mut body).await.unwrap();
        assert_eq!(body, b"complete");
        let mut truncated = restored
            .writer(
                metadata(&policy(), digest("/broken"), &request, 200, &headers).unwrap(),
                None,
            )
            .await
            .unwrap();
        truncated.expected = Some(10);
        truncated.write(b"short").await.unwrap();
        assert!(truncated.finish().await.is_err());
        assert!(
            restored
                .lookup(&digest("/broken"), &request)
                .await
                .is_none()
        );
        assert_eq!(restored.index.read().unwrap().reserved, 0);
    }
    #[tokio::test]
    async fn changed_vary_fields_retire_conflicting_variants_without_unpinning_readers() {
        let directory = tempfile::tempdir().unwrap();
        let config = config(directory.path());
        let zone = Zone::open(&config).unwrap();
        let key = digest("/changing-vary");
        let mut request = HeaderMap::new();
        request.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static("en"));
        let mut headers = HeaderMap::new();
        let mut writer = zone
            .writer(
                metadata(&policy(), key.clone(), &request, 200, &headers).unwrap(),
                None,
            )
            .await
            .unwrap();
        writer.write(b"generic").await.unwrap();
        writer.finish().await.unwrap();
        let mut pinned = zone.lookup(&key, &request).await.unwrap();
        headers.insert(header::VARY, HeaderValue::from_static("Accept-Language"));
        let mut writer = zone
            .writer(
                metadata(&policy(), key.clone(), &request, 200, &headers).unwrap(),
                None,
            )
            .await
            .unwrap();
        writer.write(b"blocked").await.unwrap();
        assert!(writer.finish().await.is_err());
        assert!(zone.lookup(&key, &request).await.is_none());
        let mut old_body = [0; 7];
        tokio::io::AsyncReadExt::read_exact(&mut pinned.file, &mut old_body)
            .await
            .unwrap();
        assert_eq!(&old_body, b"generic");
        assert!(zone.index.read().unwrap().used > 0);
        drop(pinned);
        for language in ["en", "fr"] {
            request.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static(language));
            let mut writer = zone
                .writer(
                    metadata(&policy(), key.clone(), &request, 200, &headers).unwrap(),
                    None,
                )
                .await
                .unwrap();
            writer.write(language.as_bytes()).await.unwrap();
            writer.finish().await.unwrap();
        }
        assert_eq!(zone.index.read().unwrap().entries[&key].len(), 2);
        request.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static("de"));
        assert!(zone.lookup(&key, &request).await.is_none());
        drop(zone);
        let zone = Zone::open(&config).unwrap();
        assert!(zone.lookup(&key, &request).await.is_none());
        headers.clear();
        let mut writer = zone
            .writer(
                metadata(&policy(), key.clone(), &request, 200, &headers).unwrap(),
                None,
            )
            .await
            .unwrap();
        writer.write(b"generic-again").await.unwrap();
        writer.finish().await.unwrap();
        drop(zone);
        let zone = Zone::open(&config).unwrap();
        assert_eq!(zone.index.read().unwrap().entries[&key].len(), 1);
        for language in ["en", "fr", "de"] {
            request.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static(language));
            let mut hit = zone.lookup(&key, &request).await.unwrap();
            let mut bytes = vec![0; hit.metadata.length as usize];
            tokio::io::AsyncReadExt::read_exact(&mut hit.file, &mut bytes)
                .await
                .unwrap();
            assert_eq!(bytes, b"generic-again");
        }
        assert_eq!(zone.index.read().unwrap().reserved, 0);
    }
    #[tokio::test]
    async fn small_frame_fills_flush_body_and_footer_before_publication() {
        let directory = tempfile::tempdir().unwrap();
        let config = config(directory.path());
        let zone = Zone::open(&config).unwrap();
        let headers = HeaderMap::new();
        let key = digest("/small-frames");
        let body = (0..70 * 1024).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let mut writer = zone
            .writer(
                metadata(&policy(), key.clone(), &headers, 200, &headers).unwrap(),
                None,
            )
            .await
            .unwrap();
        writer.expected = Some(body.len() as u64);
        for frame in body.chunks(511) {
            writer.write(frame).await.unwrap();
        }
        assert!(zone.lookup(&key, &headers).await.is_none());
        writer.finish().await.unwrap();
        drop(zone);
        let zone = Zone::open(&config).unwrap();
        let mut hit = zone.lookup(&key, &headers).await.unwrap();
        let mut actual = vec![0; hit.metadata.length as usize];
        tokio::io::AsyncReadExt::read_exact(&mut hit.file, &mut actual)
            .await
            .unwrap();
        assert_eq!(actual, body);
    }
    #[tokio::test]
    async fn active_readers_pin_a_complete_variant_until_replacement_is_safe() {
        let directory = tempfile::tempdir().unwrap();
        let zone = Zone::open(&config(directory.path())).unwrap();
        let headers = HeaderMap::new();
        let key = digest("/replaced");
        let mut first = zone
            .writer(
                metadata(&policy(), key.clone(), &headers, 200, &headers).unwrap(),
                None,
            )
            .await
            .unwrap();
        first.write(&vec![b'a'; 32 * 1024]).await.unwrap();
        first.finish().await.unwrap();
        let mut old = zone.lookup(&key, &headers).await.unwrap();
        let mut replacement = zone
            .writer(
                metadata(&policy(), key.clone(), &headers, 200, &headers).unwrap(),
                None,
            )
            .await
            .unwrap();
        replacement.write(b"new").await.unwrap();
        assert!(replacement.finish().await.is_err());
        use tokio::io::AsyncReadExt;
        let mut bytes = vec![0; old.metadata.length as usize];
        old.file.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, vec![b'a'; 32 * 1024]);
        drop(old);
        let mut replacement = zone
            .writer(
                metadata(&policy(), key.clone(), &headers, 200, &headers).unwrap(),
                None,
            )
            .await
            .unwrap();
        replacement.write(b"new").await.unwrap();
        replacement.finish().await.unwrap();
        let mut current = zone.lookup(&key, &headers).await.unwrap();
        let mut bytes = vec![0; current.metadata.length as usize];
        current.file.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"new");
        assert_eq!(zone.index.read().unwrap().entries[&key].len(), 1);
    }
    #[tokio::test]
    async fn concurrent_fills_share_a_disk_budget_and_release_it_on_cancellation() {
        let directory = tempfile::tempdir().unwrap();
        let zone = Zone::open(&config(directory.path())).unwrap();
        let request = HeaderMap::new();
        let meta = |key: &str| metadata(&policy(), digest(key), &request, 200, &request).unwrap();
        let mut first = zone.writer(meta("first"), None).await.unwrap();
        let mut second = zone.writer(meta("second"), None).await.unwrap();
        first.write(&vec![0; 160 * 1024]).await.unwrap();
        assert!(second.write(&vec![0; 160 * 1024]).await.is_err());
        drop(first);
        second.write(&vec![0; 160 * 1024]).await.unwrap();
        drop(second);
        assert_eq!(zone.index.read().unwrap().reserved, 0);
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }
    #[test]
    fn private_and_partial_responses_are_not_shared_and_origin_ttl_wins() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("cache-control", "private, max-age=60"),
            ("cache-control", "no-store"),
            ("cache-control", "no-cache"),
            ("set-cookie", "session=secret"),
            ("vary", "*"),
            ("x-accel-expires", "0"),
        ] {
            headers.clear();
            headers.insert(
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            );
            assert!(metadata(&policy(), digest("key"), &HeaderMap::new(), 200, &headers).is_none());
        }
        headers.clear();
        assert!(metadata(&policy(), digest("key"), &HeaderMap::new(), 206, &headers).is_none());
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("max-age=1, s-maxage=5"),
        );
        let meta = metadata(&policy(), digest("key"), &HeaderMap::new(), 200, &headers).unwrap();
        assert_eq!(meta.expires - meta.stored, 5000);
    }

    #[tokio::test]
    async fn slow_older_fill_cannot_overwrite_newer_completed_entry() {
        let directory = tempfile::tempdir().unwrap();
        let zone = Zone::open(&config(directory.path())).unwrap();
        let key = digest("/item");
        let req = HeaderMap::new();
        let resp = HeaderMap::new();

        // Older request begins first, pauses before finishing.
        let token1 = zone.begin_fill();
        let meta1 = metadata(&policy(), key.clone(), &req, 200, &resp).unwrap();
        let mut w1 = zone
            .writer_with_fill(meta1, None, Some(token1))
            .await
            .unwrap();
        w1.write(b"version1").await.unwrap();

        // Newer request begins second and finishes first.
        let token2 = zone.begin_fill();
        let meta2 = metadata(&policy(), key.clone(), &req, 200, &resp).unwrap();
        let mut w2 = zone
            .writer_with_fill(meta2, None, Some(token2))
            .await
            .unwrap();
        w2.write(b"version2").await.unwrap();
        w2.finish().await.unwrap();

        let hit = zone.lookup_in_memory(&key, &req).unwrap().1;
        assert_eq!(hit.body.as_ref(), b"version2");

        // Older request finishes afterwards and must not regress the cached entry.
        w1.finish().await.unwrap();
        let hit_after = zone.lookup_in_memory(&key, &req).unwrap().1;
        assert_eq!(hit_after.body.as_ref(), b"version2");
    }

    #[tokio::test]
    async fn eviction_does_not_allow_an_older_fill_to_republish_stale_data() {
        let directory = tempfile::tempdir().unwrap();
        let zone = Zone::open(&config(directory.path())).unwrap();
        let key = digest("/item");
        let headers = HeaderMap::new();
        let older = zone.begin_fill();
        let make = |key| metadata(&policy(), key, &headers, 200, &headers).unwrap();
        let mut newer = zone.writer(make(key.clone()), None).await.unwrap();
        newer.write(b"current").await.unwrap();
        newer.finish().await.unwrap();
        assert!(zone.lookup(&key, &headers).await.is_some());

        let mut pressure = zone.writer(make(digest("/large")), None).await.unwrap();
        let capacity = zone.config.max_size - zone.test_budget().1;
        pressure.write(&vec![0; capacity as usize]).await.unwrap();
        assert!(zone.lookup(&key, &headers).await.is_none());
        drop(pressure);

        let mut delayed = zone
            .writer_with_fill(make(key.clone()), None, Some(older))
            .await
            .unwrap();
        delayed.write(b"outdated").await.unwrap();
        delayed.finish().await.unwrap();
        assert!(zone.lookup(&key, &headers).await.is_none());
        assert_eq!(zone.test_budget(), (0, 0));
        let mut next = zone.writer(make(key.clone()), None).await.unwrap();
        next.write(b"fresh").await.unwrap();
        next.finish().await.unwrap();
        assert_eq!(
            zone.lookup_in_memory(&key, &headers).unwrap().1.body,
            "fresh"
        );
    }

    #[tokio::test]
    async fn invalidate_removes_cached_entry_and_blocks_inflight_older_fill() {
        let directory = tempfile::tempdir().unwrap();
        let zone = Zone::open(&config(directory.path())).unwrap();
        let key = digest("/doc");
        let req = HeaderMap::new();
        let resp = HeaderMap::new();

        let meta = metadata(&policy(), key.clone(), &req, 200, &resp).unwrap();
        let mut w = zone.writer(meta, None).await.unwrap();
        w.write(b"version1").await.unwrap();
        w.finish().await.unwrap();
        let gen_before = zone.generation();
        assert!(zone.lookup_in_memory(&key, &req).is_some());

        // Start a slow fill before PUT invalidates.
        let slow_token = zone.begin_fill();
        let slow_meta = metadata(&policy(), key.clone(), &req, 200, &resp).unwrap();
        let mut slow_w = zone
            .writer_with_fill(slow_meta, None, Some(slow_token))
            .await
            .unwrap();
        slow_w.write(b"stale-fill").await.unwrap();

        zone.invalidate(&key);
        assert!(zone.generation() > gen_before);
        assert!(zone.lookup_in_memory(&key, &req).is_none());
        assert!(zone.lookup(&key, &req).await.is_none());

        // Pre-PUT slow fill finishes later and must not repopulate stale content.
        slow_w.finish().await.unwrap();
        assert!(zone.lookup_in_memory(&key, &req).is_none());
        assert!(zone.lookup(&key, &req).await.is_none());
    }

    #[tokio::test]
    async fn invalidate_with_active_reader_unlinks_disk_entry_so_restart_never_resurrects_old_value()
     {
        use tokio::io::AsyncReadExt;

        let directory = tempfile::tempdir().unwrap();
        let cfg = config(directory.path());
        let zone = Zone::open(&cfg).unwrap();
        let key = digest("/large");
        let req = HeaderMap::new();
        let resp = HeaderMap::new();

        let payload = vec![b'1'; 96 * 1024];
        let meta = metadata(&policy(), key.clone(), &req, 200, &resp).unwrap();
        let mut w = zone.writer(meta, None).await.unwrap();
        w.write(&payload).await.unwrap();
        w.finish().await.unwrap();

        // Pin an active reader streaming v1 while PUT invalidates the key.
        let mut active_hit = zone.lookup(&key, &req).await.unwrap();
        zone.invalidate(&key);

        // New lookups immediately miss, while the active reader finishes reading v1 cleanly.
        assert!(zone.lookup(&key, &req).await.is_none());
        let mut got = vec![0u8; payload.len()];
        active_hit.file.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload);
        drop(active_hit);

        // Restarting (reopening the zone from disk) must NOT resurrect invalidated v1.
        drop(zone);
        let restarted = Zone::open(&cfg).unwrap();
        assert!(
            restarted.lookup(&key, &req).await.is_none(),
            "invalidated entry with active reader resurrected after restart"
        );
    }

    #[test]
    fn apparent_age_from_date_expires_stale_origin_response_and_reduces_remaining_ttl() {
        let past_150s = SystemTime::now() - Duration::from_secs(150);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::DATE,
            HeaderValue::from_str(&httpdate::fmt_http_date(past_150s)).unwrap(),
        );
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("max-age=60"),
        );
        // Already expired by 90s even without an Age header; must not be cached.
        assert!(
            metadata(
                &policy(),
                digest("expired"),
                &HeaderMap::new(),
                200,
                &headers
            )
            .is_none()
        );

        // Date 20s in the past with max-age=60 leaves ~40s TTL and reports initial age ~20s.
        let past_20s = SystemTime::now() - Duration::from_secs(20);
        headers.insert(
            header::DATE,
            HeaderValue::from_str(&httpdate::fmt_http_date(past_20s)).unwrap(),
        );
        let meta = metadata(
            &policy(),
            digest("partial"),
            &HeaderMap::new(),
            200,
            &headers,
        )
        .unwrap();
        let ttl_secs = (meta.expires - meta.stored) / 1000;
        assert!(
            (38..=41).contains(&ttl_secs),
            "expected ~40s remaining TTL, got {ttl_secs}s"
        );
        let age = initial_age(&headers, meta.stored);
        assert!(
            (19..=22).contains(&age),
            "expected ~20s initial age, got {age}s"
        );

        // Without Date the receipt time anchors the Expires lifetime, but Age still applies.
        headers.clear();
        let expires = SystemTime::now() + Duration::from_secs(60);
        headers.insert(
            header::EXPIRES,
            HeaderValue::from_str(&httpdate::fmt_http_date(expires)).unwrap(),
        );
        headers.insert(header::AGE, HeaderValue::from_static("90"));
        assert!(metadata(&policy(), digest("old"), &HeaderMap::new(), 200, &headers).is_none());
    }

    #[tokio::test]
    async fn zone_open_discards_legacy_disk_entries_missing_resource_index() {
        let directory = tempfile::tempdir().unwrap();
        let cfg = config(directory.path());
        let zone = Zone::open(&cfg).unwrap();
        let req = HeaderMap::new();
        let resp = HeaderMap::new();

        // Write a legacy entry with `resource: None` (simulating an older binary on disk).
        let legacy_key = digest("http://svc:80/catalog|en");
        let mut legacy_meta = metadata(&policy(), legacy_key.clone(), &req, 200, &resp).unwrap();
        legacy_meta.resource = None;
        let mut w_legacy = zone.writer(legacy_meta, None).await.unwrap();
        w_legacy.write(b"legacy-en-v1").await.unwrap();
        w_legacy.finish().await.unwrap();

        // Write two modern custom-key entries sharing a canonical resource digest.
        let shared_resource = digest("http\0example.test\0svc:80\0/catalog");
        let modern_en = digest("http://svc:80/catalog|modern-en");
        let modern_fr = digest("http://svc:80/catalog|modern-fr");
        for (key, body) in [(modern_en.clone(), b"en-v1"), (modern_fr.clone(), b"fr-v1")] {
            let mut meta = metadata(&policy(), key, &req, 200, &resp).unwrap();
            meta.resource = Some(shared_resource.clone());
            let mut w = zone.writer(meta, None).await.unwrap();
            w.write(body).await.unwrap();
            w.finish().await.unwrap();
        }
        drop(zone);

        // Reopen (simulating binary upgrade): legacy entry without `resource` must be discarded.
        let upgraded = Zone::open(&cfg).unwrap();
        assert!(
            upgraded.lookup(&legacy_key, &req).await.is_none(),
            "legacy cache entry lacking resource index must be invalidated on upgrade"
        );
        // Modern entries with `resource` survive restart AND invalidate together by resource.
        assert!(upgraded.lookup(&modern_en, &req).await.is_some());
        assert!(upgraded.lookup(&modern_fr, &req).await.is_some());
        upgraded.invalidate_resource(&shared_resource);
        assert!(upgraded.lookup(&modern_en, &req).await.is_none());
        assert!(upgraded.lookup(&modern_fr, &req).await.is_none());
    }

    #[tokio::test]
    async fn vary_change_while_reader_active_never_resurrects_retired_entry_after_restart() {
        use tokio::io::AsyncReadExt;

        let directory = tempfile::tempdir().unwrap();
        let cfg = config(directory.path());
        let zone = Zone::open(&cfg).unwrap();
        let key = digest("/catalog-vary-restart");

        let mut req_de = HeaderMap::new();
        req_de.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static("de"));
        let resp_old = HeaderMap::new();
        let mut w_old = zone
            .writer(
                metadata(&policy(), key.clone(), &req_de, 200, &resp_old).unwrap(),
                None,
            )
            .await
            .unwrap();
        w_old.write(b"OLD-CATALOG").await.unwrap();
        w_old.finish().await.unwrap();

        // Slow reader pins the old entry while origin introduces Vary: Accept-Language.
        let mut slow_reader = zone.lookup(&key, &req_de).await.unwrap();
        let mut resp_new = HeaderMap::new();
        resp_new.insert(header::VARY, HeaderValue::from_static("Accept-Language"));
        let mut w_new = zone
            .writer(
                metadata(&policy(), key.clone(), &req_de, 200, &resp_new).unwrap(),
                None,
            )
            .await
            .unwrap();
        w_new.write(b"NEW-DE").await.unwrap();
        assert!(w_new.finish().await.is_err());

        // In-memory lookups immediately miss while slow reader finishes streaming OLD-CATALOG.
        assert!(zone.lookup(&key, &req_de).await.is_none());
        // Reopen the disk image as it would look after a process exit without Drop.
        let crash = tempfile::tempdir().unwrap();
        for path in zone.test_entry_paths(&key) {
            std::fs::copy(&path, crash.path().join(path.file_name().unwrap())).unwrap();
        }
        let recovered = Zone::open(&config(crash.path())).unwrap();
        assert!(recovered.lookup(&key, &req_de).await.is_none());
        let mut got = vec![0u8; 11];
        slow_reader.file.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"OLD-CATALOG");

        // Close the slow reader, then restart cleanly WITHOUT any intervening fill.
        drop(slow_reader);
        assert_eq!(zone.test_budget().0, 0);
        drop(zone);

        let restarted = Zone::open(&cfg).unwrap();
        assert!(
            restarted.lookup(&key, &req_de).await.is_none(),
            "retired pre-Vary entry must never be resurrected after restart"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cancelling_during_write_keeps_reservation_until_pending_write_finishes() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let directory = tempfile::tempdir().unwrap();
            let zone = Zone::open(&config(directory.path())).unwrap();
            let headers = HeaderMap::new();
            let meta = metadata(&policy(), digest("/cancel-fill"), &headers, 200, &headers).unwrap();
            let meta_len = serde_json::to_vec(&meta).unwrap().len() as u64;
            let mut writer = zone.writer(meta, None).await.unwrap();
            let reserved_before = zone.test_budget().1;
            assert!(reserved_before >= meta_len + 8 && reserved_before < META_LIMIT);

            // Occupy the single blocking worker so the 64 KiB positional write queues
            // deterministically and races with dropping the write future.
            let (release, wait) = std::sync::mpsc::channel();
            let (started, busy) = tokio::sync::oneshot::channel();
            let worker = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                wait.recv_timeout(Duration::from_secs(10)).ok();
            });
            busy.await.unwrap();

            let payload = vec![b'z'; 64 * 1024];
            let mut write_fut = Box::pin(writer.write(&payload));
            assert!(futures::poll!(&mut write_fut).is_pending());
            let reserved_during = zone.test_budget().1;
            assert!(reserved_during >= reserved_before + 64 * 1024);

            // Cancel the write and drop the Writer while the queued disk write is still pending.
            drop(write_fut);
            drop(writer);
            assert_eq!(
                zone.test_budget().1,
                reserved_during,
                "disk reservation must stay held until the queued positional write finishes and closes its fd"
            );

            release.send(()).unwrap();
            worker.await.unwrap();
            // Drain the single blocking worker to guarantee the queued write has dropped FillFile.
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert_eq!(zone.test_budget(), (0, 0));
        });
    }

    #[tokio::test]
    async fn refreshing_existing_entry_does_not_evict_unrelated_entries() {
        let directory = tempfile::tempdir().unwrap();
        let headers = HeaderMap::new();
        let key_a = digest("/a");
        let key_b = digest("/b");
        let sample_meta = metadata(&policy(), key_a.clone(), &headers, 200, &headers).unwrap();
        let entry_index_size = serde_json::to_vec(&sample_meta).unwrap().len() as u64 + 256;

        // Allow exactly 2 entries in the index budget (`keys_size`). Refreshing `/b`
        // replaces its own index entry and must NOT evict older `/a`.
        let mut cfg = config(directory.path());
        cfg.keys_size = entry_index_size * 2 + 32;
        let zone = Zone::open(&cfg).unwrap();

        let mut wa = zone
            .writer(
                metadata(&policy(), key_a.clone(), &headers, 200, &headers).unwrap(),
                None,
            )
            .await
            .unwrap();
        wa.write(b"alpha").await.unwrap();
        wa.finish().await.unwrap();

        let mut wb1 = zone
            .writer(
                metadata(&policy(), key_b.clone(), &headers, 200, &headers).unwrap(),
                None,
            )
            .await
            .unwrap();
        wb1.write(b"beta-v1").await.unwrap();
        wb1.finish().await.unwrap();

        // Age `/a` so it would be the LRU victim if refresh over-counted index_used.
        zone.test_age_entries(&key_a, 10_000);

        let mut wb2 = zone
            .writer(
                metadata(&policy(), key_b.clone(), &headers, 200, &headers).unwrap(),
                None,
            )
            .await
            .unwrap();
        wb2.write(b"beta-v2").await.unwrap();
        wb2.finish().await.unwrap();

        assert_eq!(
            zone.lookup_in_memory(&key_a, &headers)
                .expect("unrelated entry /a must survive refresh of /b")
                .1
                .body
                .as_ref(),
            b"alpha"
        );
        assert_eq!(
            zone.lookup_in_memory(&key_b, &headers)
                .unwrap()
                .1
                .body
                .as_ref(),
            b"beta-v2"
        );
    }

    #[test]
    #[ignore]
    fn bench_cache_concurrent_memory_hits() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let zone = Zone::open(&config(dir.path())).unwrap();
        let headers = HeaderMap::new();
        let keys: Vec<String> = (0..64).map(|i| digest(&format!("/hot/{i}"))).collect();
        rt.block_on(async {
            for k in &keys {
                let meta = metadata(&policy(), k.clone(), &headers, 200, &headers).unwrap();
                let mut w = zone.writer(meta, None).await.unwrap();
                w.write(b"cached-response-payload-bytes").await.unwrap();
                w.finish().await.unwrap();
            }
        });
        let keys = Arc::new(keys);
        let threads = 8usize;
        let ops_per_thread = 50_000usize;
        let start = std::time::Instant::now();
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let zone = zone.clone();
                let keys = keys.clone();
                std::thread::spawn(move || {
                    let req = HeaderMap::new();
                    let mut hits = 0usize;
                    for i in 0..ops_per_thread {
                        let k = &keys[(t * 7 + i) & 63];
                        if zone.lookup_in_memory(k, &req).is_some() {
                            hits += 1;
                        }
                    }
                    hits
                })
            })
            .collect();
        let total_hits: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
        let elapsed = start.elapsed();
        assert_eq!(total_hits, threads * ops_per_thread);
        let ops = (threads * ops_per_thread) as f64;
        println!(
            "BENCH cache_concurrent_memory_hits_8t: total={:.3} ms ({:.4} us/op, {:.2} Mops/s)",
            elapsed.as_secs_f64() * 1e3,
            elapsed.as_secs_f64() * 1e6 / ops,
            ops / elapsed.as_secs_f64() / 1e6
        );
    }

    #[tokio::test]
    async fn compact_metadata_caches_large_headers_preserves_non_utf8_and_reads_legacy_arrays() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path());
        let zone = Zone::open(&cfg).unwrap();

        // 1. ~32 KiB of ASCII headers (previously ~112 KiB as JSON int array -> rejected!) now caches cleanly.
        let mut big_headers = HeaderMap::new();
        for i in 0..32 {
            big_headers.insert(
                HeaderName::from_bytes(format!("x-hdr-{i:02}").as_bytes()).unwrap(),
                HeaderValue::from_str(&"a".repeat(1000)).unwrap(),
            );
        }
        // Include non-UTF-8 obs-text header & Vary value to verify base64 fallback round-trip.
        let obs_val = HeaderValue::from_bytes(b"latin-\xff-\xfe-end").unwrap();
        big_headers.insert(HeaderName::from_static("x-obs"), obs_val.clone());
        big_headers.insert(header::VARY, HeaderValue::from_static("x-vary-obs"));
        let mut req_headers = HeaderMap::new();
        req_headers.insert(HeaderName::from_static("x-vary-obs"), obs_val.clone());

        let key = digest("/large-headers");
        let meta = metadata(&policy(), key.clone(), &req_headers, 200, &big_headers)
            .expect("32 KiB headers must fit compactly within 64 KiB META_LIMIT");
        let serialized = serde_json::to_vec(&meta).unwrap();
        assert!(
            serialized.len() < 40 * 1024,
            "compact metadata unexpectedly bloated: {} bytes",
            serialized.len()
        );
        let mut w = zone.writer(meta, None).await.unwrap();
        w.write(b"ok").await.unwrap();
        w.finish().await.unwrap();
        drop(zone);

        let reopened = Zone::open(&cfg).unwrap();
        let hit = reopened
            .lookup(&key, &req_headers)
            .await
            .expect("entry with large + non-UTF-8 headers must reload after restart");
        assert_eq!(hit.headers.get("x-obs"), Some(&obs_val));
        assert_eq!(
            hit.headers.get("x-hdr-31").unwrap().as_bytes(),
            "a".repeat(1000).as_bytes()
        );

        // 2. Backwards compatibility: deserialize legacy Vec<u8> integer arrays for headers & vary.
        let legacy_json = serde_json::json!({
            "key": digest("/legacy"),
            "resource": digest("/legacy"),
            "client_resource": digest("/legacy"),
            "generation": [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16],
            "vary": [["accept-encoding", [[103, 122, 105, 112]]]],
            "status": 200,
            "headers": [["content-type", [116, 101, 120, 116, 47, 112, 108, 97, 105, 110]]],
            "forbids_stale": false,
            "length": 5,
            "stored": 1000,
            "expires": 60000
        });
        let legacy: Metadata = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(legacy.headers[0].1, b"text/plain");
        assert_eq!(legacy.vary[0].1[0], b"gzip");
    }

    #[tokio::test]
    async fn concurrent_fills_reserve_actual_metadata_size_not_fixed_64k() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = config(dir.path());
        cfg.max_size = 128 * 1024; // Previously only allowed 1 concurrent fill (64 KiB each).
        let zone = Zone::open(&cfg).unwrap();
        let h = HeaderMap::new();
        let mut writers = Vec::new();
        for i in 0..10 {
            let meta = metadata(&policy(), digest(&format!("/c/{i}")), &h, 200, &h).unwrap();
            writers.push(zone.writer(meta, None).await.expect("fill must fit budget"));
        }
        assert!(
            zone.test_budget().1 < 16 * 1024,
            "10 small concurrent fills reserved {} bytes (expected << 64 KiB each)",
            zone.test_budget().1
        );
        drop(writers);
        assert_eq!(zone.test_budget(), (0, 0));
    }
}
