mod codec;
mod index;
mod io;
#[cfg(test)]
mod tests;

use super::ZoneConfig;
use anyhow::{Context, Result, ensure};
use codec::{SUFFIX, meta_limit};
use http::{HeaderMap, HeaderName};
use index::{Entry, Index};
use io::unlink_paths;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::PathBuf,
    sync::{
        Arc, RwLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(test)]
pub(crate) use codec::metadata;
pub(crate) use codec::{Metadata, forbids_stale, initial_age, metadata_with_policy_headers};
pub(crate) use index::{EntryAccess, FillToken, Hit, MemoryHit, ReaderLease};
pub(crate) use io::Writer;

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
    let mut buf = [0u8; 64];
    for (i, &byte) in sum.iter().enumerate() {
        buf[i * 2] = HEX[(byte >> 4) as usize];
        buf[i * 2 + 1] = HEX[(byte & 0x0f) as usize];
    }
    String::from_utf8(buf.to_vec()).expect("hex ASCII is valid UTF-8")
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
                        let meta = entry.metadata.clone();
                        let entry_key = entry.metadata.key.clone();
                        index.usage.insert_entry(&entry_key, &entry);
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
                    length <= meta_limit() && length <= size - 8,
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
        self.evict_with_replacement(index, disk, memory, 0, 0, None, &[], unlink)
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
        replaced_seqs: &[u64],
        unlink: &mut Vec<PathBuf>,
    ) -> bool {
        let max_size = self.max_size();
        let keys_size = self.keys_size();
        // Never wipe existing entries for a new fill request that cannot fit even an empty zone.
        // When shrinking a zone (`disk == 0 && memory == 0`), always proceed to partial eviction
        // even if active in-flight reservations temporarily exceed the new `max_size`.
        if (disk > 0 || memory > 0)
            && (index.reserved.saturating_add(disk) > max_size || memory > keys_size)
        {
            return false;
        }
        let fits = |index: &Index| {
            index
                .usage
                .used
                .saturating_sub(replaced_disk)
                .saturating_add(index.reserved)
                .saturating_add(disk)
                <= max_size
                && index
                    .usage
                    .index_used
                    .saturating_sub(replaced_memory)
                    .saturating_add(memory)
                    <= keys_size
        };
        if fits(index) {
            return true;
        }
        let is_replaced = |key: &str, entry: &Entry| {
            replacing.is_some_and(|meta| meta.key == key && replaced_seqs.contains(&entry.seq))
        };
        // Pre-check whether evicting all unpinned entries can satisfy the request
        // (except when shrinking a zone with disk == 0 && memory == 0, where partial
        // eviction is still desirable to bring usage back down).
        if disk > 0 || memory > 0 {
            let need_disk = index
                .usage
                .used
                .saturating_sub(replaced_disk)
                .saturating_add(index.reserved)
                .saturating_add(disk)
                .saturating_sub(max_size);
            let need_mem = index
                .usage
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
        for lru_key in &index.usage.lru {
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
            index.usage.used -= entry.size;
            index.usage.index_used -= entry.index_size;
            if let Some(b) = &entry.body {
                index.usage.ram_used -= b.len() as u64;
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
            index.usage.lru.remove(&k);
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
                let Index { entries, usage, .. } = &mut *index;
                if let Some(list) = entries.get_mut(key) {
                    if let Some(pos) = list.iter().position(|entry| {
                        entry.seq == seq
                            && entry.retired
                            && entry.access.readers.load(Ordering::Acquire) == 0
                    }) {
                        let entry = list.swap_remove(pos);
                        usage.remove_entry(key, &entry, true, &mut unlink, &mut dropped_resources);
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

    #[inline]
    fn with_live_entry<T>(
        &self,
        key: &str,
        headers: &HeaderMap,
        bucket_ms: u64,
        require_fresh: bool,
        require_body: bool,
        extract: impl Fn(&Entry, u64) -> Option<T>,
    ) -> Option<T> {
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
            if (require_body && entry.body.is_none())
                || (require_fresh && now_ms >= entry.metadata.expires)
                || !entry.access.touch(now_ms, inactive_ms)
            {
                return None;
            }
            if entry.accessed / bucket_ms == now_ms / bucket_ms {
                return extract(entry, epoch);
            }
        }
        let mut index = self.index.write().unwrap_or_else(|e| e.into_inner());
        let epoch = self.generation.load(Ordering::Acquire);
        let Index { entries, usage, .. } = &mut *index;
        let entry = entries
            .get_mut(key)?
            .iter_mut()
            .find(|e| !e.retired && e.metadata.matches(headers))?;
        if (require_body && entry.body.is_none())
            || (require_fresh && now_ms >= entry.metadata.expires)
            || !entry.access.touch(now_ms, inactive_ms)
        {
            return None;
        }
        usage.refresh_lru(key, entry, now_ms, bucket_ms);
        extract(entry, epoch)
    }

    pub async fn lookup(self: &Arc<Self>, key: &str, headers: &HeaderMap) -> Option<Hit> {
        let (metadata, cached_headers, path, lease) =
            self.with_live_entry(key, headers, 1000, false, false, |entry, _| {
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
            })?;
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
        self.with_live_entry(key, headers, 1000, true, true, |entry, epoch| {
            Some((
                epoch,
                MemoryHit {
                    access: entry.access.clone(),
                    headers: entry.headers.clone(),
                    metadata: entry.metadata.clone(),
                    body: entry.body.clone()?,
                },
            ))
        })
    }

    pub fn inactive_ms(&self) -> u64 {
        self.inactive_ms.load(Ordering::Relaxed)
    }

    /// Refreshes access time for a live, non-inactive, non-expired cached variant.
    /// Returns `false` if the entry is missing, retired, expired, or already past
    /// `inactive` TTL (preventing worker hot-caches from resurrecting inactive entries).
    pub fn touch_in_memory(&self, key: &str, headers: &HeaderMap) -> bool {
        let bucket_ms =
            crate::cache::cache_touch_bucket_ms().min((self.inactive_ms() / 2).max(100));
        self.with_live_entry(key, headers, bucket_ms, true, false, |_, _| Some(()))
            .is_some()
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
        let max_locks = (self.keys_size() / 256).max(1);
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
        index
            .invalidated
            .record(key, order, limit, &mut index.global_invalidated);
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
                let limit = ((self.keys_size() / 256) as usize).max(64);
                let Index {
                    invalidated_resources,
                    global_invalidated,
                    ..
                } = &mut *index;
                invalidated_resources.record(resource, seq, limit, global_invalidated);
            }
            if changed {
                self.generation.fetch_add(1, Ordering::Release);
            }
        }
        unlink_paths(unlink);
    }

    #[cfg(test)]
    pub(crate) fn test_budget(&self) -> (u64, u64) {
        let index = self.index.read().unwrap();
        (index.usage.used, index.reserved)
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
        let Index { entries, usage, .. } = &mut *index;
        if let Some(list) = entries.get_mut(key) {
            for e in list {
                usage
                    .lru
                    .remove(&(!e.retired, e.accessed, e.seq, key.to_owned()));
                let last = e.access.last.load(Ordering::Relaxed);
                e.access
                    .last
                    .store(last.saturating_sub(delta_ms), Ordering::Relaxed);
                e.accessed = e.accessed.saturating_sub(delta_ms);
                usage
                    .lru
                    .insert((!e.retired, e.accessed, e.seq, key.to_owned()));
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
    #[cfg(test)]
    pub(crate) fn test_assert_invariants(&self) -> std::result::Result<(), String> {
        use std::collections::{BTreeSet, HashMap, HashSet};
        let index = self.index.read().unwrap();
        let mut expected_used = 0u64;
        let mut expected_index = 0u64;
        let mut expected_ram = 0u64;
        let mut expected_lru = BTreeSet::new();
        let mut expected_resources: HashMap<String, HashSet<String>> = HashMap::new();
        for (key, list) in &index.entries {
            for e in list {
                expected_used += e.size;
                expected_index += e.index_size;
                if let Some(b) = &e.body {
                    expected_ram += b.len() as u64;
                }
                if !expected_lru.insert((!e.retired, e.accessed, e.seq, key.clone())) {
                    return Err(format!("duplicate LRU tuple for key={key} seq={}", e.seq));
                }
                for res in e.metadata.resource_ids() {
                    expected_resources
                        .entry(res.to_owned())
                        .or_default()
                        .insert(key.clone());
                }
            }
        }
        if index.usage.used != expected_used {
            return Err(format!(
                "usage.used={} != expected={expected_used}",
                index.usage.used
            ));
        }
        if index.usage.index_used != expected_index {
            return Err(format!(
                "usage.index_used={} != expected={expected_index}",
                index.usage.index_used
            ));
        }
        if index.usage.ram_used != expected_ram {
            return Err(format!(
                "usage.ram_used={} != expected={expected_ram}",
                index.usage.ram_used
            ));
        }
        if index.usage.lru != expected_lru {
            return Err(format!(
                "usage.lru mismatch: len={} vs expected={}",
                index.usage.lru.len(),
                expected_lru.len()
            ));
        }
        if index.by_resource != expected_resources {
            return Err(format!(
                "by_resource mismatch: got={} keys vs expected={}",
                index.by_resource.len(),
                expected_resources.len()
            ));
        }
        Ok(())
    }
}
