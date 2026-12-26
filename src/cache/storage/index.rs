use super::{Metadata, Zone};
use bytes::Bytes;
use http::HeaderMap;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    path::PathBuf,
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

// All workers share the exact last access time. The eviction index can remain
// coarsely bucketed without shortening the configured inactivity window.
pub(crate) struct EntryAccess {
    pub(super) readers: AtomicUsize,
    pub(super) last: AtomicU64,
}
impl EntryAccess {
    pub(super) fn new(now_ms: u64) -> Self {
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

pub(super) struct Entry {
    pub(super) seq: u64,
    pub(super) fill_order: u64,
    pub(super) retired: bool,
    pub(super) unlinked: bool,
    pub(super) headers: Arc<HeaderMap>,
    pub(super) access: Arc<EntryAccess>,
    pub(super) metadata: Arc<Metadata>,
    pub(super) body: Option<Bytes>,
    pub(super) path: PathBuf,
    pub(super) size: u64,
    pub(super) accessed: u64,
    pub(super) index_size: u64,
}

pub(super) type LruKey = (bool, u64, u64, String);

#[derive(Default)]
pub(super) struct Usage {
    // Ordered eviction index: retired entries (false < true) first, then oldest accessed, then seq.
    pub(super) lru: BTreeSet<LruKey>,
    pub(super) used: u64,
    pub(super) index_used: u64,
    pub(super) ram_used: u64,
}
impl Usage {
    #[inline]
    pub(super) fn insert_entry(&mut self, key: &str, entry: &Entry) {
        self.used += entry.size;
        self.index_used += entry.index_size;
        if let Some(b) = &entry.body {
            self.ram_used += b.len() as u64;
        }
        self.lru
            .insert((!entry.retired, entry.accessed, entry.seq, key.to_owned()));
    }

    #[inline]
    pub(super) fn remove_entry(
        &mut self,
        key: &str,
        entry: &Entry,
        remove_lru: bool,
        unlink: &mut Vec<PathBuf>,
        dropped_resources: &mut Vec<String>,
    ) {
        if remove_lru {
            self.lru
                .remove(&(!entry.retired, entry.accessed, entry.seq, key.to_owned()));
        }
        self.used -= entry.size;
        self.index_used -= entry.index_size;
        if let Some(b) = &entry.body {
            self.ram_used -= b.len() as u64;
        }
        if !entry.unlinked {
            unlink.push(entry.path.clone());
        }
        dropped_resources.extend(entry.metadata.resource_ids().map(str::to_owned));
    }

    #[inline]
    pub(super) fn mark_retired(&mut self, key: &str, entry: &mut Entry) {
        self.lru
            .remove(&(true, entry.accessed, entry.seq, key.to_owned()));
        entry.retired = true;
        self.lru
            .insert((false, entry.accessed, entry.seq, key.to_owned()));
    }

    #[inline]
    pub(super) fn refresh_lru(
        &mut self,
        key: &str,
        entry: &mut Entry,
        now_ms: u64,
        bucket_ms: u64,
    ) {
        let old_accessed = entry.accessed;
        if old_accessed / bucket_ms != now_ms / bucket_ms {
            self.lru
                .remove(&(!entry.retired, old_accessed, entry.seq, key.to_owned()));
            entry.accessed = now_ms;
            self.lru
                .insert((!entry.retired, now_ms, entry.seq, key.to_owned()));
        }
    }
}

#[derive(Default)]
pub(super) struct InvalidationLog {
    map: HashMap<String, u64>,
    order: BTreeSet<(u64, String)>,
}
impl InvalidationLog {
    pub(super) fn record(
        &mut self,
        key: &str,
        seq: u64,
        limit: usize,
        global_invalidated: &mut u64,
    ) {
        if let Some(previous) = self.map.get_mut(key) {
            let old = *previous;
            if seq > old {
                *previous = seq;
                self.order.remove(&(old, key.to_owned()));
                self.order.insert((seq, key.to_owned()));
            }
        } else if self.map.len() < limit {
            self.map.insert(key.to_owned(), seq);
            self.order.insert((seq, key.to_owned()));
        } else {
            *global_invalidated = (*global_invalidated).max(seq);
        }
    }

    pub(super) fn prune_before(&mut self, min_active: u64) {
        // Pop only expired entries in O(k log L) instead of scanning all L entries.
        while let Some((seq, _)) = self.order.first() {
            if *seq >= min_active {
                break;
            }
            let (seq, key) = self.order.pop_first().unwrap();
            if self.map.get(&key).copied() == Some(seq) {
                self.map.remove(&key);
            }
        }
    }

    pub(super) fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    #[inline]
    pub(super) fn is_superseded(&self, key: &str, fill_order: u64) -> bool {
        self.map.get(key).is_some_and(|&inv| inv > fill_order)
    }
}

#[derive(Default)]
pub(super) struct Index {
    pub(super) entries: HashMap<String, Vec<Entry>>,
    pub(super) by_resource: HashMap<String, HashSet<String>>,
    pub(super) usage: Usage,
    pub(super) next_seq: u64,
    pub(super) reserved: u64,
    pub(super) locks: HashMap<String, Weak<tokio::sync::Mutex<()>>>,
    pub(super) active_fills: BTreeSet<u64>,
    pub(super) invalidated: InvalidationLog,
    pub(super) invalidated_resources: InvalidationLog,
    pub(super) global_invalidated: u64,
}
impl Index {
    pub(super) fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        seq
    }
    pub(super) fn index_resources(&mut self, key: &str, metadata: &Metadata) {
        for resource in metadata.resource_ids() {
            self.by_resource
                .entry(resource.to_owned())
                .or_default()
                .insert(key.to_owned());
        }
    }
    pub(super) fn cleanup_resources(&mut self, key: &str, resources: Vec<String>) {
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
    pub(super) fn remove_replaced(
        &mut self,
        metadata: &Metadata,
        unlink: &mut Vec<PathBuf>,
    ) -> bool {
        let mut removed = false;
        let mut dropped_resources = Vec::new();
        let Index { entries, usage, .. } = self;
        if let Some(list) = entries.get_mut(&metadata.key) {
            list.retain(|entry| {
                if !metadata.replaces(&entry.metadata)
                    || (entry.unlinked && entry.access.readers.load(Ordering::Acquire) > 0)
                {
                    return true;
                }
                removed = true;
                usage.remove_entry(&metadata.key, entry, true, unlink, &mut dropped_resources);
                false
            });
        }
        if !dropped_resources.is_empty() {
            self.cleanup_resources(&metadata.key, dropped_resources);
        }
        removed
    }
    pub(super) fn invalidate_key_entries(&mut self, key: &str, unlink: &mut Vec<PathBuf>) -> bool {
        let mut changed = false;
        let mut dropped_resources = Vec::new();
        {
            let Index { entries, usage, .. } = self;
            if let Some(list) = entries.get_mut(key) {
                list.retain_mut(|entry| {
                    if entry.access.readers.load(Ordering::Relaxed) == 0 {
                        changed = true;
                        usage.remove_entry(key, entry, true, unlink, &mut dropped_resources);
                        false
                    } else {
                        if !entry.retired {
                            changed = true;
                            usage.mark_retired(key, entry);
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

pub(crate) struct FillToken {
    pub(super) zone: Arc<Zone>,
    pub(super) order: u64,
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
            index.invalidated.prune_before(min_active);
            index.invalidated_resources.prune_before(min_active);
            if index.global_invalidated < min_active {
                index.global_invalidated = 0;
            }
        } else {
            index.invalidated.clear();
            index.invalidated_resources.clear();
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

pub(crate) struct Hit {
    pub headers: Arc<HeaderMap>,
    pub lease: ReaderLease,
    pub metadata: Arc<Metadata>,
    pub file: tokio::fs::File,
    pub fresh: bool,
}

pub(crate) struct ReaderLease {
    pub(super) access: Arc<EntryAccess>,
    pub(super) zone: Weak<Zone>,
    pub(super) key: String,
    pub(super) seq: u64,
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
