use super::{
    FillToken, Metadata, Zone,
    codec::{SUFFIX, meta_limit},
    index::{Entry, EntryAccess, Index},
    now,
};
use anyhow::{Result, ensure};
use bytes::Bytes;
use std::{
    fs::File,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
#[cfg(not(unix))]
use tokio::io::{AsyncWriteExt, BufWriter};

fn ram_entry_limit() -> usize {
    static LIMIT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *LIMIT.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_CACHE_RAM_ENTRY_MAX_BYTES",
            64 * 1024usize,
            0,
            16 * 1024 * 1024,
        )
    })
}

fn ram_zone_limit() -> u64 {
    static LIMIT: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *LIMIT.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_CACHE_RAM_ZONE_MAX_BYTES",
            32 * 1024 * 1024u64,
            0,
            4 * 1024 * 1024 * 1024,
        )
    })
}

pub(super) fn unlink_paths(paths: Vec<PathBuf>) {
    for path in paths {
        let _ = std::fs::remove_file(path);
    }
}

pub(super) async fn unlink_paths_async(paths: Vec<PathBuf>) {
    crate::io_uring::fs::unlink_paths(paths).await;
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

impl Zone {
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
        let meta_lim = meta_limit();
        let meta_serialized_len = serde_json::to_vec(&metadata)?.len() as u64;
        ensure!(meta_serialized_len <= meta_lim, "cache metadata too large");
        // Reserve actual serialized metadata size (+ 20 bytes headroom for `length` growing
        // from `0` to up to 20 decimal digits on finish) + 8-byte footer instead of fixed 64 KiB.
        let initial_reserve = meta_serialized_len.saturating_add(20).min(meta_lim) + 8;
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
}

impl Writer {
    pub async fn write(&mut self, bytes: &[u8]) -> Result<()> {
        let size = bytes.len() as u64;
        if size <= self.headroom {
            self.headroom -= size;
        } else {
            let extra = size - self.headroom;
            let batch_want = extra.max((64 * 1024).min(self.zone.max_size() / 4));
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
            if buf.len().saturating_add(bytes.len()) <= ram_entry_limit() {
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
        ensure!(
            bytes.len() as u64 <= meta_limit(),
            "cache metadata too large"
        );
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
                    || index.invalidated.is_superseded(&meta.key, fill_order)
                    || meta
                        .resource_ids()
                        .any(|res| index.invalidated_resources.is_superseded(res, fill_order))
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
                let mut retired_any = false;
                let mut dropped_resources = Vec::new();
                let mut removed_idle_vary = false;
                {
                    let Index { entries, usage, .. } = &mut *index;
                    if let Some(list) = entries.get_mut(&meta.key) {
                        list.retain_mut(|entry| {
                            if meta.same_vary_fields(&entry.metadata) {
                                return true;
                            }
                            if entry.access.readers.load(Ordering::Acquire) == 0 {
                                removed_idle_vary = true;
                                usage.remove_entry(
                                    &meta.key,
                                    entry,
                                    true,
                                    &mut unlink,
                                    &mut dropped_resources,
                                );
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
                                    if !entry.unlinked {
                                        entry.unlinked = true;
                                        unlink.push(entry.path.clone());
                                    }
                                }
                                usage.mark_retired(&meta.key, entry);
                                retired_any = true;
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
                if retired_any || removed_idle_vary {
                    zone.invalidate_before(&mut index, &meta.key, fill_order);
                    zone.generation.fetch_add(1, Ordering::Release);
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
                // Snapshot the exact set of replaced `seq` IDs alongside `(replaced_disk,
                // replaced_index)` so a concurrent `ReaderLease::drop` transitioning an
                // unlinked entry's `readers` 1 -> 0 cannot cause `evict_with_replacement`
                // to skip evicting an entry whose size was not subtracted from `replaced_disk`.
                let mut replaced_seqs = Vec::new();
                let mut replaced_disk = 0u64;
                let mut replaced_index = 0u64;
                if let Some(entries) = index.entries.get(&meta.key) {
                    for entry in entries {
                        if meta.replaces(&entry.metadata)
                            && !(entry.unlinked && entry.access.readers.load(Ordering::Acquire) > 0)
                        {
                            replaced_seqs.push(entry.seq);
                            replaced_disk += entry.size;
                            replaced_index += entry.index_size;
                        }
                    }
                }
                path.push(format!("{id}{SUFFIX}"));
                ensure!(
                    zone.evict_with_replacement(
                        &mut index,
                        size,
                        index_size,
                        replaced_disk,
                        replaced_index,
                        Some(&meta),
                        &replaced_seqs,
                        &mut unlink,
                    ),
                    "cache budget exhausted"
                );
                temporary.persist(&path).map_err(|e| e.error)?;
                index.remove_replaced(&meta, &mut unlink);
                let seq = index.alloc_seq();
                let accessed = now();
                let mem_body = body.and_then(|buf| {
                    (index.usage.ram_used.saturating_add(buf.len() as u64) <= ram_zone_limit())
                        .then(|| Bytes::from(buf))
                });
                let meta_key = meta.key.clone();
                let new_entry = Entry {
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
                };
                index.usage.insert_entry(&meta_key, &new_entry);
                index
                    .entries
                    .entry(meta_key.clone())
                    .or_default()
                    .push(new_entry);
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
