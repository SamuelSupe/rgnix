use crate::headers::HeaderExt;
use crate::model::Settings;
use cap_std::fs::{Dir, OpenOptions, OpenOptionsExt};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    fs::{File, Metadata},
    io::{self, Read, Seek, SeekFrom},
    path::Path,
    time::SystemTime,
};

const STRONG_ETAG_HASH_LIMIT: u64 = 16 * 1024 * 1024;
const STAT_CACHE_SETTLE_MS: u64 = 1000;
const STAT_CACHE_COARSE_SETTLE_MS: u64 = 2000;
#[cfg(unix)]
const ETAG_CACHE_SHARDS: usize = 64;
#[cfg(unix)]
const ETAG_CACHE_SHARD_CAPACITY: usize = 64;
#[cfg(unix)]
const ROOT_DIR_CACHE_CAPACITY: usize = 256;

#[cfg(test)]
thread_local! {
    static ETAG_HASH_OPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct EtagCacheKey {
    dev: u64,
    ino: u64,
    len: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

#[cfg(unix)]
impl EtagCacheKey {
    fn from_metadata(metadata: &Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
            len: metadata.len(),
            mtime_sec: metadata.mtime(),
            mtime_nsec: metadata.mtime_nsec(),
            ctime_sec: metadata.ctime(),
            ctime_nsec: metadata.ctime_nsec(),
        }
    }
}

#[cfg(unix)]
struct EtagCache {
    map: std::collections::HashMap<EtagCacheKey, String>,
    order: std::collections::VecDeque<EtagCacheKey>,
}

#[cfg(unix)]
#[repr(align(64))]
struct EtagCacheShard(std::sync::RwLock<EtagCache>);

#[cfg(unix)]
static ETAG_CACHE: std::sync::LazyLock<Box<[EtagCacheShard; ETAG_CACHE_SHARDS]>> =
    std::sync::LazyLock::new(|| {
        Box::new(std::array::from_fn(|_| {
            EtagCacheShard(std::sync::RwLock::new(EtagCache {
                map: std::collections::HashMap::new(),
                order: std::collections::VecDeque::new(),
            }))
        }))
    });

#[cfg(unix)]
#[inline]
fn etag_shard_idx(key: &EtagCacheKey) -> usize {
    let mut x = key
        .ino
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add(key.dev);
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    (x as usize) & (ETAG_CACHE_SHARDS - 1)
}

/// Returns whether a file's stat timestamps have settled enough that an in-place
/// same-length overwrite cannot share the same `(dev, ino, len, mtime, ctime)` tuple.
/// Enforces >= 1s settle on sub-second filesystems (defeating Linux 4-10ms coarse ticks)
/// and >= 2s when sub-second timestamps are both zero (1s-granularity FS like NFSv3/ext3/FUSE/CIFS).
#[inline]
pub(crate) fn stat_cache_settled(metadata: &Metadata) -> bool {
    let now_ms = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().min(u64::MAX as u128) as u64);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        stat_timestamps_settled(
            metadata.ctime(),
            metadata.ctime_nsec(),
            metadata.mtime(),
            metadata.mtime_nsec(),
            now_ms,
        )
    }
    #[cfg(not(unix))]
    {
        let Ok(modified) = metadata.modified() else {
            return false;
        };
        let Ok(stamp) = modified.duration_since(SystemTime::UNIX_EPOCH) else {
            return false;
        };
        let mtime_ms = stamp.as_millis().min(u64::MAX as u128) as u64;
        let settle_ms = if stamp.subsec_nanos() == 0 {
            STAT_CACHE_COARSE_SETTLE_MS
        } else {
            STAT_CACHE_SETTLE_MS
        };
        now_ms
            .checked_sub(mtime_ms)
            .is_some_and(|age| age >= settle_ms)
    }
}

#[cfg(unix)]
#[inline]
fn stat_timestamps_settled(
    ctime_sec: i64,
    ctime_nsec: i64,
    mtime_sec: i64,
    mtime_nsec: i64,
    now_ms: u64,
) -> bool {
    if ctime_sec < 0 || ctime_nsec < 0 || mtime_sec < 0 || mtime_nsec < 0 {
        return false;
    }
    let ctime_ms = (ctime_sec as u64)
        .saturating_mul(1000)
        .saturating_add((ctime_nsec as u64) / 1_000_000);
    let mtime_ms = (mtime_sec as u64)
        .saturating_mul(1000)
        .saturating_add((mtime_nsec as u64) / 1_000_000);
    let latest_ms = ctime_ms.max(mtime_ms);
    let settle_ms = if ctime_nsec == 0 && mtime_nsec == 0 {
        STAT_CACHE_COARSE_SETTLE_MS
    } else {
        STAT_CACHE_SETTLE_MS
    };
    now_ms
        .checked_sub(latest_ms)
        .is_some_and(|age| age >= settle_ms)
}

#[cfg(unix)]
#[inline]
fn etag_cache_eligible(metadata: &Metadata) -> bool {
    stat_cache_settled(metadata)
}

#[cfg(unix)]
fn cached_strong_etag(key: EtagCacheKey) -> Option<String> {
    ETAG_CACHE[etag_shard_idx(&key)]
        .0
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .map
        .get(&key)
        .cloned()
}

#[cfg(unix)]
fn store_strong_etag(key: EtagCacheKey, etag: String) {
    let mut cache = ETAG_CACHE[etag_shard_idx(&key)]
        .0
        .write()
        .unwrap_or_else(|e| e.into_inner());
    if !cache.map.contains_key(&key) {
        while cache.map.len() >= ETAG_CACHE_SHARD_CAPACITY {
            let Some(oldest) = cache.order.pop_front() else {
                cache.map.clear();
                break;
            };
            cache.map.remove(&oldest);
        }
        cache.order.push_back(key);
    }
    cache.map.insert(key, etag);
}

pub(crate) struct CachedRootDir {
    pub(crate) dir: Dir,
    pub(crate) root: std::path::PathBuf,
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    fd: std::sync::Arc<std::fs::File>,
    #[cfg(unix)]
    root_cstr: Option<std::ffi::CString>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl CachedRootDir {
    pub(crate) fn open(root: &Path) -> io::Result<std::sync::Arc<Self>> {
        let dir = Dir::open_ambient_dir(root, cap_std::ambient_authority())?;
        #[cfg(all(target_os = "linux", feature = "io-uring"))]
        let fd = {
            use std::os::fd::AsFd;
            std::sync::Arc::new(std::fs::File::from(dir.as_fd().try_clone_to_owned()?))
        };
        #[cfg(unix)]
        let (root_cstr, dev, ino) = {
            use std::os::{fd::AsRawFd, unix::ffi::OsStrExt};
            let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
            // Safety: valid directory fd from cap_std::Dir and valid stat out-ptr.
            if unsafe { libc::fstat(dir.as_raw_fd(), st.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let st = unsafe { st.assume_init() };
            #[allow(clippy::unnecessary_cast)]
            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                return Err(io::Error::from(io::ErrorKind::NotADirectory));
            }
            let root_cstr = std::ffi::CString::new(root.as_os_str().as_bytes()).ok();
            #[allow(clippy::unnecessary_cast)]
            (root_cstr, st.st_dev as u64, st.st_ino as u64)
        };
        Ok(std::sync::Arc::new(Self {
            dir,
            root: root.to_path_buf(),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            fd,
            #[cfg(unix)]
            root_cstr,
            #[cfg(unix)]
            dev,
            #[cfg(unix)]
            ino,
        }))
    }

    pub(crate) fn is_current(&self) -> bool {
        #[cfg(unix)]
        {
            if let Some(cstr) = &self.root_cstr {
                let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
                // Safety: valid NUL-terminated path CString and valid stat out-ptr.
                if unsafe { libc::stat(cstr.as_ptr(), st.as_mut_ptr()) } != 0 {
                    return false;
                }
                let st = unsafe { st.assume_init() };
                #[allow(clippy::unnecessary_cast)]
                return (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
                    && st.st_dev as u64 == self.dev
                    && st.st_ino as u64 == self.ino;
            }
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&self.root)
                .is_ok_and(|meta| meta.is_dir() && meta.dev() == self.dev && meta.ino() == self.ino)
        }
        #[cfg(not(unix))]
        {
            std::fs::metadata(&self.root).is_ok_and(|meta| meta.is_dir())
        }
    }
}

#[cfg(unix)]
static ROOT_DIR_CACHE: std::sync::LazyLock<
    std::sync::RwLock<std::collections::HashMap<std::path::PathBuf, std::sync::Arc<CachedRootDir>>>,
> = std::sync::LazyLock::new(|| std::sync::RwLock::new(std::collections::HashMap::new()));

#[cfg(unix)]
fn open_root_dir(root_path: &Path) -> io::Result<std::sync::Arc<CachedRootDir>> {
    if let Some(cached) = ROOT_DIR_CACHE
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(root_path)
        .cloned()
        && cached.is_current()
    {
        return Ok(cached);
    }
    let opened = CachedRootDir::open(root_path)?;
    let mut cache = ROOT_DIR_CACHE.write().unwrap_or_else(|e| e.into_inner());
    if cache.len() >= ROOT_DIR_CACHE_CAPACITY
        && !cache.contains_key(root_path)
        && let Some(evict) = cache.keys().next().cloned()
    {
        cache.remove(&evict);
    }
    cache.insert(root_path.to_path_buf(), opened.clone());
    Ok(opened)
}

pub struct StaticFile {
    pub file: File,
    pub length: u64,
    pub mime: String,
    pub etag: String,
    pub modified: SystemTime,
}
pub enum Opened {
    File(StaticFile),
    Directory,
    NotFound,
    Forbidden,
    Status(u16),
}

/// Resolves the filesystem root directory and relative path inside that directory
/// for a static route (handling both `root` and `alias` identically to `open_route`).
pub(crate) fn resolve_route_root_and_rel<'a>(
    settings: &'a Settings,
    path: &'a str,
    prefix: &str,
) -> Option<(&'a Path, Cow<'a, str>)> {
    if let Some(alias) = &settings.alias {
        let suffix = path.strip_prefix(prefix)?;
        if alias.is_file() {
            if !suffix.is_empty() {
                return None;
            }
            let file_name = alias.file_name()?.to_str()?;
            let root = alias
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            Some((root, Cow::Borrowed(file_name)))
        } else {
            Some((
                alias.as_path(),
                Cow::Borrowed(suffix.trim_start_matches('/')),
            ))
        }
    } else {
        Some((
            settings.root.as_path(),
            Cow::Borrowed(path.trim_start_matches('/')),
        ))
    }
}

/// Fast async `io_uring` `OPENAT2` + optional `READ` path for regular static files
/// beneath a cached root/alias directory without `spawn_blocking` threadpool hops.
/// Returns `None` on symlinks, directories, `try_files`, or uncached multi-block ETag hashes
/// so the caller falls back cleanly to `open_route` with identical semantics.
#[cfg(all(target_os = "linux", feature = "io-uring"))]
pub(crate) async fn try_open_route_uring(
    settings: &Settings,
    path: &str,
    prefix: &str,
    prefetch: bool,
) -> Option<io::Result<(Opened, Option<bytes::Bytes>)>> {
    if !crate::io_uring::is_active() || !settings.try_files.is_empty() {
        return None;
    }
    let (root_path, rel) = if let Some(alias) = &settings.alias {
        let suffix = path.strip_prefix(prefix)?;
        (alias.as_path(), suffix.trim_start_matches('/'))
    } else {
        (settings.root.as_path(), path.trim_start_matches('/'))
    };
    if rel.is_empty() || rel.ends_with('/') {
        return None;
    }
    let rel_cstr = std::ffi::CString::new(rel.as_bytes()).ok()?;
    let cached_root = open_root_dir(root_path).ok()?;
    let file = crate::io_uring::fs::open_confined(cached_root.fd.clone(), rel_cstr)
        .await
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() {
        return None;
    }
    let modified = metadata.modified().ok()?;
    let len = metadata.len();
    let cache_key = etag_cache_eligible(&metadata).then(|| EtagCacheKey::from_metadata(&metadata));
    let cached_etag = if len > STRONG_ETAG_HASH_LIMIT {
        Some(weak_metadata_etag(&metadata, modified))
    } else {
        cache_key.and_then(cached_strong_etag)
    };
    let (file, etag, initial) = if prefetch && len <= 65536 {
        let owner = std::sync::Arc::new(file);
        let body = match crate::io_uring::fs::read_exact_at(owner.clone(), 0, len as usize).await {
            Ok(b) => b,
            Err(_) => return None,
        };
        let file = std::sync::Arc::try_unwrap(owner).ok()?;
        let etag = match cached_etag {
            Some(tag) => tag,
            None => {
                #[cfg(test)]
                ETAG_HASH_OPS.with(|c| c.set(c.get() + 1));
                let tag = format!("\"{:x}\"", Sha256::digest(&body));
                if body.len() as u64 == len
                    && let Some(key) = cache_key
                {
                    store_strong_etag(key, tag.clone());
                }
                tag
            }
        };
        (file, etag, Some(body))
    } else {
        let etag = cached_etag?;
        (file, etag, None)
    };
    let extension = Path::new(rel)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let mime = settings
        .mime
        .get(&extension)
        .unwrap_or(&settings.default_type)
        .clone();
    Some(Ok((
        Opened::File(StaticFile {
            file,
            length: len,
            mime,
            etag,
            modified,
        }),
        initial,
    )))
}

pub fn open_route(settings: &Settings, path: &str, prefix: &str) -> io::Result<Opened> {
    let mut root = settings.root.as_path();
    let mut mapped = Cow::Borrowed(path);
    if let Some(alias) = &settings.alias {
        let Some(suffix) = path.strip_prefix(prefix) else {
            return Ok(Opened::Forbidden);
        };
        if alias.is_file() {
            if !suffix.is_empty() {
                return Ok(Opened::NotFound);
            }
            let Some(file_name) = alias.file_name() else {
                return Ok(Opened::NotFound);
            };
            root = alias
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            mapped = Cow::Owned(format!("/{}", file_name.to_string_lossy()));
        } else {
            root = alias;
            mapped = Cow::Owned(format!("/{}", suffix.trim_start_matches('/')));
        }
    }
    if settings.try_files.is_empty() {
        return open_at(root, settings, &mapped);
    }
    for (i, candidate) in settings.try_files.iter().enumerate() {
        let final_candidate = i + 1 == settings.try_files.len();
        if final_candidate && let Some(code) = candidate.strip_prefix('=') {
            return Ok(Opened::Status(code.parse().unwrap_or(404)));
        }
        let candidate = match candidate.as_str() {
            "$uri" => mapped.to_string(),
            "$uri/" => format!("{}/", mapped.trim_end_matches('/')),
            other if other.contains("$uri") => other.replace("$uri", &mapped),
            _ => candidate.clone(),
        };
        let candidate = super::normalize_decoded_path(&candidate)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        match open_at(root, settings, &candidate)? {
            Opened::NotFound | Opened::Directory if !final_candidate => continue,
            Opened::Forbidden if !final_candidate && candidate.ends_with('/') => continue,
            result => return Ok(result),
        }
    }
    Ok(Opened::NotFound)
}

fn open_at(root_path: &Path, settings: &Settings, path: &str) -> io::Result<Opened> {
    #[cfg(unix)]
    let cached_root = match open_root_dir(root_path) {
        Ok(root) => root,
        Err(e) => return classify(e),
    };
    #[cfg(unix)]
    let root = &cached_root.dir;
    #[cfg(not(unix))]
    let owned_root = match Dir::open_ambient_dir(root_path, cap_std::ambient_authority()) {
        Ok(root) => root,
        Err(e) => return classify(e),
    };
    #[cfg(not(unix))]
    let root = &owned_root;
    let relative = path.trim_start_matches('/');
    let relative = if relative.is_empty() { "." } else { relative };
    let file = match open_readonly(root, Path::new(relative)) {
        Ok(file) => file,
        Err(e) => return classify(e),
    };
    let metadata = file.metadata()?;
    if metadata.is_dir() {
        if !path.ends_with('/') {
            return Ok(Opened::Directory);
        }
        for index in &settings.index {
            let name = Path::new(relative).join(index);
            match open_readonly(root, &name) {
                Ok(file) => {
                    let metadata = file.metadata()?;
                    if metadata.is_file() {
                        return describe(file, metadata, index, settings);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return classify(e),
            }
        }
        return Ok(Opened::Forbidden);
    }
    if !metadata.is_file() {
        return Ok(Opened::Forbidden);
    }
    describe(file, metadata, relative, settings)
}

fn open_readonly(root: &Dir, path: &Path) -> io::Result<File> {
    let kind = root.metadata(path)?.file_type();
    if !kind.is_file() && !kind.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "special files cannot be served",
        ));
    }
    // A file can become a FIFO after metadata is read. Avoid waiting for a writer;
    // the caller also checks the opened file's type before reading its contents.
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    root.open_with(path, &options).map(|file| file.into_std())
}

fn classify(e: io::Error) -> io::Result<Opened> {
    match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => Ok(Opened::NotFound),
        io::ErrorKind::PermissionDenied => Ok(Opened::Forbidden),
        _ => Err(e),
    }
}
fn weak_metadata_etag(metadata: &Metadata, modified: SystemTime) -> String {
    let stamp = modified
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        format!(
            "W/\"{:x}-{:x}-{:x}-{:x}-{:x}-{:x}-{:x}\"",
            metadata.dev(),
            metadata.ino(),
            metadata.len(),
            stamp.as_secs(),
            stamp.subsec_nanos(),
            metadata.ctime(),
            metadata.ctime_nsec()
        )
    }
    #[cfg(not(unix))]
    {
        format!(
            "W/\"{:x}-{:x}-{:x}\"",
            metadata.len(),
            stamp.as_secs(),
            stamp.subsec_nanos()
        )
    }
}

fn hash_strong_etag(
    file: &mut File,
    metadata: &Metadata,
    modified: SystemTime,
) -> io::Result<(String, bool)> {
    #[cfg(test)]
    ETAG_HASH_OPS.with(|c| c.set(c.get() + 1));
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    let mut limited = (&mut *file).take(STRONG_ETAG_HASH_LIMIT + 1);
    loop {
        let n = limited.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > STRONG_ETAG_HASH_LIMIT {
            break;
        }
        hasher.update(&buf[..n]);
    }
    file.seek(SeekFrom::Start(0))?;
    if total > STRONG_ETAG_HASH_LIMIT {
        Ok((weak_metadata_etag(metadata, modified), false))
    } else {
        Ok((
            format!("\"{:x}\"", hasher.finalize()),
            total == metadata.len(),
        ))
    }
}

fn describe(
    mut file: File,
    metadata: Metadata,
    name: &str,
    settings: &Settings,
) -> io::Result<Opened> {
    let modified = metadata.modified()?;
    let len = metadata.len();
    let etag = if len <= STRONG_ETAG_HASH_LIMIT {
        #[cfg(unix)]
        let cache_key =
            etag_cache_eligible(&metadata).then(|| EtagCacheKey::from_metadata(&metadata));
        #[cfg(unix)]
        if let Some(key) = cache_key
            && let Some(cached) = cached_strong_etag(key)
        {
            cached
        } else {
            let (etag, exact_len) = hash_strong_etag(&mut file, &metadata, modified)?;
            if exact_len && let Some(key) = cache_key {
                store_strong_etag(key, etag.clone());
            }
            etag
        }
        #[cfg(not(unix))]
        {
            hash_strong_etag(&mut file, &metadata, modified)?.0
        }
    } else {
        weak_metadata_etag(&metadata, modified)
    };
    let extension = Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let mime = settings
        .mime
        .get(&extension)
        .unwrap_or(&settings.default_type)
        .clone();
    Ok(Opened::File(StaticFile {
        file,
        length: metadata.len(),
        mime,
        etag,
        modified,
    }))
}

pub fn range(value: &str, length: u64) -> Result<Option<(u64, u64)>, ()> {
    let Some(value) = value.strip_prefix("bytes=") else {
        return Ok(None);
    };
    if value.contains(',') {
        return Ok(None);
    };
    let Some((first, last)) = value.split_once('-') else {
        return Ok(None);
    };
    if length == 0 {
        return Err(());
    };
    let parse_digits = |s: &str| -> Result<u64, ()> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
        s.parse::<u64>().map_err(|_| ())
    };
    if first.is_empty() {
        let suffix = parse_digits(last)?;
        if suffix == 0 {
            return Err(());
        }
        return Ok(Some((length.saturating_sub(suffix), length - 1)));
    }
    let start = parse_digits(first)?;
    let end = if last.is_empty() {
        length - 1
    } else {
        parse_digits(last)?.min(length - 1)
    };
    if start >= length || end < start {
        return Err(());
    }
    Ok(Some((start, end)))
}

pub(crate) struct Selection {
    pub response: crate::headers::ResponseHeader,
    pub start: u64,
    pub length: u64,
}
pub(crate) fn select(
    file: &StaticFile,
    headers: &crate::script::RequestHeaders,
) -> crate::error::Result<Selection> {
    // httpdate accepts only 1970 through 9999 and panics outside that range.
    // Keep the representation and its ETag available for older archive files.
    let modified_secs = file
        .modified
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .map(|age| age.as_secs())
        .filter(|&seconds| seconds < 253_402_300_800);
    let modified_since = |name: &str| -> Option<bool> {
        if headers.count_raw_all(name) != 1 || headers.has_non_utf8(name) {
            return None;
        }
        let date = httpdate::parse_http_date(headers.get(name)?).ok()?;
        Some(modified_secs? > date.duration_since(SystemTime::UNIX_EPOCH).ok()?.as_secs())
    };
    // RFC 9110 §13.2.2 Step 1 & 2: evaluate If-Match (strong comparison), else If-Unmodified-Since.
    // Check raw presence so obs-text/non-UTF-8 ETags fail closed (412) instead of bypassing If-Match.
    let precondition_failed = if headers.count_raw_all("if-match") > 0 {
        !headers
            .iter_all("if-match")
            .flat_map(|tag| tag.split(','))
            .any(|s| {
                let candidate = s.trim();
                candidate == "*"
                    || (!candidate.starts_with("W/")
                        && !file.etag.starts_with("W/")
                        && candidate == file.etag)
            })
    } else {
        modified_since("if-unmodified-since") == Some(true)
    };
    let not_modified = if headers.count_raw_all("if-none-match") > 0 {
        let current = file.etag.strip_prefix("W/").unwrap_or(&file.etag);
        headers
            .iter_all("if-none-match")
            .flat_map(|tag| tag.split(','))
            .any(|s| {
                let candidate = s.trim();
                candidate == "*" || candidate.strip_prefix("W/").unwrap_or(candidate) == current
            })
    } else {
        modified_since("if-modified-since") == Some(false)
    };
    let mut status = if precondition_failed {
        412
    } else if not_modified {
        304
    } else {
        200
    };
    let mut start = 0;
    let mut length = if precondition_failed { 0 } else { file.length };
    let mut content_range = None;
    // RFC 9110 §8.8.2.2 & §13.1.5: If-Range requires a strong validator.
    // Last-Modified has 1-second HTTP-date granularity and a static file server
    // cannot reliably guarantee that a file was not replaced twice within the
    // same second, so HTTP-date validators are implicitly weak and must fall
    // back to a full 200 response instead of risking cross-version range splicing.
    // Any non-UTF-8 If-Range validator also fails closed to a full 200 response.
    let if_range = !headers.has_non_utf8("if-range")
        && headers.get("if-range").is_none_or(|s| {
            let trimmed = s.trim();
            !trimmed.starts_with("W/") && !file.etag.starts_with("W/") && trimmed == file.etag
        });
    if status == 200
        && if_range
        && headers.count_raw_all("if-range") <= 1
        && headers.count_raw_all("range") == 1
        && !headers.has_non_utf8("range")
        && let Some(range) = headers.get("range")
    {
        match self::range(range, file.length) {
            Ok(Some((a, b))) => {
                status = 206;
                start = a;
                length = b - a + 1;
                content_range = Some(format!("bytes {a}-{b}/{}", file.length));
            }
            Ok(None) => {}
            Err(()) => {
                status = 416;
                length = 0;
                content_range = Some(format!("bytes */{}", file.length));
            }
        }
    }
    let mut response = crate::headers::response(status)?;
    response.insert_header("Content-Type", file.mime.clone())?;
    response.insert_header("ETag", file.etag.clone())?;
    if modified_secs.is_some() {
        response.insert_header("Last-Modified", httpdate::fmt_http_date(file.modified))?;
    }
    response.insert_header("Accept-Ranges", "bytes")?;
    if status != 304 {
        response.insert_header("Content-Length", length.to_string())?;
    }
    if let Some(range) = content_range {
        response.insert_header("Content-Range", range)?;
    }
    Ok(Selection {
        response,
        start,
        length,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_settings(dir: &tempfile::TempDir) -> Settings {
        Settings {
            root: dir.path().into(),
            ..Settings::default()
        }
    }

    fn write_with_mtime(path: &Path, data: &[u8], mtime: SystemTime) -> anyhow::Result<()> {
        std::fs::write(path, data)?;
        std::fs::File::options()
            .write(true)
            .open(path)?
            .set_modified(mtime)?;
        Ok(())
    }

    fn open_file(settings: &Settings, path: &str) -> anyhow::Result<StaticFile> {
        let Opened::File(file) = open_route(settings, path, "/")? else {
            panic!("expected static file for {path}");
        };
        Ok(file)
    }

    fn req_headers(entries: &[(&str, &[&str])]) -> crate::script::RequestHeaders {
        crate::script::RequestHeaders::from_multi(
            entries
                .iter()
                .map(|(k, vals)| ((*k).into(), vals.iter().map(|v| (*v).into()).collect()))
                .collect(),
        )
    }

    #[test]
    fn capability_root_blocks_symlink_escape_and_ranges_are_bounded() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let outside = tempfile::NamedTempFile::new()?;
        std::os::unix::fs::symlink(outside.path(), dir.path().join("escape"))?;
        let settings = Settings {
            root: dir.path().into(),
            ..Settings::default()
        };
        assert!(matches!(
            open_route(&settings, "/escape", "/"),
            Ok(Opened::Forbidden) | Err(_)
        ));
        assert_eq!(range("bytes=-5", 3), Ok(Some((0, 2))));
        assert_eq!(range("bytes=3-", 3), Err(()));
        Ok(())
    }

    #[test]
    fn unrepresentable_mtimes_preserve_etag_and_content_delivery() -> anyhow::Result<()> {
        use crate::script::RequestHeaders;
        use std::time::Duration;

        let mut file = StaticFile {
            file: tempfile::tempfile()?,
            length: 4,
            mime: "text/plain".into(),
            etag: "\"test\"".into(),
            modified: SystemTime::UNIX_EPOCH,
        };
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::IF_MODIFIED_SINCE,
            "Tue, 01 Jan 2019 00:00:00 GMT".parse()?,
        );
        for modified in [
            SystemTime::UNIX_EPOCH - Duration::from_secs(1),
            SystemTime::UNIX_EPOCH + Duration::from_secs(253_402_300_800),
        ] {
            file.modified = modified;
            let full = select(&file, &RequestHeaders::from_http(&headers))?;
            assert_eq!(full.response.status, 200);
            assert_eq!(full.response.headers["etag"], file.etag);
            assert!(!full.response.headers.contains_key("last-modified"));
            let mut conditional = headers.clone();
            conditional.insert(http::header::IF_MATCH, "\"old\"".parse()?);
            assert_eq!(
                select(&file, &RequestHeaders::from_http(&conditional))?
                    .response
                    .status,
                412
            );
        }
        Ok(())
    }

    #[test]
    fn repeated_conditional_headers_match_all_supplied_tags() -> anyhow::Result<()> {
        let file = StaticFile {
            file: tempfile::tempfile()?,
            length: 4,
            mime: "text/plain".into(),
            etag: "\"current\"".into(),
            modified: SystemTime::UNIX_EPOCH,
        };
        for (name, status) in [("if-match", 200), ("if-none-match", 304)] {
            let headers = req_headers(&[(name, &[file.etag.as_str(), "\"old\""])]);
            assert_eq!(select(&file, &headers)?.response.status, status);
        }
        let headers = req_headers(&[("range", &["bytes=0-1", "bytes=3-3"])]);
        assert_eq!(select(&file, &headers)?.response.status, 200);
        Ok(())
    }

    #[test]
    fn same_length_and_mtime_replacement_changes_strong_etag_and_prevents_corrupt_resume()
    -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("asset.bin");
        let fixed_mtime = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        write_with_mtime(&target, b"AAAABBBB", fixed_mtime)?;

        let settings = test_settings(&dir);
        let v1 = open_file(&settings, "/asset.bin")?;
        assert!(v1.etag.starts_with('"'));

        // Case 1: atomic replacement with identical length and preserved mtime.
        let staging = dir.path().join("asset.tmp");
        write_with_mtime(&staging, b"CCCCDDDD", fixed_mtime)?;
        std::fs::rename(&staging, &target)?;

        let v2 = open_file(&settings, "/asset.bin")?;
        assert_ne!(v1.etag, v2.etag, "atomic replacement must change ETag");

        let sel = select(
            &v2,
            &req_headers(&[("range", &["bytes=4-7"]), ("if-range", &[&v1.etag])]),
        )?;
        assert_eq!(sel.response.status, 200);
        assert_eq!(sel.start, 0);
        assert_eq!(sel.length, 8);

        let sel_inm = select(&v2, &req_headers(&[("if-none-match", &[&v1.etag])]))?;
        assert_eq!(sel_inm.response.status, 200);

        // Unchanged file still resumes cleanly with matching strong ETag.
        let match_headers = req_headers(&[("range", &["bytes=4-7"]), ("if-range", &[&v2.etag])]);
        let sel_match = select(&v2, &match_headers)?;
        assert_eq!(sel_match.response.status, 206);
        assert_eq!(sel_match.start, 4);
        assert_eq!(sel_match.length, 4);

        // Case 2: in-place overwrite with identical length and preserved mtime.
        write_with_mtime(&target, b"EEEEFFFF", fixed_mtime)?;
        let v3 = open_file(&settings, "/asset.bin")?;
        assert_ne!(v2.etag, v3.etag, "in-place overwrite must change ETag");
        let sel_in_place = select(&v3, &match_headers)?;
        assert_eq!(sel_in_place.response.status, 200);
        Ok(())
    }

    #[test]
    fn large_static_file_reuses_cached_strong_etag_until_file_changes() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("blob.bin");
        let fixed_mtime = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        write_with_mtime(&target, &vec![b'A'; 32 * 1024], fixed_mtime)?;

        let settings = test_settings(&dir);
        let hashes = || ETAG_HASH_OPS.with(std::cell::Cell::get);

        // Immediately after creation (ctime unsettled), >4KiB files must NOT cache their ETag
        // so same-tick in-place overwrites on coarse filesystems cannot poison the strong ETag.
        let before_settle = hashes();
        let u1 = open_file(&settings, "/blob.bin")?;
        let u2 = open_file(&settings, "/blob.bin")?;
        assert_eq!(u1.etag, u2.etag);
        assert_eq!(
            hashes() - before_settle,
            2,
            "unsettled >4KiB file must re-hash instead of caching stat-keyed ETag immediately"
        );

        // Once ctime settles (>= 1s), repeated opens reuse the cached strong ETag.
        std::thread::sleep(std::time::Duration::from_millis(1050));
        let start = hashes();

        let f1 = open_file(&settings, "/blob.bin")?;
        assert_eq!(
            hashes() - start,
            1,
            "first open after settle must hash once"
        );
        for _ in 0..3 {
            assert_eq!(open_file(&settings, "/blob.bin")?.etag, f1.etag);
        }
        assert_eq!(
            hashes() - start,
            1,
            "repeated opens of settled unchanged file must reuse cached ETag without re-hashing"
        );

        // Atomic replacement with identical length and preserved mtime must invalidate cache and re-hash.
        let staging = dir.path().join("blob.tmp");
        write_with_mtime(&staging, &vec![b'B'; 32 * 1024], fixed_mtime)?;
        std::fs::rename(&staging, &target)?;

        let f2 = open_file(&settings, "/blob.bin")?;
        assert_eq!(hashes() - start, 2, "atomic replacement must re-hash once");
        assert_ne!(f2.etag, f1.etag);

        // In-place overwrite with identical length and preserved mtime must also invalidate cache.
        write_with_mtime(&target, &vec![b'C'; 32 * 1024], fixed_mtime)?;
        let f3 = open_file(&settings, "/blob.bin")?;
        assert_eq!(hashes() - start, 3, "in-place overwrite must re-hash once");
        assert_ne!(f3.etag, f2.etag);
        Ok(())
    }

    #[test]
    fn if_match_and_if_unmodified_since_reject_stale_range_and_full_requests_with_412()
    -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("asset.bin");
        let t1 = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let t2 = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_100);
        write_with_mtime(&target, b"AAAABBBB", t1)?;

        let settings = test_settings(&dir);
        let etag_v1 = open_file(&settings, "/asset.bin")?.etag;

        // Atomically replace with v2 (CCCCDDDD).
        let staging = dir.path().join("asset.tmp");
        write_with_mtime(&staging, b"CCCCDDDD", t2)?;
        std::fs::rename(&staging, &target)?;

        let v2 = open_file(&settings, "/asset.bin")?;
        assert_ne!(v2.etag, etag_v1);

        // Stale If-Match + Range must fail with 412 (never 206 DDDD).
        let stale_range = select(
            &v2,
            &req_headers(&[("if-match", &[&etag_v1]), ("range", &["bytes=4-7"])]),
        )?;
        assert_eq!(stale_range.response.status, 412);
        assert_eq!(stale_range.length, 0);

        // Weak ETag in If-Match fails strong comparison -> 412.
        let weak_tag = format!("W/{}", v2.etag);
        assert_eq!(
            select(&v2, &req_headers(&[("if-match", &[&weak_tag])]))?
                .response
                .status,
            412
        );

        // Matching strong If-Match + Range succeeds with 206.
        let fresh_range = select(
            &v2,
            &req_headers(&[("if-match", &[&v2.etag]), ("range", &["bytes=4-7"])]),
        )?;
        assert_eq!(fresh_range.response.status, 206);
        assert_eq!((fresh_range.start, fresh_range.length), (4, 4));

        // Wildcard If-Match succeeds with 200.
        assert_eq!(
            select(&v2, &req_headers(&[("if-match", &["*"])]))?
                .response
                .status,
            200
        );

        // Stale If-Unmodified-Since without If-Match returns 412.
        let t1_http = httpdate::fmt_http_date(t1);
        let stale_ius = select(
            &v2,
            &req_headers(&[
                ("if-unmodified-since", &[&t1_http]),
                ("range", &["bytes=4-7"]),
            ]),
        )?;
        assert_eq!(stale_ius.response.status, 412);
        assert_eq!(stale_ius.length, 0);
        Ok(())
    }

    #[test]
    fn if_range_http_date_never_splices_subsecond_replacement_while_strong_etag_still_resumes()
    -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("release.bin");
        let t1 = SystemTime::UNIX_EPOCH
            + std::time::Duration::from_secs(1_700_000_000)
            + std::time::Duration::from_millis(100);
        let t2 = SystemTime::UNIX_EPOCH
            + std::time::Duration::from_secs(1_700_000_000)
            + std::time::Duration::from_millis(800);
        write_with_mtime(&target, b"AAAABBBB", t1)?;

        let settings = test_settings(&dir);
        let v1 = open_file(&settings, "/release.bin")?;
        let last_modified = httpdate::fmt_http_date(v1.modified);
        let etag_v1 = v1.etag;

        // Atomically replace with v2 (CCCCDDDD) 700ms later inside the same second.
        let staging = dir.path().join("release.tmp");
        write_with_mtime(&staging, b"CCCCDDDD", t2)?;
        std::fs::rename(&staging, &target)?;

        let v2 = open_file(&settings, "/release.bin")?;
        assert_eq!(httpdate::fmt_http_date(v2.modified), last_modified);
        assert_ne!(v2.etag, etag_v1);

        // Date-based If-Range is weak (1s granularity) and must fall back to full 200 (never 206 DDDD).
        let by_date = select(
            &v2,
            &req_headers(&[("if-range", &[&last_modified]), ("range", &["bytes=4-7"])]),
        )?;
        assert_eq!(by_date.response.status, 200);
        assert_eq!((by_date.start, by_date.length), (0, 8));

        // Stale strong ETag also falls back to full 200.
        let by_old_etag = select(
            &v2,
            &req_headers(&[("if-range", &[&etag_v1]), ("range", &["bytes=4-7"])]),
        )?;
        assert_eq!(by_old_etag.response.status, 200);
        assert_eq!((by_old_etag.start, by_old_etag.length), (0, 8));

        // Current strong ETag resumes cleanly with 206.
        let by_new_etag = select(
            &v2,
            &req_headers(&[("if-range", &[&v2.etag]), ("range", &["bytes=4-7"])]),
        )?;
        assert_eq!(by_new_etag.response.status, 206);
        assert_eq!((by_new_etag.start, by_new_etag.length), (4, 4));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn small_static_file_caches_etag_after_ctime_settles() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("small.css"), vec![b'x'; 2048])?;
        std::thread::sleep(std::time::Duration::from_millis(1050));
        let settings = test_settings(&dir);
        let hashes = || ETAG_HASH_OPS.with(std::cell::Cell::get);
        let start = hashes();
        let f1 = open_file(&settings, "/small.css")?;
        assert_eq!(hashes() - start, 1);
        for _ in 0..4 {
            assert_eq!(open_file(&settings, "/small.css")?.etag, f1.etag);
        }
        assert_eq!(
            hashes() - start,
            1,
            "small <=4KiB static files must reuse cached strong ETag after ctime settles"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn stat_timestamps_settled_enforces_subsec_and_coarse_windows() {
        let base_sec = 1_700_000_000i64;
        let base_ms = (base_sec as u64) * 1000;
        // Sub-second filesystem: requires >= 1000ms settle.
        assert!(!stat_timestamps_settled(
            base_sec,
            500_000_000,
            base_sec,
            500_000_000,
            base_ms + 550
        ));
        assert!(!stat_timestamps_settled(
            base_sec,
            500_000_000,
            base_sec,
            500_000_000,
            base_ms + 1499
        ));
        assert!(stat_timestamps_settled(
            base_sec,
            500_000_000,
            base_sec,
            500_000_000,
            base_ms + 1500
        ));
        // Coarse 1s-granularity filesystem (ctime_nsec == 0 && mtime_nsec == 0): requires >= 2000ms.
        assert!(!stat_timestamps_settled(
            base_sec,
            0,
            base_sec,
            0,
            base_ms + 1500
        ));
        assert!(stat_timestamps_settled(
            base_sec,
            0,
            base_sec,
            0,
            base_ms + 2000
        ));
        // Future mtime or negative timestamps are never considered settled.
        assert!(!stat_timestamps_settled(
            base_sec,
            100_000_000,
            base_sec + 10,
            0,
            base_ms + 2000
        ));
        assert!(!stat_timestamps_settled(-1, 0, base_sec, 0, base_ms + 5000));
    }
}
