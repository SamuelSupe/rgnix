use super::{
    Mode,
    config::{self, HookKind},
    kernel::{Attachment, Loaded, syscall},
    maps::{OWNER_MAGIC, OWNER_MAGIC_V2, Owner, OwnerV2},
};
use anyhow::{Context, Result, ensure};
use aya::maps::{Array, MapData};
use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
};

const BPF_FS_MAGIC: u32 = 0xcafe_4a11;

fn is_bpffs_magic(f_type: i64) -> bool {
    (f_type as u32) == BPF_FS_MAGIC
        && (f_type == i64::from(BPF_FS_MAGIC) || f_type == i64::from(BPF_FS_MAGIC as i32))
}

fn path_is_bpffs(path: &Path) -> bool {
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    unsafe { libc::statfs(cpath.as_ptr(), &mut stat) == 0 && is_bpffs_magic(stat.f_type as i64) }
}

fn non_empty_env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn lock_dir_candidates(
    explicit: Option<&Path>,
    pin_dir: Option<&Path>,
    runtime_dir: Option<&Path>,
    xdg_runtime_dir: Option<&Path>,
    euid: u32,
) -> Vec<PathBuf> {
    if let Some(dir) = explicit {
        return vec![dir.to_path_buf()];
    }
    let mut candidates = Vec::new();
    if let Some(dir) = runtime_dir {
        candidates.push(dir.join("rgnix-xdp"));
    }
    if euid == 0 {
        candidates.push(PathBuf::from("/run/rgnix-xdp"));
    }
    if let Some(dir) = xdg_runtime_dir {
        candidates.push(dir.join("rgnix-xdp"));
    }
    if euid != 0 {
        let run_user = PathBuf::from(format!("/run/user/{euid}"));
        if run_user.is_dir() {
            candidates.push(run_user.join("rgnix-xdp"));
        }
        candidates.push(PathBuf::from("/run/rgnix-xdp"));
    }
    if let Some(parent) = pin_dir.and_then(Path::parent)
        && !parent.as_os_str().is_empty()
        && !path_is_bpffs(parent)
    {
        candidates.push(parent.join(".rgnix-xdp-locks"));
    }
    candidates.push(std::env::temp_dir().join(format!("rgnix-xdp-{euid}")));
    candidates
}

fn lock_owner_allowed(uid: u32, mode: u32, euid: u32, allow_root_override: bool) -> bool {
    if uid == euid {
        return true;
    }
    allow_root_override && euid == 0 && (mode & 0o022) == 0
}

fn open_lock_directory(
    explicit: Option<&Path>,
    pin_dir: Option<&Path>,
    euid: u32,
    allow_root_override: bool,
) -> Result<(PathBuf, u32)> {
    let env_lock = non_empty_env_path("RGNIX_XDP_LOCK_DIR");
    let chosen_explicit = explicit.or(env_lock.as_deref());
    let runtime_dir = non_empty_env_path("RUNTIME_DIRECTORY");
    let xdg_runtime_dir = non_empty_env_path("XDG_RUNTIME_DIR");
    let candidates = lock_dir_candidates(
        chosen_explicit,
        pin_dir,
        runtime_dir.as_deref(),
        xdg_runtime_dir.as_deref(),
        euid,
    );
    let mut last_err = None;
    for dir in candidates {
        match ensure_lock_dir(&dir, euid, allow_root_override) {
            Ok(owner_uid) => return Ok((dir, owner_uid)),
            Err(err) => {
                if chosen_explicit.is_some() {
                    return Err(err);
                }
                last_err = Some(err);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("unable to initialize XDP lock directory")))
}

fn ensure_lock_dir(dir: &Path, euid: u32, allow_root_override: bool) -> Result<u32> {
    if !dir.exists() {
        std::fs::create_dir(dir)
            .with_context(|| format!("create XDP lock directory {}", dir.display()))?;
    }
    let meta = std::fs::symlink_metadata(dir)
        .with_context(|| format!("stat XDP lock directory {}", dir.display()))?;
    ensure!(
        meta.is_dir() && !meta.file_type().is_symlink(),
        "XDP lock directory {} must be a real directory",
        dir.display()
    );
    ensure!(
        lock_owner_allowed(meta.uid(), meta.mode(), euid, allow_root_override),
        "invalid XDP lock directory owner for {}",
        dir.display()
    );
    if meta.uid() == euid {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(meta.uid())
}

pub struct Pins {
    pub path: PathBuf,
    pub owner: Owner,
    legacy_owner_id: Option<u32>,
    staged_owner: Option<PathBuf>,
    _lock: File,
    keep: bool,
}
impl Pins {
    #[allow(dead_code)]
    pub fn open(interface: &str, mode: Mode, path: Option<PathBuf>, persist: bool) -> Result<Self> {
        Self::open_with_options(interface, mode, path, None, persist, false)
    }

    pub fn open_with_options(
        interface: &str,
        mode: Mode,
        path: Option<PathBuf>,
        lock_dir: Option<&Path>,
        persist: bool,
        for_detach: bool,
    ) -> Result<Self> {
        let name = CString::new(interface)?;
        let ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) };
        ensure!(ifindex != 0, "interface {interface} does not exist");
        let netns = std::fs::metadata("/proc/self/ns/net")?.ino();
        let owner = Owner {
            magic: OWNER_MAGIC,
            netns,
            ifindex,
            mode: match mode {
                Mode::Native => 4,
                Mode::Generic => 2,
            },
            abi_version: config::ABI,
            hook_kind: match HookKind::Xdp {
                HookKind::Xdp => 0,
                HookKind::TcIngress => 1,
                HookKind::TcEgress => 2,
            },
        };
        let euid = unsafe { libc::geteuid() };
        let path =
            path.unwrap_or_else(|| PathBuf::from(format!("/sys/fs/bpf/rgnix-{netns}-{ifindex}")));
        let (lock_directory, dir_uid) =
            open_lock_directory(lock_dir, Some(&path), euid, for_detach)?;
        let lock_path = lock_directory.join(format!("{netns}-{ifindex}.lock"));
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)?;
        let lock_file_meta = lock.metadata()?;
        ensure!(
            lock_file_meta.is_file()
                && (lock_file_meta.uid() == euid
                    || (for_detach && euid == 0 && lock_file_meta.uid() == dir_uid)),
            "XDP lock owner mismatch"
        );
        ensure!(
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
            "another XDP agent owns this interface"
        );
        if !path.exists() {
            std::fs::create_dir(&path)
                .context("create XDP pin directory; mount bpffs first or set --pin-dir")?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
        }
        let metadata = std::fs::symlink_metadata(&path)?;
        ensure!(
            metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && (metadata.uid() == euid || (for_detach && euid == 0))
                && metadata.mode() & 0o077 == 0,
            "pin directory must be a private directory owned by this UID"
        );
        let cpath = CString::new(path.as_os_str().as_bytes())?;
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        ensure!(
            unsafe { libc::statfs(cpath.as_ptr(), &mut stat) } == 0
                && is_bpffs_magic(stat.f_type as i64),
            "pin directory must be on bpffs"
        );
        let mut legacy_owner_id = None;
        let mut staged_owner = None;
        let owner_path = path.join("rgnix_owner");
        let staged_path = path.join("rgnix_owner.v3");
        if owner_path.exists() {
            // Recover from a crash between `link.replace_fd` and committing the
            // staged v3 owner pin: if the live pinned link already references
            // `rgnix_owner.v3`, finish promoting it before inspecting `rgnix_owner`.
            if staged_path.exists() {
                let mut promoted = false;
                if path.join("link").exists()
                    && let Ok(staged_data) = MapData::from_pin(&staged_path)
                    && let Ok(staged_info) = staged_data.info()
                    && staged_info.value_size() == std::mem::size_of::<Owner>() as u32
                    && let Ok(staged_map) =
                        Array::<_, Owner>::try_from(aya::maps::Map::Array(staged_data))
                    && staged_map.get(&0, 0).is_ok_and(|v| v == owner)
                    && let Ok(link_fd) = get(&path.join("link"))
                    && let Ok((ifindex, prog_id)) = (Attachment { fd: link_fd }).identity()
                    && ifindex == owner.ifindex
                    && let Ok(prog_fd) = get(&path.join(format!("program-{prog_id}")))
                    && let Ok(prog) = program_info(prog_fd.as_raw_fd())
                    && prog.maps.contains(&staged_info.id())
                {
                    promote_owner_pin(&staged_path, &owner_path)?;
                    promoted = true;
                }
                if !promoted {
                    let _ = std::fs::remove_file(&staged_path);
                }
            }
            let data = MapData::from_pin(&owner_path)?;
            let info = data.info()?;
            if info.value_size() == std::mem::size_of::<OwnerV2>() as u32 && owner.hook_kind == 0 {
                let map: Array<_, OwnerV2> = Array::try_from(aya::maps::Map::Array(data))?;
                let old = map.get(&0, 0)?;
                ensure!(
                    old.magic == OWNER_MAGIC_V2
                        && old.netns == owner.netns
                        && old.ifindex == owner.ifindex
                        && old.mode == owner.mode,
                    "pinned v2 state owner, interface, namespace or mode mismatch"
                );
                legacy_owner_id = Some(info.id());
                log::info!("staging pinned XDP owner map upgrade from ABI v2 to ABI v3");
                // Keep the v2 `rgnix_owner` pin intact until the new v3 program has
                // actually replaced the live link, so load/attach failures never
                // orphan the running persistent XDP attachment.
                create_owner(&staged_path, owner)?;
                staged_owner = Some(staged_path);
            } else {
                let map: Array<_, Owner> = Array::try_from(aya::maps::Map::Array(data))?;
                let old = map.get(&0, 0)?;
                ensure!(
                    old == owner,
                    "pinned state owner, interface, namespace, mode or ABI mismatch"
                );
            }
        } else {
            ensure!(
                std::fs::read_dir(&path)?.next().is_none(),
                "refusing an unowned nonempty pin directory"
            );
            create_owner(&owner_path, owner)?;
        }
        let existing = path.join("link").exists();
        ensure!(
            persist || !existing,
            "persistent attachment exists; use --persist or xdp detach explicitly"
        );
        Ok(Self {
            path,
            owner,
            legacy_owner_id,
            staged_owner,
            _lock: lock,
            keep: existing,
        })
    }
    pub fn attach(
        &mut self,
        loaded: &mut Loaded,
        interface: &str,
        mode: Mode,
        persist: bool,
    ) -> Result<Attachment> {
        loaded.bind_owner(self.owner)?;
        loaded.set_rate_divisor(rate_divisor_for_interface(interface))?;
        if persist {
            self.pin_program(loaded)?;
        }
        let link = if self.path.join("link").exists() {
            let (link, old) = self.owned_link()?;
            link.replace_fd(old.as_raw_fd() as u32, loaded)?;
            link
        } else {
            let link = loaded.attach(interface, mode)?;
            if persist {
                pin(link.fd.as_raw_fd(), &self.path.join("link"))?;
            }
            link
        };
        if let Some(staged) = self.staged_owner.take() {
            promote_owner_pin(&staged, &self.path.join("rgnix_owner"))?;
            self.legacy_owner_id = None;
        }
        self.keep = persist;
        if persist {
            self.prune_programs(loaded)?;
        }
        Ok(link)
    }
    pub fn pin_program(&self, loaded: &Loaded) -> Result<()> {
        let id = program_info(loaded.fd()? as i32)?.id;
        let path = self.path.join(format!("program-{id}"));
        if !path.exists() {
            pin(loaded.fd()? as i32, &path)?;
        }
        Ok(())
    }
    pub fn prune_programs(&self, loaded: &Loaded) -> Result<()> {
        let id = program_info(loaded.fd()? as i32)?.id;
        for entry in std::fs::read_dir(&self.path)? {
            let entry = entry?;
            if let Some(other) = entry
                .file_name()
                .to_str()
                .and_then(|n| n.strip_prefix("program-"))
                .and_then(|n| n.parse::<u32>().ok())
                && other != id
            {
                std::fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }
    fn owned_link(&self) -> Result<(Attachment, OwnedFd)> {
        let link = Attachment {
            fd: get(&self.path.join("link"))?,
        };
        let (ifindex, program_id) = link.identity()?;
        ensure!(
            ifindex == self.owner.ifindex,
            "pinned link belongs to a different interface"
        );
        let owner_id = MapData::from_pin(self.path.join("rgnix_owner"))?
            .info()?
            .id();
        let fd = get(&self.path.join(format!("program-{program_id}")))?;
        let program = program_info(fd.as_raw_fd())?;
        let owner_matched = program.maps.contains(&owner_id)
            || self
                .legacy_owner_id
                .is_some_and(|legacy| program.maps.contains(&legacy));
        ensure!(
            program.id == program_id && program.name[..9] == *b"rgnix_xdp" && owner_matched,
            "pinned link is not owned by this rgnix state"
        );
        Ok((link, fd))
    }
    pub fn detach(mut self) -> Result<()> {
        let (link, _program) = self.owned_link()?;
        std::fs::remove_file(self.path.join("link"))?;
        drop(link);
        for entry in std::fs::read_dir(&self.path)? {
            let entry = entry?;
            if entry
                .file_name()
                .to_str()
                .and_then(|n| n.strip_prefix("program-"))
                .is_some_and(|n| n.parse::<u32>().is_ok())
            {
                std::fs::remove_file(entry.path())?;
            }
        }
        self.keep = false;
        Ok(())
    }
}
impl Drop for Pins {
    fn drop(&mut self) {
        if let Some(staged) = self.staged_owner.take() {
            let _ = std::fs::remove_file(staged);
        }
        if !self.keep {
            if let Ok(entries) = std::fs::read_dir(&self.path) {
                for entry in entries.flatten() {
                    if entry
                        .file_name()
                        .to_str()
                        .and_then(|name| name.strip_prefix("program-"))
                        .is_some_and(|id| id.parse::<u32>().is_ok())
                    {
                        let _ = std::fs::remove_file(entry.path());
                    }
                }
            }
            for name in [
                "rgnix_owner",
                "rgnix_owner.v3",
                "rgnix_rates",
                "rgnix_keys",
                "rgnix_rates_pcpu",
                "rgnix_keys_pcpu",
                "rgnix_dynamic_bans",
            ] {
                let _ = std::fs::remove_file(self.path.join(name));
            }
            let _ = std::fs::remove_dir(&self.path);
        }
    }
}

fn promote_owner_pin(staged: &Path, dst: &Path) -> Result<()> {
    if std::fs::rename(staged, dst).is_ok() {
        return Ok(());
    }
    let fd = get(staged)?;
    let _ = std::fs::remove_file(dst);
    pin(fd.as_raw_fd(), dst)?;
    let _ = std::fs::remove_file(staged);
    Ok(())
}
pub fn rate_divisor_for_interface(interface: &str) -> u32 {
    let rx_queues = std::fs::read_dir(format!("/sys/class/net/{interface}/queues"))
        .map(|entries| {
            entries
                .flatten()
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_str()
                        .is_some_and(|n| n.starts_with("rx-"))
                })
                .count() as u32
        })
        .unwrap_or(0);
    let online = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) }.max(1) as u32;
    if rx_queues > 0 {
        rx_queues.min(online).max(1)
    } else {
        online.max(1)
    }
}
fn object_path(command: u32, fd: u32, path: &Path) -> Result<libc::c_long> {
    #[repr(C)]
    struct Attr {
        pathname: u64,
        fd: u32,
        flags: u32,
    }
    let path = CString::new(path.as_os_str().as_bytes())?;
    syscall(
        command,
        &mut Attr {
            pathname: path.as_ptr() as u64,
            fd,
            flags: 0,
        },
    )
}
fn get(path: &Path) -> Result<OwnedFd> {
    let fd = object_path(7, 0, path)?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}
fn pin(fd: i32, path: &Path) -> Result<()> {
    object_path(6, fd as u32, path)?;
    Ok(())
}

struct ProgramIdentity {
    id: u32,
    name: [u8; 16],
    maps: Vec<u32>,
}
fn program_info(fd: i32) -> Result<ProgramIdentity> {
    #[repr(C)]
    #[derive(Default)]
    struct ProgramInfo {
        kind: u32,
        id: u32,
        tag: [u8; 8],
        jit_len: u32,
        translated_len: u32,
        jit: u64,
        translated: u64,
        loaded_at: u64,
        uid: u32,
        map_count: u32,
        maps: u64,
        name: [u8; 16],
        ifindex: u32,
        flags: u32,
    }
    #[repr(C)]
    struct Info {
        fd: u32,
        length: u32,
        info: u64,
    }
    let mut maps = [0u32; 64];
    let mut info = ProgramInfo {
        map_count: maps.len() as u32,
        maps: maps.as_mut_ptr() as u64,
        ..Default::default()
    };
    syscall(
        15,
        &mut Info {
            fd: fd as u32,
            length: std::mem::size_of::<ProgramInfo>() as u32,
            info: &mut info as *mut ProgramInfo as u64,
        },
    )?;
    ensure!(
        info.map_count <= 64 && info.kind == 6,
        "invalid owned XDP program"
    );
    Ok(ProgramIdentity {
        id: info.id,
        name: info.name,
        maps: maps[..info.map_count as usize].to_vec(),
    })
}

fn create_owner(path: &Path, owner: Owner) -> Result<()> {
    // Publish identity before loading any other pinned map. A crash halfway through
    // loading can then be recovered without guessing ownership of an orphan map.
    #[repr(C)]
    struct Create {
        kind: u32,
        key_size: u32,
        value_size: u32,
        max_entries: u32,
        flags: u32,
        inner: u32,
        numa: u32,
        name: [u8; 16],
        ifindex: u32,
    }
    let mut name = [0; 16];
    name[..11].copy_from_slice(b"rgnix_owner");
    let fd = syscall(
        0,
        &mut Create {
            kind: 2,
            key_size: 4,
            value_size: std::mem::size_of::<Owner>() as u32,
            max_entries: 1,
            flags: 0,
            inner: 0,
            numa: 0,
            name,
            ifindex: 0,
        },
    )?;
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    let zero = 0u32;
    #[repr(C)]
    struct Update {
        fd: u32,
        pad: u32,
        key: u64,
        value: u64,
        flags: u64,
    }
    syscall(
        2,
        &mut Update {
            fd: fd.as_raw_fd() as u32,
            pad: 0,
            key: &zero as *const u32 as u64,
            value: &owner as *const Owner as u64,
            flags: 0,
        },
    )?;
    pin(fd.as_raw_fd(), path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bpffs_magic_accepts_both_64bit_and_32bit_sign_extended_values() {
        assert!(is_bpffs_magic(0x0000_0000_cafe_4a11_i64));
        // On 32-bit Linux, statfs.f_type is signed i32, so 0xcafe4a11 sign-extends to -889304559.
        let sign_extended_32bit = i64::from(0xcafe_4a11_u32 as i32);
        assert!(sign_extended_32bit < 0);
        assert!(is_bpffs_magic(sign_extended_32bit));
        // Unrelated magic or forged upper bits must be rejected.
        assert!(!is_bpffs_magic(0x0102_1994)); // tmpfs
        assert!(!is_bpffs_magic(0x1234_0000_cafe_4a11_i64));
    }

    #[test]
    fn lock_dir_resolution_and_root_detach_ownership_rules() {
        let explicit = Path::new("/custom/locks");
        assert_eq!(
            lock_dir_candidates(
                Some(explicit),
                None,
                Some(Path::new("/run/svc")),
                None,
                1000
            ),
            vec![PathBuf::from("/custom/locks")]
        );
        let non_root = lock_dir_candidates(
            None,
            Some(Path::new("/var/lib/rgnix/pins")),
            Some(Path::new("/run/rgnix")),
            Some(Path::new("/run/user/1000")),
            1000,
        );
        assert_eq!(non_root[0], PathBuf::from("/run/rgnix/rgnix-xdp"));
        assert_eq!(non_root[1], PathBuf::from("/run/user/1000/rgnix-xdp"));
        assert!(non_root.contains(&PathBuf::from("/var/lib/rgnix/.rgnix-xdp-locks")));

        // Normal run rejects foreign uid; root detach allows non-root private dir but rejects group/world-writable.
        assert!(!lock_owner_allowed(1000, 0o700, 0, false));
        assert!(lock_owner_allowed(1000, 0o700, 0, true));
        assert!(!lock_owner_allowed(1000, 0o770, 0, true));
        assert!(!lock_owner_allowed(1000, 0o702, 0, true));
        assert!(!lock_owner_allowed(0, 0o700, 1000, true));
    }
}
