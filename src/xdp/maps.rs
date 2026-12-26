use super::{
    config::{self, Action, EncapMode, RateMode},
    kernel::Loaded,
};
use anyhow::{Context, Result, ensure};
use aya::{
    Pod,
    maps::{
        Array, HashMap, PerCpuArray, PerCpuHashMap,
        lpm_trie::{Key, LpmTrie},
    },
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, Ipv6Addr},
    time::{SystemTime, UNIX_EPOCH},
};

pub const OWNER_MAGIC: u64 = 0x52474e4958584433;
pub const OWNER_MAGIC_V2: u64 = 0x52474e4958584432;
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq)]
pub struct OwnerV2 {
    pub magic: u64,
    pub netns: u64,
    pub ifindex: u32,
    pub mode: u32,
}
unsafe impl Pod for OwnerV2 {}
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq)]
pub struct Owner {
    pub magic: u64,
    pub netns: u64,
    pub ifindex: u32,
    pub mode: u32,
    pub abi_version: u32,
    pub hook_kind: u32,
}
// These ABI structs contain only initialized integers/arrays, with explicit padding.
unsafe impl Pod for Owner {}
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Settings {
    pub observe: u32,
    pub malformed: u32,
    pub unsupported: u32,
    pub fragments: u32,
    pub destinations: u32,
    pub port_count: u32,
    pub protocol_count: u32,
    pub sample_every: u32,
    pub event_rate: u32,
    pub ceiling_rate: u32,
    pub ceiling_burst: u32,
    pub rate_mode: u32,
    pub ceiling_id: u64,
    pub syncookie_enabled: u32,
    pub syncookie_mss: u32,
    pub dynamic_bans_enabled: u32,
    pub encap_mode: u32,
    pub vxlan_port: u16,
    pub pad1: u16,
    pub rate_divisor: u32,
    pub ports: [u16; 32],
    pub protocols: [u8; 16],
}
unsafe impl Pod for Settings {}
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct BanValue {
    pub expires: u64,
    pub prefix: u32,
    pub pad: u32,
}
unsafe impl Pod for BanValue {}
#[repr(C)]
#[derive(Clone, Copy)]
struct SetValue {
    expires: u64,
    prefix: u32,
    pad: u32,
}
unsafe impl Pod for SetValue {}
#[repr(C)]
#[derive(Clone, Copy, Default, Serialize)]
pub struct RuleCount {
    pub packets: u64,
    pub bytes: u64,
}
unsafe impl Pod for RuleCount {}
#[derive(Serialize)]
pub struct RuleStats {
    pub rule: String,
    pub pass: RuleCount,
    pub drop: RuleCount,
    pub would_drop: RuleCount,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Event {
    pub timestamp: u64,
    pub length: u32,
    pub rule: u32,
    pub reason: u32,
    pub observed: u32,
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
    pub version: u8,
    pub protocol: u8,
    pub pad: u16,
}
unsafe impl Pod for Event {}
pub fn monotonic_ns() -> u64 {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // CLOCK_MONOTONIC shares bpf_ktime_get_ns's time base.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) };
    (time.tv_sec.max(0) as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(time.tv_nsec.max(0) as u64)
}
fn verdict(action: Action) -> u32 {
    match action {
        Action::Pass => 2,
        Action::Drop => 1,
        Action::Policy => 0,
    }
}
impl Loaded {
    pub(super) fn configure(&mut self) -> Result<()> {
        let config = &self.candidate.config;
        let mut settings = Settings {
            observe: u32::from(config.observe),
            malformed: verdict(config.malformed),
            unsupported: verdict(config.unsupported),
            fragments: verdict(config.fragments),
            destinations: config.scope.destinations.len() as u32,
            port_count: config.scope.ports.len() as u32,
            protocol_count: config.scope.protocols.len() as u32,
            sample_every: config.event_sample_every,
            event_rate: config.event_max_per_second,
            ceiling_rate: config.ceiling_pps,
            ceiling_burst: config.ceiling_burst,
            rate_mode: u32::from(matches!(config.rate_mode, RateMode::PerCpu)),
            ceiling_id: config::id(
                format!("ceiling:{}:{}", config.ceiling_pps, config.ceiling_burst).as_bytes(),
            ),
            syncookie_enabled: u32::from(config.syncookie.enabled),
            syncookie_mss: u32::from(config.syncookie.mss),
            dynamic_bans_enabled: u32::from(config.dynamic_bans.enabled),
            encap_mode: match config.scope.encap {
                EncapMode::None => 0,
                EncapMode::Ipip => 1,
                EncapMode::Gre => 2,
                EncapMode::Vxlan => 3,
            },
            vxlan_port: config.scope.vxlan_port,
            pad1: 0,
            rate_divisor: 1,
            ports: [0; 32],
            protocols: [0; 16],
        };
        settings.ports[..config.scope.ports.len()].copy_from_slice(&config.scope.ports);
        settings.protocols[..config.scope.protocols.len()].copy_from_slice(&config.scope.protocols);
        let mut map: Array<_, Settings> = Array::try_from(
            self.bpf
                .map_mut("rgnix_config")
                .context("missing settings map")?,
        )?;
        map.set(0, settings, 0)?;
        let mut owner: Array<_, Owner> = Array::try_from(
            self.bpf
                .map_mut("rgnix_owner")
                .context("missing owner map")?,
        )?;
        let identity = owner.get(&0, 0)?;
        ensure!(
            identity.magic == 0 || identity.magic == OWNER_MAGIC,
            "pinned owner map has incompatible ABI"
        );
        if identity.magic == 0 {
            owner.set(
                0,
                Owner {
                    magic: OWNER_MAGIC,
                    abi_version: config::ABI,
                    ..Default::default()
                },
                0,
            )?;
        }
        let mut sets: LpmTrie<_, [u8; 24], SetValue> =
            LpmTrie::try_from(self.bpf.map_mut("rgnix_sets").context("missing sets map")?)?;
        let wall = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let mono = monotonic_ns();
        let mut insert_raw = |set: u32, cidr: ipnet::IpNet, expires: u64| -> Result<()> {
            let mut bytes = [0; 24];
            bytes[..4].copy_from_slice(&set.to_ne_bytes());
            let bits = cidr.prefix_len() as u32;
            match cidr.trunc() {
                ipnet::IpNet::V4(net) => {
                    bytes[4..8].copy_from_slice(&4u32.to_ne_bytes());
                    bytes[8..12].copy_from_slice(&net.network().octets());
                }
                ipnet::IpNet::V6(net) => {
                    bytes[4..8].copy_from_slice(&6u32.to_ne_bytes());
                    bytes[8..].copy_from_slice(&net.network().octets());
                }
            }
            sets.insert(
                &Key::new(64 + bits, bytes),
                SetValue {
                    expires,
                    prefix: 64 + bits,
                    pad: 0,
                },
                0,
            )?;
            Ok(())
        };
        for cidr in &config.scope.destinations {
            insert_raw(u32::MAX, *cidr, 0)?;
        }
        for (slot, name) in self.candidate.metadata.sets.iter().enumerate() {
            let entries = config
                .sets
                .get(name)
                .with_context(|| format!("missing address set {name}"))?;
            let mut live = Vec::with_capacity(entries.len());
            for entry in entries {
                let deadline = u128::from(entry.expires_at) * 1_000_000_000;
                if entry.expires_at != 0 && deadline <= wall {
                    continue;
                }
                let expires = if entry.expires_at == 0 {
                    0
                } else {
                    mono.saturating_add((deadline - wall).min(u128::from(u64::MAX)) as u64)
                };
                live.push((entry.cidr, expires));
            }
            for (cidr, expires) in effective_set_entries(&live) {
                insert_raw(slot as u32, cidr, expires)?;
            }
        }
        Ok(())
    }
    pub fn set_rate_divisor(&mut self, divisor: u32) -> Result<()> {
        let divisor = divisor.max(1);
        let config = &self.candidate.config;
        if matches!(config.rate_mode, RateMode::PerCpu)
            && divisor > 1
            && (config.ceiling_pps < divisor || config.ceiling_burst < divisor)
        {
            log::warn!(
                "XDP per_cpu rate_mode has global ceiling (pps={}, burst={}) below rate_divisor={}; falling back to exact shared accounting for low-rate limiters",
                config.ceiling_pps,
                config.ceiling_burst,
                divisor
            );
        }
        let mut map: Array<_, Settings> = Array::try_from(
            self.bpf
                .map_mut("rgnix_config")
                .context("missing settings map")?,
        )?;
        let mut settings = map.get(&0, 0)?;
        settings.rate_divisor = divisor;
        map.set(0, settings, 0)?;
        Ok(())
    }
    pub fn bind_owner(&mut self, identity: Owner) -> Result<()> {
        let mut owner: Array<_, Owner> = Array::try_from(
            self.bpf
                .map_mut("rgnix_owner")
                .context("missing owner map")?,
        )?;
        let previous = owner.get(&0, 0)?;
        ensure!(
            previous.ifindex == 0 || previous == identity,
            "pinned state belongs to another interface, network namespace or mode"
        );
        owner.set(0, identity, 0)?;
        Ok(())
    }
    pub fn all_stats(&self) -> Result<[u64; 32]> {
        let map: PerCpuArray<_, u64> =
            PerCpuArray::try_from(self.bpf.map("rgnix_stats").context("missing stats map")?)?;
        let mut result = [0; 32];
        for (i, value) in result.iter_mut().enumerate() {
            *value = map.get(&(i as u32), 0)?.iter().copied().sum();
        }
        Ok(result)
    }
    pub fn rule_name(&self, slot: u32) -> String {
        const SYSTEM: [&str; 8] = [
            "default",
            "scope_bypass",
            "malformed",
            "unsupported",
            "fragment",
            "global_ceiling",
            "syncookie",
            "dynamic_ban",
        ];
        if slot < 8 {
            SYSTEM[slot as usize].into()
        } else {
            self.candidate
                .metadata
                .rules
                .get(slot as usize - 8)
                .map(|r| r.name.clone())
                .unwrap_or_else(|| "unknown".into())
        }
    }
    pub fn rule_stats(&self) -> Result<Vec<RuleStats>> {
        let map: PerCpuArray<_, RuleCount> = PerCpuArray::try_from(
            self.bpf
                .map("rgnix_rules")
                .context("missing rule counters")?,
        )?;
        let mut rows = vec![];
        for slot in 0..8 + self.candidate.metadata.rules.len() as u32 {
            let mut counts = [RuleCount::default(); 3];
            for (action, count) in counts.iter_mut().enumerate() {
                for cpu in map.get(&(slot * 3 + action as u32), 0)?.iter() {
                    count.packets += cpu.packets;
                    count.bytes += cpu.bytes;
                }
            }
            rows.push(RuleStats {
                rule: self.rule_name(slot),
                pass: counts[0],
                drop: counts[1],
                would_drop: counts[2],
            });
        }
        Ok(rows)
    }
    pub fn rate_entries(&self) -> Result<usize> {
        let mut total = 0usize;
        if let Some(shared_map) = self.bpf.map("rgnix_keys") {
            let shared: HashMap<_, [u8; 32], u64> = HashMap::try_from(shared_map)?;
            // Bounded even if concurrent LRU churn causes the kernel's iterator to revisit keys.
            total = total.saturating_add(
                shared
                    .keys()
                    .take(config::RATE_CAPACITY as usize)
                    .collect::<std::result::Result<Vec<_>, _>>()?
                    .len(),
            );
        }
        if matches!(self.candidate.config.rate_mode, RateMode::PerCpu)
            && let Some(pcpu_map) = self.bpf.map("rgnix_keys_pcpu")
        {
            let map: PerCpuHashMap<_, [u8; 32], u64> = PerCpuHashMap::try_from(pcpu_map)?;
            total = total.saturating_add(
                map.keys()
                    .take(config::RATE_CAPACITY as usize)
                    .collect::<std::result::Result<Vec<_>, _>>()?
                    .len(),
            );
        }
        Ok(total)
    }
    pub fn prune_rates(&mut self) -> Result<()> {
        let config = &self.candidate.config;
        let mut ids: BTreeSet<u64> = self.candidate.metadata.rate_ids.iter().copied().collect();
        ids.insert(0);
        ids.insert(config::id(
            format!("ceiling:{}:{}", config.ceiling_pps, config.ceiling_burst).as_bytes(),
        ));
        let mut map: HashMap<_, u64, u64> = HashMap::try_from(
            self.bpf
                .map_mut("rgnix_rates")
                .context("missing rates map")?,
        )?;
        let keys: Vec<_> = map
            .keys()
            .take(256)
            .collect::<std::result::Result<_, _>>()?;
        for key in keys {
            if !ids.contains(&key) {
                map.remove(&key)?;
            }
        }
        if let Some(pcpu_map) = self.bpf.map_mut("rgnix_rates_pcpu") {
            let mut pcpu: PerCpuHashMap<_, u64, u64> = PerCpuHashMap::try_from(pcpu_map)?;
            let keys: Vec<_> = pcpu
                .keys()
                .take(256)
                .collect::<std::result::Result<_, _>>()?;
            for key in keys {
                if !ids.contains(&key) {
                    pcpu.remove(&key)?;
                }
            }
        }
        Ok(())
    }
    pub fn events(&mut self) -> Result<Vec<Event>> {
        let mut events = vec![];
        for _ in 0..256 {
            let Some(bytes) = self.event_ring.next() else {
                break;
            };
            ensure!(
                bytes.len() == std::mem::size_of::<Event>(),
                "invalid event ABI"
            );
            // Ringbuf records may be unaligned; all event bit patterns are valid integers.
            events.push(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<Event>()) });
        }
        Ok(events)
    }
    pub fn upsert_dynamic_ban(&mut self, cidr: ipnet::IpNet, ttl_secs: u64) -> Result<()> {
        let cidr = cidr.trunc();
        let max_entries = self.candidate.config.dynamic_bans.max_entries as usize;
        let (key, prefix) = ban_lpm_key(cidr);
        let mono = monotonic_ns();
        if self.dynamic_ban_index.is_none() {
            let _ = self.prune_dynamic_bans()?;
        }
        // LpmTrie::get performs longest-prefix match, so require an exact prefix match
        // (and an unexpired entry) before skipping the capacity check.
        let (already_active, covering_expires) = {
            let bans: LpmTrie<_, [u8; 20], BanValue> = LpmTrie::try_from(
                self.bpf
                    .map("rgnix_dynamic_bans")
                    .context("missing rgnix_dynamic_bans map")?,
            )?;
            match bans.get(&key, 0) {
                Ok(v) if v.prefix == prefix => (v.expires == 0 || v.expires > mono, None),
                Ok(v) if v.prefix < prefix && (v.expires == 0 || v.expires > mono) => {
                    (false, Some(v.expires))
                }
                _ => (false, None),
            }
        };
        if !already_active {
            let active = match self.dynamic_ban_active {
                Some(count) if count < max_entries => count,
                _ => self.prune_dynamic_bans()?.0,
            };
            ensure!(
                active < max_entries,
                "dynamic_bans capacity exceeded (max_entries={max_entries})"
            );
            self.dynamic_ban_active = Some(active + 1);
        }
        let mut expires = if ttl_secs == 0 {
            0
        } else {
            mono.saturating_add(ttl_secs.saturating_mul(1_000_000_000))
        };
        if let Some(cov) = covering_expires {
            expires = merge_expiry(expires, cov);
        }
        if let Some(index) = &self.dynamic_ban_index
            && let Some(cov) = index.covering_expiry(cidr, mono)
        {
            expires = merge_expiry(expires, cov);
        }
        let mut bans: LpmTrie<_, [u8; 20], BanValue> = LpmTrie::try_from(
            self.bpf
                .map_mut("rgnix_dynamic_bans")
                .context("missing rgnix_dynamic_bans map")?,
        )?;
        bans.insert(
            &key,
            BanValue {
                expires,
                prefix,
                pad: 0,
            },
            0,
        )?;
        let has_more_specific = if let Some(index) = &mut self.dynamic_ban_index {
            index.insert(cidr, expires);
            index.has_more_specific_than(cidr)
        } else {
            cidr.prefix_len() < cidr.max_prefix_len()
        };
        // Only scan the BPF trie if an active entry with a strictly longer prefix length
        // actually exists (e.g., homogeneous IPv6 /64 auto-bans do ZERO BPF scans!).
        if has_more_specific {
            let mut to_raise = Vec::new();
            for item in bans.iter().take(config::DYNAMIC_BAN_CAPACITY as usize) {
                let (existing_key, existing_val) = item?;
                if let Some(existing_cidr) = ban_key_to_ipnet(&existing_key)
                    && cidr_strictly_covers(cidr, existing_cidr)
                {
                    let merged = merge_expiry(existing_val.expires, expires);
                    if merged != existing_val.expires {
                        to_raise.push((
                            existing_key,
                            BanValue {
                                expires: merged,
                                prefix: existing_val.prefix,
                                pad: 0,
                            },
                        ));
                    }
                }
            }
            for (k, v) in to_raise {
                let _ = bans.insert(&k, v, 0);
            }
        }
        Ok(())
    }
    pub fn delete_dynamic_ban(&mut self, cidr: ipnet::IpNet) -> Result<()> {
        let cidr = cidr.trunc();
        let mut bans: LpmTrie<_, [u8; 20], BanValue> = LpmTrie::try_from(
            self.bpf
                .map_mut("rgnix_dynamic_bans")
                .context("missing rgnix_dynamic_bans map")?,
        )?;
        let (key, _) = ban_lpm_key(cidr);
        bans.remove(&key)?;
        if let Some(active) = &mut self.dynamic_ban_active {
            *active = active.saturating_sub(1);
        }
        if let Some(index) = &mut self.dynamic_ban_index {
            index.remove(cidr);
        }
        Ok(())
    }
    pub fn prune_dynamic_bans(&mut self) -> Result<(usize, usize)> {
        let mut bans: LpmTrie<_, [u8; 20], BanValue> = LpmTrie::try_from(
            self.bpf
                .map_mut("rgnix_dynamic_bans")
                .context("missing rgnix_dynamic_bans map")?,
        )?;
        let now = monotonic_ns();
        let mut active = 0usize;
        let mut expired = Vec::new();
        let mut index = DynamicBanIndex::default();
        let mut live_entries = Vec::new();
        for item in bans.iter().take(config::DYNAMIC_BAN_CAPACITY as usize) {
            let (key, value) = item?;
            if value.expires != 0 && value.expires <= now {
                expired.push(key);
            } else {
                active += 1;
                if let Some(cidr) = ban_key_to_ipnet(&key) {
                    index.insert(cidr, value.expires);
                    live_entries.push((key, cidr, value));
                }
            }
        }
        let purged = expired.len();
        for key in expired {
            let _ = bans.remove(&key);
        }
        // Repair any pre-existing shadowing loaded from pinned maps in O(N * K),
        // where K is the number of distinct active prefix lengths (<= 32/128, 0 for homogeneous /64s).
        if !index.subnets.is_empty() {
            for (key, cidr, value) in live_entries {
                if let Some(cov) = index.covering_expiry(cidr, now) {
                    let merged = merge_expiry(value.expires, cov);
                    if merged != value.expires {
                        let _ = bans.insert(
                            &key,
                            BanValue {
                                expires: merged,
                                prefix: value.prefix,
                                pad: 0,
                            },
                            0,
                        );
                    }
                }
            }
        }
        self.dynamic_ban_active = Some(active);
        self.dynamic_ban_index = Some(index);
        Ok((active, purged))
    }
}

/// Prefix-length-indexed view of active dynamic bans enabling O(1) covering-prefix
/// queries (at most 32 IPv4 / 128 IPv6 hash probes) and skipping full-map scans when
/// no more-specific prefixes exist.
#[derive(Default)]
pub(super) struct DynamicBanIndex {
    subnets: std::collections::HashMap<(u8, u8, u128), u64>,
    v4_subnet_lens: u64,
    v6_subnet_lens: u128,
    v4_all_lens: u64,
    v6_all_lens_lo: u128,
    has_v6_128: bool,
}

impl DynamicBanIndex {
    fn insert(&mut self, cidr: ipnet::IpNet, expires: u64) {
        let (ver, plen, addr) = cidr_key(cidr);
        if ver == 4 {
            self.v4_all_lens |= 1u64 << plen;
            if plen < 32 {
                self.v4_subnet_lens |= 1u64 << plen;
                self.subnets
                    .entry((4, plen, addr))
                    .and_modify(|cur| *cur = merge_expiry(*cur, expires))
                    .or_insert(expires);
            }
        } else {
            if plen == 128 {
                self.has_v6_128 = true;
            } else {
                self.v6_all_lens_lo |= 1u128 << plen;
                self.v6_subnet_lens |= 1u128 << plen;
                self.subnets
                    .entry((6, plen, addr))
                    .and_modify(|cur| *cur = merge_expiry(*cur, expires))
                    .or_insert(expires);
            }
        }
    }

    fn remove(&mut self, cidr: ipnet::IpNet) {
        let (ver, plen, addr) = cidr_key(cidr);
        if (ver == 4 && plen < 32) || (ver == 6 && plen < 128) {
            self.subnets.remove(&(ver, plen, addr));
        }
    }

    fn has_more_specific_than(&self, cidr: ipnet::IpNet) -> bool {
        let (ver, plen, _) = cidr_key(cidr);
        if ver == 4 {
            plen < 32 && (self.v4_all_lens >> (plen + 1)) != 0
        } else {
            plen < 128
                && (self.has_v6_128 || (plen < 127 && (self.v6_all_lens_lo >> (plen + 1)) != 0))
        }
    }

    fn covering_expiry(&self, cidr: ipnet::IpNet, now: u64) -> Option<u64> {
        let (ver, plen, addr) = cidr_key(cidr);
        if plen == 0 {
            return None;
        }
        let mut best: Option<u64> = None;
        if ver == 4 {
            let mut mask = self.v4_subnet_lens & ((1u64 << plen) - 1);
            while mask != 0 {
                let p = mask.trailing_zeros() as u8;
                mask &= mask - 1;
                if let Some(&sub_exp) = self.subnets.get(&(4, p, truncate_addr_key(4, addr, p)))
                    && (sub_exp == 0 || sub_exp > now)
                {
                    best = Some(best.map_or(sub_exp, |cur| merge_expiry(cur, sub_exp)));
                }
            }
        } else {
            let mut mask = if plen >= 128 {
                self.v6_subnet_lens
            } else {
                self.v6_subnet_lens & ((1u128 << plen) - 1)
            };
            while mask != 0 {
                let p = mask.trailing_zeros() as u8;
                mask &= mask - 1;
                if let Some(&sub_exp) = self.subnets.get(&(6, p, truncate_addr_key(6, addr, p)))
                    && (sub_exp == 0 || sub_exp > now)
                {
                    best = Some(best.map_or(sub_exp, |cur| merge_expiry(cur, sub_exp)));
                }
            }
        }
        best
    }
}

#[inline]
fn cidr_key(cidr: ipnet::IpNet) -> (u8, u8, u128) {
    match cidr.trunc() {
        ipnet::IpNet::V4(v4) => (4, v4.prefix_len(), u128::from(u32::from(v4.network()))),
        ipnet::IpNet::V6(v6) => (6, v6.prefix_len(), u128::from(v6.network())),
    }
}

#[inline]
fn truncate_addr_key(ver: u8, addr: u128, prefix_len: u8) -> u128 {
    match ver {
        4 => {
            if prefix_len == 0 {
                0
            } else if prefix_len >= 32 {
                addr
            } else {
                addr & u128::from(u32::MAX << (32 - prefix_len))
            }
        }
        _ => {
            if prefix_len == 0 {
                0
            } else if prefix_len >= 128 {
                addr
            } else {
                addr & (u128::MAX << (128 - prefix_len))
            }
        }
    }
}

/// Combines two LPM entry expirations where `0` represents "never expires" (infinity).
pub(crate) fn merge_expiry(a: u64, b: u64) -> u64 {
    if a == 0 || b == 0 { 0 } else { a.max(b) }
}

pub(crate) fn cidr_strictly_covers(covering: ipnet::IpNet, inner: ipnet::IpNet) -> bool {
    match (covering, inner) {
        (ipnet::IpNet::V4(cov), ipnet::IpNet::V4(sub)) => {
            cov.prefix_len() < sub.prefix_len() && cov.contains(&sub.network())
        }
        (ipnet::IpNet::V6(cov), ipnet::IpNet::V6(sub)) => {
            cov.prefix_len() < sub.prefix_len() && cov.contains(&sub.network())
        }
        _ => false,
    }
}

/// Propagates covering-prefix expirations onto more-specific CIDRs in O(N * K) time
/// (K <= distinct active prefix lengths) so a single BPF `LPM_TRIE` lookup never lets
/// an expiring specific entry shadow an active covering prefix.
pub(crate) fn effective_set_entries(entries: &[(ipnet::IpNet, u64)]) -> Vec<(ipnet::IpNet, u64)> {
    let mut merged: BTreeMap<ipnet::IpNet, u64> = BTreeMap::new();
    for &(cidr, exp) in entries {
        let norm = cidr.trunc();
        merged
            .entry(norm)
            .and_modify(|cur| *cur = merge_expiry(*cur, exp))
            .or_insert(exp);
    }
    let mut by_key: std::collections::HashMap<(u8, u8, u128), u64> =
        std::collections::HashMap::with_capacity(merged.len());
    let mut v4_lens = 0u64;
    let mut v6_lens = 0u128;
    for (&cidr, &exp) in &merged {
        let (ver, plen, addr) = cidr_key(cidr);
        by_key.insert((ver, plen, addr), exp);
        if ver == 4 && plen < 32 {
            v4_lens |= 1u64 << plen;
        } else if ver == 6 && plen < 128 {
            v6_lens |= 1u128 << plen;
        }
    }
    merged
        .into_iter()
        .map(|(cidr, mut exp)| {
            let (ver, plen, addr) = cidr_key(cidr);
            if plen > 0 {
                if ver == 4 {
                    let mut mask = v4_lens & ((1u64 << plen) - 1);
                    while mask != 0 {
                        let p = mask.trailing_zeros() as u8;
                        mask &= mask - 1;
                        if let Some(&cov_exp) = by_key.get(&(4, p, truncate_addr_key(4, addr, p))) {
                            exp = merge_expiry(exp, cov_exp);
                        }
                    }
                } else {
                    let mut mask = if plen >= 128 {
                        v6_lens
                    } else {
                        v6_lens & ((1u128 << plen) - 1)
                    };
                    while mask != 0 {
                        let p = mask.trailing_zeros() as u8;
                        mask &= mask - 1;
                        if let Some(&cov_exp) = by_key.get(&(6, p, truncate_addr_key(6, addr, p))) {
                            exp = merge_expiry(exp, cov_exp);
                        }
                    }
                }
            }
            (cidr, exp)
        })
        .collect()
}

fn ban_key_to_ipnet(key: &Key<[u8; 20]>) -> Option<ipnet::IpNet> {
    let bits = key.prefix_len().checked_sub(32)?;
    let data = key.data();
    let version = u32::from_ne_bytes(data[..4].try_into().ok()?);
    match version {
        4 if bits <= 32 => {
            let octets: [u8; 4] = data[4..8].try_into().ok()?;
            ipnet::Ipv4Net::new(Ipv4Addr::from(octets), bits as u8)
                .ok()
                .map(|n| ipnet::IpNet::V4(n.trunc()))
        }
        6 if bits <= 128 => {
            let octets: [u8; 16] = data[4..20].try_into().ok()?;
            ipnet::Ipv6Net::new(Ipv6Addr::from(octets), bits as u8)
                .ok()
                .map(|n| ipnet::IpNet::V6(n.trunc()))
        }
        _ => None,
    }
}
fn ban_lpm_key(cidr: ipnet::IpNet) -> (Key<[u8; 20]>, u32) {
    let mut bytes = [0u8; 20];
    let bits = cidr.prefix_len() as u32;
    match cidr.trunc() {
        ipnet::IpNet::V4(net) => {
            bytes[..4].copy_from_slice(&4u32.to_ne_bytes());
            bytes[4..8].copy_from_slice(&net.network().octets());
        }
        ipnet::IpNet::V6(net) => {
            bytes[..4].copy_from_slice(&6u32.to_ne_bytes());
            bytes[4..].copy_from_slice(&net.network().octets());
        }
    }
    (Key::new(32 + bits, bytes), 32 + bits)
}
