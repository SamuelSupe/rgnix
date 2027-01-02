use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

pub const ABI: u32 = 3;
pub const MAX_RULES: usize = 128;
pub const MAX_SETS: usize = 32;
pub const RATE_CAPACITY: u32 = 65536;
pub const SET_CAPACITY: usize = 16384;
pub const DYNAMIC_BAN_CAPACITY: u32 = 65536;
pub const SYSTEM_RULES: [&str; 8] = [
    "default",
    "scope_bypass",
    "malformed",
    "unsupported",
    "fragment",
    "global_ceiling",
    "syncookie",
    "dynamic_ban",
];
#[cfg(target_os = "linux")]
pub(super) const PINNED_STATE_MAPS: [&str; 5] = [
    "rgnix_rates",
    "rgnix_keys",
    "rgnix_rates_pcpu",
    "rgnix_keys_pcpu",
    "rgnix_dynamic_bans",
];

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Pass,
    #[default]
    Drop,
    Policy,
}
impl Action {
    pub const fn code(self) -> u32 {
        match self {
            Self::Pass => 2,
            Self::Drop => 1,
            Self::Policy => 0,
        }
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HookKind {
    #[default]
    Xdp,
    TcIngress,
    TcEgress,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RateMode {
    #[default]
    Exact,
    PerCpu,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EncapMode {
    #[default]
    None,
    Ipip,
    Gre,
    Vxlan,
    Geneve,
}
impl EncapMode {
    pub const fn code(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Ipip => 1,
            Self::Gre => 2,
            Self::Vxlan => 3,
            Self::Geneve => 4,
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct SyncookieConfig {
    pub enabled: bool,
    pub mss: u16,
}
impl Default for SyncookieConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mss: 1460,
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct DynamicBanConfig {
    pub enabled: bool,
    pub max_entries: u32,
    pub default_ttl_secs: u64,
    pub min_prefix_v4: u8,
    pub min_prefix_v6: u8,
    pub allowlist: Vec<IpNet>,
    pub trusted_proxies: Vec<IpNet>,
}
impl Default for DynamicBanConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_entries: DYNAMIC_BAN_CAPACITY,
            default_ttl_secs: 300,
            min_prefix_v4: 24,
            min_prefix_v6: 48,
            allowlist: Vec::new(),
            trusted_proxies: Vec::new(),
        }
    }
}
fn default_vxlan_port() -> u16 {
    4789
}
fn default_geneve_port() -> u16 {
    6081
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Scope {
    pub destinations: Vec<IpNet>,
    pub ports: Vec<u16>,
    pub protocols: Vec<u8>,
    pub encap: EncapMode,
    #[serde(default = "default_vxlan_port")]
    pub vxlan_port: u16,
    #[serde(default = "default_geneve_port")]
    pub geneve_port: u16,
}
impl Default for Scope {
    fn default() -> Self {
        Self {
            destinations: Vec::new(),
            ports: Vec::new(),
            protocols: Vec::new(),
            encap: EncapMode::None,
            vxlan_port: default_vxlan_port(),
            geneve_port: default_geneve_port(),
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetEntry {
    pub cidr: IpNet,
    /// Absolute Unix seconds; zero means no expiry. Repeated reloads never extend a ban.
    #[serde(default)]
    pub expires_at: u64,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BuiltinAction {
    #[default]
    Drop,
    Pass,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BuiltinRateKey {
    #[default]
    Global,
    SrcIp,
    DstPort,
    SrcIpDstPort,
}
fn default_prefix4() -> u8 {
    32
}
fn default_prefix6() -> u8 {
    128
}
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BuiltinRateLimit {
    pub name: String,
    #[serde(default)]
    pub key: BuiltinRateKey,
    pub rate: u32,
    pub burst: u32,
    #[serde(default)]
    pub bytes: bool,
    #[serde(default = "default_prefix4")]
    pub prefix4: u8,
    #[serde(default = "default_prefix6")]
    pub prefix6: u8,
}
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BuiltinRule {
    pub name: String,
    #[serde(default)]
    pub action: BuiltinAction,
    #[serde(default)]
    pub ip_version: Option<u8>,
    #[serde(default)]
    pub protocol: Option<u8>,
    #[serde(default)]
    pub src_port: Option<u16>,
    #[serde(default)]
    pub src_port_range: Option<[u16; 2]>,
    #[serde(default)]
    pub dst_port: Option<u16>,
    #[serde(default)]
    pub dst_port_range: Option<[u16; 2]>,
    #[serde(default)]
    pub has_ports: Option<bool>,
    #[serde(default)]
    pub tcp_flags_mask: Option<u8>,
    #[serde(default)]
    pub tcp_flags_value: Option<u8>,
    #[serde(default)]
    pub tcp_invalid_flags: bool,
    #[serde(default)]
    pub icmp_type: Option<u8>,
    #[serde(default)]
    pub icmp_code: Option<u8>,
    #[serde(default)]
    pub fragmented: Option<bool>,
    #[serde(default)]
    pub src_set: Option<String>,
    #[serde(default)]
    pub dst_set: Option<String>,
    #[serde(default)]
    pub rate_limit: Option<BuiltinRateLimit>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct MapCapacities {
    pub rate_entries: Option<u32>,
    pub set_entries: Option<u32>,
    pub dynamic_ban_entries: Option<u32>,
    pub event_ring_bytes: Option<u32>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    pub revision: String,
    pub policy: Option<PathBuf>,
    pub policy_sha256: Option<String>,
    pub observe: bool,
    pub scope: Scope,
    pub malformed: Action,
    pub unsupported: Action,
    pub fragments: Action,
    pub ceiling_pps: u32,
    pub ceiling_burst: u32,
    pub event_sample_every: u32,
    pub event_max_per_second: u32,
    pub sets: BTreeMap<String, Vec<SetEntry>>,
    pub rate_mode: RateMode,
    pub syncookie: SyncookieConfig,
    pub dynamic_bans: DynamicBanConfig,
    pub default_action: BuiltinAction,
    pub rules: Vec<BuiltinRule>,
    pub map_capacities: MapCapacities,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            version: 1,
            revision: String::new(),
            policy: None,
            policy_sha256: None,
            observe: false,
            scope: Scope::default(),
            malformed: Action::Drop,
            unsupported: Action::Drop,
            fragments: Action::Policy,
            ceiling_pps: 1_000_000,
            ceiling_burst: 10_000,
            event_sample_every: 0,
            event_max_per_second: 100,
            sets: BTreeMap::new(),
            rate_mode: RateMode::Exact,
            syncookie: SyncookieConfig::default(),
            dynamic_bans: DynamicBanConfig::default(),
            default_action: BuiltinAction::Pass,
            rules: Vec::new(),
            map_capacities: MapCapacities::default(),
        }
    }
}
impl Config {
    pub fn read(path: Option<&Path>) -> Result<Self> {
        let value: Self = match path {
            Some(path) => serde_json::from_slice(&read_bounded(path, 4 * 1024 * 1024)?)
                .with_context(|| path.display().to_string())?,
            None => Self::default(),
        };
        value.validate()?;
        Ok(value)
    }
    pub fn validate(&self) -> Result<()> {
        let value = self;
        ensure!(value.version == 1, "unsupported XDP configuration version");
        ensure!(
            value.revision.len() <= 128 && !value.revision.chars().any(char::is_control),
            "invalid revision"
        );
        ensure!(
            value.scope.destinations.len() <= 32
                && value.scope.ports.len() <= 32
                && value.scope.protocols.len() <= 16,
            "scope exceeds 32 destinations/ports or 16 protocols"
        );
        ensure!(
            !value.scope.ports.contains(&0),
            "scope ports must be nonzero"
        );
        ensure!(
            !matches!(value.malformed, Action::Policy)
                && !matches!(value.unsupported, Action::Policy),
            "malformed/unsupported must be pass or drop"
        );
        ensure!(
            !matches!(value.fragments, Action::Drop) || value.scope.ports.is_empty(),
            "fragments: drop cannot be combined with scope.ports because fragments do not populate L4 ports; use IP/protocol scope instead"
        );
        ensure!(
            (1..=1_000_000_000).contains(&value.ceiling_pps)
                && (1..=1_000_000_000).contains(&value.ceiling_burst),
            "invalid global ceiling"
        );
        ensure!(
            value.event_max_per_second <= 1000,
            "event export is capped at 1000 samples/second"
        );
        ensure!(
            value.sets.len() <= MAX_SETS
                && value.sets.values().map(Vec::len).sum::<usize>() <= SET_CAPACITY,
            "address set capacity exceeded"
        );
        for (name, entries) in &value.sets {
            valid_name(name)?;
            let mut networks = std::collections::BTreeSet::new();
            for entry in entries {
                ensure!(
                    networks.insert(entry.cidr.trunc().to_string()),
                    "duplicate CIDR in set {name}"
                );
                ensure!(entry.expires_at <= 253402300799, "invalid address expiry");
            }
        }
        ensure!(
            value.scope.vxlan_port != 0,
            "scope.vxlan_port must be nonzero"
        );
        ensure!(
            value.scope.geneve_port != 0,
            "scope.geneve_port must be nonzero"
        );
        ensure!(
            !value.syncookie.enabled || (536..=9000).contains(&value.syncookie.mss),
            "syncookie.mss must be 536..=9000"
        );
        ensure!(
            (1..=DYNAMIC_BAN_CAPACITY).contains(&value.dynamic_bans.max_entries),
            "dynamic_bans.max_entries must be 1..={DYNAMIC_BAN_CAPACITY}"
        );
        ensure!(
            value.dynamic_bans.min_prefix_v4 <= 32
                && value.dynamic_bans.min_prefix_v6 <= 128
                && value.dynamic_bans.default_ttl_secs <= 2_592_000,
            "invalid dynamic_bans prefix or TTL limit"
        );
        if let Some(hash) = &value.policy_sha256 {
            ensure!(
                hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
                "policy_sha256 must be 64 hex digits"
            );
        }
        ensure!(
            value.rules.len() <= super::builtin::MAX_BUILTIN_RULES,
            "builtin rules exceed max count ({})",
            super::builtin::MAX_BUILTIN_RULES
        );
        let mut seen_rule_names = std::collections::BTreeSet::new();
        for rule in &value.rules {
            valid_name(&rule.name)?;
            ensure!(
                !SYSTEM_RULES.contains(&rule.name.as_str()),
                "reserved system rule name {}",
                rule.name
            );
            ensure!(
                seen_rule_names.insert(rule.name.as_str()),
                "duplicate rule name {}",
                rule.name
            );
            if let Some(ver) = rule.ip_version {
                ensure!(ver == 4 || ver == 6, "rule ip_version must be 4 or 6");
            }
            ensure!(
                !(rule.src_port.is_some() && rule.src_port_range.is_some()),
                "rule {} cannot set both src_port and src_port_range",
                rule.name
            );
            if let Some([min, max]) = rule.src_port_range {
                ensure!(min <= max, "rule {} src_port_range min > max", rule.name);
            }
            ensure!(
                !(rule.dst_port.is_some() && rule.dst_port_range.is_some()),
                "rule {} cannot set both dst_port and dst_port_range",
                rule.name
            );
            if let Some([min, max]) = rule.dst_port_range {
                ensure!(min <= max, "rule {} dst_port_range min > max", rule.name);
            }
            ensure!(
                rule.tcp_flags_mask.is_some() == rule.tcp_flags_value.is_some(),
                "rule {} must set both tcp_flags_mask and tcp_flags_value",
                rule.name
            );
            if let Some(s) = &rule.src_set {
                valid_name(s)?;
            }
            if let Some(s) = &rule.dst_set {
                valid_name(s)?;
            }
            if let Some(rl) = &rule.rate_limit {
                valid_name(&rl.name)?;
                ensure!(
                    (1..=1_000_000_000).contains(&rl.rate)
                        && (1..=1_000_000_000).contains(&rl.burst),
                    "rule {} rate_limit rate and burst must be 1..=1_000_000_000",
                    rule.name
                );
                ensure!(
                    rl.prefix4 <= 32 && rl.prefix6 <= 128,
                    "rule {} rate_limit prefix4/prefix6 out of range",
                    rule.name
                );
            }
        }
        if let Some(cap) = value.map_capacities.rate_entries {
            ensure!(
                (64..=1_048_576).contains(&cap),
                "map_capacities.rate_entries must be 64..=1_048_576"
            );
        }
        if let Some(cap) = value.map_capacities.set_entries {
            ensure!(
                (64..=1_048_576).contains(&cap),
                "map_capacities.set_entries must be 64..=1_048_576"
            );
        }
        if let Some(cap) = value.map_capacities.dynamic_ban_entries {
            ensure!(
                (64..=1_048_576).contains(&cap),
                "map_capacities.dynamic_ban_entries must be 64..=1_048_576"
            );
        }
        if let Some(bytes) = value.map_capacities.event_ring_bytes {
            ensure!(
                (4096..=16_777_216).contains(&bytes) && bytes.is_power_of_two(),
                "map_capacities.event_ring_bytes must be a power of two in 4096..=16_777_216"
            );
        }
        Ok(())
    }
    pub fn ceiling_id(&self) -> u64 {
        id(format!("ceiling:{}:{}", self.ceiling_pps, self.ceiling_burst).as_bytes())
    }
    pub fn source(&self, source: &Path, config_path: Option<&Path>) -> PathBuf {
        match &self.policy {
            Some(path) if path.is_relative() => config_path
                .and_then(Path::parent)
                .unwrap_or(Path::new("."))
                .join(path),
            Some(path) => path.clone(),
            None => source.to_owned(),
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Rule {
    pub name: String,
    pub line: usize,
    pub column: usize,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Metadata {
    pub abi: u32,
    pub compiler: String,
    pub source_sha256: String,
    pub rules: Vec<Rule>,
    pub sets: Vec<String>,
    pub keyed_rates: bool,
    pub rate_ids: Vec<u64>,
    #[serde(default)]
    pub syncookie_compiled: bool,
    #[serde(default)]
    pub per_cpu_rates_compiled: bool,
    #[serde(default)]
    pub hook: HookKind,
    #[serde(default)]
    pub dispatcher_config: Option<Config>,
    #[serde(default)]
    pub builtin: bool,
}
pub fn valid_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)),
        "names must contain 1..64 ASCII letters, digits, _, . or -"
    );
    Ok(())
}
pub fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
pub fn id(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(Sha256::digest(bytes)[..8].try_into().unwrap())
}
pub fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    crate::controls::read_bounded(path, limit)
}
