use super::config::{
    self, BuiltinAction, BuiltinRateKey, Config, HookKind, Metadata, RateMode, Rule,
};
use anyhow::{Result, ensure};
use std::collections::BTreeMap;

pub const MAX_BUILTIN_RULES: usize = 32;

const RM_VERSION: u32 = 1 << 0;
const RM_PROTOCOL: u32 = 1 << 1;
const RM_SRC_PORT: u32 = 1 << 2;
const RM_DST_PORT: u32 = 1 << 3;
const RM_TCP_FLAGS: u32 = 1 << 4;
const RM_TCP_INVALID: u32 = 1 << 5;
const RM_ICMP_TYPE: u32 = 1 << 6;
const RM_ICMP_CODE: u32 = 1 << 7;
const RM_FRAGMENTED: u32 = 1 << 8;
const RM_SRC_SET: u32 = 1 << 9;
const RM_DST_SET: u32 = 1 << 10;
const RM_RATE_LIMIT: u32 = 1 << 11;
const RM_HAS_PORTS: u32 = 1 << 12;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BuiltinRuleC {
    pub flags: u32,
    pub action: u32,
    pub src_set_slot: u32,
    pub dst_set_slot: u32,
    pub src_port_min: u16,
    pub src_port_max: u16,
    pub dst_port_min: u16,
    pub dst_port_max: u16,
    pub ip_version: u8,
    pub protocol: u8,
    pub tcp_flags_mask: u8,
    pub tcp_flags_val: u8,
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub fragmented_val: u8,
    pub rate_kind: u8,
    pub rate_prefix4: u8,
    pub rate_prefix6: u8,
    pub rate_bytes: u8,
    pub has_ports_val: u8,
    pub rate_limit: u32,
    pub rate_burst: u32,
    pub pad1: u32,
    pub rate_id: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuiltinProgram {
    pub rule_count: u32,
    pub default_action: u32,
    pub rules: [BuiltinRuleC; MAX_BUILTIN_RULES],
}

impl Default for BuiltinProgram {
    fn default() -> Self {
        Self {
            rule_count: 0,
            default_action: 2,
            rules: [BuiltinRuleC::default(); MAX_BUILTIN_RULES],
        }
    }
}

const _: () = assert!(std::mem::size_of::<BuiltinRuleC>() == 56);
const _: () = assert!(std::mem::size_of::<BuiltinProgram>() == 8 + MAX_BUILTIN_RULES * 56);

#[cfg(target_os = "linux")]
unsafe impl aya::Pod for BuiltinRuleC {}
#[cfg(target_os = "linux")]
unsafe impl aya::Pod for BuiltinProgram {}

pub fn is_embedded() -> bool {
    cfg!(all(
        target_os = "linux",
        target_endian = "little",
        rgnix_xdp_builtin_embedded
    ))
}

#[cfg(all(
    target_os = "linux",
    target_endian = "little",
    rgnix_xdp_builtin_embedded
))]
mod embedded {
    pub static K0_P0_S0: &[u8] =
        aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/xdp_builtin_k0_p0_s0.o"));
    pub static K0_P0_S1: &[u8] =
        aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/xdp_builtin_k0_p0_s1.o"));
    pub static K0_P1_S0: &[u8] =
        aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/xdp_builtin_k0_p1_s0.o"));
    pub static K0_P1_S1: &[u8] =
        aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/xdp_builtin_k0_p1_s1.o"));
    pub static K1_P0_S0: &[u8] =
        aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/xdp_builtin_k1_p0_s0.o"));
    pub static K1_P0_S1: &[u8] =
        aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/xdp_builtin_k1_p0_s1.o"));
    pub static K1_P1_S0: &[u8] =
        aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/xdp_builtin_k1_p1_s0.o"));
    pub static K1_P1_S1: &[u8] =
        aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/xdp_builtin_k1_p1_s1.o"));
}

pub fn select_object(keyed: bool, per_cpu: bool, syncookie: bool) -> Result<&'static [u8]> {
    #[cfg(all(
        target_os = "linux",
        target_endian = "little",
        rgnix_xdp_builtin_embedded
    ))]
    {
        Ok(match (keyed, per_cpu, syncookie) {
            (false, false, false) => embedded::K0_P0_S0,
            (false, false, true) => embedded::K0_P0_S1,
            (false, true, false) => embedded::K0_P1_S0,
            (false, true, true) => embedded::K0_P1_S1,
            (true, false, false) => embedded::K1_P0_S0,
            (true, false, true) => embedded::K1_P0_S1,
            (true, true, false) => embedded::K1_P1_S0,
            (true, true, true) => embedded::K1_P1_S1,
        })
    }
    #[cfg(not(all(
        target_os = "linux",
        target_endian = "little",
        rgnix_xdp_builtin_embedded
    )))]
    {
        let _ = (keyed, per_cpu, syncookie);
        anyhow::bail!(
            "this rgnix binary was built without embedded CO-RE XDP objects; rebuild on little-endian Linux with clang installed or pass an explicit .rgl/.o policy"
        );
    }
}

pub fn needs_keyed_rates(config: &Config) -> bool {
    config.rules.iter().any(|rule| {
        rule.rate_limit
            .as_ref()
            .is_some_and(|rl| rl.key != BuiltinRateKey::Global)
    })
}

pub fn build_program(config: &Config, base_meta: &Metadata) -> Result<(BuiltinProgram, Metadata)> {
    ensure!(
        config.rules.len() <= MAX_BUILTIN_RULES,
        "builtin XDP mode supports at most {MAX_BUILTIN_RULES} declarative rules"
    );
    let mut program = BuiltinProgram {
        rule_count: config.rules.len() as u32,
        default_action: match config.default_action {
            BuiltinAction::Drop => 1,
            BuiltinAction::Pass => 2,
        },
        rules: [BuiltinRuleC::default(); MAX_BUILTIN_RULES],
    };

    let mut set_slots: BTreeMap<String, u32> = BTreeMap::new();
    let mut sets: Vec<String> = Vec::new();
    let mut register_set = |name: &str| -> Result<u32> {
        if let Some(&slot) = set_slots.get(name) {
            return Ok(slot);
        }
        ensure!(
            config.sets.contains_key(name),
            "builtin rule references missing address set {name}"
        );
        ensure!(
            sets.len() < config::MAX_SETS,
            "builtin rules exceed max address set count"
        );
        let slot = sets.len() as u32;
        sets.push(name.to_owned());
        set_slots.insert(name.to_owned(), slot);
        Ok(slot)
    };

    let mut rules_meta = Vec::with_capacity(config.rules.len());
    let mut rate_ids = Vec::new();
    let mut keyed_rates = false;

    for (idx, rule) in config.rules.iter().enumerate() {
        let mut c = BuiltinRuleC {
            action: match rule.action {
                BuiltinAction::Drop => 1,
                BuiltinAction::Pass => 2,
            },
            ..BuiltinRuleC::default()
        };

        if let Some(ver) = rule.ip_version {
            c.flags |= RM_VERSION;
            c.ip_version = ver;
        }
        if let Some(proto) = rule.protocol {
            c.flags |= RM_PROTOCOL;
            c.protocol = proto;
        }
        if let Some(has_ports) = rule.has_ports {
            c.flags |= RM_HAS_PORTS;
            c.has_ports_val = u8::from(has_ports);
        }
        if let Some(port) = rule.src_port {
            c.flags |= RM_SRC_PORT;
            c.src_port_min = port;
            c.src_port_max = port;
        } else if let Some([min, max]) = rule.src_port_range {
            c.flags |= RM_SRC_PORT;
            c.src_port_min = min;
            c.src_port_max = max;
        }
        if let Some(port) = rule.dst_port {
            c.flags |= RM_DST_PORT;
            c.dst_port_min = port;
            c.dst_port_max = port;
        } else if let Some([min, max]) = rule.dst_port_range {
            c.flags |= RM_DST_PORT;
            c.dst_port_min = min;
            c.dst_port_max = max;
        }
        if let (Some(mask), Some(val)) = (rule.tcp_flags_mask, rule.tcp_flags_value) {
            c.flags |= RM_TCP_FLAGS;
            c.tcp_flags_mask = mask;
            c.tcp_flags_val = val;
        }
        if rule.tcp_invalid_flags {
            c.flags |= RM_TCP_INVALID;
        }
        if let Some(t) = rule.icmp_type {
            c.flags |= RM_ICMP_TYPE;
            c.icmp_type = t;
        }
        if let Some(code) = rule.icmp_code {
            c.flags |= RM_ICMP_CODE;
            c.icmp_code = code;
        }
        if let Some(frag) = rule.fragmented {
            c.flags |= RM_FRAGMENTED;
            c.fragmented_val = u8::from(frag);
        }
        if let Some(src_set) = &rule.src_set {
            c.flags |= RM_SRC_SET;
            c.src_set_slot = register_set(src_set)?;
        }
        if let Some(dst_set) = &rule.dst_set {
            c.flags |= RM_DST_SET;
            c.dst_set_slot = register_set(dst_set)?;
        }
        if let Some(rl) = &rule.rate_limit {
            c.flags |= RM_RATE_LIMIT;
            let (kind_code, key_tag) = match rl.key {
                BuiltinRateKey::Global => (0u8, "global"),
                BuiltinRateKey::SrcIp => {
                    keyed_rates = true;
                    (1u8, "src_ip")
                }
                BuiltinRateKey::DstPort => {
                    keyed_rates = true;
                    (2u8, "dst_port")
                }
                BuiltinRateKey::SrcIpDstPort => {
                    keyed_rates = true;
                    (3u8, "src_ip_dst_port")
                }
            };
            let mode = if rl.bytes { "bytes" } else { "packets" };
            let rate_id = config::id(
                format!(
                    "rate:{mode}:{}:{key_tag}:{}:{}:{}:{}",
                    rl.name, rl.prefix4, rl.prefix6, rl.rate, rl.burst
                )
                .as_bytes(),
            );
            c.rate_kind = kind_code;
            c.rate_prefix4 = rl.prefix4;
            c.rate_prefix6 = rl.prefix6;
            c.rate_bytes = u8::from(rl.bytes);
            c.rate_limit = rl.rate;
            c.rate_burst = rl.burst;
            c.rate_id = rate_id;
            rate_ids.push(rate_id);
        }

        program.rules[idx] = c;
        rules_meta.push(Rule {
            name: rule.name.clone(),
            line: idx + 1,
            column: 1,
        });
    }

    if keyed_rates {
        ensure!(
            base_meta.keyed_rates,
            "builtin XDP object was compiled without keyed rate maps"
        );
    }
    if matches!(config.rate_mode, RateMode::PerCpu) {
        ensure!(
            base_meta.per_cpu_rates_compiled,
            "builtin XDP object was compiled without per_cpu rate maps"
        );
    }
    if config.syncookie.enabled {
        ensure!(
            base_meta.syncookie_compiled,
            "builtin XDP object was compiled without syncookie support"
        );
    }

    let meta = Metadata {
        abi: base_meta.abi,
        compiler: base_meta.compiler.clone(),
        source_sha256: base_meta.source_sha256.clone(),
        rules: rules_meta,
        sets,
        keyed_rates: base_meta.keyed_rates,
        rate_ids,
        syncookie_compiled: base_meta.syncookie_compiled,
        per_cpu_rates_compiled: base_meta.per_cpu_rates_compiled,
        hook: HookKind::Xdp,
        dispatcher_config: None,
        builtin: true,
    };

    Ok((program, meta))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xdp::config::{BuiltinRateLimit, BuiltinRule, SetEntry};

    #[test]
    fn builtin_program_encodes_declarative_rules_and_sets() {
        let mut cfg = Config::default();
        cfg.sets.insert(
            "blocked".into(),
            vec![SetEntry {
                cidr: "198.18.0.0/24".parse().unwrap(),
                expires_at: 0,
            }],
        );
        cfg.rules.push(BuiltinRule {
            name: "drop-blocked-udp".into(),
            action: BuiltinAction::Drop,
            ip_version: Some(4),
            protocol: Some(17),
            src_port: None,
            src_port_range: None,
            dst_port: Some(443),
            dst_port_range: None,
            has_ports: None,
            tcp_flags_mask: None,
            tcp_flags_value: None,
            tcp_invalid_flags: false,
            icmp_type: None,
            icmp_code: None,
            fragmented: None,
            src_set: Some("blocked".into()),
            dst_set: None,
            rate_limit: Some(BuiltinRateLimit {
                name: "udp-per-src".into(),
                key: BuiltinRateKey::SrcIp,
                rate: 100,
                burst: 20,
                bytes: false,
                prefix4: 24,
                prefix6: 64,
            }),
        });
        cfg.validate().unwrap();
        assert!(needs_keyed_rates(&cfg));

        let base = Metadata {
            abi: config::ABI,
            compiler: "test-builtin".into(),
            source_sha256: "0".repeat(64),
            rules: vec![],
            sets: vec![],
            keyed_rates: true,
            rate_ids: vec![],
            syncookie_compiled: false,
            per_cpu_rates_compiled: false,
            hook: HookKind::Xdp,
            dispatcher_config: None,
            builtin: true,
        };
        let (prog, meta) = build_program(&cfg, &base).unwrap();
        assert_eq!(prog.rule_count, 1);
        assert_eq!(prog.default_action, 2);
        assert_eq!(prog.rules[0].action, 1);
        assert_eq!(prog.rules[0].ip_version, 4);
        assert_eq!(prog.rules[0].protocol, 17);
        assert_eq!(prog.rules[0].dst_port_min, 443);
        assert_eq!(prog.rules[0].dst_port_max, 443);
        assert_eq!(prog.rules[0].src_set_slot, 0);
        assert_eq!(prog.rules[0].rate_kind, 1);
        assert_eq!(prog.rules[0].rate_prefix4, 24);
        assert_eq!(meta.sets, vec!["blocked"]);
        assert_eq!(meta.rules.len(), 1);
        assert_eq!(meta.rules[0].name, "drop-blocked-udp");
        assert_eq!(meta.rate_ids.len(), 1);
    }

    #[cfg(all(
        target_os = "linux",
        target_endian = "little",
        rgnix_xdp_builtin_embedded
    ))]
    #[test]
    fn embedded_core_matrix_all_eight_variants_parse_with_exact_maps_and_rodata() {
        use object::{Object, ObjectSection, ObjectSymbol};
        for keyed in [false, true] {
            for per_cpu in [false, true] {
                for syncookie in [false, true] {
                    let bytes = select_object(keyed, per_cpu, syncookie).unwrap();
                    let meta = crate::xdp::artifact::metadata(bytes).unwrap();
                    assert!(meta.builtin);
                    assert_eq!(meta.keyed_rates, keyed);
                    assert_eq!(meta.per_cpu_rates_compiled, per_cpu);
                    assert_eq!(meta.syncookie_compiled, syncookie);

                    let maps = crate::xdp::artifact::elf_map_names(bytes);
                    assert_eq!(maps.contains("rgnix_keys"), keyed);
                    assert_eq!(maps.contains("rgnix_rates_pcpu"), per_cpu);
                    assert_eq!(maps.contains("rgnix_keys_pcpu"), keyed && per_cpu);
                    assert_eq!(maps.contains("rgnix_syncookie_state"), syncookie);

                    let elf = object::File::parse(bytes).unwrap();
                    let rodata = elf.section_by_name(".rodata").expect(".rodata section");
                    let sym = elf
                        .symbols()
                        .find(|s| s.name() == Ok("rgnix_builtin_program"))
                        .expect("rgnix_builtin_program symbol");
                    assert_eq!(sym.section_index(), Some(rodata.index()));
                    assert_eq!(
                        sym.size(),
                        std::mem::size_of::<BuiltinProgram>() as u64,
                        "Rust BuiltinProgram size must match C struct rgnix_builtin_program"
                    );
                }
            }
        }
    }
}
