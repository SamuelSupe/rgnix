use super::config::{self, HookKind, Metadata, RateMode, Rule};
use crate::script::syntax::{self, Expr, Stmt};
use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use std::{
    collections::BTreeMap,
    io::Read,
    path::Path,
    process::Stdio,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq)]
enum Type {
    Int,
    Bool,
}

struct Builder {
    next_local: usize,
    rate_slots: usize,
    nodes: usize,
    metadata: Metadata,
    locations: Vec<(usize, usize)>,
    statement: usize,
    location: (usize, usize),
    hook: HookKind,
}

/// Translate the bounded packet subset of RGL to C for Clang's eBPF backend.
/// User strings are parsed as CIDRs; none are interpolated as C identifiers or code.
#[allow(dead_code)]
pub(crate) fn translate(source: &str, dispatcher: Option<&config::Config>) -> Result<String> {
    translate_hook(source, dispatcher, HookKind::Xdp)
}
pub(crate) fn translate_hook(
    source: &str,
    dispatcher: Option<&config::Config>,
    hook: HookKind,
) -> Result<String> {
    translate_with_config(source, dispatcher, dispatcher.is_some(), hook)
}
pub(crate) fn translate_with_config(
    source: &str,
    config: Option<&config::Config>,
    dispatcher: bool,
    hook: HookKind,
) -> Result<String> {
    ensure!(source.len() <= 64 * 1024, "XDP source exceeds 64 KiB");
    let entry_name = match hook {
        HookKind::Xdp => "on_xdp",
        HookKind::TcIngress => "on_tc_ingress",
        HookKind::TcEgress => "on_tc_egress",
    };
    let syncookie_compiled = config.is_some_and(|c| c.syncookie.enabled);
    let per_cpu_rates_compiled =
        !dispatcher && config.is_some_and(|c| matches!(c.rate_mode, RateMode::PerCpu));
    let dispatcher_cfg = if dispatcher { config } else { None };
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("rgl-xdp-compiler".into())
            .stack_size(8 * 1024 * 1024)
            .spawn_scoped(scope, || {
                let syntax::Parsed { functions: ast, locations } = syntax::parse_located(source, entry_name)?;
                ensure!(
                    ast.len() == 1 && ast[0].params.is_empty(),
                    "{entry_name} requires only function {entry_name}() with no parameters; helper functions are unsupported"
                );
                let mut builder = Builder {
                    next_local: 0,
                    rate_slots: 0,
                    nodes: 0,
                    metadata: Metadata { abi: config::ABI, compiler: env!("CARGO_PKG_VERSION").into(), source_sha256: config::digest(source.as_bytes()), rules: vec![], sets: vec![], keyed_rates: false, rate_ids: vec![], syncookie_compiled, per_cpu_rates_compiled, hook, dispatcher_config: dispatcher_cfg.cloned(), builtin: false },
                    locations, statement: 0, location: (1, 1), hook,
                };
                let body = builder.block(&ast[0].body, &BTreeMap::new(), 0)?;
                let defaults = if let Some(config) = dispatcher_cfg {
                    ensure!(builder.metadata.sets.is_empty() && config.sets.is_empty(), "dispatcher artifacts use immutable literal CIDRs; dynamic sets require the managed agent");
                    ensure!(config.event_sample_every == 0, "dispatcher artifacts have no managed OTLP consumer");
                    ensure!(
                        !matches!(config.rate_mode, RateMode::PerCpu),
                        "dispatcher artifacts require rate_mode: exact because CPU rate_divisor is unknown at compile time"
                    );
                    let destinations = config.scope.destinations.iter().map(|cidr| builder.call("pkt.dst_in", &[Expr::Str(cidr.to_string())]).map(|v| v.0)).collect::<Result<Vec<_>>>()?;
                    let destinations = if destinations.is_empty() { "1".into() } else { destinations.join(" || ") };
                    let ports = config.scope.ports.iter().map(u16::to_string).collect::<Vec<_>>().join(",");
                    let protocols = config.scope.protocols.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
                    let rate_mode = u8::from(matches!(config.rate_mode, RateMode::PerCpu));
                    format!(
                        "#define DISPATCHER 1\nstatic const struct settings dispatcher_settings = {{.observe={},.malformed={},.unsupported={},.fragments={},.port_count={},.protocol_count={},.ceiling_rate={},.ceiling_burst={},.rate_mode={},.ceiling_id={}ULL,.syncookie_enabled={},.syncookie_mss={},.dynamic_bans_enabled={},.encap_mode={},.vxlan_port={},.geneve_port={},.rate_divisor=1,.ports={{{ports}}},.protocols={{{protocols}}}}};\nstatic __always_inline int dispatcher_destination(struct packet *p) {{ return {destinations}; }}\n",
                        u8::from(config.observe), config.malformed.code(), config.unsupported.code(), config.fragments.code(), config.scope.ports.len(), config.scope.protocols.len(), config.ceiling_pps, config.ceiling_burst, rate_mode, config.ceiling_id(), u8::from(config.syncookie.enabled), config.syncookie.mss, u8::from(config.dynamic_bans.enabled), config.scope.encap.code(), config.scope.vxlan_port, config.scope.geneve_port
                    )
                } else { String::new() };
                let mut defines = format!(
                    "#define KEYED_RATES {}\n#define PER_CPU_RATES {}\n",
                    u8::from(builder.metadata.keyed_rates),
                    u8::from(per_cpu_rates_compiled),
                );
                if syncookie_compiled {
                    defines.push_str("#define SYNCOOKIE_ENABLED 1\n");
                }
                let metadata = serde_json::to_vec(&builder.metadata)?;
                let metadata = metadata.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
                Ok(format!(
                    "{defines}{}\n{}\n{defaults}\nstatic __always_inline int policy(struct packet *p, const struct settings *cfg) {{\n{body}return 2;\n}}\n{}\nconst u8 SEC(\"rgnix_meta\") metadata[] = {{{metadata}}};\n",
                    include_str!("packet.c"), include_str!("policy.c"), include_str!("entry.c")
                ))
            })?
            .join()
            .map_err(|_| anyhow::anyhow!("XDP compiler panicked"))?
    })
}

impl Builder {
    fn count(&mut self, depth: usize) -> Result<()> {
        self.nodes += 1;
        ensure!(
            self.nodes <= 1024 && depth <= 32,
            "XDP policy exceeds 1024 nodes or nesting depth 32"
        );
        Ok(())
    }
    fn block(
        &mut self,
        statements: &[Stmt],
        parent: &BTreeMap<String, (String, Type)>,
        depth: usize,
    ) -> Result<String> {
        let mut locals = parent.clone();
        let mut code = String::new();
        for statement in statements {
            self.location = self.locations[self.statement];
            self.statement += 1;
            self.count(depth)?;
            let location = self.location;
            code.push_str(&format!("\n#line {} \"policy.rgl\"\n", location.0));
            let generated = (|| -> Result<()> {
                match statement {
                    Stmt::Local(name, expr) => {
                        let (value, ty) = self.expr(expr, &locals, depth + 1)?;
                        let var = format!("v{}", self.next_local);
                        self.next_local += 1;
                        ensure!(self.next_local <= 64, "XDP supports at most 64 locals");
                        code.push_str(&format!("__attribute__((unused)) u64 {var} = {value};\n"));
                        locals.insert(name.clone(), (var, ty));
                    }
                    Stmt::Assign(name, expr) => {
                        let (var, ty) = locals
                            .get(name)
                            .with_context(|| format!("unknown local {name}"))?
                            .clone();
                        let (value, value_ty) = self.expr(expr, &locals, depth + 1)?;
                        ensure!(ty == value_ty, "type mismatch assigning {name}");
                        code.push_str(&format!("{var} = {value};\n"));
                    }
                    Stmt::Return(Some(Expr::Call(name, args)))
                        if (self.hook == HookKind::Xdp
                            && ["xdp.pass", "xdp.drop"].contains(&name.as_str()))
                            || (self.hook != HookKind::Xdp
                                && ["tc.pass", "tc.drop"].contains(&name.as_str())) =>
                    {
                        let pass_name = if self.hook == HookKind::Xdp {
                            "xdp.pass"
                        } else {
                            "tc.pass"
                        };
                        let label = match args.as_slice() {
                            [] => format!(
                                "{}-{}-{}",
                                if name == pass_name { "pass" } else { "drop" },
                                location.0,
                                location.1
                            ),
                            [Expr::Str(label)] => label.clone(),
                            _ => bail!("verdict accepts an optional literal rule name"),
                        };
                        config::valid_name(&label)?;
                        ensure!(
                            !config::SYSTEM_RULES.contains(&label.as_str()),
                            "reserved system rule name {label}"
                        );
                        ensure!(
                            !self.metadata.rules.iter().any(|r| r.name == label),
                            "duplicate rule name {label}"
                        );
                        ensure!(
                            self.metadata.rules.len() < config::MAX_RULES,
                            "at most 128 named verdicts"
                        );
                        let slot = self.metadata.rules.len() + 8;
                        self.metadata.rules.push(Rule {
                            name: label,
                            line: location.0,
                            column: location.1,
                        });
                        code.push_str(&format!(
                            "return {};\n",
                            slot * 4 + if name == pass_name { 2 } else { 1 }
                        ));
                    }
                    Stmt::If(branches, other) => {
                        for (index, (condition, body)) in branches.iter().enumerate() {
                            let (value, ty) = self.expr(condition, &locals, depth + 1)?;
                            ensure!(ty == Type::Bool, "XDP if condition must be boolean");
                            code.push_str(&format!(
                                "{}if ({value} != 0) {{\n{} }}",
                                if index == 0 { "" } else { " else " },
                                self.block(body, &locals, depth + 1)?
                            ));
                        }
                        if !other.is_empty() {
                            code.push_str(&format!(
                                " else {{\n{} }}",
                                self.block(other, &locals, depth + 1)?
                            ));
                        }
                        code.push('\n');
                    }
                    _ => bail!(
                        "XDP supports local, assignment, if/elseif/else and return xdp.pass()/xdp.drop(); loops, HTTP APIs and other statements are unsupported"
                    ),
                }
                Ok(())
            })();
            generated.with_context(|| format!("{}:{}", location.0, location.1))?;
        }
        Ok(code)
    }
    fn expr(
        &mut self,
        expr: &Expr,
        locals: &BTreeMap<String, (String, Type)>,
        depth: usize,
    ) -> Result<(String, Type)> {
        self.count(depth)?;
        match expr {
            Expr::Int(n) => {
                ensure!(
                    (0..=u32::MAX as i64).contains(n),
                    "XDP integer must be 0..4294967295"
                );
                Ok((format!("{n}ULL"), Type::Int))
            }
            Expr::Bool(v) => Ok((u8::from(*v).to_string(), Type::Bool)),
            Expr::Var(name) => locals
                .get(name)
                .cloned()
                .with_context(|| format!("unknown XDP local {name}")),
            Expr::Unary(op, value) if op == "not" => {
                let (value, ty) = self.expr(value, locals, depth + 1)?;
                ensure!(ty == Type::Bool, "not requires a boolean");
                Ok((format!("(!({value}))"), Type::Bool))
            }
            Expr::Binary(op, left, right) => {
                let (left, lt) = self.expr(left, locals, depth + 1)?;
                let (right, rt) = self.expr(right, locals, depth + 1)?;
                let operator = match op.as_str() {
                    "and" | "or" => {
                        ensure!(
                            lt == Type::Bool && rt == Type::Bool,
                            "and/or require booleans"
                        );
                        if op == "and" { "&&" } else { "||" }
                    }
                    "==" | "~=" => {
                        ensure!(lt == rt, "comparison type mismatch");
                        if op == "==" { "==" } else { "!=" }
                    }
                    "<" | "<=" | ">" | ">=" => {
                        ensure!(
                            lt == Type::Int && rt == Type::Int,
                            "ordered comparison requires integers"
                        );
                        op.as_str()
                    }
                    _ => bail!("unsupported XDP operator {op}"),
                };
                Ok((format!("(({left}) {operator} ({right}))"), Type::Bool))
            }
            Expr::Call(name, args) => self.call(name, args),
            _ => bail!(
                "unsupported XDP expression; strings are only allowed as literal CIDR arguments"
            ),
        }
    }
    fn call(&mut self, name: &str, args: &[Expr]) -> Result<(String, Type)> {
        if ["pkt.src_in", "pkt.dst_in"].contains(&name) {
            let [Expr::Str(cidr)] = args else {
                bail!("{name} requires one literal IPv4/IPv6 CIDR")
            };
            let network: IpNet = cidr
                .parse()
                .with_context(|| format!("invalid CIDR {cidr}"))?;
            let field = if name == "pkt.src_in" { "src" } else { "dst" };
            let (version, bytes, mut bits) = match network {
                IpNet::V4(net) => (4, net.network().octets().to_vec(), net.prefix_len()),
                IpNet::V6(net) => (6, net.network().octets().to_vec(), net.prefix_len()),
            };
            let mut predicates = vec![format!("p->version == {version}")];
            for (i, byte) in bytes.iter().enumerate() {
                if bits == 0 {
                    break;
                }
                let take = bits.min(8);
                let mask = 255u8 << (8 - take);
                predicates.push(format!("(p->{field}[{i}] & {mask}) == {}", byte & mask));
                bits -= take;
            }
            return Ok((format!("({})", predicates.join(" && ")), Type::Bool));
        }
        if ["pkt.src_in_set", "pkt.dst_in_set"].contains(&name) {
            let [Expr::Str(set)] = args else {
                bail!("{name} requires a literal set name");
            };
            config::valid_name(set)?;
            let slot = if let Some(slot) = self.metadata.sets.iter().position(|s| s == set) {
                slot
            } else {
                ensure!(
                    self.metadata.sets.len() < config::MAX_SETS,
                    "at most 32 address sets"
                );
                self.metadata.sets.push(set.clone());
                self.metadata.sets.len() - 1
            };
            return Ok((
                format!("in_set(p, {slot}, {})", u8::from(name == "pkt.dst_in_set")),
                Type::Bool,
            ));
        }
        if ["xdp.allow", "xdp.allow_bytes"].contains(&name) {
            let [
                Expr::Str(label),
                Expr::Str(key),
                Expr::Int(rate),
                Expr::Int(burst),
            ] = args
            else {
                bail!("{name} requires (literal name, key, rate, burst)");
            };
            config::valid_name(label)?;
            ensure!(
                (1..=1_000_000_000).contains(rate) && (1..=1_000_000_000).contains(burst),
                "rate/burst must be 1..1000000000"
            );
            let (kind, prefix4, prefix6) = match key.as_str() {
                "global" => (0u32, 0u32, 0u32),
                "src_ip" => (1, 32, 128),
                "src_subnet" => (1, 24, 64),
                "dst_port" => (2, 0, 0),
                "src_ip_dst_port" => (3, 32, 128),
                other => {
                    if let Some(rest) = other.strip_prefix("src_subnet/")
                        && let Some((v4s, v6s)) = rest.split_once('/')
                        && let (Ok(v4), Ok(v6)) = (v4s.parse::<u32>(), v6s.parse::<u32>())
                        && (1..=32).contains(&v4)
                        && (1..=128).contains(&v6)
                    {
                        (1, v4, v6)
                    } else {
                        bail!(
                            "key must be global, src_ip, src_subnet, src_subnet/<v4>/<v6>, dst_port or src_ip_dst_port"
                        );
                    }
                }
            };
            self.metadata.keyed_rates |= kind != 0;
            let id = config::id(format!("{name}:{label}:{key}:{rate}:{burst}").as_bytes());
            ensure!(
                self.metadata.rate_ids.len() < 64,
                "at most 64 named limiters"
            );
            ensure!(
                !self.metadata.rate_ids.contains(&id),
                "duplicate limiter definition {label}"
            );
            self.metadata.rate_ids.push(id);
            let flags_base =
                (kind as u64) | ((prefix4 as u64) << 8) | ((prefix6 as u64) << 16) | (1u64 << 24);
            let cost_expr = if name == "xdp.allow_bytes" {
                "((u64)p->length << 32)"
            } else {
                "(1ULL << 32)"
            };
            let rate_burst = ((*rate as u64) << 32) | (*burst as u64);
            return Ok((
                format!(
                    "token_rate(p, cfg, {id}ULL, {flags_base}ULL | {cost_expr}, {rate_burst}ULL)"
                ),
                Type::Bool,
            ));
        }
        if name == "xdp.allow_rate" {
            let [Expr::Int(limit)] = args else {
                bail!("xdp.allow_rate requires a literal packets-per-second limit")
            };
            ensure!(
                (1..=1_000_000_000).contains(limit),
                "packet rate must be 1..1000000000"
            );
            ensure!(
                self.rate_slots < 64,
                "XDP supports at most 64 rate limit call sites"
            );
            let code = format!("allow_rate({}, {limit})", self.rate_slots);
            self.rate_slots += 1;
            return Ok((code, Type::Bool));
        }
        ensure!(args.is_empty(), "{name} takes no arguments");
        let (code, ty) = match name {
            "pkt.ip_version" => ("p->version", Type::Int),
            "pkt.protocol" => ("p->protocol", Type::Int),
            "pkt.src_port" => ("p->src_port", Type::Int),
            "pkt.dst_port" => ("p->dst_port", Type::Int),
            "pkt.len" => ("p->length", Type::Int),
            "pkt.is_tcp" => ("p->protocol == 6", Type::Bool),
            "pkt.is_udp" => ("p->protocol == 17", Type::Bool),
            "pkt.tcp_syn" => (
                "p->protocol == 6 && p->ports && (p->tcp_flags & 0x12) == 2",
                Type::Bool,
            ),
            "pkt.tcp_ack" => (
                "p->protocol == 6 && p->ports && (p->tcp_flags & 0x10) != 0",
                Type::Bool,
            ),
            "pkt.tcp_rst" => (
                "p->protocol == 6 && p->ports && (p->tcp_flags & 0x04) != 0",
                Type::Bool,
            ),
            "pkt.tcp_fin" => (
                "p->protocol == 6 && p->ports && (p->tcp_flags & 0x01) != 0",
                Type::Bool,
            ),
            "pkt.tcp_flags" => (
                "(p->protocol == 6 && p->ports ? (u64)p->tcp_flags : 0ULL)",
                Type::Int,
            ),
            "pkt.tcp_invalid_flags" => (
                "(p->protocol == 6 && p->ports && (p->tcp_flags == 0 || (p->tcp_flags & 0x29) == 0x29 || (p->tcp_flags & 0x03) == 0x03 || (p->tcp_flags & 0x06) == 0x06))",
                Type::Bool,
            ),
            "pkt.icmp_type" => ("(p->has_icmp ? (u64)p->icmp_type : 65535ULL)", Type::Int),
            "pkt.icmp_code" => ("(p->has_icmp ? (u64)p->icmp_code : 65535ULL)", Type::Int),
            "pkt.skb_mark" if self.hook != HookKind::Xdp => ("p->skb_mark", Type::Int),
            "pkt.has_ports" => ("p->ports", Type::Bool),
            "pkt.fragmented" => ("p->fragmented", Type::Bool),
            _ => bail!(
                "unsupported XDP API {name}; HTTP req/resp/route APIs are unavailable in on_xdp"
            ),
        };
        Ok((format!("({code})"), ty))
    }
}

#[allow(dead_code)]
pub fn compile(source: &str, clang: &Path) -> Result<Vec<u8>> {
    compile_mode(source, clang, None)
}
#[allow(dead_code)]
pub fn compile_mode(
    source: &str,
    clang: &Path,
    dispatcher: Option<&config::Config>,
) -> Result<Vec<u8>> {
    compile_hook(source, clang, dispatcher, HookKind::Xdp)
}
#[allow(dead_code)]
pub fn compile_hook(
    source: &str,
    clang: &Path,
    dispatcher: Option<&config::Config>,
    hook: HookKind,
) -> Result<Vec<u8>> {
    compile_with_config(source, clang, dispatcher, dispatcher.is_some(), hook)
}
pub fn compile_with_config(
    source: &str,
    clang: &Path,
    config: Option<&config::Config>,
    dispatcher: bool,
    hook: HookKind,
) -> Result<Vec<u8>> {
    let code = translate_with_config(source, config, dispatcher, hook)?;
    let directory = tempfile::tempdir()?;
    let input = directory.path().join("policy.c");
    let output = directory.path().join("policy.o");
    let errors = directory.path().join("errors");
    std::fs::write(&input, code)?;
    let bpf_cpu = std::env::var("RGNIX_XDP_BPF_CPU")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| matches!(s.as_str(), "v1" | "v2" | "v3" | "v4" | "probe"))
        .unwrap_or_else(|| "v3".to_owned());
    let compile_timeout_secs =
        crate::runtime::env_parse_clamped("RGNIX_XDP_COMPILE_TIMEOUT_SECS", 30u64, 5, 600);
    let bpf_target = if cfg!(target_endian = "big") {
        "bpfeb"
    } else {
        "bpfel"
    };
    let mut cmd = std::process::Command::new(clang);
    cmd.args([
        "-target",
        bpf_target,
        &format!("-mcpu={bpf_cpu}"),
        "-O2",
        "-g",
        "-fdebug-compilation-dir=.",
        "-Wall",
    ]);
    if let Ok(extra) = std::env::var("RGNIX_XDP_CLANG_ARGS") {
        for arg in extra.split_whitespace() {
            ensure!(
                !arg.chars().any(char::is_control),
                "RGNIX_XDP_CLANG_ARGS contains control characters"
            );
            cmd.arg(arg);
        }
    }
    #[cfg(test)]
    cmd.arg("-Werror");
    let mut child = cmd
        .args(["-Wno-unused-function", "-fno-stack-protector", "-c"])
        .current_dir(directory.path())
        .arg("policy.c")
        .arg("-o")
        .arg(&output)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&errors)?)
        .spawn()
        .context("start Clang with eBPF support; install clang or use a precompiled .o")?;
    let deadline = Instant::now() + Duration::from_secs(compile_timeout_secs);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("XDP Clang compilation exceeded {compile_timeout_secs} seconds");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut diagnostics = String::new();
    std::fs::File::open(errors)?
        .take(16 * 1024)
        .read_to_string(&mut diagnostics)?;
    ensure!(
        status.success(),
        "XDP Clang compilation failed: {diagnostics}"
    );
    super::read_object(&output)
}

#[cfg(test)]
mod tests {
    use super::super::{artifact::elf_map_names, config::EncapMode};
    use super::*;

    fn has_clang() -> bool {
        std::process::Command::new("clang")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    }

    #[test]
    fn xdp_encap_and_syncookie_policies_compile_with_clang() {
        let clang = Path::new("clang");
        if !has_clang() {
            return;
        }
        let policy = r#"
function on_xdp()
  if pkt.is_tcp() and pkt.dst_port() == 443 then
    return xdp.pass("https")
  end
  if pkt.src_in("198.51.100.0/24") then
    return xdp.drop("blocked")
  end
  return xdp.pass()
end
"#;
        let obj = compile(policy, clang).expect("managed XDP eBPF compile must succeed");
        assert!(obj.starts_with(b"\x7fELF"));
        for encap in [
            EncapMode::None,
            EncapMode::Ipip,
            EncapMode::Gre,
            EncapMode::Vxlan,
        ] {
            for syncookie in [false, true] {
                let mut cfg = config::Config::default();
                cfg.scope.encap = encap;
                cfg.syncookie.enabled = syncookie;
                let disp = compile_mode(policy, clang, Some(&cfg))
                    .expect("dispatcher XDP eBPF compile must succeed");
                assert!(disp.starts_with(b"\x7fELF"));
                let managed = compile_with_config(policy, clang, Some(&cfg), false, HookKind::Xdp)
                    .expect("managed XDP eBPF compile must succeed");
                assert!(managed.starts_with(b"\x7fELF"));
                // Verify BPF bytecode helper calls:
                // - Helper #181 (bpf_loop, Linux 5.17+) must NEVER appear.
                // - Helpers #204..=207 (tcp_raw_*_syncookie, Linux 6.0+) must ONLY appear when syncookie is enabled.
                for bytes in [&disp, &managed] {
                    let calls = bpf_helper_calls(bytes);
                    assert!(
                        !calls.contains(&181),
                        "Linux 5.17+ bpf_loop (#181) must not be emitted (encap={encap:?}, syncookie={syncookie})"
                    );
                    let has_sc = (204..=207).any(|id| calls.contains(&id));
                    assert_eq!(
                        has_sc, syncookie,
                        "Linux 6.0+ syncookie helper presence mismatch (encap={encap:?}, syncookie={syncookie}, calls={calls:?})"
                    );
                }
            }
        }
    }

    fn bpf_helper_calls(elf: &[u8]) -> std::collections::BTreeSet<i32> {
        use object::{Object, ObjectSection};
        let file = object::File::parse(elf).expect("parse bpf elf");
        let mut helpers = std::collections::BTreeSet::new();
        for section in file.sections() {
            if !section
                .name()
                .is_ok_and(|n| n == "xdp" || n.starts_with(".text"))
            {
                continue;
            }
            let Ok(data) = section.data() else { continue };
            for insn in data.as_chunks::<8>().0 {
                // BPF_JMP | BPF_CALL == 0x85; src_reg == 0 means kernel helper call, imm == helper ID.
                if insn[0] == 0x85 && (insn[1] >> 4) == 0 {
                    let imm = i32::from_le_bytes([insn[4], insn[5], insn[6], insn[7]]);
                    helpers.insert(imm);
                }
            }
        }
        helpers
    }

    #[test]
    fn xdp_optional_rate_maps_are_omitted_unless_keyed_and_per_cpu_enabled() {
        let clang = Path::new("clang");
        if !has_clang() {
            return;
        }
        let plain_policy = "function on_xdp() return xdp.pass() end";
        let keyed_policy = r#"
function on_xdp()
  if not xdp.allow("port_lim", "dst_port", 1000, 1000) then
    return xdp.drop("rl")
  end
  return xdp.pass()
end
"#;
        // 1. KEYED_RATES=0, PER_CPU_RATES=0 -> none of the optional rate maps exist.
        let exact_cfg = config::Config::default();
        let obj1 = compile_with_config(plain_policy, clang, Some(&exact_cfg), false, HookKind::Xdp)
            .unwrap();
        let maps1 = elf_map_names(&obj1);
        assert!(!maps1.contains("rgnix_keys"));
        assert!(!maps1.contains("rgnix_keys_pcpu"));
        assert!(!maps1.contains("rgnix_rates_pcpu"));

        // 2. KEYED_RATES=1, PER_CPU_RATES=0 -> rgnix_keys present, pcpu maps absent.
        let obj2 = compile_with_config(keyed_policy, clang, Some(&exact_cfg), false, HookKind::Xdp)
            .unwrap();
        let maps2 = elf_map_names(&obj2);
        assert!(maps2.contains("rgnix_keys"));
        assert!(!maps2.contains("rgnix_keys_pcpu"));
        assert!(!maps2.contains("rgnix_rates_pcpu"));

        // 3. KEYED_RATES=0, PER_CPU_RATES=1 -> rgnix_rates_pcpu present, keyed maps absent.
        let pcpu_cfg = config::Config {
            rate_mode: RateMode::PerCpu,
            ..Default::default()
        };
        let obj_plain_pcpu =
            compile_with_config(plain_policy, clang, Some(&pcpu_cfg), false, HookKind::Xdp)
                .unwrap();
        let maps_plain_pcpu = elf_map_names(&obj_plain_pcpu);
        assert!(!maps_plain_pcpu.contains("rgnix_keys"));
        assert!(!maps_plain_pcpu.contains("rgnix_keys_pcpu"));
        assert!(maps_plain_pcpu.contains("rgnix_rates_pcpu"));

        // 4. KEYED_RATES=1, PER_CPU_RATES=1 -> all three optional maps present.
        let obj3 = compile_with_config(keyed_policy, clang, Some(&pcpu_cfg), false, HookKind::Xdp)
            .unwrap();
        let maps3 = elf_map_names(&obj3);
        assert!(maps3.contains("rgnix_keys"));
        assert!(maps3.contains("rgnix_keys_pcpu"));
        assert!(maps3.contains("rgnix_rates_pcpu"));

        // 5. Precompiled .o built without PER_CPU_RATES must be rejected when rate_mode=per_cpu.
        let dir = tempfile::tempdir().unwrap();
        let obj_path = dir.path().join("exact.o");
        let cfg_path = dir.path().join("pcpu.json");
        std::fs::write(&obj_path, &obj1).unwrap();
        std::fs::write(&cfg_path, serde_json::to_vec(&pcpu_cfg).unwrap()).unwrap();
        let err = super::super::artifact::Inputs::read(&obj_path, Some(&cfg_path))
            .unwrap()
            .prepare(clang, None)
            .err()
            .expect("precompiled exact .o must fail fast under rate_mode: per_cpu");
        assert!(format!("{err:#}").contains("per_cpu"));
    }

    #[test]
    fn xdp_vxlan_passes_inner_arp_and_non_vxlan_udp_under_tcp_scope() {
        let clang = Path::new("clang");
        if !has_clang() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let packet_c = include_str!("packet.c")
            .replace(
                "struct xdp_md { u32 data, data_end, data_meta, ingress_ifindex, rx_queue_index, egress_ifindex; };",
                "struct xdp_md { unsigned long data, data_end, data_meta; u32 ingress_ifindex, rx_queue_index, egress_ifindex; };",
            )
            .replace("#define SEC(name) __attribute__((section(name), used))", "#define SEC(name)")
            .replace(
                "static void *(*map_lookup)(void *, const void *) = (void *)1;",
                "static void *host_map_lookup(void *m, const void *k);\nstatic void *(*map_lookup)(void *, const void *) = host_map_lookup;",
            )
            .replace(
                "static u64 (*ktime_ns)(void) = (void *)5;",
                "static u64 host_ktime_ns(void) { return 1000000000ULL; }\nstatic u64 (*ktime_ns)(void) = host_ktime_ns;",
            )
            .replace("u8 *data = (void *)(unsigned long)ctx->data;", "u8 *data = (u8 *)ctx->data;")
            .replace("u8 *end = (void *)(unsigned long)ctx->data_end;", "u8 *end = (u8 *)ctx->data_end;")
            .replace("data = (void *)(unsigned long)ctx->data;", "data = (u8 *)ctx->data;")
            .replace("end = (void *)(unsigned long)ctx->data_end;", "end = (u8 *)ctx->data_end;");
        let policy_c = include_str!("policy.c")
            .replace(
                "static u32 (*random_u32)(void) = (void *)7;",
                "static u32 host_rand(void) { return 1; }\nstatic u32 (*random_u32)(void) = host_rand;",
            )
            .replace(
                "static long (*ring_output)(void *, void *, u64, u64) = (void *)130;",
                "static long host_ring(void *a, void *b, u64 c, u64 d) { (void)a;(void)b;(void)c;(void)d; return 0; }\nstatic long (*ring_output)(void *, void *, u64, u64) = host_ring;",
            );
        let entry_c = include_str!("entry.c")
            .replace(
                "u8 *data = (void *)(unsigned long)ctx->data;",
                "u8 *data = (u8 *)ctx->data;",
            )
            .replace(
                "u8 *end = (void *)(unsigned long)ctx->data_end;",
                "u8 *end = (u8 *)ctx->data_end;",
            );
        let harness = format!(
            r#"
#include <stdio.h>
#include <string.h>
#define KEYED_RATES 0
#define PER_CPU_RATES 0
{packet_c}
{policy_c}
static struct owner g_owner = {{ .magic = 0x52474e4958584433ULL, .abi_version = 3 }};
static struct settings g_cfg = {{
    .observe = 0,
    .malformed = 1,
    .unsupported = 1,
    .fragments = 0,
    .protocol_count = 1,
    .protocols = {{ 6 }},
    .encap_mode = 3,
    .vxlan_port = 4789,
}};
static u64 g_stats[32];
static struct rule_count g_rules[408];
static void *host_map_lookup(void *m, const void *k) {{
    if (m == &rgnix_owner) return &g_owner;
    if (m == &rgnix_config) return &g_cfg;
    if (m == &rgnix_stats) return &g_stats[*(const u32 *)k & 31];
    if (m == &rgnix_rules) return &g_rules[*(const u32 *)k % 408];
    return 0;
}}
// Default-drop policy for any in-scope packet (except TCP dst_port 443)
static __always_inline int policy(struct packet *p, const struct settings *cfg) {{
    (void)cfg;
    if (p->protocol == 6 && p->ports && p->dst_port == 443) return 2;
    return 1;
}}
{entry_c}
static int run_pkt(u8 *buf, size_t len) {{
    struct xdp_md ctx = {{ .data = (unsigned long)buf, .data_end = (unsigned long)(buf + len) }};
    return rgnix_xdp(&ctx);
}}
static void init_udp_pkt(u8 *b, u16 udp_len, u16 dst_port) {{
    u16 ip_tot = 20 + udp_len;
    b[12] = 0x08; b[13] = 0x00; b[14] = 0x45;
    b[16] = ip_tot >> 8; b[17] = ip_tot & 0xff; b[23] = 17;
    b[36] = dst_port >> 8; b[37] = dst_port & 0xff;
    b[38] = udp_len >> 8; b[39] = udp_len & 0xff;
}}
int main(void) {{
    // 1. VXLAN carrying inner ARP (ethertype 0x0806) -> MUST PASS (2), not drop as unsupported!
    u8 vxlan_arp[14 + 20 + 8 + 8 + 14 + 28] = {{0}};
    init_udp_pkt(vxlan_arp, 8 + 8 + 14 + 28, 4789);
    vxlan_arp[42] = 0x08; // VXLAN I flag
    vxlan_arp[42 + 8 + 12] = 0x08; vxlan_arp[42 + 8 + 13] = 0x06; // inner ARP
    int v_arp = run_pkt(vxlan_arp, sizeof(vxlan_arp));

    // 2. Non-VXLAN UDP (DNS port 53) under encap=vxlan + scope.protocols=[6] -> MUST PASS (2)!
    u8 dns[14 + 20 + 8 + 12] = {{0}};
    init_udp_pkt(dns, 8 + 12, 53);
    int v_dns = run_pkt(dns, sizeof(dns));

    // 3. VXLAN carrying inner TCP dst_port 80 -> decapsulated and DROPPED (1) by policy!
    u8 vxlan_tcp80[14 + 20 + 8 + 8 + 14 + 20 + 20] = {{0}};
    init_udp_pkt(vxlan_tcp80, 8 + 8 + 14 + 20 + 20, 4789);
    vxlan_tcp80[42] = 0x08;
    vxlan_tcp80[42 + 8 + 12] = 0x08; vxlan_tcp80[42 + 8 + 13] = 0x00; // inner IPv4
    vxlan_tcp80[42 + 8 + 14] = 0x45; vxlan_tcp80[42 + 8 + 17] = 40; vxlan_tcp80[42 + 8 + 23] = 6;
    vxlan_tcp80[42 + 8 + 37] = 80; vxlan_tcp80[42 + 8 + 46] = 0x50;
    int v_tcp80 = run_pkt(vxlan_tcp80, sizeof(vxlan_tcp80));

    printf("%d %d %d\n", v_arp, v_dns, v_tcp80);
    return 0;
}}
"#
        );
        let c_path = dir.path().join("vxlan_test.c");
        let bin_path = dir.path().join("vxlan_test");
        std::fs::write(&c_path, harness).unwrap();
        let compile_out = std::process::Command::new(clang)
            .args([
                "-O1",
                "-Wall",
                "-Werror",
                "-Wno-unused-function",
                "-Wno-unused-variable",
            ])
            .arg(&c_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .unwrap();
        assert!(
            compile_out.status.success(),
            "vxlan host test compile failed: {}",
            String::from_utf8_lossy(&compile_out.stderr)
        );
        let run_out = std::process::Command::new(&bin_path).output().unwrap();
        assert!(run_out.status.success());
        assert_eq!(String::from_utf8_lossy(&run_out.stdout).trim(), "2 2 1");
    }

    #[test]
    fn xdp_c_packet_parser_and_gcra_exhaustive_asan_ubsan_property_harness() {
        let clang = Path::new("clang");
        if !has_clang() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let packet_c = include_str!("packet.c")
            .replace(
                "struct xdp_md { u32 data, data_end, data_meta, ingress_ifindex, rx_queue_index, egress_ifindex; };",
                "struct xdp_md { unsigned long data, data_end, data_meta; u32 ingress_ifindex, rx_queue_index, egress_ifindex; };",
            )
            .replace("#define SEC(name) __attribute__((section(name), used))", "#define SEC(name)")
            .replace(
                "static void *(*map_lookup)(void *, const void *) = (void *)1;",
                "static void *host_map_lookup(void *m, const void *k);\nstatic void *(*map_lookup)(void *, const void *) = host_map_lookup;",
            )
            .replace(
                "static u64 (*ktime_ns)(void) = (void *)5;",
                "static u64 g_now_ns = 1000000000ULL;\nstatic u64 host_ktime_ns(void) { return g_now_ns; }\nstatic u64 (*ktime_ns)(void) = host_ktime_ns;",
            )
            .replace("u8 *data = (void *)(unsigned long)ctx->data;", "u8 *data = (u8 *)ctx->data;")
            .replace("u8 *end = (void *)(unsigned long)ctx->data_end;", "u8 *end = (u8 *)ctx->data_end;")
            .replace("data = (void *)(unsigned long)ctx->data;", "data = (u8 *)ctx->data;")
            .replace("end = (void *)(unsigned long)ctx->data_end;", "end = (u8 *)ctx->data_end;");
        let policy_c = include_str!("policy.c")
            .replace(
                "static long (*map_update)(void *, const void *, const void *, u64) = (void *)2;",
                "static long host_map_update(void *m, const void *k, const void *v, u64 f);\nstatic long (*map_update)(void *, const void *, const void *, u64) = host_map_update;",
            )
            .replace(
                "static u32 (*random_u32)(void) = (void *)7;",
                "static u32 host_rand(void) { return 1; }\nstatic u32 (*random_u32)(void) = host_rand;",
            )
            .replace(
                "static long (*ring_output)(void *, void *, u64, u64) = (void *)130;",
                "static long host_ring(void *a, void *b, u64 c, u64 d) { (void)a;(void)b;(void)c;(void)d; return 0; }\nstatic long (*ring_output)(void *, void *, u64, u64) = host_ring;",
            );
        let entry_c = include_str!("entry.c")
            .replace(
                "u8 *data = (void *)(unsigned long)ctx->data;",
                "u8 *data = (u8 *)ctx->data;",
            )
            .replace(
                "u8 *end = (void *)(unsigned long)ctx->data_end;",
                "u8 *end = (u8 *)ctx->data_end;",
            );
        let harness = format!(
            r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#define KEYED_RATES 1
#define PER_CPU_RATES 1
{packet_c}
{policy_c}
static struct owner g_owner = {{ .magic = 0x52474e4958584433ULL, .abi_version = 3 }};
static struct settings g_cfg = {{
    .observe = 0, .malformed = 1, .unsupported = 1, .fragments = 0,
    .rate_mode = 1, .rate_divisor = 8, .encap_mode = 0, .vxlan_port = 4789,
}};
static u64 g_stats[32];
static struct rule_count g_rules[408];
static u64 g_rate_val = 0;
static u64 g_rate_pcpu_val = 0;
static int g_rate_present = 0;
static int g_rate_pcpu_present = 0;
static void *host_map_lookup(void *m, const void *k) {{
    if (m == &rgnix_owner) return &g_owner;
    if (m == &rgnix_config) return &g_cfg;
    if (m == &rgnix_stats) return &g_stats[*(const u32 *)k & 31];
    if (m == &rgnix_rules) return &g_rules[*(const u32 *)k % 408];
    if (m == &rgnix_rates) return g_rate_present ? &g_rate_val : 0;
    if (m == &rgnix_rates_pcpu) return g_rate_pcpu_present ? &g_rate_pcpu_val : 0;
    return 0;
}}
static long host_map_update(void *m, const void *k, const void *v, u64 f) {{
    (void)k; (void)f;
    if (m == &rgnix_rates) {{ g_rate_val = *(const u64 *)v; g_rate_present = 1; return 0; }}
    if (m == &rgnix_rates_pcpu) {{ g_rate_pcpu_val = *(const u64 *)v; g_rate_pcpu_present = 1; return 0; }}
    return -1;
}}
static __always_inline int policy(struct packet *p, const struct settings *cfg) {{
    (void)p; (void)cfg;
    return 2;
}}
{entry_c}

static u64 rng_state = 0x72676e6978786470ULL;
static u64 next_u64(void) {{
    rng_state += 0x9e3779b97f4a7c15ULL;
    u64 z = rng_state;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}}

// Allocate exact-size heap copy so ASan traps even a 1-byte OOB read!
static int check_parse_exact(const u8 *src, size_t len, u32 encap_mode, u16 vxlan_port, struct packet *out) {{
    u8 *buf = (u8 *)malloc(len ? len : 1);
    assert(buf != NULL);
    if (len) memcpy(buf, src, len);
    memset(out, 0, sizeof(*out));
    struct xdp_md ctx = {{ .data = (unsigned long)buf, .data_end = (unsigned long)(buf + len) }};
    int rc = parse_frame(&ctx, out, encap_mode, vxlan_port);
    if (rc == 1) {{
        assert(out->length == (u32)len);
        assert((u64)out->l3_off <= (u64)len);
        assert((u64)out->l4_off <= (u64)len);
        assert((u64)out->l4_off + (u64)out->l4_avail <= (u64)len);
        if (out->ports && !out->fragmented) {{
            if (out->protocol == 6) {{
                assert(out->l4_len >= 20 && out->l4_len <= 60 && out->l4_len <= out->l4_avail);
            }} else if (out->protocol == 17) {{
                assert(out->l4_len >= 8 && out->l4_len <= out->l4_avail);
            }}
        }}
    }}
    free(buf);
    return rc;
}}

static void sweep_truncations(const u8 *frame, size_t full_len, u32 encap, int expected_full_rc) {{
    struct packet p;
    for (size_t cut = 0; cut <= full_len; cut++) {{
        int rc = check_parse_exact(frame, cut, encap, 4789, &p);
        if (cut == full_len) {{
            assert(rc == expected_full_rc);
        }}
    }}
}}

int main(void) {{
    struct packet p;

    // 1. Canonical 2-VLAN + IPv4 + TCP
    u8 vlan2_tcp[14 + 8 + 20 + 20] = {{0}};
    vlan2_tcp[12] = 0x88; vlan2_tcp[13] = 0xa8;
    vlan2_tcp[16] = 0x81; vlan2_tcp[17] = 0x00;
    vlan2_tcp[20] = 0x08; vlan2_tcp[21] = 0x00;
    vlan2_tcp[22] = 0x45; vlan2_tcp[25] = 40; vlan2_tcp[31] = 6;
    vlan2_tcp[44] = 0x01; vlan2_tcp[45] = 0xbb; // dst_port 443
    vlan2_tcp[54] = 0x50; vlan2_tcp[55] = 0x02; // TCP SYN
    sweep_truncations(vlan2_tcp, sizeof(vlan2_tcp), 0, 1);

    // 2. 3-VLAN must return -1 (unsupported)
    u8 vlan3[14 + 12 + 20] = {{0}};
    vlan3[12] = 0x81; vlan3[13] = 0x00;
    vlan3[16] = 0x81; vlan3[17] = 0x00;
    vlan3[20] = 0x81; vlan3[21] = 0x00;
    sweep_truncations(vlan3, sizeof(vlan3), 0, -1);

    // 3. IPv6 with 8 extension headers (including 1 RFC 6946 atomic fragment + AH) -> rc == 1
    u8 v6_8ext[14 + 40 + 8 * 8 + 20] = {{0}};
    v6_8ext[12] = 0x86; v6_8ext[13] = 0xdd;
    v6_8ext[14] = 0x60;
    u16 v6_plen = 8 * 8 + 20;
    v6_8ext[18] = v6_plen >> 8; v6_8ext[19] = v6_plen & 0xff;
    v6_8ext[20] = 0; // Hop-by-Hop
    u8 protos[8] = {{ 43, 51, 60, 44, 0, 43, 60, 6 }};
    for (int i = 0; i < 8; i++) {{
        size_t off = 54 + (size_t)i * 8;
        v6_8ext[off] = protos[i];
        // AH uses (hdrlen+2)*4 -> hdrlen=0 => 8 bytes; others (hdrlen+1)*8 -> hdrlen=0 => 8 bytes
        v6_8ext[off + 1] = 0;
    }}
    v6_8ext[54 + 64 + 12] = 0x50; // TCP doff=5
    sweep_truncations(v6_8ext, sizeof(v6_8ext), 0, 1);

    // 4. IPv6 with double atomic fragment -> MUST return -1
    u8 v6_dbl_frag[14 + 40 + 16 + 20] = {{0}};
    v6_dbl_frag[12] = 0x86; v6_dbl_frag[13] = 0xdd;
    v6_dbl_frag[14] = 0x60; v6_dbl_frag[19] = 36; v6_dbl_frag[20] = 44;
    v6_dbl_frag[54] = 44; v6_dbl_frag[62] = 6; v6_dbl_frag[70 + 12] = 0x50;
    sweep_truncations(v6_dbl_frag, sizeof(v6_dbl_frag), 0, -1);

    // 5. IPv6 with 9 extension headers -> MUST return -1
    u8 v6_9ext[14 + 40 + 9 * 8 + 20] = {{0}};
    v6_9ext[12] = 0x86; v6_9ext[13] = 0xdd;
    v6_9ext[14] = 0x60; v6_9ext[19] = 9 * 8 + 20; v6_9ext[20] = 0;
    for (int i = 0; i < 9; i++) {{
        v6_9ext[54 + i * 8] = (i == 8) ? 6 : 60;
    }}
    sweep_truncations(v6_9ext, sizeof(v6_9ext), 0, -1);

    // 6. GRE (C+K+S flags = 16 bytes) carrying inner IPv4 TCP
    u8 gre_tcp[14 + 20 + 16 + 20 + 20] = {{0}};
    gre_tcp[12] = 0x08; gre_tcp[13] = 0x00;
    gre_tcp[14] = 0x45; gre_tcp[17] = 20 + 16 + 40; gre_tcp[23] = 47;
    gre_tcp[34] = 0xb0; gre_tcp[36] = 0x08; gre_tcp[37] = 0x00; // C|K|S, inner IPv4
    gre_tcp[50] = 0x45; gre_tcp[53] = 40; gre_tcp[59] = 6;
    gre_tcp[70 + 12] = 0x50;
    sweep_truncations(gre_tcp, sizeof(gre_tcp), 2, 1);

    // 7. VXLAN with 2 inner VLANs + inner IPv4 TCP + trailing outer Ethernet padding
    u8 vxlan_2vlan[14 + 20 + 8 + 8 + 14 + 8 + 20 + 20 + 16] = {{0}};
    u16 udp_len = 8 + 8 + 14 + 8 + 20 + 20;
    u16 ip_tot = 20 + udp_len;
    vxlan_2vlan[12] = 0x08; vxlan_2vlan[13] = 0x00;
    vxlan_2vlan[14] = 0x45; vxlan_2vlan[16] = ip_tot >> 8; vxlan_2vlan[17] = ip_tot & 0xff; vxlan_2vlan[23] = 17;
    vxlan_2vlan[36] = 4789 >> 8; vxlan_2vlan[37] = 4789 & 0xff;
    vxlan_2vlan[38] = udp_len >> 8; vxlan_2vlan[39] = udp_len & 0xff;
    vxlan_2vlan[42] = 0x08; // VXLAN I-flag
    vxlan_2vlan[42 + 8 + 12] = 0x88; vxlan_2vlan[42 + 8 + 13] = 0xa8;
    vxlan_2vlan[42 + 8 + 16] = 0x81; vxlan_2vlan[42 + 8 + 17] = 0x00;
    vxlan_2vlan[42 + 8 + 20] = 0x08; vxlan_2vlan[42 + 8 + 21] = 0x00;
    vxlan_2vlan[42 + 8 + 22] = 0x45; vxlan_2vlan[42 + 8 + 25] = 40; vxlan_2vlan[42 + 8 + 31] = 6;
    vxlan_2vlan[42 + 8 + 42 + 12] = 0x50;
    assert(check_parse_exact(vxlan_2vlan, sizeof(vxlan_2vlan), 3, 4789, &p) == 1);
    assert(p.encapsulated == 1 && p.version == 4 && p.protocol == 6 && p.ports == 1);

    // 8. VXLAN inner IPv4 claiming bytes BEYOND outer_end (into Ethernet trailer) -> MUST return 0!
    vxlan_2vlan[42 + 8 + 25] = 52; // 12 bytes past udp_len into trailing padding
    assert(check_parse_exact(vxlan_2vlan, sizeof(vxlan_2vlan), 3, 4789, &p) == 0);

    // 9. VXLAN with I-flag == 0 -> MUST return 0 (malformed)
    vxlan_2vlan[42 + 8 + 25] = 40;
    vxlan_2vlan[42] = 0x00;
    assert(check_parse_exact(vxlan_2vlan, sizeof(vxlan_2vlan), 3, 4789, &p) == 0);

    // 10. 4,096 adversarial PRNG-mutated frames across all 4 encap modes under ASan+UBSan
    for (int iter = 0; iter < 4096; iter++) {{
        size_t len = (size_t)(next_u64() % 1500);
        u8 frame[1500];
        for (size_t i = 0; i < len; i += 8) {{
            u64 v = next_u64();
            size_t rem = len - i;
            memcpy(frame + i, &v, rem < 8 ? rem : 8);
        }}
        // Bias toward structured headers so deep parser paths execute heavily
        if (len >= 14) {{
            u16 et[5] = {{ 0x0800, 0x86dd, 0x8100, 0x88a8, 0x0806 }};
            u16 t = et[next_u64() % 5];
            frame[12] = (u8)(t >> 8); frame[13] = (u8)t;
        }}
        if (len >= 40) {{
            frame[14] = (next_u64() & 1) ? (0x40 | (u8)(next_u64() & 0x0f)) : 0x60;
            u8 prot[8] = {{ 6, 17, 1, 4, 41, 47, 44, 58 }};
            frame[23] = prot[next_u64() % 8];
            frame[20] = prot[next_u64() % 8];
        }}
        u32 encap = (u32)(iter & 3);
        (void)check_parse_exact(frame, len, encap, 4789, &p);
    }}

    // 11. Z3 Counterexample Regression: GCRA unsigned 64-bit wraparound bypass MUST be rejected!
    {{
        memset(&p, 0, sizeof(p));
        u64 st_cas = 0xfffffff2c0000002ULL;
        u64 st_loc = 0xfffffff2c0000002ULL;
        u64 now = 0x0000000000380003ULL;
        u32 rate = 524288U;
        u32 burst = 768485107U;
        u32 cost = 634330113U;
        assert(bucket_cas(&st_cas, now, rate, burst, cost, &p, 1) == 0);
        assert(st_cas == 0xfffffff2c0000002ULL);
        assert(bucket_local(&st_loc, now, rate, burst, cost, &p, 1) == 0);
        assert(st_loc == 0xfffffff2c0000002ULL);
    }}

    // 12. Extreme GCRA boundary arithmetic & PerCpu divisor invariants
    {{
        u32 rates[6] = {{ 1, 7, 8, 1000, 500000001, 1000000000 }};
        u32 bursts[5] = {{ 1, 4, 8, 9000, 1000000000 }};
        u32 divs[5] = {{ 1, 2, 8, 64, 4096 }};
        for (int r = 0; r < 6; r++) {{
            for (int b = 0; b < 5; b++) {{
                for (int d = 0; d < 5; d++) {{
                    g_cfg.rate_mode = 1;
                    g_cfg.rate_divisor = divs[d];
                    g_rate_present = 0;
                    g_rate_pcpu_present = 0;
                    g_now_ns = 1000000000ULL;
                    memset(&p, 0, sizeof(p));
                    // cost=1 must allow the first packet (zero stuck tokens / zero div-by-zero!)
                    int ok = token_rate(&p, &g_cfg, 42ULL, (1ULL << 24) | (1ULL << 32),
                                        ((u64)rates[r] << 32) | (u64)bursts[b]);
                    assert(ok == 1);
                }}
            }}
        }}
        // Exact burst admission + refill interval check (rate=10, burst=3, interval=100ms)
        g_cfg.rate_mode = 0;
        g_rate_present = 0;
        g_now_ns = 5000000000ULL;
        u64 rb = (10ULL << 32) | 3ULL;
        assert(token_rate(&p, &g_cfg, 99ULL, (1ULL << 24) | (1ULL << 32), rb) == 1);
        assert(token_rate(&p, &g_cfg, 99ULL, (1ULL << 24) | (1ULL << 32), rb) == 1);
        assert(token_rate(&p, &g_cfg, 99ULL, (1ULL << 24) | (1ULL << 32), rb) == 1);
        assert(token_rate(&p, &g_cfg, 99ULL, (1ULL << 24) | (1ULL << 32), rb) == 0);
        g_now_ns += 100000000ULL; // +1 interval -> 1 token refilled
        assert(token_rate(&p, &g_cfg, 99ULL, (1ULL << 24) | (1ULL << 32), rb) == 1);
        assert(token_rate(&p, &g_cfg, 99ULL, (1ULL << 24) | (1ULL << 32), rb) == 0);
    }}

    printf("ALL_XDP_C_FORMAL_CHECKS_PASSED\n");
    return 0;
}}
"#
        );
        let c_path = dir.path().join("xdp_formal_harness.c");
        let bin_path = dir.path().join("xdp_formal_harness");
        std::fs::write(&c_path, harness).unwrap();
        // Prefer ASan + UBSan when runtime is installed, falling back cleanly to -O1.
        let san_out = std::process::Command::new(clang)
            .args([
                "-O1",
                "-fsanitize=address,undefined",
                "-fno-sanitize-recover=all",
                "-Wall",
                "-Werror",
                "-Wno-unused-function",
                "-Wno-unused-variable",
            ])
            .arg(&c_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .unwrap();
        if !san_out.status.success() {
            let plain_out = std::process::Command::new(clang)
                .args([
                    "-O1",
                    "-Wall",
                    "-Werror",
                    "-Wno-unused-function",
                    "-Wno-unused-variable",
                ])
                .arg(&c_path)
                .arg("-o")
                .arg(&bin_path)
                .output()
                .unwrap();
            assert!(
                plain_out.status.success(),
                "xdp formal harness compile failed: {}",
                String::from_utf8_lossy(&plain_out.stderr)
            );
        }
        let run_out = std::process::Command::new(&bin_path).output().unwrap();
        assert!(
            run_out.status.success(),
            "xdp formal harness failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&run_out.stdout),
            String::from_utf8_lossy(&run_out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&run_out.stdout).trim(),
            "ALL_XDP_C_FORMAL_CHECKS_PASSED"
        );
    }

    #[test]
    fn xdp_ipv6_ext_evasion_enforces_dynamic_bans_unsupported_and_syncookie() {
        let clang = Path::new("clang");
        if !has_clang() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let packet_c = include_str!("packet.c")
            .replace(
                "struct xdp_md { u32 data, data_end, data_meta, ingress_ifindex, rx_queue_index, egress_ifindex; };",
                "struct xdp_md { unsigned long data, data_end, data_meta; u32 ingress_ifindex, rx_queue_index, egress_ifindex; };",
            )
            .replace("#define SEC(name) __attribute__((section(name), used))", "#define SEC(name)")
            .replace(
                "static void *(*map_lookup)(void *, const void *) = (void *)1;",
                "static void *host_map_lookup(void *m, const void *k);\nstatic void *(*map_lookup)(void *, const void *) = host_map_lookup;",
            )
            .replace(
                "static u64 (*ktime_ns)(void) = (void *)5;",
                "static u64 host_ktime_ns(void) { return 1000000000ULL; }\nstatic u64 (*ktime_ns)(void) = host_ktime_ns;",
            )
            .replace(
                "static long (*xdp_adjust_tail)(struct xdp_md *, s32) = (void *)65;",
                "static long host_adjust_tail(struct xdp_md *c, s32 d) { (void)c;(void)d; return -1; }\nstatic long (*xdp_adjust_tail)(struct xdp_md *, s32) = host_adjust_tail;",
            )
            .replace(
                "static struct bpf_sock *(*skc_lookup_tcp)(void *, struct bpf_sock_tuple *, u32, u64, u64) = (void *)99;",
                "static struct bpf_sock *host_skc(void *a, struct bpf_sock_tuple *b, u32 c, u64 d, u64 e) { (void)a;(void)b;(void)c;(void)d;(void)e; return 0; }\nstatic struct bpf_sock *(*skc_lookup_tcp)(void *, struct bpf_sock_tuple *, u32, u64, u64) = host_skc;",
            )
            .replace(
                "static long (*sk_release)(void *) = (void *)86;",
                "static long host_sk_rel(void *a) { (void)a; return 0; }\nstatic long (*sk_release)(void *) = host_sk_rel;",
            )
            .replace(
                "static s64 (*tcp_raw_gen_syncookie_ipv4)(void *, void *, u32) = (void *)204;",
                "static s64 host_gen4(void *a, void *b, u32 c) { (void)a;(void)b;(void)c; return -1; }\nstatic s64 (*tcp_raw_gen_syncookie_ipv4)(void *, void *, u32) = host_gen4;",
            )
            .replace(
                "static s64 (*tcp_raw_gen_syncookie_ipv6)(void *, void *, u32) = (void *)205;",
                "static s64 host_gen6(void *a, void *b, u32 c) { (void)a;(void)b;(void)c; return -1; }\nstatic s64 (*tcp_raw_gen_syncookie_ipv6)(void *, void *, u32) = host_gen6;",
            )
            .replace(
                "static long (*tcp_raw_check_syncookie_ipv4)(void *, void *) = (void *)206;",
                "static long host_chk4(void *a, void *b) { (void)a;(void)b; return -1; }\nstatic long (*tcp_raw_check_syncookie_ipv4)(void *, void *) = host_chk4;",
            )
            .replace(
                "static long (*tcp_raw_check_syncookie_ipv6)(void *, void *) = (void *)207;",
                "static long host_chk6(void *a, void *b) { (void)a;(void)b; return -1; }\nstatic long (*tcp_raw_check_syncookie_ipv6)(void *, void *) = host_chk6;",
            )
            .replace("u8 *data = (void *)(unsigned long)ctx->data;", "u8 *data = (u8 *)ctx->data;")
            .replace("u8 *end = (void *)(unsigned long)ctx->data_end;", "u8 *end = (u8 *)ctx->data_end;")
            .replace("data = (void *)(unsigned long)ctx->data;", "data = (u8 *)ctx->data;")
            .replace("end = (void *)(unsigned long)ctx->data_end;", "end = (u8 *)ctx->data_end;");
        let policy_c = include_str!("policy.c")
            .replace(
                "static u32 (*random_u32)(void) = (void *)7;",
                "static u32 host_rand(void) { return 1; }\nstatic u32 (*random_u32)(void) = host_rand;",
            )
            .replace(
                "static long (*ring_output)(void *, void *, u64, u64) = (void *)130;",
                "static long host_ring(void *a, void *b, u64 c, u64 d) { (void)a;(void)b;(void)c;(void)d; return 0; }\nstatic long (*ring_output)(void *, void *, u64, u64) = host_ring;",
            );
        let entry_c = include_str!("entry.c")
            .replace(
                "u8 *data = (void *)(unsigned long)ctx->data;",
                "u8 *data = (u8 *)ctx->data;",
            )
            .replace(
                "u8 *end = (void *)(unsigned long)ctx->data_end;",
                "u8 *end = (u8 *)ctx->data_end;",
            )
            .replace(
                "data = (void *)(unsigned long)ctx->data;",
                "data = (u8 *)ctx->data;",
            )
            .replace(
                "end = (void *)(unsigned long)ctx->data_end;",
                "end = (u8 *)ctx->data_end;",
            );
        let harness = format!(
            r#"
#include <stdio.h>
#include <string.h>
#include <assert.h>
#define KEYED_RATES 0
#define PER_CPU_RATES 0
#define SYNCOOKIE_ENABLED 1
{packet_c}
{policy_c}
static struct owner g_owner = {{ .magic = 0x52474e4958584433ULL, .abi_version = 3 }};
static struct settings g_cfg = {{0}};
static u64 g_stats[32];
static struct rule_count g_rules[408];
static struct syncookie_state g_sc = {{0}};
static struct ban_value g_ban = {{ .expires = 0 }};
static struct set_value g_vip_val = {{ .expires = 0 }};

static const u8 BANNED_SRC[16] = {{ 0x20,0x01,0x0d,0xb8,0x0b,0xad,0,0,0,0,0,0,0,0,0,1 }};
static const u8 OK_SRC[16]     = {{ 0x20,0x01,0x0d,0xb8,0x00,0x01,0,0,0,0,0,0,0,0,0,1 }};
static const u8 VIP_DST[16]    = {{ 0x20,0x01,0x0d,0xb8,0x00,0xff,0,0,0,0,0,0,0,0,0,1 }};
static const u8 OTHER_DST[16]  = {{ 0x20,0x01,0x0d,0xb8,0x00,0xee,0,0,0,0,0,0,0,0,0,2 }};

static void *host_map_lookup(void *m, const void *k) {{
    if (m == &rgnix_owner) return &g_owner;
    if (m == &rgnix_config) return &g_cfg;
    if (m == &rgnix_stats) return &g_stats[*(const u32 *)k & 31];
    if (m == &rgnix_rules) return &g_rules[*(const u32 *)k % 408];
    if (m == &rgnix_syncookie_state) return &g_sc;
    if (m == &rgnix_dynamic_bans) {{
        const struct ban_key *bk = (const struct ban_key *)k;
        if (bk->version == 6 && memcmp(bk->address, BANNED_SRC, 16) == 0) return &g_ban;
        return 0;
    }}
    if (m == &rgnix_sets) {{
        const struct set_key *sk = (const struct set_key *)k;
        if (sk->set == 0xffffffffU && sk->version == 6 && memcmp(sk->address, VIP_DST, 16) == 0) return &g_vip_val;
        return 0;
    }}
    return 0;
}}
static __always_inline int policy(struct packet *p, const struct settings *cfg) {{
    (void)p; (void)cfg;
    return 2;
}}
{entry_c}

static int run_pkt(u8 *buf, size_t len) {{
    struct xdp_md ctx = {{ .data = (unsigned long)buf, .data_end = (unsigned long)(buf + len) }};
    return rgnix_xdp(&ctx);
}}

static void init_v6_hdr(u8 *b, u16 payload_len, u8 next_hdr, const u8 src[16], const u8 dst[16]) {{
    b[12] = 0x86; b[13] = 0xdd;
    b[14] = 0x60;
    b[18] = (u8)(payload_len >> 8); b[19] = (u8)(payload_len & 0xff);
    b[20] = next_hdr;
    b[21] = 64;
    memcpy(b + 22, src, 16);
    memcpy(b + 38, dst, 16);
}}

static void build_double_atomic_frag(u8 *buf, const u8 src[16], const u8 dst[16]) {{
    memset(buf, 0, 14 + 40 + 16 + 20);
    init_v6_hdr(buf, 16 + 20, 44, src, dst);
    buf[54] = 44; // Fragment #1 -> Next Header = Fragment #2 (offset=0, M=0)
    buf[62] = 6;  // Fragment #2 -> Next Header = TCP (offset=0, M=0)
    buf[70 + 2] = 0x01; buf[70 + 3] = 0xbb; // TCP dst_port 443
    buf[70 + 12] = 0x50; buf[70 + 13] = 0x02; // SYN
}}

static void build_large_destopt_v6(u8 *buf, u8 l4_proto, const u8 src[16], const u8 dst[16]) {{
    // 800-byte Destination Options header (hdrlen = 99 -> (99+1)*8 = 800), l4_off = 54 + 800 = 854 > 768
    memset(buf, 0, 14 + 40 + 800 + 20);
    init_v6_hdr(buf, 800 + 20, 60, src, dst);
    buf[54] = l4_proto;
    buf[55] = 99;
    buf[54 + 800 + 2] = 0x01; buf[54 + 800 + 3] = 0xbb;
    if (l4_proto == 6) {{
        buf[54 + 800 + 12] = 0x50; buf[54 + 800 + 13] = 0x02;
    }} else if (l4_proto == 17) {{
        buf[54 + 800 + 5] = 20;
    }}
}}

int main(void) {{
    u8 dbl_banned[14 + 40 + 16 + 20];
    u8 dbl_ok[14 + 40 + 16 + 20];
    u8 dbl_other[14 + 40 + 16 + 20];
    u8 big_tcp_banned[14 + 40 + 800 + 20];
    u8 big_tcp_ok[14 + 40 + 800 + 20];
    u8 big_udp_ok[14 + 40 + 800 + 20];
    u8 nine_ext[14 + 40 + 9 * 8 + 20] = {{0}};
    u8 vlan3[14 + 12 + 20] = {{0}};

    build_double_atomic_frag(dbl_banned, BANNED_SRC, VIP_DST);
    build_double_atomic_frag(dbl_ok, OK_SRC, VIP_DST);
    build_double_atomic_frag(dbl_other, OK_SRC, OTHER_DST);
    build_large_destopt_v6(big_tcp_banned, 6, BANNED_SRC, VIP_DST);
    build_large_destopt_v6(big_tcp_ok, 6, OK_SRC, VIP_DST);
    build_large_destopt_v6(big_udp_ok, 17, OK_SRC, VIP_DST);

    init_v6_hdr(nine_ext, 9 * 8 + 20, 0, OK_SRC, VIP_DST);
    for (int i = 0; i < 9; i++) {{
        nine_ext[54 + i * 8] = (i == 8) ? 6 : 60;
    }}
    nine_ext[54 + 72 + 12] = 0x50;

    vlan3[12] = 0x81; vlan3[13] = 0x00;
    vlan3[16] = 0x81; vlan3[17] = 0x00;
    vlan3[20] = 0x81; vlan3[21] = 0x00;

    // Case 1: Dynamic bans MUST drop banned IPv6 source on double atomic frag & l4_off>768
    // even when unsupported=2 (pass) and scope.ports=[443].
    memset(&g_cfg, 0, sizeof(g_cfg));
    memset(g_stats, 0, sizeof(g_stats));
    memset(g_rules, 0, sizeof(g_rules));
    g_cfg.destinations = 1;
    g_cfg.port_count = 1; g_cfg.ports[0] = 443;
    g_cfg.dynamic_bans_enabled = 1;
    g_cfg.unsupported = 2;
    g_cfg.malformed = 1;

    assert(run_pkt(dbl_banned, sizeof(dbl_banned)) == 1);
    assert(g_stats[13] == 1);
    assert(g_rules[7 * 3 + 1].packets == 1);

    assert(run_pkt(big_tcp_banned, sizeof(big_tcp_banned)) == 1);
    assert(g_stats[13] == 2);
    assert(g_rules[7 * 3 + 1].packets == 2);

    // Case 2: Under scope.ports=[443] + scope.protocols=[6] + unsupported=1 (drop),
    // IPv6 extension-header evasion to VIP MUST be dropped (not scope_bypassed!),
    // while non-VIP IPv6, out-of-protocol-scope UDP, and non-IPv6 3-VLAN still scope_bypass.
    memset(g_stats, 0, sizeof(g_stats));
    memset(g_rules, 0, sizeof(g_rules));
    g_cfg.unsupported = 1;
    g_cfg.protocol_count = 1; g_cfg.protocols[0] = 6;

    assert(run_pkt(dbl_ok, sizeof(dbl_ok)) == 1);
    assert(g_rules[3 * 3 + 1].packets == 1);

    assert(run_pkt(big_tcp_ok, sizeof(big_tcp_ok)) == 1);
    assert(g_rules[3 * 3 + 1].packets == 2);

    assert(run_pkt(nine_ext, sizeof(nine_ext)) == 1);
    assert(g_rules[3 * 3 + 1].packets == 3);

    // Out-of-protocol-scope UDP (l4_off > 768, protocol == 17 != 6) -> scope_bypass (PASS)
    assert(run_pkt(big_udp_ok, sizeof(big_udp_ok)) == 2);
    assert(g_rules[1 * 3 + 0].packets == 1);

    // Non-VIP IPv6 double atomic frag -> destination scope_bypass (PASS)
    assert(run_pkt(dbl_other, sizeof(dbl_other)) == 2);
    assert(g_rules[1 * 3 + 0].packets == 2);

    // Non-IPv6 L2 3-VLAN under scope.ports=[443] -> scope_bypass (PASS)
    assert(run_pkt(vlan3, sizeof(vlan3)) == 2);
    assert(g_rules[1 * 3 + 0].packets == 3);

    // Case 3: With syncookie_enabled=1 and unsupported=2 (pass), IPv6 ext-hdr evasion
    // (double atomic frag & l4_off>768 TCP) MUST fail closed via syncookie_reject,
    // while l4_off>768 UDP (when protocol scope is open) is NOT falsely rejected by syncookie.
    memset(g_stats, 0, sizeof(g_stats));
    memset(g_rules, 0, sizeof(g_rules));
    memset(&g_sc, 0, sizeof(g_sc));
    g_cfg.dynamic_bans_enabled = 0;
    g_cfg.protocol_count = 0;
    g_cfg.unsupported = 2;
    g_cfg.syncookie_enabled = 1;

    assert(run_pkt(dbl_ok, sizeof(dbl_ok)) == 1);
    assert(g_sc.invalid_count == 1);
    assert(g_stats[12] == 1);
    assert(g_rules[6 * 3 + 1].packets == 1);

    assert(run_pkt(big_tcp_ok, sizeof(big_tcp_ok)) == 1);
    assert(g_sc.invalid_count == 2);
    assert(g_stats[12] == 2);
    assert(g_rules[6 * 3 + 1].packets == 2);

    assert(run_pkt(big_udp_ok, sizeof(big_udp_ok)) == 2);
    assert(g_sc.invalid_count == 2);

    printf("IPV6_EXT_EVASION_REGRESSION_PASSED\n");
    return 0;
}}
"#
        );
        let c_path = dir.path().join("ipv6_ext_evasion_test.c");
        let bin_path = dir.path().join("ipv6_ext_evasion_test");
        std::fs::write(&c_path, harness).unwrap();
        let compile_out = std::process::Command::new(clang)
            .args([
                "-O1",
                "-Wall",
                "-Werror",
                "-Wno-unused-function",
                "-Wno-unused-variable",
            ])
            .arg(&c_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .unwrap();
        assert!(
            compile_out.status.success(),
            "ipv6 ext evasion host test compile failed: {}",
            String::from_utf8_lossy(&compile_out.stderr)
        );
        let run_out = std::process::Command::new(&bin_path).output().unwrap();
        assert!(
            run_out.status.success(),
            "ipv6 ext evasion host test failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&run_out.stdout),
            String::from_utf8_lossy(&run_out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&run_out.stdout).trim(),
            "IPV6_EXT_EVASION_REGRESSION_PASSED"
        );
    }

    #[test]
    fn xdp_outer_encap_fragments_dropped_before_destination_scope_bypass() {
        let clang = Path::new("clang");
        if !has_clang() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let packet_c = include_str!("packet.c")
            .replace(
                "struct xdp_md { u32 data, data_end, data_meta, ingress_ifindex, rx_queue_index, egress_ifindex; };",
                "struct xdp_md { unsigned long data, data_end, data_meta; u32 ingress_ifindex, rx_queue_index, egress_ifindex; };",
            )
            .replace("#define SEC(name) __attribute__((section(name), used))", "#define SEC(name)")
            .replace(
                "static void *(*map_lookup)(void *, const void *) = (void *)1;",
                "static void *host_map_lookup(void *m, const void *k);\nstatic void *(*map_lookup)(void *, const void *) = host_map_lookup;",
            )
            .replace(
                "static u64 (*ktime_ns)(void) = (void *)5;",
                "static u64 host_ktime_ns(void) { return 1000000000ULL; }\nstatic u64 (*ktime_ns)(void) = host_ktime_ns;",
            )
            .replace("u8 *data = (void *)(unsigned long)ctx->data;", "u8 *data = (u8 *)ctx->data;")
            .replace("u8 *end = (void *)(unsigned long)ctx->data_end;", "u8 *end = (u8 *)ctx->data_end;")
            .replace("data = (void *)(unsigned long)ctx->data;", "data = (u8 *)ctx->data;")
            .replace("end = (void *)(unsigned long)ctx->data_end;", "end = (u8 *)ctx->data_end;");
        let policy_c = include_str!("policy.c")
            .replace(
                "static u32 (*random_u32)(void) = (void *)7;",
                "static u32 host_rand(void) { return 1; }\nstatic u32 (*random_u32)(void) = host_rand;",
            )
            .replace(
                "static long (*ring_output)(void *, void *, u64, u64) = (void *)130;",
                "static long host_ring(void *a, void *b, u64 c, u64 d) { (void)a;(void)b;(void)c;(void)d; return 0; }\nstatic long (*ring_output)(void *, void *, u64, u64) = host_ring;",
            );
        let entry_c = include_str!("entry.c")
            .replace(
                "u8 *data = (void *)(unsigned long)ctx->data;",
                "u8 *data = (u8 *)ctx->data;",
            )
            .replace(
                "u8 *end = (void *)(unsigned long)ctx->data_end;",
                "u8 *end = (u8 *)ctx->data_end;",
            );
        let harness = format!(
            r#"
#include <stdio.h>
#include <string.h>
#include <assert.h>
#define KEYED_RATES 0
#define PER_CPU_RATES 0
{packet_c}
{policy_c}
static struct owner g_owner = {{ .magic = 0x52474e4958584433ULL, .abi_version = 3 }};
static struct settings g_cfg = {{0}};
static u64 g_stats[32];
static struct rule_count g_rules[408];
static struct set_value g_vip_val = {{ .expires = 0 }};

static const u8 VIP4[4]       = {{ 198, 51, 100, 10 }};
static const u8 NON_VIP4[4]   = {{ 198, 51, 100, 99 }};
static const u8 SRC4[4]       = {{ 10, 0, 0, 2 }};
static const u8 UNDERLAY4[4]  = {{ 10, 0, 0, 1 }};
static const u8 UNDERLAY6[16] = {{ 0x20,0x01,0x0d,0xb8,0x00,0x10,0,0,0,0,0,0,0,0,0,1 }};

static void *host_map_lookup(void *m, const void *k) {{
    if (m == &rgnix_owner) return &g_owner;
    if (m == &rgnix_config) return &g_cfg;
    if (m == &rgnix_stats) return &g_stats[*(const u32 *)k & 31];
    if (m == &rgnix_rules) return &g_rules[*(const u32 *)k % 408];
    if (m == &rgnix_sets) {{
        const struct set_key *sk = (const struct set_key *)k;
        if (sk->set == 0xffffffffU && sk->version == 4 && memcmp(sk->address, VIP4, 4) == 0) return &g_vip_val;
        return 0;
    }}
    return 0;
}}
// Default-drop policy for in-scope packets.
static __always_inline int policy(struct packet *p, const struct settings *cfg) {{
    (void)p; (void)cfg;
    return 1;
}}
{entry_c}

static int run_pkt(u8 *buf, size_t len) {{
    struct xdp_md ctx = {{ .data = (unsigned long)buf, .data_end = (unsigned long)(buf + len) }};
    return rgnix_xdp(&ctx);
}}

static void build_v4_frag(u8 *b, u8 proto, u16 flags_frag, const u8 dst[4]) {{
    memset(b, 0, 14 + 20 + 24);
    b[12] = 0x08; b[13] = 0x00;
    b[14] = 0x45;
    b[17] = 44; // total len = 20 + 24
    b[20] = (u8)(flags_frag >> 8); b[21] = (u8)(flags_frag & 0xff);
    b[23] = proto;
    b[26] = 10; b[27] = 0; b[28] = 0; b[29] = 2; // outer src
    memcpy(b + 30, dst, 4);
}}

static void build_v6_frag(u8 *b, u8 next_hdr, const u8 dst[16]) {{
    memset(b, 0, 14 + 40 + 8 + 24);
    b[12] = 0x86; b[13] = 0xdd;
    b[14] = 0x60;
    b[19] = 8 + 24;
    b[20] = 44; // Fragment header
    b[22] = 0x20; b[23] = 0x01; // src
    memcpy(b + 38, dst, 16);
    b[54] = next_hdr;
    b[56] = 0x00; b[57] = 0x01; // offset=0, M=1 (real fragment)
}}

static void build_v6_dbl_atomic_frag(u8 *b, u8 inner_proto, const u8 dst[16]) {{
    memset(b, 0, 14 + 40 + 16 + 24);
    b[12] = 0x86; b[13] = 0xdd;
    b[14] = 0x60;
    b[19] = 16 + 24;
    b[20] = 44; // Fragment #1 (offset=0, M=0)
    b[22] = 0x20; b[23] = 0x01;
    memcpy(b + 38, dst, 16);
    b[54] = 44; // Fragment #2 (offset=0, M=0) -> triggers parsed == -1
    b[62] = inner_proto;
}}

static void build_v6_long_destopt(u8 *b, u8 next_proto, const u8 dst[16]) {{
    // 520-byte Destination Options header (hdrlen=64 -> (64+1)*8 = 520), outer l4_off = 54 + 520 = 574 > 512
    memset(b, 0, 14 + 40 + 520 + 24);
    b[12] = 0x86; b[13] = 0xdd;
    b[14] = 0x60;
    u16 plen = 520 + 24;
    b[18] = (u8)(plen >> 8); b[19] = (u8)(plen & 0xff);
    b[20] = 60; // Destination Options
    b[22] = 0x20; b[23] = 0x01;
    memcpy(b + 38, dst, 16);
    b[54] = next_proto;
    b[55] = 64;
}}

static void build_vxlan_tcp(u8 *b, const u8 outer_dst[4], const u8 inner_dst[4]) {{
    memset(b, 0, 14 + 20 + 8 + 8 + 14 + 20 + 20);
    u16 udp_len = 8 + 8 + 14 + 20 + 20;
    u16 ip_tot = 20 + udp_len;
    b[12] = 0x08; b[13] = 0x00;
    b[14] = 0x45; b[16] = (u8)(ip_tot >> 8); b[17] = (u8)(ip_tot & 0xff); b[23] = 17;
    memcpy(b + 30, outer_dst, 4);
    b[36] = 4789 >> 8; b[37] = 4789 & 0xff;
    b[38] = (u8)(udp_len >> 8); b[39] = (u8)(udp_len & 0xff);
    b[42] = 0x08; // VXLAN I flag
    b[42 + 8 + 12] = 0x08; b[42 + 8 + 13] = 0x00; // inner IPv4
    b[42 + 8 + 14] = 0x45; b[42 + 8 + 17] = 40; b[42 + 8 + 23] = 6;
    memcpy(b + 42 + 8 + 30, inner_dst, 4);
    b[42 + 8 + 37] = 80;
    b[42 + 8 + 46] = 0x50;
}}

int main(void) {{
    u8 pkt4[14 + 20 + 24];
    u8 pkt6[14 + 40 + 8 + 24];
    u8 vxlan_vip[14 + 20 + 8 + 8 + 14 + 20 + 20];
    u8 vxlan_other[14 + 20 + 8 + 8 + 14 + 20 + 20];

    memset(&g_cfg, 0, sizeof(g_cfg));
    g_cfg.destinations = 1;        // inner VIP 198.51.100.10 only
    g_cfg.protocol_count = 1;
    g_cfg.protocols[0] = 6;        // inner TCP only
    g_cfg.fragments = 1;           // drop fragments
    g_cfg.vxlan_port = 4789;

    // 1. IPIP (encap_mode=1): outer fragmented proto 4 & proto 41 to underlay MUST drop;
    //    outer fragmented ICMP (proto 1) to underlay MUST scope_bypass (PASS).
    g_cfg.encap_mode = 1;
    memset(g_rules, 0, sizeof(g_rules));
    build_v4_frag(pkt4, 4, 0x2000, UNDERLAY4);  // MF=1, off=0
    assert(run_pkt(pkt4, sizeof(pkt4)) == 1);
    assert(g_rules[4 * 3 + 1].packets == 1);

    build_v4_frag(pkt4, 41, 0x0008, UNDERLAY4); // off=64 bytes
    assert(run_pkt(pkt4, sizeof(pkt4)) == 1);
    assert(g_rules[4 * 3 + 1].packets == 2);

    build_v4_frag(pkt4, 1, 0x2000, UNDERLAY4);  // ICMP to underlay
    assert(run_pkt(pkt4, sizeof(pkt4)) == 2);

    // 2. GRE (encap_mode=2): outer fragmented proto 47 & IPv6 frag+ext-hdr to underlay MUST drop;
    //    outer fragmented ICMP to underlay MUST scope_bypass.
    g_cfg.encap_mode = 2;
    memset(g_rules, 0, sizeof(g_rules));
    build_v4_frag(pkt4, 47, 0x2000, UNDERLAY4);
    assert(run_pkt(pkt4, sizeof(pkt4)) == 1);
    assert(g_rules[4 * 3 + 1].packets == 1);

    build_v6_frag(pkt6, 60, UNDERLAY6); // IPv6 frag -> DestOpt (could hide GRE)
    assert(run_pkt(pkt6, sizeof(pkt6)) == 1);
    assert(g_rules[4 * 3 + 1].packets == 2);

    build_v4_frag(pkt4, 1, 0x2000, UNDERLAY4);
    assert(run_pkt(pkt4, sizeof(pkt4)) == 2);

    // 3. VXLAN (encap_mode=3): outer fragmented UDP (MF=1 first frag, non-first frag, IPv6 UDP frag)
    //    to underlay MUST drop even with scope.protocols=[6];
    //    non-tunnel fragments (ICMP/TCP/GRE) to underlay MUST scope_bypass.
    g_cfg.encap_mode = 3;
    memset(g_rules, 0, sizeof(g_rules));
    build_v4_frag(pkt4, 17, 0x2000, UNDERLAY4);
    assert(run_pkt(pkt4, sizeof(pkt4)) == 1);
    assert(g_rules[4 * 3 + 1].packets == 1);

    build_v4_frag(pkt4, 17, 0x0008, UNDERLAY4);
    assert(run_pkt(pkt4, sizeof(pkt4)) == 1);
    assert(g_rules[4 * 3 + 1].packets == 2);

    build_v6_frag(pkt6, 17, UNDERLAY6);
    assert(run_pkt(pkt6, sizeof(pkt6)) == 1);
    assert(g_rules[4 * 3 + 1].packets == 3);

    build_v4_frag(pkt4, 1, 0x2000, UNDERLAY4);
    assert(run_pkt(pkt4, sizeof(pkt4)) == 2);
    build_v4_frag(pkt4, 6, 0x2000, UNDERLAY4);
    assert(run_pkt(pkt4, sizeof(pkt4)) == 2);
    build_v4_frag(pkt4, 47, 0x2000, UNDERLAY4);
    assert(run_pkt(pkt4, sizeof(pkt4)) == 2);

    // 4. Observe mode honors cfg.observe on outer-fragmented VXLAN (PASS + rule 4 observe).
    g_cfg.observe = 1;
    memset(g_stats, 0, sizeof(g_stats));
    memset(g_rules, 0, sizeof(g_rules));
    build_v4_frag(pkt4, 17, 0x2000, UNDERLAY4);
    assert(run_pkt(pkt4, sizeof(pkt4)) == 2);
    assert(g_stats[4] == 1);
    assert(g_rules[4 * 3 + 2].packets == 1);
    g_cfg.observe = 0;

    // 5. fragments=2 (pass) allows outer-fragmented VXLAN to pass.
    g_cfg.fragments = 2;
    build_v4_frag(pkt4, 17, 0x2000, UNDERLAY4);
    assert(run_pkt(pkt4, sizeof(pkt4)) == 2);
    g_cfg.fragments = 1;

    // 6. Unfragmented VXLAN still decapsulates and applies inner VIP destination scope!
    build_vxlan_tcp(vxlan_vip, UNDERLAY4, VIP4);
    assert(run_pkt(vxlan_vip, sizeof(vxlan_vip)) == 1);
    build_vxlan_tcp(vxlan_other, UNDERLAY4, NON_VIP4);
    assert(run_pkt(vxlan_other, sizeof(vxlan_other)) == 2);

    // 7. Outer IPv6 ext-hdr evasion (double atomic frag & l4_off>512 DestOpt) to underlay
    //    under encap_mode != 0 + scope.destinations=[VIP] + scope.protocols=[6] + unsupported=1 (drop):
    //    MUST drop as unsupported (rule 3), NOT scope_bypass on destination or protocol!
    u8 v6_dbl[14 + 40 + 16 + 24];
    u8 v6_long[14 + 40 + 520 + 24];
    g_cfg.unsupported = 1;
    g_cfg.fragments = 0; // independent of fragments setting

    // VXLAN (encap_mode=3): double atomic frag & l4_off>512 UDP(17) drop; l4_off>512 ICMPv6(58)/GRE(47) scope_bypass.
    g_cfg.encap_mode = 3;
    memset(g_rules, 0, sizeof(g_rules));
    build_v6_dbl_atomic_frag(v6_dbl, 17, UNDERLAY6);
    assert(run_pkt(v6_dbl, sizeof(v6_dbl)) == 1);
    assert(g_rules[3 * 3 + 1].packets == 1);

    build_v6_long_destopt(v6_long, 17, UNDERLAY6);
    assert(run_pkt(v6_long, sizeof(v6_long)) == 1);
    assert(g_rules[3 * 3 + 1].packets == 2);

    build_v6_long_destopt(v6_long, 58, UNDERLAY6); // ICMPv6 to underlay -> scope_bypass
    assert(run_pkt(v6_long, sizeof(v6_long)) == 2);
    build_v6_long_destopt(v6_long, 47, UNDERLAY6); // GRE under VXLAN mode -> scope_bypass
    assert(run_pkt(v6_long, sizeof(v6_long)) == 2);

    // GRE (encap_mode=2): double atomic frag & l4_off>512 GRE(47) drop; l4_off>512 UDP(17) scope_bypass.
    g_cfg.encap_mode = 2;
    memset(g_rules, 0, sizeof(g_rules));
    build_v6_dbl_atomic_frag(v6_dbl, 47, UNDERLAY6);
    assert(run_pkt(v6_dbl, sizeof(v6_dbl)) == 1);
    assert(g_rules[3 * 3 + 1].packets == 1);

    build_v6_long_destopt(v6_long, 47, UNDERLAY6);
    assert(run_pkt(v6_long, sizeof(v6_long)) == 1);
    assert(g_rules[3 * 3 + 1].packets == 2);

    build_v6_long_destopt(v6_long, 17, UNDERLAY6);
    assert(run_pkt(v6_long, sizeof(v6_long)) == 2);

    // IPIP (encap_mode=1): l4_off>512 proto 4 & 41 drop; unsupported=2 (pass) honors pass.
    g_cfg.encap_mode = 1;
    memset(g_rules, 0, sizeof(g_rules));
    build_v6_long_destopt(v6_long, 4, UNDERLAY6);
    assert(run_pkt(v6_long, sizeof(v6_long)) == 1);
    assert(g_rules[3 * 3 + 1].packets == 1);

    build_v6_long_destopt(v6_long, 41, UNDERLAY6);
    assert(run_pkt(v6_long, sizeof(v6_long)) == 1);
    assert(g_rules[3 * 3 + 1].packets == 2);

    g_cfg.unsupported = 2;
    assert(run_pkt(v6_long, sizeof(v6_long)) == 2);

    // 8. Geneve (encap_mode=4) TEB Ethernet + 4-byte Geneve option decapsulation!
    g_cfg.encap_mode = 4;
    g_cfg.geneve_port = 6081;
    g_cfg.unsupported = 1;
    g_cfg.fragments = 1;
    u8 geneve_teb[14 + 20 + 8 + 12 + 14 + 20 + 20];
    memset(geneve_teb, 0, sizeof(geneve_teb));
    geneve_teb[12] = 0x08; geneve_teb[13] = 0x00;
    // Outer IPv4 UDP
    geneve_teb[14] = 0x45;
    u16 g_outer_tot = (u16)(sizeof(geneve_teb) - 14);
    geneve_teb[16] = (u8)(g_outer_tot >> 8); geneve_teb[17] = (u8)(g_outer_tot & 0xff);
    geneve_teb[23] = 17;
    memcpy(geneve_teb + 26, SRC4, 4);
    memcpy(geneve_teb + 30, UNDERLAY4, 4);
    // UDP dst=6081
    u16 g_udp_len = (u16)(sizeof(geneve_teb) - 34);
    geneve_teb[34] = 0x30; geneve_teb[35] = 0x39;
    geneve_teb[36] = (u8)(6081 >> 8); geneve_teb[37] = (u8)(6081 & 0xff);
    geneve_teb[38] = (u8)(g_udp_len >> 8); geneve_teb[39] = (u8)(g_udp_len & 0xff);
    // Geneve header: ver=0, opt_len=1 (4 bytes), proto=0x6558 (TEB)
    geneve_teb[42] = 0x01;
    geneve_teb[44] = 0x65; geneve_teb[45] = 0x58;
    // Inner Ethernet (at 54..68): EtherType 0x0800
    geneve_teb[66] = 0x08; geneve_teb[67] = 0x00;
    // Inner IPv4 TCP to VIP4 (at 68..88)
    geneve_teb[68] = 0x45;
    geneve_teb[70] = 0; geneve_teb[71] = 40;
    geneve_teb[77] = 6;
    memcpy(geneve_teb + 80, SRC4, 4);
    memcpy(geneve_teb + 84, VIP4, 4);
    // Inner TCP (at 88..108)
    geneve_teb[90] = 0; geneve_teb[91] = 80;
    geneve_teb[100] = 0x50;
    assert(run_pkt(geneve_teb, sizeof(geneve_teb)) == 1);
    // Inner IPv4 TCP to NON_VIP4 passes via destination scope bypass
    memcpy(geneve_teb + 84, NON_VIP4, 4);
    assert(run_pkt(geneve_teb, sizeof(geneve_teb)) == 2);

    printf("OUTER_ENCAP_FRAGMENT_REGRESSION_PASSED\n");
    return 0;
}}
"#
        );
        let c_path = dir.path().join("outer_encap_frag_test.c");
        let bin_path = dir.path().join("outer_encap_frag_test");
        std::fs::write(&c_path, harness).unwrap();
        let compile_out = std::process::Command::new(clang)
            .args([
                "-O1",
                "-Wall",
                "-Werror",
                "-Wno-unused-function",
                "-Wno-unused-variable",
            ])
            .arg(&c_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .unwrap();
        assert!(
            compile_out.status.success(),
            "outer encap frag host test compile failed: {}",
            String::from_utf8_lossy(&compile_out.stderr)
        );
        let run_out = std::process::Command::new(&bin_path).output().unwrap();
        assert!(
            run_out.status.success(),
            "outer encap frag host test failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&run_out.stdout),
            String::from_utf8_lossy(&run_out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&run_out.stdout).trim(),
            "OUTER_ENCAP_FRAGMENT_REGRESSION_PASSED"
        );
    }
}
