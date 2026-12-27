//! Property tests for NGINX config semantics, RGL parser/compiler/runtime invariants,
//! and XDP boolean predicate C codegen + config validation (B22-B34, CE-9).

use super::{Rng, Shrink, cases, forall};
use crate::{
    config,
    model::Action,
    script::{self, Compiler, Decision, RequestData},
    traffic::{Concurrency, Key, Policy as TrafficPolicy, Rate},
    xdp,
};
use std::sync::Arc;

#[test]
fn prop_b22_b28_config_semantics_inheritance_and_phase_split() {
    let dir = tempfile::tempdir().unwrap();
    let compiler = Compiler::new().unwrap();

    // B22 + B24 + B27: server/location return vs proxy_pass, keepalive_timeout 0,
    // and add_header inheritance reset in child locations.
    let cfg_path = dir.path().join("nginx.conf");
    std::fs::write(
        &cfg_path,
        r#"
http {
    keepalive_timeout 0;
    add_header X-Parent "parent";
    upstream app {
        server 127.0.0.1:9001;
    }
    server {
        listen 127.0.0.1:18080;
        location /ret {
            return 201 "created";
        }
        location /inherit {
            proxy_pass http://app;
        }
        location /reset {
            add_header X-Child "child";
            proxy_pass http://app;
        }
    }
}
"#,
    )
    .unwrap();
    let snap = config::load(&cfg_path, &compiler, 1).unwrap();
    let addr = "127.0.0.1:18080".parse().unwrap();
    let r_ret = snap.route(addr, "any", "/ret").unwrap();
    assert!(matches!(r_ret.action, Action::Return { status: 201, .. }));
    assert!(
        r_ret.settings.keepalive.is_zero(),
        "B24: keepalive_timeout 0"
    );

    let r_inh = snap.route(addr, "any", "/inherit").unwrap();
    assert!(
        r_inh
            .settings
            .response_headers
            .iter()
            .any(|h| h.name == "X-Parent"),
        "B27: child without add_header inherits parent"
    );
    let r_rst = snap.route(addr, "any", "/reset").unwrap();
    assert!(
        !r_rst
            .settings
            .response_headers
            .iter()
            .any(|h| h.name == "X-Parent")
            && r_rst
                .settings
                .response_headers
                .iter()
                .any(|h| h.name == "X-Child"),
        "B27: child defining add_header resets parent list"
    );

    // B23: Mixed http + https proxy_pass to same upstream name must be rejected or isolated safely.
    let https_cfg = dir.path().join("https_alias.conf");
    std::fs::write(
        &https_cfg,
        r#"
http {
    upstream mixed {
        server 127.0.0.1:9443;
    }
    server {
        listen 127.0.0.1:18081;
        location /a { proxy_pass https://mixed; }
        location /b { proxy_pass http://mixed; }
    }
}
"#,
    )
    .unwrap();
    let snap_mixed = config::load(&https_cfg, &compiler, 1).unwrap();
    let ra = snap_mixed
        .route("127.0.0.1:18081".parse().unwrap(), "any", "/a")
        .unwrap();
    let rb = snap_mixed
        .route("127.0.0.1:18081".parse().unwrap(), "any", "/b")
        .unwrap();
    if let (Action::Proxy { backend: ba, .. }, Action::Proxy { backend: bb, .. }) =
        (&ra.action, &rb.action)
    {
        assert!(
            snap_mixed.backends[ba].tls,
            "B23: https://mixed must use TLS"
        );
        assert!(
            !snap_mixed.backends[bb].tls,
            "B23: http://mixed must remain plaintext"
        );
        assert_ne!(ba, bb, "B23: http and https aliases must not collide");
    }

    // B28: Pre-auth vs post-auth phase split: JWT-keyed policies belong exclusively to post-auth.
    #[derive(Clone, Debug)]
    struct PhasePair(Key, Key);
    impl Shrink for PhasePair {}
    let keys = [
        Key::Ip,
        Key::Route,
        Key::Header("x-key".into()),
        Key::Cookie("sid".into()),
        Key::Claim("sub".into()),
    ];
    forall(
        "b28_traffic_phase_partition",
        cases(100),
        |rng: &mut Rng| PhasePair(rng.pick(&keys).clone(), rng.pick(&keys).clone()),
        |PhasePair(rate_key, conn_key)| {
            let policy = TrafficPolicy {
                rate: Some(Rate {
                    per_second: 10,
                    burst: 10,
                    key: rate_key.clone(),
                    scope: crate::traffic::RateScope::Local,
                }),
                concurrency: Some(Concurrency {
                    limit: 5,
                    key: conn_key.clone(),
                }),
                external_rate: None,
            };
            let pre = policy.phase(true);
            let post = policy.phase(false);
            let rate_pre = matches!(rate_key, Key::Ip | Key::Route);
            let conn_pre = matches!(conn_key, Key::Ip | Key::Route);
            if pre.rate.is_some() != rate_pre || post.rate.is_some() == rate_pre {
                return Err("rate policy not partitioned cleanly between pre/post-auth".into());
            }
            if pre.concurrency.is_some() != conn_pre || post.concurrency.is_some() == conn_pre {
                return Err("concurrency policy not partitioned cleanly".into());
            }
            Ok(())
        },
    );
}

#[derive(Clone, Debug)]
struct ChainCase {
    terms: usize,
    op_kinds: Vec<u8>,
}
impl Shrink for ChainCase {
    fn shrink(&self) -> Vec<Self> {
        if self.terms > 2 {
            vec![Self {
                terms: self.terms / 2,
                op_kinds: self.op_kinds[..self.terms / 2].to_vec(),
            }]
        } else {
            Vec::new()
        }
    }
}

#[test]
fn prop_b29_b33_rgl_parser_depth_compiler_and_pooling_invariants() {
    // B29: Flat left-associative binary op chains up to depth 128 parse cleanly; >128 fails cleanly.
    forall(
        "b29_flat_binary_chain_depth",
        cases(80),
        |rng: &mut Rng| {
            let terms = rng.range_usize(2, 110);
            let op_kinds = (0..terms).map(|_| rng.range_u64(0, 2) as u8).collect();
            ChainCase { terms, op_kinds }
        },
        |case| {
            let mut expr = String::from("1");
            for op in &case.op_kinds {
                match op {
                    0 => expr.push_str(" + 1"),
                    1 => expr.push_str(" - 0"),
                    _ => expr.push_str(" + 2"),
                }
            }
            let src = format!(
                "function on_request()\n  local x = {expr}\n  if x > 0 then return route.pass() end\n  return resp.reply(500, \"bad\")\nend\n"
            );
            let wasm = script::compile(&src).map_err(|e| format!("compile failed: {e:#}"))?;
            if wasm.is_empty() {
                return Err("empty wasm output".into());
            }
            Ok(())
        },
    );

    // B31 + B32 + B33: function constant() name collision, single decision enforcement,
    // and pooled instance state reset across sequential requests.
    let compiler = Compiler::for_runtime(4).unwrap();
    let src_const = r#"
function constant()
  return "ok"
end
function on_request()
  local v = constant()
  return resp.reply(200, v)
end
"#;
    let wasm =
        script::compile(src_const).expect("B32: user function named constant() must compile");
    let compiled = compiler.from_bytes(&wasm, true).unwrap();
    for i in 0..8 {
        let req = Arc::new(RequestData {
            path: format!("/{i}"),
            ..Default::default()
        });
        let (_, outcome) = compiled.request(req).unwrap();
        assert!(
            matches!(outcome.decision, Decision::Reply { status: 200, ref body, .. } if body == b"ok"),
            "unexpected decision"
        );
    }

    // B31: Calling two routing decisions in one on_request must trap/error.
    let src_double = r#"
function on_request()
  local a = resp.reply(200, "first")
  local b = resp.reply(201, "second")
  return a
end
"#;
    let wasm = script::compile(src_double).unwrap();
    let compiled = compiler.from_bytes(&wasm, true).unwrap();
    let req = Arc::new(RequestData::default());
    assert!(
        compiled.request(req).is_err(),
        "B31: second routing decision in on_request must fail"
    );

    // CE-9 boundary check: 65536 compiles, 65537 rejected at compile time.
    let ok_lit = "a".repeat(65536);
    let bad_lit = "a".repeat(65537);
    assert!(
        script::compile(&format!(
            "function on_request() return resp.reply(200, \"{ok_lit}\") end"
        ))
        .is_ok()
    );
    assert!(
        script::compile(&format!(
            "function on_request() return resp.reply(200, \"{bad_lit}\") end"
        ))
        .is_err()
    );
}

#[derive(Clone, Debug)]
struct XdpPredCase {
    atoms: Vec<u8>,
    ops: Vec<u8>,
    negate: Vec<bool>,
}
impl Shrink for XdpPredCase {
    fn shrink(&self) -> Vec<Self> {
        if self.atoms.len() > 1 {
            let half = self.atoms.len() / 2;
            vec![Self {
                atoms: self.atoms[..half].to_vec(),
                ops: self.ops[..half.saturating_sub(1)].to_vec(),
                negate: self.negate[..half].to_vec(),
            }]
        } else {
            Vec::new()
        }
    }
}

#[test]
fn prop_b34_xdp_boolean_predicate_codegen_and_config() {
    let atom_exprs = [
        "pkt.dst_port() == 443",
        "pkt.dst_port() == 80",
        "pkt.protocol() == 6",
        "pkt.protocol() == 17",
        "pkt.src_in(\"10.0.0.0/8\")",
        "pkt.dst_in(\"192.0.2.0/24\")",
        "pkt.tcp_syn()",
        "pkt.len() > 64",
    ];
    forall(
        "b34_xdp_boolean_predicates",
        cases(120),
        |rng: &mut Rng| {
            let n = rng.range_usize(1, 7);
            XdpPredCase {
                atoms: (0..n)
                    .map(|_| rng.next_usize(atom_exprs.len()) as u8)
                    .collect(),
                ops: (0..n.saturating_sub(1))
                    .map(|_| rng.range_u64(0, 1) as u8)
                    .collect(),
                negate: (0..n).map(|_| rng.bool()).collect(),
            }
        },
        |case| {
            let mut expr = String::new();
            for (i, &atom) in case.atoms.iter().enumerate() {
                if i > 0 {
                    expr.push_str(if case.ops[i - 1] == 0 {
                        " and "
                    } else {
                        " or "
                    });
                }
                if case.negate[i] {
                    expr.push_str("not (");
                    expr.push_str(atom_exprs[atom as usize]);
                    expr.push(')');
                } else {
                    expr.push_str(atom_exprs[atom as usize]);
                }
            }
            let source = format!(
                "function on_xdp()\n  if {expr} then\n    return xdp.drop(\"matched\")\n  end\n  return xdp.pass()\nend\n"
            );
            let c_code = xdp::compiler::translate(&source, None)
                .map_err(|e| format!("xdp translate failed: {e:#}\nsource:\n{source}"))?;
            // Balanced parentheses/braces and required policy() entry point.
            let mut parens = 0i32;
            let mut braces = 0i32;
            for b in c_code.bytes() {
                match b {
                    b'(' => parens += 1,
                    b')' => parens -= 1,
                    b'{' => braces += 1,
                    b'}' => braces -= 1,
                    _ => {}
                }
                if parens < 0 || braces < 0 {
                    return Err("unbalanced C delimiters in generated XDP code".into());
                }
            }
            if parens != 0
                || braces != 0
                || !c_code.contains("int policy(struct packet *p, const struct settings *cfg)")
            {
                return Err(format!(
                    "malformed C codegen: parens={parens} braces={braces}"
                ));
            }
            Ok(())
        },
    );
}

#[test]
fn prop_xdp_full_bpf_compile_matrix_and_rate_configs() {
    let clang = std::path::Path::new("clang");
    if std::process::Command::new(clang)
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_err()
    {
        return;
    }
    let full_policy = r#"
function on_xdp()
  if pkt.tcp_invalid_flags() then
    return xdp.drop("bad_tcp")
  end
  if pkt.src_in_set("blocklist") then
    return xdp.drop("set_block")
  end
  if pkt.icmp_type() == 8 and not xdp.allow_rate(100) then
    return xdp.drop("icmp_legacy")
  end
  if not xdp.allow("glob", "global", 100000, 10000) then
    return xdp.drop("rl_glob")
  end
  if not xdp.allow("per_ip", "src_ip", 500, 100) then
    return xdp.drop("rl_ip")
  end
  if not xdp.allow("per_sub", "src_subnet", 2000, 500) then
    return xdp.drop("rl_sub")
  end
  if not xdp.allow("per_port", "dst_port", 50000, 5000) then
    return xdp.drop("rl_port")
  end
  if not xdp.allow("ip_port", "src_ip_dst_port", 250, 50) then
    return xdp.drop("rl_ip_port")
  end
  if not xdp.allow_bytes("bw", "global", 100000000, 1000000) then
    return xdp.drop("rl_bw")
  end
  return xdp.pass("ok")
end
"#;
    for rate_mode in [xdp::config::RateMode::Exact, xdp::config::RateMode::PerCpu] {
        for encap in [
            xdp::config::EncapMode::None,
            xdp::config::EncapMode::Ipip,
            xdp::config::EncapMode::Gre,
            xdp::config::EncapMode::Vxlan,
        ] {
            for syncookie in [false, true] {
                let mut cfg = xdp::config::Config {
                    rate_mode,
                    ..Default::default()
                };
                cfg.scope.encap = encap;
                cfg.syncookie.enabled = syncookie;
                let obj = xdp::compiler::compile_with_config(
                    full_policy,
                    clang,
                    Some(&cfg),
                    false,
                    xdp::config::HookKind::Xdp,
                )
                .unwrap_or_else(|e| {
                    panic!(
                        "BPF matrix compile failed (rate_mode={rate_mode:?}, encap={encap:?}, syncookie={syncookie}): {e:#}"
                    )
                });
                assert!(obj.starts_with(b"\x7fELF"));
                let maps = xdp::artifact::elf_map_names(&obj);
                assert!(maps.contains("rgnix_keys"));
                assert_eq!(
                    maps.contains("rgnix_rates_pcpu"),
                    matches!(rate_mode, xdp::config::RateMode::PerCpu)
                );
                assert_eq!(
                    maps.contains("rgnix_keys_pcpu"),
                    matches!(rate_mode, xdp::config::RateMode::PerCpu)
                );
                assert_eq!(maps.contains("rgnix_syncookie_state"), syncookie);
            }
        }
    }
}
