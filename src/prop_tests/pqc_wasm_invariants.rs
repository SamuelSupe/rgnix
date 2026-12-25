//! Property tests encoding every bug discovered in the PQC / Wasm v2 / RCU / HTTP rewrite
//! audit AND formalizing implicit cross-cutting invariants with shrunk counterexamples.

use super::{Shrink, cases, forall};
use crate::{
    ingress::{self, preview_build_for_test},
    model::{Action, Listener, RuntimeSnapshot},
    runtime::Shared,
    script::{
        self, Compiler, Decision, HeaderOp, RequestData, RequestHeaders, effective_cookie_find,
        effective_header_count, effective_header_nth, effective_header_values,
        effective_resp_header_count, effective_resp_header_last, effective_resp_header_nth,
        effective_resp_header_values, rcu::RcuDomain,
    },
    tls_policy::{
        CryptoCapabilities, KxGroup, PqcMode, TlsPolicy, is_pqc_group_label,
        normalize_kx_group_label,
    },
};
use http::HeaderMap;
use http_body_util::BodyExt;
use k8s_openapi::api::{
    core::v1::{Service, ServicePort, ServiceSpec},
    networking::v1::{
        HTTPIngressPath, HTTPIngressRuleValue, Ingress, IngressBackend, IngressClass,
        IngressClassSpec, IngressRule, IngressServiceBackend, IngressSpec, ServiceBackendPort,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use wasm_encoder::{
    CodeSection, ConstExpr, CustomSection, DataCountSection, DataSection, ElementSection, Elements,
    EntityType, ExportKind, ExportSection, Function, FunctionSection, GlobalSection, GlobalType,
    ImportSection, Instruction as I, MemArg, MemorySection, MemoryType, Module as WasmModule,
    RefType, StartSection, TableSection, TableType, TypeSection, ValType,
};

fn prop_check(ok: bool, msg: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(msg.to_owned()) }
}

// ---------------------------------------------------------------------------
// Bug 1: Ingress TLS PQC policy propagation & fail-closed conflict detection
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct TwoIngressPolicies {
    a_pqc: Option<String>,
    a_groups: Option<String>,
    b_pqc: Option<String>,
    b_groups: Option<String>,
}

impl Shrink for TwoIngressPolicies {}

fn make_ingress(
    name: &str,
    uid: &str,
    host: &str,
    pqc: Option<&str>,
    groups: Option<&str>,
) -> Arc<Ingress> {
    let mut annotations = BTreeMap::new();
    if let Some(v) = pqc {
        annotations.insert("rgnix.io/ssl-pqc".to_owned(), v.to_owned());
    }
    if let Some(v) = groups {
        annotations.insert("rgnix.io/ssl-groups".to_owned(), v.to_owned());
    }
    Arc::new(Ingress {
        metadata: k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta {
            name: Some(name.into()),
            namespace: Some("app".into()),
            uid: Some(uid.into()),
            annotations: (!annotations.is_empty()).then_some(annotations),
            ..Default::default()
        },
        spec: Some(IngressSpec {
            ingress_class_name: Some("rgnix".into()),
            rules: Some(vec![IngressRule {
                host: Some(host.into()),
                http: Some(HTTPIngressRuleValue {
                    paths: vec![HTTPIngressPath {
                        path: Some("/".into()),
                        path_type: "Prefix".into(),
                        backend: IngressBackend {
                            service: Some(IngressServiceBackend {
                                name: "api".into(),
                                port: Some(ServiceBackendPort {
                                    number: Some(8080),
                                    ..Default::default()
                                }),
                            }),
                            ..Default::default()
                        },
                    }],
                }),
            }]),
            ..Default::default()
        }),
        ..Default::default()
    })
}

#[test]
fn prop_bug1_ingress_tls_policy_propagation_and_conflict_fail_closed() {
    let valid_policies = [
        (Some("preferred"), None),
        (Some("required"), None),
        (Some("disabled"), None),
        (Some("required"), Some("X25519MLKEM768:SecP256r1MLKEM768")),
        (Some("disabled"), Some("X25519:secp256r1")),
        (Some("preferred"), Some("X25519MLKEM768:X25519")),
        (None, None),
    ];
    let shared = Shared::for_test(RuntimeSnapshot::empty(vec![
        Listener {
            address: "127.0.0.1:8080".parse().unwrap(),
            tls: false,
            http2: true,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: TlsPolicy::default(),
        },
        Listener {
            address: "127.0.0.1:8443".parse().unwrap(),
            tls: true,
            http2: true,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: TlsPolicy::default(),
        },
    ]));
    let opts = ingress::Options {
        class: "rgnix".into(),
        namespaces: vec!["app".into()],
        publish_namespace: "edge".into(),
        publish_service: "edge".into(),
        identity: "pod-0".into(),
        identity_policy: Default::default(),
        cache_zone: None,
        upload_temp_dir: None,
    };
    let class = Arc::new(IngressClass {
        metadata: k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta {
            name: Some("rgnix".into()),
            ..Default::default()
        },
        spec: Some(IngressClassSpec {
            controller: Some(ingress::CONTROLLER.into()),
            ..Default::default()
        }),
    });
    let svc = Arc::new(Service {
        metadata: k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta {
            name: Some("api".into()),
            namespace: Some("app".into()),
            uid: Some("svc-1".into()),
            ..Default::default()
        },
        spec: Some(ServiceSpec {
            ports: Some(vec![ServicePort {
                port: 8080,
                ..Default::default()
            }]),
            ..Default::default()
        }),
        ..Default::default()
    });

    let with_groups = |groups| ingress::Resources {
        ingresses: vec![make_ingress(
            "a-ing",
            "uid-a",
            "a.example.com",
            None,
            groups,
        )],
        classes: vec![class.clone()],
        services: vec![svc.clone()],
        slices: vec![],
        secrets: vec![],
        maps: vec![],
    };
    let (configured, _) =
        preview_build_for_test(&shared, &opts, with_groups(Some("X25519"))).unwrap();
    assert!(configured.listeners[1].tls_policy.groups.is_some());
    shared.snapshot.store(Arc::new(configured));
    let (restored, _) = preview_build_for_test(&shared, &opts, with_groups(None)).unwrap();
    assert_eq!(restored.listeners[1].tls_policy, TlsPolicy::default());
    shared.snapshot.store(Arc::new(restored));

    forall(
        "bug1_ingress_tls_policy",
        cases(64),
        |rng| {
            let (a_pqc, a_groups) = *rng.pick(&valid_policies);
            let (b_pqc, b_groups) = *rng.pick(&valid_policies);
            TwoIngressPolicies {
                a_pqc: a_pqc.map(str::to_owned),
                a_groups: a_groups.map(str::to_owned),
                b_pqc: b_pqc.map(str::to_owned),
                b_groups: b_groups.map(str::to_owned),
            }
        },
        |inp| {
            let ing_a = make_ingress(
                "a-ing",
                "uid-a",
                "a.example.com",
                inp.a_pqc.as_deref(),
                inp.a_groups.as_deref(),
            );
            let ing_b = make_ingress(
                "b-ing",
                "uid-b",
                "b.example.com",
                inp.b_pqc.as_deref(),
                inp.b_groups.as_deref(),
            );
            let res = ingress::Resources {
                ingresses: vec![ing_a, ing_b],
                classes: vec![class.clone()],
                services: vec![svc.clone()],
                slices: vec![],
                secrets: vec![],
                maps: vec![],
            };
            let (snap, diags) = preview_build_for_test(&shared, &opts, res)
                .map_err(|e| format!("ingress build error: {e}"))?;
            let parse_expected = |p: Option<&str>, g: Option<&str>| -> Option<TlsPolicy> {
                if p.is_none() && g.is_none() {
                    return None;
                }
                Some(TlsPolicy {
                    pqc: p.map(|s| PqcMode::parse(s).unwrap()).unwrap_or_default(),
                    groups: g.and_then(|s| TlsPolicy::parse_groups_list(s).unwrap()),
                })
            };
            let pol_a = parse_expected(inp.a_pqc.as_deref(), inp.a_groups.as_deref());
            let pol_b = parse_expected(inp.b_pqc.as_deref(), inp.b_groups.as_deref());
            let expected_listener_pol = pol_a.clone().or(pol_b.clone()).unwrap_or_default();

            prop_check(
                snap.listeners[0].tls_policy == TlsPolicy::default(),
                "plaintext listener TLS policy unexpectedly changed",
            )?;
            prop_check(
                snap.listeners[1].tls_policy == expected_listener_pol,
                "HTTPS listener did not inherit winning Ingress TLS policy",
            )?;
            if let (Some(pa), Some(pb)) = (pol_a, pol_b)
                && pa != pb
            {
                let has_conflict = diags.iter().any(|(r, _)| *r == "TLSPolicyConflict");
                let b_disabled = snap
                    .hosts
                    .iter()
                    .find(|vh| vh.names.contains(&"b.example.com".to_owned()))
                    .is_none_or(|vh| {
                        vh.routes
                            .iter()
                            .all(|r| matches!(r.action, Action::Unavailable))
                    });
                prop_check(
                    has_conflict && b_disabled,
                    "conflicting Ingress TLS policy did not fail closed",
                )?;
            }
            Ok(())
        },
    );
}

// ---------------------------------------------------------------------------
// Bug 2a: Wasm unexported linear memory MUST NEVER pool across requests
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct SecretWriteInput {
    secret: u32,
}
impl Shrink for SecretWriteInput {
    fn shrink(&self) -> Vec<Self> {
        self.secret
            .min(255)
            .checked_sub(1)
            .map(|s| vec![Self { secret: s }])
            .unwrap_or_default()
    }
}

#[test]
fn prop_bug2a_wasm_unexported_memory_never_pools_across_requests() {
    let compiler = Compiler::for_runtime(2).unwrap();
    forall(
        "bug2a_unexported_memory_isolation",
        cases(48),
        |rng| SecretWriteInput {
            secret: (rng.next_u64() % 250 + 5) as u32,
        },
        |inp| {
            let mut m = WasmModule::new();
            let mut types = TypeSection::new();
            types.ty().function([], [ValType::I32]);
            m.section(&types);
            let mut funcs = FunctionSection::new();
            funcs.function(0);
            m.section(&funcs);
            let mut mem = MemorySection::new();
            mem.memory(MemoryType {
                minimum: 1,
                maximum: Some(1),
                memory64: false,
                shared: false,
                page_size_log2: None,
            });
            m.section(&mem);
            let mut exports = ExportSection::new();
            exports.export("on_request", ExportKind::Func, 0);
            m.section(&exports);
            let mut code = CodeSection::new();
            let mut f = Function::new([]);
            let addr = MemArg {
                offset: 0,
                align: 0,
                memory_index: 0,
            };
            f.instruction(&I::I32Const(0))
                .instruction(&I::I32Load8U(addr))
                .instruction(&I::I32Const(0))
                .instruction(&I::I32Ne)
                .instruction(&I::If(wasm_encoder::BlockType::Empty))
                .instruction(&I::Unreachable)
                .instruction(&I::End)
                .instruction(&I::I32Const(0))
                .instruction(&I::I32Const(inp.secret as i32))
                .instruction(&I::I32Store8(addr))
                .instruction(&I::I32Const(0))
                .instruction(&I::End);
            code.function(&f);
            m.section(&code);
            m.section(&CustomSection {
                name: "rgnix.abi".into(),
                data: b"2".as_slice().into(),
            });

            let script = compiler.from_bytes(&m.finish(), true).unwrap();
            prop_check(
                !script.has_reuse_template(),
                "module with unexported linear memory unexpectedly built ReuseTemplate",
            )?;
            let req = Arc::new(RequestData::default());
            for _ in 0..4 {
                let out = script
                    .eval_request_fast(req.clone(), None)
                    .map_err(|e| format!("leaked unexported memory across requests: {e}"))?;
                prop_check(
                    matches!(out.decision, Decision::Pass),
                    "expected Decision::Pass",
                )?;
            }
            Ok(())
        },
    );
}

// ---------------------------------------------------------------------------
// Bug 2b: Passive data/elem drops and StartSection MUST disable ReuseTemplate
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct PassiveCase {
    variant: u8,
}
impl Shrink for PassiveCase {}

#[test]
fn prop_bug2b_wasm_passive_drop_and_start_never_corrupt_reuse() {
    let compiler = Compiler::for_runtime(2).unwrap();
    forall(
        "bug2b_passive_segment_and_start_safety",
        cases(36),
        |rng| PassiveCase {
            variant: (rng.next_u64() % 3) as u8,
        },
        |inp| {
            let mut m = WasmModule::new();
            let mut types = TypeSection::new();
            types.ty().function([], []);
            types.ty().function([], [ValType::I32]);
            m.section(&types);

            let mut funcs = FunctionSection::new();
            funcs.function(1);
            if inp.variant == 2 {
                funcs.function(0);
            }
            m.section(&funcs);

            let mut tables = TableSection::new();
            tables.table(TableType {
                element_type: RefType::FUNCREF,
                table64: false,
                minimum: 2,
                maximum: Some(4),
                shared: false,
            });
            m.section(&tables);

            let mut mem = MemorySection::new();
            mem.memory(MemoryType {
                minimum: 1,
                maximum: Some(1),
                memory64: false,
                shared: false,
                page_size_log2: None,
            });
            m.section(&mem);

            let mut globals = GlobalSection::new();
            globals.global(
                GlobalType {
                    val_type: ValType::I32,
                    mutable: true,
                    shared: false,
                },
                &ConstExpr::i32_const(0),
            );
            m.section(&globals);

            let mut exps = ExportSection::new();
            exps.export("memory", ExportKind::Memory, 0);
            exps.export("on_request", ExportKind::Func, 0);
            m.section(&exps);

            if inp.variant == 2 {
                m.section(&StartSection { function_index: 1 });
            }
            if inp.variant == 1 {
                let mut elems = ElementSection::new();
                elems.passive(Elements::Functions([0].as_slice().into()));
                m.section(&elems);
            }
            if inp.variant == 0 {
                m.section(&DataCountSection { count: 1 });
            }

            let mut code = CodeSection::new();
            let mut f = Function::new([]);
            match inp.variant {
                0 => {
                    f.instruction(&I::I32Const(0))
                        .instruction(&I::I32Const(0))
                        .instruction(&I::I32Const(4))
                        .instruction(&I::MemoryInit {
                            data_index: 0,
                            mem: 0,
                        })
                        .instruction(&I::DataDrop(0));
                }
                1 => {
                    f.instruction(&I::I32Const(0))
                        .instruction(&I::I32Const(0))
                        .instruction(&I::I32Const(1))
                        .instruction(&I::TableInit {
                            elem_index: 0,
                            table: 0,
                        })
                        .instruction(&I::ElemDrop(0));
                }
                _ => {
                    f.instruction(&I::GlobalGet(0))
                        .instruction(&I::I32Const(42))
                        .instruction(&I::I32Ne)
                        .instruction(&I::If(wasm_encoder::BlockType::Empty))
                        .instruction(&I::Unreachable)
                        .instruction(&I::End);
                }
            }
            f.instruction(&I::I32Const(0)).instruction(&I::End);
            code.function(&f);
            if inp.variant == 2 {
                let mut fs = Function::new([]);
                fs.instruction(&I::I32Const(42))
                    .instruction(&I::GlobalSet(0))
                    .instruction(&I::End);
                code.function(&fs);
            }
            m.section(&code);

            if inp.variant == 0 {
                let mut ds = DataSection::new();
                ds.passive(b"abcd".iter().copied());
                m.section(&ds);
            }
            m.section(&CustomSection {
                name: "rgnix.abi".into(),
                data: b"2".as_slice().into(),
            });

            let wasm_bytes = m.finish();
            let insp = script::budget::validate(&wasm_bytes, script::PluginAbi::V2)
                .map_err(|e| format!("budget inspect failed: {e}"))?;
            prop_check(
                insp.has_table_mutation,
                "passive drop / start section failed to mark non-reusable",
            )?;
            let script = compiler.from_bytes(&wasm_bytes, true).unwrap();
            prop_check(
                !script.has_reuse_template(),
                "non-reusable module unexpectedly pooled",
            )?;
            let req = Arc::new(RequestData::default());
            for _ in 0..4 {
                let out = script
                    .eval_request_fast(req.clone(), None)
                    .map_err(|e| format!("repeated execution trapped: {e}"))?;
                prop_check(matches!(out.decision, Decision::Pass), "expected pass")?;
            }
            Ok(())
        },
    );
}

// ---------------------------------------------------------------------------
// Bug 3: Rewrite path normalization across RGL & Wasm v2
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct RewritePathInput {
    path: String,
    expect_valid: bool,
    expected_norm: String,
}
impl Shrink for RewritePathInput {}

#[test]
fn prop_bug3_rewrite_path_normalization_blocks_traversal_rgl_and_v2() {
    let bad_paths = [
        "/../etc/passwd",
        "/public/../../etc/passwd",
        "/public/a/../../..",
        "/a\\b",
        "/a\0b",
        "/a?q=1",
        "/a#frag",
        "relative/path",
    ];
    let good_paths = [
        ("/v2/orders", "/v2/orders"),
        ("/a/b/../c", "/a/c"),
        ("/a//b/./c", "/a/b/c"),
        ("/a%b", "/a%b"),
    ];
    let compiler = Compiler::for_runtime(2).unwrap();

    let build_v2_setter = |path_bytes: &[u8]| -> Vec<u8> {
        let mut m = WasmModule::new();
        let mut types = TypeSection::new();
        types
            .ty()
            .function([ValType::I32, ValType::I32], [ValType::I32]);
        types.ty().function([], [ValType::I32]);
        m.section(&types);
        let mut imps = ImportSection::new();
        imps.import("rgnix_v2", "req_set_path", EntityType::Function(0));
        m.section(&imps);
        let mut funcs = FunctionSection::new();
        funcs.function(1);
        m.section(&funcs);
        let mut mem = MemorySection::new();
        mem.memory(MemoryType {
            minimum: 1,
            maximum: Some(1),
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        m.section(&mem);
        let mut exps = ExportSection::new();
        exps.export("memory", ExportKind::Memory, 0);
        exps.export("on_request", ExportKind::Func, 1);
        m.section(&exps);
        let mut code = CodeSection::new();
        let mut f = Function::new([]);
        f.instruction(&I::I32Const(0))
            .instruction(&I::I32Const(path_bytes.len() as i32))
            .instruction(&I::Call(0))
            .instruction(&I::Drop)
            .instruction(&I::I32Const(0))
            .instruction(&I::End);
        code.function(&f);
        m.section(&code);
        let mut ds = DataSection::new();
        ds.active(0, &ConstExpr::i32_const(0), path_bytes.iter().copied());
        m.section(&ds);
        m.section(&CustomSection {
            name: "rgnix.abi".into(),
            data: b"2".as_slice().into(),
        });
        m.finish()
    };

    forall(
        "bug3_rewrite_path_normalization",
        cases(48),
        |rng| {
            if rng.bool() {
                let p = *rng.pick(&bad_paths);
                RewritePathInput {
                    path: p.into(),
                    expect_valid: false,
                    expected_norm: String::new(),
                }
            } else {
                let (raw, norm) = *rng.pick(&good_paths);
                RewritePathInput {
                    path: raw.into(),
                    expect_valid: true,
                    expected_norm: norm.into(),
                }
            }
        },
        |inp| {
            let v2_wasm = build_v2_setter(inp.path.as_bytes());
            let v2_script = compiler.from_bytes(&v2_wasm, true).unwrap();
            let rgl_src = format!(
                "function on_request() req.set_path(\"{}\") return route.pass() end",
                inp.path.replace('\\', "\\\\").replace('"', "\\\"")
            );
            let rgl_res = compiler
                .from_bytes(rgl_src.as_bytes(), false)
                .and_then(|s| s.eval_request_fast(Arc::new(RequestData::default()), None));
            let res_v2 = v2_script.eval_request_fast(Arc::new(RequestData::default()), None);
            if inp.expect_valid {
                prop_check(
                    res_v2
                        .as_ref()
                        .is_ok_and(|o| o.edits.path.as_deref() == Some(&inp.expected_norm))
                        && rgl_res
                            .as_ref()
                            .is_ok_and(|o| o.edits.path.as_deref() == Some(&inp.expected_norm)),
                    "valid rewritten path did not canonicalize consistently",
                )
            } else {
                prop_check(
                    res_v2.is_err() && rgl_res.is_err(),
                    "unsafe path rewrite was NOT rejected",
                )
            }
        },
    );
}

// ---------------------------------------------------------------------------
// Bug 4: RCU concurrent advance_and_retire monotonic queue invariant
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ConcurrentRcuInput {
    threads: usize,
    per_thread: usize,
}
impl Shrink for ConcurrentRcuInput {}

#[test]
fn prop_bug4_rcu_concurrent_retire_monotonic_and_complete_reclaim() {
    forall(
        "bug4_rcu_concurrent_reclaim",
        cases(24),
        |rng| ConcurrentRcuInput {
            threads: rng.range_usize(2, 6),
            per_thread: rng.range_usize(15, 45),
        },
        |inp| {
            let domain = Arc::new(RcuDomain::new());
            let dropped = Arc::new(AtomicUsize::new(0));
            struct Dropper(Arc<AtomicUsize>);
            impl Drop for Dropper {
                fn drop(&mut self) {
                    self.0.fetch_add(1, Ordering::Relaxed);
                }
            }
            let held_worker = domain.register_worker();
            let total = inp.threads * inp.per_thread;
            std::thread::scope(|s| {
                for _ in 0..inp.threads {
                    let d = domain.clone();
                    let cnt = dropped.clone();
                    s.spawn(move || {
                        for i in 0..inp.per_thread {
                            d.advance_and_retire(Dropper(cnt.clone()));
                            if i % 5 == 0 {
                                std::thread::yield_now();
                            }
                        }
                    });
                }
            });
            prop_check(
                dropped.load(Ordering::Relaxed) == 0 && domain.retired_len() == total,
                "retired items reclaimed prematurely before active worker quiescent tick",
            )?;
            held_worker.quiescent();
            prop_check(
                dropped.load(Ordering::Relaxed) == total && domain.retired_len() == 0,
                "concurrent retired queue failed to drain completely after quiescent tick",
            )
        },
    );
}

// ---------------------------------------------------------------------------
// Bug 5 / Equivalence: Zero-allocation header & cookie overlay vs Vec oracle
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct OverlayCase {
    base: Vec<(String, String)>,
    ops: Vec<(u8, String, String)>,
    query_header: String,
    query_cookie: String,
}
impl Shrink for OverlayCase {
    fn shrink(&self) -> Vec<Self> {
        self.ops
            .shrink()
            .into_iter()
            .map(|ops| {
                let mut c = self.clone();
                c.ops = ops;
                c
            })
            .collect()
    }
}

#[test]
fn prop_zero_alloc_header_overlay_matches_reference_oracle() {
    let hnames = ["x-a", "X-A", "cookie", "Cookie", "x-b"];
    let cnames = ["sid", "env", "missing"];
    forall(
        "zero_alloc_overlay_oracle",
        cases(256),
        |rng| {
            let base_len = rng.range_usize(0, 6);
            let base = (0..base_len)
                .map(|_| {
                    let k = (*rng.pick(&hnames)).to_ascii_lowercase();
                    let v = if k == "cookie" {
                        format!(
                            "{}={}; {}={}",
                            rng.pick(&cnames),
                            rng.ascii_string(b"abcdef0123", 1, 6),
                            rng.pick(&cnames),
                            rng.ascii_string(b"abcdef0123", 1, 6),
                        )
                    } else {
                        rng.ascii_string(b"abcdef0123", 1, 10)
                    };
                    (k, v)
                })
                .collect();
            let op_len = rng.range_usize(0, 8);
            let ops = (0..op_len)
                .map(|_| {
                    let kind = (rng.next_u64() % 3) as u8;
                    let k = (*rng.pick(&hnames)).to_owned();
                    let v = if k.eq_ignore_ascii_case("cookie") {
                        format!(
                            "{}={}",
                            rng.pick(&cnames),
                            rng.ascii_string(b"xyz789", 1, 6)
                        )
                    } else {
                        rng.ascii_string(b"xyz789", 1, 8)
                    };
                    (kind, k, v)
                })
                .collect();
            OverlayCase {
                base,
                ops,
                query_header: (*rng.pick(&hnames)).to_ascii_lowercase(),
                query_cookie: (*rng.pick(&cnames)).to_owned(),
            }
        },
        |inp| {
            let mut map = HeaderMap::new();
            for (k, v) in &inp.base {
                map.append(
                    http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                    http::HeaderValue::from_str(v).unwrap(),
                );
            }
            let req_headers = RequestHeaders::from_http(&map);
            let ops: Vec<HeaderOp> = inp
                .ops
                .iter()
                .map(|(k, name, val)| match k {
                    0 => HeaderOp::Set(name.clone(), val.clone()),
                    1 => HeaderOp::Append(name.clone(), val.clone()),
                    _ => HeaderOp::Remove(name.clone()),
                })
                .collect();

            let ref_vals = effective_header_values(&req_headers, &ops, &inp.query_header);
            prop_check(
                effective_header_count(&req_headers, &ops, &inp.query_header) == ref_vals.len(),
                "effective_header_count mismatch",
            )?;
            for i in 0..=ref_vals.len() + 1 {
                prop_check(
                    effective_header_nth(&req_headers, &ops, &inp.query_header, i)
                        == ref_vals.get(i).map(String::as_str),
                    "effective_header_nth mismatch",
                )?;
            }

            let ref_cookies = effective_header_values(&req_headers, &ops, "cookie");
            let ref_cookie = ref_cookies.iter().find_map(|hdr| {
                hdr.split(';')
                    .filter_map(|p| p.trim().split_once('='))
                    .find(|(k, _)| *k == inp.query_cookie)
                    .map(|(_, v)| v)
            });
            prop_check(
                effective_cookie_find(&req_headers, &ops, &inp.query_cookie) == ref_cookie,
                "effective_cookie_find mismatch",
            )?;

            let legacy = script::v2::make_legacy_response_map(&map);
            let ref_resp =
                effective_resp_header_values(Some(&map), &legacy, &ops, &inp.query_header);
            prop_check(
                effective_resp_header_count(Some(&map), &legacy, &ops, &inp.query_header)
                    == ref_resp.len(),
                "effective_resp_header_count mismatch",
            )?;
            prop_check(
                effective_resp_header_last(Some(&map), &legacy, &ops, &inp.query_header)
                    == ref_resp.last().map(String::as_str),
                "effective_resp_header_last mismatch",
            )?;
            for i in 0..=ref_resp.len() + 1 {
                prop_check(
                    effective_resp_header_nth(Some(&map), &legacy, &ops, &inp.query_header, i)
                        == ref_resp.get(i).map(String::as_str),
                    "effective_resp_header_nth mismatch",
                )?;
            }
            Ok(())
        },
    );
}

// ---------------------------------------------------------------------------
// Implicit Invariants Formalization & Counterexample Checks
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct PolicyProbe {
    pqc: PqcMode,
    groups: Option<Vec<KxGroup>>,
    for_h3: bool,
    old_openssl: bool,
}
impl Shrink for PolicyProbe {}

#[test]
fn prop_invariant_tls_pqc_no_downgrade_and_bounded_cardinality() {
    let all_groups = [
        KxGroup::X25519MLKEM768,
        KxGroup::SecP256r1MLKEM768,
        KxGroup::SecP384r1MLKEM1024,
        KxGroup::MLKEM768,
        KxGroup::MLKEM1024,
        KxGroup::X25519,
        KxGroup::SecP256r1,
        KxGroup::SecP384r1,
    ];
    let old_caps = CryptoCapabilities {
        openssl_version: "OpenSSL 3.0.15".into(),
        openssl_x25519_mlkem768: false,
        openssl_secp256r1_mlkem768: false,
        openssl_secp384r1_mlkem1024: false,
        openssl_mlkem768: false,
        openssl_mlkem1024: false,
        openssl_multi_key_share: false,
        rustls_provider: "aws-lc-rs",
        rustls_x25519_mlkem768: true,
        rustls_secp256r1_mlkem768: true,
    };

    forall(
        "invariant_tls_pqc_no_downgrade",
        cases(256),
        |rng| {
            let pqc = *rng.pick(&[PqcMode::Preferred, PqcMode::Required, PqcMode::Disabled]);
            let groups = if rng.bool() {
                let n = rng.range_usize(1, 4);
                Some((0..n).map(|_| *rng.pick(&all_groups)).collect())
            } else {
                None
            };
            PolicyProbe {
                pqc,
                groups,
                for_h3: rng.bool(),
                old_openssl: rng.bool(),
            }
        },
        |inp| {
            let policy = TlsPolicy {
                pqc: inp.pqc,
                groups: inp.groups.clone(),
            };
            let eff = policy.effective_groups();
            let valid = policy.validate(inp.for_h3);

            if valid.is_ok() {
                match policy.pqc {
                    PqcMode::Required => {
                        prop_check(
                            eff.iter().all(|g| g.is_pqc()) && policy.requires_tls13(),
                            "Required mode allowed non-PQC group or TLS < 1.3",
                        )?;
                    }
                    PqcMode::Disabled => {
                        prop_check(
                            eff.iter().all(|g| !g.is_pqc()),
                            "Disabled mode included PQC group",
                        )?;
                    }
                    PqcMode::Preferred => {}
                }
                if inp.for_h3 {
                    prop_check(
                        eff.iter().all(|g| g.rustls_group().is_some()),
                        "H3 allowed unsupported rustls group",
                    )?;
                }
            }

            if inp.old_openssl && eff.iter().all(|g| g.is_pqc()) {
                prop_check(
                    policy.openssl_groups(false, &old_caps).is_err(),
                    "old OpenSSL silently downgraded all-PQC policy",
                )?;
            }

            let mut labels = BTreeSet::new();
            for g in all_groups {
                let lbl = normalize_kx_group_label(g.canonical_name());
                labels.insert(lbl);
                prop_check(
                    is_pqc_group_label(lbl) == g.is_pqc(),
                    "PQC label classification disagreed with KxGroup::is_pqc",
                )?;
            }
            prop_check(
                labels.len() <= 9
                    && normalize_kx_group_label("arbitrary_attacker_string_999") == "other",
                "telemetry label cardinality exceeded bound",
            )
        },
    );
}

#[derive(Clone, Debug)]
struct ReuseEquivCase {
    steps: Vec<(u8, String)>,
}
impl Shrink for ReuseEquivCase {
    fn shrink(&self) -> Vec<Self> {
        self.steps
            .shrink()
            .into_iter()
            .map(|steps| Self { steps })
            .collect()
    }
}

#[test]
fn prop_invariant_wasm_reuse_equivalence_with_fresh_instance() {
    let compiler = Compiler::for_runtime(4).unwrap();
    let mut m = WasmModule::new();
    let mut types = TypeSection::new();
    types.ty().function(
        [
            ValType::I32,
            ValType::I32,
            ValType::I32,
            ValType::I32,
            ValType::I32,
        ],
        [ValType::I64],
    );
    types.ty().function(
        [ValType::I32, ValType::I32, ValType::I32, ValType::I32],
        [ValType::I32],
    );
    types.ty().function([], [ValType::I32]);
    m.section(&types);

    let mut imps = ImportSection::new();
    imps.import("rgnix_v2", "req_header_get", EntityType::Function(0));
    imps.import("rgnix_v2", "decide_proxy", EntityType::Function(1));
    imps.import("rgnix_v2", "decide_pass", EntityType::Function(2));
    m.section(&imps);

    let mut funcs = FunctionSection::new();
    funcs.function(2);
    m.section(&funcs);
    let mut mem = MemorySection::new();
    mem.memory(MemoryType {
        minimum: 1,
        maximum: Some(1),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    m.section(&mem);
    let mut globals = GlobalSection::new();
    globals.global(
        GlobalType {
            val_type: ValType::I32,
            mutable: true,
            shared: false,
        },
        &ConstExpr::i32_const(1),
    );
    m.section(&globals);
    let mut exps = ExportSection::new();
    exps.export("memory", ExportKind::Memory, 0);
    exps.export("on_request", ExportKind::Func, 3);
    m.section(&exps);

    let mut code = CodeSection::new();
    let mut f = Function::new([]);
    let addr = MemArg {
        offset: 0,
        align: 0,
        memory_index: 0,
    };
    f.instruction(&I::GlobalGet(0))
        .instruction(&I::I32Const(1))
        .instruction(&I::I32Ne)
        .instruction(&I::If(wasm_encoder::BlockType::Empty))
        .instruction(&I::Unreachable)
        .instruction(&I::End)
        .instruction(&I::I32Const(777))
        .instruction(&I::GlobalSet(0))
        .instruction(&I::I32Const(128))
        .instruction(&I::I32Load8U(addr))
        .instruction(&I::I32Const(0))
        .instruction(&I::I32Ne)
        .instruction(&I::If(wasm_encoder::BlockType::Empty))
        .instruction(&I::Unreachable)
        .instruction(&I::End)
        .instruction(&I::I32Const(128))
        .instruction(&I::I32Const(42))
        .instruction(&I::I32Store8(addr))
        .instruction(&I::I32Const(0))
        .instruction(&I::I32Const(7))
        .instruction(&I::I32Const(0))
        .instruction(&I::I32Const(256))
        .instruction(&I::I32Const(64))
        .instruction(&I::Call(0))
        .instruction(&I::I64Const(0))
        .instruction(&I::I64GtS)
        .instruction(&I::If(wasm_encoder::BlockType::Result(ValType::I32)))
        .instruction(&I::I32Const(256))
        .instruction(&I::I32Const(4))
        .instruction(&I::I32Const(0))
        .instruction(&I::I32Const(0))
        .instruction(&I::Call(1))
        .instruction(&I::Else)
        .instruction(&I::Call(2))
        .instruction(&I::End)
        .instruction(&I::End);
    code.function(&f);
    m.section(&code);
    let mut ds = DataSection::new();
    ds.active(0, &ConstExpr::i32_const(0), b"x-route".iter().copied());
    m.section(&ds);
    m.section(&CustomSection {
        name: "rgnix.abi".into(),
        data: b"2".as_slice().into(),
    });
    let script = compiler.from_bytes(&m.finish(), true).unwrap();
    assert!(script.has_reuse_template());

    forall(
        "invariant_wasm_reuse_equivalence",
        cases(64),
        |rng| {
            let len = rng.range_usize(2, 8);
            ReuseEquivCase {
                steps: (0..len)
                    .map(|_| {
                        let has_hdr = (rng.next_u64() % 2) as u8;
                        let val = rng.ascii_string(b"abcd0123", 4, 4);
                        (has_hdr, val)
                    })
                    .collect(),
            }
        },
        |inp| {
            for (has_hdr, val) in &inp.steps {
                let mut hm = HeaderMap::new();
                if *has_hdr == 1 {
                    hm.insert("x-route", http::HeaderValue::from_str(val).unwrap());
                }
                let req = Arc::new(RequestData {
                    headers: RequestHeaders::from_http(&hm),
                    ..Default::default()
                });
                let (_, fresh) = script
                    .request_with_config(req.clone(), None)
                    .map_err(|e| format!("fresh failed: {e}"))?;
                let fast = script
                    .eval_request_fast(req, None)
                    .map_err(|e| format!("fast failed: {e}"))?;
                prop_check(
                    format!("{:?}", fresh.decision) == format!("{:?}", fast.decision),
                    "eval_request_fast diverged from cold request_with_config",
                )?;
            }
            Ok(())
        },
    );
}

#[derive(Clone, Debug)]
struct EmptyBodyStatusCase {
    status: u16,
    body_len: usize,
    extra_cl: bool,
}
impl Shrink for EmptyBodyStatusCase {}

#[test]
fn prop_invariant_rfc9110_204_304_reply_structured_empty_body() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    forall(
        "invariant_rfc9110_204_304",
        cases(64),
        |rng| EmptyBodyStatusCase {
            status: if rng.bool() { 204 } else { 304 },
            body_len: rng.range_usize(1, 512),
            extra_cl: rng.bool(),
        },
        |inp| {
            let mut headers = vec![("x-test".to_owned(), "ok".to_owned(), false)];
            if inp.extra_cl {
                headers.push(("x-extra".to_owned(), "val".to_owned(), true));
            }
            let resp = crate::proxy::hyper::responses::test_reply_structured(
                inp.status,
                headers,
                vec![b'x'; inp.body_len],
            );
            let no_cl = !resp.headers().contains_key(http::header::CONTENT_LENGTH);
            let empty = rt
                .block_on(resp.into_body().collect())
                .map(|c| c.to_bytes().is_empty())
                .unwrap_or(false);
            prop_check(
                no_cl && empty,
                "204/304 reply emitted non-empty body or Content-Length",
            )
        },
    );
}
