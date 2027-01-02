//! Property tests encoding every bug discovered in the PQC / Wasm v2 / RCU / HTTP rewrite
//! audit AND formalizing implicit cross-cutting invariants with shrunk counterexamples.

use super::{Shrink, cases, forall};
use crate::script::v2::V2TestModule;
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
use wasm_encoder::{Instruction as I, MemArg, RefType, ValType};

fn prop_check(ok: bool, msg: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(msg.to_owned()) }
}

const MEM0: MemArg = MemArg {
    offset: 0,
    align: 0,
    memory_index: 0,
};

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
        secret_label_selector: None,
        allowed_secret_names: vec![],
        controller_name: None,
        field_manager: None,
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
                    ..Default::default()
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
            let wasm = V2TestModule {
                export_memory: false,
                mem_max: Some(1),
                body: vec![
                    I::I32Const(0),
                    I::I32Load8U(MEM0),
                    I::I32Const(0),
                    I::I32Ne,
                    I::If(wasm_encoder::BlockType::Empty),
                    I::Unreachable,
                    I::End,
                    I::I32Const(0),
                    I::I32Const(inp.secret as i32),
                    I::I32Store8(MEM0),
                    I::I32Const(0),
                ],
                ..Default::default()
            }
            .build();

            let script = compiler.from_bytes(&wasm, true).unwrap();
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
            let body = match inp.variant {
                0 => vec![
                    I::I32Const(0),
                    I::I32Const(0),
                    I::I32Const(4),
                    I::MemoryInit {
                        data_index: 0,
                        mem: 0,
                    },
                    I::DataDrop(0),
                    I::I32Const(0),
                ],
                1 => vec![
                    I::I32Const(0),
                    I::I32Const(0),
                    I::I32Const(1),
                    I::TableInit {
                        elem_index: 0,
                        table: 0,
                    },
                    I::ElemDrop(0),
                    I::I32Const(0),
                ],
                _ => vec![
                    I::GlobalGet(0),
                    I::I32Const(42),
                    I::I32Ne,
                    I::If(wasm_encoder::BlockType::Empty),
                    I::Unreachable,
                    I::End,
                    I::I32Const(0),
                ],
            };
            let wasm_bytes = V2TestModule {
                mem_max: Some(1),
                tables: vec![(2, Some(4), RefType::FUNCREF)],
                global_i32: Some(0),
                start_body: (inp.variant == 2).then(|| vec![I::I32Const(42), I::GlobalSet(0)]),
                passive_elem_fn: (inp.variant == 1).then_some(0),
                passive_data: (inp.variant == 0).then_some(b"abcd".as_slice()),
                body,
                ..Default::default()
            }
            .build();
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
        V2TestModule {
            imports: vec![(
                "rgnix_v2",
                "req_set_path",
                &[ValType::I32, ValType::I32],
                &[ValType::I32],
            )],
            mem_max: Some(1),
            active_data: Some(path_bytes),
            body: vec![
                I::I32Const(0),
                I::I32Const(path_bytes.len() as i32),
                I::Call(0),
                I::Drop,
                I::I32Const(0),
            ],
            ..Default::default()
        }
        .build()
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
                ..Default::default()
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
    let wasm = V2TestModule {
        imports: vec![
            (
                "rgnix_v2",
                "req_header_get",
                &[
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                ],
                &[ValType::I64],
            ),
            (
                "rgnix_v2",
                "decide_proxy",
                &[ValType::I32, ValType::I32, ValType::I32, ValType::I32],
                &[ValType::I32],
            ),
            ("rgnix_v2", "decide_pass", &[], &[ValType::I32]),
        ],
        mem_max: Some(1),
        global_i32: Some(1),
        active_data: Some(b"x-route"),
        body: vec![
            I::GlobalGet(0),
            I::I32Const(1),
            I::I32Ne,
            I::If(wasm_encoder::BlockType::Empty),
            I::Unreachable,
            I::End,
            I::I32Const(777),
            I::GlobalSet(0),
            I::I32Const(128),
            I::I32Load8U(MEM0),
            I::I32Const(0),
            I::I32Ne,
            I::If(wasm_encoder::BlockType::Empty),
            I::Unreachable,
            I::End,
            I::I32Const(128),
            I::I32Const(42),
            I::I32Store8(MEM0),
            I::I32Const(0),
            I::I32Const(7),
            I::I32Const(0),
            I::I32Const(256),
            I::I32Const(64),
            I::Call(0),
            I::I64Const(0),
            I::I64GtS,
            I::If(wasm_encoder::BlockType::Result(ValType::I32)),
            I::I32Const(256),
            I::I32Const(4),
            I::I32Const(0),
            I::I32Const(0),
            I::Call(1),
            I::Else,
            I::Call(2),
            I::End,
        ],
        ..Default::default()
    }
    .build();
    let script = compiler.from_bytes(&wasm, true).unwrap();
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

// ===========================================================================
// Formal Verification Theorem (f): mTLS 40-bit Monotonic Bit-Packing
//                                  & JWT Cache/JWKS Isolation
// ===========================================================================

#[derive(Clone, Debug)]
struct MtlsPackCase {
    store_a: u64,
    store_b: u64,
    until_a: u64,
    until_b: u64,
    now_ms: u64,
}
impl Shrink for MtlsPackCase {}

#[test]
fn prop_formal_f_mtls_40bit_packing_and_jwt_cache_jwks_isolation() {
    use crate::security::{
        jwt::{Jwt, JwtLimits, Spec, test_rsa_jwks},
        mtls::{FAST_STORE_ID_MAX, FAST_UNTIL_MS_MASK, pack_verified_fast},
    };
    use jsonwebtoken::Algorithm;

    // 1. Exhaustive edge-case matrix for mTLS 24-bit store_id | 40-bit monotonic until_ms packing.
    let store_edges = [1u64, 2, 0x7f_ffff, FAST_STORE_ID_MAX - 1, FAST_STORE_ID_MAX];
    let until_edges = [
        0u64,
        1,
        2,
        1u64 << 39,
        FAST_UNTIL_MS_MASK - 1,
        FAST_UNTIL_MS_MASK,
        FAST_UNTIL_MS_MASK + 1,
        u64::MAX,
    ];
    for &sid in &store_edges {
        for &until in &until_edges {
            let p = pack_verified_fast(sid, until);
            assert_ne!(p, 0, "valid store_id={sid:#x} must never pack to 0");
            assert_eq!(
                p >> 40,
                sid,
                "store_id bit-field corrupted for sid={sid:#x}, until={until:#x}"
            );
            assert_eq!(
                p & FAST_UNTIL_MS_MASK,
                until.min(FAST_UNTIL_MS_MASK),
                "until_ms clamping failed for sid={sid:#x}, until={until:#x}"
            );
        }
    }

    // 2. Shrinking property proof for bit-field non-overlap, store isolation & expiry soundness.
    forall(
        "formal_f_mtls_40bit_packing",
        cases(256),
        |rng| MtlsPackCase {
            store_a: match rng.next_u64() % 4 {
                0 => 1,
                1 => FAST_STORE_ID_MAX,
                _ => (rng.next_u64() % FAST_STORE_ID_MAX) + 1,
            },
            store_b: (rng.next_u64() % FAST_STORE_ID_MAX) + 1,
            until_a: match rng.next_u64() % 5 {
                0 => 0,
                1 => FAST_UNTIL_MS_MASK,
                2 => FAST_UNTIL_MS_MASK + 1,
                3 => u64::MAX,
                _ => (rng.next_u64() % FAST_UNTIL_MS_MASK) + 1,
            },
            until_b: (rng.next_u64() % FAST_UNTIL_MS_MASK) + 1,
            now_ms: rng.next_u64() % (FAST_UNTIL_MS_MASK + 16),
        },
        |inp| {
            let pa = pack_verified_fast(inp.store_a, inp.until_a);
            let pb = pack_verified_fast(inp.store_b, inp.until_b);
            let exp_until_a = inp.until_a.min(FAST_UNTIL_MS_MASK);
            prop_check(
                pa != 0 && (pa >> 40) == inp.store_a && (pa & FAST_UNTIL_MS_MASK) == exp_until_a,
                "bit-field overlap or clamping error in pack_verified_fast",
            )?;
            // Fast-path guard from `mtls::Policy::verify`: `store_id <= FAST_STORE_ID_MAX && now_ms < FAST_UNTIL_MS_MASK`.
            let fast_hit = inp.now_ms < FAST_UNTIL_MS_MASK
                && (pa >> 40) == inp.store_a
                && inp.now_ms < (pa & FAST_UNTIL_MS_MASK);
            if inp.now_ms >= inp.until_a {
                prop_check(!fast_hit, "fast cache accepted expired entry")?;
            }
            if inp.store_a != inp.store_b {
                prop_check((pa >> 40) != inp.store_b, "cross-store cache hit")?;
            }
            let exp_until_b = inp.until_b.min(FAST_UNTIL_MS_MASK);
            if inp.store_a != inp.store_b || exp_until_a != exp_until_b {
                prop_check(pa != pb, "distinct (store_id, clamped_until) collided")?;
            }
            Ok(())
        },
    );

    // 3. JWT L1 (TLS) + L2 (sharded) cache isolation across instances, JWKS generations, exp/nbf, and HTTPS staleness.
    let (enc_key_1, _, jwks_1) = test_rsa_jwks();
    let (enc_key_2, _, jwks_2) = test_rsa_jwks();
    let mk_spec = |source: &str, aud: &str| Spec {
        source: source.into(),
        issuer: "https://idp.example.test".into(),
        audience: aud.into(),
        algorithm: "RS256".into(),
    };
    let jwt_a = Jwt::from_bytes(mk_spec("inline-a.json", "aud-a"), &jwks_1).unwrap();
    let jwt_b = Jwt::from_bytes(mk_spec("inline-b.json", "aud-b"), &jwks_1).unwrap();
    let jwt_other_key = Jwt::from_bytes(mk_spec("inline-c.json", "aud-a"), &jwks_2).unwrap();
    let jwt_https = Jwt::from_bytes_with_limits(
        mk_spec("https://idp.example.test/jwks.json", "aud-a"),
        &jwks_1,
        JwtLimits {
            max_stale_secs: 60,
            ..Default::default()
        },
    )
    .unwrap();

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut hdr = jsonwebtoken::Header::new(Algorithm::RS256);
    hdr.kid = Some("k1".into());
    let mint =
        |key: &jsonwebtoken::EncodingKey, aud: &str, sub: &str, exp: u64, nbf: Option<u64>| {
            let mut obj = serde_json::json!({
                "iss": "https://idp.example.test",
                "aud": aud,
                "sub": sub,
                "exp": exp,
            });
            if let Some(n) = nbf {
                obj["nbf"] = serde_json::json!(n);
            }
            jsonwebtoken::encode(&hdr, &obj, key).unwrap()
        };

    let tok_a1 = mint(&enc_key_1, "aud-a", "alice", now_unix + 300, None);
    let tok_b1 = mint(&enc_key_1, "aud-b", "bob", now_unix + 300, None);
    let tok_a2 = mint(&enc_key_2, "aud-a", "carol", now_unix + 300, None);
    let tok_expired = mint(&enc_key_1, "aud-a", "old", now_unix - 120, None);
    let tok_future_nbf = mint(
        &enc_key_1,
        "aud-a",
        "future",
        now_unix + 600,
        Some(now_unix + 300),
    );
    let tokens = [tok_a1, tok_b1, tok_a2, tok_expired, tok_future_nbf];

    #[derive(Clone, Debug)]
    struct JwtSeq {
        steps: Vec<(u8, u8, bool, u64)>,
    }
    impl Shrink for JwtSeq {
        fn shrink(&self) -> Vec<Self> {
            if self.steps.len() > 1 {
                vec![Self {
                    steps: self.steps[..self.steps.len() / 2].to_vec(),
                }]
            } else {
                vec![]
            }
        }
    }

    forall(
        "formal_f_jwt_cache_jwks_isolation",
        cases(64),
        |rng| {
            let n = rng.range_usize(6, 20);
            JwtSeq {
                steps: (0..n)
                    .map(|_| {
                        (
                            (rng.next_u64() % 4) as u8,
                            (rng.next_u64() % tokens.len() as u64) as u8,
                            rng.next_u64().is_multiple_of(5),
                            *rng.pick(&[0u64, 30, 59, 60, 61, 120]),
                        )
                    })
                    .collect(),
            }
        },
        |seq| {
            for &(inst_idx, tok_idx, bump_gen, age_secs) in &seq.steps {
                let inst = match inst_idx {
                    0 => &jwt_a,
                    1 => &jwt_b,
                    2 => &jwt_other_key,
                    _ => &jwt_https,
                };
                if bump_gen {
                    inst.bump_jwks_generation_for_test();
                }
                let tok = &tokens[tok_idx as usize];
                let base_ns = inst.last_refreshed_ns_for_test();
                let now_ns = base_ns.saturating_add(age_secs.saturating_mul(1_000_000_000));
                let res = inst.verify_arc_at_for_test(tok, now_ns);
                let expected_ok = match (inst_idx, tok_idx) {
                    (0, 0) => true,
                    (1, 1) => true,
                    (2, 2) => true,
                    (3, 0) => age_secs <= 60,
                    _ => false,
                };
                if res.is_ok() != expected_ok {
                    return Err(format!(
                        "JWT isolation violated: inst={inst_idx}, tok={tok_idx}, bump={bump_gen}, age={age_secs}s -> got={:?}, expected_ok={expected_ok}",
                        res.as_ref().map(|c| c.get("sub"))
                    ));
                }
            }
            Ok(())
        },
    );
}
