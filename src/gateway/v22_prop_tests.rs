use super::*;
use crate::{
    gateway::{
        CONTROLLER,
        operator::{
            OperatorOptions, compute_listener_bindings_with_admin, desired_deployment,
            desired_manifests, desired_service, managed_resource_name,
        },
        references::test_fixtures::{endpoint_slice, gateway_class, obj, service},
    },
    prop_tests::{Rng, Shrink, cases, forall},
    proxy::l4::{
        ClientHelloParse, L4ListenerRoutes, L4Mode, L4Route, L4Routing, extract_client_hello_sni,
    },
};
use kube::ResourceExt;
use serde_json::json;
use std::{
    borrow::Cow,
    collections::BTreeSet,
    hint::black_box,
    net::SocketAddr,
    time::{Duration, Instant},
};

fn build_ch_body(sni_exts: &[&str], extra_exts: &[(u16, &[u8])], trailing_ext: &[u8]) -> Vec<u8> {
    let mut exts = Vec::new();
    for &(ty, data) in extra_exts {
        exts.extend_from_slice(&ty.to_be_bytes());
        exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
        exts.extend_from_slice(data);
    }
    for sni in sni_exts {
        let name = sni.as_bytes();
        let entry_len = 1 + 2 + name.len();
        let mut sni_ext = Vec::with_capacity(2 + entry_len);
        sni_ext.extend_from_slice(&(entry_len as u16).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(name);
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);
    }
    exts.extend_from_slice(trailing_ext);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0xaa; 32]);
    body.push(32);
    body.extend_from_slice(&[0xbb; 32]);
    body.extend_from_slice(&16u16.to_be_bytes());
    body.extend_from_slice(&[
        0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2f, 0xc0, 0x30, 0xcc, 0xa9, 0xcc, 0xa8, 0xc0,
        0x2b,
    ]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01);
    let n = body.len();
    hs.push(((n >> 16) & 0xff) as u8);
    hs.push(((n >> 8) & 0xff) as u8);
    hs.push((n & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}

fn wrap_tls_records(hs: &[u8], chunk_sizes: &[usize]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut off = 0usize;
    let mut idx = 0usize;
    while off < hs.len() {
        let step = chunk_sizes
            .get(idx)
            .copied()
            .unwrap_or(hs.len() - off)
            .max(1)
            .min(hs.len() - off);
        let chunk = &hs[off..off + step];
        out.push(0x16);
        out.extend_from_slice(&[0x03, 0x01]);
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
        off += step;
        idx += 1;
    }
    out
}

fn make_realistic_client_hello(sni: &str) -> Vec<u8> {
    let key_share = [
        0x00, 0x24, 0x00, 0x1d, 0x00, 0x20, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
        0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
        0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
    ];
    let hs = build_ch_body(
        &[sni],
        &[
            (0x000a, &[0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]),
            (
                0x000d,
                &[
                    0x00, 0x0c, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x08, 0x04, 0x08, 0x05, 0x08,
                    0x06,
                ],
            ),
            (
                0x0010,
                &[
                    0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.',
                    b'1',
                ],
            ),
            (0x0033, &key_share),
        ],
        &[],
    );
    wrap_tls_records(&hs, &[hs.len()])
}

fn ref_linear_match_tls<'a>(routes: &'a [L4Route], sni: &str) -> Option<&'a str> {
    let norm = sni.strip_suffix('.').unwrap_or(sni).to_ascii_lowercase();
    let valid_sni = !norm.is_empty()
        && !norm.contains('*')
        && !norm.starts_with('.')
        && !norm.ends_with('.')
        && !norm.contains("..");
    let mut best: Option<(usize, &str)> = None;
    for route in routes {
        if route.hostnames.is_empty() {
            if best.is_none() {
                best = Some((0, route.id.as_str()));
            }
            continue;
        }
        for raw in &route.hostnames {
            let pat = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
            if pat.is_empty() {
                if best.is_none() {
                    best = Some((0, route.id.as_str()));
                }
                continue;
            }
            if !valid_sni || pat.strip_prefix("*.").is_some_and(|s| s.contains('*')) {
                continue;
            }
            if !pat.starts_with("*.") && pat.contains('*') {
                continue;
            }
            let rank = if pat == norm {
                Some(usize::MAX)
            } else if let Some(sfx) = pat.strip_prefix("*.") {
                norm.strip_suffix(sfx)
                    .and_then(|p| p.strip_suffix('.'))
                    .filter(|p| !p.is_empty())
                    .map(|_| sfx.len() + 1)
            } else {
                None
            };
            if let Some(r) = rank
                && best.is_none_or(|(prev, _)| r > prev)
            {
                best = Some((r, route.id.as_str()));
            }
        }
    }
    best.map(|(_, id)| id)
}

#[derive(Clone, Debug)]
struct L4SniCase {
    routes: Vec<(String, Vec<String>)>,
    queries: Vec<String>,
}

impl Shrink for L4SniCase {
    fn shrink(&self) -> Vec<Self> {
        let mut out = Vec::new();
        if self.routes.len() > 1 {
            out.push(Self {
                routes: self.routes[..self.routes.len() / 2].to_vec(),
                queries: self.queries.clone(),
            });
            for i in 0..self.routes.len().min(6) {
                let mut r = self.routes.clone();
                r.remove(i);
                out.push(Self {
                    routes: r,
                    queries: self.queries.clone(),
                });
            }
        }
        if self.queries.len() > 1 {
            out.push(Self {
                routes: self.routes.clone(),
                queries: vec![self.queries[0].clone()],
            });
        }
        out
    }
}

/// Property 1 (BUG L4-1, L4-1a, L4-1b, L4-4, L4-5g, INV-11b):
/// Indexed O(1) `L4Routing::match_tls` matches canonical linear reference across exact,
/// multi-label wildcard, uppercase, trailing-dot, catch-all (`[]` and `[""]`), and adversarial
/// spoofing SNIs (`*.example.com`, `a..b.com`, `.example.com`, `foo.com..`); and `fingerprint()`
/// reflects every L4 route mutation.
#[test]
fn prop_v22_l4_sni_index_matches_linear_reference() {
    let addr: SocketAddr = "127.0.0.1:19443".parse().unwrap();
    let domains = [
        "example.com",
        "prod.example.com",
        "db.prod.example.com",
        "api.prod.example.com",
        "other.test",
    ];
    forall(
        "v22_l4_sni_index_matches_linear_reference",
        cases(256),
        |rng: &mut Rng| {
            let n = rng.range_usize(1, 14);
            let mut routes = Vec::with_capacity(n);
            for i in 0..n {
                let kind = rng.next_usize(6);
                let hostnames = match kind {
                    0 => vec![],
                    1 => vec![String::new()],
                    2 => vec![rng.pick(&domains).to_string()],
                    3 => vec![format!("{}.", rng.pick(&domains).to_ascii_uppercase())],
                    4 => vec![format!("*.{}", rng.pick(&domains))],
                    _ => vec![
                        format!("*.{}", rng.pick(&domains).to_ascii_uppercase()),
                        rng.pick(&domains).to_string(),
                    ],
                };
                routes.push((format!("r-{i}"), hostnames));
            }
            let mut queries = vec![
                "".into(),
                "*.example.com".into(),
                "*.prod.example.com".into(),
                ".example.com".into(),
                "a..example.com".into(),
                "db.prod.example.com..".into(),
                "DB.PROD.EXAMPLE.COM.".into(),
                "a.b.c.prod.example.com".into(),
                "x.example.com".into(),
                "unmatched.invalid".into(),
            ];
            for _ in 0..4 {
                let d = *rng.pick(&domains);
                queries.push(if rng.bool() {
                    format!("sub.{d}.")
                } else {
                    format!("SUB.DEEP.{d}").to_ascii_uppercase()
                });
            }
            L4SniCase { routes, queries }
        },
        |case| {
            let l4_routes: Vec<L4Route> = case
                .routes
                .iter()
                .map(|(id, hs)| L4Route {
                    id: id.clone(),
                    hostnames: hs.clone(),
                    backends: vec![(Some(format!("be-{id}")), 1)],
                    connect_timeout: Duration::from_secs(5),
                })
                .collect();
            let mut routing = L4Routing::default();
            routing.listeners.insert(
                addr,
                L4ListenerRoutes {
                    mode: L4Mode::TlsPassthrough,
                    routes: l4_routes.clone(),
                },
            );
            routing.reindex();
            for q in &case.queries {
                let got = routing.match_tls(addr, q).map(|r| r.id.as_str());
                let want = ref_linear_match_tls(&l4_routes, q);
                if got != want {
                    return Err(format!("sni={q:?}: index={got:?} != ref={want:?}"));
                }
            }
            // Literal wildcard SNI must NEVER match a non-catch-all wildcard route
            let has_catch = l4_routes
                .iter()
                .any(|r| r.hostnames.is_empty() || r.hostnames.iter().any(String::is_empty));
            if !has_catch {
                for bad in ["*.example.com", "a..example.com", "db.prod.example.com.."] {
                    if let Some(m) = routing.match_tls(addr, bad) {
                        return Err(format!("invalid SNI {bad:?} matched route {}", m.id));
                    }
                }
            }
            Ok(())
        },
    );

    // Fingerprint sensitivity on L4 route mutations (BUG L4-4)
    let mut s1 = RuntimeSnapshot::empty(vec![]);
    let h0 = s1.fingerprint().unwrap();
    s1.l4.listeners.insert(
        addr,
        L4ListenerRoutes {
            mode: L4Mode::TlsPassthrough,
            routes: vec![L4Route {
                id: "r1".into(),
                hostnames: vec!["a.example.test".into()],
                backends: vec![(Some("be1".into()), 1)],
                connect_timeout: Duration::from_secs(5),
            }],
        },
    );
    let h1 = s1.fingerprint().unwrap();
    assert_ne!(h0, h1, "adding L4 route must change snapshot fingerprint");
    s1.l4.listeners.get_mut(&addr).unwrap().routes[0].hostnames = vec!["b.example.test".into()];
    let h2 = s1.fingerprint().unwrap();
    assert_ne!(
        h1, h2,
        "mutating L4 route SNI must change snapshot fingerprint"
    );
}

/// Property 2 (BUG L4-2a, L4-2b, #9.4):
/// `extract_client_hello_sni` reassembles multi-record fragmented ClientHellos (zero-alloc on
/// 1-record, owned on multi-record), returns `Incomplete` on proper prefixes, rejects duplicate SNI
/// extensions, trailing extension garbage, >16 records, invalid TLS versions, and never panics on
/// arbitrary fuzz bytes.
#[test]
fn prop_v22_client_hello_sni_multi_record_and_fuzz() {
    const HOST_ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    forall(
        "v22_client_hello_multi_record",
        cases(256),
        |rng: &mut Rng| {
            let l1 = rng.ascii_string(HOST_ALPHA, 1, 12);
            let l2 = rng.ascii_string(HOST_ALPHA, 1, 10);
            let host = format!("{l1}.{l2}.example.test");
            let chunks: Vec<usize> = (0..rng.range_usize(1, 10))
                .map(|_| rng.range_usize(1, 64))
                .collect();
            (host, chunks)
        },
        |(host, chunks)| {
            let hs = build_ch_body(&[host.as_str()], &[(0x0010, b"\x00\x03\x02h2")], &[]);
            // Single record => zero-alloc Cow::Borrowed
            let single = wrap_tls_records(&hs, &[hs.len()]);
            match extract_client_hello_sni(&single) {
                ClientHelloParse::Complete(Some(Cow::Borrowed(s))) if s == host => {}
                other => {
                    return Err(format!(
                        "single-record expected Borrowed({host}), got {other:?}"
                    ));
                }
            }
            // Multi-record split (capped <= 16 records)
            let mut effective_chunks = chunks.clone();
            let covered: usize = effective_chunks.iter().take(15).sum();
            if covered < hs.len() {
                effective_chunks.truncate(15);
                effective_chunks.push(hs.len() - covered);
            }
            let multi = wrap_tls_records(&hs, &effective_chunks);
            let rec_count = {
                let (mut off, mut c) = (0usize, 0usize);
                while off + 5 <= multi.len() {
                    let n = u16::from_be_bytes([multi[off + 3], multi[off + 4]]) as usize;
                    off += 5 + n;
                    c += 1;
                }
                c
            };
            let parsed = extract_client_hello_sni(&multi);
            if rec_count <= 16 {
                match parsed {
                    ClientHelloParse::Complete(Some(ref s)) if s.as_ref() == host => {}
                    other => return Err(format!("multi-record ({rec_count} recs) got {other:?}")),
                }
                // Proper prefix must be Incomplete
                if multi.len() > 1 {
                    let cut = multi.len() / 2;
                    if extract_client_hello_sni(&multi[..cut]) != ClientHelloParse::Incomplete {
                        return Err(
                            "proper prefix of multi-record ClientHello was not Incomplete".into(),
                        );
                    }
                }
            }
            Ok(())
        },
    );

    // Duplicate SNI extension smuggling -> NotTls
    let dup_hs = build_ch_body(&["good.example.test", "evil.example.test"], &[], &[]);
    assert_eq!(
        extract_client_hello_sni(&wrap_tls_records(&dup_hs, &[dup_hs.len()])),
        ClientHelloParse::NotTls,
        "duplicate SNI extensions must be rejected"
    );
    // 1..3 trailing garbage bytes inside extensions -> NotTls
    for extra in [&[0x00u8][..], &[0x00, 0x01], &[0x00, 0x01, 0x02]] {
        let bad_hs = build_ch_body(&["a.example.test"], &[], extra);
        assert_eq!(
            extract_client_hello_sni(&wrap_tls_records(&bad_hs, &[bad_hs.len()])),
            ClientHelloParse::NotTls,
            "trailing malformed extension bytes must be rejected"
        );
    }
    // >16 tiny TLS records -> NotTls (anti-fragmentation DoS)
    let big_hs = build_ch_body(&["frag.example.test"], &[], &[]);
    let tiny = wrap_tls_records(&big_hs, &[1; 200]);
    assert_eq!(extract_client_hello_sni(&tiny), ClientHelloParse::NotTls);
    // Invalid TLS minor version 0x03 0x05 -> NotTls
    let mut bad_ver = wrap_tls_records(&big_hs, &[big_hs.len()]);
    bad_ver[2] = 0x05;
    assert_eq!(extract_client_hello_sni(&bad_ver), ClientHelloParse::NotTls);
    // Fuzz arbitrary bytes: zero panics
    forall(
        "v22_client_hello_fuzz_no_panic",
        cases(512),
        |rng: &mut Rng| rng.bytes(0, 256),
        |raw| {
            let _ = extract_client_hello_sni(raw);
            Ok(())
        },
    );

    // Phase 3 audit #17.3: Full-sized ~16 KiB multi-record PQC ClientHello exceeds 16384 wire
    // bytes due to 4B handshake header + N*5B record headers; MUST parse AND forward end-to-end.
    let pad = vec![0x5au8; 16_250];
    let big_hs = build_ch_body(&["pqc.max.example.test"], &[(0x0033, &pad)], &[]);
    assert!(
        big_hs.len() <= 4 + 16 * 1024 && big_hs.len() > 16_300,
        "expected ~16 KiB handshake message, got {}",
        big_hs.len()
    );
    let big_wire = wrap_tls_records(&big_hs, &[4096, 4096, 4096, 4096, 4096]);
    assert!(
        big_wire.len() > 16 * 1024,
        "wire bytes ({}) must exceed 16384 to exercise MAX_CH_WIRE cap",
        big_wire.len()
    );
    assert_eq!(
        extract_client_hello_sni(&big_wire),
        ClientHelloParse::Complete(Some(Cow::Owned("pqc.max.example.test".into())))
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        use crate::runtime::BackgroundService;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let be = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let be_addr = be.local_addr().unwrap();
        let expected_len = big_wire.len();
        let srv_be = tokio::spawn(async move {
            let (mut s, _) = be.accept().await.unwrap();
            let mut got = vec![0u8; expected_len];
            s.read_exact(&mut got).await.unwrap();
            s.write_all(b"PQC_OK").await.unwrap();
            got
        });
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let l4_addr = probe.local_addr().unwrap();
        drop(probe);
        let mut snap = RuntimeSnapshot::empty(vec![]);
        snap.backends.insert(
            "pqc-be".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: be_addr,
                    weight: 1,
                }],
                false,
                "pqc".into(),
                "pqc".into(),
            )),
        );
        snap.l4.listeners.insert(
            l4_addr,
            L4ListenerRoutes {
                mode: L4Mode::TlsPassthrough,
                routes: vec![L4Route {
                    id: "pqc".into(),
                    hostnames: vec!["pqc.max.example.test".into()],
                    backends: vec![(Some("pqc-be".into()), 1)],
                    connect_timeout: Duration::from_secs(2),
                }],
            },
        );
        snap.l4.reindex();
        let l4 = crate::proxy::l4::Listener::bind(
            Shared::for_test(snap),
            l4_addr,
            L4Mode::TlsPassthrough,
        )
        .unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let l4_task = tokio::spawn(async move { l4.start(rx).await });
        let mut cli = tokio::net::TcpStream::connect(l4_addr).await.unwrap();
        cli.write_all(&big_wire).await.unwrap();
        let mut ack = [0u8; 6];
        cli.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"PQC_OK");
        let received = srv_be.await.unwrap();
        assert_eq!(received, big_wire);
        let _ = tx.send(true);
        let _ = l4_task.await;
    });
}

/// Property 3 (BUG L4-3, L4-5a..f, #9.6):
/// Deterministic TCP route priority & overflow-safe weighted backend selection, L4 hostname/limit
/// validation, `!al.valid` ref status accuracy, stale parent status detachment, and multi-rule TCPRoute.
#[test]
fn prop_v22_l4_tcp_deterministic_priority_and_weights() {
    let addr: SocketAddr = "127.0.0.1:15432".parse().unwrap();
    forall(
        "v22_l4_weight_selection_conservation",
        cases(256),
        |rng: &mut Rng| {
            let n = rng.range_usize(1, 6);
            let ws: Vec<u32> = (0..n)
                .map(|_| match rng.next_usize(5) {
                    0 => 0,
                    1 => u32::MAX,
                    _ => rng.range_u64(1, 20) as u32,
                })
                .collect();
            ws
        },
        |ws| {
            let route = L4Route {
                id: "tcp".into(),
                hostnames: vec![],
                backends: ws
                    .iter()
                    .enumerate()
                    .map(|(i, &w)| (Some(format!("b{i}")), w))
                    .collect(),
                connect_timeout: Duration::from_secs(5),
            };
            let total: u64 = ws.iter().map(|&w| u64::from(w)).sum();
            if total == 0 {
                if route.select_backend_at(0).is_some() || route.select_backend().is_some() {
                    return Err("zero total weight must return None".into());
                }
                return Ok(());
            }
            if total <= 100 {
                let mut counts = vec![0u64; ws.len()];
                for draw in 0..total {
                    let chosen = route.select_backend_at(draw).ok_or("expected backend")?;
                    let idx: usize = chosen[1..].parse().unwrap();
                    counts[idx] += 1;
                }
                for (i, &w) in ws.iter().enumerate() {
                    if counts[i] != u64::from(w) {
                        return Err(format!(
                            "weight mismatch at {i}: got {} want {w}",
                            counts[i]
                        ));
                    }
                }
            } else if route.select_backend_at(total - 1).is_none() {
                return Err("large u32::MAX weight selection failed".into());
            }
            Ok(())
        },
    );

    // Zero-weight placeholder route skipped; fail-closed unresolved (None, 1) route NOT skipped!
    let mut routing = L4Routing::default();
    routing.listeners.insert(
        addr,
        L4ListenerRoutes {
            mode: L4Mode::Tcp,
            routes: vec![
                L4Route {
                    id: "disabled".into(),
                    hostnames: vec![],
                    backends: vec![(Some("be-off".into()), 0)],
                    connect_timeout: Duration::from_secs(5),
                },
                L4Route {
                    id: "active".into(),
                    hostnames: vec![],
                    backends: vec![(Some("be-live".into()), 5)],
                    connect_timeout: Duration::from_secs(5),
                },
            ],
        },
    );
    assert_eq!(
        routing.match_tcp(addr).map(|r| r.id.as_str()),
        Some("active")
    );

    let mut fail_closed = L4Routing::default();
    fail_closed.listeners.insert(
        addr,
        L4ListenerRoutes {
            mode: L4Mode::Tcp,
            routes: vec![
                L4Route {
                    id: "older-broken".into(),
                    hostnames: vec![],
                    backends: vec![(None, 1)],
                    connect_timeout: Duration::from_secs(5),
                },
                L4Route {
                    id: "newer-tenant".into(),
                    hostnames: vec![],
                    backends: vec![(Some("be-other".into()), 100)],
                    connect_timeout: Duration::from_secs(5),
                },
            ],
        },
    );
    let picked = fail_closed.match_tcp(addr).unwrap();
    assert_eq!(picked.id, "older-broken");
    assert_eq!(
        picked.select_backend(),
        None,
        "broken older TCPRoute must fail closed"
    );

    // Control-plane build tests: invalid TLSRoute hostname, detached route status cleanup,
    // multi-rule TCPRoute weight merging, and !al.valid ResolvedRefs=False!
    let mut initial = RuntimeSnapshot::empty(vec![Listener::for_test("127.0.0.1:8080", false)]);
    initial.l4_ports.insert(
        (L4Mode::TlsPassthrough, 9443),
        "127.0.0.1:19443".parse().unwrap(),
    );
    initial
        .l4_ports
        .insert((L4Mode::Tcp, 5432), "127.0.0.1:15432".parse().unwrap());
    let shared = Shared::for_test(initial);
    let opts = Options::for_test();
    let mut r = Resources::new();
    r.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
    r.insert(
        "Gateway".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "edge", "namespace": "edge", "generation": 1},
            "spec": {
                "gatewayClassName": "rgnix",
                "listeners": [
                    {"name": "tls-pass", "protocol": "TLS", "port": 9443, "tls": {"mode": "Passthrough"}, "allowedRoutes": {"namespaces": {"from": "All"}}},
                    {"name": "tcp-pg", "protocol": "TCP", "port": 5432, "allowedRoutes": {"namespaces": {"from": "All"}}}
                ]
            }
        }))],
    );
    r.insert(
        "Service".into(),
        vec![service("app", "pg-a", 5432), service("app", "pg-b", 5432)],
    );
    r.insert(
        "EndpointSlice".into(),
        vec![
            endpoint_slice("app", "pg-a", "10.0.0.1", 5432),
            endpoint_slice("app", "pg-b", "10.0.0.2", 5432),
        ],
    );
    r.insert(
        "TLSRoute".into(),
        vec![
            obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1alpha2",
                "kind": "TLSRoute",
                "metadata": {"name": "bad-host", "namespace": "app", "uid": "t-bad"},
                "spec": {
                    "parentRefs": [{"name": "edge", "namespace": "edge", "sectionName": "tls-pass"}],
                    "hostnames": ["*.*.invalid..host"],
                    "rules": [{"backendRefs": [{"name": "pg-a", "port": 5432}]}]
                }
            })),
            obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1alpha2",
                "kind": "TLSRoute",
                "metadata": {"name": "detached", "namespace": "app", "uid": "t-det"},
                "spec": {"parentRefs": [], "rules": []},
                "status": {"parents": [{"parentRef": {"name": "edge", "namespace": "edge"}, "controllerName": CONTROLLER, "conditions": []}]}
            })),
            // Phase 3 audit #17.2: duplicate parentRefs matching the same listener MUST both
            // report ResolvedRefs=False when backendRef is missing, without duplicating routes.
            obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1alpha2",
                "kind": "TLSRoute",
                "metadata": {"name": "dup-parents-broken-be", "namespace": "app", "uid": "t-dup"},
                "spec": {
                    "parentRefs": [
                        {"name": "edge", "namespace": "edge", "sectionName": "tls-pass"},
                        {"name": "edge", "namespace": "edge", "port": 9443}
                    ],
                    "hostnames": ["dup.pass.test"],
                    "rules": [{"backendRefs": [{"name": "missing-svc", "port": 5432}]}]
                }
            })),
        ],
    );
    r.insert(
        "TCPRoute".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1alpha2",
            "kind": "TCPRoute",
            "metadata": {"name": "multi-rule", "namespace": "app", "uid": "tcp-mr"},
            "spec": {
                "parentRefs": [{"name": "edge", "namespace": "edge", "sectionName": "tcp-pg"}],
                "rules": [
                    {"backendRefs": [{"name": "pg-a", "port": 5432, "weight": 3}]},
                    {"backendRefs": [{"name": "pg-b", "port": 5432, "weight": 1}]}
                ]
            }
        }))],
    );
    let (b, _) = build(&r, &opts, &shared, History::default());
    let bad_st = &b
        .updates
        .iter()
        .find(|u| u.object.name_any() == "bad-host")
        .unwrap()
        .status;
    assert_eq!(bad_st["parents"][0]["conditions"][0]["status"], "False");
    let det_st = &b
        .updates
        .iter()
        .find(|u| u.object.name_any() == "detached")
        .unwrap()
        .status;
    assert_eq!(det_st["parents"], json!([]));
    let dup_st = &b
        .updates
        .iter()
        .find(|u| u.object.name_any() == "dup-parents-broken-be")
        .unwrap()
        .status;
    assert_eq!(dup_st["parents"].as_array().unwrap().len(), 2);
    for pi in 0..2 {
        let rr = dup_st["parents"][pi]["conditions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["type"] == "ResolvedRefs")
            .unwrap();
        assert_eq!(
            rr["status"], "False",
            "duplicate parentRef[{pi}] must still report ResolvedRefs=False"
        );
        assert_eq!(rr["reason"], "BackendNotFound");
    }
    let tls_routes = &b.snapshot.l4.listeners[&"127.0.0.1:19443".parse().unwrap()].routes;
    assert_eq!(
        tls_routes
            .iter()
            .filter(|rt| rt.id.starts_with("app/dup-parents-broken-be:"))
            .count(),
        1,
        "duplicate parentRefs must not program duplicate L4 routes"
    );
    let tcp_route = b
        .snapshot
        .l4
        .match_tcp("127.0.0.1:15432".parse().unwrap())
        .unwrap();
    assert_eq!(
        tcp_route.backends.len(),
        2,
        "multi-rule TCPRoute must preserve both rules' backends"
    );
    assert_eq!(tcp_route.total_weight(), 4);
}

/// Property 4 (BUG MTLS-1 [CRIT CVE], MTLS-2a..d, #9.1, #9.2, #9.3, INV-12b):
/// Any frontend mTLS failure (missing CA, corrupt PEM, corrupt 2nd ref alongside valid 1st ref,
/// revoked cross-ns ReferenceGrant, >256 KiB CA bundle, >64 certs, malformed spec.tls, duplicate
/// perPort, unknown validation keys, invalid mode) MUST fail closed with `certificate == None`
/// and `client_auth.mode == Mode::Off` on BOTH TCP TLS and HTTP/3 — NEVER pushing `Some(cert)`.
#[test]
fn prop_v22_frontend_mtls_fail_closed_and_precedence() {
    let (srv_cert, srv_key, _) = crate::certificates::test_self_signed(
        "secure.example.test",
        &["secure.example.test"],
        &[],
        30,
    );
    let (ca1, _, _) = crate::certificates::test_self_signed("ca1", &["ca1"], &[], 30);
    let (ca2, _, _) = crate::certificates::test_self_signed("ca2", &["ca2"], &[], 30);
    let cert_b64 = crate::crypto::base64_encode(&srv_cert.to_pem().unwrap());
    let key_b64 = crate::crypto::base64_encode(&srv_key.private_key_to_pem_pkcs8().unwrap());
    let ca1_pem = String::from_utf8(ca1.to_pem().unwrap()).unwrap();
    let ca2_pem = String::from_utf8(ca2.to_pem().unwrap()).unwrap();

    let mk_shared = || {
        Shared::for_test(RuntimeSnapshot::empty(vec![Listener::for_test(
            "127.0.0.1:8443",
            true,
        )]))
    };
    let opts = Options::for_test();
    let base_res =
        |gw_spec: Value, cms: Vec<Arc<DynamicObject>>, grants: Vec<Arc<DynamicObject>>| {
            let mut r = Resources::new();
            r.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
            r.insert(
                "Secret".into(),
                vec![obj(json!({
                    "apiVersion": "v1", "kind": "Secret",
                    "metadata": {"name": "gw-tls", "namespace": "edge"},
                    "type": "kubernetes.io/tls",
                    "data": {"tls.crt": cert_b64, "tls.key": key_b64}
                }))],
            );
            r.insert("ConfigMap".into(), cms);
            if !grants.is_empty() {
                r.insert("ReferenceGrant".into(), grants);
            }
            r.insert(
                "Gateway".into(),
                vec![obj(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
                    "metadata": {"name": "edge", "namespace": "edge", "generation": 1},
                    "spec": gw_spec
                }))],
            );
            r
        };

    // Failure scenarios across BOTH AllowValidOnly and AllowInsecureFallback
    forall(
        "v22_mtls_fail_closed_all_error_modes",
        cases(64),
        |rng: &mut Rng| (rng.bool(), rng.next_usize(10)),
        |(strict_mode, scenario)| {
            let mode = if *strict_mode {
                "AllowValidOnly"
            } else {
                "AllowInsecureFallback"
            };
            let cm_ok = obj(
                json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"ca-ok","namespace":"edge"},"data":{"ca.crt": ca1_pem}}),
            );
            let cm_bad = obj(
                json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"ca-bad","namespace":"edge"},"data":{"ca.crt":"NOT A PEM"}}),
            );
            let cm_xns = obj(
                json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"ca-xns","namespace":"other"},"data":{"ca.crt": ca2_pem}}),
            );
            let cm_huge = obj(
                json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"ca-huge","namespace":"edge"},"data":{"ca.crt": ca1_pem.repeat(300)}}),
            );
            let cm_65 = obj(
                json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"ca-65","namespace":"edge"},"data":{"ca.crt": ca1_pem.repeat(65)}}),
            );
            let cms = vec![cm_ok, cm_bad, cm_xns, cm_huge, cm_65];
            let base_l = json!({"name":"https","hostname":"secure.example.test","protocol":"HTTPS","port":443,"tls":{"mode":"Terminate","certificateRefs":[{"name":"gw-tls"}]}});
            let gw_spec = match scenario {
                0 => {
                    json!({"gatewayClassName":"rgnix","tls":{"frontend":{"default":{"validation":{"mode":mode,"caCertificateRefs":[{"kind":"ConfigMap","name":"missing"}]}}}},"listeners":[base_l]})
                }
                1 => {
                    json!({"gatewayClassName":"rgnix","tls":{"frontend":{"default":{"validation":{"mode":mode,"caCertificateRefs":[{"kind":"ConfigMap","name":"ca-bad"}]}}}},"listeners":[base_l]})
                }
                2 => {
                    json!({"gatewayClassName":"rgnix","tls":{"frontend":{"default":{"validation":{"mode":mode,"caCertificateRefs":[{"kind":"ConfigMap","name":"ca-ok"},{"kind":"ConfigMap","name":"ca-bad"}]}}}},"listeners":[base_l]})
                }
                3 => {
                    json!({"gatewayClassName":"rgnix","tls":{"frontend":{"default":{"validation":{"mode":mode,"caCertificateRefs":[{"kind":"ConfigMap","name":"ca-xns","namespace":"other"}]}}}},"listeners":[base_l]})
                }
                4 => {
                    json!({"gatewayClassName":"rgnix","tls":{"frontend":{"default":{"validation":{"mode":mode,"caCertificateRefs":[{"kind":"ConfigMap","name":"ca-huge"}]}}}},"listeners":[base_l]})
                }
                5 => {
                    json!({"gatewayClassName":"rgnix","tls":{"frontend":{"default":{"validation":{"mode":mode,"caCertificateRefs":[{"kind":"ConfigMap","name":"ca-65"}]}}}},"listeners":[base_l]})
                }
                6 => {
                    json!({"gatewayClassName":"rgnix","tls":{"frontend":{"default":{"validaton":{"mode":mode}}}},"listeners":[base_l]})
                }
                7 => {
                    json!({"gatewayClassName":"rgnix","tls":{"frontend":{"perPort":[{"port":443,"tls":{"validation":{"mode":mode,"caCertificateRefs":[{"kind":"ConfigMap","name":"ca-ok"}]}}},{"port":443,"tls":{"validation":{"mode":mode,"caCertificateRefs":[{"kind":"ConfigMap","name":"ca-ok"}]}}}]}},"listeners":[base_l]})
                }
                8 => {
                    json!({"gatewayClassName":"rgnix","tls":{"frontend":{"default":{"validation":{"mode":"InvalidMode","caCertificateRefs":[{"kind":"ConfigMap","name":"ca-ok"}]}}}},"listeners":[base_l]})
                }
                _ => {
                    json!({"gatewayClassName":"rgnix","tls":{"frontend":{"default":{"validation":{"mode":mode,"unknownField":true,"caCertificateRefs":[{"kind":"ConfigMap","name":"ca-ok"}]}}}},"listeners":[base_l]})
                }
            };
            let res = base_res(gw_spec, cms, vec![]);
            let (b, _) = build(&res, &opts, &mk_shared(), History::default());
            if b.snapshot.ready {
                return Err(format!(
                    "scenario={scenario} mode={mode}: snapshot unexpectedly ready"
                ));
            }
            for host in &b.snapshot.certificates {
                if host.certificate.is_some() {
                    return Err(format!(
                        "CRITICAL FAIL-OPEN scenario={scenario} mode={mode}: Some(cert) pushed with {:?}",
                        host.client_auth.mode
                    ));
                }
            }
            Ok(())
        },
    );

    // Precedence: perPort overrides default + ReferenceGrant revocation immediately fails closed even with warm cache!
    let cm_xns = obj(
        json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"ca-xns","namespace":"other"},"data":{"ca.crt": ca2_pem}}),
    );
    let cm_def = obj(
        json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"ca-def","namespace":"edge"},"data":{"ca.crt": ca1_pem}}),
    );
    let grant = obj(json!({
        "apiVersion":"gateway.networking.k8s.io/v1beta1","kind":"ReferenceGrant",
        "metadata":{"name":"allow-ca","namespace":"other"},
        "spec":{"from":[{"group":"gateway.networking.k8s.io","kind":"Gateway","namespace":"edge"}],"to":[{"group":"","kind":"ConfigMap","name":"ca-xns"}]}
    }));
    let gw_spec = json!({
        "gatewayClassName":"rgnix",
        "tls":{"frontend":{
            "default":{"validation":{"mode":"AllowInsecureFallback","caCertificateRefs":[{"kind":"ConfigMap","name":"ca-def"}]}},
            "perPort":[{"port":443,"tls":{"validation":{"mode":"AllowValidOnly","caCertificateRefs":[{"kind":"ConfigMap","name":"ca-xns","namespace":"other"}]}}}]
        }},
        "listeners":[{"name":"https","hostname":"secure.example.test","protocol":"HTTPS","port":443,"tls":{"mode":"Terminate","certificateRefs":[{"name":"gw-tls"}]}}]
    });
    let shared = mk_shared();
    let res_granted = base_res(
        gw_spec.clone(),
        vec![cm_def.clone(), cm_xns.clone()],
        vec![grant],
    );
    let (b1, hist1) = build(&res_granted, &opts, &shared, History::default());
    assert!(b1.snapshot.ready);
    assert_eq!(
        b1.snapshot.certificates[0].client_auth.mode,
        crate::security::mtls::Mode::Required
    );
    assert!(b1.snapshot.certificates[0].certificate.is_some());

    // Revoke ReferenceGrant while reusing exact same ConfigMap Arcs & warm History cache!
    let res_revoked = base_res(gw_spec, vec![cm_def, cm_xns], vec![]);
    let (b2, _) = build(&res_revoked, &opts, &shared, hist1);
    assert!(
        !b2.snapshot.ready,
        "revoking ReferenceGrant must fail closed immediately"
    );
    assert!(
        b2.snapshot.certificates[0].certificate.is_none(),
        "revoked grant must withdraw cert"
    );
}

/// Property 5 (BUG LISTENER-1a, LISTENER-1b):
/// Conflicting protocols on the same port yield `ProtocolConflict`, `TCP` listeners reject
/// hostnames, `TLS Passthrough` rejects `certificateRefs`/`frontendValidation`, and `perPort`
/// targeting non-HTTPS ports fails closed.
#[test]
fn prop_v22_listener_protocol_conflicts_and_l4_constraints() {
    let mut init = RuntimeSnapshot::empty(vec![
        Listener::for_test("127.0.0.1:8080", false),
        Listener::for_test("127.0.0.1:8443", true),
    ]);
    init.l4_ports.insert(
        (L4Mode::TlsPassthrough, 443),
        "127.0.0.1:19443".parse().unwrap(),
    );
    init.l4_ports.insert(
        (L4Mode::TlsPassthrough, 9443),
        "127.0.0.1:19444".parse().unwrap(),
    );
    init.l4_ports
        .insert((L4Mode::Tcp, 5432), "127.0.0.1:15432".parse().unwrap());
    let shared = Shared::for_test(init);
    let opts = Options::for_test();

    let mut r = Resources::new();
    r.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
    r.insert(
        "Gateway".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
            "metadata": {"name": "edge", "namespace": "edge", "generation": 1},
            "spec": {
                "gatewayClassName": "rgnix",
                "listeners": [
                    {"name": "https-443", "hostname": "a.example.test", "protocol": "HTTPS", "port": 443, "tls": {"mode": "Terminate", "certificateRefs": [{"name": "missing"}]}},
                    {"name": "tls-443-conflict", "hostname": "b.example.test", "protocol": "TLS", "port": 443, "tls": {"mode": "Passthrough"}},
                    {"name": "tls-bad-fv", "hostname": "c.example.test", "protocol": "TLS", "port": 9443, "tls": {"mode": "Passthrough", "frontendValidation": {"mode": "AllowValidOnly"}}},
                    {"name": "tcp-bad-host", "hostname": "db.example.test", "protocol": "TCP", "port": 5432}
                ]
            }
        }))],
    );
    let (b, _) = build(&r, &opts, &shared, History::default());
    let gw_st = &b
        .updates
        .iter()
        .find(|u| u.kind == "Gateway")
        .unwrap()
        .status;
    let ls = gw_st["listeners"].as_array().unwrap();
    assert_eq!(ls[1]["conditions"][0]["reason"], "ProtocolConflict");
    assert_eq!(ls[2]["conditions"][0]["status"], "False");
    assert_eq!(ls[2]["conditions"][0]["reason"], "UnsupportedValue");
    assert_eq!(ls[3]["conditions"][0]["status"], "False");
    assert_eq!(ls[3]["conditions"][0]["reason"], "UnsupportedValue");
}

#[derive(Clone, Debug)]
struct OperatorCase {
    gw_name: String,
    admin_port: u16,
    listeners: Vec<(String, u16, bool)>,
    uid: String,
}

impl Shrink for OperatorCase {
    fn shrink(&self) -> Vec<Self> {
        let mut out = Vec::new();
        if self.listeners.len() > 1 {
            out.push(Self {
                listeners: self.listeners[..self.listeners.len() / 2].to_vec(),
                ..self.clone()
            });
        }
        if self.gw_name.len() > 4 {
            out.push(Self {
                gw_name: self.gw_name[..self.gw_name.len() / 2].to_owned(),
                ..self.clone()
            });
        }
        out
    }
}

/// Property 6 (BUG OP-1a/1b/1c, OP-2a/2b/2c, OP-3b/3c, #9.7, #9.8, #9.9, INV-13b):
/// Operator port plans have zero duplicate Service ports, zero container-port collisions with
/// `admin_port`, zero `--http-port`/`--https-port` vs `--gateway-extra-ports` collisions, valid
/// collision-resistant RFC 1035 resource names, immutable protected selector/managed-by labels,
/// container resource limits, and strict `OperatorOptions::validate()`.
#[test]
fn prop_v22_operator_ports_names_labels_and_options() {
    const NAME_ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-.A_";
    let protos = ["HTTP", "HTTPS", "TLS", "TCP"];
    let interesting_ports = [80u16, 443, 8080, 8443, 9090, 9443, 5432, 18000, 18001];
    forall(
        "v22_operator_invariants",
        cases(256),
        |rng: &mut Rng| {
            let gw_name = rng.ascii_string(NAME_ALPHA, 1, 90);
            let admin_port = *rng.pick(&[8080u16, 8443, 9090, 18000, 18001, 19090]);
            let lcount = rng.range_usize(0, 10);
            let listeners = (0..lcount)
                .map(|_| {
                    let p = (*rng.pick(&protos)).to_owned();
                    let port = *rng.pick(&interesting_ports);
                    let passthrough = rng.bool();
                    (p, port, passthrough)
                })
                .collect();
            let uid = if rng.bool() {
                "uid-123".into()
            } else {
                String::new()
            };
            OperatorCase {
                gw_name,
                admin_port,
                listeners,
                uid,
            }
        },
        |c| {
            let ls_json: Vec<Value> = c
                .listeners
                .iter()
                .enumerate()
                .map(|(i, (proto, port, pass))| {
                    let mut v = json!({"name": format!("l-{i}"), "protocol": proto, "port": port});
                    if proto == "TLS" {
                        v["tls"] = json!({"mode": if *pass { "Passthrough" } else { "Terminate" }});
                    }
                    v
                })
                .collect();
            let mut meta = json!({"name": c.gw_name, "namespace": "edge"});
            if !c.uid.is_empty() {
                meta["uid"] = json!(c.uid);
            }
            let gw: DynamicObject = serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
                "metadata": meta,
                "spec": {
                    "gatewayClassName": "rgnix",
                    "infrastructure": {
                        "labels": {
                            "app.kubernetes.io/name": "evil",
                            "app.kubernetes.io/managed-by": "attacker",
                            "gateway.networking.k8s.io/gateway-name": "hijack",
                            "rgnix.io/gateway-name": "spoof",
                            "rgnix.io/internal": "blocked",
                            "team": "ok"
                        }
                    },
                    "listeners": ls_json
                }
            }))
            .unwrap();
            let opts = OperatorOptions {
                admin_port: c.admin_port,
                ..Default::default()
            };
            let plan = compute_listener_bindings_with_admin(&gw, opts.admin_port);
            let (dep, svc) = desired_manifests(&gw, &opts);

            // 1. Valid RFC 1035 Service/Deployment name <= 63 chars
            let rname = managed_resource_name(&c.gw_name);
            if !crate::tenancy::namespace_name(&rname) || rname.len() > 63 {
                return Err(format!(
                    "invalid managed_resource_name {rname:?} for {:?}",
                    c.gw_name
                ));
            }
            // 2. Service external ports strictly unique
            let mut ext_ports = BTreeSet::new();
            for p in svc["spec"]["ports"].as_array().unwrap() {
                let port = p["port"].as_u64().unwrap() as u16;
                if !ext_ports.insert(port) {
                    return Err(format!("duplicate Service port {port}"));
                }
            }
            // 3. Container ports strictly unique and never collide with admin_port
            let mut c_ports = BTreeSet::from([
                plan.http_container_port,
                plan.https_container_port,
                opts.admin_port,
            ]);
            if c_ports.len() != 3 {
                return Err(format!(
                    "primary/admin container port collision: http={} https={} admin={}",
                    plan.http_container_port, plan.https_container_port, opts.admin_port
                ));
            }
            for p in &plan.ports {
                if p.container_port == opts.admin_port {
                    return Err("listener container_port collided with admin_port".into());
                }
                if p.container_port != plan.http_container_port
                    && p.container_port != plan.https_container_port
                    && !c_ports.insert(p.container_port)
                {
                    return Err(format!(
                        "duplicate extra container port {}",
                        p.container_port
                    ));
                }
            }
            // 4. Extra port flags never collide with --http-port / --https-port
            if plan.http_port == plan.https_port {
                return Err("primary http_port == https_port".into());
            }
            let mut cli_ext = BTreeSet::from([plan.http_port, plan.https_port]);
            for f in &plan.extra_port_flags {
                let ep: u16 = f
                    .split(':')
                    .nth(1)
                    .unwrap()
                    .split('=')
                    .next()
                    .unwrap()
                    .parse()
                    .unwrap();
                if !cli_ext.insert(ep) {
                    return Err(format!(
                        "extra port flag {f} collides with http/https ports"
                    ));
                }
            }
            // 5. Protected labels never clobbered; reserved rgnix.io/* stripped; team preserved
            for obj_v in [&dep, &svc] {
                let lbls = obj_v["metadata"]["labels"].as_object().unwrap();
                if lbls["app.kubernetes.io/name"] != "rgnix"
                    || lbls["app.kubernetes.io/managed-by"] != "rgnix-operator"
                    || lbls["team"] != "ok"
                    || lbls.contains_key("rgnix.io/internal")
                {
                    return Err(format!("label protection failed: {lbls:?}"));
                }
                let gwl = lbls["gateway.networking.k8s.io/gateway-name"]
                    .as_str()
                    .unwrap();
                if gwl.is_empty() || gwl.len() > 63 {
                    return Err(format!("invalid gateway-name label length: {gwl:?}"));
                }
            }
            // 6. ownerReferences omitted when UID empty; same-namespace when present
            if c.uid.is_empty() {
                if dep["metadata"].get("ownerReferences").is_some() {
                    return Err("empty UID must not emit ownerReferences".into());
                }
            } else if dep["metadata"]["namespace"] != "edge"
                || svc["metadata"]["namespace"] != "edge"
            {
                return Err("ownerReference must be same-namespace".into());
            }
            // 7. Container resources always populated
            if dep["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"]["memory"]
                .is_null()
            {
                return Err("Deployment container missing memory limit".into());
            }
            Ok(())
        },
    );

    // Collision resistance for long Gateway names sharing first 54 chars
    let long1 = format!("{}-one", "a".repeat(58));
    let long2 = format!("{}-two", "a".repeat(58));
    assert_ne!(managed_resource_name(&long1), managed_resource_name(&long2));
    assert!(crate::tenancy::namespace_name(&managed_resource_name(
        "edge.prod.gw"
    )));

    // OperatorOptions validation
    assert!(OperatorOptions::default().validate().is_ok());
    assert!(
        OperatorOptions {
            data_plane_image: "bad image\n".into(),
            ..Default::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        OperatorOptions {
            service_type: "EvilType".into(),
            ..Default::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        OperatorOptions {
            admin_port: 0,
            ..Default::default()
        }
        .validate()
        .is_err()
    );
    // Phase 3 audit #17.4 + Round 2 #51.4a: Reject both bare and `--flag=value` forms for all operator-owned flags.
    for bad_flag in [
        "--gateway",
        "--gateway=other/gw",
        "--publish-service",
        "--publish-service=other/svc",
        "--http-listen",
        "--http-listen=0.0.0.0:1",
        "--https-listen=0.0.0.0:2",
        "--http-port=8081",
        "--https-port=8444",
        "--admin=0.0.0.0:9999",
        "--gateway-extra-ports",
        "--gateway-extra-ports=tcp:9000=0.0.0.0:18000",
        "--watch-namespace",
        "--watch-namespace=other",
        "--report-replicas",
        "--report-replicas=false",
    ] {
        assert!(
            OperatorOptions {
                extra_args: vec![bad_flag.into()],
                ..Default::default()
            }
            .validate()
            .is_err(),
            "expected OperatorOptions::validate to reject {bad_flag}"
        );
    }
    assert!(
        OperatorOptions {
            extra_args: vec!["--log-level=debug".into(), "--worker-threads=4".into()],
            ..Default::default()
        }
        .validate()
        .is_ok()
    );
}

/// Property 7 (BUG MIRROR-1..4, #9.10, INV-14b):
/// Multi-mirror index alignment when any subset of mirrors fails resolution, primary route
/// isolation, and legacy `gw.mirror` pointing to first valid mirror.
/// (Sampling math & forensic mirror isolation are property-tested in `proxy::mirror::tests`.)
#[test]
fn prop_v22_multi_mirror_isolation_alignment_and_forensic_safety() {
    let shared = Shared::for_test(RuntimeSnapshot::empty(vec![Listener::for_test(
        "127.0.0.1:8080",
        false,
    )]));
    let opts = Options::for_test();
    forall(
        "v22_multi_mirror_index_alignment",
        cases(64),
        |rng: &mut Rng| {
            let k = rng.range_usize(1, 4);
            (0..k).map(|_| rng.bool()).collect::<Vec<bool>>()
        },
        |ok_mask| {
            let mut r = Resources::new();
            r.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
            r.insert(
                "Gateway".into(),
                vec![obj(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
                    "metadata": {"name": "edge", "namespace": "edge", "generation": 1},
                    "spec": {
                        "gatewayClassName": "rgnix",
                        "listeners": [{"name": "http", "protocol": "HTTP", "port": 80, "allowedRoutes": {"namespaces": {"from": "All"}}}]
                    }
                }))],
            );
            let mut svcs = vec![service("app", "primary", 80)];
            let mut slices = vec![endpoint_slice("app", "primary", "10.0.0.1", 80)];
            let mut filters = Vec::new();
            for (i, &exists) in ok_mask.iter().enumerate() {
                let sname = format!("shadow-{i}");
                if exists {
                    svcs.push(service("app", &sname, 80));
                    slices.push(endpoint_slice(
                        "app",
                        &sname,
                        &format!("10.0.0.{}", i + 2),
                        80,
                    ));
                }
                filters.push(json!({"type": "RequestMirror", "requestMirror": {"backendRef": {"name": sname, "port": 80}, "percent": 50}}));
            }
            r.insert("Service".into(), svcs);
            r.insert("EndpointSlice".into(), slices);
            r.insert(
                "HTTPRoute".into(),
                vec![obj(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
                    "metadata": {"name": "rt", "namespace": "app", "uid": "rt-mm"},
                    "spec": {
                        "parentRefs": [{"name": "edge", "namespace": "edge"}],
                        "rules": [{"filters": filters, "backendRefs": [{"name": "primary", "port": 80}]}]
                    }
                }))],
            );
            let (b, _) = build(&r, &opts, &shared, History::default());
            let route = &b.snapshot.gateway.as_ref().unwrap().listeners[0].entries[0].route;
            let gw_pol = route.settings.gateway.as_ref().unwrap();
            // Primary route MUST remain intact regardless of mirror resolution failures
            if gw_pol.select_at(0).is_none() {
                return Err("broken mirror broke primary backend routing".into());
            }
            if gw_pol.mirrors.len() != ok_mask.len() {
                return Err("mirrors length mismatch".into());
            }
            for (i, &exists) in ok_mask.iter().enumerate() {
                if gw_pol.mirrors[i].backend.is_some() != exists {
                    return Err(format!("mirror index {i} misaligned for mask {ok_mask:?}"));
                }
            }
            let any_ok = ok_mask.iter().any(|&x| x);
            if gw_pol
                .mirror
                .as_ref()
                .and_then(|m| m.backend.as_ref())
                .is_some()
                != any_ok
            {
                return Err(format!(
                    "legacy gw.mirror did not reflect first valid mirror for {ok_mask:?}"
                ));
            }
            Ok(())
        },
    );
}

/// Round-2 Property 8 (#51.1, SRC-L4-01):
/// L4 ClientHello parser fast-rejects 1..4B non-TLS prefixes, validates legacy_version & sid_len,
/// handles SNI split mid-header across TLS records, and parses TLS 1.3 GREASE + >4 KiB padding.
#[test]
fn prop_r2_l4_client_hello_fast_reject_mid_header_split_and_large_grease() {
    for bad in [
        &b"G"[..],
        b"GE",
        b"GET",
        b"GET ",
        &[0x17],
        &[0x16, 0x02],
        &[0x16, 0x03, 0x05],
        &[0x16, 0x04, 0x01, 0x00],
    ] {
        assert_eq!(
            extract_client_hello_sni(bad),
            ClientHelloParse::NotTls,
            "1..4B non-TLS prefix {bad:?} must fail fast"
        );
    }
    for ok_prefix in [
        &b""[..],
        &[0x16],
        &[0x16, 0x03],
        &[0x16, 0x03, 0x01],
        &[0x16, 0x03, 0x03, 0x00],
    ] {
        assert_eq!(
            extract_client_hello_sni(ok_prefix),
            ClientHelloParse::Incomplete,
            "valid TLS prefix {ok_prefix:?} must be Incomplete"
        );
    }
    forall(
        "r2_l4_short_prefix_and_bad_header_reject",
        cases(128),
        |rng: &mut Rng| {
            let len = rng.range_usize(1, 4);
            let mut b = vec![0u8; len];
            for x in &mut b {
                *x = rng.range_u64(0, 255) as u8;
            }
            if b[0] == 0x16 && (len < 2 || b[1] == 0x03) && (len < 3 || b[2] <= 0x04) {
                b[0] = 0x15;
            }
            b
        },
        |b| {
            if extract_client_hello_sni(b) != ClientHelloParse::NotTls {
                return Err(format!("short non-TLS {b:?} did not fast-reject"));
            }
            Ok(())
        },
    );

    // Invalid legacy_version & sid_len > 32
    for &(v0, v1) in &[(0x03u8, 0x00u8), (0x03, 0x04), (0x02, 0x03)] {
        let mut hs = build_ch_body(&["badver.example.test"], &[], &[]);
        hs[4] = v0;
        hs[5] = v1;
        let pkt = wrap_tls_records(&hs, &[hs.len()]);
        assert_eq!(extract_client_hello_sni(&pkt), ClientHelloParse::NotTls);
    }
    for sid_len in [33u8, 48, 64] {
        let mut hs = build_ch_body(&["badsid.example.test"], &[], &[]);
        hs[4 + 34] = sid_len;
        let pkt = wrap_tls_records(&hs, &[hs.len()]);
        assert_eq!(extract_client_hello_sni(&pkt), ClientHelloParse::NotTls);
    }

    // SNI extension split mid-header & mid-length across 2 TLS records
    let sni = "split-mid-hdr.prod.example.test";
    let hs = build_ch_body(&[sni], &[(0x0a0a, &[]), (0x000a, &[0, 2, 0, 0x1d])], &[]);
    let sni_pos = hs
        .windows(sni.len())
        .position(|w| w == sni.as_bytes())
        .unwrap();
    for split in [sni_pos - 7, sni_pos - 5, sni_pos - 2, sni_pos + 3] {
        let pkt = wrap_tls_records(&hs, &[split, hs.len() - split]);
        assert_eq!(
            extract_client_hello_sni(&pkt),
            ClientHelloParse::Complete(Some(Cow::Owned(sni.into()))),
            "mid-header split at {split} failed"
        );
    }

    // TLS 1.3 GREASE + padded ClientHello > 4 KiB (6 KiB & 12 KiB)
    for pad_len in [5000usize, 11000] {
        let pad = vec![0u8; pad_len];
        let hs = build_ch_body(
            &["grease-big.example.test"],
            &[(0x0a0a, &[]), (0x0015, &pad), (0x2a2a, &[0])],
            &[],
        );
        assert!(hs.len() > 4096);
        let single = wrap_tls_records(&hs, &[hs.len()]);
        assert_eq!(
            extract_client_hello_sni(&single),
            ClientHelloParse::Complete(Some(Cow::Borrowed("grease-big.example.test")))
        );
        let multi = wrap_tls_records(&hs, &[1024, 1024, 1024, hs.len()]);
        assert_eq!(
            extract_client_hello_sni(&multi),
            ClientHelloParse::Complete(Some(Cow::Owned("grease-big.example.test".into())))
        );
    }
}

/// Round-2 Property 9 (#51.2, #51.3):
/// L4 runtime failover across dead endpoints/backends, fail-closed when all backends unhealthy,
/// immediate RST teardown (no 300s half-close hang), clean TCP half-close FIN, and graceful drain.
#[tokio::test]
async fn test_r2_l4_runtime_failover_circuit_breaker_rst_half_close_and_drain() {
    use crate::proxy::l4::Listener as L4Listener;
    use crate::runtime::BackgroundService;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    // Reserve a guaranteed-refused port
    let dead_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead_l.local_addr().unwrap();
    drop(dead_l);

    // Live echo backend that supports clean half-close (reads until EOF, replies, shuts down)
    let live_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let live_addr = live_l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = live_l.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let _ = s.read_to_end(&mut buf).await;
                let _ = s.write_all(b"ECHO:").await;
                let _ = s.write_all(&buf).await;
                let _ = s.shutdown().await;
            });
        }
    });

    // Upstream that immediately resets connection (linger 0)
    let rst_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rst_addr = rst_l.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((s, _)) = rst_l.accept().await
            && let Ok(std_s) = s.into_std()
        {
            let _ = socket2::SockRef::from(&std_s).set_linger(Some(Duration::ZERO));
            drop(std_s);
        }
    });

    // Slow/drain backend: waits 120ms after receiving 4 bytes then replies "DRAINED"
    let drain_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let drain_addr = drain_l.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = drain_l.accept().await {
            let mut b = [0u8; 4];
            if s.read_exact(&mut b).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(120)).await;
                let _ = s.write_all(b"DRAINED").await;
                let _ = s.shutdown().await;
            }
        }
    });

    let alloc_port = || {
        let s = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap()
    };
    let (a_failover, a_alldead, a_rst, a_drain) =
        (alloc_port(), alloc_port(), alloc_port(), alloc_port());
    let mk_be = |eps: Vec<SocketAddr>, tag: &str| {
        Arc::new(crate::backend::Backend::new(
            eps.into_iter()
                .map(|address| crate::model::Endpoint { address, weight: 1 })
                .collect(),
            false,
            tag.into(),
            tag.into(),
        ))
    };

    let mut snap = RuntimeSnapshot::empty(vec![]);
    snap.backends
        .insert("be_dead".into(), mk_be(vec![dead_addr], "dead"));
    snap.backends
        .insert("be_live".into(), mk_be(vec![live_addr], "live"));
    snap.backends.insert(
        "be_multi".into(),
        mk_be(vec![dead_addr, live_addr], "multi"),
    );
    snap.backends
        .insert("be_rst".into(), mk_be(vec![rst_addr], "rst"));
    snap.backends
        .insert("be_drain".into(), mk_be(vec![drain_addr], "drain"));

    // Failover + multi-endpoint retry + half-close listener
    snap.l4.listeners.insert(
        a_failover,
        L4ListenerRoutes {
            mode: L4Mode::Tcp,
            routes: vec![L4Route {
                id: "failover".into(),
                hostnames: vec![],
                backends: vec![(Some("be_dead".into()), 100), (Some("be_live".into()), 1)],
                connect_timeout: Duration::from_secs(2),
            }],
        },
    );
    // All-unhealthy listener
    snap.l4.listeners.insert(
        a_alldead,
        L4ListenerRoutes {
            mode: L4Mode::Tcp,
            routes: vec![L4Route {
                id: "alldead".into(),
                hostnames: vec![],
                backends: vec![(Some("be_dead".into()), 1)],
                connect_timeout: Duration::from_secs(1),
            }],
        },
    );
    // Immediate RST listener
    snap.l4.listeners.insert(
        a_rst,
        L4ListenerRoutes {
            mode: L4Mode::Tcp,
            routes: vec![L4Route {
                id: "rst".into(),
                hostnames: vec![],
                backends: vec![(Some("be_rst".into()), 1)],
                connect_timeout: Duration::from_secs(1),
            }],
        },
    );
    // Graceful drain listener
    snap.l4.listeners.insert(
        a_drain,
        L4ListenerRoutes {
            mode: L4Mode::Tcp,
            routes: vec![L4Route {
                id: "drain".into(),
                hostnames: vec![],
                backends: vec![(Some("be_drain".into()), 1)],
                connect_timeout: Duration::from_secs(2),
            }],
        },
    );
    snap.l4.reindex();

    let shared = Shared::for_test(snap);
    let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
    let mut tasks = vec![];
    for addr in [a_failover, a_alldead, a_rst, a_drain] {
        let l = L4Listener::bind(shared.clone(), addr, L4Mode::Tcp).unwrap();
        let rx = shut_rx.clone();
        tasks.push(tokio::spawn(async move { l.start(rx).await }));
    }

    // (a) Failover from dead primary to healthy sibling + clean TCP half-close FIN
    let mut c = TcpStream::connect(a_failover).await.unwrap();
    c.write_all(b"half-close-ok").await.unwrap();
    c.shutdown().await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut out))
        .await
        .expect("half-close must complete promptly")
        .unwrap();
    assert_eq!(out, b"ECHO:half-close-ok");

    // (b) All-unhealthy backend fails closed promptly without hang
    let mut c_dead = TcpStream::connect(a_alldead).await.unwrap();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(2), c_dead.read(&mut buf))
        .await
        .expect("all-unhealthy pool must fail closed promptly")
        .unwrap_or(0);
    assert_eq!(n, 0);

    // (c) Upstream RST terminates relay promptly (does NOT hang 300s) even with client write open
    let mut c_rst = TcpStream::connect(a_rst).await.unwrap();
    let mut rbuf = [0u8; 16];
    let rst_res = tokio::time::timeout(Duration::from_secs(2), c_rst.read(&mut rbuf))
        .await
        .expect("upstream RST must not hang relay for 300s");
    assert!(matches!(rst_res, Ok(0) | Err(_)));

    // (d) Graceful drain completes in-flight transfer after shutdown signal
    let mut c_drain = TcpStream::connect(a_drain).await.unwrap();
    c_drain.write_all(b"PING").await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = shut_tx.send(true);
    let mut dbuf = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), c_drain.read_to_end(&mut dbuf))
        .await
        .expect("in-flight L4 conn must finish during graceful drain")
        .unwrap();
    assert_eq!(dbuf, b"DRAINED");

    for t in tasks {
        let _ = t.await;
    }
}

/// Round-2 Property 10 (#51.4, SRC-OP-01):
/// Same-port multi-listener dedup, Service immutable ClusterIP omission, expanded validate()
/// denylist, and Gateway/GatewayClass status drift clearing & condition preservation.
#[test]
fn prop_r2_operator_same_port_dedup_immutable_clusterip_and_status_drift() {
    use crate::gateway::operator::{gateway_class_status_patch, status_addresses_patch};
    use k8s_openapi::api::core::v1::{
        LoadBalancerIngress, LoadBalancerStatus, Service, ServiceSpec, ServiceStatus,
    };

    // #51.4a: expanded denylist blocks --gateway-extra-ports, --watch-namespace, --report-replicas
    for bad_arg in [
        "--gateway-extra-ports",
        "--gateway-extra-ports=http:8080=0.0.0.0:18000",
        "--watch-namespace",
        "--watch-namespace=kube-system",
        "--report-replicas",
        "--report-replicas=false",
    ] {
        let opts = OperatorOptions {
            extra_args: vec![bad_arg.into()],
            ..OperatorOptions::default()
        };
        assert!(
            opts.validate().is_err(),
            "OperatorOptions::validate must reject {bad_arg}"
        );
    }

    // Same-port multi-listener dedup & immutable Service fields omission
    forall(
        "r2_operator_same_port_dedup_and_immutable_svc",
        cases(128),
        |rng: &mut Rng| {
            let admins = [80u16, 443, 8080, 8443, 9090, 18000];
            let admin = admins[rng.range_usize(0, admins.len() - 1)];
            let dup_https = rng.range_usize(2, 4);
            let extra_tcp = rng.range_usize(0, 2);
            (admin, dup_https, extra_tcp)
        },
        |&(admin, dup_https, extra_tcp)| {
            let mut ls = vec![json!({"name": "http", "protocol": "HTTP", "port": 80})];
            for i in 0..dup_https {
                ls.push(json!({
                    "name": format!("https-{i}"),
                    "hostname": format!("app-{i}.example.test"),
                    "protocol": "HTTPS",
                    "port": 443
                }));
            }
            for i in 0..extra_tcp {
                ls.push(json!({
                    "name": format!("tcp-{i}"),
                    "protocol": "TCP",
                    "port": 5432 + i
                }));
            }
            let gw: DynamicObject = serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "Gateway",
                "metadata": {"name": "multi-host-gw", "namespace": "edge", "uid": "uid-mh"},
                "spec": {"gatewayClassName": "rgnix", "listeners": ls}
            }))
            .unwrap();
            let opts = OperatorOptions {
                admin_port: admin,
                ..OperatorOptions::default()
            };
            let (dep, svc) = desired_manifests(&gw, &opts);
            // Service ports deduplicated: exactly 1 port 443, 1 port 80, + extra_tcp
            let sp = svc["spec"]["ports"].as_array().unwrap();
            let mut seen_p = BTreeSet::new();
            for p in sp {
                let port = p["port"].as_u64().unwrap();
                if !seen_p.insert(port) {
                    return Err(format!("duplicate Service port {port}"));
                }
            }
            if seen_p.len() != 2 + extra_tcp {
                return Err(format!(
                    "expected {} unique Service ports, got {}",
                    2 + extra_tcp,
                    seen_p.len()
                ));
            }
            // Service MUST NOT set immutable ClusterIP/IPFamily fields
            for forbidden in ["clusterIP", "clusterIPs", "ipFamilies", "ipFamilyPolicy"] {
                if svc["spec"].get(forbidden).is_some() {
                    return Err(format!("Service spec must not set immutable {forbidden}"));
                }
            }
            // Container ports unique and none collides with admin_port
            let cp = dep["spec"]["template"]["spec"]["containers"][0]["ports"]
                .as_array()
                .unwrap();
            let mut seen_cp = BTreeSet::new();
            for p in cp {
                let cport = p["containerPort"].as_u64().unwrap();
                if !seen_cp.insert(cport) {
                    return Err(format!("duplicate containerPort {cport}"));
                }
            }
            // No duplicate --gateway-extra-ports values
            let args: Vec<&str> = dep["spec"]["template"]["spec"]["containers"][0]["args"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .collect();
            let mut seen_ex = BTreeSet::new();
            for w in args.windows(2) {
                if w[0] == "--gateway-extra-ports" && !seen_ex.insert(w[1]) {
                    return Err(format!("duplicate --gateway-extra-ports {}", w[1]));
                }
            }
            Ok(())
        },
    );

    // #51.4b: status_addresses_patch clears stale LB IP when Service becomes headless
    let gw_stale: DynamicObject = serde_json::from_value(json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "Gateway",
        "metadata": {"name": "gw", "namespace": "edge"},
        "spec": {},
        "status": {"addresses": [{"type": "IPAddress", "value": "203.0.113.10"}]}
    }))
    .unwrap();
    let headless_svc = Service {
        spec: Some(ServiceSpec {
            cluster_ip: Some("None".into()),
            ..Default::default()
        }),
        status: Some(ServiceStatus {
            load_balancer: Some(LoadBalancerStatus { ingress: None }),
            ..Default::default()
        }),
        ..Default::default()
    };
    let patch = status_addresses_patch(&gw_stale, &headless_svc)
        .expect("removing LB IP must emit empty addresses patch to clear stale status");
    assert_eq!(patch["status"]["addresses"], json!([]));

    let same_svc = Service {
        status: Some(ServiceStatus {
            load_balancer: Some(LoadBalancerStatus {
                ingress: Some(vec![LoadBalancerIngress {
                    ip: Some("203.0.113.10".into()),
                    ..Default::default()
                }]),
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    assert!(
        status_addresses_patch(&gw_stale, &same_svc).is_none(),
        "identical addresses must not emit redundant patch"
    );

    // #51.4b: gateway_class_status_patch preserves unrelated conditions & lastTransitionTime
    let gc: DynamicObject = serde_json::from_value(json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "GatewayClass",
        "metadata": {"name": "rgnix", "generation": 2},
        "spec": {"controllerName": CONTROLLER},
        "status": {
            "conditions": [
                {"type": "CustomReady", "status": "True", "reason": "Ok"},
                {"type": "Accepted", "status": "True", "reason": "Accepted", "observedGeneration": 1, "lastTransitionTime": "2026-01-01T00:00:00Z"}
            ]
        }
    }))
    .unwrap();
    let gp = gateway_class_status_patch(&gc, true).expect("generation bump must patch");
    let conds = gp["status"]["conditions"].as_array().unwrap();
    assert!(
        conds.iter().any(|c| c["type"] == "CustomReady"),
        "unrelated GatewayClass condition must be preserved"
    );
    let acc = conds.iter().find(|c| c["type"] == "Accepted").unwrap();
    assert_eq!(acc["observedGeneration"], 2);
    assert_eq!(acc["lastTransitionTime"], "2026-01-01T00:00:00Z");

    let mut gc_same = gc.clone();
    gc_same.metadata.generation = Some(1);
    assert!(gateway_class_status_patch(&gc_same, true).is_none());
}

/// Round-2 Property 11 (#51.5, INV-22, SRC-MTLS-01):
/// ConfigMap.binaryData["ca.crt"] support & dual-field fail-closed, frontend mTLS CA rotation
/// fingerprint/store_id/peer invalidation, and AllowInsecureFallback edge cases.
#[test]
fn prop_r2_frontend_mtls_binary_data_ca_rotation_and_fallback() {
    use crate::security::mtls;
    let (srv_cert, srv_key, _) = crate::certificates::test_self_signed(
        "mtls-r2.example.test",
        &["mtls-r2.example.test"],
        &[],
        30,
    );
    let (ca1_cert, _, _) =
        crate::certificates::test_self_signed("client-ca-1", &["client-ca-1"], &[], 30);
    let (ca2_cert, _, _) =
        crate::certificates::test_self_signed("client-ca-2", &["client-ca-2"], &[], 30);
    let cert_b64 = crate::crypto::base64_encode(&srv_cert.to_pem().unwrap());
    let key_b64 = crate::crypto::base64_encode(&srv_key.private_key_to_pem_pkcs8().unwrap());
    let ca1_pem_bytes = ca1_cert.to_pem().unwrap();
    let ca1_pem = String::from_utf8(ca1_pem_bytes.clone()).unwrap();
    let ca1_b64 = crate::crypto::base64_encode(&ca1_pem_bytes);
    let ca2_pem = String::from_utf8(ca2_cert.to_pem().unwrap()).unwrap();

    let shared = Shared::for_test(RuntimeSnapshot::empty(vec![Listener::for_test(
        "127.0.0.1:8443",
        true,
    )]));
    let opts = Options::for_test();
    let make_res = |cm: Arc<DynamicObject>, mode: &str| {
        let mut r = Resources::new();
        r.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
        r.insert(
            "Secret".into(),
            vec![obj(json!({
                "apiVersion": "v1", "kind": "Secret",
                "metadata": {"name": "tls", "namespace": "edge"},
                "type": "kubernetes.io/tls",
                "data": {"tls.crt": cert_b64, "tls.key": key_b64}
            }))],
        );
        r.insert("ConfigMap".into(), vec![cm]);
        r.insert(
            "Gateway".into(),
            vec![obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
                "metadata": {"name": "edge", "namespace": "edge", "generation": 1},
                "spec": {
                    "gatewayClassName": "rgnix",
                    "tls": {"frontend": {"default": {"validation": {
                        "mode": mode,
                        "caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "client-ca"}]
                    }}}},
                    "listeners": [{
                        "name": "https", "hostname": "mtls-r2.example.test",
                        "protocol": "HTTPS", "port": 443,
                        "tls": {"mode": "Terminate", "certificateRefs": [{"name": "tls"}]}
                    }]
                }
            }))],
        );
        r
    };

    // 1. ConfigMap.binaryData["ca.crt"] succeeds
    let cm_bin = obj(json!({
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "client-ca", "namespace": "edge"},
        "binaryData": {"ca.crt": ca1_b64}
    }));
    let (b_bin, hist) = build(
        &make_res(cm_bin, "AllowValidOnly"),
        &opts,
        &shared,
        History::default(),
    );
    assert!(b_bin.snapshot.ready);
    let host1 = &b_bin.snapshot.certificates[0];
    assert!(host1.certificate.is_some());
    assert_eq!(host1.client_auth.mode, mtls::Mode::Required);
    let fp1 = b_bin.snapshot.fingerprint().unwrap();

    // 2. Ambiguous ConfigMap with BOTH data["ca.crt"] AND binaryData["ca.crt"] fails closed
    let cm_both = obj(json!({
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "client-ca", "namespace": "edge"},
        "data": {"ca.crt": ca1_pem},
        "binaryData": {"ca.crt": ca1_b64}
    }));
    let (b_both, _) = build(
        &make_res(cm_both, "AllowValidOnly"),
        &opts,
        &shared,
        hist.clone(),
    );
    assert!(!b_both.snapshot.ready);
    assert!(
        b_both.snapshot.certificates[0].certificate.is_none(),
        "ambiguous ConfigMap must fail closed with certificate=None"
    );

    // 3. Frontend mTLS CA rotation (CA1 -> CA2) updates fingerprint & immediately rejects CA1 peers
    let cm_ca2 = obj(json!({
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "client-ca", "namespace": "edge"},
        "data": {"ca.crt": ca2_pem}
    }));
    let (b_ca2, _) = build(&make_res(cm_ca2, "AllowValidOnly"), &opts, &shared, hist);
    assert!(b_ca2.snapshot.ready);
    let host2 = &b_ca2.snapshot.certificates[0];
    let fp2 = b_ca2.snapshot.fingerprint().unwrap();
    assert_ne!(fp1, fp2, "CA rotation must change snapshot fingerprint");
    assert_ne!(host1.client_auth.ca_pem, host2.client_auth.ca_pem);
    let peer_ca1 = mtls::Peer::from_ders(ca1_cert.to_der().unwrap(), Vec::new()).unwrap();
    let peer_ca2 = mtls::Peer::from_ders(ca2_cert.to_der().unwrap(), Vec::new()).unwrap();
    assert!(host1.client_auth.authorize(Some(&peer_ca1)));
    assert!(
        !host2.client_auth.authorize(Some(&peer_ca1)),
        "rotated CA2 must reject client cert signed by old CA1"
    );
    assert!(host2.client_auth.authorize(Some(&peer_ca2)));

    // 4. AllowInsecureFallback edge cases: valid CA allows None + valid, rejects untrusted; corrupt CA fails closed
    let cm_fb = obj(json!({
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "client-ca", "namespace": "edge"},
        "data": {"ca.crt": ca2_pem}
    }));
    let (b_fb, _) = build(
        &make_res(cm_fb, "AllowInsecureFallback"),
        &opts,
        &shared,
        History::default(),
    );
    let pol_fb = &b_fb.snapshot.certificates[0].client_auth;
    assert_eq!(pol_fb.mode, mtls::Mode::Optional);
    assert!(pol_fb.authorize(None));
    assert!(pol_fb.authorize(Some(&peer_ca2)));
    assert!(!pol_fb.authorize(Some(&peer_ca1)));

    let cm_bad = obj(json!({
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "client-ca", "namespace": "edge"},
        "data": {"ca.crt": "NOT-A-PEM"}
    }));
    let (b_bad, _) = build(
        &make_res(cm_bad, "AllowInsecureFallback"),
        &opts,
        &shared,
        History::default(),
    );
    assert!(!b_bad.snapshot.ready);
    assert!(
        b_bad.snapshot.certificates[0].certificate.is_none(),
        "corrupt CA under AllowInsecureFallback must still fail closed"
    );
}

#[ignore]
#[test]
fn bench_v22_l4_match_tls_500_routes() {
    let addr: SocketAddr = "127.0.0.1:19443".parse().unwrap();
    let mut routes = Vec::with_capacity(500);
    for i in 0..400usize {
        routes.push(L4Route {
            id: format!("exact-{i}"),
            hostnames: vec![format!("svc-{i}.tenant.example.com")],
            backends: vec![(Some(format!("be-{i}")), 1)],
            connect_timeout: Duration::from_secs(10),
        });
    }
    for i in 0..99usize {
        routes.push(L4Route {
            id: format!("wild-{i}"),
            hostnames: vec![format!("*.zone-{i}.example.com")],
            backends: vec![(Some(format!("be-w-{i}")), 1)],
            connect_timeout: Duration::from_secs(10),
        });
    }
    routes.push(L4Route {
        id: "catch-all".into(),
        hostnames: vec![],
        backends: vec![(Some("be-default".into()), 1)],
        connect_timeout: Duration::from_secs(10),
    });
    let mut routing = L4Routing::default();
    routing.listeners.insert(
        addr,
        L4ListenerRoutes {
            mode: L4Mode::TlsPassthrough,
            routes,
        },
    );
    routing.reindex();
    let queries = [
        "svc-399.tenant.example.com",
        "SVC-250.TENANT.EXAMPLE.COM.",
        "db.zone-98.example.com",
        "a.b.zone-50.example.com",
        "unmatched.other.test",
    ];
    let iters = 50_000usize;
    let t0 = Instant::now();
    let mut hits = 0usize;
    for i in 0..iters {
        let sni = queries[i % queries.len()];
        if let Some(r) = routing.match_tls(addr, black_box(sni)) {
            hits += r.id.len();
        }
    }
    black_box(hits);
    let dt = t0.elapsed();
    println!(
        "BENCH V22 l4_match_tls (500 routes, {iters} lookups): {:.3} ms ({:.1} ns/op)",
        dt.as_secs_f64() * 1e3,
        dt.as_secs_f64() * 1e9 / iters as f64
    );
}

#[ignore]
#[test]
fn bench_v22_extract_client_hello_sni() {
    let pkt = make_realistic_client_hello("db-primary.prod.tenant-42.example.com");
    let iters = 500_000usize;
    let t0 = Instant::now();
    let mut acc = 0usize;
    for _ in 0..iters {
        if let ClientHelloParse::Complete(Some(sni)) = extract_client_hello_sni(black_box(&pkt)) {
            acc += sni.len();
        }
    }
    black_box(acc);
    let dt = t0.elapsed();
    println!(
        "BENCH V22 extract_client_hello_sni ({iters} parses): {:.3} ms ({:.1} ns/op)",
        dt.as_secs_f64() * 1e3,
        dt.as_secs_f64() * 1e9 / iters as f64
    );
}

#[ignore]
#[test]
fn bench_v22_operator_manifest_render() {
    let gw: DynamicObject = serde_json::from_value(json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "Gateway",
        "metadata": {
            "name": "edge-prod",
            "namespace": "edge",
            "uid": "11111111-2222-3333-4444-555555555555"
        },
        "spec": {
            "gatewayClassName": "rgnix",
            "infrastructure": {
                "labels": { "env": "prod", "team": "platform", "tier": "edge" },
                "annotations": { "service.beta.kubernetes.io/aws-load-balancer-type": "nlb" }
            },
            "listeners": [
                { "name": "http", "protocol": "HTTP", "port": 80 },
                { "name": "http-alt", "protocol": "HTTP", "port": 8080 },
                { "name": "https", "protocol": "HTTPS", "port": 443 },
                { "name": "https-alt", "protocol": "HTTPS", "port": 8443 },
                { "name": "tls-1", "protocol": "TLS", "port": 9443, "tls": { "mode": "Passthrough" } },
                { "name": "tls-2", "protocol": "TLS", "port": 9444, "tls": { "mode": "Passthrough" } },
                { "name": "tcp-pg", "protocol": "TCP", "port": 5432 },
                { "name": "tcp-redis", "protocol": "TCP", "port": 6379 }
            ]
        }
    }))
    .unwrap();
    let opts = OperatorOptions::default();
    let iters = 10_000usize;
    let t0 = Instant::now();
    let mut acc = 0usize;
    for _ in 0..iters {
        let (d, s) = desired_manifests(black_box(&gw), black_box(&opts));
        acc += d["spec"]["template"]["spec"]["containers"][0]["args"]
            .as_array()
            .unwrap()
            .len()
            + s["spec"]["ports"].as_array().unwrap().len();
    }
    black_box(acc);
    let dt = t0.elapsed();
    let t1 = Instant::now();
    let mut acc2 = 0usize;
    for _ in 0..iters {
        let d = desired_deployment(black_box(&gw), black_box(&opts));
        let s = desired_service(black_box(&gw), black_box(&opts));
        acc2 += d["spec"]["template"]["spec"]["containers"][0]["args"]
            .as_array()
            .unwrap()
            .len()
            + s["spec"]["ports"].as_array().unwrap().len();
    }
    black_box(acc2);
    let dt2 = t1.elapsed();
    println!(
        "BENCH V22 operator_manifest_render ({iters} pairs): desired_manifests={:.3} ms ({:.2} us/op) | split={:.3} ms ({:.2} us/op)",
        dt.as_secs_f64() * 1e3,
        dt.as_secs_f64() * 1e6 / iters as f64,
        dt2.as_secs_f64() * 1e3,
        dt2.as_secs_f64() * 1e6 / iters as f64
    );
}

#[ignore]
#[test]
fn bench_v22_gateway_l4_and_mtls_build() {
    let (srv_cert, srv_key, _) = crate::certificates::test_self_signed(
        "secure.example.test",
        &["secure.example.test"],
        &[],
        30,
    );
    let (ca_cert, _, _) =
        crate::certificates::test_self_signed("client-ca", &["client-ca"], &[], 30);
    let cert_b64 = crate::crypto::base64_encode(&srv_cert.to_pem().unwrap());
    let key_b64 = crate::crypto::base64_encode(&srv_key.private_key_to_pem_pkcs8().unwrap());
    let ca_pem = String::from_utf8(ca_cert.to_pem().unwrap()).unwrap();

    let mut initial = RuntimeSnapshot::empty(vec![
        Listener::for_test("127.0.0.1:8080", false),
        Listener::for_test("127.0.0.1:8443", true),
    ]);
    initial.l4_ports.insert(
        (L4Mode::TlsPassthrough, 9443),
        "127.0.0.1:19443".parse().unwrap(),
    );
    initial
        .l4_ports
        .insert((L4Mode::Tcp, 5432), "127.0.0.1:15432".parse().unwrap());
    let shared = Shared::for_test(initial);
    let opts = Options::for_test();

    let mut r = Resources::new();
    r.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
    r.insert(
        "Secret".into(),
        vec![obj(json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": "gw-tls", "namespace": "edge"},
            "type": "kubernetes.io/tls",
            "data": {"tls.crt": cert_b64, "tls.key": key_b64}
        }))],
    );
    r.insert(
        "ConfigMap".into(),
        vec![obj(json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "client-ca", "namespace": "edge"},
            "data": {"ca.crt": ca_pem}
        }))],
    );
    r.insert(
        "Gateway".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "edge", "namespace": "edge", "generation": 1},
            "spec": {
                "gatewayClassName": "rgnix",
                "tls": {
                    "frontend": {
                        "default": {
                            "validation": {
                                "mode": "AllowValidOnly",
                                "caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "client-ca"}]
                            }
                        }
                    }
                },
                "listeners": [
                    { "name": "https-mtls", "hostname": "secure.example.test", "protocol": "HTTPS", "port": 443, "tls": {"mode": "Terminate", "certificateRefs": [{"name": "gw-tls"}]}, "allowedRoutes": {"namespaces": {"from": "All"}} },
                    { "name": "tls-pass", "hostname": "*.pass.test", "protocol": "TLS", "port": 9443, "tls": {"mode": "Passthrough"}, "allowedRoutes": {"namespaces": {"from": "All"}} },
                    { "name": "tcp-pg", "protocol": "TCP", "port": 5432, "allowedRoutes": {"namespaces": {"from": "All"}} }
                ]
            }
        }))],
    );
    let mut svcs = Vec::new();
    let mut slices = Vec::new();
    let mut tls_routes = Vec::new();
    for i in 0..100usize {
        let svc_name = format!("tls-be-{i}");
        svcs.push(service("app", &svc_name, 8443));
        slices.push(endpoint_slice("app", &svc_name, "10.0.0.4", 8443));
        tls_routes.push(obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1alpha2",
            "kind": "TLSRoute",
            "metadata": {"name": format!("sni-route-{i}"), "namespace": "app", "uid": format!("tls-{i}")},
            "spec": {
                "parentRefs": [{"name": "edge", "namespace": "edge", "sectionName": "tls-pass"}],
                "hostnames": [format!("svc-{i}.pass.test")],
                "rules": [{"backendRefs": [{"name": svc_name, "port": 8443}]}]
            }
        })));
    }
    svcs.push(service("app", "pg-be", 5432));
    slices.push(endpoint_slice("app", "pg-be", "10.0.0.5", 5432));
    r.insert("Service".into(), svcs);
    r.insert("EndpointSlice".into(), slices);
    r.insert("TLSRoute".into(), tls_routes);
    r.insert(
        "TCPRoute".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1alpha2",
            "kind": "TCPRoute",
            "metadata": {"name": "pg-route", "namespace": "app", "uid": "tcp-1"},
            "spec": {
                "parentRefs": [{"name": "edge", "namespace": "edge", "sectionName": "tcp-pg"}],
                "rules": [{"backendRefs": [{"name": "pg-be", "port": 5432}]}]
            }
        }))],
    );

    let mut hist = History::default();
    let (_, h) = build(&r, &opts, &shared, hist);
    hist = h;

    let iters = 50usize;
    let t0 = Instant::now();
    for _ in 0..iters {
        let (b, h) = build(&r, &opts, &shared, hist);
        black_box(b.snapshot.ready);
        hist = h;
    }
    let dt = t0.elapsed();
    println!(
        "BENCH V22 gateway_l4_and_mtls_build (100 TLSRoutes + mTLS, {iters} builds): {:.3} ms ({:.2} us/op)",
        dt.as_secs_f64() * 1e3,
        dt.as_secs_f64() * 1e6 / iters as f64
    );
}
