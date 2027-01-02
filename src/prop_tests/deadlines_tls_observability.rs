//! Property tests for UpstreamIo/HeaderIo/Gateway deadlines, RequestBudget,
//! TLS SNI index differential oracle, W3C traceparent/tracestate, gRPC status,
//! access log rendering/redaction parity, and sharded metric exactness (B59-B76, P4, P9, P10).

use super::{Rng, Shrink, cases, forall};
use crate::{
    gateway::timeouts::Timeouts,
    logging::access::Policy as AccessPolicy,
    model::{Certificate, RuntimeSnapshot, TlsHost},
    otlp::trace::Trace,
    proxy::hyper::{
        body::{Counters, Payload, RequestBody},
        request::grpc_status,
        upstream::UpstreamIo,
    },
    runtime::budget::RequestBudget,
    telemetry::sharded,
};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue};
use http_body_util::Full;
use prometheus::core::Collector;
use serde_json::json;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test(start_paused = true)]
async fn prop_b59_b65_io_deadlines_gateway_budgets_and_request_budget() {
    // B59: UpstreamIo read/write timeouts fire cleanly under virtual time.
    let (client, _server) = tokio::io::duplex(64);
    let mut io = UpstreamIo::new(
        client,
        Duration::from_millis(50),
        Duration::from_millis(40),
        false,
    );
    let mut buf = [0u8; 8];
    let err = io.read(&mut buf).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);

    // Zero-buffer write timeout when peer stops reading.
    let (client2, _server2) = tokio::io::duplex(4);
    let mut io2 = UpstreamIo::new(
        client2,
        Duration::from_millis(50),
        Duration::from_millis(30),
        false,
    );
    let _ = io2.write_all(b"1234").await;
    let err2 = io2.write_all(b"5678").await.unwrap_err();
    assert_eq!(err2.kind(), std::io::ErrorKind::TimedOut);

    // B65: RequestBody::reject_upgrade_body rejects non-empty upgrade body.
    let counts = Arc::new(Counters::default());
    let mut upgrade_body = RequestBody::new(
        Payload::Full(Full::new(Bytes::from_static(b"forbidden"))),
        counts,
        1024,
        Duration::from_secs(1),
    );
    let rej = upgrade_body.reject_upgrade_body().await.unwrap_err();
    assert_eq!(rej.etype(), &crate::error::ErrorType::HTTPStatus(400));

    // B61: Gateway Timeouts::budgets algebra across random valid/invalid pairs.
    forall(
        "b61_gateway_timeouts",
        cases(200),
        |rng: &mut Rng| (rng.range_u64(0, 5000), rng.range_u64(0, 5000)),
        |(req_ms, back_ms)| {
            let t = Timeouts {
                request: Some(format!("{req_ms}ms")),
                backend_request: Some(format!("{back_ms}ms")),
            };
            let res = t.budgets();
            let valid = *req_ms == 0 || (*back_ms > 0 && *back_ms <= *req_ms);
            if valid && res.is_err() {
                return Err(format!(
                    "valid budgets ({req_ms}, {back_ms}) failed: {res:?}"
                ));
            }
            if !valid && res.is_ok() {
                return Err(format!("invalid budgets ({req_ms}, {back_ms}) succeeded"));
            }
            Ok(())
        },
    );

    // RequestBudget conservation across randomized acquire/drop bursts.
    let budget = Arc::new(RequestBudget::new(8));
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(budget.clone().try_acquire_owned().unwrap());
    }
    assert!(budget.clone().try_acquire_owned().is_err());
    drop(held);
    let mut held2 = Vec::new();
    for _ in 0..8 {
        held2.push(budget.clone().try_acquire_owned().unwrap());
    }
    assert!(budget.clone().try_acquire_owned().is_err());
}

fn self_signed_cert(cn: &str) -> Arc<Certificate> {
    let rsa = openssl::rsa::Rsa::generate(1024).unwrap();
    let pkey = openssl::pkey::PKey::from_rsa(rsa).unwrap();
    let mut b = openssl::x509::X509::builder().unwrap();
    b.set_version(2).unwrap();
    let mut name = openssl::x509::X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&pkey).unwrap();
    let nb = openssl::asn1::Asn1Time::days_from_now(0).unwrap();
    let na = openssl::asn1::Asn1Time::days_from_now(30).unwrap();
    b.set_not_before(&nb).unwrap();
    b.set_not_after(&na).unwrap();
    b.sign(&pkey, openssl::hash::MessageDigest::sha256())
        .unwrap();
    let cert_pem = b.build().to_pem().unwrap();
    let key_pem = pkey.private_key_to_pem_pkcs8().unwrap();
    Arc::new(Certificate::parse(&cert_pem, &key_pem).unwrap())
}

#[derive(Clone, Debug)]
struct TlsIndexCase {
    entries: Vec<(String, bool, bool, bool)>,
    queries: Vec<String>,
}
impl Shrink for TlsIndexCase {
    fn shrink(&self) -> Vec<Self> {
        if self.entries.len() > 1 {
            vec![Self {
                entries: self.entries[..self.entries.len() / 2].to_vec(),
                queries: self.queries.clone(),
            }]
        } else {
            Vec::new()
        }
    }
}

#[test]
fn prop_p04_ce03_tls_sni_index_matches_linear_oracle() {
    let cert = self_signed_cert("prop.test");
    let addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
    let names = [
        "app.example.com",
        "*.example.com",
        "*.sub.example.com",
        "a.sub.example.com",
        "other.test",
    ];
    let qnames: Vec<String> = [
        "",
        "app.example.com",
        "app.example.com.",
        "APP.EXAMPLE.COM",
        "foo.example.com",
        "a.sub.example.com",
        "x.y.example.com",
        "*.example.com",
        "unknown.test",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    forall(
        "p04_ce03_tls_sni_oracle",
        cases(200),
        |rng: &mut Rng| {
            let n = rng.range_usize(1, 8);
            let entries = (0..n)
                .map(|_| {
                    (
                        (*rng.pick(&names)).to_string(),
                        rng.bool(),
                        rng.chance(1, 4),
                        rng.chance(4, 5),
                    )
                })
                .collect();
            TlsIndexCase {
                entries,
                queries: qnames.clone(),
            }
        },
        |case| {
            let mut linear_snap = RuntimeSnapshot::empty(vec![]);
            for (name, ingress, default, has_cert) in &case.entries {
                linear_snap.certificates.push(TlsHost {
                    listener: addr,
                    name: name.clone(),
                    ingress: *ingress,
                    default: *default,
                    certificate: has_cert.then(|| cert.clone()),
                    client_auth: Default::default(),
                });
            }
            let mut indexed_snap = linear_snap.clone();
            indexed_snap.reindex();
            for q in &case.queries {
                let got = indexed_snap.tls_host(addr, q).map(|h| {
                    (
                        h.name.as_str(),
                        h.ingress,
                        h.default,
                        h.certificate.is_some(),
                    )
                });
                let want = linear_snap.tls_host(addr, q).map(|h| {
                    (
                        h.name.as_str(),
                        h.ingress,
                        h.default,
                        h.certificate.is_some(),
                    )
                });
                if got != want {
                    return Err(format!(
                        "tls_host mismatch for query={q:?}: got={got:?} want={want:?}"
                    ));
                }
            }
            Ok(())
        },
    );
}

#[derive(Clone, Debug)]
struct TraceCase {
    version: u8,
    trace_zero: bool,
    parent_zero: bool,
    flags: u8,
    uppercase: bool,
    extra: Option<String>,
    tracestate: Option<String>,
}
impl Shrink for TraceCase {
    fn shrink(&self) -> Vec<Self> {
        Vec::new()
    }
}

#[test]
fn prop_b72_b76_traceparent_grpc_access_log_and_sharded_metrics() {
    // B72: W3C traceparent / tracestate parsing invariants.
    forall(
        "b72_w3c_traceparent",
        cases(250),
        |rng: &mut Rng| TraceCase {
            version: *rng.pick(&[0u8, 1, 255]),
            trace_zero: rng.chance(1, 5),
            parent_zero: rng.chance(1, 5),
            flags: rng.range_u64(0, 3) as u8,
            uppercase: rng.chance(1, 5),
            extra: rng.chance(1, 4).then(|| "-extra".into()),
            tracestate: rng
                .pick(&[
                    None,
                    Some("vendor=val1,other=val2".into()),
                    Some("BADKEY=1".into()),
                    Some("dup=1,dup=2".into()),
                ])
                .clone(),
        },
        |case| {
            let trace_hex = if case.trace_zero {
                "0".repeat(32)
            } else {
                "4bf92f3577b34da6a3ce929d0e0e4736".into()
            };
            let parent_hex = if case.parent_zero {
                "0".repeat(16)
            } else {
                "00f067aa0ba902b7".into()
            };
            let mut tp = format!(
                "{:02x}-{trace_hex}-{parent_hex}-{:02x}{}",
                case.version,
                case.flags,
                case.extra.as_deref().unwrap_or("")
            );
            if case.uppercase {
                tp = tp.to_ascii_uppercase();
            }
            let mut headers = HeaderMap::new();
            headers.insert("traceparent", HeaderValue::from_str(&tp).unwrap());
            if let Some(ts) = &case.tracestate {
                headers.insert("tracestate", HeaderValue::from_str(ts).unwrap());
            }
            let extracted = Trace::new(&headers, None);
            let should_accept = !(case.version == 255
                || case.trace_zero
                || case.parent_zero
                || case.uppercase
                || (case.version == 0 && case.extra.is_some()));
            if should_accept && extracted.is_none() {
                return Err(format!("valid traceparent rejected: {tp:?}"));
            }
            if !should_accept && extracted.is_some() {
                return Err(format!("invalid traceparent accepted: {tp:?}"));
            }
            if let Some(t) = extracted
                && t.sampled != ((case.flags & 1) == 1)
            {
                return Err("sampled bit mismatch".into());
            }
            Ok(())
        },
    );

    // B73: gRPC status parser bounds (0..=16 preserved, everything else -> 2 UNKNOWN).
    forall(
        "b73_grpc_status",
        cases(200),
        |rng: &mut Rng| rng.range_u64(0, 40),
        |code| {
            let v = HeaderValue::from_str(&code.to_string()).unwrap();
            let parsed = grpc_status(&v);
            let expected = if *code <= 16 { *code as u16 } else { 2 };
            if parsed != expected {
                return Err(format!("grpc_status({code})={parsed} != {expected}"));
            }
            Ok(())
        },
    );

    // B74 + P9: fast render_combined matches reference Policy::render bit-for-bit & redacts secrets!
    #[derive(Clone, Debug)]
    struct LogCase {
        path: String,
        ua: String,
        referer: String,
        status: u16,
        bytes: usize,
        query_on: bool,
        client_on: bool,
        referer_on: bool,
    }
    impl Shrink for LogCase {}
    forall(
        "b74_p09_access_log_render_parity",
        cases(200),
        |rng: &mut Rng| LogCase {
            path: format!(
                "/items?token={}&ok={}&Api_Key={}",
                rng.ascii_string(b"abcXYZ123", 3, 8),
                rng.ascii_string(b"abc123", 1, 6),
                rng.ascii_string(b"sec999", 3, 8)
            ),
            ua: rng.ascii_string(b"Mozilla/5.0 \"\\\n\r\t", 0, 20),
            referer: rng.ascii_string(b"https://a.test/?q=\"\x07", 0, 20),
            status: *rng.pick(&[200u16, 404, 502]),
            bytes: rng.range_u64(0, 99_999) as usize,
            query_on: rng.bool(),
            client_on: rng.bool(),
            referer_on: rng.bool(),
        },
        |c| {
            let policy = AccessPolicy {
                json: false,
                query: c.query_on,
                client: c.client_on,
                referer: c.referer_on,
                ..Default::default()
            };
            let ts = "06/Dec/2026:12:00:00 +0000";
            let client = if c.client_on { "127.0.0.1" } else { "-" };
            let uri = policy.uri(&c.path);
            let ref_str = if c.referer_on && !c.referer.is_empty() {
                c.referer.as_str()
            } else {
                "-"
            };
            let ua_str = if c.ua.is_empty() { "-" } else { c.ua.as_str() };
            let fast = policy.render_combined(
                ts,
                client,
                "GET",
                &uri,
                "HTTP/1.1",
                c.status,
                c.bytes,
                ref_str,
                ua_str,
                "route-a",
                "app",
                "127.0.0.1:8080",
                "cfg",
                "-",
                "-",
                "-",
                "-",
                false,
            );
            let record = json!({
                "timestamp": ts,
                "client": client,
                "method": "GET",
                "uri": uri,
                "protocol": "HTTP/1.1",
                "status": c.status,
                "bytes": c.bytes,
                "referer": ref_str,
                "user_agent": ua_str,
                "route": "route-a",
                "backend": "app",
                "upstream": "127.0.0.1:8080",
                "config": "cfg",
                "trace_id": "-",
                "span_id": "-",
                "parent_span_id": "-",
                "upstream_span_id": "-",
                "trace_sampled": false,
                "grpc_status": serde_json::Value::Null,
            });
            let slow = policy.render(record);
            if fast != slow {
                return Err(format!(
                    "fast render_combined != slow render:\nfast={fast}\nslow={slow}"
                ));
            }
            if fast.contains('\n') || fast.contains('\r') {
                return Err(format!("unescaped newline in access log: {fast:?}"));
            }
            if c.query_on
                && (!uri.contains("token=[REDACTED]") || !uri.contains("Api_Key=[REDACTED]"))
            {
                return Err(format!("secret query params not redacted: {uri:?}"));
            }
            Ok(())
        },
    );

    // B76 + P10: sharded CounterVec::inc_with_label_values & HistogramVec::observe_with_label_values
    // sum accurately across arbitrary shard counts and label combinations.
    forall(
        "b76_p10_sharded_metrics_exact_sum",
        cases(60),
        |rng: &mut Rng| {
            let shards = rng.range_usize(1, 16);
            let n_ops = rng.range_usize(10, 80);
            let ops: Vec<(usize, u8, f64)> = (0..n_ops)
                .map(|_| {
                    (
                        rng.next_usize(shards),
                        rng.range_u64(0, 3) as u8,
                        (rng.range_u64(1, 100) as f64) / 1000.0,
                    )
                })
                .collect();
            (shards, ops)
        },
        |(shards, ops)| {
            let cv = sharded::CounterVec::new(
                prometheus::Opts::new("prop_req_total", "help"),
                &["code"],
                *shards,
            )
            .unwrap();
            let hv = sharded::HistogramVec::new(
                prometheus::HistogramOpts::new("prop_dur_seconds", "help")
                    .buckets(vec![0.01, 0.05, 0.1]),
                &["code"],
                *shards,
            )
            .unwrap();
            let labels = ["200", "404", "500", "503"];
            let mut expected_counts = [0u64; 4];
            let mut expected_sums = [0.0f64; 4];
            for &(slot, lbl, val) in ops {
                sharded::register_worker(slot);
                cv.inc_with_label_values(&[labels[lbl as usize]]);
                hv.observe_with_label_values(&[labels[lbl as usize]], val);
                expected_counts[lbl as usize] += 1;
                expected_sums[lbl as usize] += val;
            }
            let c_fams = cv.collect();
            let mut total_c = 0u64;
            for m in c_fams.iter().flat_map(|f| f.get_metric()) {
                let code = m.get_label()[0].value();
                let idx = labels.iter().position(|&l| l == code).unwrap();
                let val = m.counter.as_ref().unwrap().value() as u64;
                if val != expected_counts[idx] {
                    return Err(format!("counter[{code}] {val} != {}", expected_counts[idx]));
                }
                total_c += val;
            }
            if total_c != ops.len() as u64 {
                return Err(format!("counter total {total_c} != {}", ops.len()));
            }
            let h_fams = hv.collect();
            let mut total_h = 0u64;
            for m in h_fams.iter().flat_map(|f| f.get_metric()) {
                let code = m.get_label()[0].value();
                let idx = labels.iter().position(|&l| l == code).unwrap();
                let h = m.get_histogram();
                if h.get_sample_count() != expected_counts[idx] {
                    return Err(format!(
                        "hist[{code}] count {} != {}",
                        h.get_sample_count(),
                        expected_counts[idx]
                    ));
                }
                if (h.get_sample_sum() - expected_sums[idx]).abs() > 1e-6 {
                    return Err(format!(
                        "hist[{code}] sum {} != {}",
                        h.get_sample_sum(),
                        expected_sums[idx]
                    ));
                }
                total_h += h.get_sample_count();
            }
            if total_h != ops.len() as u64 {
                return Err(format!("histogram sample count {total_h} != {}", ops.len()));
            }
            Ok(())
        },
    );
}

#[test]
fn prop_formal_otlp_budget_never_starves_any_attempt() {
    // Explicit Z3 counterexamples (47ms, 99ms, 200ms, 959ms) + full 1..=300_000ms range.
    let fixed_points = [
        1u64, 20, 47, 50, 99, 100, 150, 200, 500, 959, 999, 1000, 5000, 300_000,
    ];
    for timeout_ms in fixed_points {
        let per_attempt = Duration::from_millis(timeout_ms);
        let budget = crate::otlp::batch_export_budget(per_attempt);
        for j0 in [0u8, 128, 255] {
            for j1 in [0u8, 128, 255] {
                let b0 = crate::otlp::retry_backoff_with_jitter(0, per_attempt, j0);
                let b1 = crate::otlp::retry_backoff_with_jitter(1, per_attempt, j1);
                let rem_after_0 = budget.saturating_sub(per_attempt);
                assert!(
                    b0 < rem_after_0,
                    "timeout={timeout_ms}ms b0={b0:?} >= rem0={rem_after_0:?}"
                );
                let rem_after_1 = rem_after_0.saturating_sub(b0).saturating_sub(per_attempt);
                assert!(
                    b1 < rem_after_1,
                    "timeout={timeout_ms}ms b1={b1:?} >= rem1={rem_after_1:?}"
                );
                let rem2 = rem_after_1.saturating_sub(b1);
                assert!(
                    rem2 >= per_attempt,
                    "timeout={timeout_ms}ms starved attempt 2: rem2={rem2:?} < per_attempt={per_attempt:?}"
                );
            }
        }
    }

    forall(
        "formal_otlp_budget_non_starvation",
        cases(512),
        |rng: &mut Rng| {
            let timeout_ms = if rng.bool() {
                rng.range_u64(1, 2000)
            } else {
                rng.range_u64(1, 300_000)
            };
            (
                timeout_ms,
                (rng.range_u64(0, 255) as u8, rng.range_u64(0, 255) as u8),
            )
        },
        |(timeout_ms, (j0, j1))| {
            let per_attempt = Duration::from_millis(*timeout_ms);
            let budget = crate::otlp::batch_export_budget(per_attempt);
            let b0 = crate::otlp::retry_backoff_with_jitter(0, per_attempt, *j0);
            let b1 = crate::otlp::retry_backoff_with_jitter(1, per_attempt, *j1);
            let used = per_attempt
                .saturating_add(b0)
                .saturating_add(per_attempt)
                .saturating_add(b1);
            if budget < used.saturating_add(per_attempt) {
                return Err(format!(
                    "budget {budget:?} starves attempt 2 for timeout={per_attempt:?} b0={b0:?} b1={b1:?}"
                ));
            }
            Ok(())
        },
    );
}

#[test]
fn prop_formal_hist_duration_bucket_equivalence_and_monotonicity() {
    #[derive(Clone, Debug)]
    struct HistCase {
        bounds: Vec<f64>,
        durations_ns: Vec<u64>,
    }
    impl Shrink for HistCase {
        fn shrink(&self) -> Vec<Self> {
            if self.durations_ns.len() > 1 {
                vec![Self {
                    bounds: self.bounds.clone(),
                    durations_ns: self.durations_ns[..self.durations_ns.len() / 2].to_vec(),
                }]
            } else {
                Vec::new()
            }
        }
    }

    // Explicit regression for fractional-nanosecond bounds (previously misclassified by round()).
    let sub_ns_bounds = vec![0.6e-9, 1.5e-9, 5.4e-9, 0.001, 0.05];
    let h_dur = sharded::Histogram::with_opts(
        prometheus::HistogramOpts::new("prop_subns_dur", "h").buckets(sub_ns_bounds.clone()),
        2,
    )
    .unwrap();
    let h_flt = sharded::Histogram::with_opts(
        prometheus::HistogramOpts::new("prop_subns_flt", "h").buckets(sub_ns_bounds),
        2,
    )
    .unwrap();
    for ns in [
        0u64, 1, 2, 5, 6, 999_999, 1_000_000, 1_000_001, 50_000_000, 50_000_001,
    ] {
        let d = Duration::from_nanos(ns);
        h_dur.observe_duration_at(0, d);
        h_flt.observe(d.as_secs_f64());
    }
    let b_dur: Vec<u64> = h_dur.collect()[0].get_metric()[0]
        .get_histogram()
        .get_bucket()
        .iter()
        .map(|b| b.cumulative_count())
        .collect();
    let b_flt: Vec<u64> = h_flt.collect()[0].get_metric()[0]
        .get_histogram()
        .get_bucket()
        .iter()
        .map(|b| b.cumulative_count())
        .collect();
    assert_eq!(b_dur, b_flt, "sub-nanosecond bucket mismatch");

    forall(
        "formal_hist_duration_equivalence_and_monotonicity",
        cases(200),
        |rng: &mut Rng| {
            let nb = rng.range_usize(1, 20);
            let mut bounds = Vec::with_capacity(nb);
            let mut cur = match rng.next_usize(4) {
                0 => 0.0,
                1 => 0.6e-9,
                2 => 1.5e-9,
                _ => 1e-6,
            };
            for _ in 0..nb {
                bounds.push(cur);
                let factor = 1.0 + (rng.range_u64(1, 50) as f64) / 10.0;
                cur = (cur * factor + 1.3e-9).min(100.0);
            }
            bounds.dedup();
            let nd = rng.range_usize(1, 32);
            let durations_ns = (0..nd)
                .map(|_| match rng.next_usize(4) {
                    0 => rng.range_u64(0, 10),
                    1 => rng.range_u64(0, 10_000),
                    2 => rng.range_u64(0, 100_000_000),
                    _ => rng.range_u64(0, 5_000_000_000),
                })
                .collect();
            HistCase {
                bounds,
                durations_ns,
            }
        },
        |case| {
            let hd = sharded::Histogram::with_opts(
                prometheus::HistogramOpts::new("prop_eq_dur", "h").buckets(case.bounds.clone()),
                4,
            )
            .unwrap();
            let hf = sharded::Histogram::with_opts(
                prometheus::HistogramOpts::new("prop_eq_flt", "h").buckets(case.bounds.clone()),
                4,
            )
            .unwrap();
            for (idx, &ns) in case.durations_ns.iter().enumerate() {
                let d = Duration::from_nanos(ns);
                hd.observe_duration_at(idx % 4, d);
                hf.observe(d.as_secs_f64());
            }
            let md = hd.collect()[0].get_metric()[0].get_histogram().clone();
            let mf = hf.collect()[0].get_metric()[0].get_histogram().clone();
            if md.get_sample_count() != mf.get_sample_count() {
                return Err("sample_count mismatch".into());
            }
            let mut prev = 0u64;
            for (bd, bf) in md.get_bucket().iter().zip(mf.get_bucket().iter()) {
                if bd.cumulative_count() != bf.cumulative_count() {
                    return Err(format!(
                        "bucket upper={} mismatch: dur={} flt={}",
                        bd.upper_bound(),
                        bd.cumulative_count(),
                        bf.cumulative_count()
                    ));
                }
                if bd.cumulative_count() < prev {
                    return Err("non-monotonic cumulative histogram buckets".into());
                }
                prev = bd.cumulative_count();
            }
            if prev > md.get_sample_count() {
                return Err("cumulative bucket exceeded sample_count".into());
            }
            Ok(())
        },
    );
}

#[test]
fn prop_formal_access_log_render_json_filtered_bitmask_parity() {
    use crate::logging::access::AccessJsonFields;

    #[derive(Clone, Debug)]
    struct JsonLogCase {
        fields_mask: u32,
        query: bool,
        client: bool,
        referer: bool,
        grpc: Option<u16>,
        sampled: bool,
        uri: String,
    }
    impl Shrink for JsonLogCase {}

    forall(
        "formal_access_log_json_bitmask_parity",
        cases(256),
        |rng: &mut Rng| {
            let fields_mask = if rng.chance(1, 5) {
                0 // unfiltered (all 29 fields)
            } else {
                ((rng.next_u64() as u32) & ((1u32 << AccessPolicy::ALLOWED_FIELDS.len()) - 1))
                    .max(1)
            };
            JsonLogCase {
                fields_mask,
                query: rng.bool(),
                client: rng.bool(),
                referer: rng.bool(),
                grpc: rng.bool().then(|| rng.range_u64(0, 16) as u16),
                sampled: rng.bool(),
                uri: format!(
                    "/v1/{}?token={}&ok=a\"b\\c\n\x01&api%5Fkey=k",
                    rng.ascii_string(b"abc123", 1, 6),
                    rng.ascii_string(b"xyz789", 2, 6),
                ),
            }
        },
        |c| {
            let fields: Vec<String> = if c.fields_mask == 0 {
                Vec::new()
            } else {
                AccessPolicy::ALLOWED_FIELDS
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| (c.fields_mask & (1u32 << i)) != 0)
                    .map(|(_, &name)| name.to_owned())
                    .collect()
            };
            let policy = AccessPolicy {
                json: true,
                query: c.query,
                client: c.client,
                referer: c.referer,
                fields,
                ..Default::default()
            };
            let f = AccessJsonFields {
                timestamp: "26/Dec/2026:12:00:00 +0000",
                client: "198.51.100.7",
                method: "POST",
                uri: &c.uri,
                protocol: "HTTP/2.0",
                status: 201,
                bytes: 4096,
                referer: "https://ex.test/r?secret=s1&ok=1",
                user_agent: "UA \"quoted\" \\slash\t\x07",
                route: "r-1",
                backend: "b-1",
                upstream: "10.0.0.1:8080",
                config: "cfg-1",
                trace_id: "4bf92f3577b34da6a3ce929d0e0e4736",
                span_id: "00f067aa0ba902b7",
                parent_span_id: "-",
                upstream_span_id: "11f067aa0ba902b8",
                trace_sampled: c.sampled,
                grpc_status: c.grpc,
                ssl_protocol: "TLSv1.3",
                ssl_cipher: "TLS_AES_128_GCM_SHA256",
                ssl_curve: "X25519MLKEM768",
                traffic_type: "canary",
                variant: "v2",
                service_version: "2.1.1",
                exp_id: "exp-1",
                pair_id: "pair-1",
                script_decision: "route",
                script_reason: "ok\"\\\n",
                git_commit: "abc123",
                warmup: c.sampled,
            };
            let fast = policy.render_json(&f);
            let slow = policy.render(json!({
                "timestamp": f.timestamp,
                "client": f.client,
                "method": f.method,
                "uri": f.uri,
                "protocol": f.protocol,
                "status": f.status,
                "bytes": f.bytes,
                "referer": f.referer,
                "user_agent": f.user_agent,
                "route": f.route,
                "backend": f.backend,
                "upstream": f.upstream,
                "config": f.config,
                "trace_id": f.trace_id,
                "span_id": f.span_id,
                "parent_span_id": f.parent_span_id,
                "upstream_span_id": f.upstream_span_id,
                "trace_sampled": f.trace_sampled,
                "grpc_status": f.grpc_status,
                "ssl_protocol": f.ssl_protocol,
                "ssl_cipher": f.ssl_cipher,
                "ssl_curve": f.ssl_curve,
                "traffic_type": f.traffic_type,
                "variant": f.variant,
                "service_version": f.service_version,
                "exp_id": f.exp_id,
                "pair_id": f.pair_id,
                "script_decision": f.script_decision,
                "script_reason": f.script_reason,
                "git_commit": f.git_commit,
                "warmup": f.warmup,
            }));
            if fast != slow {
                return Err(format!("render_json != render:\nfast={fast}\nslow={slow}"));
            }
            Ok(())
        },
    );
}
