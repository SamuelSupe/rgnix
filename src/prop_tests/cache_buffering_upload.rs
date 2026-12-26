//! Property tests for compression, cache metadata & zone storage, response buffering,
//! streaming JSON pointer oracle, upload replay, and retry policies (B36-B49, CE-7, CE-12).

use super::{Rng, Shrink, cases, forall};
use crate::{
    cache::{self, Policy as CachePolicy, Zone, ZoneConfig},
    compression::{Compression, Encoder, selected_encoding},
    headers,
    proxy::hyper::{
        body::{Counters, Payload, RequestBody},
        buffering,
        upload::Replay,
    },
    script::json::value_at,
    upstream::RequestPolicy,
};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Response, header};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use serde_json::{Map, Value};
use std::{collections::BTreeMap, io::Read, sync::Arc, time::Duration};

#[derive(Clone, Debug)]
struct CompressCase {
    brotli: bool,
    payload: Vec<u8>,
    splits: Vec<usize>,
    strong_etag: bool,
}
impl Shrink for CompressCase {
    fn shrink(&self) -> Vec<Self> {
        let mut out = Vec::new();
        if self.payload.len() > 8 {
            out.push(Self {
                brotli: self.brotli,
                payload: self.payload[..self.payload.len() / 2].to_vec(),
                splits: vec![0, self.payload.len() / 4],
                strong_etag: self.strong_etag,
            });
        }
        out
    }
}

#[test]
fn prop_b36_b39_compression_chunk_invariance_and_accept_encoding() {
    forall(
        "b36_compression_chunk_splits",
        cases(160),
        |rng: &mut Rng| {
            let len = rng.range_usize(0, 4096);
            let payload = rng.bytes(len, len);
            let n_splits = rng.range_usize(1, 12);
            let splits = (0..n_splits).map(|_| rng.range_usize(0, 512)).collect();
            CompressCase {
                brotli: rng.bool(),
                payload,
                splits,
                strong_etag: rng.bool(),
            }
        },
        |case| {
            let policy = Compression {
                gzip: 3,
                brotli: 4,
                min_length: 0,
                ..Default::default()
            };
            let encoding = if case.brotli { "br" } else { "gzip" };
            let mut head = headers::response(200).unwrap();
            head.headers
                .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
            head.headers
                .insert(header::CONTENT_LENGTH, case.payload.len().into());
            if case.strong_etag {
                head.headers
                    .insert(header::ETAG, HeaderValue::from_static("\"abc123\""));
            }
            let mut enc = Encoder::new(encoding, &policy, &mut head)
                .map_err(|e| format!("Encoder::new: {e}"))?;
            if head.headers.contains_key(header::CONTENT_LENGTH) {
                return Err("Content-Length must be removed on compressed response".into());
            }
            if case.strong_etag
                && head.headers.get(header::ETAG).and_then(|v| v.to_str().ok())
                    != Some("W/\"abc123\"")
            {
                return Err("strong ETag must be weakened when compressing".into());
            }
            let mut compressed = Vec::new();
            let mut pos = 0;
            for &step in &case.splits {
                let end = (pos + step).min(case.payload.len());
                let slice = Bytes::copy_from_slice(&case.payload[pos..end]);
                pos = end;
                compressed.extend_from_slice(&enc.encode(Some(&slice), false).unwrap());
            }
            let tail = Bytes::copy_from_slice(&case.payload[pos..]);
            compressed.extend_from_slice(&enc.encode(Some(&tail), true).unwrap());
            let mut decoded = Vec::new();
            if case.brotli {
                brotli::Decompressor::new(compressed.as_slice(), 4096)
                    .read_to_end(&mut decoded)
                    .map_err(|e| format!("brotli decode failed: {e}"))?;
            } else {
                flate2::read::GzDecoder::new(compressed.as_slice())
                    .read_to_end(&mut decoded)
                    .map_err(|e| format!("gzip decode failed: {e}"))?;
            }
            if decoded != case.payload {
                return Err(format!(
                    "decompressed payload len {} != original len {}",
                    decoded.len(),
                    case.payload.len()
                ));
            }
            Ok(())
        },
    );

    // B37: Accept-Encoding quality weight negotiation + Cache-Control: no-transform.
    let policy = Compression {
        gzip: 3,
        brotli: 4,
        min_length: 0,
        ..Default::default()
    };
    let mut head = headers::response(200).unwrap();
    head.headers
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    let mut req = HeaderMap::new();
    req.append(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("gzip;q=0"),
    );
    req.append(header::ACCEPT_ENCODING, HeaderValue::from_static("*"));
    assert_eq!(
        selected_encoding(&Method::GET, &req, &head, &policy),
        Some("br"),
        "gzip;q=0 + * must never select gzip"
    );
    let mut req_nt = HeaderMap::new();
    req_nt.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("br, gzip"),
    );
    req_nt.append(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-transform"),
    );
    req_nt.append(
        header::CACHE_CONTROL,
        HeaderValue::from_static("max-age=60"),
    );
    assert_eq!(
        selected_encoding(&Method::GET, &req_nt, &head, &policy),
        None,
        "no-transform on any Cache-Control line must disable compression"
    );
}

#[derive(Clone, Debug)]
struct CacheMetaCase {
    status: u16,
    cc: Option<String>,
    x_accel: Option<String>,
    set_cookie: bool,
    vary_star: bool,
    valid_ttl: u64,
}
impl Shrink for CacheMetaCase {
    fn shrink(&self) -> Vec<Self> {
        Vec::new()
    }
}

#[test]
fn prop_b45_cache_metadata_ttl_precedence_and_guards() {
    let statuses = [200u16, 206, 301, 302, 404, 500];
    let ccs = [
        None,
        Some("no-store".into()),
        Some("private, max-age=60".into()),
        Some("no-cache, max-age=60".into()),
        Some("max-age=0".into()),
        Some("max-age=30, s-maxage=90".into()),
        Some("public, max-age=45".into()),
    ];
    let xaccels = [None, Some("0".into()), Some("120".into())];
    forall(
        "b45_cache_metadata",
        cases(250),
        |rng: &mut Rng| CacheMetaCase {
            status: *rng.pick(&statuses),
            cc: rng.pick(&ccs).clone(),
            x_accel: rng.pick(&xaccels).clone(),
            set_cookie: rng.chance(1, 4),
            vary_star: rng.chance(1, 5),
            valid_ttl: rng.range_u64(0, 60),
        },
        |case| {
            let mut policy = CachePolicy::default();
            if case.valid_ttl > 0 {
                policy
                    .valid
                    .insert(case.status, Duration::from_secs(case.valid_ttl));
            }
            let mut resp = HeaderMap::new();
            if let Some(cc) = &case.cc {
                resp.insert(header::CACHE_CONTROL, HeaderValue::from_str(cc).unwrap());
            }
            if let Some(xa) = &case.x_accel {
                resp.insert("x-accel-expires", HeaderValue::from_str(xa).unwrap());
            }
            if case.set_cookie {
                resp.insert(header::SET_COOKIE, HeaderValue::from_static("s=1"));
            }
            if case.vary_star {
                resp.insert(header::VARY, HeaderValue::from_static("*"));
            }
            let req = HeaderMap::new();
            let meta = cache::metadata(&policy, "k".into(), &req, case.status, &resp);
            let forbidden = case.status == 206
                || case.set_cookie
                || case.vary_star
                || case.x_accel.as_deref() == Some("0")
                || (case.x_accel.is_none()
                    && case.cc.as_deref().is_some_and(|c| {
                        c.contains("no-store")
                            || c.contains("private")
                            || c.contains("no-cache")
                            || c == "max-age=0"
                    }));
            if forbidden && meta.is_some() {
                return Err(format!("non-cacheable response was cached: {case:?}"));
            }
            if !forbidden && let Some(m) = meta {
                let ttl_ms = m.expires.saturating_sub(m.stored);
                if case.x_accel.as_deref() == Some("120") && !(119_000..=121_000).contains(&ttl_ms)
                {
                    return Err(format!(
                        "X-Accel-Expires=120 must take precedence: ttl_ms={ttl_ms}"
                    ));
                }
                if case.x_accel.is_none()
                    && case.cc.as_deref() == Some("max-age=30, s-maxage=90")
                    && !(89_000..=91_000).contains(&ttl_ms)
                {
                    return Err(format!("s-maxage=90 must beat max-age=30: ttl_ms={ttl_ms}"));
                }
            }
            Ok(())
        },
    );
}

fn gen_json(rng: &mut Rng, depth: usize) -> Value {
    if depth == 0 {
        return match rng.next_usize(5) {
            0 => Value::Null,
            1 => Value::Bool(rng.bool()),
            2 => Value::Number(serde_json::Number::from(
                rng.range_u64(0, 1000) as i64 - 500,
            )),
            3 => Value::String(rng.ascii_string(b"abc/~01 \"\\", 0, 12)),
            _ => Value::String("leaf".into()),
        };
    }
    match rng.next_usize(3) {
        0 => {
            let n = rng.range_usize(0, 4);
            let mut map = Map::new();
            let keys = ["a", "b", "x/y", "t~0", "items", "nested", "0"];
            for _ in 0..n {
                let k = (*rng.pick(&keys)).to_string();
                map.insert(k, gen_json(rng, depth - 1));
            }
            Value::Object(map)
        }
        1 => {
            let n = rng.range_usize(0, 4);
            Value::Array((0..n).map(|_| gen_json(rng, depth - 1)).collect())
        }
        _ => gen_json(rng, 0),
    }
}

#[derive(Clone, Debug)]
struct JsonPtrCase {
    doc: Value,
    pointer: String,
}
impl Shrink for JsonPtrCase {
    fn shrink(&self) -> Vec<Self> {
        Vec::new()
    }
}

#[test]
fn prop_b46_json_pointer_matches_serde_value_oracle() {
    let segs = [
        "a", "b", "x~1y", "t~00", "items", "nested", "0", "1", "2", "missing",
    ];
    forall(
        "b46_json_pointer_streaming_oracle",
        cases(350),
        |rng: &mut Rng| {
            let depth = rng.range_usize(1, 4);
            let doc = gen_json(rng, depth);
            let depth = rng.range_usize(0, 4);
            let mut pointer = String::new();
            for _ in 0..depth {
                pointer.push('/');
                pointer.push_str(rng.pick::<&str>(&segs));
            }
            JsonPtrCase { doc, pointer }
        },
        |case| {
            let bytes = serde_json::to_vec(&case.doc).unwrap();
            let got = match value_at(&bytes, &case.pointer) {
                Some(raw) => Some(
                    serde_json::from_str::<Value>(raw.get())
                        .map_err(|e| format!("raw parse error: {e}"))?,
                ),
                None => None,
            };
            let want = case.doc.pointer(&case.pointer).cloned();
            if got != want {
                return Err(format!(
                    "streaming JSON pointer mismatch for ptr={:?}:\ngot ={got:?}\nwant={want:?}\ndoc ={}",
                    case.pointer, case.doc
                ));
            }
            Ok(())
        },
    );
}

#[tokio::test]
async fn prop_b40_b43_cache_zone_vary_eviction_and_buffering_async() {
    // B41 + B42 + CE-7: randomized cache Zone put/lookup/vary/evict + restart persistence.
    let dir = tempfile::tempdir().unwrap();
    let cfg = ZoneConfig {
        name: "prop".into(),
        path: dir.path().join("cache"),
        keys_size: 16 * 1024,
        max_size: 256 * 1024,
        inactive: Duration::from_secs(60),
        levels: vec![1, 2],
    };
    let zone = Zone::open(&cfg).unwrap();
    let mut rng = Rng::from_env(0xB41_B42);
    let keys = ["k0", "k1", "k2", "k3", "k4", "k5"];
    let vary_headers = ["x-tier", "accept-encoding"];
    let tiers = ["free", "pro", "vip"];
    let mut last_written: BTreeMap<(String, String, String), Vec<u8>> = BTreeMap::new();

    for step in 0..40 {
        let key = cache::digest(rng.pick(&keys));
        let vary_hdr = (*rng.pick(&vary_headers)).to_string();
        let tier = (*rng.pick(&tiers)).to_string();
        let mut req_h = HeaderMap::new();
        req_h.insert(
            http::header::HeaderName::from_bytes(vary_hdr.as_bytes()).unwrap(),
            HeaderValue::from_str(&tier).unwrap(),
        );
        let mut resp_h = HeaderMap::new();
        resp_h.insert(header::VARY, HeaderValue::from_str(&vary_hdr).unwrap());
        let mut policy = CachePolicy::default();
        policy.valid.insert(200, Duration::from_secs(60));
        let meta = cache::metadata(&policy, key.clone(), &req_h, 200, &resp_h).unwrap();
        // Exercise 64 KiB BufWriter boundary on occasional steps (B42).
        let payload_len = if step % 7 == 0 {
            65 * 1024
        } else {
            rng.range_usize(1, 2048)
        };
        let payload: Vec<u8> = (0..payload_len).map(|i| ((i + step) % 251) as u8).collect();
        if let Ok(mut w) = zone.writer(meta, None).await {
            let split = payload_len / 2;
            w.write(&payload[..split]).await.unwrap();
            w.write(&payload[split..]).await.unwrap();
            if w.finish().await.is_ok() {
                last_written.insert(
                    (key.clone(), vary_hdr.clone(), tier.clone()),
                    payload.clone(),
                );
                // Immediate lookup must return exact bytes for the written variant.
                if let Some(mut hit) = zone.lookup(&key, &req_h).await {
                    let mut got = vec![0u8; hit.metadata.length as usize];
                    tokio::io::AsyncReadExt::read_exact(&mut hit.file, &mut got)
                        .await
                        .unwrap();
                    assert_eq!(
                        got, payload,
                        "B41/B42: cached bytes mismatch after finish()"
                    );
                }
            }
        }
    }
    let mut retained = Vec::new();
    for ((key, vary_hdr, tier), expected) in last_written {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::HeaderName::from_bytes(vary_hdr.as_bytes()).unwrap(),
            HeaderValue::from_str(&tier).unwrap(),
        );
        let present = zone.lookup(&key, &headers).await.is_some();
        retained.push((key, headers, present.then_some(expected)));
    }
    assert!(retained.iter().any(|(_, _, expected)| expected.is_some()));
    drop(zone);
    let reopened = Zone::open(&cfg).unwrap();
    for (key, headers, expected) in retained {
        let hit = reopened.lookup(&key, &headers).await;
        assert_eq!(
            hit.is_some(),
            expected.is_some(),
            "B41 restart lookup for {key}"
        );
        if let (Some(mut hit), Some(expected)) = (hit, expected) {
            let mut got = vec![0u8; hit.metadata.length as usize];
            tokio::io::AsyncReadExt::read_exact(&mut hit.file, &mut got)
                .await
                .unwrap();
            assert_eq!(got, expected, "B41 restart body for {key}");
        }
    }

    // B43: buffering::wrap preserves exact byte order across random splits & disk spill.
    let _spool_lock = buffering::lock_global_spool_shared_for_test().await;
    let buf_dir = tempfile::tempdir().unwrap();
    let policy = CachePolicy {
        buffering: true,
        buffers: 2,
        buffer_size: 256,
        max_temp_file_size: 2048,
        temp_path: buf_dir.path().to_path_buf(),
        ..Default::default()
    };
    for trial in 0..16 {
        let total = rng.range_usize(1, 3000);
        let data = rng.bytes(total, total);
        let mut frames: Vec<Result<Frame<Bytes>, crate::proxy::hyper::body::BoxError>> = Vec::new();
        let mut pos = 0;
        while pos < data.len() {
            if rng.chance(1, 4) {
                frames.push(Ok(Frame::data(Bytes::new()))); // empty frame invariance (CE-12)
            }
            let step = rng.range_usize(1, 300).min(data.len() - pos);
            frames.push(Ok(Frame::data(Bytes::copy_from_slice(
                &data[pos..pos + step],
            ))));
            pos += step;
        }
        let body = Payload::Stream(Box::pin(StreamBody::new(futures::stream::iter(frames))));
        let resp = Response::builder()
            .header(header::CONTENT_LENGTH, total)
            .body(body)
            .unwrap();
        let wrapped = buffering::wrap(resp, &policy, Duration::from_secs(5), None, None);
        let got = wrapped.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(got.as_ref(), data.as_slice(), "B43 trial {trial} mismatch");
    }
}

#[tokio::test]
async fn prop_b47_b49_upload_replay_and_retry_policy() {
    let dir = tempfile::tempdir().unwrap();
    let mut rng = Rng::from_env(0xB47_B49);
    for trial in 0..16 {
        let buffered = rng.bool();
        let buf_limit = if rng.bool() { 256 } else { 4096 };
        let total = rng.range_usize(1, 2000);
        let data = rng.bytes(total, total);
        let with_trailer = rng.bool();

        let mut frames: Vec<Result<Frame<Bytes>, crate::proxy::hyper::body::BoxError>> = Vec::new();
        let mut pos = 0;
        while pos < data.len() {
            let step = rng.range_usize(1, 400).min(data.len() - pos);
            frames.push(Ok(Frame::data(Bytes::copy_from_slice(
                &data[pos..pos + step],
            ))));
            pos += step;
        }
        if with_trailer {
            let mut tr = HeaderMap::new();
            tr.insert("x-digest", HeaderValue::from_static("ok"));
            frames.push(Ok(Frame::trailers(tr)));
        }
        let counts = Arc::new(Counters::default());
        let body = RequestBody::new(
            Payload::Stream(Box::pin(StreamBody::new(futures::stream::iter(frames)))),
            counts.clone(),
            1024 * 1024,
            Duration::from_secs(5),
        );
        let policy = RequestPolicy {
            buffering: buffered,
            buffer_size: buf_limit,
            temp_path: dir.path().to_path_buf(),
            ..Default::default()
        };
        let replay = Replay::prepare(body, buffered, &policy, counts.clone(), None)
            .await
            .unwrap();
        if buffered {
            // Buffered replay must be repeatable twice with single client byte accounting (B47).
            assert!(replay.can_retry());
            for attempt in 0..2 {
                let collected = replay.body().collect().await.unwrap();
                let has_tr = collected
                    .trailers()
                    .and_then(|t| t.get("x-digest"))
                    .is_some();
                let got = collected.to_bytes();
                assert_eq!(
                    got.as_ref(),
                    data.as_slice(),
                    "B47 buffered replay mismatch trial={trial} attempt={attempt}"
                );
                assert_eq!(has_tr, with_trailer);
            }
            assert_eq!(
                counts.request.load(std::sync::atomic::Ordering::Relaxed),
                total as u64,
                "B47: client upload bytes must be counted exactly once across retries"
            );
        } else {
            // Streaming can retry before reading any body data, never after (B48).
            assert!(replay.can_retry());
            let _unused = replay.body();
            assert!(replay.can_retry());
            let got = replay.body().collect().await.unwrap().to_bytes();
            assert_eq!(got.as_ref(), data.as_slice());
            assert!(
                !replay.can_retry(),
                "B48: streaming replay must lock out retries after consuming body data"
            );
        }
    }

    // B49: failed_status matches configured proxy_next_upstream http_XXX statuses.
    let mut rp = RequestPolicy::default();
    rp.next.insert("http_502".into());
    rp.next.insert("http_503".into());
    assert!(rp.failed_status(502) && rp.failed_status(503));
    assert!(!rp.failed_status(200) && !rp.failed_status(404));
    let _ = Full::new(Bytes::new());
}

#[test]
fn prop_cache_storage_state_machine_conservation_and_fill_ordering() {
    #[derive(Clone, Debug)]
    enum CacheOp {
        BeginFill { key: u8, ns: u8 },
        Write { slot: usize, len: usize },
        Finish { slot: usize },
        Cancel { slot: usize },
        LookupHold { key: u8, ns: u8 },
        DropLease { slot: usize },
        Invalidate { key: u8, ns: u8 },
        InvalidateResource { res: u8 },
        ShrinkMaxSize { max_kib: u64 },
    }
    impl Shrink for CacheOp {}

    #[derive(Clone, Debug)]
    struct CacheTrace {
        max_kib: u64,
        ops: Vec<CacheOp>,
    }
    impl Shrink for CacheTrace {
        fn shrink(&self) -> Vec<Self> {
            self.ops
                .shrink()
                .into_iter()
                .map(|ops| Self {
                    max_kib: self.max_kib,
                    ops,
                })
                .collect()
        }
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // Shrinking randomized state-machine model check over real `cache::Zone`:
    // verifies exact byte conservation (`used`, `index_used`, `ram_used`, `lru`,
    // `by_resource`), zero underflow/leak on Drop/Cancel, zero cross-namespace
    // leakage, monotonic fill ordering, and `update_config` shrink with active fills.
    forall(
        "cache_storage_state_machine",
        cases(32).max(16),
        |rng: &mut Rng| {
            let max_kib = rng.range_u64(32, 128);
            let n_ops = rng.range_usize(8, 36);
            let ops = (0..n_ops)
                .map(|_| match rng.next_usize(9) {
                    0 => CacheOp::BeginFill {
                        key: rng.next_usize(4) as u8,
                        ns: rng.next_usize(2) as u8,
                    },
                    1 => CacheOp::Write {
                        slot: rng.next_usize(4),
                        len: rng.range_usize(1, 20 * 1024),
                    },
                    2 => CacheOp::Finish {
                        slot: rng.next_usize(4),
                    },
                    3 => CacheOp::Cancel {
                        slot: rng.next_usize(4),
                    },
                    4 => CacheOp::LookupHold {
                        key: rng.next_usize(4) as u8,
                        ns: rng.next_usize(2) as u8,
                    },
                    5 => CacheOp::DropLease {
                        slot: rng.next_usize(4),
                    },
                    6 => CacheOp::Invalidate {
                        key: rng.next_usize(4) as u8,
                        ns: rng.next_usize(2) as u8,
                    },
                    7 => CacheOp::InvalidateResource {
                        res: rng.next_usize(4) as u8,
                    },
                    _ => CacheOp::ShrinkMaxSize {
                        max_kib: rng.range_u64(24, 128),
                    },
                })
                .collect();
            CacheTrace { max_kib, ops }
        },
        |trace| {
            rt.block_on(async {
                let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
                let mut cfg = ZoneConfig {
                    name: "sm".into(),
                    path: dir.path().join("z"),
                    keys_size: 64 * 1024,
                    max_size: trace.max_kib * 1024,
                    inactive: Duration::from_secs(60),
                    levels: vec![1],
                };
                let zone = Zone::open(&cfg).map_err(|e| e.to_string())?;
                let mut policy = CachePolicy::default();
                policy.valid.insert(200, Duration::from_secs(60));
                let empty_hdrs = HeaderMap::new();

                let scoped_key = |ns: u8, key: u8| cache::digest(&format!("ns{ns}\0/k{key}"));
                let res_digest = |ns: u8, key: u8| cache::digest(&format!("res\0ns{ns}\0/k{key}"));

                let mut writers: Vec<(u64, u8, u8, cache::Writer)> = Vec::new();
                let mut leases: Vec<cache::Hit> = Vec::new();
                let mut fill_seq = 0u64;
                // Track highest published fill sequence per (ns, key) to verify monotonic ordering.
                let mut latest_version: BTreeMap<(u8, u8), u64> = BTreeMap::new();

                for op in &trace.ops {
                    match *op {
                        CacheOp::BeginFill { key, ns } => {
                            let k = scoped_key(ns, key);
                            let mut meta = cache::metadata(&policy, k, &empty_hdrs, 200, &empty_hdrs)
                                .unwrap();
                            meta.resource = Some(res_digest(ns, key));
                            meta.client_resource = Some(res_digest(ns, key));
                            let token = zone.begin_fill();
                            fill_seq += 1;
                            let tag = fill_seq;
                            if let Ok(mut w) = zone.writer_with_fill(meta, None, Some(token)).await {
                                // Prefix body with 8-byte monotonic tag + ns byte for leakage check.
                                let mut hdr_bytes = [0u8; 9];
                                hdr_bytes[..8].copy_from_slice(&tag.to_le_bytes());
                                hdr_bytes[8] = ns;
                                if w.write(&hdr_bytes).await.is_ok() {
                                    writers.push((tag, ns, key, w));
                                }
                            }
                        }
                        CacheOp::Write { slot, len } => {
                            if !writers.is_empty() {
                                let idx = slot % writers.len();
                                let payload = vec![writers[idx].1; len];
                                let _ = writers[idx].3.write(&payload).await;
                            }
                        }
                        CacheOp::Finish { slot } => {
                            if !writers.is_empty() {
                                let idx = slot % writers.len();
                                let (tag, ns, key, w) = writers.swap_remove(idx);
                                if w.finish().await.is_ok() {
                                    let entry = latest_version.entry((ns, key)).or_insert(0);
                                    if tag > *entry {
                                        *entry = tag;
                                    }
                                    // Verify if cached entry is visible, its namespace matches and
                                    // its fill order never regressed below an already-published version.
                                    if let Some((_, hit)) =
                                        zone.lookup_in_memory(&scoped_key(ns, key), &empty_hdrs)
                                        && hit.body.len() >= 9
                                    {
                                        let stored_tag =
                                            u64::from_le_bytes(hit.body[..8].try_into().unwrap());
                                        let stored_ns = hit.body[8];
                                        if stored_ns != ns {
                                            return Err(format!(
                                                "cross-namespace leakage: expected ns={ns}, got ns={stored_ns}"
                                            ));
                                        }
                                        if stored_tag < *entry {
                                            return Err(format!(
                                                "fill order regressed for ({ns},{key}): stored={stored_tag} < latest={}",
                                                *entry
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                        CacheOp::Cancel { slot } => {
                            if !writers.is_empty() {
                                writers.swap_remove(slot % writers.len());
                            }
                        }
                        CacheOp::LookupHold { key, ns } => {
                            if let Some(hit) = zone.lookup(&scoped_key(ns, key), &empty_hdrs).await
                            {
                                leases.push(hit);
                            }
                        }
                        CacheOp::DropLease { slot } => {
                            if !leases.is_empty() {
                                leases.swap_remove(slot % leases.len());
                            }
                        }
                        CacheOp::Invalidate { key, ns } => {
                            zone.invalidate(&scoped_key(ns, key));
                        }
                        CacheOp::InvalidateResource { res } => {
                            zone.invalidate_resource(&res_digest(res & 1, res >> 1));
                        }
                        CacheOp::ShrinkMaxSize { max_kib } => {
                            cfg.max_size = max_kib * 1024;
                            zone.update_config(&cfg);
                        }
                    }
                    zone.test_assert_invariants()?;
                }
                // After all writers and leases drop, `reserved` MUST return to exact 0.
                writers.clear();
                leases.clear();
                let (_, reserved) = zone.test_budget();
                if reserved != 0 {
                    return Err(format!("leaked FillReservation bytes: reserved={reserved}"));
                }
                zone.test_assert_invariants()?;
                Ok(())
            })
        },
    );
}

#[test]
fn prop_backend_dns_stale_grace_arithmetic_invariants() {
    use crate::backend::dns_stale_expired;
    use std::time::Instant;

    #[derive(Clone, Debug)]
    struct DnsGraceCase {
        ttl_s: u64,
        first_fail_s: u64,
        now_s: u64,
    }
    impl Shrink for DnsGraceCase {
        fn shrink(&self) -> Vec<Self> {
            let mut out = Vec::new();
            if self.ttl_s > 0 {
                out.push(Self {
                    ttl_s: self.ttl_s / 2,
                    ..*self
                });
            }
            if self.now_s > self.first_fail_s {
                out.push(Self {
                    now_s: self.first_fail_s + (self.now_s - self.first_fail_s) / 2,
                    ..*self
                });
            }
            out
        }
    }

    forall(
        "backend_dns_stale_grace",
        cases(512),
        |rng: &mut Rng| {
            let ttl_s = rng.range_u64(0, 600);
            let first_fail_s = rng.range_u64(0, 700);
            let now_s = first_fail_s + rng.range_u64(0, 200);
            DnsGraceCase {
                ttl_s,
                first_fail_s,
                now_s,
            }
        },
        |case| {
            let origin = Instant::now();
            let valid_until = origin + Duration::from_secs(case.ttl_s);
            let first_failure = origin + Duration::from_secs(case.first_fail_s);
            let finished = origin + Duration::from_secs(case.now_s);
            let expired = dns_stale_expired(valid_until, first_failure, finished);
            // Invariant 1: Never expire while TTL is still valid (`now_s <= ttl_s`).
            if case.now_s <= case.ttl_s && expired {
                return Err(format!("expired while TTL valid: {case:?}"));
            }
            // Invariant 2: Always grant at least 60s grace after first observed failure.
            if case.now_s <= case.first_fail_s + 60 && expired {
                return Err(format!("expired within 60s of first failure: {case:?}"));
            }
            // Invariant 3: Always grant at least 60s grace past TTL expiry.
            if case.now_s <= case.ttl_s + 60 && expired {
                return Err(format!("expired within 60s of valid_until: {case:?}"));
            }
            // Invariant 4: Once strictly > 60s past BOTH valid_until and first_failure, MUST expire.
            let should_expire = case.now_s > case.ttl_s.max(case.first_fail_s) + 60;
            if expired != should_expire {
                return Err(format!(
                    "expected expired={should_expire}, got {expired} for {case:?}"
                ));
            }
            Ok(())
        },
    );
}
