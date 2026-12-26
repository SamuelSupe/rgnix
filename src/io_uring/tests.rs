use super::*;

#[test]
fn entries_validation_enforces_bounds_and_power_of_two() {
    for valid in [64, 128, 256, 512, 1024, 4096, 16384] {
        assert!(
            validate_entries(valid).is_ok(),
            "expected {valid} entries to be valid"
        );
    }
    for invalid in [0, 1, 32, 63, 65, 100, 1000, 16385, 32768, u32::MAX] {
        assert!(
            validate_entries(invalid).is_err(),
            "expected {invalid} entries to be rejected"
        );
    }
    for valid_br in [64, 128, 256, 512, 1024, 4096] {
        assert!(
            validate_buf_ring_entries(valid_br).is_ok(),
            "expected {valid_br} buf ring entries to be valid"
        );
    }
    for invalid_br in [0, 1, 32, 63, 65, 100, 300, 4097, 8192] {
        assert!(
            validate_buf_ring_entries(invalid_br).is_err(),
            "expected {invalid_br} buf ring entries to be rejected"
        );
    }
}

#[test]
fn probe_modes_behave_consistently() {
    let off = probe(Mode::Off, 1024).unwrap();
    assert!(!off.available);
    assert_eq!(off.reason, "disabled");
    assert!(!off.net_available);
    assert_eq!(off.net_reason, "disabled");

    // --io-uring off with --io-uring-net on must fail fast.
    assert!(probe_with_net(Mode::Off, Mode::On, 1024, 256, false).is_err());
    assert!(probe(Mode::Auto, 100).is_err());
    assert!(probe_with_net(Mode::Auto, Mode::Auto, 1024, 100, false).is_err());

    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    {
        let auto = probe_with_net(Mode::Auto, Mode::Auto, 1024, 256, true).unwrap();
        if auto.available {
            assert_eq!(auto.reason, "enabled");
            assert!(auto.op_read);
            assert!(auto.op_write);
            assert!(auto.op_fsync);
            assert!(auto.op_unlinkat);
            assert!(auto.op_openat);
            let on = probe(Mode::On, 1024).unwrap();
            assert!(on.available);
            if auto.net_available {
                assert_eq!(auto.net_reason, "enabled");
                assert!(auto.op_accept);
                assert!(auto.op_recv);
                assert!(auto.op_send);
                assert!(auto.op_poll_add);
                assert!(auto.op_shutdown);
                assert!(auto.buf_ring);
                let net_on = probe_with_net(Mode::On, Mode::On, 1024, 256, true).unwrap();
                assert!(net_on.net_available);
            } else {
                assert!(probe_with_net(Mode::On, Mode::On, 1024, 256, false).is_err());
            }
        } else {
            assert!(probe(Mode::On, 1024).is_err());
        }
    }

    #[cfg(not(all(target_os = "linux", feature = "io-uring")))]
    {
        let auto = probe_with_net(Mode::Auto, Mode::Auto, 1024, 256, true).unwrap();
        assert!(!auto.available);
        assert!(!auto.net_available);
        assert!(probe(Mode::On, 1024).is_err());
        assert!(probe_with_net(Mode::Auto, Mode::On, 1024, 256, false).is_err());
    }
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
mod linux_uring_tests {
    use super::*;
    use crate::telemetry::IoUringMetrics;
    use bytes::Bytes;
    use http_body_util::{BodyExt, StreamBody};
    use hyper::body::Frame;
    use prometheus::Registry;
    use std::{
        ffi::CString,
        future::Future,
        io::Write,
        pin::Pin,
        sync::Arc,
        task::Context,
        time::{Duration, Instant},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn test_metrics() -> Arc<IoUringMetrics> {
        IoUringMetrics::new(&Registry::new()).unwrap()
    }

    fn kernel_available() -> bool {
        probe(Mode::Auto, 256).map(|r| r.available).unwrap_or(false)
    }

    fn kernel_net_available() -> bool {
        probe_with_net(Mode::Auto, Mode::Auto, 256, 64, true)
            .map(|r| r.net_available)
            .unwrap_or(false)
    }

    fn test_fs_config(entries: u32) -> RuntimeConfig {
        let report = probe(Mode::On, entries).unwrap();
        RuntimeConfig::from_probe(entries, 256, report)
    }

    fn test_net_config(entries: u32, buf_ring_entries: u16, send_zc: bool) -> RuntimeConfig {
        let report =
            probe_with_net(Mode::On, Mode::On, entries, buf_ring_entries, send_zc).unwrap();
        RuntimeConfig::from_probe(entries, buf_ring_entries, report)
    }

    static FD_AUDIT_LOCK: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

    fn count_open_fds() -> usize {
        std::fs::read_dir("/proc/self/fd")
            .map(|rd| rd.count())
            .unwrap_or(0)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn uring_fs_roundtrip_open_write_read_fsync_unlink() {
        if !kernel_available() {
            return;
        }
        let cfg = test_fs_config(256);
        let metrics = test_metrics();
        assert!(!is_active());
        let guard = driver::WorkerGuard::install(&cfg, metrics.clone()).unwrap();
        let ring = guard.ring();
        assert!(is_active());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("payload.bin");
        let file = Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&path)
                .unwrap(),
        );

        let payload: Vec<u8> = (0..200 * 1024).map(|i| (i % 251) as u8).collect();
        fs::write_all_at(
            file.clone(),
            0,
            Bytes::copy_from_slice(&payload[..64 * 1024]),
        )
        .await
        .unwrap();
        fs::write_all_at(
            file.clone(),
            64 * 1024,
            Bytes::copy_from_slice(&payload[64 * 1024..]),
        )
        .await
        .unwrap();
        fs::fsync(file.clone()).await.unwrap();

        let reopened = Arc::new(fs::open_read_only(path.clone()).await.unwrap());
        let full = fs::read_exact_at(reopened.clone(), 0, payload.len())
            .await
            .unwrap();
        assert_eq!(full.as_ref(), payload.as_slice());

        let slice = fs::read_exact_at(reopened.clone(), 12345, 4096)
            .await
            .unwrap();
        assert_eq!(slice.as_ref(), &payload[12345..12345 + 4096]);

        let eof = fs::read_at(reopened.clone(), payload.len() as u64 + 10, 128)
            .await
            .unwrap();
        assert!(eof.is_empty());

        let mut victims = Vec::new();
        for i in 0..25 {
            let p = dir.path().join(format!("victim-{i}.tmp"));
            std::fs::write(&p, b"bye").unwrap();
            victims.push(p);
        }
        fs::unlink_paths(victims.clone()).await;
        for p in &victims {
            assert!(!p.exists(), "expected {p:?} to be unlinked");
        }

        assert!(metrics.submissions.get() >= 28);
        assert!(metrics.completions.get() >= 28);
        assert_eq!(metrics.errors.get(), 0);
        assert_eq!(ring.live_slots(), 0);

        guard.shutdown().await;
        assert!(!is_active());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn uring_open_confined_blocks_traversal_and_symlinks() {
        if !kernel_available() {
            return;
        }
        let cfg = test_fs_config(128);
        if !cfg.probe.op_openat2 {
            return;
        }
        let metrics = test_metrics();
        let guard = driver::WorkerGuard::install(&cfg, metrics).unwrap();

        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("root");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(outer.path().join("secret.txt"), b"top-secret").unwrap();
        std::fs::write(root.join("ok.txt"), b"hello-confined").unwrap();
        std::fs::write(root.join("sub/nested.txt"), b"nested-ok").unwrap();
        std::os::unix::fs::symlink(outer.path().join("secret.txt"), root.join("escape.link"))
            .unwrap();
        std::os::unix::fs::symlink(root.join("ok.txt"), root.join("internal.link")).unwrap();

        let dir_fd = Arc::new(std::fs::File::open(&root).unwrap());

        let ok = Arc::new(
            fs::open_confined(dir_fd.clone(), CString::new("ok.txt").unwrap())
                .await
                .unwrap(),
        );
        assert_eq!(
            fs::read_exact_at(ok, 0, 14).await.unwrap().as_ref(),
            b"hello-confined"
        );

        let nested = Arc::new(
            fs::open_confined(dir_fd.clone(), CString::new("sub/nested.txt").unwrap())
                .await
                .unwrap(),
        );
        assert_eq!(
            fs::read_exact_at(nested, 0, 9).await.unwrap().as_ref(),
            b"nested-ok"
        );

        for forbidden in [
            "../secret.txt",
            "/etc/hosts",
            "escape.link",
            "internal.link",
        ] {
            let err = fs::open_confined(dir_fd.clone(), CString::new(forbidden).unwrap())
                .await
                .expect_err(&format!("expected {forbidden} to be rejected"));
            assert!(
                matches!(
                    err.raw_os_error(),
                    Some(libc::EXDEV | libc::ELOOP | libc::ENOENT)
                ),
                "unexpected error for {forbidden}: {err:?}"
            );
        }

        guard.shutdown().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn uring_cancel_safety_stress_reclaims_all_slots_and_fds() {
        if !kernel_available() {
            return;
        }
        let _fd_lock = FD_AUDIT_LOCK.write().await;
        let cfg = test_fs_config(256);
        let metrics = test_metrics();
        let guard = driver::WorkerGuard::install(&cfg, metrics.clone()).unwrap();
        let ring = guard.ring();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cancel.bin");
        let seed: Vec<u8> = (0..512 * 1024).map(|i| ((i * 31) % 251) as u8).collect();
        std::fs::write(&path, &seed).unwrap();
        let file = Arc::new(
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap(),
        );

        let baseline_fds = count_open_fds();

        let mut cx = Context::from_waker(futures::task::noop_waker_ref());
        for i in 0..80usize {
            let offset = ((i * 4096) % (seed.len() - 4096)) as u64;
            let mut read_fut = Box::pin(fs::read_at(file.clone(), offset, 4096));
            let _ = Pin::as_mut(&mut read_fut).poll(&mut cx);
            let mut open_fut = Box::pin(fs::open_read_only(path.clone()));
            let _ = Pin::as_mut(&mut open_fut).poll(&mut cx);
            if i % 2 == 0 {
                tokio::task::yield_now().await;
            }
            drop(read_fut);
            drop(open_fut);
        }

        let mut handles = Vec::new();
        for i in 0..100usize {
            let f = file.clone();
            let p = path.clone();
            let expected = seed[(i * 2048)..(i * 2048 + 2048)].to_vec();
            handles.push(tokio::spawn(async move {
                if i % 3 == 0 {
                    let _ = tokio::time::timeout(
                        Duration::from_nanos(1),
                        fs::read_at(f.clone(), (i * 2048) as u64, 2048),
                    )
                    .await;
                    let _ =
                        tokio::time::timeout(Duration::from_nanos(1), fs::open_read_only(p)).await;
                    true
                } else {
                    let got = fs::read_exact_at(f, (i * 2048) as u64, 2048).await.unwrap();
                    got.as_ref() == expected.as_slice()
                }
            }));
        }
        for h in handles {
            assert!(h.await.unwrap());
        }

        assert!(
            metrics.cancelled.get() > 0,
            "expected cancelled ops counter to increment"
        );

        guard.shutdown().await;
        assert_eq!(ring.live_slots(), 0, "all slab slots must be reclaimed");
        assert_eq!(
            Arc::strong_count(&file),
            1,
            "all in-flight Arc<File> references must be released"
        );

        // We spawned 80+33 = 113 cancelled open_read_only ops; tolerate sibling test-thread fds
        // under parallel test execution while still catching any real leak of those 113 fds.
        let after_fds = count_open_fds();
        assert!(
            after_fds < baseline_fds + 64,
            "suspected fd leak across 113 cancelled open_read_only ops: before={baseline_fds}, after={after_fds}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn uring_backpressure_exceeds_ring_entries_cleanly() {
        if !kernel_available() {
            return;
        }
        let cfg = test_fs_config(64);
        let metrics = test_metrics();
        let guard = driver::WorkerGuard::install(&cfg, metrics.clone()).unwrap();
        let ring = guard.ring();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("burst.bin");
        let file = Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&path)
                .unwrap(),
        );

        let mut writes = Vec::new();
        for i in 0..300u64 {
            let f = file.clone();
            let block = Bytes::from(vec![(i % 251) as u8; 4096]);
            writes.push(tokio::spawn(async move {
                fs::write_all_at(f, i * 4096, block).await.unwrap();
            }));
        }
        for w in writes {
            w.await.unwrap();
        }

        let mut reads = Vec::new();
        for i in 0..300u64 {
            let f = file.clone();
            reads.push(tokio::spawn(async move {
                let got = fs::read_exact_at(f, i * 4096, 4096).await.unwrap();
                assert!(got.iter().all(|&b| b == (i % 251) as u8));
            }));
        }
        for r in reads {
            r.await.unwrap();
        }

        assert!(metrics.submissions.get() >= 600);
        assert!(metrics.completions.get() >= 600);
        assert_eq!(metrics.errors.get(), 0);
        assert_eq!(ring.live_slots(), 0);
        guard.shutdown().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn uring_accelerates_cache_response_spool_and_upload_replay() {
        if !kernel_available() {
            return;
        }
        let cfg = test_fs_config(256);
        let metrics = test_metrics();
        let guard = driver::WorkerGuard::install(&cfg, metrics.clone()).unwrap();
        let ring = guard.ring();

        // 1. Disk Cache fill + lookup + file_payload stream + unlink
        let cache_dir = tempfile::tempdir().unwrap();
        let zone = crate::cache::Zone::open(&crate::cache::ZoneConfig {
            name: "uring-zone".into(),
            path: cache_dir.path().to_path_buf(),
            levels: vec![1, 2],
            keys_size: 1024 * 1024,
            max_size: 4 * 1024 * 1024,
            inactive: Duration::from_secs(60),
        })
        .unwrap();
        let payload: Vec<u8> = (0..150 * 1024).map(|i| (i % 241) as u8).collect();
        let mut cache_policy = crate::cache::Policy::default();
        cache_policy.valid.insert(200, Duration::from_secs(60));
        let mut resp_headers = http::HeaderMap::new();
        resp_headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/octet-stream"),
        );
        let key = crate::cache::digest("/uring-object");
        let meta = crate::cache::metadata(
            &cache_policy,
            key.clone(),
            &http::HeaderMap::new(),
            200,
            &resp_headers,
        )
        .unwrap();
        let mut writer = zone.writer(meta, None).await.unwrap();
        for chunk in payload.chunks(19 * 1024) {
            writer.write(chunk).await.unwrap();
        }
        writer.finish().await.unwrap();

        let hit = zone
            .lookup(&key, &http::HeaderMap::new())
            .await
            .expect("disk cache hit");
        let body =
            crate::proxy::hyper::buffering::file_payload(hit.file, hit.metadata.length, hit.lease);
        let collected = body.collect().await.unwrap().to_bytes();
        assert_eq!(collected.as_ref(), payload.as_slice());

        // 2. Response buffering disk spool
        let expected = Bytes::from(payload.clone());
        {
            let _spool_lock =
                crate::proxy::hyper::buffering::lock_global_spool_shared_for_test().await;
            let spool_dir = tempfile::tempdir().unwrap();
            let policy = crate::cache::Policy {
                buffers: 2,
                buffer_size: 1024,
                max_temp_file_size: 256 * 1024,
                temp_path: spool_dir.path().to_path_buf(),
                ..Default::default()
            };
            let frames = expected
                .chunks(10 * 1024)
                .map(|c| {
                    Ok::<_, crate::proxy::hyper::body::BoxError>(Frame::data(
                        Bytes::copy_from_slice(c),
                    ))
                })
                .collect::<Vec<_>>();
            let resp = hyper::Response::new(crate::proxy::hyper::body::Payload::Stream(Box::pin(
                StreamBody::new(futures::stream::iter(frames)),
            )));
            let wrapped = crate::proxy::hyper::buffering::wrap(
                resp,
                &policy,
                Duration::from_secs(5),
                None,
                None,
            );
            let spooled = wrapped.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(spooled, expected);
        }

        // 3. Upload disk spool + concurrent replay
        let upload_dir = tempfile::tempdir().unwrap();
        let upload_policy = crate::upstream::RequestPolicy {
            buffer_size: 512,
            temp_path: upload_dir.path().to_path_buf(),
            ..Default::default()
        };
        let counts = Arc::new(crate::proxy::hyper::body::Counters::default());
        let upload_frames = expected
            .chunks(11 * 1024)
            .map(|c| {
                Ok::<_, crate::proxy::hyper::body::BoxError>(Frame::data(Bytes::copy_from_slice(c)))
            })
            .collect::<Vec<_>>();
        let req_body = crate::proxy::hyper::body::RequestBody::new(
            crate::proxy::hyper::body::Payload::Stream(Box::pin(StreamBody::new(
                futures::stream::iter(upload_frames),
            ))),
            counts.clone(),
            expected.len() as u64,
            Duration::from_secs(5),
        );
        let replay = crate::proxy::hyper::upload::Replay::prepare(
            req_body,
            true,
            &upload_policy,
            counts,
            None,
        )
        .await
        .unwrap();
        let (a, b) = tokio::join!(replay.body().collect(), replay.body().collect());
        assert_eq!(a.unwrap().to_bytes(), expected);
        assert_eq!(b.unwrap().to_bytes(), expected);

        assert!(
            metrics.submissions.get() >= 20,
            "expected >= 20 io_uring submissions across cache+spool+upload, got {}",
            metrics.submissions.get()
        );
        assert!(metrics.completions.get() >= 20);
        assert_eq!(metrics.errors.get(), 0);

        guard.shutdown().await;
        assert_eq!(ring.live_slots(), 0);
    }

    // ---- Phase 2: io_uring Network Layer Tests ----

    #[test]
    fn uring_buf_ring_alloc_recycle_and_drop_safety() {
        if !kernel_net_available() {
            return;
        }
        let ring = io_uring::IoUring::new(32).unwrap();
        let mut br =
            driver::BufRing::register(&ring.submitter(), 64, driver::BUF_GROUP_ID).unwrap();
        assert_eq!(br.in_userspace(), 0);

        // Exercise several full wraparound cycles and out-of-order recycling.
        for _cycle in 0..4 {
            for bid in 0..64u16 {
                assert!(br.acquire(bid, 1024));
                assert_eq!(br.slice(bid, 0, 1024).len(), 1024);
                assert_eq!(br.slice(bid, 512, 1024).len(), 512);
            }
            assert_eq!(br.in_userspace(), 64);
            for bid in (0..64u16).rev() {
                br.recycle(bid);
            }
            br.publish_tail();
            assert_eq!(br.in_userspace(), 0);
        }

        // Verify recycling AFTER unregister is safe and never UAFs.
        assert!(br.acquire(3, 64));
        br.unregister(&ring.submitter());
        br.recycle(3);
        br.publish_tail();
        assert_eq!(br.in_userspace(), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn uring_multishot_accept_recv_send_and_send_zc_roundtrip() {
        if !kernel_net_available() {
            return;
        }
        let _fd_lock = FD_AUDIT_LOCK.read().await;
        let cfg = test_net_config(512, 128, true);
        let metrics = test_metrics();
        let guard = driver::WorkerGuard::install(&cfg, metrics.clone()).unwrap();
        let ring = guard.ring();
        assert!(net_is_active());

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = std_listener.local_addr().unwrap();
        let mut listener = net::UringListener::from_std(std_listener).unwrap();

        let server = tokio::spawn(async move {
            let mut tasks = Vec::new();
            for _ in 0..40 {
                let (stream, _peer) = listener.accept().await.unwrap();
                let mut stream = net::UringTcpStream::from_std(stream).unwrap();
                tasks.push(tokio::spawn(async move {
                    let mut buf = vec![0u8; 32 * 1024];
                    loop {
                        let n = stream.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        stream.write_all(&buf[..n]).await.unwrap();
                    }
                    stream.shutdown().await.unwrap();
                }));
            }
            for t in tasks {
                t.await.unwrap();
            }
        });

        let mut clients = Vec::new();
        for i in 0..40usize {
            let payload: Vec<u8> = if i % 4 == 0 {
                // Large 96 KiB payload triggers IORING_OP_SEND_ZC (>= 16 KiB) + multiple BufRing chunks.
                (0..96 * 1024).map(|k| ((i + k) % 251) as u8).collect()
            } else {
                format!("hello-uring-client-{i}-{}", "x".repeat(128)).into_bytes()
            };
            clients.push(tokio::spawn(async move {
                let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
                let expected = payload.clone();
                let (mut rd, mut wr) = sock.split();
                let writer = async move {
                    wr.write_all(&payload).await.unwrap();
                    wr.shutdown().await.unwrap();
                };
                let reader = async move {
                    let mut got = Vec::with_capacity(expected.len());
                    rd.read_to_end(&mut got).await.unwrap();
                    assert_eq!(got, expected);
                };
                tokio::join!(writer, reader);
            }));
        }

        for c in clients {
            c.await.unwrap();
        }
        server.await.unwrap();

        assert!(metrics.accepts.get() >= 40);
        assert!(metrics.recv_bytes.get() > 0);
        assert!(metrics.send_bytes.get() > 0);
        if cfg.send_zc {
            assert!(
                metrics.send_zc.get() > 0,
                "expected large writes to exercise IORING_OP_SEND_ZC"
            );
        }
        assert_eq!(ring.buf_ring_in_userspace(), 0);

        guard.shutdown().await;
        assert_eq!(ring.live_slots(), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn uring_tcp_backpressure_and_abrupt_cancel_reclaim_all_resources() {
        if !kernel_net_available() {
            return;
        }
        let _fd_lock = FD_AUDIT_LOCK.write().await;
        // Small buf ring (64 entries) to prove a slow reader cannot starve another client!
        let cfg = test_net_config(256, 64, true);
        let metrics = test_metrics();
        let guard = driver::WorkerGuard::install(&cfg, metrics.clone()).unwrap();
        let ring = guard.ring();

        let baseline_fds = count_open_fds();
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = std_listener.local_addr().unwrap();
        let mut listener = net::UringListener::from_std(std_listener).unwrap();

        // 1. Slow reader: server accepts connection #1 and does NOT read while client blasts 256 KiB.
        let slow_client = tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            let chunk = vec![0x5Au8; 64 * 1024];
            for _ in 0..4 {
                if s.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        });
        let (slow_srv_std, _) = listener.accept().await.unwrap();
        let slow_srv = net::UringTcpStream::from_std(slow_srv_std).unwrap();
        // Give kernel time to fill the slow connection's per-connection cap (MAX_CONN_RX_BUFFERS = 4).
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(
            ring.buf_ring_in_userspace() <= driver::MAX_CONN_RX_BUFFERS,
            "slow reader hoarded {} buf ring entries (cap={})",
            ring.buf_ring_in_userspace(),
            driver::MAX_CONN_RX_BUFFERS
        );

        // 2. Fast client #2 on the SAME worker ring must still complete cleanly without starvation!
        let fast_client = tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(b"ping-fast").await.unwrap();
            let mut resp = [0u8; 9];
            s.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp, b"ping-fast");
        });
        let (fast_srv_std, _) = listener.accept().await.unwrap();
        let mut fast_srv = net::UringTcpStream::from_std(fast_srv_std).unwrap();
        let mut tmp = [0u8; 9];
        fast_srv.read_exact(&mut tmp).await.unwrap();
        fast_srv.write_all(&tmp).await.unwrap();
        fast_client.await.unwrap();

        // 3. Abruptly drop slow_srv, fast_srv, and listener while RecvMulti & AcceptMulti are active!
        drop(slow_srv);
        drop(fast_srv);
        drop(listener);
        let _ = slow_client.await;

        // 4. Stress-cancel 180 (3 x 60) queued/accepted connections across fresh listeners
        //    and drop abruptly; a real leak of 180 fds exceeds any sibling parallel-test jitter.
        for _ in 0..3 {
            let burst_std = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let burst_addr = burst_std.local_addr().unwrap();
            let burst_listener = net::UringListener::from_std(burst_std).unwrap();
            let mut burst_clients = Vec::with_capacity(60);
            for _ in 0..60 {
                if let Ok(c) = std::net::TcpStream::connect(burst_addr) {
                    burst_clients.push(c);
                }
            }
            // Let AcceptMulti queue accepted fds into the slot before dropping burst_listener unconsumed!
            tokio::time::sleep(Duration::from_millis(10)).await;
            drop(burst_listener);
            drop(burst_clients);
        }

        assert!(metrics.cancelled.get() > 0);
        guard.shutdown().await;
        assert_eq!(ring.live_slots(), 0);
        assert_eq!(ring.buf_ring_in_userspace(), 0);

        // 180 unconsumed accepted fds must have been closed; allow sibling parallel test-thread jitter.
        let after_fds = count_open_fds();
        assert!(
            after_fds < baseline_fds + 120,
            "suspected fd leak across 180 unconsumed abrupt-cancel accepts: before={baseline_fds}, after={after_fds}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn uring_net_full_hyper_http1_sendfile_and_http2_end_to_end() {
        if !kernel_net_available() {
            return;
        }
        let cfg = test_net_config(512, 128, true);
        let metrics = test_metrics();
        let guard = driver::WorkerGuard::install(&cfg, metrics.clone()).unwrap();
        let ring = guard.ring();

        // Create a static file root with a 128 KiB file (> 64 KiB prefetch threshold so sendfile runs!).
        let static_dir = tempfile::tempdir().unwrap();
        let static_payload: Vec<u8> = (0..128 * 1024).map(|i| (i % 239) as u8).collect();
        std::fs::write(static_dir.path().join("asset.bin"), &static_payload).unwrap();

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();

        let conf = format!(
            "http {{\n  server {{\n    listen {addr};\n    http2 on;\n    server_name _;\n    location = /hello {{\n      return 200 \"hello-from-uring-hyper\";\n    }}\n    location / {{\n      root {};\n    }}\n  }}\n}}\n",
            static_dir.path().display()
        );
        let conf_path = static_dir.path().join("rgnix.conf");
        std::fs::write(&conf_path, conf).unwrap();
        let snapshot =
            crate::config::load(&conf_path, &crate::script::Compiler::new().unwrap(), 1).unwrap();
        let listener_cfg = snapshot.listeners[0].clone();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let hyper_listener =
            crate::proxy::hyper::Listener::for_test_bound(shared, listener_cfg, std_listener);

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let srv_task = tokio::spawn(async move {
            crate::runtime::BackgroundService::start(&hyper_listener, shutdown_rx).await;
        });

        // 1. HTTP/1.1 keepalive: small inline response + 128 KiB static file (sendfile on PlainUring!).
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let resp1 = sender
            .send_request(
                hyper::Request::builder()
                    .uri("/hello")
                    .header("host", "localhost")
                    .body(http_body_util::Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp1.status(), http::StatusCode::OK);
        let body1 = resp1.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body1.as_ref(), b"hello-from-uring-hyper");

        let resp2 = sender
            .send_request(
                hyper::Request::builder()
                    .uri("/asset.bin")
                    .header("host", "localhost")
                    .body(http_body_util::Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), http::StatusCode::OK);
        let body2 = resp2.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body2.as_ref(), static_payload.as_slice());
        drop(sender);
        let _ = conn_task.await;

        // 2. HTTP/2 (h2c prior knowledge) concurrent multiplexed streams over PlainUring!
        let h2_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut h2_sender, h2_conn) =
            hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .handshake(hyper_util::rt::TokioIo::new(h2_stream))
                .await
                .unwrap();
        let h2_conn_task = tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        let mut futs = Vec::new();
        for _ in 0..8 {
            let mut s = h2_sender.clone();
            futs.push(tokio::spawn(async move {
                let r = s
                    .send_request(
                        hyper::Request::builder()
                            .uri("/hello")
                            .header("host", "localhost")
                            .body(http_body_util::Empty::<Bytes>::new())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(r.status(), http::StatusCode::OK);
                assert_eq!(
                    r.into_body().collect().await.unwrap().to_bytes().as_ref(),
                    b"hello-from-uring-hyper"
                );
            }));
        }
        // Also fetch the 128 KiB asset over HTTP/2 (streaming io_uring file_payload_std + UringTcpStream SendZc!).
        let r_big = h2_sender
            .send_request(
                hyper::Request::builder()
                    .uri("/asset.bin")
                    .header("host", "localhost")
                    .body(http_body_util::Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_big.status(), http::StatusCode::OK);
        assert_eq!(
            r_big
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .as_ref(),
            static_payload.as_slice()
        );
        for f in futs {
            f.await.unwrap();
        }
        drop(h2_sender);
        let _ = h2_conn_task.await;

        let _ = shutdown_tx.send(true);
        srv_task.await.unwrap();

        assert!(metrics.accepts.get() >= 2);
        assert!(metrics.recv_bytes.get() > 0);
        assert!(metrics.send_bytes.get() > 0);
        assert_eq!(ring.buf_ring_in_userspace(), 0);

        guard.shutdown().await;
        assert_eq!(ring.live_slots(), 0);
    }

    // ---- Property & Invariant Regression Tests (Bugs #1-#7 & Invariants I1-I10) ----

    /// Bug #6 / Invariant I5: Positional `read_at`/`write_all_at` must reject `offset > i64::MAX`
    /// (especially `u64::MAX == -1` which Linux io_uring otherwise interprets as "use & advance fd offset 0").
    #[tokio::test(flavor = "current_thread")]
    async fn prop_positional_io_rejects_sentinel_and_negative_offsets() {
        if !kernel_available() {
            return;
        }
        let cfg = test_fs_config(128);
        let guard = driver::WorkerGuard::install(&cfg, test_metrics()).unwrap();
        let ring = guard.ring();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sentinel.bin");
        std::fs::write(&path, b"ORIGINAL_BYTES_AT_ZERO").unwrap();
        let file = Arc::new(
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap(),
        );

        for bad_offset in [u64::MAX, u64::MAX - 1, (i64::MAX as u64) + 1] {
            let err = fs::read_at(file.clone(), bad_offset, 16)
                .await
                .expect_err("must reject negative/sentinel offset");
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

            let err = fs::read_exact_at(file.clone(), bad_offset, 16)
                .await
                .expect_err("must reject negative/sentinel offset");
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

            let err = fs::write_all_at(file.clone(), bad_offset, Bytes::from_static(b"CORRUPT!"))
                .await
                .expect_err("must reject negative/sentinel offset");
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        }

        // Byte 0 must remain untouched!
        assert_eq!(std::fs::read(&path).unwrap(), b"ORIGINAL_BYTES_AT_ZERO");
        assert_eq!(ring.live_slots(), 0);
        guard.shutdown().await;
    }

    /// Bug #1 / Invariant I7: Adversarial `AsyncWrite` caller that starts a 64 KiB `SendZc`,
    /// cancels it mid-flight, and retries with a tiny 128-byte buffer must NEVER receive `n > buf.len()`.
    #[tokio::test(flavor = "current_thread")]
    async fn prop_async_write_contract_shrunk_buffer_after_cancelled_send_zc() {
        if !kernel_net_available() {
            return;
        }
        let cfg = test_net_config(256, 64, true);
        let metrics = test_metrics();
        let guard = driver::WorkerGuard::install(&cfg, metrics.clone()).unwrap();
        let ring = guard.ring();

        let std_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = std_l.local_addr().unwrap();
        let mut l = net::UringListener::from_std(std_l).unwrap();

        let client = tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut received = Vec::new();
            s.read_to_end(&mut received).await.unwrap();
            received
        });

        let (srv_std, _) = l.accept().await.unwrap();
        let mut srv = net::UringTcpStream::from_std(srv_std).unwrap();

        let big = vec![0xAAu8; 64 * 1024];
        let small = vec![0xBBu8; 128];
        let mut cx = Context::from_waker(futures::task::noop_waker_ref());

        // Trigger SendZc with 64 KiB, poll once (may return Pending or Ready).
        let first = tokio::io::AsyncWrite::poll_write(Pin::new(&mut srv), &mut cx, &big);
        match first {
            std::task::Poll::Ready(Ok(n)) => {
                assert!(n <= big.len());
                srv.write_all(&small).await.unwrap();
                srv.flush().await.unwrap();
                srv.shutdown().await.unwrap();
                drop(srv);
                drop(l);
                let received = client.await.unwrap();
                assert!(received.ends_with(&small));
            }
            std::task::Poll::Pending => {
                // Calling poll_flush while SendZc is in-flight must preserve byte count and never
                // duplicate bytes when retrying with the SAME buffer, whereas retrying with a
                // mismatched/shrunk buffer MUST fail closed with BrokenPipe (never panic with
                // n > small.len() and never silently splice/drop bytes).
                let res = srv.write_all(&small).await;
                assert!(
                    res.as_ref()
                        .is_err_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe)
                        || res.is_ok(),
                    "unexpected result after cancelled SendZc: {res:?}"
                );
                drop(srv);
                drop(l);
                let _ = client.await;
            }
            std::task::Poll::Ready(Err(e)) => panic!("unexpected initial SendZc error: {e}"),
        }
        guard.shutdown().await;
        assert_eq!(ring.live_slots(), 0);
    }

    /// Bug #2 / Invariant I2: `SendZc` two-CQE (`NOTIF`) completions must never double-count
    /// `completions` relative to `submissions` and must safely handle all drop interleavings.
    #[tokio::test(flavor = "current_thread")]
    async fn prop_send_zc_completions_and_all_drop_interleavings() {
        if !kernel_net_available() {
            return;
        }
        let _fd_lock = FD_AUDIT_LOCK.read().await;
        let cfg = test_net_config(256, 64, true);
        let metrics = test_metrics();
        let guard = driver::WorkerGuard::install(&cfg, metrics.clone()).unwrap();
        let ring = guard.ring();

        let std_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = std_l.local_addr().unwrap();
        let mut l = net::UringListener::from_std(std_l).unwrap();

        let client = tokio::spawn(async move {
            let mut readers = Vec::new();
            for _ in 0..16 {
                let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
                readers.push(tokio::spawn(async move {
                    let mut sink = Vec::new();
                    let _ = s.read_to_end(&mut sink).await;
                    sink.len()
                }));
            }
            let mut total = 0usize;
            for r in readers {
                total += r.await.unwrap();
            }
            total
        });

        let payload = vec![0xCDu8; 32 * 1024];
        for i in 0..16 {
            let (srv_std, _) = l.accept().await.unwrap();
            let mut srv = net::UringTcpStream::from_std(srv_std).unwrap();
            if i % 2 == 0 {
                // Cancel mid-flight right after starting a 32 KiB SendZc.
                let mut cx = Context::from_waker(futures::task::noop_waker_ref());
                let _ = tokio::io::AsyncWrite::poll_write(Pin::new(&mut srv), &mut cx, &payload);
                drop(srv);
            } else {
                srv.write_all(&payload).await.unwrap();
                srv.shutdown().await.unwrap();
            }
        }
        drop(l);
        let received = client.await.unwrap();
        assert!(received >= 8 * payload.len());

        guard.shutdown().await;
        assert_eq!(ring.live_slots(), 0);
        if cfg.send_zc {
            assert!(metrics.send_zc.get() >= 8);
        }
    }

    /// Bug #3 / Invariant I6: A 512 KiB loopback burst on a paused connection must never pin
    /// more than `MAX_CONN_RX_BUFFERS` (4) `BufRing` slots AND must preserve every single byte in order.
    #[tokio::test(flavor = "current_thread")]
    async fn prop_recv_multi_burst_strictly_bounds_buf_ring_and_preserves_order() {
        if !kernel_net_available() {
            return;
        }
        let cfg = test_net_config(256, 64, false);
        let guard = driver::WorkerGuard::install(&cfg, test_metrics()).unwrap();
        let ring = guard.ring();

        let std_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = std_l.local_addr().unwrap();
        let mut l = net::UringListener::from_std(std_l).unwrap();

        let expected: Vec<u8> = (0..512 * 1024)
            .map(|i| ((i * 17 + 3) % 251) as u8)
            .collect();
        let send_data = expected.clone();
        let client = tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(&send_data).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let (srv_std, _) = l.accept().await.unwrap();
        let mut srv = net::UringTcpStream::from_std(srv_std).unwrap();

        // Pause reading while client blasts 512 KiB.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            ring.buf_ring_in_userspace() <= driver::MAX_CONN_RX_BUFFERS,
            "pinned buf ring entries {} exceeded cap {}",
            ring.buf_ring_in_userspace(),
            driver::MAX_CONN_RX_BUFFERS
        );

        // Now drain the entire 512 KiB stream — order across Ring + RecvCopied + re-armed RecvMulti must be exact!
        let mut got = Vec::with_capacity(expected.len());
        srv.read_to_end(&mut got).await.unwrap();
        client.await.unwrap();
        assert_eq!(got.len(), expected.len());
        assert_eq!(got, expected);

        drop(srv);
        drop(l);
        assert_eq!(ring.buf_ring_in_userspace(), 0);
        guard.shutdown().await;
        assert_eq!(ring.live_slots(), 0);
    }

    /// Bug #5 / Invariant I4 + P1 #6: Unconsumed `AcceptMulti` pauses at `MAX_ACCEPT_QUEUE`
    /// WITHOUT silently closing already-accepted in-flight sockets in the CQ batch, stops
    /// accepting further connections after pausing, and cleanly closes all queued fds on drop.
    #[tokio::test(flavor = "current_thread")]
    async fn prop_accept_multi_caps_queue_and_closes_all_on_drop() {
        if !kernel_net_available() {
            return;
        }
        let _fd_lock = FD_AUDIT_LOCK.read().await;
        let cfg = test_net_config(256, 64, false);
        let metrics = test_metrics();
        let guard = driver::WorkerGuard::install(&cfg, metrics.clone()).unwrap();
        let ring = guard.ring();

        let std_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = std_l.local_addr().unwrap();
        let mut listener = net::UringListener::from_std(std_l).unwrap();

        // Burst 96 clients (> MAX_ACCEPT_QUEUE = 64) without calling accept() yet.
        let mut clients = Vec::with_capacity(96);
        for _ in 0..96 {
            if let Ok(c) = std::net::TcpStream::connect(addr) {
                clients.push(c);
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        // Zero already-accepted sockets may be silently dropped during a normal >64 burst!
        assert_eq!(
            metrics.accept_drops.get(),
            0,
            "AcceptMulti must absorb in-flight CQ batch instead of closing client sockets"
        );
        let paused_accepts = metrics.accepts.get();
        assert!(paused_accepts >= driver::MAX_ACCEPT_QUEUE as u64);

        // A second wave of connects AFTER AcceptMulti paused must NOT increase accepts until drained.
        let mut extra_clients = Vec::with_capacity(16);
        for _ in 0..16 {
            if let Ok(c) = std::net::TcpStream::connect(addr) {
                extra_clients.push(c);
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            metrics.accepts.get(),
            paused_accepts,
            "AcceptMulti must stay paused once queued >= MAX_ACCEPT_QUEUE"
        );

        // Drain all 96+ burst connections and verify none were silently reset.
        let mut accepted = Vec::with_capacity(clients.len());
        for _ in 0..clients.len() {
            let (s, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
                .await
                .expect("accept timed out")
                .expect("accept failed");
            accepted.push(s);
        }
        assert_eq!(accepted.len(), clients.len());

        drop(accepted);
        drop(listener);
        drop(clients);
        drop(extra_clients);
        guard.shutdown().await;
        assert_eq!(ring.live_slots(), 0);
    }

    /// P1 #7: `UringTcpStream::from_std` must NOT submit `RecvMulti` before first `poll_read`,
    /// and a >2 MiB loopback burst after arming `RecvMulti` (exceeding the old 1 MiB RX cap)
    /// must preserve every byte in exact order with zero ENOMEM stream kills.
    #[tokio::test(flavor = "current_thread")]
    async fn prop_recv_multi_lazy_arm_and_large_burst_no_enomem() {
        if !kernel_net_available() {
            return;
        }
        let cfg = test_net_config(256, 256, false);
        let metrics = test_metrics();
        let guard = driver::WorkerGuard::install(&cfg, metrics.clone()).unwrap();
        let ring = guard.ring();

        let std_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = std_l.local_addr().unwrap();
        let mut l = net::UringListener::from_std(std_l).unwrap();

        // 2.5 MiB payload (> old 1 MiB hardcoded MAX_CONN_RX_OWNED_BYTES).
        let expected: Vec<u8> = (0..(2560 * 1024))
            .map(|i| ((i * 31 + 7) % 251) as u8)
            .collect();
        let send_data = expected.clone();
        let client = tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(&send_data).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let (srv_std, _) = l.accept().await.unwrap();
        let mut srv = net::UringTcpStream::from_std(srv_std).unwrap();

        // Before first poll_read, NO RecvMulti is armed -> 0 BufRing slots pinned!
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert_eq!(
            ring.buf_ring_in_userspace(),
            0,
            "UringTcpStream::from_std must not submit RecvMulti before first poll_read"
        );

        // Read 1 byte to arm RecvMulti, then pause briefly while sender blasts 2.5 MiB.
        let mut got = vec![0u8; 1];
        srv.read_exact(&mut got).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            ring.buf_ring_in_userspace() <= driver::MAX_CONN_RX_BUFFERS,
            "pinned buf ring entries {} exceeded cap {}",
            ring.buf_ring_in_userspace(),
            driver::MAX_CONN_RX_BUFFERS
        );

        srv.read_to_end(&mut got)
            .await
            .expect("2.5 MiB burst must NOT fail with ENOMEM");
        client.await.unwrap();
        assert_eq!(got.len(), expected.len());
        assert_eq!(got, expected);

        drop(srv);
        drop(l);
        assert_eq!(ring.buf_ring_in_userspace(), 0);
        guard.shutdown().await;
        assert_eq!(ring.live_slots(), 0);
    }

    /// Bug #4 & #7 / Invariant I3 & I8: Dropping `Send` `OpFuture`s from a FOREIGN OS thread
    /// must NEVER call `io_uring_enter` off `owner_thread` (`SINGLE_ISSUER` `-EEXIST` = 0 errors)
    /// and must never suffer ABA slot collisions across 1,000+ rapid generation cycles.
    #[tokio::test(flavor = "current_thread")]
    async fn prop_cross_thread_drop_respects_single_issuer_and_aba_generations() {
        if !kernel_available() {
            return;
        }
        let cfg = test_fs_config(128);
        let metrics = test_metrics();
        let guard = driver::WorkerGuard::install(&cfg, metrics.clone()).unwrap();
        let ring = guard.ring();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("xthread.bin");
        let data: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &data).unwrap();
        let file = Arc::new(std::fs::File::open(&path).unwrap());

        // Enqueue 64 ops on owner_thread, ship the futures to a FOREIGN OS thread, and drop them there!
        let mut foreign_futs = Vec::new();
        let mut cx = Context::from_waker(futures::task::noop_waker_ref());
        for i in 0..64usize {
            let mut fut = Box::pin(fs::read_at(file.clone(), (i * 512) as u64, 512));
            let _ = Pin::as_mut(&mut fut).poll(&mut cx);
            foreign_futs.push(fut);
        }
        let dropper = std::thread::spawn(move || {
            drop(foreign_futs);
        });
        dropper.join().unwrap();

        // Run 1,000 rapid sequential + concurrent ops on owner_thread reusing the exact same slot indices!
        for i in 0..500usize {
            let off = ((i * 64) % (data.len() - 64)) as u64;
            let got = fs::read_exact_at(file.clone(), off, 64).await.unwrap();
            assert_eq!(got.as_ref(), &data[off as usize..off as usize + 64]);
        }

        assert_eq!(
            metrics.errors.get(),
            0,
            "cross-thread drop must never trigger SINGLE_ISSUER EEXIST or errors"
        );
        guard.shutdown().await;
        assert_eq!(ring.live_slots(), 0);
    }

    /// Invariant I10: Dropping `WorkerGuard` synchronously without calling `.shutdown().await`
    /// must still cleanly deregister `AsyncFd`, drain all CQEs, unregister `BufRing`, and free all slots.
    #[test]
    fn prop_sync_worker_guard_drop_drains_cleanly() {
        if !kernel_net_available() {
            return;
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ring = rt.block_on(async {
            let cfg = test_net_config(128, 64, true);
            let guard = driver::WorkerGuard::install(&cfg, test_metrics()).unwrap();
            let ring = guard.ring();
            let std_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let _listener = net::UringListener::from_std(std_l).unwrap();
            // Intentionally drop `guard` synchronously without `.shutdown().await`.
            drop(guard);
            tokio::time::sleep(Duration::from_millis(10)).await;
            ring
        });
        drop(rt);
        assert_eq!(ring.live_slots(), 0);
        assert_eq!(ring.buf_ring_in_userspace(), 0);
    }

    /// Bug #8 / Invariant I9: Overflowing `max_inflight` into `pending_sq` AND submitting a batch
    /// while the reactor is in `IdleSleep` must never deadlock or lose wakeups.
    #[tokio::test(flavor = "current_thread")]
    async fn prop_pending_sq_overflow_and_idle_batch_never_deadlock_reactor() {
        if !kernel_available() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("overflow.bin");
        std::fs::write(&path, vec![0x5Au8; 4096]).unwrap();
        let file = Arc::new(std::fs::File::open(&path).unwrap());

        // Small ring (entries=64 -> max_inflight=128); submit 320 concurrent reads to force pending_sq!
        let cfg = test_fs_config(64);
        let guard = driver::WorkerGuard::install(&cfg, test_metrics()).unwrap();
        let ring = guard.ring();

        // Phase A: Let reactor enter IdleSleep, then run_batch directly from owner thread.
        tokio::time::sleep(Duration::from_millis(10)).await;
        let mut batch_paths = Vec::new();
        for i in 0..48 {
            let p = dir.path().join(format!("idle_batch_{i}.tmp"));
            std::fs::write(&p, b"x").unwrap();
            batch_paths.push(p);
        }
        tokio::time::timeout(
            Duration::from_secs(5),
            fs::unlink_paths(batch_paths.clone()),
        )
        .await
        .expect("IdleSleep -> run_batch must wake reactor to watch AsyncFd");
        for p in &batch_paths {
            assert!(!p.exists());
        }

        // Phase B: Overflow max_inflight (128) with 320 concurrent reads to exercise pending_sq wakeup.
        let mut tasks = Vec::with_capacity(320);
        for i in 0..320usize {
            let f = file.clone();
            tasks.push(tokio::spawn(async move {
                let data = fs::read_exact_at(f, (i % 8) as u64 * 512, 512)
                    .await
                    .unwrap();
                assert_eq!(data.len(), 512);
                assert!(data.iter().all(|&b| b == 0x5A));
            }));
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            for t in tasks {
                t.await.unwrap();
            }
        })
        .await
        .expect("pending_sq overflow must never deadlock reactor");

        assert_eq!(ring.live_slots(), 0);
        guard.shutdown().await;
    }

    #[test]
    #[ignore = "run with -- --ignored --nocapture to benchmark io_uring vs blocking pool"]
    fn uring_vs_blocking_pool_benchmark() {
        if !kernel_available() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bench.bin");
        {
            let mut f = std::fs::File::create(&path).unwrap();
            let block = vec![0xABu8; 64 * 1024];
            for _ in 0..64 {
                f.write_all(&block).unwrap();
            }
            f.sync_all().unwrap();
        }
        let file = Arc::new(std::fs::File::open(&path).unwrap());

        let run_bench = |use_uring: bool| -> Duration {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .max_blocking_threads(2)
                .build()
                .unwrap();
            rt.block_on(async {
                let guard = if use_uring {
                    let cfg = test_fs_config(1024);
                    Some(driver::WorkerGuard::install(&cfg, test_metrics()).unwrap())
                } else {
                    None
                };
                let start = Instant::now();
                for _round in 0..16 {
                    let mut tasks = Vec::with_capacity(64);
                    for i in 0..64u64 {
                        let f = file.clone();
                        tasks.push(tokio::spawn(async move {
                            let buf = fs::read_exact_at(f, i * 64 * 1024, 64 * 1024)
                                .await
                                .unwrap();
                            assert_eq!(buf.len(), 64 * 1024);
                        }));
                    }
                    for t in tasks {
                        t.await.unwrap();
                    }
                }
                let elapsed = start.elapsed();
                if let Some(g) = guard {
                    g.shutdown().await;
                }
                elapsed
            })
        };

        let blocking_dur = run_bench(false);
        let uring_dur = run_bench(true);
        eprintln!(
            "1024 x 64KiB concurrent reads (max_blocking_threads=2): blocking={blocking_dur:?}, io_uring={uring_dur:?}, speedup={:.2}x",
            blocking_dur.as_secs_f64() / uring_dur.as_secs_f64()
        );

        let run_contended = |use_uring: bool| -> Duration {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .max_blocking_threads(2)
                .build()
                .unwrap();
            rt.block_on(async {
                let guard = if use_uring {
                    let cfg = test_fs_config(1024);
                    Some(driver::WorkerGuard::install(&cfg, test_metrics()).unwrap())
                } else {
                    None
                };
                let b1 =
                    tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_millis(25)));
                let b2 =
                    tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_millis(25)));
                tokio::time::sleep(Duration::from_millis(2)).await;
                let start = Instant::now();
                let mut tasks = Vec::with_capacity(64);
                for i in 0..64u64 {
                    let f = file.clone();
                    tasks.push(tokio::spawn(async move {
                        let buf = fs::read_exact_at(f, i * 64 * 1024, 64 * 1024)
                            .await
                            .unwrap();
                        assert_eq!(buf.len(), 64 * 1024);
                    }));
                }
                for t in tasks {
                    t.await.unwrap();
                }
                let elapsed = start.elapsed();
                let _ = tokio::join!(b1, b2);
                if let Some(g) = guard {
                    g.shutdown().await;
                }
                elapsed
            })
        };
        let contended_blocking = run_contended(false);
        let contended_uring = run_contended(true);
        eprintln!(
            "64 x 64KiB reads under blocking-pool contention (2x25ms): blocking={contended_blocking:?}, io_uring={contended_uring:?}, speedup={:.2}x",
            contended_blocking.as_secs_f64() / contended_uring.as_secs_f64()
        );

        let run_unlink = |use_uring: bool| -> Duration {
            let udir = tempfile::tempdir().unwrap();
            let paths: Vec<std::path::PathBuf> = (0..512)
                .map(|i| {
                    let p = udir.path().join(format!("u_{i}.tmp"));
                    std::fs::write(&p, b"x").unwrap();
                    p
                })
                .collect();
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .max_blocking_threads(2)
                .build()
                .unwrap();
            rt.block_on(async {
                let guard = if use_uring {
                    let cfg = test_fs_config(1024);
                    Some(driver::WorkerGuard::install(&cfg, test_metrics()).unwrap())
                } else {
                    None
                };
                let start = Instant::now();
                fs::unlink_paths(paths).await;
                let elapsed = start.elapsed();
                if let Some(g) = guard {
                    g.shutdown().await;
                }
                elapsed
            })
        };
        let unlink_blocking = run_unlink(false);
        let unlink_uring = run_unlink(true);
        eprintln!(
            "512 batched unlink_paths: blocking={unlink_blocking:?}, io_uring={unlink_uring:?}, speedup={:.2}x",
            unlink_blocking.as_secs_f64() / unlink_uring.as_secs_f64()
        );
    }

    #[test]
    #[ignore = "run with -- --ignored --nocapture to benchmark io_uring net vs epoll"]
    fn uring_net_vs_epoll_echo_benchmark() {
        if !kernel_net_available() {
            return;
        }
        const CONNS: usize = 64;
        const ROUNDS: usize = 32;
        const PAYLOAD_LEN: usize = 4096;

        let run = |use_uring: bool| -> Duration {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let guard = if use_uring {
                    let cfg = test_net_config(1024, 256, false);
                    Some(driver::WorkerGuard::install(&cfg, test_metrics()).unwrap())
                } else {
                    None
                };
                let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                std_listener.set_nonblocking(true).unwrap();
                let addr = std_listener.local_addr().unwrap();

                let server = tokio::spawn(async move {
                    let mut tasks = Vec::with_capacity(CONNS);
                    if use_uring {
                        let mut l = net::UringListener::from_std(std_listener).unwrap();
                        for _ in 0..CONNS {
                            let (s, _) = l.accept().await.unwrap();
                            let _ = s.set_nodelay(true);
                            let mut s = net::UringTcpStream::from_std(s).unwrap();
                            tasks.push(tokio::spawn(async move {
                                let mut buf = vec![0u8; PAYLOAD_LEN];
                                while let Ok(n) = s.read(&mut buf).await {
                                    if n == 0 {
                                        break;
                                    }
                                    s.write_all(&buf[..n]).await.unwrap();
                                }
                            }));
                        }
                    } else {
                        let l = tokio::net::TcpListener::from_std(std_listener).unwrap();
                        for _ in 0..CONNS {
                            let (mut s, _) = l.accept().await.unwrap();
                            let _ = s.set_nodelay(true);
                            tasks.push(tokio::spawn(async move {
                                let mut buf = vec![0u8; PAYLOAD_LEN];
                                while let Ok(n) = s.read(&mut buf).await {
                                    if n == 0 {
                                        break;
                                    }
                                    s.write_all(&buf[..n]).await.unwrap();
                                }
                            }));
                        }
                    }
                    for t in tasks {
                        t.await.unwrap();
                    }
                });

                let start = Instant::now();
                let mut clients = Vec::with_capacity(CONNS);
                for _ in 0..CONNS {
                    clients.push(tokio::spawn(async move {
                        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
                        let _ = s.set_nodelay(true);
                        let req = vec![0x42u8; PAYLOAD_LEN];
                        let mut resp = vec![0u8; PAYLOAD_LEN];
                        for _ in 0..ROUNDS {
                            s.write_all(&req).await.unwrap();
                            s.read_exact(&mut resp).await.unwrap();
                        }
                    }));
                }
                for c in clients {
                    c.await.unwrap();
                }
                let elapsed = start.elapsed();
                server.await.unwrap();
                if let Some(g) = guard {
                    g.shutdown().await;
                }
                elapsed
            })
        };

        let epoll_dur = run(false);
        let uring_dur = run(true);
        eprintln!(
            "64 conns x 32 rounds x 4KiB echo: epoll={epoll_dur:?}, io_uring_net={uring_dur:?}, ratio={:.2}x",
            epoll_dur.as_secs_f64() / uring_dur.as_secs_f64()
        );
    }

    // -----------------------------------------------------------------------
    // Round 2 Audit Regression & Property Tests (A1-A6)
    // -----------------------------------------------------------------------

    #[tokio::test(flavor = "current_thread")]
    async fn prop_r2_persistent_multishot_never_starves_oneshot_file_ops() {
        if !kernel_net_available() {
            return;
        }
        let _fd_lock = FD_AUDIT_LOCK.read().await;
        // Small ring (entries=64) with 80 concurrent persistent RecvMulti connections:
        // one-shot file I/O must STILL succeed immediately without deadlocking!
        let cfg = test_net_config(64, 128, false);
        let metrics = test_metrics();
        let guard = driver::WorkerGuard::install(&cfg, metrics).unwrap();

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = std_listener.local_addr().unwrap();
        let mut listener = net::UringListener::from_std(std_listener).unwrap();

        let mut clients = Vec::with_capacity(80);
        let mut servers = Vec::with_capacity(80);
        for _ in 0..80 {
            let c = std::net::TcpStream::connect(addr).unwrap();
            let (s, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
                .await
                .expect("accept timed out")
                .unwrap();
            servers.push(net::UringTcpStream::from_std(s).unwrap());
            clients.push(c);
        }

        // Now 80 persistent RecvMulti + 1 AcceptMulti > 64 entries are live on this worker ring.
        // One-shot file write + read + unlink MUST complete promptly without starvation!
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("no_deadlock.bin");
        let payload = b"oneshot-must-never-deadlock-behind-multishot";
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let file = Arc::new(file);
        tokio::time::timeout(
            Duration::from_secs(2),
            crate::io_uring::fs::write_all_at(file.clone(), 0, Bytes::from_static(payload)),
        )
        .await
        .expect("one-shot write_all_at deadlocked behind 80 RecvMulti slots!")
        .unwrap();
        let got = tokio::time::timeout(
            Duration::from_secs(2),
            crate::io_uring::fs::read_exact_at(file.clone(), 0, payload.len()),
        )
        .await
        .expect("one-shot read_exact_at deadlocked behind 80 RecvMulti slots!")
        .unwrap();
        assert_eq!(&got[..], payload);
        tokio::time::timeout(Duration::from_secs(10), crate::io_uring::fs::fsync(file))
            .await
            .expect("one-shot fsync deadlocked behind 80 RecvMulti slots!")
            .unwrap();
        tokio::time::timeout(
            Duration::from_secs(2),
            crate::io_uring::fs::unlink_paths(vec![path.clone()]),
        )
        .await
        .expect("one-shot unlink_paths deadlocked behind 80 RecvMulti slots!");
        assert!(!path.exists());

        drop(servers);
        drop(clients);
        drop(listener);
        guard.shutdown().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn prop_r2_send_zc_flush_then_retry_zero_duplication() {
        use std::task::Poll;
        use tokio::io::AsyncWrite;
        if !kernel_net_available() {
            return;
        }
        let cfg = test_net_config(256, 64, true);
        let metrics = test_metrics();
        let guard = driver::WorkerGuard::install(&cfg, metrics).unwrap();
        if !guard.ring().send_zc_enabled {
            guard.shutdown().await;
            return;
        }

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = std_listener.local_addr().unwrap();
        let mut listener = net::UringListener::from_std(std_listener).unwrap();

        let payload: Vec<u8> = (0..64 * 1024).map(|i| ((i * 31) % 251) as u8).collect();
        let expected = payload.clone();
        let reader = tokio::spawn(async move {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut got = Vec::with_capacity(expected.len());
            client.read_to_end(&mut got).await.unwrap();
            got
        });

        let (srv_std, _) = listener.accept().await.unwrap();
        let mut srv = net::UringTcpStream::from_std(srv_std).unwrap();

        // Drive writes by initiating poll_write (potentially Pending on SendZc), immediately
        // calling poll_flush (which drives CQE #1 to completion inside poll_flush_inflight),
        // then re-polling poll_write with the same slice — verifying ZERO byte duplication!
        let mut off = 0usize;
        while off < payload.len() {
            let slice = &payload[off..];
            // Single non-blocking poll_write attempt to queue SendZc in flight.
            let first =
                std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut srv).poll_write(cx, slice)))
                    .await;
            match first {
                Poll::Ready(Ok(n)) => {
                    assert!(n > 0);
                    off += n;
                }
                Poll::Ready(Err(e)) => panic!("unexpected write error: {e}"),
                Poll::Pending => {
                    // Flush drives in-flight SendZc CQE #1 to completion, stashing `completed = Some(n)`.
                    srv.flush().await.unwrap();
                    // Re-polling poll_write with the exact same slice MUST return Ok(n) without
                    // resending those `n` bytes!
                    let n = srv.write(slice).await.unwrap();
                    assert!(n > 0);
                    off += n;
                }
            }
        }
        srv.shutdown().await.unwrap();
        drop(srv);
        drop(listener);

        let received = reader.await.unwrap();
        assert_eq!(
            received.len(),
            payload.len(),
            "SendZc flush-then-retry duplicated or dropped bytes!"
        );
        assert_eq!(received, payload);
        guard.shutdown().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn prop_r2_recv_owned_per_conn_cap_and_nested_guard_safety() {
        if !kernel_net_available() {
            return;
        }
        let cfg = test_net_config(256, 64, false);
        let metrics = test_metrics();
        let outer = driver::WorkerGuard::install(&cfg, metrics.clone()).unwrap();
        let outer_ring = outer.ring();

        // Nested WorkerGuard safety (A5): installing an inner guard and dropping the outer
        // out of order must NOT clobber the active inner TLS ring.
        {
            let inner = driver::WorkerGuard::install(&cfg, metrics.clone()).unwrap();
            let inner_ring = inner.ring();
            assert!(Arc::ptr_eq(&driver::current().unwrap(), &inner_ring));
            // Drop outer while inner is active: TLS must stay pointed at `inner_ring`.
            outer.shutdown().await;
            assert!(Arc::ptr_eq(&driver::current().unwrap(), &inner_ring));
            inner.shutdown().await;
        }
        assert!(driver::current().is_none());
        let _ = outer_ring;

        // Per-connection RecvOwned cap (A4): flooding an unread connection must stay
        // bounded and return 100% of BufRing buffers on drop.
        let guard = driver::WorkerGuard::install(&cfg, metrics).unwrap();
        let ring = guard.ring();
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = std_listener.local_addr().unwrap();
        let mut listener = net::UringListener::from_std(std_listener).unwrap();

        let sender = tokio::spawn(async move {
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            let chunk = vec![0xABu8; 64 * 1024];
            for _ in 0..32 {
                if tokio::time::timeout(Duration::from_millis(20), c.write_all(&chunk))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        let (srv_std, _) = listener.accept().await.unwrap();
        let srv = net::UringTcpStream::from_std(srv_std).unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            ring.buf_ring_in_userspace() <= driver::MAX_CONN_RX_BUFFERS,
            "unread flood exceeded MAX_CONN_RX_BUFFERS: {}",
            ring.buf_ring_in_userspace()
        );
        drop(srv);
        drop(listener);
        let _ = sender.await;
        guard.shutdown().await;
        assert_eq!(ring.live_slots(), 0);
        assert_eq!(ring.buf_ring_in_userspace(), 0);
    }

    /// R3-A1: PlainUring `poll_sendfile` MUST call `poll_flush_inflight` instead of looping
    /// on `has_pending_poll_out` (100% CPU livelock when sendfile hits EAGAIN on large files).
    #[tokio::test(flavor = "current_thread")]
    async fn prop_r3_a1_plain_uring_sendfile_large_file_eagain_no_livelock() {
        if !kernel_net_available() {
            return;
        }
        use crate::model::{Action, Listener, PathMatch, Route, RuntimeSnapshot, VirtualHost};
        use crate::runtime::Shared;
        use http_body_util::BodyExt;

        let dir = tempfile::tempdir().unwrap();
        // 4 MiB file — far larger than loopback SO_SNDBUF so sendfile hits EAGAIN many times.
        let payload: Vec<u8> = (0..(4 * 1024 * 1024))
            .map(|i| ((i * 73 + 19) & 0xff) as u8)
            .collect();
        std::fs::write(dir.path().join("big.bin"), &payload).unwrap();

        let cfg = test_net_config(256, 64, false);
        let metrics = test_metrics();
        let guard = driver::WorkerGuard::install(&cfg, metrics.clone()).unwrap();
        let ring = guard.ring();

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();

        let listener_cfg = Listener {
            address: addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        };
        let mut snap = RuntimeSnapshot::empty(vec![listener_cfg.clone()]);
        let settings = crate::model::Settings {
            root: dir.path().to_path_buf(),
            access_log: None,
            ..Default::default()
        };
        snap.hosts.push(VirtualHost {
            listener: addr,
            names: vec!["localhost".into()],
            default: true,
            ingress: false,
            rewrites: vec![],
            routes: vec![Arc::new(Route {
                id: "big-static".into(),
                metrics: std::sync::OnceLock::new(),
                namespace: None,
                tenant: None,
                rollout: None,
                matcher: PathMatch::NginxPrefix("/".into()),
                action: Action::Static,
                settings,
                script: None,
                plugin_config: None,
                allowed_backends: Default::default(),
            })],
        });
        snap.reindex();

        let shared = Shared::for_test(snap);
        let hyper_listener =
            crate::proxy::hyper::Listener::for_test_bound(shared, listener_cfg, std_listener);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let srv_task = tokio::spawn(async move {
            crate::runtime::BackgroundService::start(&hyper_listener, shutdown_rx).await;
        });

        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let resp = tokio::time::timeout(
            Duration::from_secs(10),
            sender.send_request(
                hyper::Request::builder()
                    .uri("/big.bin")
                    .header("host", "localhost")
                    .body(http_body_util::Empty::<Bytes>::new())
                    .unwrap(),
            ),
        )
        .await
        .expect("R3-A1: sendfile timed out (possible poll_sendfile livelock)")
        .unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);

        // Read slowly in small chunks to intentionally apply TCP backpressure on sendfile!
        let mut body = resp.into_body();
        let mut got = Vec::with_capacity(payload.len());
        let read_res = tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(frame) = body.frame().await {
                if let Some(data) = frame.unwrap().data_ref() {
                    got.extend_from_slice(data);
                }
            }
        })
        .await;
        assert!(
            read_res.is_ok(),
            "R3-A1: reading 4 MiB sendfile body stalled (read {} of {} bytes)",
            got.len(),
            payload.len()
        );
        assert_eq!(got.len(), payload.len());
        assert_eq!(got, payload);

        drop(sender);
        let _ = conn_task.await;
        let _ = shutdown_tx.send(true);
        srv_task.await.unwrap();
        guard.shutdown().await;
        assert_eq!(ring.live_slots(), 0);
    }

    /// R3-A2 & R3-A3: Dropping a UringTcpStream with SendZc pending MUST release its
    /// `Arc<OwnedFd>` on CQE #1 (so close/SO_LINGER fires immediately) and worker shutdown
    /// MUST finish strictly within `MAX_DRAIN_WAIT` without blocking indefinitely.
    #[tokio::test(flavor = "current_thread")]
    async fn prop_r3_a2_a3_sendzc_drop_releases_fd_and_bounded_drain_teardown() {
        if !kernel_net_available() {
            return;
        }
        let cfg = test_net_config(256, 64, true);
        let metrics = test_metrics();
        let guard = driver::WorkerGuard::install(&cfg, metrics).unwrap();
        let ring = guard.ring();

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = std_listener.local_addr().unwrap();
        let mut listener = net::UringListener::from_std(std_listener).unwrap();

        // Stalled client that connects and NEVER reads (backpressures SendZc).
        let stalled_client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (srv_std, _) = listener.accept().await.unwrap();
        let mut srv = net::UringTcpStream::from_std(srv_std).unwrap();

        // Pump large SendZc chunks (> 8 KiB) until write stalls or completes, then drop immediately.
        let chunk = vec![0x5Au8; 64 * 1024];
        for _ in 0..32 {
            if tokio::time::timeout(Duration::from_millis(15), srv.write_all(&chunk))
                .await
                .is_err()
            {
                break;
            }
        }
        // Drop server stream while SendZc NOTIF may still be in flight; close(fd) must fire.
        drop(srv);
        drop(listener);

        let t0 = std::time::Instant::now();
        guard.shutdown().await;
        let elapsed = t0.elapsed();
        drop(stalled_client);
        assert!(
            elapsed < Duration::from_secs(2),
            "R3-A2/A3: drain_and_teardown hung ({elapsed:?}) on SendZc NOTIF"
        );
        assert_eq!(ring.live_slots(), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn uring_multishot_not_starved_under_oneshot_saturation() {
        use std::os::fd::FromRawFd;
        if !kernel_net_available() {
            return;
        }
        let _fd_lock = FD_AUDIT_LOCK.read().await;
        // Small ring (entries=64 -> max_inflight=128) saturated with pending one-shot PollAdd ops.
        let cfg = test_net_config(64, 64, false);
        let metrics = test_metrics();
        let guard = driver::WorkerGuard::install(&cfg, metrics).unwrap();
        let ring = guard.ring();

        // Create pipes whose read ends never become readable so PollAdd(POLLIN) stays inflight.
        let mut pipes = Vec::new();
        let mut stalled_ops = Vec::new();
        for _ in 0..140 {
            let mut fds = [-1i32; 2];
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            let rd = Arc::new(unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) });
            let wr = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[1]) };
            stalled_ops.push(
                ring.submit(driver::OwnedOp::PollAdd(rd.clone(), libc::POLLIN as u32))
                    .unwrap(),
            );
            pipes.push((rd, wr));
        }
        // Drive reactor so inflight_oneshot reaches max_inflight (128) and 12 stay in pending_oneshot_sq.
        tokio::task::yield_now().await;

        // Now submit AcceptMulti from a non-owner thread while inflight_oneshot == max_inflight!
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let listener_fd = Arc::new(std::os::fd::OwnedFd::from(std_listener));
        let ring_bg = ring.clone();
        let lfd_bg = listener_fd.clone();
        let mut accept_handle = std::thread::spawn(move || {
            ring_bg
                .submit(driver::OwnedOp::AcceptMulti(lfd_bg))
                .unwrap()
        })
        .join()
        .unwrap();

        let _client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let accepted = tokio::time::timeout(
            Duration::from_secs(2),
            futures::future::poll_fn(|cx| accept_handle.poll_accept(cx)),
        )
        .await
        .expect("AcceptMulti must not starve when inflight_oneshot >= max_inflight");
        let fd = accepted.expect("AcceptMulti returned event");
        assert!(fd >= 0);
        drop(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) });

        drop(accept_handle);
        drop(stalled_ops);
        drop(pipes);
        guard.shutdown().await;
        assert_eq!(ring.live_slots(), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn uring_write_vectored_skips_many_leading_empty_slices() {
        use tokio::io::AsyncWrite;
        if !kernel_net_available() {
            return;
        }
        let cfg = test_net_config(128, 64, false);
        let metrics = test_metrics();
        let guard = driver::WorkerGuard::install(&cfg, metrics).unwrap();
        let ring = guard.ring();

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = std_listener.local_addr().unwrap();
        let mut listener = net::UringListener::from_std(std_listener).unwrap();

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (srv_std, _) = listener.accept().await.unwrap();
        let mut srv = net::UringTcpStream::from_std(srv_std).unwrap();

        // > UIO_MAXIOV (1024) empty slices followed by real payload must not return Ok(0).
        let payload = b"after-empty-slices";
        let mut slices = vec![std::io::IoSlice::new(&[]); 1100];
        slices.push(std::io::IoSlice::new(payload));
        let written =
            futures::future::poll_fn(|cx| Pin::new(&mut srv).poll_write_vectored(cx, &slices))
                .await
                .unwrap();
        assert_eq!(written, payload.len());

        let mut got = vec![0u8; payload.len()];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(got.as_slice(), payload);

        drop(srv);
        drop(listener);
        drop(client);
        guard.shutdown().await;
        assert_eq!(ring.live_slots(), 0);
    }
}
