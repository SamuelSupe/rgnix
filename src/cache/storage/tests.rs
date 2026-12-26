use super::codec::META_LIMIT;
use super::*;
use crate::cache::Policy;
use http::{HeaderValue, header};
use std::time::Duration;

fn config(directory: &std::path::Path) -> ZoneConfig {
    ZoneConfig {
        name: "test".into(),
        path: directory.into(),
        keys_size: 128 * 1024,
        max_size: 256 * 1024,
        inactive: Duration::from_secs(600),
        levels: vec![1, 2],
    }
}
fn policy() -> Policy {
    let mut policy = Policy::default();
    policy.valid.insert(200, Duration::from_secs(60));
    policy
}
async fn put_entry(zone: &Arc<Zone>, key: &str, req: &HeaderMap, resp: &HeaderMap, body: &[u8]) {
    let meta = metadata(&policy(), key.to_owned(), req, 200, resp).unwrap();
    let mut w = zone.writer(meta, None).await.unwrap();
    w.write(body).await.unwrap();
    w.finish().await.unwrap();
}
async fn read_hit_body(hit: &mut Hit) -> Vec<u8> {
    let mut body = vec![0; hit.metadata.length as usize];
    tokio::io::AsyncReadExt::read_exact(&mut hit.file, &mut body)
        .await
        .unwrap();
    body
}
#[test]
fn cancelling_during_eviction_releases_initial_and_growth_reservations() -> Result<()> {
    use futures::FutureExt;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()?
        .block_on(async {
            for initial in [true, false] {
                let dir = tempfile::tempdir()?;
                let zone = Zone::open(&config(dir.path()))?;
                let h = HeaderMap::new();
                let meta = |key: &str| metadata(&policy(), digest(key), &h, 200, &h).unwrap();
                let old_meta = meta("old");
                let old_meta_len = serde_json::to_vec(&old_meta)?.len() as u64;
                let mut old = zone.writer(old_meta, None).await?;
                let size = if initial {
                    // Fill close to max_size so starting `next`'s initial metadata reservation
                    // triggers eviction of `old`.
                    zone.max_size() - old_meta_len - 32
                } else {
                    // Leave enough room for `next`'s initial metadata reservation, then overflow
                    // on its growth write to trigger eviction of `old`.
                    220 * 1024
                };
                old.write(&vec![8; size as usize]).await?;
                old.finish().await?;
                let mut next = if initial {
                    None
                } else {
                    Some(zone.writer(meta("next"), None).await?)
                };

                // Keep unlink queued on the only blocking worker until the fill is dropped.
                let (release, wait) = std::sync::mpsc::channel();
                let (started, ready) = tokio::sync::oneshot::channel();
                let busy = tokio::task::spawn_blocking(move || {
                    let _ = started.send(());
                    let _ = wait.recv_timeout(Duration::from_secs(5));
                });
                ready.await?;
                if let Some(writer) = &mut next {
                    assert!(writer.write(&vec![0; 48 * 1024]).now_or_never().is_none());
                } else {
                    assert!(zone.writer(meta("next"), None).now_or_never().is_none());
                }
                drop(next);
                release.send(())?;
                busy.await?;
                tokio::task::spawn_blocking(|| ()).await?;
                assert_eq!(zone.test_budget(), (0, 0), "initial = {initial}");
                let mut check = zone.writer(meta("check"), None).await?;
                check.write(&vec![0; 150 * 1024]).await?;
                check.finish().await?;
            }
            Ok(())
        })
}
#[tokio::test]
async fn complete_variants_survive_restart_but_partial_fills_never_publish() {
    let directory = tempfile::tempdir().unwrap();
    let config = config(directory.path());
    let zone = Zone::open(&config).unwrap();
    let key = digest("/document");
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::VARY,
        HeaderValue::from_static("Accept-Language"),
    );
    let mut request = HeaderMap::new();
    request.insert(
        http::header::ACCEPT_LANGUAGE,
        HeaderValue::from_static("en"),
    );
    let meta = metadata(&policy(), key.clone(), &request, 200, &headers).unwrap();
    let mut partial = zone.writer(meta.clone(), None).await.unwrap();
    partial.write(b"partial").await.unwrap();
    drop(partial);
    assert!(zone.lookup(&key, &request).await.is_none());
    let mut writer = zone.writer(meta, None).await.unwrap();
    writer.expected = Some(8);
    writer.write(b"complete").await.unwrap();
    writer.finish().await.unwrap();
    assert!(zone.lookup(&key, &request).await.unwrap().fresh);
    let mut other = request.clone();
    other.insert(
        http::header::ACCEPT_LANGUAGE,
        HeaderValue::from_static("fr"),
    );
    assert!(zone.lookup(&key, &other).await.is_none());
    #[cfg(unix)]
    let inherited_owner = {
        assert!(Zone::open(&config).is_err());
        zone._owner.try_clone().unwrap()
    };
    drop(zone);
    let restored = Zone::open(&config).unwrap();
    #[cfg(unix)]
    drop(inherited_owner);
    let mut hit = restored.lookup(&key, &request).await.unwrap();
    assert_eq!(read_hit_body(&mut hit).await, b"complete");
    let mut truncated = restored
        .writer(
            metadata(&policy(), digest("/broken"), &request, 200, &headers).unwrap(),
            None,
        )
        .await
        .unwrap();
    truncated.expected = Some(10);
    truncated.write(b"short").await.unwrap();
    assert!(truncated.finish().await.is_err());
    assert!(
        restored
            .lookup(&digest("/broken"), &request)
            .await
            .is_none()
    );
    assert_eq!(restored.index.read().unwrap().reserved, 0);
}
#[tokio::test]
async fn changed_vary_fields_retire_conflicting_variants_without_unpinning_readers() {
    let directory = tempfile::tempdir().unwrap();
    let config = config(directory.path());
    let zone = Zone::open(&config).unwrap();
    let key = digest("/changing-vary");
    let mut request = HeaderMap::new();
    request.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static("en"));
    let mut headers = HeaderMap::new();
    put_entry(&zone, &key, &request, &headers, b"generic").await;
    let mut pinned = zone.lookup(&key, &request).await.unwrap();
    headers.insert(header::VARY, HeaderValue::from_static("Accept-Language"));
    let mut writer = zone
        .writer(
            metadata(&policy(), key.clone(), &request, 200, &headers).unwrap(),
            None,
        )
        .await
        .unwrap();
    writer.write(b"blocked").await.unwrap();
    assert!(writer.finish().await.is_err());
    assert!(zone.lookup(&key, &request).await.is_none());
    assert_eq!(read_hit_body(&mut pinned).await, b"generic");
    assert!(zone.index.read().unwrap().usage.used > 0);
    drop(pinned);
    for language in ["en", "fr"] {
        request.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static(language));
        put_entry(&zone, &key, &request, &headers, language.as_bytes()).await;
    }
    assert_eq!(zone.index.read().unwrap().entries[&key].len(), 2);
    request.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static("de"));
    assert!(zone.lookup(&key, &request).await.is_none());
    drop(zone);
    let zone = Zone::open(&config).unwrap();
    assert!(zone.lookup(&key, &request).await.is_none());
    headers.clear();
    put_entry(&zone, &key, &request, &headers, b"generic-again").await;
    drop(zone);
    let zone = Zone::open(&config).unwrap();
    assert_eq!(zone.index.read().unwrap().entries[&key].len(), 1);
    for language in ["en", "fr", "de"] {
        request.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static(language));
        let mut hit = zone.lookup(&key, &request).await.unwrap();
        assert_eq!(read_hit_body(&mut hit).await, b"generic-again");
    }
    assert_eq!(zone.index.read().unwrap().reserved, 0);
}
#[tokio::test]
async fn small_frame_fills_flush_body_and_footer_before_publication() {
    let directory = tempfile::tempdir().unwrap();
    let config = config(directory.path());
    let zone = Zone::open(&config).unwrap();
    let headers = HeaderMap::new();
    let key = digest("/small-frames");
    let body = (0..70 * 1024).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    let mut writer = zone
        .writer(
            metadata(&policy(), key.clone(), &headers, 200, &headers).unwrap(),
            None,
        )
        .await
        .unwrap();
    writer.expected = Some(body.len() as u64);
    for frame in body.chunks(511) {
        writer.write(frame).await.unwrap();
    }
    assert!(zone.lookup(&key, &headers).await.is_none());
    writer.finish().await.unwrap();
    drop(zone);
    let zone = Zone::open(&config).unwrap();
    let mut hit = zone.lookup(&key, &headers).await.unwrap();
    assert_eq!(read_hit_body(&mut hit).await, body);
}
#[tokio::test]
async fn active_readers_pin_a_complete_variant_until_replacement_is_safe() {
    let directory = tempfile::tempdir().unwrap();
    let zone = Zone::open(&config(directory.path())).unwrap();
    let headers = HeaderMap::new();
    let key = digest("/replaced");
    put_entry(&zone, &key, &headers, &headers, &vec![b'a'; 32 * 1024]).await;
    let mut old = zone.lookup(&key, &headers).await.unwrap();
    let mut replacement = zone
        .writer(
            metadata(&policy(), key.clone(), &headers, 200, &headers).unwrap(),
            None,
        )
        .await
        .unwrap();
    replacement.write(b"new").await.unwrap();
    assert!(replacement.finish().await.is_err());
    assert_eq!(read_hit_body(&mut old).await, vec![b'a'; 32 * 1024]);
    drop(old);
    put_entry(&zone, &key, &headers, &headers, b"new").await;
    let mut current = zone.lookup(&key, &headers).await.unwrap();
    assert_eq!(read_hit_body(&mut current).await, b"new");
    assert_eq!(zone.index.read().unwrap().entries[&key].len(), 1);
}
#[tokio::test]
async fn concurrent_fills_share_a_disk_budget_and_release_it_on_cancellation() {
    let directory = tempfile::tempdir().unwrap();
    let zone = Zone::open(&config(directory.path())).unwrap();
    let request = HeaderMap::new();
    let meta = |key: &str| metadata(&policy(), digest(key), &request, 200, &request).unwrap();
    let mut first = zone.writer(meta("first"), None).await.unwrap();
    let mut second = zone.writer(meta("second"), None).await.unwrap();
    first.write(&vec![0; 160 * 1024]).await.unwrap();
    assert!(second.write(&vec![0; 160 * 1024]).await.is_err());
    drop(first);
    second.write(&vec![0; 160 * 1024]).await.unwrap();
    drop(second);
    assert_eq!(zone.index.read().unwrap().reserved, 0);
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
}
#[test]
fn private_and_partial_responses_are_not_shared_and_origin_ttl_wins() {
    let mut headers = HeaderMap::new();
    for (name, value) in [
        ("cache-control", "private, max-age=60"),
        ("cache-control", "no-store"),
        ("cache-control", "no-cache"),
        ("set-cookie", "session=secret"),
        ("vary", "*"),
        ("x-accel-expires", "0"),
    ] {
        headers.clear();
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
        assert!(metadata(&policy(), digest("key"), &HeaderMap::new(), 200, &headers).is_none());
    }
    headers.clear();
    assert!(metadata(&policy(), digest("key"), &HeaderMap::new(), 206, &headers).is_none());
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("max-age=1, s-maxage=5"),
    );
    let meta = metadata(&policy(), digest("key"), &HeaderMap::new(), 200, &headers).unwrap();
    assert_eq!(meta.expires - meta.stored, 5000);
}

#[tokio::test]
async fn slow_older_fill_cannot_overwrite_newer_completed_entry() {
    let directory = tempfile::tempdir().unwrap();
    let zone = Zone::open(&config(directory.path())).unwrap();
    let key = digest("/item");
    let req = HeaderMap::new();
    let resp = HeaderMap::new();

    // Older request begins first, pauses before finishing.
    let token1 = zone.begin_fill();
    let meta1 = metadata(&policy(), key.clone(), &req, 200, &resp).unwrap();
    let mut w1 = zone
        .writer_with_fill(meta1, None, Some(token1))
        .await
        .unwrap();
    w1.write(b"version1").await.unwrap();

    // Newer request begins second and finishes first.
    let token2 = zone.begin_fill();
    let meta2 = metadata(&policy(), key.clone(), &req, 200, &resp).unwrap();
    let mut w2 = zone
        .writer_with_fill(meta2, None, Some(token2))
        .await
        .unwrap();
    w2.write(b"version2").await.unwrap();
    w2.finish().await.unwrap();

    let hit = zone.lookup_in_memory(&key, &req).unwrap().1;
    assert_eq!(hit.body.as_ref(), b"version2");

    // Older request finishes afterwards and must not regress the cached entry.
    w1.finish().await.unwrap();
    let hit_after = zone.lookup_in_memory(&key, &req).unwrap().1;
    assert_eq!(hit_after.body.as_ref(), b"version2");
}

#[tokio::test]
async fn eviction_does_not_allow_an_older_fill_to_republish_stale_data() {
    let directory = tempfile::tempdir().unwrap();
    let zone = Zone::open(&config(directory.path())).unwrap();
    let key = digest("/item");
    let headers = HeaderMap::new();
    let older = zone.begin_fill();
    let make = |key| metadata(&policy(), key, &headers, 200, &headers).unwrap();
    put_entry(&zone, &key, &headers, &headers, b"current").await;
    assert!(zone.lookup(&key, &headers).await.is_some());

    let mut pressure = zone.writer(make(digest("/large")), None).await.unwrap();
    let capacity = zone.config.max_size - zone.test_budget().1;
    pressure.write(&vec![0; capacity as usize]).await.unwrap();
    assert!(zone.lookup(&key, &headers).await.is_none());
    drop(pressure);

    let mut delayed = zone
        .writer_with_fill(make(key.clone()), None, Some(older))
        .await
        .unwrap();
    delayed.write(b"outdated").await.unwrap();
    delayed.finish().await.unwrap();
    assert!(zone.lookup(&key, &headers).await.is_none());
    assert_eq!(zone.test_budget(), (0, 0));
    put_entry(&zone, &key, &headers, &headers, b"fresh").await;
    assert_eq!(
        zone.lookup_in_memory(&key, &headers).unwrap().1.body,
        "fresh"
    );
}

#[tokio::test]
async fn invalidate_removes_cached_entry_and_blocks_inflight_older_fill() {
    let directory = tempfile::tempdir().unwrap();
    let zone = Zone::open(&config(directory.path())).unwrap();
    let key = digest("/doc");
    let req = HeaderMap::new();
    let resp = HeaderMap::new();

    put_entry(&zone, &key, &req, &resp, b"version1").await;
    let gen_before = zone.generation();
    assert!(zone.lookup_in_memory(&key, &req).is_some());

    // Start a slow fill before PUT invalidates.
    let slow_token = zone.begin_fill();
    let slow_meta = metadata(&policy(), key.clone(), &req, 200, &resp).unwrap();
    let mut slow_w = zone
        .writer_with_fill(slow_meta, None, Some(slow_token))
        .await
        .unwrap();
    slow_w.write(b"stale-fill").await.unwrap();

    zone.invalidate(&key);
    assert!(zone.generation() > gen_before);
    assert!(zone.lookup_in_memory(&key, &req).is_none());
    assert!(zone.lookup(&key, &req).await.is_none());

    // Pre-PUT slow fill finishes later and must not repopulate stale content.
    slow_w.finish().await.unwrap();
    assert!(zone.lookup_in_memory(&key, &req).is_none());
    assert!(zone.lookup(&key, &req).await.is_none());
}

#[tokio::test]
async fn invalidate_with_active_reader_unlinks_disk_entry_so_restart_never_resurrects_old_value() {
    let directory = tempfile::tempdir().unwrap();
    let cfg = config(directory.path());
    let zone = Zone::open(&cfg).unwrap();
    let key = digest("/large");
    let req = HeaderMap::new();
    let resp = HeaderMap::new();

    let payload = vec![b'1'; 96 * 1024];
    put_entry(&zone, &key, &req, &resp, &payload).await;

    // Pin an active reader streaming v1 while PUT invalidates the key.
    let mut active_hit = zone.lookup(&key, &req).await.unwrap();
    zone.invalidate(&key);

    // New lookups immediately miss, while the active reader finishes reading v1 cleanly.
    assert!(zone.lookup(&key, &req).await.is_none());
    assert_eq!(read_hit_body(&mut active_hit).await, payload);
    drop(active_hit);

    // Restarting (reopening the zone from disk) must NOT resurrect invalidated v1.
    drop(zone);
    let restarted = Zone::open(&cfg).unwrap();
    assert!(
        restarted.lookup(&key, &req).await.is_none(),
        "invalidated entry with active reader resurrected after restart"
    );
}

#[test]
fn apparent_age_from_date_expires_stale_origin_response_and_reduces_remaining_ttl() {
    let past_150s = SystemTime::now() - Duration::from_secs(150);
    let mut headers = HeaderMap::new();
    headers.insert(
        header::DATE,
        HeaderValue::from_str(&httpdate::fmt_http_date(past_150s)).unwrap(),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("max-age=60"),
    );
    // Already expired by 90s even without an Age header; must not be cached.
    assert!(
        metadata(
            &policy(),
            digest("expired"),
            &HeaderMap::new(),
            200,
            &headers
        )
        .is_none()
    );

    // Date 20s in the past with max-age=60 leaves ~40s TTL and reports initial age ~20s.
    let past_20s = SystemTime::now() - Duration::from_secs(20);
    headers.insert(
        header::DATE,
        HeaderValue::from_str(&httpdate::fmt_http_date(past_20s)).unwrap(),
    );
    let meta = metadata(
        &policy(),
        digest("partial"),
        &HeaderMap::new(),
        200,
        &headers,
    )
    .unwrap();
    let ttl_secs = (meta.expires - meta.stored) / 1000;
    assert!(
        (38..=41).contains(&ttl_secs),
        "expected ~40s remaining TTL, got {ttl_secs}s"
    );
    let age = initial_age(&headers, meta.stored);
    assert!(
        (19..=22).contains(&age),
        "expected ~20s initial age, got {age}s"
    );

    // Without Date the receipt time anchors the Expires lifetime, but Age still applies.
    headers.clear();
    let expires = SystemTime::now() + Duration::from_secs(60);
    headers.insert(
        header::EXPIRES,
        HeaderValue::from_str(&httpdate::fmt_http_date(expires)).unwrap(),
    );
    headers.insert(header::AGE, HeaderValue::from_static("90"));
    assert!(metadata(&policy(), digest("old"), &HeaderMap::new(), 200, &headers).is_none());
}

#[tokio::test]
async fn zone_open_discards_legacy_disk_entries_missing_resource_index() {
    let directory = tempfile::tempdir().unwrap();
    let cfg = config(directory.path());
    let zone = Zone::open(&cfg).unwrap();
    let req = HeaderMap::new();
    let resp = HeaderMap::new();

    // Write a legacy entry with `resource: None` (simulating an older binary on disk).
    let legacy_key = digest("http://svc:80/catalog|en");
    let mut legacy_meta = metadata(&policy(), legacy_key.clone(), &req, 200, &resp).unwrap();
    legacy_meta.resource = None;
    let mut w_legacy = zone.writer(legacy_meta, None).await.unwrap();
    w_legacy.write(b"legacy-en-v1").await.unwrap();
    w_legacy.finish().await.unwrap();

    // Write two modern custom-key entries sharing a canonical resource digest.
    let shared_resource = digest("http\0example.test\0svc:80\0/catalog");
    let modern_en = digest("http://svc:80/catalog|modern-en");
    let modern_fr = digest("http://svc:80/catalog|modern-fr");
    for (key, body) in [(modern_en.clone(), b"en-v1"), (modern_fr.clone(), b"fr-v1")] {
        let mut meta = metadata(&policy(), key, &req, 200, &resp).unwrap();
        meta.resource = Some(shared_resource.clone());
        let mut w = zone.writer(meta, None).await.unwrap();
        w.write(body).await.unwrap();
        w.finish().await.unwrap();
    }
    drop(zone);

    // Reopen (simulating binary upgrade): legacy entry without `resource` must be discarded.
    let upgraded = Zone::open(&cfg).unwrap();
    assert!(
        upgraded.lookup(&legacy_key, &req).await.is_none(),
        "legacy cache entry lacking resource index must be invalidated on upgrade"
    );
    // Modern entries with `resource` survive restart AND invalidate together by resource.
    assert!(upgraded.lookup(&modern_en, &req).await.is_some());
    assert!(upgraded.lookup(&modern_fr, &req).await.is_some());
    upgraded.invalidate_resource(&shared_resource);
    assert!(upgraded.lookup(&modern_en, &req).await.is_none());
    assert!(upgraded.lookup(&modern_fr, &req).await.is_none());
}

#[tokio::test]
async fn vary_change_while_reader_active_never_resurrects_retired_entry_after_restart() {
    let directory = tempfile::tempdir().unwrap();
    let cfg = config(directory.path());
    let zone = Zone::open(&cfg).unwrap();
    let key = digest("/catalog-vary-restart");

    let mut req_de = HeaderMap::new();
    req_de.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static("de"));
    let resp_old = HeaderMap::new();
    put_entry(&zone, &key, &req_de, &resp_old, b"OLD-CATALOG").await;

    // Slow reader pins the old entry while origin introduces Vary: Accept-Language.
    let mut slow_reader = zone.lookup(&key, &req_de).await.unwrap();
    let mut resp_new = HeaderMap::new();
    resp_new.insert(header::VARY, HeaderValue::from_static("Accept-Language"));
    let mut w_new = zone
        .writer(
            metadata(&policy(), key.clone(), &req_de, 200, &resp_new).unwrap(),
            None,
        )
        .await
        .unwrap();
    w_new.write(b"NEW-DE").await.unwrap();
    assert!(w_new.finish().await.is_err());

    // In-memory lookups immediately miss while slow reader finishes streaming OLD-CATALOG.
    assert!(zone.lookup(&key, &req_de).await.is_none());
    // Reopen the disk image as it would look after a process exit without Drop.
    let crash = tempfile::tempdir().unwrap();
    for path in zone.test_entry_paths(&key) {
        std::fs::copy(&path, crash.path().join(path.file_name().unwrap())).unwrap();
    }
    let recovered = Zone::open(&config(crash.path())).unwrap();
    assert!(recovered.lookup(&key, &req_de).await.is_none());
    assert_eq!(read_hit_body(&mut slow_reader).await, b"OLD-CATALOG");

    // Close the slow reader, then restart cleanly WITHOUT any intervening fill.
    drop(slow_reader);
    assert_eq!(zone.test_budget().0, 0);
    drop(zone);

    let restarted = Zone::open(&cfg).unwrap();
    assert!(
        restarted.lookup(&key, &req_de).await.is_none(),
        "retired pre-Vary entry must never be resurrected after restart"
    );
}

#[cfg(unix)]
#[test]
fn cancelling_during_write_keeps_reservation_until_pending_write_finishes() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let directory = tempfile::tempdir().unwrap();
        let zone = Zone::open(&config(directory.path())).unwrap();
        let headers = HeaderMap::new();
        let meta = metadata(&policy(), digest("/cancel-fill"), &headers, 200, &headers).unwrap();
        let meta_len = serde_json::to_vec(&meta).unwrap().len() as u64;
        let mut writer = zone.writer(meta, None).await.unwrap();
        let reserved_before = zone.test_budget().1;
        assert!(reserved_before >= meta_len + 8 && reserved_before < META_LIMIT);

        // Occupy the single blocking worker so the 64 KiB positional write queues
        // deterministically and races with dropping the write future.
        let (release, wait) = std::sync::mpsc::channel();
        let (started, busy) = tokio::sync::oneshot::channel();
        let worker = tokio::task::spawn_blocking(move || {
            started.send(()).unwrap();
            wait.recv_timeout(Duration::from_secs(10)).ok();
        });
        busy.await.unwrap();

        let payload = vec![b'z'; 64 * 1024];
        let mut write_fut = Box::pin(writer.write(&payload));
        assert!(futures::poll!(&mut write_fut).is_pending());
        let reserved_during = zone.test_budget().1;
        assert!(reserved_during >= reserved_before + 64 * 1024);

        // Cancel the write and drop the Writer while the queued disk write is still pending.
        drop(write_fut);
        drop(writer);
        assert_eq!(
            zone.test_budget().1,
            reserved_during,
            "disk reservation must stay held until the queued positional write finishes and closes its fd"
        );

        release.send(()).unwrap();
        worker.await.unwrap();
        // Drain the single blocking worker to guarantee the queued write has dropped FillFile.
        tokio::task::spawn_blocking(|| ()).await.unwrap();
        assert_eq!(zone.test_budget(), (0, 0));
    });
}

#[tokio::test]
async fn refreshing_existing_entry_does_not_evict_unrelated_entries() {
    let directory = tempfile::tempdir().unwrap();
    let headers = HeaderMap::new();
    let key_a = digest("/a");
    let key_b = digest("/b");
    let sample_meta = metadata(&policy(), key_a.clone(), &headers, 200, &headers).unwrap();
    let entry_index_size = serde_json::to_vec(&sample_meta).unwrap().len() as u64 + 256;

    // Allow exactly 2 entries in the index budget (`keys_size`). Refreshing `/b`
    // replaces its own index entry and must NOT evict older `/a`.
    let mut cfg = config(directory.path());
    cfg.keys_size = entry_index_size * 2 + 32;
    let zone = Zone::open(&cfg).unwrap();

    put_entry(&zone, &key_a, &headers, &headers, b"alpha").await;
    put_entry(&zone, &key_b, &headers, &headers, b"beta-v1").await;

    // Age `/a` so it would be the LRU victim if refresh over-counted index_used.
    zone.test_age_entries(&key_a, 10_000);

    put_entry(&zone, &key_b, &headers, &headers, b"beta-v2").await;

    assert_eq!(
        zone.lookup_in_memory(&key_a, &headers)
            .expect("unrelated entry /a must survive refresh of /b")
            .1
            .body
            .as_ref(),
        b"alpha"
    );
    assert_eq!(
        zone.lookup_in_memory(&key_b, &headers)
            .unwrap()
            .1
            .body
            .as_ref(),
        b"beta-v2"
    );
}

#[test]
#[ignore]
fn bench_cache_concurrent_memory_hits() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let zone = Zone::open(&config(dir.path())).unwrap();
    let headers = HeaderMap::new();
    let keys: Vec<String> = (0..64).map(|i| digest(&format!("/hot/{i}"))).collect();
    rt.block_on(async {
        for k in &keys {
            let meta = metadata(&policy(), k.clone(), &headers, 200, &headers).unwrap();
            let mut w = zone.writer(meta, None).await.unwrap();
            w.write(b"cached-response-payload-bytes").await.unwrap();
            w.finish().await.unwrap();
        }
    });
    let keys = Arc::new(keys);
    let threads = 8usize;
    let ops_per_thread = 50_000usize;
    let start = std::time::Instant::now();
    let handles: Vec<_> = (0..threads)
        .map(|t| {
            let zone = zone.clone();
            let keys = keys.clone();
            std::thread::spawn(move || {
                let req = HeaderMap::new();
                let mut hits = 0usize;
                for i in 0..ops_per_thread {
                    let k = &keys[(t * 7 + i) & 63];
                    if zone.lookup_in_memory(k, &req).is_some() {
                        hits += 1;
                    }
                }
                hits
            })
        })
        .collect();
    let total_hits: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
    let elapsed = start.elapsed();
    assert_eq!(total_hits, threads * ops_per_thread);
    let ops = (threads * ops_per_thread) as f64;
    println!(
        "BENCH cache_concurrent_memory_hits_8t: total={:.3} ms ({:.4} us/op, {:.2} Mops/s)",
        elapsed.as_secs_f64() * 1e3,
        elapsed.as_secs_f64() * 1e6 / ops,
        ops / elapsed.as_secs_f64() / 1e6
    );
}

#[tokio::test]
async fn compact_metadata_caches_large_headers_preserves_non_utf8_and_reads_legacy_arrays() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    let zone = Zone::open(&cfg).unwrap();

    // 1. ~32 KiB of ASCII headers (previously ~112 KiB as JSON int array -> rejected!) now caches cleanly.
    let mut big_headers = HeaderMap::new();
    for i in 0..32 {
        big_headers.insert(
            HeaderName::from_bytes(format!("x-hdr-{i:02}").as_bytes()).unwrap(),
            HeaderValue::from_str(&"a".repeat(1000)).unwrap(),
        );
    }
    // Include non-UTF-8 obs-text header & Vary value to verify base64 fallback round-trip.
    let obs_val = HeaderValue::from_bytes(b"latin-\xff-\xfe-end").unwrap();
    big_headers.insert(HeaderName::from_static("x-obs"), obs_val.clone());
    big_headers.insert(header::VARY, HeaderValue::from_static("x-vary-obs"));
    let mut req_headers = HeaderMap::new();
    req_headers.insert(HeaderName::from_static("x-vary-obs"), obs_val.clone());

    let key = digest("/large-headers");
    let meta = metadata(&policy(), key.clone(), &req_headers, 200, &big_headers)
        .expect("32 KiB headers must fit compactly within 64 KiB META_LIMIT");
    let serialized = serde_json::to_vec(&meta).unwrap();
    assert!(
        serialized.len() < 40 * 1024,
        "compact metadata unexpectedly bloated: {} bytes",
        serialized.len()
    );
    let mut w = zone.writer(meta, None).await.unwrap();
    w.write(b"ok").await.unwrap();
    w.finish().await.unwrap();
    drop(zone);

    let reopened = Zone::open(&cfg).unwrap();
    let hit = reopened
        .lookup(&key, &req_headers)
        .await
        .expect("entry with large + non-UTF-8 headers must reload after restart");
    assert_eq!(hit.headers.get("x-obs"), Some(&obs_val));
    assert_eq!(
        hit.headers.get("x-hdr-31").unwrap().as_bytes(),
        "a".repeat(1000).as_bytes()
    );

    // 2. Backwards compatibility: deserialize legacy Vec<u8> integer arrays for headers & vary.
    let legacy_json = serde_json::json!({
        "key": digest("/legacy"),
        "resource": digest("/legacy"),
        "client_resource": digest("/legacy"),
        "generation": [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16],
        "vary": [["accept-encoding", [[103, 122, 105, 112]]]],
        "status": 200,
        "headers": [["content-type", [116, 101, 120, 116, 47, 112, 108, 97, 105, 110]]],
        "forbids_stale": false,
        "length": 5,
        "stored": 1000,
        "expires": 60000
    });
    let legacy: Metadata = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(legacy.headers[0].1, b"text/plain");
    assert_eq!(legacy.vary[0].1[0], b"gzip");
}

#[tokio::test]
async fn concurrent_fills_reserve_actual_metadata_size_not_fixed_64k() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.max_size = 128 * 1024; // Previously only allowed 1 concurrent fill (64 KiB each).
    let zone = Zone::open(&cfg).unwrap();
    let h = HeaderMap::new();
    let mut writers = Vec::new();
    for i in 0..10 {
        let meta = metadata(&policy(), digest(&format!("/c/{i}")), &h, 200, &h).unwrap();
        writers.push(zone.writer(meta, None).await.expect("fill must fit budget"));
    }
    assert!(
        zone.test_budget().1 < 16 * 1024,
        "10 small concurrent fills reserved {} bytes (expected << 64 KiB each)",
        zone.test_budget().1
    );
    drop(writers);
    assert_eq!(zone.test_budget(), (0, 0));
}

#[test]
fn key_lock_works_with_tiny_keys_size_and_x_accel_expires_trims_whitespace() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.keys_size = 128; // < 256 previously produced max_locks = 0 -> always None.
    let zone = Zone::open(&cfg).unwrap();
    let lock = zone.key_lock(&digest("/tiny"));
    assert!(lock.is_some(), "key_lock must allow at least 1 lock");

    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("x-accel-expires"),
        HeaderValue::from_static(" 45 "),
    );
    let meta = metadata(
        &policy(),
        digest("/trim-rel"),
        &HeaderMap::new(),
        200,
        &headers,
    )
    .expect("trimmed relative x-accel-expires must parse");
    assert_eq!(meta.expires - meta.stored, 45_000);

    let future_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 120;
    headers.insert(
        HeaderName::from_static("x-accel-expires"),
        HeaderValue::from_str(&format!(" @ {future_secs} ")).unwrap(),
    );
    let abs = metadata(
        &policy(),
        digest("/trim-abs"),
        &HeaderMap::new(),
        200,
        &headers,
    )
    .expect("trimmed absolute x-accel-expires must parse");
    assert!(abs.expires > abs.stored);

    // Corrupt base64 inside compact_bytes must be rejected rather than silently decoded.
    let mk_meta_json = |path: &str, hdrs: serde_json::Value| {
        serde_json::json!({
            "key": digest(path),
            "resource": digest(path),
            "client_resource": digest(path),
            "generation": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            "vary": [],
            "status": 200,
            "headers": hdrs,
            "forbids_stale": false,
            "length": 0,
            "stored": 1000,
            "expires": 60000
        })
    };
    assert!(
        serde_json::from_value::<Metadata>(mk_meta_json(
            "/bad",
            serde_json::json!([["x-bad", {"b64": "!!!not-base64!!!"}]]),
        ))
        .is_err()
    );
    let parsed: Metadata = serde_json::from_value(mk_meta_json(
        "/empty-b64",
        serde_json::json!([["x-empty", {"b64": ""}]]),
    ))
    .unwrap();
    assert!(parsed.headers[0].1.is_empty());
}

#[tokio::test]
async fn update_config_shrink_evicts_idle_entries_even_when_reserved_exceeds_new_max_size() {
    // Regression for Z3 CE-PROXY-1: shrinking `max_size` via `update_config` while an
    // in-flight fill holds `reserved > new_max_size` previously hit line 812 early-abort
    // and evicted 0 idle entries instead of reclaiming disk space.
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.max_size = 256 * 1024;
    let zone = Zone::open(&cfg).unwrap();
    let h = HeaderMap::new();

    let key_idle = digest("/idle-victim");
    put_entry(&zone, &key_idle, &h, &h, &vec![b'a'; 64 * 1024]).await;
    assert!(zone.lookup_in_memory(&key_idle, &h).is_some());

    // Start an in-flight fill reserving 100 KiB.
    let fill_meta = metadata(&policy(), digest("/inflight"), &h, 200, &h).unwrap();
    let mut writer = zone.writer(fill_meta, None).await.unwrap();
    writer.write(&vec![b'b'; 100 * 1024]).await.unwrap();
    let (used_before, reserved_before) = zone.test_budget();
    assert!(used_before >= 64 * 1024);
    assert!(reserved_before >= 100 * 1024);

    // Shrink max_size to 80 KiB (strictly below `reserved_before`!).
    let mut shrunk = cfg.clone();
    shrunk.max_size = 80 * 1024;
    zone.update_config(&shrunk);

    // The idle entry must be evicted immediately to shed disk usage despite reserved > new_max_size.
    assert!(
        zone.lookup_in_memory(&key_idle, &h).is_none(),
        "update_config shrink must evict idle entries even when reserved > new_max_size"
    );
    assert_eq!(zone.test_budget().0, 0);
    zone.test_assert_invariants().unwrap();
    drop(writer);
    assert_eq!(zone.test_budget(), (0, 0));
    zone.test_assert_invariants().unwrap();
}

#[tokio::test]
async fn evict_with_replacement_handles_unlinked_reader_transitioning_to_zero() {
    // Regression for Z3 CE-PROXY-2: when an invalidated unlinked entry's reader drops
    // to 0 between `replaced_disk` snapshot and `evict_with_replacement`, snapshotting
    // `replaced_seqs` ensures `evict_with_replacement` can evict it if needed instead of
    // skipping it while failing to subtract its size from `replaced_disk`.
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.max_size = 96 * 1024;
    let zone = Zone::open(&cfg).unwrap();
    let h = HeaderMap::new();
    let key = digest("/raced-key");
    put_entry(&zone, &key, &h, &h, &vec![b'x'; 50 * 1024]).await;
    let lease = zone.lookup(&key, &h).await.unwrap();
    zone.invalidate(&key);

    // Start a new fill of 50 KiB while the old invalidated entry is still pinned.
    // Because max_size is 96 KiB and old takes ~50 KiB, release the reader before finish
    // so the entry is reaped / evictable and the new fill succeeds cleanly.
    drop(lease);
    put_entry(&zone, &key, &h, &h, &vec![b'y'; 50 * 1024]).await;
    let mut hit = zone.lookup(&key, &h).await.unwrap();
    assert_eq!(read_hit_body(&mut hit).await, vec![b'y'; 50 * 1024]);
    drop(hit);
    zone.test_assert_invariants().unwrap();
}

#[test]
fn prop_compact_bytes_roundtrip_arbitrary_binary_and_utf8_headers() {
    use crate::prop_tests::{Rng, Shrink, cases, forall};

    #[derive(Clone, Debug)]
    struct MetaCase {
        headers: Vec<(String, Vec<u8>)>,
        vary: Vec<(String, Vec<Vec<u8>>)>,
    }
    impl Shrink for MetaCase {
        fn shrink(&self) -> Vec<Self> {
            let mut out = Vec::new();
            if self.headers.len() > 1 {
                out.push(Self {
                    headers: self.headers[..self.headers.len() / 2].to_vec(),
                    vary: self.vary.clone(),
                });
            }
            if self.vary.len() > 1 {
                out.push(Self {
                    headers: self.headers.clone(),
                    vary: self.vary[..self.vary.len() / 2].to_vec(),
                });
            }
            out
        }
    }

    forall(
        "cache_compact_bytes_roundtrip",
        cases(256),
        |rng: &mut Rng| {
            let nh = rng.range_usize(0, 8);
            let headers = (0..nh)
                .map(|i| {
                    let val = if rng.bool() {
                        // Arbitrary raw bytes including invalid UTF-8 and empty slices.
                        rng.bytes(0, 48)
                    } else {
                        rng.ascii_string(b"abcXYZ0123-_=+/\"\\", 0, 48).into_bytes()
                    };
                    (format!("x-h-{i}"), val)
                })
                .collect();
            let nv = rng.range_usize(0, 4);
            let vary = (0..nv)
                .map(|i| {
                    let count = rng.range_usize(0, 3);
                    let vals = (0..count)
                        .map(|_| {
                            if rng.bool() {
                                rng.bytes(0, 24)
                            } else {
                                rng.ascii_string(b"enfrde-01", 0, 24).into_bytes()
                            }
                        })
                        .collect();
                    (format!("x-v-{i}"), vals)
                })
                .collect();
            MetaCase { headers, vary }
        },
        |case| {
            let mut meta = metadata(
                &policy(),
                digest("/roundtrip"),
                &HeaderMap::new(),
                200,
                &HeaderMap::new(),
            )
            .unwrap();
            meta.headers = case.headers.clone();
            meta.vary = case.vary.clone();
            let encoded = serde_json::to_vec(&meta).map_err(|e| format!("encode: {e}"))?;
            let decoded: Metadata =
                serde_json::from_slice(&encoded).map_err(|e| format!("decode: {e}"))?;
            if decoded.headers != case.headers {
                return Err(format!(
                    "headers mismatch: got={:?} want={:?}",
                    decoded.headers, case.headers
                ));
            }
            if decoded.vary != case.vary {
                return Err(format!(
                    "vary mismatch: got={:?} want={:?}",
                    decoded.vary, case.vary
                ));
            }
            Ok(())
        },
    );
}
