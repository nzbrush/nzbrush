use super::*;
use crate::engine::download::take_job_disk_io_test_snapshot;
use nzbrush_core::config::StorageIoProfile;
use nzbrush_core::storage::{register_path_write_delay, sha256_hex, ResolvedStorageProfile};

fn disk_engine_builder(srv: &MockNntpTestServer, connections: usize) -> TestEngineBuilder {
    TestEngine::builder()
        .direct_write(true)
        .direct_unpack(false)
        .default_pp(PostProcessLevel::Download)
        .server(srv, connections)
}

fn verified_segment_count(engine: &NzbEngine, nzo_id: &str) -> usize {
    engine
        .store
        .get_file_segments(nzo_id, 0)
        .unwrap()
        .iter()
        .filter(|s| s.state == SegmentState::Verified)
        .count()
}

async fn wait_until(timeout: Duration, poll: Duration, desc: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {desc}");
        tokio::time::sleep(poll).await;
    }
}

fn assert_completed_sha(engine: &TestEngine, nzo_id: &str, filename: &str, expected_sha: &str) {
    let hist = engine.assert_history_completed(nzo_id);
    let p = Path::new(&hist.storage);
    let target = if p.is_file() {
        p.to_path_buf()
    } else {
        p.join(filename)
    };
    let out_bytes = std::fs::read(target).unwrap();
    assert_eq!(sha256_hex(&out_bytes), expected_sha);
}

#[tokio::test]
async fn crash_consistency_decoded_in_ram_is_never_marked_sqlite_verified_until_flushed() {
    // Case A: Segments buffered in FileAssembler RAM (< 4 MiB SSD flush threshold) across DB tick.
    {
        let payload = deterministic_payload(11, 1024 * 1024); // 4 x 256 KiB = 1 MiB
        let expected_sha = sha256_hex(&payload);
        let (xml, bodies, mids) =
            build_yenc_nzb("ram_inv", &[("payload.bin", &payload, 256 * 1024)]);

        // Gate segments 3 & 4 so segments 1 & 2 (512 KiB < 4 MiB flush threshold) sit in RAM.
        let srv = MockNntpTestServer::builder(bodies)
            .gate_mids([mids[0][2].clone(), mids[0][3].clone()])
            .spawn()
            .await;

        let engine = disk_engine_builder(&srv, 1)
            .configure(|cfg| {
                cfg.articles_per_request = 1;
                cfg.storage_io_profile = StorageIoProfile::Ssd;
            })
            .build();
        let nzo_id = engine
            .add_nzb("ram_inv.nzb", &xml, AddJobOptions::default())
            .await;

        let eng_bg = Arc::<NzbEngine>::clone(&engine);
        let run_handle = tokio::spawn(async move { eng_bg.run_until_idle().await });

        // Wait until segments 1 & 2 (512 KiB) are decoded and buffered in FileAssembler RAM
        // (and connection 1 has moved on to request gated segment 3).
        wait_until(
            Duration::from_secs(5),
            Duration::from_millis(10),
            "segments 1..2 in RAM",
            || {
                let cached = engine
                    .limiter
                    .metrics
                    .current_cache_bytes
                    .load(Ordering::SeqCst);
                cached >= 512 * 1024 && srv.request_count_for(&mids[0][2]) >= 1
            },
        )
        .await;

        // Let at least one 250ms DB flush tick fire while segments 1..2 are buffered only in RAM.
        tokio::time::sleep(Duration::from_millis(350)).await;

        assert_eq!(
            verified_segment_count(&engine, &nzo_id),
            0,
            "buffered-in-RAM segments (< flush_bytes) MUST NOT be committed as Verified in SQLite"
        );
        let job_mid = engine.job(&nzo_id);
        assert_eq!(
            job_mid.bytes_downloaded, 0,
            "SQLite durable bytes_downloaded must stay 0 while segments sit only in RAM"
        );
        assert!(
            !job_mid.work_dir.join("payload.bin").exists(),
            "file must not be written before 4 MiB flush threshold or file end"
        );

        // Release remaining segments -> file flushes & finalizes -> all 4 segments Verified & SHA matches!
        srv.release_all();
        run_handle.await.unwrap().unwrap();

        let segs_done = engine.store.get_file_segments(&nzo_id, 0).unwrap();
        assert!(
            segs_done.iter().all(|s| s.state == SegmentState::Verified),
            "all segments must be Verified in SQLite once physically flushed and finalized"
        );
        assert_completed_sha(&engine, &nzo_id, "payload.bin", &expected_sha);
    }

    // Case B: Batch popped from FileAssembler and actively in-flight inside slow DiskWriter across DB tick.
    {
        let payload = deterministic_payload(29, 1024 * 1024); // 4 x 256 KiB = 1 MiB
        let expected_sha = sha256_hex(&payload);
        let (xml, bodies, mids) =
            build_yenc_nzb("inflight_inv", &[("inflight.bin", &payload, 256 * 1024)]);

        let srv = MockNntpTestServer::builder(bodies)
            .gate_mids([mids[0][2].clone(), mids[0][3].clone()])
            .spawn()
            .await;

        let builder = disk_engine_builder(&srv, 1).configure(|cfg| {
            cfg.articles_per_request = 1;
            // Set cache limit to 512 KiB so segments 1 & 2 IMMEDIATELY pop into DiskWriter!
            cfg.article_cache_limit_bytes = 512 * 1024;
        });
        let delay_guard = register_path_write_delay(
            builder.config_ref().download_dir.clone(),
            Duration::from_millis(600),
        );
        let engine = builder.build();
        let nzo_id = engine
            .add_nzb("inflight_inv.nzb", &xml, AddJobOptions::default())
            .await;

        let eng_bg = Arc::<NzbEngine>::clone(&engine);
        let run_handle = tokio::spawn(async move { eng_bg.run_until_idle().await });

        wait_until(
            Duration::from_secs(5),
            Duration::from_millis(10),
            "segments 1..2 in DiskWriter",
            || {
                let cached = engine
                    .limiter
                    .metrics
                    .current_cache_bytes
                    .load(Ordering::SeqCst);
                cached >= 512 * 1024 && srv.request_count_for(&mids[0][2]) >= 1
            },
        )
        .await;

        // Wait 300ms (past the 250ms DB tick, but before the 600ms DiskWriter batch finishes!).
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            verified_segment_count(&engine, &nzo_id),
            0,
            "in-flight DiskWriter batch MUST NOT mark SQLite Verified before physical write completes"
        );

        // Wait for the 600ms write + next DB tick so Batch 1 commits even before segments 3..4 release!
        wait_until(
            Duration::from_secs(5),
            Duration::from_millis(25),
            "segments 1..2 to commit Verified after DiskWriter finished Batch 1",
            || verified_segment_count(&engine, &nzo_id) == 2,
        )
        .await;

        drop(delay_guard);
        srv.release_all();
        run_handle.await.unwrap().unwrap();

        assert_completed_sha(&engine, &nzo_id, "inflight.bin", &expected_sha);
    }
}

#[tokio::test]
async fn slow_disk_writer_enforces_byte_cap_and_downstream_backpressure_without_blocking() {
    let payload = deterministic_payload(43, 48 * 1024 * 1024); // 48 MiB (48 x 1 MiB segments)
    let expected_sha = sha256_hex(&payload);
    let (xml, bodies, _) = build_yenc_nzb("slow_bp", &[("big_stream.bin", &payload, 1024 * 1024)]);

    let srv = MockNntpTestServer::spawn(bodies).await;
    let builder = disk_engine_builder(&srv, 8).configure(|cfg| {
        cfg.storage_io_profile = StorageIoProfile::Ssd;
        // 4 MiB flush batch, 32 MiB queue cap (`bp_high = 24 MiB`, `bp_low = 16 MiB`).
        cfg.article_cache_limit_bytes = 4 * 1024 * 1024;
    });
    let _delay_guard = register_path_write_delay(
        builder.config_ref().download_dir.clone(),
        Duration::from_millis(70),
    );
    let engine = builder.build();
    let nzo_id = engine
        .add_nzb("slow_bp.nzb", &xml, AddJobOptions::default())
        .await;

    let observed_pool_bp = Arc::new(AtomicBool::new(false));
    let stop_poller = Arc::new(AtomicBool::new(false));
    let eng_poll = Arc::<NzbEngine>::clone(&engine);
    let obs_clone = Arc::clone(&observed_pool_bp);
    let stop_clone = Arc::clone(&stop_poller);
    let poller = tokio::spawn(async move {
        while !stop_clone.load(Ordering::Acquire) {
            if eng_poll.pool.is_downstream_backpressured() {
                obs_clone.store(true, Ordering::Release);
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });

    engine.run_until_idle().await.unwrap();
    stop_poller.store(true, Ordering::Release);
    let _ = poller.await;

    assert!(
        !engine.pool.is_downstream_backpressured(),
        "downstream backpressure MUST be reset to false on download completion"
    );

    let snap = take_job_disk_io_test_snapshot(&nzo_id).expect("expected disk I/O snapshot");
    assert!(
        snap.peak_queued_bytes >= 24 * 1024 * 1024,
        "stream_loop must continue receiving NNTP segments concurrently while DiskWriter writes (peak_queued_bytes={})",
        snap.peak_queued_bytes
    );
    assert!(
        snap.peak_queued_bytes <= 36 * 1024 * 1024,
        "disk_writer_queued_bytes must enforce the 32 MiB byte cap (peak_queued_bytes={})",
        snap.peak_queued_bytes
    );
    assert!(
        snap.saw_downstream_backpressure && observed_pool_bp.load(Ordering::Acquire),
        "high disk backlog must trigger pool.set_downstream_backpressure(true)"
    );

    assert_completed_sha(&engine, &nzo_id, "big_stream.bin", &expected_sha);
}

#[tokio::test]
async fn disk_full_in_disk_writer_pauses_cleanly_preserving_flushed_batches_and_resumes() {
    let payload = deterministic_payload(67, 2 * 1024 * 1024); // 8 x 256 KiB = 2 MiB
    let expected_sha = sha256_hex(&payload);
    let (xml, bodies, mids) =
        build_yenc_nzb("enospc_mid", &[("resume_enospc.bin", &payload, 256 * 1024)]);

    // Gate segments 3..8 so Batch 1 (segments 1 & 2 = 512 KiB) flushes cleanly first!
    let srv = MockNntpTestServer::builder(bodies)
        .gate_mids(mids[0][2..].iter().cloned())
        .spawn()
        .await;

    let engine = disk_engine_builder(&srv, 2)
        .configure(|cfg| cfg.article_cache_limit_bytes = 512 * 1024)
        .build();
    let nzo_id = engine
        .add_nzb("enospc.nzb", &xml, AddJobOptions::default())
        .await;

    let eng_bg = Arc::<NzbEngine>::clone(&engine);
    let dl_task = tokio::spawn(async move { eng_bg.download_next_job().await });

    // Wait until Batch 1 (segments 1 & 2) is physically flushed and committed Verified in SQLite.
    wait_until(
        Duration::from_secs(5),
        Duration::from_millis(15),
        "Batch 1 flush",
        || verified_segment_count(&engine, &nzo_id) == 2,
    )
    .await;

    // Inject ENOSPC / DiskFull mid-job for Batch 2 and release remaining segments!
    engine.faults.disk_full_temp.store(true, Ordering::SeqCst);
    srv.release_all();
    dl_task.await.unwrap().unwrap();

    let paused_job = engine.job(&nzo_id);
    assert_eq!(paused_job.status, JobStatus::Paused);
    assert!(paused_job.paused);
    assert!(
        paused_job
            .fail_message
            .to_ascii_lowercase()
            .contains("disk full"),
        "unexpected fail_message: {}",
        paused_job.fail_message
    );
    assert!(!engine.pool.is_downstream_backpressured());
    assert_eq!(
        engine
            .limiter
            .metrics
            .current_cache_bytes
            .load(Ordering::SeqCst),
        0
    );

    // Batch 1 (segments 1 & 2) MUST remain Verified, while unwritten segments 3..8 MUST NOT be Verified!
    let segs_after_err = engine.store.get_file_segments(&nzo_id, 0).unwrap();
    for s in &segs_after_err {
        if s.seg_number <= 2 {
            assert_eq!(s.state, SegmentState::Verified);
        } else {
            assert_ne!(
                s.state,
                SegmentState::Verified,
                "segment #{} failed to write due to DiskFull and must NOT be marked Verified",
                s.seg_number
            );
        }
    }
    assert_eq!(paused_job.bytes_downloaded, 512 * 1024);

    // Restore disk space, resume, and verify exact completion without re-downloading segments 1..2!
    engine.faults.reset_all();
    engine.resume_job_async(&nzo_id).await.unwrap();
    engine.run_until_idle().await.unwrap();

    assert_eq!(
        srv.request_count_for(&mids[0][0]),
        1,
        "segment 1 must not be re-fetched"
    );
    assert_eq!(
        srv.request_count_for(&mids[0][1]),
        1,
        "segment 2 must not be re-fetched"
    );

    assert_completed_sha(&engine, &nzo_id, "resume_enospc.bin", &expected_sha);
}

#[tokio::test]
async fn pause_drains_inflight_disk_batches_and_cancel_closes_all_handles_before_returning() {
    // Part 1: Pause mid-download while batches are queued in slow DiskWriter -> 0 lost segments!
    {
        let payload = deterministic_payload(83, 2 * 1024 * 1024); // 8 x 256 KiB = 2 MiB
        let expected_sha = sha256_hex(&payload);
        let (xml, bodies, mids) =
            build_yenc_nzb("pause_drain", &[("pause_movie.bin", &payload, 256 * 1024)]);

        // Gate segments 6..8 so segments 1..5 (2 queued 512 KiB batches + 1 buffered 256 KiB segment) arrive!
        let srv = MockNntpTestServer::builder(bodies)
            .gate_mids(mids[0][5..].iter().cloned())
            .spawn()
            .await;

        let builder = disk_engine_builder(&srv, 1).configure(|cfg| {
            cfg.articles_per_request = 1;
            cfg.article_cache_limit_bytes = 512 * 1024;
        });
        let delay_guard = register_path_write_delay(
            builder.config_ref().download_dir.clone(),
            Duration::from_millis(120),
        );
        let engine = builder.build();
        let nzo_id = engine
            .add_nzb("pause_drain.nzb", &xml, AddJobOptions::default())
            .await;

        let eng_bg = Arc::<NzbEngine>::clone(&engine);
        let dl_task = tokio::spawn(async move { eng_bg.download_next_job().await });

        // Once the single non-pipelined NNTP connection requests gated segment #6 (`mids[0][5]`),
        // segments #1..#5 have been delivered; give `stream_loop` a brief moment to accept #5
        // while `DiskWriter` is still busy inside its 2 x 120ms = 240ms batch writes!
        tokio::time::timeout(Duration::from_secs(5), srv.wait_for_hit(&mids[0][5]))
            .await
            .expect("timed out waiting for segments 1..5");
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Pause mid-flight while DiskWriter still has queued batches AND FileAssembler has seg 5 in RAM!
        engine.pause_job(&nzo_id).unwrap();
        srv.release_all();
        dl_task.await.unwrap().unwrap();

        assert_eq!(engine.job(&nzo_id).status, JobStatus::Paused);
        let segs_paused = engine.store.get_file_segments(&nzo_id, 0).unwrap();
        for (seg_idx, seg) in segs_paused.iter().enumerate().take(5) {
            assert_eq!(
                seg.state,
                SegmentState::Verified,
                "segment #{} received before Pause must be drained to disk and Verified",
                seg_idx + 1
            );
        }

        // Resume and verify segments 1..5 are NEVER re-requested from NNTP (zero segments lost!).
        drop(delay_guard);
        engine.resume_job_async(&nzo_id).await.unwrap();
        engine.run_until_idle().await.unwrap();

        for (seg_idx, mid) in mids[0].iter().enumerate().take(5) {
            assert_eq!(
                srv.request_count_for(mid),
                1,
                "segment #{} was already verified before pause and must not be re-fetched",
                seg_idx + 1
            );
        }
        assert_completed_sha(&engine, &nzo_id, "pause_movie.bin", &expected_sha);
    }

    // Part 2: Cancel & delete mid-download while DiskWriter is actively busy -> all handles closed
    // before cancellation completes and `work_dir` deletes cleanly!
    {
        let f1 = deterministic_payload(1, 2 * 1024 * 1024);
        let f2 = deterministic_payload(2, 2 * 1024 * 1024);
        let (xml, bodies, mids) = build_yenc_nzb(
            "cancel_busy",
            &[
                ("part1.bin", &f1, 256 * 1024),
                ("part2.bin", &f2, 256 * 1024),
            ],
        );
        // Gate the final segment of file 2 so the job stays mid-download until we cancel.
        let srv = MockNntpTestServer::builder(bodies)
            .gate_mid(mids[1][7].clone())
            .spawn()
            .await;

        let builder = disk_engine_builder(&srv, 4)
            .configure(|cfg| cfg.article_cache_limit_bytes = 512 * 1024);
        let _delay_guard = register_path_write_delay(
            builder.config_ref().download_dir.clone(),
            Duration::from_millis(120),
        );
        let engine = builder.build();
        let nzo_id = engine
            .add_nzb("cancel_busy.nzb", &xml, AddJobOptions::default())
            .await;
        let work_dir = engine.job(&nzo_id).work_dir;

        let eng_bg = Arc::<NzbEngine>::clone(&engine);
        let dl_task = tokio::spawn(async move { eng_bg.download_next_job().await });

        // Wait until at least 1 batch has written (open file handle exists on DiskWriter) and
        // several more batches are queued behind the 120ms delay!
        wait_until(
            Duration::from_secs(5),
            Duration::from_millis(10),
            "DiskWriter activity",
            || {
                engine
                    .limiter
                    .metrics
                    .total_write_ops
                    .load(Ordering::Relaxed)
                    >= 1
            },
        )
        .await;

        assert!(
            engine.delete_job(&nzo_id, true).unwrap(),
            "delete_job must succeed mid-download"
        );
        srv.release_all();
        dl_task.await.unwrap().unwrap();

        assert!(
            !work_dir.exists(),
            "work_dir must be completely deleted with no open-handle or late-write race"
        );
        assert_eq!(
            engine
                .limiter
                .metrics
                .current_cache_bytes
                .load(Ordering::SeqCst),
            0,
            "all aborted DiskWriteBatch buffers must be released from StorageMetrics"
        );
        assert!(!engine.pool.is_downstream_backpressured());
    }
}

#[tokio::test]
async fn hdd_vs_ssd_storage_io_profile_caps_active_files_and_adapts_flush_batches() {
    // Part A: 10-file NZB (10 x 2 MiB = 20 segments total) with high NNTP pipeline capacity
    // (`connections = 16, articles_per_request = 4` -> `ready_queue_cap = 128 > 20`):
    // - HDD MUST cap active files to `<= 6`!
    // - SSD MUST admit all `10` files concurrently!
    let multi_payloads: Vec<(String, Vec<u8>, String)> = (0..10)
        .map(|i| {
            let name = format!("vol_{i:02}.dat");
            let data = deterministic_payload((100 + i) as u64, 2 * 1024 * 1024);
            let sha = sha256_hex(&data);
            (name, data, sha)
        })
        .collect();
    let multi_refs: Vec<(&str, &[u8], usize)> = multi_payloads
        .iter()
        .map(|(n, d, _)| (n.as_str(), d.as_slice(), 1024 * 1024))
        .collect();
    let (multi_xml, multi_bodies, _) = build_yenc_nzb("profile_multi", &multi_refs);
    let srv_multi = MockNntpTestServer::spawn(multi_bodies).await;

    let run_multi = |profile: StorageIoProfile| {
        let srv = &srv_multi;
        let xml = &multi_xml;
        let expected = &multi_payloads;
        async move {
            let engine = disk_engine_builder(srv, 16)
                .configure(|cfg| {
                    cfg.articles_per_request = 4;
                    cfg.storage_io_profile = profile;
                    cfg.article_cache_limit_bytes = 64 * 1024 * 1024;
                    cfg.max_open_file_handles = 64;
                })
                .build();
            let nzo_id = engine
                .add_and_run_idle("profile_multi.nzb", xml, AddJobOptions::default())
                .await;
            let hist = engine.assert_history_completed(&nzo_id);
            let out_dir = Path::new(&hist.storage);
            for (fname, _, expected_sha) in expected {
                let bytes = std::fs::read(out_dir.join(fname)).unwrap();
                assert_eq!(&sha256_hex(&bytes), expected_sha, "SHA mismatch on {fname}");
            }
            take_job_disk_io_test_snapshot(&nzo_id).expect("expected disk I/O snapshot")
        }
    };

    let multi_hdd = run_multi(StorageIoProfile::Hdd).await;
    let multi_ssd = run_multi(StorageIoProfile::Ssd).await;

    assert_eq!(multi_hdd.initial_profile, ResolvedStorageProfile::Hdd);
    assert_eq!(multi_hdd.final_profile, ResolvedStorageProfile::Hdd);
    assert!(
        multi_hdd.peak_active_files <= 6,
        "HDD profile must cap active files to <= 6, got {}",
        multi_hdd.peak_active_files
    );
    assert_eq!(multi_ssd.initial_profile, ResolvedStorageProfile::Ssd);
    assert_eq!(multi_ssd.final_profile, ResolvedStorageProfile::Ssd);
    assert_eq!(
        multi_ssd.peak_active_files, 10,
        "SSD profile must admit all 10 files concurrently"
    );

    // Part B: 25 MiB sequential file (`25 x 1 MiB` segments in strict order via `connections = 1`):
    // - HDD MUST coalesce writes into exact `12 MiB` flush batches (`12 + 12 + 1 MiB` = 3 batches)!
    // - SSD MUST flush writes in exact `4 MiB` batches (`6 x 4 MiB + 1 MiB` = 7 batches)!
    let seq_payload = deterministic_payload(211, 25 * 1024 * 1024);
    let seq_sha = sha256_hex(&seq_payload);
    let (seq_xml, seq_bodies, _) =
        build_yenc_nzb("profile_seq", &[("seq25m.bin", &seq_payload, 1024 * 1024)]);
    let srv_seq = MockNntpTestServer::spawn(seq_bodies).await;

    let run_seq = |profile: StorageIoProfile| {
        let srv = &srv_seq;
        let xml = &seq_xml;
        let expected_sha = &seq_sha;
        async move {
            let engine = disk_engine_builder(srv, 1)
                .configure(|cfg| {
                    // `articles_per_request = 2` enables inline yEnc decoding on the single
                    // connection so segments arrive in strict 1..=25 FIFO order.
                    cfg.articles_per_request = 2;
                    cfg.storage_io_profile = profile;
                    cfg.article_cache_limit_bytes = 64 * 1024 * 1024;
                })
                .build();
            let nzo_id = engine
                .add_and_run_idle("profile_seq.nzb", xml, AddJobOptions::default())
                .await;
            assert_completed_sha(&engine, &nzo_id, "seq25m.bin", expected_sha);
            take_job_disk_io_test_snapshot(&nzo_id).expect("expected disk I/O snapshot")
        }
    };

    let seq_hdd = run_seq(StorageIoProfile::Hdd).await;
    let seq_ssd = run_seq(StorageIoProfile::Ssd).await;

    assert_eq!(
        seq_hdd.max_batch_bytes,
        12 * 1024 * 1024,
        "HDD profile must coalesce sequential writes into 12 MiB batches"
    );
    assert_eq!(
        seq_hdd.batch_count, 3,
        "25 MiB on HDD = 12 + 12 + 1 MiB (3 batches)"
    );
    assert_eq!(
        seq_ssd.max_batch_bytes,
        4 * 1024 * 1024,
        "SSD profile must flush sequential writes in 4 MiB batches"
    );
    assert_eq!(
        seq_ssd.batch_count, 7,
        "25 MiB on SSD = 6 x 4 + 1 MiB (7 batches)"
    );
}

#[tokio::test]
async fn direct_write_false_holds_out_of_order_segments_in_ram_with_zero_sparse_writes_and_direct_write_true_spills(
) {
    // Exact Codex P2-01 reproduction geometry:
    // 36 MiB file (72 x 512 KiB segments), 6 NNTP connections, `articles_per_request = 2`,
    // `article_cache_limit_bytes = 134_217_728` (128 MiB), segment 1 held back on a gate while
    // segments 2..=72 (35.5 MiB > 24 MiB SSD spill threshold, < 128 MiB cache limit) arrive.
    let seg_size = 512 * 1024;
    let num_segs = 72usize;
    let payload = deterministic_payload(151, seg_size * num_segs); // 36 MiB
    let expected_sha = sha256_hex(&payload);
    let (xml, bodies, mids) = build_yenc_nzb("p2_01_seq", &[("movie.bin", &payload, seg_size)]);
    assert_eq!(mids[0].len(), num_segs);

    let spawn_case =
        |direct_write: bool, bodies_map: HashMap<String, Vec<u8>>, nzb_name: &'static str| {
            let first_mid = mids[0][0].clone();
            let xml_ref = &xml;
            async move {
                let srv = MockNntpTestServer::builder(bodies_map)
                    .gate_mid(first_mid)
                    .spawn()
                    .await;
                let engine = disk_engine_builder(&srv, 6)
                    .direct_write(direct_write)
                    .configure(|cfg| {
                        cfg.articles_per_request = 2;
                        cfg.article_cache_limit_bytes = 134_217_728; // 128 MiB
                        cfg.storage_io_profile = StorageIoProfile::Ssd;
                    })
                    .build();
                let nzo_id = engine
                    .add_nzb(nzb_name, xml_ref, AddJobOptions::default())
                    .await;
                let work_dir = engine.job(&nzo_id).work_dir;
                let eng_bg = Arc::<NzbEngine>::clone(&engine);
                let run_handle = tokio::spawn(async move { eng_bg.run_until_idle().await });
                (srv, engine, nzo_id, work_dir, run_handle)
            }
        };

    // 1. `direct_write = false`: zero bytes / zero sparse holes on disk before segment 1 arrives!
    {
        let (srv, engine, nzo_id, work_dir, run_handle) =
            spawn_case(false, bodies.clone(), "p2_01_false.nzb").await;

        let expected_buffered = (num_segs - 2) * seg_size; // 35.0 MiB
        wait_until(
            Duration::from_secs(10),
            Duration::from_millis(10),
            "segments 2..=72 in RAM",
            || {
                let cached = engine
                    .limiter
                    .metrics
                    .current_cache_bytes
                    .load(Ordering::SeqCst);
                srv.request_count_for(&mids[0][0]) >= 1 && cached >= expected_buffered
            },
        )
        .await;
        tokio::time::sleep(Duration::from_millis(60)).await;

        let target_on_disk = work_dir.join("movie.bin");
        let on_disk_len = std::fs::metadata(&target_on_disk)
            .map(|m| m.len())
            .unwrap_or(0);
        assert_eq!(
            on_disk_len, 0,
            "direct_write=false MUST NOT write sparse out-of-order bytes before segment 1 arrives (found {on_disk_len} bytes on disk)"
        );
        if let Ok(entries) = std::fs::read_dir(&work_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.file_name().and_then(|s| s.to_str()) == Some("__nzbrush_job.nzb") {
                    continue;
                }
                if p.is_file() {
                    let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    assert_eq!(
                        len,
                        0,
                        "unexpected non-empty file '{}' ({len} bytes) in work_dir before segment 1 arrived",
                        p.display()
                    );
                }
            }
        }
        assert_eq!(
            engine
                .limiter
                .metrics
                .total_bytes_written
                .load(Ordering::Relaxed),
            0,
            "zero disk write bytes may execute before segment 1 arrives when direct_write=false"
        );
        assert_eq!(
            engine
                .limiter
                .metrics
                .total_write_ops
                .load(Ordering::Relaxed),
            0,
            "zero disk write ops may execute before segment 1 arrives when direct_write=false"
        );

        srv.release_all();
        run_handle.await.unwrap().unwrap();
        assert_completed_sha(&engine, &nzo_id, "movie.bin", &expected_sha);
    }

    // 2. Control (`direct_write = true`): out-of-order segments DO spill past the 24 MiB SSD
    //    spill threshold before segment 1 arrives, then finalize cleanly once segment 1 releases.
    {
        let (srv, engine, nzo_id, work_dir, run_handle) =
            spawn_case(true, bodies, "p2_01_true.nzb").await;

        wait_until(
            Duration::from_secs(10),
            Duration::from_millis(10),
            "direct_write=true control to spill >= 24 MiB before segment 1 released",
            || {
                engine
                    .limiter
                    .metrics
                    .total_bytes_written
                    .load(Ordering::Relaxed)
                    >= 24 * 1024 * 1024
            },
        )
        .await;
        let target_len = std::fs::metadata(work_dir.join("movie.bin"))
            .expect("direct_write=true spill must create target file")
            .len();
        assert!(
            target_len >= 24 * 1024 * 1024,
            "direct_write=true target file must reflect spilled out-of-order offset, got {target_len}"
        );

        srv.release_all();
        run_handle.await.unwrap().unwrap();
        assert_completed_sha(&engine, &nzo_id, "movie.bin", &expected_sha);
    }
}
