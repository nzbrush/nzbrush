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

async fn wait_until(timeout: Duration, desc: &str, mut cond: impl FnMut() -> bool) {
    let deadline = nzbrush_test_support::Poll::within(timeout);
    while !cond() {
        assert!(!deadline.expired(), "timed out waiting for {desc}");
        deadline.retry().await;
    }
}

fn assert_completed_sha(engine: &TestEngine, nzo_id: &str, filename: &str, expected_sha: &str) {
    let hist = engine.assert_history_completed(nzo_id);
    let out_bytes = read_published_file(&hist.storage, filename);
    assert_eq!(sha256_hex(&out_bytes), expected_sha);
}

#[tokio::test]
async fn crash_consistency_decoded_in_ram_is_never_marked_sqlite_verified_until_flushed() {
    async fn spawn_gated_4seg_case(
        seed: u64,
        tag: &'static str,
        fname: &'static str,
        cache_limit: Option<usize>,
        write_delay: Option<Duration>,
    ) -> (
        String,
        MockNntpTestServer,
        TestEngine,
        String,
        tokio::task::JoinHandle<Result<bool>>,
        Option<nzbrush_core::storage::PathWriteDelayGuard>,
    ) {
        let payload = deterministic_payload(seed, 1024 * 1024); // 4 x 256 KiB = 1 MiB
        let expected_sha = sha256_hex(&payload);
        let (xml, bodies, mids) = build_yenc_nzb(tag, &[(fname, &payload, 256 * 1024)]);
        let mid2 = mids[0][2].clone();
        let srv = MockNntpTestServer::builder(bodies)
            .gate_mids([mids[0][2].clone(), mids[0][3].clone()])
            .spawn()
            .await;
        let builder = disk_engine_builder(&srv, 1).configure(|cfg| {
            cfg.articles_per_request = 1;
            if let Some(lim) = cache_limit {
                cfg.article_cache_limit_bytes = lim;
            } else {
                cfg.storage_io_profile = StorageIoProfile::Ssd;
            }
        });
        let delay_guard = write_delay
            .map(|d| register_path_write_delay(builder.config_ref().download_dir.clone(), d));
        let engine = builder.build();
        let nzo_id = engine
            .add_nzb(&format!("{tag}.nzb"), &xml, AddJobOptions::default())
            .await;
        let eng_bg = Arc::<NzbEngine>::clone(&engine);
        let run_handle = tokio::spawn(async move { eng_bg.download_next_job().await });
        wait_until(
            Duration::from_secs(5),
            "segments 1..2 buffered/dispatched",
            || {
                engine
                    .limiter
                    .metrics
                    .current_cache_bytes
                    .load(Ordering::SeqCst)
                    >= 512 * 1024
                    && srv.request_count_for(&mid2) >= 1
            },
        )
        .await;
        (expected_sha, srv, engine, nzo_id, run_handle, delay_guard)
    }

    // Case A: Segments buffered in FileAssembler RAM (< 4 MiB SSD flush threshold) across DB tick.
    {
        let (expected_sha, srv, engine, nzo_id, run_handle, _) =
            spawn_gated_4seg_case(11, "ram_inv", "payload.bin", None, None).await;
        assert!(
            !nzbrush_test_support::until(Duration::from_millis(350), || verified_segment_count(
                &engine, &nzo_id
            ) != 0)
            .await
        );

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

        srv.release_all();
        assert!(run_handle.await.unwrap().unwrap());

        let segs_done = engine.store.get_file_segments(&nzo_id, 0).unwrap();
        assert_eq!(segs_done.len(), 4);
        assert!(
            segs_done.iter().all(|s| s.state == SegmentState::Verified),
            "all segments must be Verified in SQLite once physically flushed and finalized"
        );
        engine.run_until_idle().await.unwrap();
        assert!(engine
            .store
            .get_file_segments(&nzo_id, 0)
            .unwrap()
            .is_empty());
        assert_completed_sha(&engine, &nzo_id, "payload.bin", &expected_sha);
    }

    // Case B: Batch popped from FileAssembler and actively in-flight inside slow DiskWriter across DB tick.
    {
        let (expected_sha, srv, engine, nzo_id, run_handle, delay_guard) = spawn_gated_4seg_case(
            29,
            "inflight_inv",
            "inflight.bin",
            Some(512 * 1024),
            Some(Duration::from_millis(600)),
        )
        .await;

        assert!(
            !nzbrush_test_support::until(Duration::from_millis(300), || verified_segment_count(
                &engine, &nzo_id
            ) != 0)
            .await
        );
        assert_eq!(
            verified_segment_count(&engine, &nzo_id),
            0,
            "in-flight DiskWriter batch MUST NOT mark SQLite Verified before physical write completes"
        );

        wait_until(
            Duration::from_secs(5),
            "segments 1..2 to commit Verified after DiskWriter finished Batch 1",
            || verified_segment_count(&engine, &nzo_id) == 2,
        )
        .await;

        drop(delay_guard);
        srv.release_all();
        assert!(run_handle.await.unwrap().unwrap());

        assert_eq!(verified_segment_count(&engine, &nzo_id), 4);
        engine.run_until_idle().await.unwrap();
        assert!(engine
            .store
            .get_file_segments(&nzo_id, 0)
            .unwrap()
            .is_empty());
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
    let engine = builder.build();
    let (resume_writer, wait) = std::sync::mpsc::channel();
    let first_write = Mutex::new(Some(wait));
    *engine.disk_writer_probe.lock() = Some(Arc::new(move || {
        let pending = first_write.lock().take();
        if let Some(wait) = pending {
            // Only the dedicated writer waits. Dropping the sender also unblocks it.
            let _ = wait.recv_timeout(Duration::from_secs(30));
        }
        None
    }));
    let nzo_id = engine
        .add_nzb("slow_bp.nzb", &xml, AddJobOptions::default())
        .await;

    // Keep the first batch outstanding until the actual pool signal arrives. A
    // fixed write delay can let the disk outpace decoding on busy CI runners.
    let (result, observed_pool_bp) = tokio::join!(engine.run_until_idle(), async {
        let observed = nzbrush_test_support::until(Duration::from_secs(15), || {
            engine.pool.is_downstream_backpressured()
        })
        .await;
        resume_writer
            .send(())
            .expect("disk writer must still be waiting");
        observed
    });
    result.unwrap();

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
        snap.saw_downstream_backpressure && observed_pool_bp,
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
    wait_until(Duration::from_secs(5), "Batch 1 flush", || {
        verified_segment_count(&engine, &nzo_id) == 2
    })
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
        nzbrush_test_support::Pacer::latency(Duration::from_millis(40)).await;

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
        wait_until(Duration::from_secs(5), "DiskWriter activity", || {
            engine
                .limiter
                .metrics
                .total_write_ops
                .load(Ordering::Relaxed)
                >= 1
        })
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

    for (profile, resolved, normal_bounds, total_bounds) in [
        (
            StorageIoProfile::Hdd,
            ResolvedStorageProfile::Hdd,
            (1usize, 6usize),
            (1usize, 16usize),
        ),
        (
            StorageIoProfile::Ssd,
            ResolvedStorageProfile::Ssd,
            (10usize, 10usize),
            (10usize, 10usize),
        ),
    ] {
        let snap = run_multi(profile).await;
        assert_eq!(snap.initial_profile, resolved);
        assert_eq!(snap.final_profile, resolved);
        assert!(
            snap.peak_normal_active_files >= normal_bounds.0
                && snap.peak_normal_active_files <= normal_bounds.1,
            "{profile:?} expected peak_normal_active_files in {normal_bounds:?}, got {}",
            snap.peak_normal_active_files
        );
        assert!(
            snap.peak_active_files >= total_bounds.0 && snap.peak_active_files <= total_bounds.1,
            "{profile:?} expected peak_active_files in {total_bounds:?}, got {}",
            snap.peak_active_files
        );
        if profile == StorageIoProfile::Ssd {
            assert_eq!(snap.extra_admissions, 0);
        }
    }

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

    for (profile, expected_batch_bytes, expected_batches) in [
        (StorageIoProfile::Hdd, 12 * 1024 * 1024, 3u64),
        (StorageIoProfile::Ssd, 4 * 1024 * 1024, 7u64),
    ] {
        let snap = run_seq(profile).await;
        assert_eq!(snap.max_batch_bytes, expected_batch_bytes);
        assert_eq!(snap.batch_count, expected_batches);
    }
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
        wait_until(Duration::from_secs(10), "segments 2..=72 in RAM", || {
            let cached = engine
                .limiter
                .metrics
                .current_cache_bytes
                .load(Ordering::SeqCst);
            srv.request_count_for(&mids[0][0]) >= 1 && cached >= expected_buffered
        })
        .await;
        assert!(
            !nzbrush_test_support::until(Duration::from_millis(60), || std::fs::metadata(
                work_dir.join("movie.bin")
            )
            .is_ok_and(|m| m.len() > 0))
            .await
        );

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

#[tokio::test]
async fn direct_decode_dispatches_each_article_only_in_direct_write_mode() {
    let payload = deterministic_payload(181, 8 * 16_384);
    let sha = sha256_hex(&payload);
    let (xml, bodies, _) = build_yenc_nzb("immediate", &[("parts.bin", &payload, 16_384)]);
    let srv = MockNntpTestServer::spawn(bodies).await;
    for (direct_write, direct_decode, expected) in
        [(true, false, 1), (true, true, 8), (false, true, 1)]
    {
        let engine = disk_engine_builder(&srv, 1)
            .configure(|cfg| {
                cfg.articles_per_request = 2;
                cfg.direct_write = direct_write;
                cfg.direct_decode = direct_decode;
                cfg.article_cache_limit_bytes = 64 * 1024 * 1024;
            })
            .build();
        let id = engine
            .add_and_run_idle("immediate.nzb", &xml, AddJobOptions::default())
            .await;
        assert_completed_sha(&engine, &id, "parts.bin", &sha);
        let snap = take_job_disk_io_test_snapshot(&id).unwrap();
        assert_eq!(
            snap.batch_count, expected,
            "direct_write={direct_write} direct_decode={direct_decode}"
        );
    }
}
