use super::*;
use crate::engine::download::{take_job_db_writer_test_snapshot, take_job_disk_io_test_snapshot};
use nzbrush_core::archive::create_rar4_volumes_real;
use nzbrush_core::config::StorageIoProfile;
use nzbrush_core::par2::create_par2_set;
use nzbrush_core::storage::{register_path_write_delay, sha256_hex};

fn strip_part_crc_from_yenc(raw: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(raw);
    let mut out = Vec::with_capacity(raw.len());
    if let Some(yend_pos) = raw.windows(6).rposition(|w| w == b"\r\n=yen") {
        out.extend_from_slice(&raw[..yend_pos + 2]);
        let trailer = String::from_utf8_lossy(&raw[yend_pos + 2..]);
        let filtered: Vec<&str> = trailer
            .trim_end_matches("\r\n")
            .split_whitespace()
            .filter(|tok| !tok.starts_with("pcrc32="))
            .collect();
        out.extend_from_slice(filtered.join(" ").as_bytes());
        out.extend_from_slice(b"\r\n");
        out
    } else {
        panic!("missing =yend trailer in yEnc body: {text}");
    }
}

#[tokio::test]
async fn adaptive_50_conn_wire_window_exceeds_old_190_cap_and_records_zero_false_budget_throttles()
{
    let multi_dispatch_anchor = tracing::Dispatch::new(CapturingTracingSubscriber::new());
    let _anchor_guard = tracing::dispatcher::set_default(&multi_dispatch_anchor);

    // 12 files x 25 segments = 300 segments, each declaring 768 KiB (`786_432` bytes) in the NZB
    // (`300 * 768 KiB = 225 MiB` wire command budget against a `64 MiB` `inflight_byte_budget`!).
    // Under the old coupled budget, 64 MiB / 768 KiB clamped wire concurrency to 85 segments (and
    // even the old 128 MiB hard cap clamped at ~170 segments).
    let num_files = 12usize;
    let segs_per_file = 25usize;
    let chunk_len = 1024usize;
    let declared_wire_bytes = 786_432usize;

    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut all_mids: Vec<String> = Vec::new();
    let mut expected_files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut files_xml = String::new();

    for fidx in 0..num_files {
        let fname = format!("wide_{fidx:02}.bin");
        let payload = deterministic_payload((500 + fidx) as u64, segs_per_file * chunk_len);
        let full_crc = crc32fast::hash(&payload);
        let mut segs_xml = String::new();
        for sidx in 0..segs_per_file {
            let seg_num = (sidx + 1) as u32;
            let begin = (sidx * chunk_len + 1) as u64;
            let end = ((sidx + 1) * chunk_len) as u64;
            let chunk = &payload[sidx * chunk_len..(sidx + 1) * chunk_len];
            let last_crc = (sidx + 1 == segs_per_file).then_some(full_crc);
            let mid = format!("wide50_f{fidx}_s{seg_num}@engine.test");
            let bracketed = format!("<{mid}>");
            let yenc = encode_yenc(
                chunk,
                &fname,
                128,
                Some((
                    seg_num,
                    segs_per_file as u32,
                    begin,
                    end,
                    payload.len() as u64,
                    last_crc,
                )),
            );
            bodies.insert(bracketed.clone(), yenc);
            all_mids.push(bracketed);
            segs_xml.push_str(&format!(
                "      <segment bytes=\"{declared_wire_bytes}\" number=\"{seg_num}\">{mid}</segment>\n"
            ));
        }
        files_xml.push_str(&format!(
            "  <file poster=\"t@test\" date=\"1700000000\" subject=\"&quot;{fname}&quot; yEnc (1/{segs_per_file})\">\n\
               <groups><group>alt.binaries.test</group></groups>\n\
               <segments>\n{segs_xml}    </segments>\n\
             </file>\n"
        ));
        expected_files.push((fname, payload));
    }
    let nzb_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{files_xml}</nzb>"
    );

    let run_wide_case = |max_inflight: usize, min_wire_target: usize| {
        let bodies = bodies.clone();
        let all_mids = all_mids.clone();
        let nzb_xml = nzb_xml.clone();
        let expected_files = expected_files.clone();
        async move {
            // Gate all 300 segments initially so wire commands sit concurrently in-flight on sockets.
            let srv = MockNntpTestServer::builder(bodies)
                .gate_mids(all_mids.into_iter())
                .spawn()
                .await;

            let engine = TestEngine::builder()
                .direct_write(true)
                .direct_unpack(false)
                .default_pp(PostProcessLevel::Download)
                .server(&srv, 54)
                .configure(|cfg| {
                    cfg.storage_io_profile = StorageIoProfile::Ssd;
                    cfg.articles_per_request = 6;
                    cfg.max_inflight_articles = max_inflight;
                    cfg.article_cache_limit_bytes = 64 * 1024 * 1024; // 64 MiB resident memory cap
                    cfg.servers[0].articles_per_request = Some(6);
                    cfg.servers[0].adaptive_pipeline = true;
                    cfg.servers[0].max_pipeline_depth = 0; // auto -> 12
                })
                .build();

            let nzo_id = engine
                .add_nzb(
                    &format!("wide50_{max_inflight}.nzb"),
                    &nzb_xml,
                    AddJobOptions::default(),
                )
                .await;

            let sub = CapturingTracingSubscriber::new();
            let sub_bg = sub.clone();
            let eng_bg = Arc::<NzbEngine>::clone(&engine);
            let run_task = tokio::spawn(async move {
                use tracing::instrument::WithSubscriber;
                eng_bg.run_until_idle().with_subscriber(sub_bg).await
            });

            let deadline = Instant::now() + Duration::from_secs(10);
            while srv.in_flight_bodies() < min_wire_target {
                assert!(
                    Instant::now() < deadline,
                    "max_inflight={max_inflight}: expected >= {min_wire_target} concurrent wire BODY requests, got {}",
                    srv.in_flight_bodies()
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;

            srv.release_all();
            {
                let _sub_guard = sub.set_default();
                tracing::callsite::rebuild_interest_cache();
                run_task.await.unwrap().unwrap();
            }

            let hist = engine.assert_history_completed(&nzo_id);
            let out_dir = Path::new(&hist.storage);
            for (fname, expected) in &expected_files {
                assert_eq!(&std::fs::read(out_dir.join(fname)).unwrap(), expected);
            }

            let completed = sub
                .events_matching("Download phase completed")
                .into_iter()
                .find(|e| e.get("nzo_id").map(String::as_str) == Some(nzo_id.as_str()))
                .expect("missing Download phase completed telemetry event");
            (srv.peak_concurrent_bodies(), completed)
        }
    };

    // Case 1: Explicit `max_inflight_articles = 512` across 54 adaptive connections with 64 MiB
    // resident budget dispatches all 300 segments (> 240 and <= 512) with zero false throttles.
    let (peak_bodies_512, completed_512) = run_wide_case(512, 250).await;
    assert_eq!(
        completed_512.get("work_cap").map(String::as_str),
        Some("512")
    );
    assert_eq!(
        completed_512.get("result_cap").map(String::as_str),
        Some("256")
    );
    let peak_segs_512: usize = completed_512["peak_inflight_segs"].parse().unwrap();
    assert!(
        peak_segs_512 > 240 && peak_segs_512 <= 512,
        "expected 240 < peak_inflight_segs <= 512, got {peak_segs_512}"
    );
    assert!(
        peak_bodies_512 > 240 && peak_bodies_512 <= 512,
        "expected 240 < peak_concurrent_bodies <= 512, got {peak_bodies_512}"
    );
    let peak_bytes_512: usize = completed_512["peak_inflight_bytes"].parse().unwrap();
    assert!(
        peak_bytes_512 >= 240 * declared_wire_bytes,
        "expected peak_inflight_bytes >= {}, got {peak_bytes_512}",
        240 * declared_wire_bytes
    );
    assert_eq!(
        completed_512
            .get("budget_throttle_hits")
            .map(String::as_str),
        Some("0"),
        "healthy fast-disk stream must not record false budget_throttle_hits: {completed_512:?}"
    );
    assert_eq!(
        completed_512.get("budget_blocked_ms").map(String::as_str),
        Some("0")
    );

    // Case 2: Default `max_inflight_articles = 256` with 64 MiB resident budget still exceeds the
    // old 190 ceiling (> 190) while strictly honoring the 256 global ceiling (<= 256).
    let (peak_bodies_256, completed_256) = run_wide_case(256, 200).await;
    assert_eq!(
        completed_256.get("work_cap").map(String::as_str),
        Some("256")
    );
    assert_eq!(
        completed_256.get("result_cap").map(String::as_str),
        Some("256")
    );
    let peak_segs_256: usize = completed_256["peak_inflight_segs"].parse().unwrap();
    assert!(
        peak_segs_256 > 190 && peak_segs_256 <= 256,
        "expected 190 < peak_inflight_segs <= 256 for default max_inflight_articles=256, got {peak_segs_256}"
    );
    assert!(
        peak_bodies_256 > 190 && peak_bodies_256 <= 256,
        "expected 190 < peak_concurrent_bodies <= 256 for default max_inflight_articles=256, got {peak_bodies_256}"
    );
}

#[tokio::test]
async fn resident_decoded_memory_cap_throttles_when_disk_queue_fills_and_records_blocked_ms() {
    let multi_dispatch_anchor = tracing::Dispatch::new(CapturingTracingSubscriber::new());
    let _anchor_guard = tracing::dispatcher::set_default(&multi_dispatch_anchor);

    // 100 MiB across 4 files (4 x 25 x 1 MiB segments = 100 segments) against a 32 MiB resident
    // decoded memory budget with a slow disk writer (`90ms` per 4 MiB flush batch) and bounded
    // wire window (`max_inflight_articles = 24`, fixed depth `2`) so dozens of segments remain in
    // `ready_to_send` when `resident_payload_bytes` reaches 32 MiB.
    let files_data: Vec<(String, Vec<u8>)> = (0..4)
        .map(|i| {
            (
                format!("throttle_{i:02}.bin"),
                deterministic_payload((700 + i) as u64, 25 * 1024 * 1024),
            )
        })
        .collect();
    let refs: Vec<(&str, &[u8], usize)> = files_data
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice(), 1024 * 1024))
        .collect();
    let (xml, bodies, _) = build_yenc_nzb("res_cap", &refs);

    let srv = MockNntpTestServer::spawn(bodies).await;
    let builder = TestEngine::builder()
        .direct_write(true)
        .direct_unpack(false)
        .default_pp(PostProcessLevel::Download)
        .server(&srv, 4)
        .configure(|cfg| {
            cfg.storage_io_profile = StorageIoProfile::Ssd;
            cfg.articles_per_request = 2;
            cfg.max_inflight_articles = 24;
            cfg.servers[0].adaptive_pipeline = false;
            cfg.servers[0].articles_per_request = Some(2);
            cfg.article_cache_limit_bytes = 4 * 1024 * 1024; // 32 MiB inflight_byte_budget
        });
    let _delay_guard = register_path_write_delay(
        builder.config_ref().download_dir.clone(),
        Duration::from_millis(90),
    );
    let engine = builder.build();
    let nzo_id = engine
        .add_nzb("res_cap.nzb", &xml, AddJobOptions::default())
        .await;

    let sub = CapturingTracingSubscriber::new();
    {
        use tracing::instrument::WithSubscriber;
        engine
            .run_until_idle()
            .with_subscriber(sub.clone())
            .await
            .unwrap();
    }

    let snap = take_job_disk_io_test_snapshot(&nzo_id).expect("disk I/O snapshot");
    assert!(
        snap.peak_queued_bytes <= 36 * 1024 * 1024,
        "resident memory budget must cap queued disk bytes near 32 MiB, got {}",
        snap.peak_queued_bytes
    );

    let completed = sub
        .events_matching("Download phase completed")
        .into_iter()
        .find(|e| e.get("nzo_id").map(String::as_str) == Some(nzo_id.as_str()))
        .expect("missing Download phase completed event");
    let throttle_hits: u64 = completed["budget_throttle_hits"].parse().unwrap();
    assert!(
        throttle_hits >= 1,
        "filling 32 MiB disk queue must trigger resident-memory budget throttle, got 0 in {completed:?}"
    );
    let blocked_ms: u64 = completed["budget_blocked_ms"].parse().unwrap();
    assert!(
        blocked_ms >= 1,
        "expected budget_blocked_ms >= 1 while stalled on full disk queue, got {blocked_ms}"
    );
}

#[tokio::test]
async fn download_db_writer_coalesces_multifile_updates_and_enforces_pause_and_shutdown_barriers() {
    // 16 files x 36 segments = 576 segments (> DB_BATCH_SIZE = 512 so server stats flush too!).
    let seg_len = 2048usize;
    let num_files = 16usize;
    let segs_per_file = 36usize;
    let files_data: Vec<(String, Vec<u8>, String)> = (0..num_files)
        .map(|i| {
            let fname = format!("coal_{i:02}.bin");
            let data = deterministic_payload((900 + i) as u64, segs_per_file * seg_len);
            let sha = sha256_hex(&data);
            (fname, data, sha)
        })
        .collect();
    let refs: Vec<(&str, &[u8], usize)> = files_data
        .iter()
        .map(|(n, d, _)| (n.as_str(), d.as_slice(), seg_len))
        .collect();
    let (xml, bodies, mids) = build_yenc_nzb("db_coal", &refs);

    // Gate file 15 so files 0..14 (15 x 36 = 540 >= 512 segments) complete first.
    let srv = MockNntpTestServer::builder(bodies)
        .gate_mids(mids[15].iter().cloned())
        .spawn()
        .await;

    let base_tmp = tempfile::tempdir().unwrap();
    let data_dir = base_tmp.path().join("data");
    let make_engine = |data: &Path, srv: &MockNntpTestServer| {
        TestEngine::at(data)
            .direct_write(true)
            .direct_unpack(false)
            .default_pp(PostProcessLevel::Download)
            .server(srv, 16)
            .configure(|cfg| {
                cfg.storage_io_profile = StorageIoProfile::Ssd;
            })
            .build()
    };

    let engine = make_engine(&data_dir, &srv);
    let nzo_id = engine
        .add_nzb("db_coal.nzb", &xml, AddJobOptions::default())
        .await;

    let eng_bg = Arc::<NzbEngine>::clone(&engine);
    let dl_task = tokio::spawn(async move { eng_bg.download_next_job().await });

    // Wait until files 0..14 have been requested and file 15 hits its gate, plus give DiskWriter
    // a brief moment to finalize files 0..14.
    tokio::time::timeout(Duration::from_secs(10), srv.wait_for_hit(&mids[15][0]))
        .await
        .expect("timed out waiting for file 15 gate");
    let deadline = Instant::now() + Duration::from_secs(5);
    while srv.body_calls() < 15 * segs_per_file {
        assert!(Instant::now() < deadline, "files 0..14 did not finish");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Pause mid-job and verify strict durability barrier + status preservation!
    assert!(engine.pause_job(&nzo_id).unwrap());
    srv.release_all();
    dl_task.await.unwrap().unwrap();

    let paused_job = engine.job(&nzo_id);
    assert_eq!(paused_job.status, JobStatus::Paused);
    assert!(paused_job.paused);

    let db_snap =
        take_job_db_writer_test_snapshot(&nzo_id).expect("expected DownloadDbWriter snapshot");
    assert!(
        db_snap.enqueued_flushes >= db_snap.committed_transactions,
        "enqueued_flushes must be >= committed_transactions: {db_snap:?}"
    );
    assert_eq!(
        db_snap.enqueued_flushes,
        db_snap.committed_transactions + db_snap.coalesced_commands,
        "accounting invariant on DownloadDbWriter snapshot: {db_snap:?}"
    );
    assert!(
        db_snap.committed_transactions >= 1 && db_snap.committed_transactions <= 20,
        "expected multi-file flushes to coalesce into <= 20 SQLite transactions for 540+ segments, got {db_snap:?}"
    );
    assert!(
        db_snap.barrier_count >= 1,
        "pause teardown must execute durability barrier: {db_snap:?}"
    );

    let db_files = engine.store.get_job_files(&nzo_id).unwrap();
    let completed_count = db_files.iter().filter(|f| f.completed).count();
    assert!(
        completed_count >= 15,
        "files 0..14 completed before pause must be durably committed as completed=true, got {completed_count}"
    );
    let srv_stats = engine.store.list_server_stats().unwrap();
    assert!(
        srv_stats.iter().any(|s| s.articles_success >= 512),
        "coalesced server_stats must be persisted in SQLite: {srv_stats:?}"
    );

    // Re-gate the very last segment of file 15, resume, trigger clean shutdown, and verify
    // cross-process restart recovers all completed & partial files with zero re-fetches!
    srv.gate_mid(mids[15][segs_per_file - 1].clone());
    engine.resume_job_async(&nzo_id).await.unwrap();
    let eng_bg2 = Arc::<NzbEngine>::clone(&engine);
    let dl_task2 = tokio::spawn(async move { eng_bg2.download_next_job().await });

    tokio::time::timeout(
        Duration::from_secs(10),
        srv.wait_for_hit(&mids[15][segs_per_file - 1]),
    )
    .await
    .expect("timed out waiting for final segment gate");
    tokio::time::sleep(Duration::from_millis(50)).await;

    engine.request_shutdown();
    srv.release_all();
    dl_task2.await.unwrap().unwrap();
    drop(engine);

    // Record exact request counts before restart; completed files 0..14 must get 0 re-fetches!
    let before_restart_reqs: Vec<usize> = mids[0..15]
        .iter()
        .flat_map(|fm| fm.iter().map(|m| srv.request_count_for(m)))
        .collect();

    let restarted = make_engine(&data_dir, &srv);
    restarted.run_until_idle().await.unwrap();

    let after_restart_reqs: Vec<usize> = mids[0..15]
        .iter()
        .flat_map(|fm| fm.iter().map(|m| srv.request_count_for(m)))
        .collect();
    assert_eq!(
        before_restart_reqs, after_restart_reqs,
        "durably finalized files 0..14 must never be re-fetched after clean shutdown + restart"
    );

    let hist = restarted.assert_history_completed(&nzo_id);
    let out_dir = Path::new(&hist.storage);
    for (fname, _, expected_sha) in &files_data {
        let bytes = std::fs::read(out_dir.join(fname)).unwrap();
        assert_eq!(&sha256_hex(&bytes), expected_sha, "SHA mismatch on {fname}");
    }
}

#[tokio::test]
async fn non_blocking_finalize_admits_and_downloads_next_files_during_disk_backlog_and_fallback_crc(
) {
    // 7 files under HDD profile (`max_active_files = 6`):
    // - Initially files 0..5 fill all 6 active file slots; file 6 sits in `pending_files`.
    // - File 0 has `pcrc32=` stripped on segment 1 (forcing `need_disk_crc32 = true` fallback
    //   whole-file CRC32 verification on `DiskWriter`!).
    // - File 1 has a 600ms per-batch write delay on `DiskWriter`!
    // - Files 1..5 have their final segment gated so they remain in `active_files`.
    // When File 0 finishes its `FlushBarrier` and enqueues non-blocking `FinalizeFile` behind
    // File 1's 600ms `WriteBatch`, `stream_loop` MUST NOT block waiting for `FinalizeFile` —
    // it must immediately free File 0's `active_files` slot, admit File 6, and download File 6
    // within < 300ms (while File 1's 600ms write is still in progress!).
    let seg_size = 256 * 1024;
    let file_0_data = deterministic_payload(1001, 4 * seg_size); // 1 MiB (4 segs; 3 gated -> non-draining)
    let file_1_data = deterministic_payload(1002, 6 * seg_size); // 1.5 MiB (6 segs -> 768 KiB batch 1 + 3 gated segs)
    let mut specs: Vec<(String, Vec<u8>)> = vec![
        ("file_00.bin".into(), file_0_data),
        ("file_01.bin".into(), file_1_data),
    ];
    for idx in 2..=5 {
        specs.push((
            format!("file_{idx:02}.bin"),
            deterministic_payload((1001 + idx) as u64, 4 * seg_size),
        ));
    }
    specs.push((
        "file_06.bin".into(),
        deterministic_payload(1007, 2 * seg_size),
    ));
    let refs: Vec<(&str, &[u8], usize)> = specs
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice(), seg_size))
        .collect();
    let (xml, mut bodies, mids) = build_yenc_nzb("nb_fin", &refs);

    // Strip `pcrc32=` from File 0's first segment so `try_combine_segment_crc32` returns `None`
    // and `FinalizeFile` exercises `need_disk_crc32 = true` offloaded disk CRC32!
    let f0_s1 = bodies.remove(&mids[0][0]).unwrap();
    bodies.insert(mids[0][0].clone(), strip_part_crc_from_yenc(&f0_s1));

    // Gate 3 segments on each of files 0..5 so all 6 files remain Normal Active (`remaining = 3 > 2`)
    // and occupy all 6 HDD normal active slots until File 0's gated segments are released.
    let mut gated = vec![
        mids[0][1].clone(),
        mids[0][2].clone(),
        mids[0][3].clone(),
        mids[1][3].clone(),
        mids[1][4].clone(),
        mids[1][5].clone(),
    ];
    for f in &mids[2..=5] {
        gated.extend(f[1..=3].iter().cloned());
    }
    let srv = MockNntpTestServer::builder(bodies)
        .gate_mids(gated)
        .spawn()
        .await;

    let engine = TestEngine::builder()
        .direct_write(true)
        .direct_unpack(false)
        .default_pp(PostProcessLevel::Download)
        .server(&srv, 24)
        .configure(|cfg| {
            cfg.storage_io_profile = StorageIoProfile::Hdd; // max_active_files = 6
            cfg.max_open_file_handles = 16;
            cfg.article_cache_limit_bytes = 512 * 1024; // 512 KiB flush batch
        })
        .build();

    let nzo_id = engine
        .add_nzb("nb_fin.nzb", &xml, AddJobOptions::default())
        .await;
    let work_dir = engine.job(&nzo_id).work_dir;

    // Only File 1's disk writes sleep 600ms!
    let delay_f1 =
        register_path_write_delay(work_dir.join("file_01.bin"), Duration::from_millis(600));

    let eng_bg = Arc::<NzbEngine>::clone(&engine);
    let dl_task = tokio::spawn(async move { eng_bg.download_next_job().await });

    // Wait until File 0 seg 2 and File 1 seg 4 hit their gates (meaning File 0 seg 1 is in RAM
    // and File 1 segs 1..3 triggered File 1's 600ms WriteBatch!).
    tokio::time::timeout(Duration::from_secs(5), srv.wait_for_hit(&mids[0][1]))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), srv.wait_for_hit(&mids[1][3]))
        .await
        .unwrap();
    assert_eq!(
        srv.request_count_for(&mids[6][0]),
        0,
        "file_06 must still be unadmitted while files 0..5 occupy all 6 HDD active slots"
    );

    // Wait until File 1's 600ms write has finished so File 0's FlushBarrier won't sit behind it,
    // THEN arm a fresh 600ms write delay on File 2's batch? Even simpler: drop `delay_f1`, arm
    // 600ms write delay on `file_06.bin`? Wait: we want `DiskWriter` busy right AFTER File 0's
    // FlushBarrier completes! Once `delay_f1` finishes (or we release `mids[0][1]` right after
    // `delay_f1` finishes), File 0 immediately hits `ReadyToFinalize`, enters `pending_finalizations`
    // with `need_disk_crc32 = true`, and admits `file_06.bin`!
    // Even stronger: release `mids[0][1]` RIGHT NOW while `DiskWriter` is inside File 1's 600ms
    // write, and verify File 0's `FlushBarrier` + non-blocking `FinalizeFile(need_disk_crc32=true)`
    // admits `file_06.bin` and completes `file_06.bin` while files 1..5 are still gated!
    srv.release_mid(&mids[0][1]);
    srv.release_mid(&mids[0][2]);
    srv.release_mid(&mids[0][3]);
    tokio::time::timeout(Duration::from_secs(3), srv.wait_for_hit(&mids[6][0]))
        .await
        .expect("file_06 must be admitted once file_00 moves out of active_files");
    tokio::time::timeout(Duration::from_secs(3), srv.wait_for_hit(&mids[6][1]))
        .await
        .expect("file_06 seg 2 must download while files 1..5 remain open");

    drop(delay_f1);
    srv.release_all();
    dl_task.await.unwrap().unwrap();

    // Verify `has_unverified_part_crc` was persisted via `DownloadDbWriter` and fallback disk CRC32 passed!
    let crc_flags = engine.store.get_job_file_crc_flags(&nzo_id).unwrap();
    assert_eq!(crc_flags.get(&0).copied(), Some((true, false)));

    engine.run_until_idle().await.unwrap();
    let hist = engine.assert_history_completed(&nzo_id);
    let out_dir = Path::new(&hist.storage);
    for (fname, expected) in &specs {
        assert_eq!(
            &std::fs::read(out_dir.join(fname)).unwrap(),
            expected,
            "byte mismatch on {fname}"
        );
    }
}

#[tokio::test]
async fn non_blocking_finalize_preserves_obfuscated_par2_detection_direct_unpack_and_bad_disk_crc()
{
    // Part A: Encrypted 3-volume RAR4 set + `.par2` index + obfuscated extensionless PAR2 recovery
    // file (`obf_recovery_blob` with `PAR2\0PKT` payload) -> DirectUnpack extracts cleanly while
    // data volumes use non-blocking fast finalize and obfuscated PAR2 is still detected!
    {
        let tmp = tempfile::tempdir().unwrap();
        let inner_payload = deterministic_payload(303, 384 * 1024);
        let vol_names: Vec<String> = (1..=3).map(|i| format!("show.part{i}.rar")).collect();
        let vol_paths = create_rar4_volumes_real(
            &[("episode.mkv", &inner_payload)],
            tmp.path(),
            &vol_names,
            true,
            Some("nb-du-pw"),
        )
        .unwrap();
        let par2_paths = create_par2_set(&vol_paths, tmp.path(), "show", 4096, &[(0, 8)]).unwrap();

        let mut blobs: Vec<(String, Vec<u8>)> = vol_names
            .iter()
            .zip(vol_paths.iter())
            .map(|(n, p)| (n.clone(), std::fs::read(p).unwrap()))
            .collect();
        blobs.push(("show.par2".into(), std::fs::read(&par2_paths[0]).unwrap()));
        // Disguise the PAR2 recovery volume under an obfuscated extensionless name so it isn't
        // held back as `.vol0+8.par2` and must be detected as PAR2 during download finalization!
        blobs.push((
            "a9f3c2b1e0d4".into(),
            std::fs::read(&par2_paths[1]).unwrap(),
        ));

        let refs: Vec<(&str, &[u8], usize)> = blobs
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice(), 32 * 1024))
            .collect();
        let (xml, bodies, _) = build_yenc_nzb("nb_du_par2", &refs);
        let srv = MockNntpTestServer::spawn(bodies).await;

        let engine = TestEngine::builder()
            .direct_write(true)
            .direct_unpack(true)
            .server(&srv, 8)
            .build();
        let nzo_id = engine
            .add_and_run_idle(
                "show{{nb-du-pw}}.nzb",
                &xml,
                AddJobOptions {
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await;

        let hist = engine.assert_history_completed(&nzo_id);
        let extracted = read_published_single_file(&hist.storage, "mkv");
        assert_eq!(extracted, inner_payload);
        let perf = hist.perf_telemetry.expect("perf telemetry");
        assert!(
            perf.direct_unpack_ms >= 1 && perf.direct_unpack_queued_peak_vols >= 1,
            "DirectUnpack must extract the RAR4 set during download: {perf:?}"
        );
        assert_eq!(perf.par2_reread_bytes, 0);
    }

    // Part B: Non-blocking fast finalize with fallback `need_disk_crc32 = true` and a BAD whole-file
    // `crc32=` trailer MUST still catch the corruption and fail the unprotected download!
    {
        let payload = deterministic_payload(404, 128 * 1024);
        let (xml, mut bodies, mids) = NzbFixtureBuilder::new("bad_disk_crc")
            .add_file(
                NzbFileSpec::new("corrupt_whole.bin", &payload, 64 * 1024)
                    .last_part_file_crc(Some(0xDEAD_BEEF)),
            )
            .build()
            .into_parts();
        let s1 = bodies.remove(&mids[0][0]).unwrap();
        bodies.insert(mids[0][0].clone(), strip_part_crc_from_yenc(&s1));

        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::builder()
            .direct_write(true)
            .direct_unpack(false)
            .default_pp(PostProcessLevel::Download)
            .server(&srv, 4)
            .build();
        let nzo_id = engine
            .add_and_run_idle("bad_disk_crc.nzb", &xml, AddJobOptions::default())
            .await;
        let failed = engine.assert_history_failed(&nzo_id);
        assert!(
            failed.fail_message.contains("CRC32") || failed.fail_message.contains("Not on your"),
            "expected failure on whole-file disk CRC32 mismatch, got: {}",
            failed.fail_message
        );
    }
}

#[tokio::test]
async fn handle_permit_exhaustion_with_async_finalization_and_fallback_crc_never_deadlocks() {
    let seg_size = 64 * 1024;
    let specs: Vec<(String, Vec<u8>)> = (0..8)
        .map(|idx| {
            (
                format!("hperm_{idx:02}.bin"),
                deterministic_payload((2100 + idx) as u64, 2 * seg_size),
            )
        })
        .collect();
    let refs: Vec<(&str, &[u8], usize)> = specs
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice(), seg_size))
        .collect();

    // Scenario 1: 3 iterations of `max_open_file_handles = 4`, 8 files (2 x 64 KiB segments),
    // 4 NNTP connections, `direct_write = true`, and 25 ms per-batch write delay on `work_dir`.
    for iter in 0..3 {
        let (xml, bodies, _) = build_yenc_nzb(&format!("hperm_std_{iter}"), &refs);
        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::builder()
            .direct_write(true)
            .direct_unpack(false)
            .default_pp(PostProcessLevel::Download)
            .server(&srv, 4)
            .configure(|cfg| {
                cfg.max_open_file_handles = 4;
            })
            .build();
        assert_eq!(engine.open_handles_sem.available_permits(), 4);

        let nzo_id = engine
            .add_nzb(
                &format!("hperm_std_{iter}.nzb"),
                &xml,
                AddJobOptions::default(),
            )
            .await;
        let work_dir = engine.job(&nzo_id).work_dir;
        let _delay_guard = register_path_write_delay(work_dir, Duration::from_millis(25));

        tokio::time::timeout(Duration::from_secs(5), engine.run_until_idle())
            .await
            .unwrap_or_else(|_| panic!("iteration {iter} deadlocked on open_handles_sem"))
            .unwrap();

        assert_eq!(
            srv.body_calls(),
            16,
            "iteration {iter} must serve all 16 BODY calls"
        );
        assert_eq!(
            engine.open_handles_sem.available_permits(),
            4,
            "iteration {iter} leaked open_handles_sem permits"
        );
        let hist = engine.assert_history_completed(&nzo_id);
        let out_dir = Path::new(&hist.storage);
        for (fname, expected) in &specs {
            assert_eq!(&std::fs::read(out_dir.join(fname)).unwrap(), expected);
        }
    }

    // Scenario 2: `max_open_file_handles = 4` + 8 files with fallback whole-file disk CRC32
    // (`need_disk_crc32 = true` via stripped `pcrc32=`) + 25 ms write delay on `work_dir`.
    {
        let (xml, mut bodies, mids) = build_yenc_nzb("hperm_disk_crc", &refs);
        for file_mids in &mids {
            let first_raw = bodies.remove(&file_mids[0]).unwrap();
            bodies.insert(file_mids[0].clone(), strip_part_crc_from_yenc(&first_raw));
        }
        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::builder()
            .direct_write(true)
            .direct_unpack(false)
            .default_pp(PostProcessLevel::Download)
            .server(&srv, 4)
            .configure(|cfg| {
                cfg.max_open_file_handles = 4;
            })
            .build();

        let nzo_id = engine
            .add_nzb("hperm_disk_crc.nzb", &xml, AddJobOptions::default())
            .await;
        let work_dir = engine.job(&nzo_id).work_dir;
        let _delay_guard = register_path_write_delay(work_dir, Duration::from_millis(25));

        tokio::time::timeout(Duration::from_secs(5), engine.run_until_idle())
            .await
            .expect("fallback disk CRC32 with 4 handles deadlocked")
            .unwrap();

        assert_eq!(srv.body_calls(), 16);
        assert_eq!(engine.open_handles_sem.available_permits(), 4);
        let crc_flags = engine.store.get_job_file_crc_flags(&nzo_id).unwrap();
        for fidx in 0..8 {
            assert_eq!(crc_flags.get(&fidx).copied(), Some((true, false)));
        }
        let hist = engine.assert_history_completed(&nzo_id);
        let out_dir = Path::new(&hist.storage);
        for (fname, expected) in &specs {
            assert_eq!(&std::fs::read(out_dir.join(fname)).unwrap(), expected);
        }
    }

    // Scenario 5: Two concurrent download jobs sharing a 4-permit `open_handles_sem` under slow
    // disk writes must never hit a TOCTOU permit-acquisition deadlock.
    {
        let (xml_a, mut bodies, _) = build_yenc_nzb("hperm_multi_a", &refs[..6]);
        let (xml_b, bodies_b, _) = build_yenc_nzb("hperm_multi_b", &refs[..6]);
        bodies.extend(bodies_b);
        let srv = MockNntpTestServer::spawn(bodies).await;
        let builder = TestEngine::builder()
            .direct_write(true)
            .direct_unpack(false)
            .default_pp(PostProcessLevel::Download)
            .server(&srv, 8)
            .configure(|cfg| {
                cfg.max_open_file_handles = 4;
            });
        let _delay_guard = register_path_write_delay(
            builder.config_ref().download_dir.clone(),
            Duration::from_millis(15),
        );
        let engine = builder.build();

        let nzo_a = engine
            .add_nzb("multi_a.nzb", &xml_a, AddJobOptions::default())
            .await;
        let nzo_b = engine
            .add_nzb("multi_b.nzb", &xml_b, AddJobOptions::default())
            .await;
        let mut job_a = engine.job(&nzo_a);
        let mut job_b = engine.job(&nzo_b);

        let (res_a, res_b) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                engine.download_job_files(&mut job_a),
                engine.download_job_files(&mut job_b),
            )
        })
        .await
        .expect("concurrent multi-job permit contention deadlocked");
        assert!(matches!(
            res_a.unwrap(),
            crate::engine::checkpoint::DownloadPhaseOutcome::ReadyForPostProc { .. }
        ));
        assert!(matches!(
            res_b.unwrap(),
            crate::engine::checkpoint::DownloadPhaseOutcome::ReadyForPostProc { .. }
        ));
        assert_eq!(engine.open_handles_sem.available_permits(), 4);
    }
}

#[tokio::test]
async fn pause_and_cancel_stay_responsive_when_all_handle_permits_are_held_during_finalization() {
    let seg_size = 64 * 1024;
    let specs: Vec<(String, Vec<u8>)> = (0..8)
        .map(|idx| {
            (
                format!("pc_perm_{idx:02}.bin"),
                deterministic_payload((2200 + idx) as u64, 2 * seg_size),
            )
        })
        .collect();
    let refs: Vec<(&str, &[u8], usize)> = specs
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice(), seg_size))
        .collect();

    // Scenario 3: Pause while all 4 `max_open_file_handles` permits are occupied across slow disk
    // writes + `pending_finalizations` (with `need_disk_crc32 = true`).
    {
        let (xml, mut bodies, mids) = build_yenc_nzb("hperm_pause", &refs);
        for file_mids in &mids {
            let first_raw = bodies.remove(&file_mids[0]).unwrap();
            bodies.insert(file_mids[0].clone(), strip_part_crc_from_yenc(&first_raw));
        }
        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::builder()
            .direct_write(true)
            .direct_unpack(false)
            .default_pp(PostProcessLevel::Download)
            .server(&srv, 4)
            .configure(|cfg| {
                cfg.max_open_file_handles = 4;
            })
            .build();

        let nzo_id = engine
            .add_nzb("hperm_pause.nzb", &xml, AddJobOptions::default())
            .await;
        let work_dir = engine.job(&nzo_id).work_dir;
        let delay_guard = register_path_write_delay(work_dir, Duration::from_millis(60));

        let eng_bg = Arc::<NzbEngine>::clone(&engine);
        let dl_task = tokio::spawn(async move { eng_bg.download_next_job().await });

        tokio::time::timeout(Duration::from_secs(3), srv.wait_for_body_calls_at_least(8))
            .await
            .expect("first 4 files did not dispatch");
        tokio::time::sleep(Duration::from_millis(75)).await;

        assert!(engine.pause_job(&nzo_id).unwrap());
        tokio::time::timeout(Duration::from_secs(3), dl_task)
            .await
            .expect("pause deadlocked while handle permits were exhausted")
            .unwrap()
            .unwrap();

        assert_eq!(engine.job(&nzo_id).status, JobStatus::Paused);
        assert_eq!(engine.open_handles_sem.available_permits(), 4);

        drop(delay_guard);
        engine.resume_job_async(&nzo_id).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), engine.run_until_idle())
            .await
            .expect("resume after pause deadlocked")
            .unwrap();
        assert_eq!(engine.open_handles_sem.available_permits(), 4);
        let hist = engine.assert_history_completed(&nzo_id);
        let out_dir = Path::new(&hist.storage);
        for (fname, expected) in &specs {
            assert_eq!(&std::fs::read(out_dir.join(fname)).unwrap(), expected);
        }
    }

    // Scenario 4: Cancel while all 4 `max_open_file_handles` permits are occupied under slow disk
    // finalization, plus interruptible pause/cancel when 0 permits are available externally.
    {
        let (xml, mut bodies, mids) = build_yenc_nzb("hperm_cancel", &refs);
        for file_mids in &mids {
            let first_raw = bodies.remove(&file_mids[0]).unwrap();
            bodies.insert(file_mids[0].clone(), strip_part_crc_from_yenc(&first_raw));
        }
        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::builder()
            .direct_write(true)
            .direct_unpack(false)
            .default_pp(PostProcessLevel::Download)
            .server(&srv, 4)
            .configure(|cfg| {
                cfg.max_open_file_handles = 4;
            })
            .build();

        let nzo_id = engine
            .add_nzb("hperm_cancel.nzb", &xml, AddJobOptions::default())
            .await;
        let work_dir = engine.job(&nzo_id).work_dir;
        let _delay_guard = register_path_write_delay(work_dir, Duration::from_millis(120));

        let eng_bg = Arc::<NzbEngine>::clone(&engine);
        let dl_task = tokio::spawn(async move { eng_bg.download_next_job().await });

        tokio::time::timeout(Duration::from_secs(3), srv.wait_for_body_calls_at_least(8))
            .await
            .expect("first 4 files did not dispatch");
        tokio::time::sleep(Duration::from_millis(130)).await;

        assert!(engine.delete_job(&nzo_id, true).unwrap());
        tokio::time::timeout(Duration::from_secs(3), dl_task)
            .await
            .expect("cancel deadlocked while handle permits were exhausted")
            .unwrap()
            .unwrap();
        assert_eq!(engine.open_handles_sem.available_permits(), 4);

        // Also verify instant pause & cancel wakeup when all 4 permits are held externally
        // (`active_files.is_empty() && pending_finalizations.is_empty()`).
        let held = engine
            .open_handles_sem
            .clone()
            .acquire_many_owned(4)
            .await
            .unwrap();
        let nzo_wait = engine
            .add_nzb("hperm_wait.nzb", &xml, AddJobOptions::default())
            .await;
        let eng_bg2 = Arc::<NzbEngine>::clone(&engine);
        let wait_task = tokio::spawn(async move { eng_bg2.download_next_job().await });
        tokio::time::sleep(Duration::from_millis(30)).await;

        assert!(engine.pause_job(&nzo_wait).unwrap());
        tokio::time::timeout(Duration::from_secs(1), wait_task)
            .await
            .expect("pause during zero-permit wait must wake promptly")
            .unwrap()
            .unwrap();
        assert_eq!(engine.job(&nzo_wait).status, JobStatus::Paused);

        engine.resume_job_async(&nzo_wait).await.unwrap();
        let eng_bg3 = Arc::<NzbEngine>::clone(&engine);
        let wait_task2 = tokio::spawn(async move { eng_bg3.download_next_job().await });
        tokio::time::sleep(Duration::from_millis(30)).await;

        assert!(engine.delete_job(&nzo_wait, true).unwrap());
        tokio::time::timeout(Duration::from_secs(1), wait_task2)
            .await
            .expect("cancel during zero-permit wait must wake promptly")
            .unwrap()
            .unwrap();

        drop(held);
        assert_eq!(engine.open_handles_sem.available_permits(), 4);
    }
}

#[tokio::test]
async fn configured_max_inflight_articles_strictly_caps_concurrent_nntp_requests() {
    let run_capped_case = |tag: &'static str,
                           max_inflight: usize,
                           connections: usize,
                           articles_per_req: usize,
                           adaptive: bool,
                           total_segs: usize| async move {
        let seg_size = 16 * 1024;
        let segs_per_file = 4usize;
        let num_files = total_segs / segs_per_file;
        let specs: Vec<(String, Vec<u8>)> = (0..num_files)
            .map(|idx| {
                (
                    format!("{tag}_{idx:02}.bin"),
                    deterministic_payload((3100 + idx) as u64, segs_per_file * seg_size),
                )
            })
            .collect();
        let refs: Vec<(&str, &[u8], usize)> = specs
            .iter()
            .map(|(n, d)| (n.as_str(), d.as_slice(), seg_size))
            .collect();
        let (xml, bodies, _) = build_yenc_nzb(tag, &refs);

        let srv = MockNntpTestServer::builder(bodies)
            .delay(Duration::from_millis(15))
            .spawn()
            .await;

        let engine = TestEngine::builder()
            .direct_write(true)
            .direct_unpack(false)
            .default_pp(PostProcessLevel::Download)
            .server(&srv, connections)
            .configure(|cfg| {
                cfg.max_inflight_articles = max_inflight;
                cfg.articles_per_request = articles_per_req;
                cfg.servers[0].articles_per_request = Some(articles_per_req);
                cfg.servers[0].adaptive_pipeline = adaptive;
            })
            .build();

        let nzo_id = engine
            .add_and_run_idle(&format!("{tag}.nzb"), &xml, AddJobOptions::default())
            .await;
        let hist = engine.assert_history_completed(&nzo_id);
        let out_dir = Path::new(&hist.storage);
        for (fname, expected) in &specs {
            assert_eq!(&std::fs::read(out_dir.join(fname)).unwrap(), expected);
        }

        assert_eq!(srv.body_calls(), total_segs);
        let peak = srv.peak_concurrent_bodies();
        assert!(
            peak >= 1 && peak <= max_inflight,
            "{tag}: expected peak_concurrent_bodies in 1..={max_inflight}, got {peak}"
        );
    };

    // Case 1: `max_inflight_articles = 2`, 2 connections, `articles_per_request = 4`,
    // `adaptive_pipeline = false`, 16 segments -> strictly `<= 2` concurrent BODY requests!
    run_capped_case("cap2_fixed4", 2, 2, 4, false, 16).await;

    // Case 2: `max_inflight_articles = 6`, 8 connections, `adaptive_pipeline = true`,
    // 32 segments -> strictly `<= 6` concurrent BODY requests!
    run_capped_case("cap6_adapt8", 6, 8, 4, true, 32).await;
}

#[tokio::test]
async fn slow_disk_high_concurrency_bounds_total_resident_decoded_payload_including_rx() {
    // Exact review probe: 100 MiB = 4 files x 25 x 1 MiB segments, adaptive pipeline,
    // `max_inflight_articles = 256`, `article_cache_limit_bytes = 4 MiB` (`inflight_byte_budget = 32 MiB`),
    // `220 ms` per-batch disk write delay, tested at both 16 connections and 54 connections.
    let files_data: Vec<(String, Vec<u8>, String)> = (0..4)
        .map(|i| {
            let fname = format!("probe_rx_{i:02}.bin");
            let payload = deterministic_payload((4100 + i) as u64, 25 * 1024 * 1024);
            let sha = sha256_hex(&payload);
            (fname, payload, sha)
        })
        .collect();
    let refs: Vec<(&str, &[u8], usize)> = files_data
        .iter()
        .map(|(n, d, _)| (n.as_str(), d.as_slice(), 1024 * 1024))
        .collect();
    let (xml, bodies, _) = build_yenc_nzb("probe_rx_budget", &refs);

    for connections in [16usize, 54usize] {
        let srv = MockNntpTestServer::spawn(bodies.clone()).await;
        let builder = TestEngine::builder()
            .direct_write(true)
            .direct_unpack(false)
            .default_pp(PostProcessLevel::Download)
            .server(&srv, connections)
            .configure(|cfg| {
                cfg.storage_io_profile = StorageIoProfile::Ssd;
                cfg.articles_per_request = 6;
                cfg.max_inflight_articles = 256;
                cfg.article_cache_limit_bytes = 4 * 1024 * 1024; // 32 MiB inflight_byte_budget
                cfg.servers[0].articles_per_request = Some(6);
                cfg.servers[0].adaptive_pipeline = true;
                cfg.servers[0].max_pipeline_depth = 0;
            });
        let _delay_guard = register_path_write_delay(
            builder.config_ref().download_dir.clone(),
            Duration::from_millis(220),
        );
        let engine = builder.build();
        let nzo_id = engine
            .add_and_run_idle(
                &format!("probe_rx_{connections}.nzb"),
                &xml,
                AddJobOptions::default(),
            )
            .await;

        let hist = engine.assert_history_completed(&nzo_id);
        let out_dir = Path::new(&hist.storage);
        for (fname, _, expected_sha) in &files_data {
            let disk_bytes = std::fs::read(out_dir.join(fname)).unwrap();
            assert_eq!(&sha256_hex(&disk_bytes), expected_sha);
        }

        let snap = take_job_disk_io_test_snapshot(&nzo_id).expect("disk I/O snapshot");
        assert!(
            snap.peak_decode_budget_bytes >= 24 * 1024 * 1024,
            "connections={connections}: expected slow disk probe to saturate budget (>= 24 MiB), got {}",
            snap.peak_decode_budget_bytes
        );
        assert!(
            snap.peak_decode_budget_bytes <= 33 * 1024 * 1024,
            "connections={connections}: total resident decoded payload across workers + rx + assemblers + DiskWriter must stay bounded by 32 MiB budget (<= 33 MiB), got {}",
            snap.peak_decode_budget_bytes
        );
        assert_eq!(
            snap.decode_budget.used_bytes(),
            0,
            "connections={connections}: DecodeMemoryBudget must return to 0 used bytes at completion"
        );
    }
}

#[tokio::test]
async fn non_inline_decode_mixed_segments_and_indirect_out_of_order_spill_without_deadlock() {
    // 48 MiB single file split into 48 mixed-size segments cycling [512 KiB, 1024 KiB, 1536 KiB],
    // with `articles_per_request = 1` (`decode_yenc = false`, exercising `spawn_blocking` permit
    // adjustment), intentionally under-declared and over-declared NZB `<segment bytes="...">` hints,
    // `direct_write = false`, and `32 MiB` budget (`article_cache_limit_bytes = 32 MiB`).
    // Gating segment #1 (offset 0) forces segments 2..=48 (47.5 MiB) to arrive out-of-order past
    // the leading gap, requiring `spill_assemblers_under_memory_pressure` to spill `FileAssembler`
    // into `DiskWriter` so segment #48 can be served without deadlocking on `DecodeMemoryBudget`.
    let fname = "indirect_ooo_48m.bin";
    let payload = deterministic_payload(4201, 48 * 1024 * 1024);
    let expected_sha = sha256_hex(&payload);
    let full_crc = crc32fast::hash(&payload);
    let chunk_cycle = [512 * 1024usize, 1024 * 1024, 1536 * 1024];

    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut mids: Vec<String> = Vec::new();
    let mut segs_xml = String::new();
    let mut cursor = 0usize;
    let total_segs = 48usize;
    for sidx in 0..total_segs {
        let seg_len = chunk_cycle[sidx % chunk_cycle.len()];
        let seg_num = (sidx + 1) as u32;
        let begin = (cursor + 1) as u64;
        let end = (cursor + seg_len) as u64;
        let chunk = &payload[cursor..cursor + seg_len];
        cursor += seg_len;
        let last_crc = (sidx + 1 == total_segs).then_some(full_crc);
        let mid = format!("ooo_mix_s{seg_num}@engine.test");
        let bracketed = format!("<{mid}>");
        let yenc = encode_yenc(
            chunk,
            fname,
            128,
            Some((
                seg_num,
                total_segs as u32,
                begin,
                end,
                payload.len() as u64,
                last_crc,
            )),
        );
        // Alternate underestimated (-25%) and overestimated (+20%) NZB byte hints to exercise both
        // grow and shrink branches of `DecodeMemoryPermit::adjust_to`.
        let declared_hint = if sidx % 2 == 0 {
            (yenc.len() * 3) / 4
        } else {
            (yenc.len() * 6) / 5
        };
        bodies.insert(bracketed.clone(), yenc);
        mids.push(bracketed);
        segs_xml.push_str(&format!(
            "      <segment bytes=\"{declared_hint}\" number=\"{seg_num}\">{mid}</segment>\n"
        ));
    }
    assert_eq!(cursor, payload.len());
    let nzb_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
           <file poster=\"t@test\" date=\"1700000000\" subject=\"&quot;{fname}&quot; yEnc (1/{total_segs})\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments>\n{segs_xml}    </segments>\n\
           </file>\n\
         </nzb>"
    );

    // Gate `seg_1` at offset 0 so all 47.5 MiB of `seg_2..=seg_48` arrive out-of-order first!
    let srv = MockNntpTestServer::builder(bodies)
        .gate_mids([mids[0].clone()])
        .spawn()
        .await;

    let engine = TestEngine::builder()
        .direct_write(false)
        .direct_unpack(false)
        .default_pp(PostProcessLevel::Download)
        .server(&srv, 8)
        .configure(|cfg| {
            cfg.storage_io_profile = StorageIoProfile::Ssd;
            cfg.articles_per_request = 1; // `effective_depth == 1` -> `decode_yenc = false`
            cfg.max_inflight_articles = 64;
            cfg.article_cache_limit_bytes = 32 * 1024 * 1024; // 32 MiB budget & cache limit
            cfg.servers[0].articles_per_request = Some(1);
            cfg.servers[0].adaptive_pipeline = false;
        })
        .build();

    let nzo_id = engine
        .add_nzb("indirect_ooo_48m.nzb", &nzb_xml, AddJobOptions::default())
        .await;
    let eng_bg = Arc::<NzbEngine>::clone(&engine);
    let run_task = tokio::spawn(async move { eng_bg.run_until_idle().await });

    // Segment #48 (at the end of the 48 MiB file) can ONLY be served under a 32 MiB budget while
    // segment #1 is still gated if `spill_assemblers_under_memory_pressure` spilled `FileAssembler`!
    tokio::time::timeout(
        Duration::from_secs(10),
        srv.wait_until_served(&mids[total_segs - 1], 1),
    )
    .await
    .expect(
        "out-of-order indirect download deadlocked before serving segment #48 under 32 MiB budget",
    );

    srv.release_all();
    tokio::time::timeout(Duration::from_secs(10), run_task)
        .await
        .expect("completion timed out after releasing segment #1")
        .unwrap()
        .unwrap();

    let hist = engine.assert_history_completed(&nzo_id);
    let storage_path = Path::new(&hist.storage);
    let file_path = if storage_path.is_file() {
        storage_path.to_path_buf()
    } else {
        storage_path.join(fname)
    };
    let out_bytes = std::fs::read(&file_path).unwrap();
    assert_eq!(sha256_hex(&out_bytes), expected_sha);

    let snap = take_job_disk_io_test_snapshot(&nzo_id).expect("disk I/O snapshot");
    assert!(
        snap.peak_decode_budget_bytes <= 34 * 1024 * 1024,
        "mixed-segment non-inline decode with pressure spill must keep peak_decode_budget_bytes <= 34 MiB, got {}",
        snap.peak_decode_budget_bytes
    );
    assert_eq!(snap.decode_budget.used_bytes(), 0);
}

#[tokio::test]
async fn decode_budget_returns_all_permits_on_pause_cancel_and_disk_full_while_throttled() {
    let files_data: Vec<(String, Vec<u8>, String)> = (0..4)
        .map(|i| {
            let fname = format!("abort_budget_{i:02}.bin");
            let payload = deterministic_payload((4300 + i) as u64, 16 * 1024 * 1024);
            let sha = sha256_hex(&payload);
            (fname, payload, sha)
        })
        .collect();
    let refs: Vec<(&str, &[u8], usize)> = files_data
        .iter()
        .map(|(n, d, _)| (n.as_str(), d.as_slice(), 1024 * 1024))
        .collect();
    let (xml, bodies, _) = build_yenc_nzb("abort_budget", &refs);

    let build_throttled_engine = |srv: &MockNntpTestServer| {
        TestEngine::builder()
            .direct_write(true)
            .direct_unpack(false)
            .default_pp(PostProcessLevel::Download)
            .server(srv, 16)
            .configure(|cfg| {
                cfg.storage_io_profile = StorageIoProfile::Ssd;
                cfg.articles_per_request = 6;
                cfg.max_inflight_articles = 256;
                cfg.article_cache_limit_bytes = 4 * 1024 * 1024; // 32 MiB budget
                cfg.servers[0].articles_per_request = Some(6);
                cfg.servers[0].adaptive_pipeline = true;
            })
            .build()
    };

    // 1. Pause while NNTP workers are actively throttled on `DecodeMemoryBudget` under 250ms disk delay.
    {
        let srv = MockNntpTestServer::spawn(bodies.clone()).await;
        let engine = build_throttled_engine(&srv);
        engine.set_pause_drain_grace(Some(Duration::from_millis(120)));
        let nzo_id = engine
            .add_nzb("pause_throttled.nzb", &xml, AddJobOptions::default())
            .await;
        let delay_guard =
            register_path_write_delay(engine.job(&nzo_id).work_dir, Duration::from_millis(250));

        let eng_bg = Arc::<NzbEngine>::clone(&engine);
        let dl_task = tokio::spawn(async move { eng_bg.download_next_job().await });

        tokio::time::timeout(Duration::from_secs(5), srv.wait_for_body_calls_at_least(48))
            .await
            .expect("expected >= 48 BODY requests before pause");
        tokio::time::sleep(Duration::from_millis(60)).await;

        assert!(engine.pause_job(&nzo_id).unwrap());
        tokio::time::timeout(Duration::from_secs(6), dl_task)
            .await
            .expect("pause hung while NNTP workers were throttled on DecodeMemoryBudget")
            .unwrap()
            .unwrap();

        assert_eq!(engine.job(&nzo_id).status, JobStatus::Paused);
        let pause_snap = take_job_disk_io_test_snapshot(&nzo_id).expect("pause disk I/O snapshot");
        assert!(pause_snap.peak_decode_budget_bytes <= 33 * 1024 * 1024);
        assert_eq!(
            pause_snap.decode_budget.used_bytes(),
            0,
            "pause must leave 0 leaked bytes in DecodeMemoryBudget"
        );

        drop(delay_guard);
        engine.set_pause_drain_grace(None);
        engine.resume_job_async(&nzo_id).await.unwrap();
        engine.run_until_idle().await.unwrap();
        let hist = engine.assert_history_completed(&nzo_id);
        let out_dir = Path::new(&hist.storage);
        for (fname, _, expected_sha) in &files_data {
            assert_eq!(
                &sha256_hex(&std::fs::read(out_dir.join(fname)).unwrap()),
                expected_sha
            );
        }
        let resume_snap =
            take_job_disk_io_test_snapshot(&nzo_id).expect("resume disk I/O snapshot");
        assert_eq!(resume_snap.decode_budget.used_bytes(), 0);
    }

    // 2. Cancel while NNTP workers are actively throttled on `DecodeMemoryBudget` under 250ms disk delay.
    {
        let srv = MockNntpTestServer::spawn(bodies.clone()).await;
        let engine = build_throttled_engine(&srv);
        let nzo_id = engine
            .add_nzb("cancel_throttled.nzb", &xml, AddJobOptions::default())
            .await;
        let _delay_guard =
            register_path_write_delay(engine.job(&nzo_id).work_dir, Duration::from_millis(250));

        let eng_bg = Arc::<NzbEngine>::clone(&engine);
        let dl_task = tokio::spawn(async move { eng_bg.download_next_job().await });

        tokio::time::timeout(Duration::from_secs(5), srv.wait_for_body_calls_at_least(48))
            .await
            .expect("expected >= 48 BODY requests before cancel");
        tokio::time::sleep(Duration::from_millis(60)).await;

        assert!(engine.delete_job(&nzo_id, true).unwrap());
        tokio::time::timeout(Duration::from_secs(4), dl_task)
            .await
            .expect("cancel hung while NNTP workers were throttled on DecodeMemoryBudget")
            .unwrap()
            .unwrap();

        let cancel_snap =
            take_job_disk_io_test_snapshot(&nzo_id).expect("cancel disk I/O snapshot");
        assert!(cancel_snap.peak_decode_budget_bytes <= 33 * 1024 * 1024);
        assert_eq!(
            cancel_snap.decode_budget.used_bytes(),
            0,
            "cancel must leave 0 leaked bytes in DecodeMemoryBudget"
        );
        assert_eq!(
            engine
                .limiter
                .metrics
                .current_cache_bytes
                .load(Ordering::SeqCst),
            0
        );
    }

    // 3. `StorageFault::DiskFullTemp` while NNTP workers are throttled on `DecodeMemoryBudget` under 250ms disk delay.
    {
        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = build_throttled_engine(&srv);
        let nzo_id = engine
            .add_nzb("diskfull_throttled.nzb", &xml, AddJobOptions::default())
            .await;
        let _delay_guard =
            register_path_write_delay(engine.job(&nzo_id).work_dir, Duration::from_millis(250));

        let eng_bg = Arc::<NzbEngine>::clone(&engine);
        let dl_task = tokio::spawn(async move { eng_bg.download_next_job().await });

        tokio::time::timeout(Duration::from_secs(5), srv.wait_for_body_calls_at_least(48))
            .await
            .expect("expected >= 48 BODY requests before disk full");
        tokio::time::sleep(Duration::from_millis(60)).await;

        engine.faults.disk_full_temp.store(true, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(4), dl_task)
            .await
            .expect("DiskFullTemp hung while NNTP workers were throttled on DecodeMemoryBudget")
            .unwrap()
            .unwrap();

        let paused_job = engine.job(&nzo_id);
        assert_eq!(paused_job.status, JobStatus::Paused);
        assert!(paused_job
            .fail_message
            .to_ascii_lowercase()
            .contains("disk full"));
        let df_snap = take_job_disk_io_test_snapshot(&nzo_id).expect("disk-full disk I/O snapshot");
        assert!(df_snap.peak_decode_budget_bytes <= 33 * 1024 * 1024);
        assert_eq!(
            df_snap.decode_budget.used_bytes(),
            0,
            "DiskFullTemp abort must leave 0 leaked bytes in DecodeMemoryBudget"
        );
        assert_eq!(
            engine
                .limiter
                .metrics
                .current_cache_bytes
                .load(Ordering::SeqCst),
            0
        );
    }
}

#[tokio::test]
async fn large_segments_missing_size_hints_and_noninline_strictly_respect_decode_budget() {
    const BUDGET_BYTES: usize = 32 * 1024 * 1024;

    let build_custom_nzb = |tag: &str,
                            fname: &str,
                            data: &[u8],
                            seg_sizes: &[usize],
                            zero_declared: bool|
     -> (String, HashMap<String, Vec<u8>>, Vec<String>) {
        let total_segs = seg_sizes.len();
        let full_crc = crc32fast::hash(data);
        let mut bodies = HashMap::with_capacity(total_segs);
        let mut mids = Vec::with_capacity(total_segs);
        let mut segs_xml = String::new();
        let mut cursor = 0usize;
        for (sidx, &seg_len) in seg_sizes.iter().enumerate() {
            let seg_num = (sidx + 1) as u32;
            let begin = (cursor + 1) as u64;
            let end = (cursor + seg_len) as u64;
            let chunk = &data[cursor..cursor + seg_len];
            cursor += seg_len;
            let last_crc = (sidx + 1 == total_segs).then_some(full_crc);
            let mid = format!("{tag}_s{seg_num}@engine.test");
            let bracketed = format!("<{mid}>");
            let yenc = encode_yenc(
                chunk,
                fname,
                128,
                Some((
                    seg_num,
                    total_segs as u32,
                    begin,
                    end,
                    data.len() as u64,
                    last_crc,
                )),
            );
            let declared_attr = if zero_declared { 0 } else { seg_len };
            bodies.insert(bracketed.clone(), yenc);
            mids.push(bracketed);
            segs_xml.push_str(&format!(
                "      <segment bytes=\"{declared_attr}\" number=\"{seg_num}\">{mid}</segment>\n"
            ));
        }
        assert_eq!(cursor, data.len());
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
               <file poster=\"t@test\" date=\"1700000000\" subject=\"&quot;{fname}&quot; yEnc (1/{total_segs})\">\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments>\n{segs_xml}    </segments>\n\
               </file>\n\
             </nzb>"
        );
        (xml, bodies, mids)
    };

    // Cases 1..=5: 32 MiB budget (`article_cache_limit_bytes = 4 MiB`), 54 connections,
    // `max_inflight_articles = 256`, 220 ms per-batch disk write delay.
    let cases: [(&str, usize, usize, bool, usize); 5] = [
        ("1m_zero_depth4", 1024 * 1024, 40, true, 4),
        ("6m_declared_depth4", 6 * 1024 * 1024, 12, false, 4),
        ("8m_declared_depth4", 8 * 1024 * 1024, 12, false, 4),
        ("8m_zero_depth4", 8 * 1024 * 1024, 12, true, 4),
        ("1m_noninline_depth1", 1024 * 1024, 40, false, 1),
    ];

    for (idx, (label, seg_size, seg_count, zero_declared, depth)) in cases.into_iter().enumerate() {
        let fname = format!("strict_{label}.bin");
        let data = deterministic_payload((4500 + idx) as u64, seg_size * seg_count);
        let expected_sha = sha256_hex(&data);
        let seg_sizes = vec![seg_size; seg_count];
        let (xml, bodies, _) = build_custom_nzb(label, &fname, &data, &seg_sizes, zero_declared);

        let srv = MockNntpTestServer::spawn(bodies).await;
        let builder = TestEngine::builder()
            .direct_write(true)
            .direct_unpack(false)
            .default_pp(PostProcessLevel::Download)
            .server(&srv, 54)
            .configure(|cfg| {
                cfg.storage_io_profile = StorageIoProfile::Ssd;
                cfg.articles_per_request = depth;
                cfg.max_inflight_articles = 256;
                cfg.article_cache_limit_bytes = 4 * 1024 * 1024; // 32 MiB inflight_byte_budget
                cfg.servers[0].articles_per_request = Some(depth);
                cfg.servers[0].adaptive_pipeline = depth >= 2;
                cfg.servers[0].max_pipeline_depth = 0;
            });
        let _delay_guard = register_path_write_delay(
            builder.config_ref().download_dir.clone(),
            Duration::from_millis(220),
        );
        let engine = builder.build();
        let nzo_id = engine
            .add_and_run_idle(&format!("{label}.nzb"), &xml, AddJobOptions::default())
            .await;

        let hist = engine.assert_history_completed(&nzo_id);
        let storage_path = Path::new(&hist.storage);
        let out_file = if storage_path.is_file() {
            storage_path.to_path_buf()
        } else {
            storage_path.join(&fname)
        };
        let out_bytes = std::fs::read(&out_file).unwrap();
        assert_eq!(
            sha256_hex(&out_bytes),
            expected_sha,
            "{label}: SHA mismatch"
        );

        let snap = take_job_disk_io_test_snapshot(&nzo_id).expect("disk I/O snapshot");
        assert!(
            snap.peak_decode_budget_bytes >= 24 * 1024 * 1024,
            "{label}: expected slow-disk run to exercise budget (>= 24 MiB), got {}",
            snap.peak_decode_budget_bytes
        );
        assert!(
            snap.peak_decode_budget_bytes <= BUDGET_BYTES,
            "{label}: peak_decode_budget_bytes ({}) exceeded strict 32 MiB budget ({BUDGET_BYTES})",
            snap.peak_decode_budget_bytes
        );
        assert_eq!(
            snap.decode_budget.used_bytes(),
            0,
            "{label}: budget must drain to 0 at completion"
        );
    }

    // Case 6: Out-of-order 16 MiB segments (`direct_write = false`, 32 MiB budget).
    // With fixed pipeline `depth = 2`, gating `seg_0` (16 MiB, offset 0) holds at most `[seg_0, seg_1]`
    // on one connection while `seg_2` (16 MiB) + `seg_3` (4 MiB) = 20 MiB download on another
    // connection and sit in `FileAssembler` (`used = 20 MiB < high_water = 24 MiB`,
    // `avail = 12 MiB >= 4 MiB`) as `stream_loop` parks idle in `select!`. Releasing `seg_0` then
    // forces `seg_0` (16 MiB) + `seg_1` (16 MiB) to contend against `avail = 12 MiB`, verifying
    // `wait_memory_pressure` + `max_waiting_bytes()` spills `FileAssembler` immediately without deadlock.
    {
        let label = "16m_ooo_waiter_spill";
        let fname = "strict_16m_ooo.bin";
        let seg_sizes = [
            16 * 1024 * 1024,
            16 * 1024 * 1024,
            16 * 1024 * 1024,
            4 * 1024 * 1024,
        ];
        let total_len: usize = seg_sizes.iter().sum();
        let data = deterministic_payload(4599, total_len);
        let expected_sha = sha256_hex(&data);
        let (xml, bodies, mids) = build_custom_nzb(label, fname, &data, &seg_sizes, false);

        let srv = MockNntpTestServer::builder(bodies)
            .gate_mids([mids[0].clone()])
            .spawn()
            .await;

        let builder = TestEngine::builder()
            .direct_write(false)
            .direct_unpack(false)
            .default_pp(PostProcessLevel::Download)
            .server(&srv, 54)
            .configure(|cfg| {
                cfg.storage_io_profile = StorageIoProfile::Ssd;
                cfg.articles_per_request = 2;
                cfg.max_inflight_articles = 256;
                cfg.article_cache_limit_bytes = BUDGET_BYTES; // 32 MiB budget & assembler cache cap
                cfg.servers[0].articles_per_request = Some(2);
                cfg.servers[0].adaptive_pipeline = false;
                cfg.servers[0].max_pipeline_depth = 2;
            });
        let _delay_guard = register_path_write_delay(
            builder.config_ref().download_dir.clone(),
            Duration::from_millis(220),
        );
        let engine = builder.build();
        let nzo_id = engine
            .add_nzb("16m_ooo.nzb", &xml, AddJobOptions::default())
            .await;
        let eng_bg = Arc::<NzbEngine>::clone(&engine);
        let run_task = tokio::spawn(async move { eng_bg.run_until_idle().await });

        tokio::time::timeout(Duration::from_secs(10), async {
            srv.wait_until_served(&mids[2], 1).await;
            srv.wait_until_served(&mids[3], 1).await;
        })
        .await
        .expect("out-of-order seg_2 (16 MiB) and seg_3 (4 MiB) were not served");
        // Allow `stream_loop` to stage `seg_2` + `seg_3` (>= 20 MiB) in `FileAssembler` and park in `select!`.
        tokio::time::sleep(Duration::from_millis(50)).await;

        srv.release_all();
        tokio::time::timeout(Duration::from_secs(15), run_task)
            .await
            .expect("16 MiB waiter-demand spill deadlocked after releasing seg_0 and seg_2")
            .unwrap()
            .unwrap();

        let hist = engine.assert_history_completed(&nzo_id);
        let storage_path = Path::new(&hist.storage);
        let out_file = if storage_path.is_file() {
            storage_path.to_path_buf()
        } else {
            storage_path.join(fname)
        };
        let out_bytes = std::fs::read(&out_file).unwrap();
        assert_eq!(
            sha256_hex(&out_bytes),
            expected_sha,
            "{label}: SHA mismatch"
        );

        let snap = take_job_disk_io_test_snapshot(&nzo_id).expect("disk I/O snapshot");
        assert!(
            snap.peak_decode_budget_bytes >= 24 * 1024 * 1024,
            "{label}: expected 16 MiB contention to exercise budget (>= 24 MiB), got {}",
            snap.peak_decode_budget_bytes
        );
        assert!(
            snap.peak_decode_budget_bytes <= BUDGET_BYTES,
            "{label}: peak_decode_budget_bytes ({}) exceeded strict 32 MiB budget ({BUDGET_BYTES})",
            snap.peak_decode_budget_bytes
        );
        assert_eq!(
            snap.decode_budget.used_bytes(),
            0,
            "{label}: budget must drain to 0 at completion"
        );
    }

    // 7. Leading blank/text yEnc preamble lines with `bytes="0"` and underestimated `bytes="65536"`
    //    on 8 MiB segments MUST stay strictly <= 32 MiB budget (never falling back to 768 KiB).
    for (label, preamble, declared_override) in [
        ("8m_zero_blank_preamble", b"\r\n".as_slice(), 0u64),
        (
            "8m_zero_text_preamble",
            b"Posted by test\r\n\r\n".as_slice(),
            0u64,
        ),
        (
            "8m_underestimated_preamble",
            b"\r\nComment line\r\n".as_slice(),
            65_536u64,
        ),
    ] {
        let seg_bytes = 8 * 1024 * 1024;
        let seg_count = 12usize;
        let fname = format!("strict_{label}.bin");
        let data = deterministic_payload(5601 + declared_override, seg_bytes * seg_count);
        let expected_sha = sha256_hex(&data);

        let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
        let mut xml = format!(
            "<?xml version=\"1.0\"?><nzb><file poster=\"t\" date=\"1700000000\" subject=\"&quot;{fname}&quot; yEnc (1/{seg_count})\"><groups><group>alt.binaries.test</group></groups><segments>"
        );
        for idx in 0..seg_count {
            let start = idx * seg_bytes;
            let chunk = &data[start..start + seg_bytes];
            let mid = format!("{label}_s{idx}@test");
            let mut body = preamble.to_vec();
            body.extend_from_slice(&nzbrush_core::yenc::encode_yenc(
                chunk,
                &fname,
                128,
                Some((
                    (idx + 1) as u32,
                    seg_count as u32,
                    (start + 1) as u64,
                    (start + seg_bytes) as u64,
                    data.len() as u64,
                    None,
                )),
            ));
            bodies.insert(format!("<{mid}>"), body);
            xml.push_str(&format!(
                "<segment bytes=\"{declared_override}\" number=\"{}\">{mid}</segment>",
                idx + 1
            ));
        }
        xml.push_str("</segments></file></nzb>");

        let srv = MockNntpTestServer::builder(bodies)
            .delay(Duration::from_millis(7))
            .spawn()
            .await;
        let builder = TestEngine::builder()
            .direct_write(true)
            .direct_unpack(false)
            .default_pp(PostProcessLevel::Download)
            .server(&srv, 54)
            .configure(|cfg| {
                cfg.storage_io_profile = StorageIoProfile::Ssd;
                cfg.articles_per_request = 4;
                cfg.max_inflight_articles = 256;
                cfg.article_cache_limit_bytes = 4 * 1024 * 1024; // 32 MiB effective budget
                cfg.servers[0].articles_per_request = Some(4);
            });
        let _delay_guard = register_path_write_delay(
            builder.config_ref().download_dir.clone(),
            Duration::from_millis(220),
        );
        let engine = builder.build();
        let nzo_id = engine
            .add_nzb(&format!("{label}.nzb"), &xml, AddJobOptions::default())
            .await;
        tokio::time::timeout(Duration::from_secs(45), engine.run_until_idle())
            .await
            .expect("preamble large-segment test timed out")
            .unwrap();

        let hist = engine.assert_history_completed(&nzo_id);
        let storage_path = Path::new(&hist.storage);
        let out_file = if storage_path.is_file() {
            storage_path.to_path_buf()
        } else {
            storage_path.join(&fname)
        };
        assert_eq!(sha256_hex(&std::fs::read(&out_file).unwrap()), expected_sha);

        let snap = take_job_disk_io_test_snapshot(&nzo_id).expect("disk I/O snapshot");
        assert!(
            snap.peak_decode_budget_bytes <= BUDGET_BYTES,
            "{label}: peak_decode_budget_bytes ({}) exceeded strict 32 MiB budget ({BUDGET_BYTES})",
            snap.peak_decode_budget_bytes
        );
        assert_eq!(snap.decode_budget.used_bytes(), 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hedged_tail_completes_without_waiting_for_stalled_original() {
    let data = deterministic_payload(418, 128 * 16384);
    let (xml, bodies, mids) = build_yenc_nzb("hedge", &[("hedge.bin", &data, 16384)]);
    let last = mids[0].last().unwrap();
    let srv = MockNntpTestServer::builder(bodies)
        .gate_mid_once(last.clone())
        .delay(Duration::from_millis(4))
        .spawn()
        .await;
    let engine = TestEngine::builder()
        .direct_write(true)
        .direct_unpack(false)
        .default_pp(PostProcessLevel::Download)
        .server(&srv, 4)
        .configure(|cfg| {
            cfg.max_inflight_articles = 4;
            cfg.articles_per_request = 2;
            cfg.servers[0].articles_per_request = Some(2);
        })
        .build();
    let run = tokio::time::timeout(
        Duration::from_secs(8),
        engine.add_and_run_idle("hedge.nzb", &xml, AddJobOptions::default()),
    )
    .await;
    srv.release_all();
    let id = run.expect("losing socket blocked stream completion");
    let hist = engine.assert_history_completed(&id);
    assert_eq!(std::fs::read(&hist.storage).unwrap(), data);
    assert_eq!(srv.body_calls(), 129);
    assert_eq!(srv.request_count_for(last), 2);
    assert!(srv.peak_concurrent_bodies() <= 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hedged_tail_pause_while_both_requests_are_stalled() {
    pause_and_resume_hedge(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hedged_tail_resume_after_original_430_and_interrupted_copy() {
    pause_and_resume_hedge(true).await;
}

async fn pause_and_resume_hedge(first_missing: bool) {
    let data = deterministic_payload(419, 128 * 16384);
    let (xml, bodies, mids) = build_yenc_nzb("pausehedge", &[("hedge.bin", &data, 16384)]);
    let last = mids[0].last().unwrap();
    let release = Arc::new(tokio::sync::Notify::new());
    let builder = MockNntpTestServer::builder(bodies);
    let builder = if first_missing {
        let release = release.clone();
        let seen = AtomicBool::new(false);
        let command = format!("BODY {last}").to_ascii_uppercase();
        builder.gate_mid_once(last.clone()).on_command(move |ctx| {
            if ctx.cmd_upper() == command && !seen.swap(true, Ordering::SeqCst) {
                return MockNntpHookOutcome::MissingAfter(release.clone());
            }
            MockNntpHookOutcome::Continue
        })
    } else {
        builder.gate_mid(last.clone())
    };
    let srv = builder.delay(Duration::from_millis(4)).spawn().await;
    let engine = TestEngine::builder()
        .direct_write(true)
        .direct_unpack(false)
        .default_pp(PostProcessLevel::Download)
        .server(&srv, 4)
        .configure(|cfg| {
            cfg.max_inflight_articles = 4;
            cfg.articles_per_request = 2;
            cfg.servers[0].articles_per_request = Some(2);
        })
        .build();
    engine.set_pause_drain_grace(Some(Duration::from_millis(120)));
    let id = engine
        .add_nzb_simple(
            "pausehedge.nzb",
            xml.as_bytes(),
            "PauseHedge",
            PostProcessLevel::Download,
        )
        .await;
    let eng = Arc::clone(&engine);
    let dl = tokio::spawn(async move { eng.download_next_job().await });
    // The hook handles the original before the server's BODY counter.
    let counted = if first_missing { 1 } else { 2 };
    tokio::time::timeout(
        Duration::from_secs(7),
        srv.wait_for_body_calls_at_least(127 + counted),
    )
    .await
    .unwrap();
    assert_eq!(srv.request_count_for(last), counted);
    if first_missing {
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            while engine.pool.all_stats()[0].articles_failed == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
    engine.pause_global(Some("slow tail".into())).await;
    assert!(tokio::time::timeout(Duration::from_secs(2), dl)
        .await
        .unwrap()
        .unwrap()
        .unwrap());
    assert_eq!(engine.diagnostics().active_connections, 0);
    srv.release_all();
    engine.resume_global().await;
    engine.run_until_idle().await.unwrap();
    let hist = engine.assert_history_completed(&id);
    assert_eq!(std::fs::read(&hist.storage).unwrap(), data);
    assert_eq!(srv.request_count_for(last), counted + 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hedged_tail_winner_during_pause_or_shutdown_stops_loser_promptly() {
    use tokio::sync::Notify;

    for shutdown in [false, true] {
        let data = deterministic_payload(420, 128 * 16384);
        let (xml, bodies, mids) = build_yenc_nzb("drainhedge", &[("drain.bin", &data, 16384)]);
        let last = mids[0].last().unwrap().clone();
        let second = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let srv = MockNntpTestServer::builder(bodies)
            .gate_mid_once(last.clone())
            .on_command({
                let seen = AtomicBool::new(false);
                let second = Arc::clone(&second);
                let release = Arc::clone(&release);
                let command = format!("BODY {last}").to_ascii_uppercase();
                move |ctx| {
                    if ctx.cmd_upper() == command && seen.swap(true, Ordering::SeqCst) {
                        second.notify_one();
                        return MockNntpHookOutcome::Hold {
                            arrived: Arc::new(Notify::new()),
                            release: Arc::clone(&release),
                        };
                    }
                    MockNntpHookOutcome::Continue
                }
            })
            .delay(Duration::from_millis(4))
            .spawn()
            .await;
        let engine = TestEngine::builder()
            .direct_write(true)
            .direct_unpack(false)
            .default_pp(PostProcessLevel::Download)
            .server(&srv, 4)
            .configure(|cfg| {
                cfg.max_inflight_articles = 4;
                cfg.articles_per_request = 2;
                cfg.servers[0].articles_per_request = Some(2);
            })
            .build();
        engine.set_pause_drain_grace(Some(Duration::from_secs(10)));
        let id = engine
            .add_nzb_simple(
                "drainhedge.nzb",
                xml.as_bytes(),
                "DrainHedge",
                PostProcessLevel::Download,
            )
            .await;
        let eng = Arc::clone(&engine);
        let mut dl = tokio::spawn(async move { eng.download_next_job().await });
        tokio::time::timeout(Duration::from_secs(8), second.notified())
            .await
            .unwrap();
        if shutdown {
            engine.request_shutdown();
        } else {
            engine.pause_global(Some("drain tail".into())).await;
        }
        assert!(tokio::time::timeout(Duration::from_millis(100), &mut dl)
            .await
            .is_err());
        release.notify_one();
        let outcome = tokio::time::timeout(Duration::from_secs(2), dl).await;
        srv.release_all();
        assert!(outcome
            .expect("redundant BODY delayed drain")
            .unwrap()
            .unwrap());
        assert_eq!(srv.request_count_for(&last), 2);
        assert_eq!(
            engine
                .store
                .get_verified_segments_for_file(&id, 0)
                .unwrap()
                .len(),
            128
        );
        if shutdown {
            // Close cached idle sockets to isolate any worker still holding a connection.
            engine.disconnect_idle_connections().await;
        }
        assert_eq!(engine.diagnostics().active_connections, 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssd_small_files_are_fetched_ahead_of_admission_within_handle_budget() {
    // 100 one-segment files; the first 8 are gated so every admitted slot stays busy. With the
    // handle budget at 8 only 8 files can be admitted, yet articles of later files must already
    // be requested (network look-ahead) and the whole job must still complete byte-exact.
    let datas: Vec<Vec<u8>> = (0..100)
        .map(|i| deterministic_payload(3000 + i as u64, 4096))
        .collect();
    let names: Vec<String> = (0..100).map(|i| format!("f{i:03}.bin")).collect();
    let refs: Vec<(&str, &[u8], usize)> = names
        .iter()
        .zip(&datas)
        .map(|(n, d)| (n.as_str(), d.as_slice(), 4096))
        .collect();
    let (xml, bodies, mids) = build_yenc_nzb("lookahead", &refs);
    let srv = MockNntpTestServer::builder(bodies)
        .gate_mids(mids[..8].iter().map(|m| m[0].clone()).collect::<Vec<_>>())
        .spawn()
        .await;
    let engine = TestEngine::builder()
        .direct_write(true)
        .direct_unpack(false)
        .default_pp(PostProcessLevel::Download)
        .server(&srv, 16)
        .configure(|cfg| {
            cfg.storage_io_profile = StorageIoProfile::Ssd;
            cfg.max_open_file_handles = 8;
        })
        .build();
    let handle_permits = engine.open_handles_sem.available_permits();

    let nzo_id = engine
        .add_nzb("lookahead.nzb", &xml, AddJobOptions::default())
        .await;
    let eng_bg = Arc::<NzbEngine>::clone(&engine);
    let dl_task = tokio::spawn(async move { eng_bg.run_until_idle().await });

    // Files 8.. are not admitted (the 8 gated files hold every handle permit), but their
    // articles are requested ahead of time.
    tokio::time::timeout(Duration::from_secs(10), srv.wait_for_hit(&mids[40][0]))
        .await
        .expect("articles of unadmitted small files must be fetched ahead");
    assert!(
        engine.open_handles_sem.available_permits() <= handle_permits,
        "look-ahead must never take handle permits"
    );
    let ahead = (8..100)
        .filter(|&i| srv.request_count_for(&mids[i][0]) > 0)
        .count();
    assert!(
        ahead > 8,
        "expected look-ahead beyond the handle budget, got {ahead}"
    );

    srv.release_all();
    tokio::time::timeout(Duration::from_secs(30), dl_task)
        .await
        .expect("download must finish")
        .unwrap()
        .unwrap();
    let hist = engine.assert_history_completed(&nzo_id);
    for (name, data) in names.iter().zip(&datas) {
        let got = std::fs::read(Path::new(&hist.storage).join(name)).unwrap();
        assert_eq!(
            &sha256_hex(&got),
            &sha256_hex(data),
            "SHA mismatch on {name}"
        );
    }
    for m in &mids {
        assert_eq!(
            srv.request_count_for(&m[0]),
            1,
            "each article is fetched exactly once"
        );
    }
    assert_eq!(engine.open_handles_sem.available_permits(), handle_permits);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookahead_with_understated_nzb_sizes_cannot_starve_failover_of_admitted_files() {
    // The NZB declares 1 byte per segment while every real article is ~900 KiB, so declared
    // sizes say nothing about resident memory. 160 files exceed the 32 MiB decode budget several
    // times over. The handle budget (8) is saturated by gated files, and file 0 needs a
    // failover retry (corrupt on the primary) while the look-ahead is full. The retry must still
    // get decode memory, otherwise the admitted file never finishes and nothing is admitted.
    let seg = 900 * 1024;
    let datas: Vec<Vec<u8>> = (0..160)
        .map(|i| deterministic_payload(5000 + i as u64, seg))
        .collect();
    let names: Vec<String> = (0..160).map(|i| format!("g{i:03}.bin")).collect();
    let refs: Vec<(&str, &[u8], usize)> = names
        .iter()
        .zip(&datas)
        .map(|(n, d)| (n.as_str(), d.as_slice(), seg))
        .collect();
    let (xml, clean_bodies, mids) = build_yenc_nzb("lookahead_lie", &refs);
    let re = regex::Regex::new(r#"(<segment[^>]*?)bytes="\d+""#).unwrap();
    let xml = re.replace_all(&xml, r#"${1}bytes="1""#).into_owned();
    assert!(xml.contains(r#"bytes="1""#));

    let mut primary_bodies = clean_bodies.clone();
    let target = mids[0][0].clone();
    let orig = primary_bodies.get_mut(&target).unwrap();
    if let Some(pos) = orig.windows(7).position(|w| w == b"pcrc32=") {
        orig[pos + 7] = if orig[pos + 7] == b'0' { b'1' } else { b'0' };
    }
    let primary = MockNntpTestServer::builder(primary_bodies)
        .gate_mids(mids[1..8].iter().map(|m| m[0].clone()).collect::<Vec<_>>())
        .spawn()
        .await;
    let backup = MockNntpTestServer::builder(clean_bodies)
        .gate_mids(vec![target.clone()])
        .spawn()
        .await;
    let engine = TestEngine::builder()
        .direct_write(true)
        .direct_unpack(false)
        .default_pp(PostProcessLevel::Download)
        .add_server(primary.sim_server("primary", 0, 16))
        .add_server(backup.sim_server("backup", 1, 4))
        .configure(|cfg| {
            cfg.storage_io_profile = StorageIoProfile::Ssd;
            cfg.max_open_file_handles = 8;
            cfg.max_inflight_articles = 128;
            cfg.articles_per_request = 1;
            cfg.article_cache_limit_bytes = 32 * 1024 * 1024;
        })
        .build();
    let nzo_id = engine
        .add_nzb("lookahead_lie.nzb", &xml, AddJobOptions::default())
        .await;
    let eng_bg = Arc::<NzbEngine>::clone(&engine);
    let dl_task = tokio::spawn(async move { eng_bg.run_until_idle().await });

    tokio::time::timeout(Duration::from_secs(10), backup.wait_for_hit(&target))
        .await
        .expect("corrupt article must fail over to the backup provider");
    // Let the look-ahead fill up while the retry is still outstanding.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let ahead = (8..160)
        .filter(|&i| primary.request_count_for(&mids[i][0]) > 0)
        .count();
    assert!(ahead > 0, "look-ahead should have run");

    backup.release_all();
    primary.release_all();
    tokio::time::timeout(Duration::from_secs(60), dl_task)
        .await
        .expect("download must not hang with a full look-ahead")
        .unwrap()
        .unwrap();
    // Bandwidth: discarded look-ahead results must not be refetched wholesale. Beyond the one
    // legitimate failover fetch, only requests already in flight when pressure started may be
    // wasted (bounded by the look-ahead segment cap), and no article is fetched more than twice.
    let fetches: Vec<usize> = mids
        .iter()
        .map(|m| primary.request_count_for(&m[0]) + backup.request_count_for(&m[0]))
        .collect();
    let total: usize = fetches.iter().sum();
    assert!(fetches.iter().all(|&c| (1..=2).contains(&c)), "{fetches:?}");
    let lookahead_cap = 128 * 3 / 4;
    assert!(
        total <= mids.len() + 1 + lookahead_cap,
        "excess article fetches: {} over {} unique",
        total,
        mids.len()
    );
    let hist = engine.assert_history_completed(&nzo_id);
    for (name, data) in names.iter().zip(&datas) {
        let got = std::fs::read(Path::new(&hist.storage).join(name)).unwrap();
        assert_eq!(
            &sha256_hex(&got),
            &sha256_hex(data),
            "SHA mismatch on {name}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookahead_replay_stays_within_the_blocking_decode_limit() {
    // One article per request turns off inline yEnc decode, so every result, replayed look-ahead
    // results included, is decoded on a blocking task. Files of 8 segments are stashed whole and
    // replayed in bursts when admitted. The stream loop asserts (debug builds) that a burst never
    // pushes more blocking decodes than decode_limit.
    let seg = 4096;
    let datas: Vec<Vec<u8>> = (0..40)
        .map(|i| deterministic_payload(7000 + i as u64, seg * 8))
        .collect();
    let names: Vec<String> = (0..40).map(|i| format!("r{i:03}.bin")).collect();
    let refs: Vec<(&str, &[u8], usize)> = names
        .iter()
        .zip(&datas)
        .map(|(n, d)| (n.as_str(), d.as_slice(), seg))
        .collect();
    let (xml, bodies, mids) = build_yenc_nzb("lookahead_decode", &refs);
    let srv = MockNntpTestServer::builder(bodies)
        .gate_mids(mids[..8].iter().map(|m| m[0].clone()).collect::<Vec<_>>())
        .spawn()
        .await;
    let engine = TestEngine::builder()
        .direct_write(true)
        .direct_unpack(false)
        .default_pp(PostProcessLevel::Download)
        .server(&srv, 32)
        .configure(|cfg| {
            cfg.storage_io_profile = StorageIoProfile::Ssd;
            cfg.max_open_file_handles = 8;
            cfg.articles_per_request = 1;
        })
        .build();

    let nzo_id = engine
        .add_nzb("lookahead_decode.nzb", &xml, AddJobOptions::default())
        .await;
    let eng_bg = Arc::<NzbEngine>::clone(&engine);
    let dl_task = tokio::spawn(async move { eng_bg.run_until_idle().await });

    tokio::time::timeout(Duration::from_secs(10), srv.wait_for_hit(&mids[10][7]))
        .await
        .expect("articles of unadmitted files must be fetched ahead");
    srv.release_all();
    tokio::time::timeout(Duration::from_secs(30), dl_task)
        .await
        .expect("download must finish")
        .unwrap()
        .unwrap();
    let hist = engine.assert_history_completed(&nzo_id);
    for (name, data) in names.iter().zip(&datas) {
        let got = std::fs::read(Path::new(&hist.storage).join(name)).unwrap();
        assert_eq!(
            &sha256_hex(&got),
            &sha256_hex(data),
            "SHA mismatch on {name}"
        );
    }
    for m in mids.iter().flatten() {
        assert_eq!(
            srv.request_count_for(m),
            1,
            "each article is fetched exactly once"
        );
    }
}
