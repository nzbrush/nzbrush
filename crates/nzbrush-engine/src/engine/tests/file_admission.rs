use super::*;
use crate::engine::download::take_job_disk_io_test_snapshot;
use nzbrush_core::config::StorageIoProfile;

#[tokio::test]
async fn hdd_draining_files_admit_extra_files_and_stay_within_total_cap() {
    let seg_size = 64 * 1024;
    let specs: Vec<(String, Vec<u8>)> = (0..12)
        .map(|i| {
            (
                format!("part_{i:02}.bin"),
                deterministic_payload((4000 + i) as u64, 4 * seg_size),
            )
        })
        .collect();
    let refs: Vec<(&str, &[u8], usize)> = specs
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice(), seg_size))
        .collect();
    let (xml, bodies, mids) = build_yenc_nzb("hdd_drain_admit", &refs);

    // Gate only the final segment of files 0..5 so each transitions to `Draining`
    // (`remaining == 1 <= 2`, `undispatched == 0`, `pending_retry == 0`, `cached <= 4 MiB`).
    let gated: Vec<String> = (0..6).map(|i| mids[i][3].clone()).collect();
    let srv = MockNntpTestServer::builder(bodies)
        .gate_mids(gated)
        .spawn()
        .await;

    let engine = TestEngine::builder()
        .direct_write(true)
        .direct_unpack(false)
        .default_pp(PostProcessLevel::Download)
        .server(&srv, 12)
        .configure(|cfg| {
            cfg.storage_io_profile = StorageIoProfile::Hdd;
            cfg.max_open_file_handles = 16;
            cfg.articles_per_request = 1;
            cfg.article_cache_limit_bytes = 32 * 1024 * 1024;
        })
        .build();

    let nzo_id = engine
        .add_nzb("hdd_drain_admit.nzb", &xml, AddJobOptions::default())
        .await;
    let eng_bg = Arc::<NzbEngine>::clone(&engine);
    let dl_task = tokio::spawn(async move { eng_bg.download_next_job().await });

    // Wait until files 0..5 are all sitting on their single straggler segment.
    for mid_list in &mids[0..6] {
        tokio::time::timeout(Duration::from_secs(5), srv.wait_for_hit(&mid_list[3]))
            .await
            .expect("expected straggler segment of initial 6 HDD files to be in flight");
    }

    // Because files 0..5 are all `Draining`, Plan D MUST admit and download files 6..11
    // completely while files 0..5 remain gated!
    for (idx, mid_list) in mids[6..12].iter().enumerate() {
        tokio::time::timeout(Duration::from_secs(5), srv.wait_for_hit(&mid_list[3]))
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "expected extra HDD file {} to be admitted while initial 6 files are draining",
                    idx + 6
                )
            });
    }

    srv.release_all();
    dl_task.await.unwrap().unwrap();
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

    let snap = take_job_disk_io_test_snapshot(&nzo_id).expect("expected disk I/O snapshot");
    assert!(
        snap.peak_draining_files >= 6,
        "expected peak_draining_files >= 6, got {}",
        snap.peak_draining_files
    );
    assert!(
        snap.extra_admissions >= 6,
        "expected extra_admissions >= 6, got {}",
        snap.extra_admissions
    );
    assert!(
        snap.peak_active_files >= 7 && snap.peak_active_files <= 16,
        "expected peak_active_files in 7..=16, got {}",
        snap.peak_active_files
    );
    assert!(
        snap.peak_normal_active_files <= 6,
        "expected peak_normal_active_files <= 6, got {}",
        snap.peak_normal_active_files
    );
}

#[tokio::test]
async fn hdd_non_draining_files_above_threshold_block_extra_admission_and_record_blocked_time() {
    let seg_size = 64 * 1024;
    let specs: Vec<(String, Vec<u8>)> = (0..8)
        .map(|i| {
            (
                format!("active_{i:02}.bin"),
                deterministic_payload((5000 + i) as u64, 4 * seg_size),
            )
        })
        .collect();
    let refs: Vec<(&str, &[u8], usize)> = specs
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice(), seg_size))
        .collect();
    let (xml, bodies, mids) = build_yenc_nzb("hdd_active_hol", &refs);

    // Gate 3 segments on each of files 0..5 so all 6 files have `remaining == 3 > 2`
    // even after all segments are dispatched (`undispatched == 0`).
    let mut gated = Vec::new();
    for mid_list in &mids[0..6] {
        gated.extend(mid_list[1..=3].iter().cloned());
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
            cfg.storage_io_profile = StorageIoProfile::Hdd;
            cfg.max_open_file_handles = 16;
            cfg.articles_per_request = 1;
            cfg.max_inflight_articles = 256;
            cfg.article_cache_limit_bytes = 32 * 1024 * 1024;
        })
        .build();

    let nzo_id = engine
        .add_nzb("hdd_active_hol.nzb", &xml, AddJobOptions::default())
        .await;
    let eng_bg = Arc::<NzbEngine>::clone(&engine);
    let dl_task = tokio::spawn(async move { eng_bg.download_next_job().await });

    // Wait until every gated segment of files 0..5 is in flight (so ready_to_send is empty,
    // in_flight_segments == 18 < 256, and all 6 active files have remaining == 3 > 2).
    for mid_list in &mids[0..6] {
        for mid in &mid_list[1..=3] {
            tokio::time::timeout(Duration::from_secs(5), srv.wait_for_hit(mid))
                .await
                .expect("expected gated active segment in flight");
        }
    }

    assert!(
        !nzbrush_test_support::until(Duration::from_millis(40), || srv
            .request_count_for(&mids[6][0])
            != 0)
        .await
    );
    assert_eq!(
        srv.request_count_for(&mids[6][0]),
        0,
        "file_06 must NOT be admitted while 6 files each have remaining_segments == 3 > 2"
    );

    srv.release_all();
    dl_task.await.unwrap().unwrap();
    engine.run_until_idle().await.unwrap();
    engine.assert_history_completed(&nzo_id);

    let snap = take_job_disk_io_test_snapshot(&nzo_id).expect("expected disk I/O snapshot");
    assert!(
        snap.file_admission_blocked_us >= 15_000,
        "expected measurable file_admission_blocked_us while 6 active files held cap, got {} us",
        snap.file_admission_blocked_us
    );
}

#[tokio::test]
async fn hdd_corrupt_failover_retry_demotes_draining_file_back_to_normal_active() {
    let seg_size = 64 * 1024;
    let specs: Vec<(String, Vec<u8>)> = (0..7)
        .map(|i| {
            (
                format!("retry_{i:02}.bin"),
                deterministic_payload((6000 + i) as u64, 4 * seg_size),
            )
        })
        .collect();
    let refs: Vec<(&str, &[u8], usize)> = specs
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice(), seg_size))
        .collect();
    let (xml, clean_bodies, mids) = build_yenc_nzb("hdd_retry_demote", &refs);

    // Primary serves a corrupt CRC on File 0's seg 3, while gating File 0's segs 1..=2 AND
    // 3 segments on each of files 1..5 (so all 6 files start as Normal Active with remaining >= 3).
    // Once seg 3 fails over to backup (`pending_retry_segments == 1`), releasing File 0's seg 1
    // brings File 0 to `remaining == 2, undispatched == 0, pending_retry == 1` — which MUST still
    // prevent File 6 admission. Releasing backup seg 3 then clears `pending_retry_segments` to 0
    // (`remaining == 1`), immediately transitioning File 0 to `Draining` and admitting File 6!
    let mut primary_bodies = clean_bodies.clone();
    let corrupt_target = mids[0][3].clone();
    let orig = primary_bodies.get_mut(&corrupt_target).unwrap();
    if let Some(pos) = orig.windows(7).position(|w| w == b"pcrc32=") {
        orig[pos + 7] = if orig[pos + 7] == b'0' { b'1' } else { b'0' };
    }

    let mut primary_gated = vec![mids[0][1].clone(), mids[0][2].clone()];
    for mid_list in &mids[1..6] {
        primary_gated.extend(mid_list[1..=3].iter().cloned());
    }
    let primary_srv = MockNntpTestServer::builder(primary_bodies)
        .gate_mids(primary_gated)
        .spawn()
        .await;
    let backup_srv = MockNntpTestServer::builder(clean_bodies)
        .gate_mids(vec![corrupt_target.clone()])
        .spawn()
        .await;

    let engine = TestEngine::builder()
        .direct_write(true)
        .direct_unpack(false)
        .default_pp(PostProcessLevel::Download)
        .add_server(primary_srv.sim_server("primary", 0, 24))
        .add_server(backup_srv.sim_server("backup", 1, 4))
        .configure(|cfg| {
            cfg.storage_io_profile = StorageIoProfile::Hdd;
            cfg.max_open_file_handles = 16;
            cfg.articles_per_request = 1;
            cfg.article_cache_limit_bytes = 32 * 1024 * 1024;
        })
        .build();

    let nzo_id = engine
        .add_nzb("hdd_retry_demote.nzb", &xml, AddJobOptions::default())
        .await;
    let eng_bg = Arc::<NzbEngine>::clone(&engine);
    let dl_task = tokio::spawn(async move { eng_bg.download_next_job().await });

    // Wait until backup receives the corrupt failover retry for File 0's seg 3 and all gated
    // segments on primary are in flight.
    tokio::time::timeout(
        Duration::from_secs(5),
        backup_srv.wait_for_hit(&corrupt_target),
    )
    .await
    .expect("expected corrupt segment to fail over to backup provider");
    for mid in [&mids[0][1], &mids[0][2]] {
        tokio::time::timeout(Duration::from_secs(5), primary_srv.wait_for_hit(mid))
            .await
            .expect("expected File 0 gated segment on primary");
    }
    for mid_list in &mids[1..6] {
        for mid in &mid_list[1..=3] {
            tokio::time::timeout(Duration::from_secs(5), primary_srv.wait_for_hit(mid))
                .await
                .expect("expected active file gated segment on primary");
        }
    }

    // Release File 0 seg 1 -> File 0 now has remaining == 2, undispatched == 0, pending_retry == 1.
    primary_srv.release_mid(&mids[0][1]);
    assert!(
        !nzbrush_test_support::until(Duration::from_millis(50), || primary_srv
            .request_count_for(&mids[6][0])
            != 0)
        .await
    );
    assert_eq!(
        primary_srv.request_count_for(&mids[6][0]),
        0,
        "file_06 must NOT be admitted while File 0 has pending_retry_segments == 1"
    );

    // Release backup retry -> File 0's pending_retry_segments drops to 0 (remaining == 1),
    // transitioning File 0 to Draining and immediately admitting File 6 while File 0 seg 2
    // and files 1..5 remain gated!
    backup_srv.release_mid(&corrupt_target);
    tokio::time::timeout(
        Duration::from_secs(5),
        primary_srv.wait_for_hit(&mids[6][0]),
    )
    .await
    .expect("file_06 must be admitted once File 0's corrupt failover retry completes");

    backup_srv.release_all();
    primary_srv.release_all();
    dl_task.await.unwrap().unwrap();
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

async fn assert_nntp_internal_failover_blocks_draining_admission(
    tag: &str,
    articles_per_request: usize,
    missing_on_primary: bool,
) {
    let seg_size = 64 * 1024;
    let specs: Vec<(String, Vec<u8>)> = (0..7)
        .map(|i| {
            (
                format!("{tag}_{i:02}.bin"),
                deterministic_payload((7000 + i) as u64, 4 * seg_size),
            )
        })
        .collect();
    let refs: Vec<(&str, &[u8], usize)> = specs
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice(), seg_size))
        .collect();
    let (xml, clean_bodies, mids) = build_yenc_nzb(tag, &refs);

    let mut primary_bodies = clean_bodies.clone();
    // Target File 0's first segment (`mids[0][0]`) so it is always at the head of a socket
    // (never pipelined behind a gated segment even when `articles_per_request >= 2`).
    let failover_target = mids[0][0].clone();
    if missing_on_primary {
        // Primary returns 430 ArticleNotFound -> NNTP worker fails over internally to backup.
        primary_bodies.remove(&failover_target);
    } else {
        // Primary returns corrupt CRC with inline yEnc decoding (`articles_per_request >= 2`)
        // -> NNTP worker detects CRC error and fails over internally to backup.
        let orig = primary_bodies.get_mut(&failover_target).unwrap();
        if let Some(pos) = orig.windows(7).position(|w| w == b"pcrc32=") {
            orig[pos + 7] = if orig[pos + 7] == b'0' { b'1' } else { b'0' };
        }
    }

    // Gate File 0's segs 1..=2 (seg 3 finishes cleanly, so File 0 starts with remaining == 3:
    // seg 0 on backup + segs 1..=2 on primary) and segs 1..=3 on files 1..5 (`remaining >= 3`).
    let mut primary_gated = vec![mids[0][1].clone(), mids[0][2].clone()];
    for mid_list in &mids[1..6] {
        primary_gated.extend(mid_list[1..=3].iter().cloned());
    }
    let primary_srv = MockNntpTestServer::builder(primary_bodies)
        .gate_mids(primary_gated)
        .spawn()
        .await;
    let backup_srv = MockNntpTestServer::builder(clean_bodies)
        .gate_mids(vec![failover_target.clone()])
        .spawn()
        .await;

    let engine = TestEngine::builder()
        .direct_write(true)
        .direct_unpack(false)
        .default_pp(PostProcessLevel::Download)
        .add_server(primary_srv.sim_server("primary", 0, 32))
        .add_server(backup_srv.sim_server("backup", 1, 4))
        .configure(|cfg| {
            cfg.storage_io_profile = StorageIoProfile::Hdd;
            cfg.max_open_file_handles = 16;
            cfg.articles_per_request = articles_per_request;
            cfg.article_cache_limit_bytes = 32 * 1024 * 1024;
        })
        .build();

    let nzo_id = engine
        .add_nzb(&format!("{tag}.nzb"), &xml, AddJobOptions::default())
        .await;
    let eng_bg = Arc::<NzbEngine>::clone(&engine);
    let dl_task = tokio::spawn(async move { eng_bg.download_next_job().await });

    tokio::time::timeout(
        Duration::from_secs(5),
        backup_srv.wait_for_hit(&failover_target),
    )
    .await
    .expect("expected NNTP-internal failover to reach backup provider");
    tokio::time::timeout(
        Duration::from_secs(5),
        primary_srv.wait_for_hit(&mids[0][1]),
    )
    .await
    .expect("expected File 0 seg 1 gate on primary");
    for mid_list in &mids[1..6] {
        tokio::time::timeout(
            Duration::from_secs(5),
            primary_srv.wait_for_hit(&mid_list[1]),
        )
        .await
        .expect("expected active file gated segment on primary");
    }

    // Release File 0 seg 1 -> File 0 now has remaining == 2 (seg 0 on backup + seg 2 on primary),
    // undispatched == 0, Engine pending_retry_segments == 0, while NNTP-internal failover is active!
    primary_srv.release_mid(&mids[0][1]);
    assert!(
        !nzbrush_test_support::until(Duration::from_millis(80), || primary_srv
            .request_count_for(&mids[6][0])
            != 0)
        .await
    );
    assert_eq!(
        primary_srv.request_count_for(&mids[6][0]),
        0,
        "{tag}: file_06 must NOT be admitted while File 0 has an active NNTP-internal retry on backup"
    );

    // Releasing backup clears the NNTP retry guard and brings File 0 to remaining == 1 -> Draining!
    backup_srv.release_mid(&failover_target);
    tokio::time::timeout(
        Duration::from_secs(5),
        primary_srv.wait_for_hit(&mids[6][0]),
    )
    .await
    .expect("file_06 must be admitted once File 0's NNTP-internal backup retry finishes");

    backup_srv.release_all();
    primary_srv.release_all();
    dl_task.await.unwrap().unwrap();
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
async fn hdd_nntp_inline_corrupt_failover_blocks_draining_admission() {
    assert_nntp_internal_failover_blocks_draining_admission("hdd_inline_crc_failover", 2, false)
        .await;
}

#[tokio::test]
async fn hdd_nntp_430_failover_blocks_draining_admission() {
    assert_nntp_internal_failover_blocks_draining_admission("hdd_430_failover", 1, true).await;
}

#[tokio::test]
async fn cross_job_handle_contention_records_file_admission_blocked_time() {
    let seg_size = 32 * 1024;
    let specs_a: Vec<(String, Vec<u8>)> = (0..4)
        .map(|i| {
            (
                format!("job_a_{i:02}.bin"),
                deterministic_payload((8000 + i) as u64, 2 * seg_size),
            )
        })
        .collect();
    let specs_b: Vec<(String, Vec<u8>)> = (0..2)
        .map(|i| {
            (
                format!("job_b_{i:02}.bin"),
                deterministic_payload((8100 + i) as u64, 2 * seg_size),
            )
        })
        .collect();
    let refs_a: Vec<(&str, &[u8], usize)> = specs_a
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice(), seg_size))
        .collect();
    let refs_b: Vec<(&str, &[u8], usize)> = specs_b
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice(), seg_size))
        .collect();

    let (xml_a, mut bodies, mids_a) = build_yenc_nzb("handle_contention_a", &refs_a);
    let (xml_b, bodies_b, mids_b) = build_yenc_nzb("handle_contention_b", &refs_b);
    bodies.extend(bodies_b);

    // Gate final segment of all 4 files in Job A so Job A holds all 4 handle permits.
    let gated: Vec<String> = (0..4).map(|i| mids_a[i][1].clone()).collect();
    let srv = MockNntpTestServer::builder(bodies)
        .gate_mids(gated)
        .spawn()
        .await;

    let engine = TestEngine::builder()
        .direct_write(true)
        .direct_unpack(false)
        .default_pp(PostProcessLevel::Download)
        .server(&srv, 12)
        .configure(|cfg| {
            cfg.storage_io_profile = StorageIoProfile::Hdd;
            cfg.max_concurrent_downloads = 2;
            cfg.max_open_file_handles = 4;
            cfg.articles_per_request = 1;
            cfg.article_cache_limit_bytes = 32 * 1024 * 1024;
        })
        .build();

    let nzo_a = engine
        .add_nzb("job_a.nzb", &xml_a, AddJobOptions::default())
        .await;
    let nzo_b = engine
        .add_nzb("job_b.nzb", &xml_b, AddJobOptions::default())
        .await;

    let eng_a = Arc::<NzbEngine>::clone(&engine);
    let task_a = tokio::spawn(async move { eng_a.download_next_job().await });
    for mid_list in &mids_a {
        tokio::time::timeout(Duration::from_secs(5), srv.wait_for_hit(&mid_list[1]))
            .await
            .expect("expected Job A to hold all 4 open file handles");
    }

    // Start Job B via public `download_next_job()` while all 4 handle permits are held by Job A.
    let eng_b = Arc::<NzbEngine>::clone(&engine);
    let task_b = tokio::spawn(async move { eng_b.download_next_job().await });
    assert!(
        !nzbrush_test_support::until(Duration::from_millis(200), || srv
            .request_count_for(&mids_b[0][0])
            != 0)
        .await
    );
    assert_eq!(
        srv.request_count_for(&mids_b[0][0]),
        0,
        "Job B must block waiting on open_handles_sem while Job A holds all 4 handles"
    );

    srv.release_all();
    task_a.await.unwrap().unwrap();
    task_b.await.unwrap().unwrap();
    engine.run_until_idle().await.unwrap();

    engine.assert_history_completed(&nzo_a);
    engine.assert_history_completed(&nzo_b);

    let snap_b = take_job_disk_io_test_snapshot(&nzo_b).expect("expected Job B disk I/O snapshot");
    assert!(
        snap_b.file_admission_blocked_us >= 100_000,
        "expected Job B cross-job handle wait to be billed into file_admission_blocked_us, got {} us",
        snap_b.file_admission_blocked_us
    );
}

#[tokio::test]
async fn unpack_frontier_releases_one_hdd_slot_while_three_articles_are_slow() {
    use nzbrush_core::archive::create_rar4_volumes_real;
    let dir = tempfile::tempdir().unwrap();
    let part = 64 * 1024;
    let data = deterministic_payload(837, 7 * part * 7 / 2);
    let names: Vec<_> = (1..=7).map(|i| format!("demo.part{i}.rar")).collect();
    let files =
        create_rar4_volumes_real(&[("video.mkv", &data)], dir.path(), &names, false, None).unwrap();
    let blobs: Vec<_> = files.iter().map(|p| std::fs::read(p).unwrap()).collect();
    let specs: Vec<_> = names
        .iter()
        .zip(&blobs)
        .map(|(n, b)| (n.as_str(), b.as_slice(), part))
        .collect();
    let (xml, bodies, mids) = build_yenc_nzb("du_tail", &specs);
    assert!(mids.iter().all(|m| m.len() == 4));
    for enabled in [false, true] {
        let gated = mids[..6]
            .iter()
            .flat_map(|m| m[1..].iter().cloned())
            .collect::<Vec<_>>();
        let srv = MockNntpTestServer::builder(bodies.clone())
            .gate_mids(gated.clone())
            .spawn()
            .await;
        let engine = TestEngine::builder()
            .direct_write(true)
            .direct_unpack(enabled)
            .default_pp(PostProcessLevel::Delete)
            .server(&srv, 24)
            .configure(|cfg| {
                cfg.storage_io_profile = StorageIoProfile::Hdd;
                cfg.max_open_file_handles = 16;
                cfg.articles_per_request = 1;
                cfg.max_inflight_articles = 256;
            })
            .build();
        let id = engine
            .add_nzb("du_tail.nzb", &xml, AddJobOptions::default())
            .await;
        let bg = Arc::<NzbEngine>::clone(&engine);
        let task = tokio::spawn(async move { bg.download_next_job().await });
        tokio::time::timeout(Duration::from_secs(5), async {
            for mid in &gated {
                srv.wait_for_hit(mid).await;
            }
        })
        .await
        .expect("initial six volumes should be in flight");
        let wait = if enabled {
            Duration::from_secs(3)
        } else {
            Duration::from_millis(80)
        };
        let started = tokio::time::timeout(wait, srv.wait_for_hit(&mids[6][0]))
            .await
            .is_ok();
        srv.release_all();
        assert_eq!(
            started, enabled,
            "only the unpack gap can release a slot here"
        );
        task.await.unwrap().unwrap();
        engine.run_until_idle().await.unwrap();
        let hist = engine.assert_history_completed(&id);
        let output = Path::new(&hist.storage);
        let file = if output.is_file() {
            output.to_owned()
        } else {
            output.join("video.mkv")
        };
        assert!(std::fs::read(file).unwrap() == data);
        for mid in mids.iter().flatten() {
            assert_eq!(srv.request_count_for(mid), 1);
        }
    }
}
