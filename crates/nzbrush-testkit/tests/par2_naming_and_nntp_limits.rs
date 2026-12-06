use nzbrush_api::spawn_http_server;
use nzbrush_core::config::{
    Config, NotificationChannel, NotificationChannelKind, NotifyEvent, PostProcessLevel, Priority,
    ServerConfig,
};
use nzbrush_core::nzb::{parse_nzb, NzbMeta};
use nzbrush_core::par2::create_par2_set;
use nzbrush_core::state::{JobStatus, SegmentState};
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use nzbrush_testkit::fixtures::{
    build_nzb_for_files, build_three_part_fixture, sha256_hex, THREE_PART_SHA256,
};
use nzbrush_testkit::mock_nntp::{MockNntpServer, MockNntpState, ScriptedResponse};
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

fn local_srv(name: &str, port: u16, conns: usize, priority: u8) -> ServerConfig {
    ServerConfig {
        name: name.into(),
        display_name: name.into(),
        host: "127.0.0.1".into(),
        port,
        connections: conns,
        priority,
        enabled: true,
        timeout_secs: 5,
        ..Default::default()
    }
}

fn make_deterministic_payload(size: usize) -> Vec<u8> {
    let mut buf = vec![0u8; size];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for b in &mut buf {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *b = (state >> 56) as u8;
    }
    buf
}

fn read_published_payload(final_dir: &std::path::Path) -> Vec<u8> {
    let direct = final_dir.join("payload.bin");
    if direct.exists() {
        return std::fs::read(&direct).unwrap();
    }
    let bins: Vec<_> = std::fs::read_dir(final_dir)
        .unwrap_or_else(|e| panic!("failed to read final_dir {}: {e}", final_dir.display()))
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
        .collect();
    assert_eq!(
        bins.len(),
        1,
        "expected exactly one published .bin payload in {}, got {:?}",
        final_dir.display(),
        bins
    );
    std::fs::read(&bins[0]).unwrap()
}

fn collect_file_message_ids(nzb_xml: &str, target_filename: &str) -> Vec<String> {
    let parsed = parse_nzb(nzb_xml.as_bytes(), false).unwrap();
    parsed
        .document
        .files
        .into_iter()
        .find(|f| f.filename == target_filename)
        .map(|f| f.segments.into_iter().map(|s| s.message_id).collect())
        .unwrap_or_default()
}

/// Verifies `.volSTART+COUNT.par2` and `.volSTART-END.par2` (plus uppercase/leading zeros)
/// behave equivalently: when payload data is intact and optional recovery volumes are missing
/// on the server (`430`), downloads complete cleanly with exact SHA-256 and never download
/// unnecessary recovery volumes.
#[tokio::test]
async fn test_par2_range_and_plus_recovery_volume_equivalence_when_optional_volumes_missing() {
    let tmp = TempDir::new().unwrap();
    let payload_dir = tmp.path().join("src");
    std::fs::create_dir_all(&payload_dir).unwrap();

    let payload = make_deterministic_payload(192 * 1024);
    let expected_sha = sha256_hex(&payload);
    let payload_path = payload_dir.join("payload.bin");
    std::fs::write(&payload_path, &payload).unwrap();

    let par2_paths = create_par2_set(&[payload_path], &payload_dir, "proof", 16_384, &[(0, 2)])
        .unwrap();
    let idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let vol_bytes = std::fs::read(&par2_paths[1]).unwrap();

    let cases = [
        ("plus", "proof.vol00+02.par2"),
        ("range", "proof.vol00-02.par2"),
        ("range_upper_zero", "proof.VOL0000-0002.PAR2"),
    ];

    for (label, vol_name) in cases {
        let files: Vec<(&str, &[u8])> = vec![
            ("payload.bin", &payload),
            ("proof.par2", &idx_bytes),
            (vol_name, &vol_bytes),
        ];
        let (nzb_xml, mut articles) = build_nzb_for_files(
            &format!("equiv-{label}"),
            &files,
            16_384,
            NzbMeta::default(),
            "alt.binaries.test",
            1_700_000_000,
        );

        // Remove ONLY the optional recovery volume articles so the server returns 430 for them
        let vol_mids = collect_file_message_ids(&nzb_xml, vol_name);
        assert!(!vol_mids.is_empty());
        for mid in &vol_mids {
            articles.remove(mid);
        }

        let nntp_state = Arc::new(MockNntpState::default());
        nntp_state.insert_articles(articles);
        let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

        let mut cfg = Config::with_base_dir(tmp.path().join(format!("run_{label}")));
        cfg.servers = vec![local_srv("sim", nntp.addr.port(), 4, 0)];
        cfg.pre_check = true;
        let engine = NzbEngine::new(cfg).unwrap();

        let add = engine
            .add_nzb_bytes(
                &format!("{label}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("equiv_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();

        // Confirm classification stored in SQLite
        let db_files = engine.store.get_job_files(&nzo_id).unwrap();
        let idx_rec = db_files.iter().find(|f| f.filename == "proof.par2").unwrap();
        assert!(idx_rec.is_par2 && !idx_rec.is_par2_recovery);
        let vol_rec = db_files.iter().find(|f| f.filename == vol_name).unwrap();
        assert!(vol_rec.is_par2 && vol_rec.is_par2_recovery);

        engine.run_until_idle().await.unwrap();

        let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            job.status,
            JobStatus::Completed,
            "case '{label}' ({vol_name}) must complete when payload is intact and optional vol is missing; fail={}",
            job.fail_message
        );
        let final_dir = job.final_dir.unwrap();
        assert_eq!(sha256_hex(&read_published_payload(&final_dir)), expected_sha);

        // Optional recovery volume articles must never have been requested
        let requested: HashSet<String> = nntp_state.requested_ids.lock().iter().cloned().collect();
        for mid in &vol_mids {
            assert!(
                !requested.contains(mid),
                "case '{label}': optional recovery volume article {mid} should not be fetched when payload is intact"
            );
        }

        nntp.shutdown();
    }
}

/// When payload slices ARE genuinely missing (`430`), half-open range volumes (`volSTART-END.par2`)
/// must be scheduled accurately by their `end - start` slice count so only the minimal covering
/// volume is fetched and PAR2 repair restores the exact original payload.
#[tokio::test]
async fn test_par2_range_recovery_volume_fetches_by_missing_slice_count_and_repairs() {
    let tmp = TempDir::new().unwrap();
    let payload_dir = tmp.path().join("src");
    std::fs::create_dir_all(&payload_dir).unwrap();

    let slice_size = 16_384usize;
    let payload = make_deterministic_payload(12 * slice_size);
    let expected_sha = sha256_hex(&payload);
    let payload_path = payload_dir.join("payload.bin");
    std::fs::write(&payload_path, &payload).unwrap();

    // Generate 1-slice, 2-slice, and 4-slice recovery volumes and name them with right-exclusive ranges
    let par2_paths = create_par2_set(
        &[payload_path],
        &payload_dir,
        "repairset",
        slice_size as u64,
        &[(0, 1), (1, 2), (3, 4)],
    )
    .unwrap();
    let idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let vol_1_bytes = std::fs::read(&par2_paths[1]).unwrap();
    let vol_2_bytes = std::fs::read(&par2_paths[2]).unwrap();
    let vol_4_bytes = std::fs::read(&par2_paths[3]).unwrap();

    let files: Vec<(&str, &[u8])> = vec![
        ("payload.bin", &payload),
        ("repairset.par2", &idx_bytes),
        ("repairset.vol00-01.par2", &vol_1_bytes), // 1 slice
        ("repairset.vol01-03.par2", &vol_2_bytes), // 2 slices (exact cover for 2 missing slices)
        ("repairset.vol03-07.par2", &vol_4_bytes), // 4 slices (overshoot; should NOT be fetched)
    ];
    let (nzb_xml, mut articles) = build_nzb_for_files(
        "range-repair",
        &files,
        slice_size,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );

    // Drop exactly 2 aligned segments of payload.bin (2 slices missing)
    let payload_mids = collect_file_message_ids(&nzb_xml, "payload.bin");
    articles.remove(&payload_mids[2]);
    articles.remove(&payload_mids[7]);

    let vol2_mids = collect_file_message_ids(&nzb_xml, "repairset.vol01-03.par2");
    let vol4_mids = collect_file_message_ids(&nzb_xml, "repairset.vol03-07.par2");

    let nntp_state = Arc::new(MockNntpState::default());
    nntp_state.insert_articles(articles);
    let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("run_repair"));
    cfg.servers = vec![local_srv("sim", nntp.addr.port(), 4, 0)];
    let engine = NzbEngine::new(cfg).unwrap();

    let add = engine
        .add_nzb_bytes(
            "range-repair.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("range_repair".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    engine.run_until_idle().await.unwrap();

    let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        job.status,
        JobStatus::Completed,
        "repair using vol01-03.par2 must succeed; fail={}",
        job.fail_message
    );
    let final_dir = job.final_dir.unwrap();
    assert_eq!(sha256_hex(&read_published_payload(&final_dir)), expected_sha);

    let requested: HashSet<String> = nntp_state.requested_ids.lock().iter().cloned().collect();
    for mid in &vol2_mids {
        assert!(
            requested.contains(mid),
            "2-slice recovery volume vol01-03.par2 must be fetched to repair 2 missing slices"
        );
    }
    for mid in &vol4_mids {
        assert!(
            !requested.contains(mid),
            "4-slice recovery volume vol03-07.par2 must NOT be over-fetched when vol01-03.par2 suffices"
        );
    }

    nntp.shutdown();
}

/// Verifies historical jobs whose `.volSTART-END.par2` rows were persisted as `is_par2_recovery=0`
/// are reclassified on BOTH normal `retry_job` AND restart (`StateStore::open` / `NzbEngine::new`),
/// while preserving all already-`verified` data segments without re-fetching them.
#[tokio::test]
async fn test_historical_misclassified_range_par2_reclassifies_on_retry_and_restart_preserving_verified_segments()
{
    let tmp = TempDir::new().unwrap();
    let payload_dir = tmp.path().join("src");
    std::fs::create_dir_all(&payload_dir).unwrap();

    let slice_size = 16_384usize;
    let payload = make_deterministic_payload(4 * slice_size);
    let expected_sha = sha256_hex(&payload);
    let payload_path = payload_dir.join("payload.bin");
    std::fs::write(&payload_path, &payload).unwrap();

    let par2_paths = create_par2_set(
        &[payload_path],
        &payload_dir,
        "legacy",
        slice_size as u64,
        &[(31, 32)],
    )
    .unwrap();
    let idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let vol_bytes = std::fs::read(&par2_paths[1]).unwrap();

    let files: Vec<(&str, &[u8])> = vec![
        ("payload.bin", &payload),
        ("legacy.par2", &idx_bytes),
        ("legacy.vol31-63.par2", &vol_bytes),
    ];
    let (nzb_xml, mut articles) = build_nzb_for_files(
        "legacy-reclassify",
        &files,
        slice_size,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );

    // Optional recovery volume is absent on server (430)
    let vol_mids = collect_file_message_ids(&nzb_xml, "legacy.vol31-63.par2");
    for mid in &vol_mids {
        articles.remove(mid);
    }
    let payload_mids = collect_file_message_ids(&nzb_xml, "payload.bin");
    assert_eq!(payload_mids.len(), 4);

    // --- Part A: Failed job normal Retry ---
    {
        let nntp_state = Arc::new(MockNntpState::default());
        nntp_state.insert_articles(articles.clone());
        let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

        let base_dir = tmp.path().join("legacy_retry");
        let mut cfg = Config::with_base_dir(&base_dir);
        cfg.servers = vec![local_srv("sim", nntp.addr.port(), 2, 0)];
        let engine = NzbEngine::new(cfg).unwrap();

        let add = engine
            .add_nzb_bytes(
                "legacy-retry.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("legacy_retry_job".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();
        let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
        std::fs::create_dir_all(&job.work_dir).unwrap();

        // Simulate pre-fix state: segment 1 of payload.bin was already verified on disk,
        // legacy.vol31-63.par2 was misclassified as is_par2_recovery=0 and failed, failing the job.
        let mut partial = vec![0u8; payload.len()];
        partial[..slice_size].copy_from_slice(&payload[..slice_size]);
        std::fs::write(job.work_dir.join("payload.bin"), &partial).unwrap();

        let seg1_crc = crc32fast::hash(&payload[..slice_size]);
        let db_files = engine.store.get_job_files(&nzo_id).unwrap();
        let payload_fidx = db_files
            .iter()
            .find(|f| f.filename == "payload.bin")
            .unwrap()
            .file_index;
        let vol_fidx = db_files
            .iter()
            .find(|f| f.filename == "legacy.vol31-63.par2")
            .unwrap()
            .file_index;

        engine
            .store
            .mark_segments_verified_batch(
                &nzo_id,
                payload_fidx,
                &[(1, 0, slice_size as u64, seg1_crc)],
                slice_size as u64,
            )
            .unwrap();
        engine
            .store
            .update_job_file_meta(
                &nzo_id,
                payload_fidx,
                Some(payload.len() as u64),
                Some(crc32fast::hash(&payload)),
                false,
            )
            .unwrap();

        // Directly corrupt job_files.is_par2_recovery = 0 and fail job via rusqlite
        {
            let raw_conn = rusqlite::Connection::open(engine.store.db_path()).unwrap();
            raw_conn
                .execute(
                    "UPDATE job_files SET is_par2_recovery = 0 WHERE nzo_id = ?1 AND file_index = ?2",
                    rusqlite::params![nzo_id, vol_fidx as i64],
                )
                .unwrap();
            raw_conn
                .execute(
                    "UPDATE job_segments SET state = 'failed', attempts = 1 WHERE nzo_id = ?1 AND file_index = ?2",
                    rusqlite::params![nzo_id, vol_fidx as i64],
                )
                .unwrap();
            raw_conn
                .execute(
                    "UPDATE jobs SET status = 'Failed', fail_message = 'Download failed - Not on your server(s)' WHERE nzo_id = ?1",
                    rusqlite::params![nzo_id],
                )
                .unwrap();
        }

        // Normal Retry (no replacement NZB) must reclassify vol31-63, preserve verified seg 1, and complete!
        let retried = engine.retry_job(&nzo_id, None, None).unwrap();
        assert!(retried);

        let files_after_retry = engine.store.get_job_files(&nzo_id).unwrap();
        let vol_after = files_after_retry
            .iter()
            .find(|f| f.filename == "legacy.vol31-63.par2")
            .unwrap();
        assert!(
            vol_after.is_par2_recovery,
            "normal Retry must reclassify legacy.vol31-63.par2 as is_par2_recovery=true"
        );
        let payload_segs = engine
            .store
            .get_file_segments(&nzo_id, payload_fidx)
            .unwrap();
        assert_eq!(
            payload_segs[0].state,
            SegmentState::Verified,
            "already-verified segment 1 must be preserved across normal Retry"
        );

        engine.run_until_idle().await.unwrap();

        let done = engine.store.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(done.status, JobStatus::Completed);
        assert_eq!(
            sha256_hex(&read_published_payload(&done.final_dir.unwrap())),
            expected_sha
        );

        let requested: HashSet<String> = nntp_state.requested_ids.lock().iter().cloned().collect();
        assert!(
            !requested.contains(&payload_mids[0]),
            "already-verified segment 1 must NOT be re-requested on Retry"
        );
        for mid in &vol_mids {
            assert!(!requested.contains(mid));
        }

        nntp.shutdown();
    }

    // --- Part B: Old Queued job restart read-back ---
    {
        let nntp_state = Arc::new(MockNntpState::default());
        nntp_state.insert_articles(articles);
        let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

        let base_dir = tmp.path().join("legacy_restart");
        let make_cfg = || {
            let mut cfg = Config::with_base_dir(&base_dir);
            cfg.servers = vec![local_srv("sim", nntp.addr.port(), 2, 0)];
            cfg
        };

        let (nzo_id, payload_fidx) = {
            let eng1 = NzbEngine::new(make_cfg()).unwrap();
            let add = eng1
                .add_nzb_bytes(
                    "legacy-restart.nzb",
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some("legacy_restart_job".into()),
                        pp: Some(PostProcessLevel::Delete),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let nzo_id = add.nzo_ids[0].clone();
            let job = eng1.store.get_job(&nzo_id).unwrap().unwrap();
            std::fs::create_dir_all(&job.work_dir).unwrap();

            let mut partial = vec![0u8; payload.len()];
            partial[..slice_size].copy_from_slice(&payload[..slice_size]);
            std::fs::write(job.work_dir.join("payload.bin"), &partial).unwrap();

            let db_files = eng1.store.get_job_files(&nzo_id).unwrap();
            let payload_fidx = db_files
                .iter()
                .find(|f| f.filename == "payload.bin")
                .unwrap()
                .file_index;
            let vol_fidx = db_files
                .iter()
                .find(|f| f.filename == "legacy.vol31-63.par2")
                .unwrap()
                .file_index;

            eng1.store
                .mark_segments_verified_batch(
                    &nzo_id,
                    payload_fidx,
                    &[(1, 0, slice_size as u64, crc32fast::hash(&payload[..slice_size]))],
                    slice_size as u64,
                )
                .unwrap();
            eng1.store
                .update_job_file_meta(
                    &nzo_id,
                    payload_fidx,
                    Some(payload.len() as u64),
                    Some(crc32fast::hash(&payload)),
                    false,
                )
                .unwrap();

            let raw_conn = rusqlite::Connection::open(eng1.store.db_path()).unwrap();
            raw_conn
                .execute(
                    "UPDATE job_files SET is_par2_recovery = 0 WHERE nzo_id = ?1 AND file_index = ?2",
                    rusqlite::params![nzo_id, vol_fidx as i64],
                )
                .unwrap();

            (nzo_id, payload_fidx)
        };

        // Restart: opening a fresh NzbEngine/StateStore reconciles persisted is_par2_recovery flags
        let eng2 = NzbEngine::new(make_cfg()).unwrap();
        let files_reopened = eng2.store.get_job_files(&nzo_id).unwrap();
        let vol_reopened = files_reopened
            .iter()
            .find(|f| f.filename == "legacy.vol31-63.par2")
            .unwrap();
        assert!(
            vol_reopened.is_par2_recovery,
            "restart read-back must reclassify legacy.vol31-63.par2 as is_par2_recovery=true"
        );
        let segs_reopened = eng2
            .store
            .get_file_segments(&nzo_id, payload_fidx)
            .unwrap();
        assert_eq!(segs_reopened[0].state, SegmentState::Verified);

        eng2.run_until_idle().await.unwrap();
        let done = eng2.store.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(done.status, JobStatus::Completed);
        assert_eq!(
            sha256_hex(&read_published_payload(&done.final_dir.unwrap())),
            expected_sha
        );

        let requested: HashSet<String> = nntp_state.requested_ids.lock().iter().cloned().collect();
        assert!(
            !requested.contains(&payload_mids[0]),
            "already-verified segment 1 must remain preserved across restart"
        );
        nntp.shutdown();
    }
}

/// End-to-end verification of NNTP `502 max number of simultaneous IP addresses reached: 2`:
/// A) Transient 502 recovers on the exact same Message-ID after backoff and completes cleanly.
/// B) Persistent 502 across all sources keeps segments Pending (never Failed/Missing), does NOT
///    fail into history as "Not on your server(s)", enters recoverable timed pause surfacing the
///    provider's verbatim error via API/Web UI, and completes once the limit clears.
/// C) Ordinary credential failure (`502 Authentication failed`) is kept distinct from IP limits
///    and does not mislabel untried segments as missing.
/// D) Genuine `430` missing article continues through the normal missing-block failure path.
#[tokio::test]
async fn test_nntp_502_simultaneous_ip_limit_recovers_pauses_and_contrasts_with_true_430() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();
    let ip_limit_line = "502 max number of simultaneous IP addresses reached: 2";

    // --- Part A: Same Message-ID hits 502 simultaneous IP limit twice, then recovers ---
    {
        let nntp_state = Arc::new(MockNntpState::default());
        nntp_state.insert_articles(fix.articles.clone());
        {
            let mut q = nntp_state.auth_error_queue.lock();
            q.push_back(ip_limit_line.to_string());
            q.push_back(ip_limit_line.to_string());
        }
        let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

        let mut cfg = Config::with_base_dir(tmp.path().join("limit_recover"));
        let mut srv = local_srv("newshosting_sim", nntp.addr.port(), 2, 0);
        srv.username = "alice".into();
        srv.password = "secret".into();
        cfg.servers = vec![srv];
        cfg.max_art_tries = 4;

        let engine = NzbEngine::new(cfg).unwrap();
        engine
            .pool
            .set_connection_limit_backoff_base(Duration::from_millis(15));

        let add = engine
            .add_nzb_bytes(
                "recover502.nzb",
                fix.nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("recover_after_502".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();

        engine.run_until_idle().await.unwrap();

        let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(job.status, JobStatus::Completed);
        assert!(job.fail_message.is_empty());
        assert_eq!(
            sha256_hex(&std::fs::read(job.final_dir.unwrap().join("payload.bin")).unwrap()),
            THREE_PART_SHA256
        );
        assert_eq!(nntp_state.bodies_completed.load(Ordering::SeqCst), 3);
        nntp.shutdown();
    }

    // --- Part B: Persistent 502 simultaneous IP limit pauses recoverably with verbatim provider text ---
    {
        let nntp_state = Arc::new(MockNntpState::default());
        nntp_state.insert_articles(fix.articles.clone());
        *nntp_state.auth_error_always.lock() = Some(ip_limit_line.to_string());
        let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

        let mut cfg = Config::with_base_dir(tmp.path().join("limit_persistent"));
        cfg.api_key = "testkey".into();
        let mut srv = local_srv("newshosting_sim", nntp.addr.port(), 4, 0);
        srv.username = "alice".into();
        srv.password = "secret".into();
        cfg.servers = vec![srv];
        cfg.max_art_tries = 2;

        let engine = NzbEngine::new(cfg).unwrap();
        engine
            .pool
            .set_connection_limit_backoff_base(Duration::from_millis(15));

        let add = engine
            .add_nzb_bytes(
                "persistent502.nzb",
                fix.nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("persistent_502_job".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();

        // Execute one download scheduling pass
        let handled = engine.download_next_job().await.unwrap();
        assert!(handled);

        // Job must stay Queued (NOT Failed into history!) and all 3 segments must stay Pending
        let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(job.status, JobStatus::Queued);
        assert!(
            job.fail_message.contains(ip_limit_line),
            "job recoverable status must include verbatim provider 502 message, got: {}",
            job.fail_message
        );
        assert!(
            engine.store.get_history_item(&nzo_id).unwrap().is_none(),
            "temporary 502 limit must NOT fail the job into history"
        );
        let segs = engine.store.get_file_segments(&nzo_id, 0).unwrap();
        assert_eq!(segs.len(), 3);
        for seg in &segs {
            assert_eq!(
                seg.state,
                SegmentState::Pending,
                "untried segment {} must remain Pending, not Missing/Failed",
                seg.seg_number
            );
        }

        // Global queue is in a timed recoverable pause (no busy-loop reconnect)
        let diag = engine.diagnostics();
        assert!(diag.global_paused);
        assert!(diag.pause_remaining_secs >= 1);
        assert!(diag
            .last_pause_reason
            .as_deref()
            .unwrap_or("")
            .contains(ip_limit_line));

        // Calling download_next_job again immediately must NOT reconnect while paused/backing off
        let sessions_before = nntp_state.sessions_opened.load(Ordering::SeqCst);
        assert!(!engine.download_next_job().await.unwrap());
        assert_eq!(
            nntp_state.sessions_opened.load(Ordering::SeqCst),
            sessions_before,
            "must not busy-loop reconnect during recoverable backoff"
        );

        // Verify Web UI / API endpoints surface the recoverable pause reason, slot status & servererror
        let (addr, srv_handle) = spawn_http_server(engine.clone(), "127.0.0.1:0")
            .await
            .unwrap();
        let client = reqwest::Client::new();
        let q_json: serde_json::Value = client
            .get(format!("http://{addr}/api?mode=queue&apikey=testkey"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(q_json["queue"]["paused"], serde_json::json!(true));
        assert!(q_json["queue"]["pause_reason"]
            .as_str()
            .unwrap_or("")
            .contains(ip_limit_line));
        assert!(q_json["queue"]["slots"][0]["fail_message"]
            .as_str()
            .unwrap_or("")
            .contains(ip_limit_line));

        let st_json: serde_json::Value = client
            .get(format!("http://{addr}/api?mode=fullstatus&apikey=testkey"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(st_json["status"]["servers"][0]["servererror"]
            .as_str()
            .unwrap_or("")
            .contains(ip_limit_line));

        // Verify server connection test categorizes 502 simultaneous IP limit separately from auth_failed
        let test_res = engine
            .test_server_connection(&engine.config_snapshot().servers[0])
            .await;
        assert!(!test_res.ok);
        assert_eq!(test_res.category, "connection_limit");
        assert!(test_res.message.contains(ip_limit_line));

        // Now clear the 502 limit on the server, resume global queue, and confirm clean completion!
        *nntp_state.auth_error_always.lock() = None;
        engine.resume_global().await;
        engine.run_until_idle().await.unwrap();

        let done = engine.store.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(done.status, JobStatus::Completed);
        assert!(done.fail_message.is_empty());
        assert_eq!(
            sha256_hex(&std::fs::read(done.final_dir.unwrap().join("payload.bin")).unwrap()),
            THREE_PART_SHA256
        );

        srv_handle.abort();
        nntp.shutdown();
    }

    // --- Part C: Ordinary credential error (502 Authentication failed) is distinct from IP limit ---
    {
        let nntp_state = Arc::new(MockNntpState::default());
        nntp_state.insert_articles(fix.articles.clone());
        *nntp_state.auth_error_always.lock() = Some("502 Authentication failed".to_string());
        let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

        let mut cfg = Config::with_base_dir(tmp.path().join("auth_error"));
        let mut srv = local_srv("bad_creds_sim", nntp.addr.port(), 2, 0);
        srv.username = "alice".into();
        srv.password = "wrong".into();
        cfg.servers = vec![srv];

        let engine = NzbEngine::new(cfg).unwrap();
        let test_res = engine
            .test_server_connection(&engine.config_snapshot().servers[0])
            .await;
        assert!(!test_res.ok);
        assert_eq!(test_res.category, "auth_failed");

        let add = engine
            .add_nzb_bytes(
                "authfail.nzb",
                fix.nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("auth_fail_job".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();

        engine.download_next_job().await.unwrap();

        let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(job.status, JobStatus::Queued);
        assert!(job.fail_message.contains("502 Authentication failed"));
        let diag = engine.diagnostics();
        assert!(diag.global_paused);
        assert_eq!(
            diag.pause_remaining_secs, 0,
            "credential error should pause until fixed rather than timed auto-retry"
        );
        let segs = engine.store.get_file_segments(&nzo_id, 0).unwrap();
        assert!(segs.iter().all(|s| s.state == SegmentState::Pending));
        nntp.shutdown();
    }

    // --- Part D: True 430 missing article contrast ---
    {
        let nntp_state = Arc::new(MockNntpState::default());
        nntp_state.insert_articles(fix.articles.clone());
        nntp_state.push_script("part2@nzbrush.invalid", ScriptedResponse::NotFound430);
        nntp_state.articles.lock().remove("part2@nzbrush.invalid");
        let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

        let mut cfg = Config::with_base_dir(tmp.path().join("true_430"));
        cfg.servers = vec![local_srv("sim", nntp.addr.port(), 2, 0)];
        let engine = NzbEngine::new(cfg).unwrap();

        let add = engine
            .add_nzb_bytes(
                "true430.nzb",
                fix.nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("true_430_job".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();

        engine.run_until_idle().await.unwrap();

        let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(job.status, JobStatus::Failed);
        assert_eq!(job.fail_message, "Download failed - Not on your server(s)");
        let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
        assert_eq!(hist.status, "Failed");
        assert_eq!(hist.fail_message, "Download failed - Not on your server(s)");
        let segs = engine.store.get_file_segments(&nzo_id, 0).unwrap();
        assert_eq!(segs[1].state, SegmentState::Missing);
        assert!(!engine.is_global_paused());
        nntp.shutdown();
    }
}

/// Verifies a Force-priority job hitting authentication failure pauses cleanly without
/// busy-looping reconnects or spamming notifications/warnings, and resumes once credentials
/// are updated live via `upsert_server`.
#[tokio::test]
async fn test_force_priority_job_with_auth_failure_does_not_busy_loop() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    let nntp_state = Arc::new(MockNntpState::default());
    nntp_state.insert_articles(fix.articles.clone());
    *nntp_state.auth_error_always.lock() = Some("502 Authentication failed".to_string());
    let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("force_auth"));
    cfg.notifications = vec![NotificationChannel {
        name: "pause_audit_webhook".into(),
        enabled: true,
        kind: NotificationChannelKind::Webhook {
            url: "http://127.0.0.1:1/unreachable".into(),
            headers: std::collections::HashMap::new(),
        },
        events: vec![NotifyEvent::PauseResume],
        categories: vec![],
    }];
    let mut srv = local_srv("primary_auth", nntp.addr.port(), 4, 0);
    srv.username = "alice".into();
    srv.password = "wrong".into();
    cfg.servers = vec![srv.clone()];
    let engine = NzbEngine::new(cfg).unwrap();

    let add = engine
        .add_nzb_bytes(
            "force-auth.nzb",
            fix.nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("force_auth_job".into()),
                priority: Some(Priority::Force),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    let mut loop_iterations = 0usize;
    for _ in 0..20 {
        if !engine.download_next_job().await.unwrap() {
            break;
        }
        loop_iterations += 1;
    }

    assert_eq!(
        loop_iterations, 1,
        "Force-priority job must pause after a single auth-failure pass instead of busy-looping"
    );
    assert!(
        nntp_state.sessions_opened.load(Ordering::SeqCst) <= 4,
        "auth failure must not storm sessions (got {})",
        nntp_state.sessions_opened.load(Ordering::SeqCst)
    );
    assert!(engine.is_global_paused());
    let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(job.status, JobStatus::Queued);
    assert!(job.fail_message.contains("502 Authentication failed"));
    assert_eq!(engine.store.list_warnings().unwrap().len(), 1);
    assert_eq!(engine.notification_records().len(), 1);

    // Fix credentials via live `upsert_server`: Force job should immediately become runnable
    // and complete with exact payload SHA-256 and cleared transient warnings.
    *nntp_state.auth_error_always.lock() = None;
    srv.password = "correct".into();
    engine.upsert_server(srv);
    engine.run_until_idle().await.unwrap();

    let done = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(done.status, JobStatus::Completed);
    assert!(done.fail_message.is_empty());
    assert!(done.warnings.is_empty());
    assert_eq!(
        sha256_hex(&std::fs::read(done.final_dir.unwrap().join("payload.bin")).unwrap()),
        THREE_PART_SHA256
    );
    nntp.shutdown();
}

/// Verifies that when a healthy primary returns `430` (missing article) and a lower-priority
/// backup (whether `optional=true` or `optional=false`) returns `502 Authentication failed`,
/// the backup is disabled with a warning while the queue is NOT paused and the missing article
/// proceeds through the normal missing-block path.
#[tokio::test]
async fn test_healthy_primary_430_with_optional_or_backup_auth_failure_does_not_pause_queue() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    for backup_optional in [true, false] {
        let primary_state = Arc::new(MockNntpState::default());
        primary_state.insert_articles(fix.articles.clone());
        primary_state.articles.lock().remove("part2@nzbrush.invalid");
        let primary = MockNntpServer::start_plain(primary_state.clone()).await;

        let backup_state = Arc::new(MockNntpState::default());
        *backup_state.auth_error_always.lock() = Some("502 Authentication failed".to_string());
        let backup = MockNntpServer::start_plain(backup_state.clone()).await;

        let mut cfg = Config::with_base_dir(
            tmp.path()
                .join(format!("primary_430_backup_auth_{backup_optional}")),
        );
        let srv_primary = local_srv("primary", primary.addr.port(), 2, 0);
        let mut srv_backup = local_srv("backup_bad_auth", backup.addr.port(), 2, 1);
        srv_backup.optional = backup_optional;
        srv_backup.username = "bob".into();
        srv_backup.password = "wrong".into();
        cfg.servers = vec![srv_primary, srv_backup];

        let engine = NzbEngine::new(cfg).unwrap();
        let add = engine
            .add_nzb_bytes(
                "missing-with-bad-backup.nzb",
                fix.nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("missing_backup_opt_{backup_optional}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();

        engine.run_until_idle().await.unwrap();

        assert!(
            !engine.is_global_paused(),
            "backup auth failure (optional={backup_optional}) must not freeze global queue when primary returned healthy 430"
        );
        let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(job.status, JobStatus::Failed);
        assert_eq!(job.fail_message, "Download failed - Not on your server(s)");
        let segs = engine.store.get_file_segments(&nzo_id, 0).unwrap();
        assert_eq!(segs[1].state, SegmentState::Missing);

        let warnings = engine.store.list_warnings().unwrap();
        assert!(
            warnings
                .iter()
                .any(|w| w.text.contains("backup_bad_auth")
                    && w.text.contains("502 Authentication failed")),
            "backup auth warning should be recorded (optional={backup_optional}), got {:?}",
            warnings
        );

        primary.shutdown();
        backup.shutdown();
    }
}

/// Verifies that when a non-optional primary provider fails authentication (`502 Authentication failed`)
/// and a backup returns `430`, the job is NOT misreported as `"Download failed - Not on your server(s)"`;
/// instead the queue pauses with the primary's verbatim credential error and segments remain `Pending`.
#[tokio::test]
async fn test_primary_auth_failure_with_backup_430_surfaces_auth_error_not_missing() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    let primary_state = Arc::new(MockNntpState::default());
    primary_state.insert_articles(fix.articles.clone());
    *primary_state.auth_error_always.lock() = Some("502 Authentication failed".to_string());
    let primary = MockNntpServer::start_plain(primary_state.clone()).await;

    // Backup only has parts 1 and 3, missing part 2 (430)
    let backup_state = Arc::new(MockNntpState::default());
    backup_state.insert_articles(fix.articles.clone());
    backup_state.articles.lock().remove("part2@nzbrush.invalid");
    let backup = MockNntpServer::start_plain(backup_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("primary_auth_backup_430"));
    let mut srv_primary = local_srv("primary_auth_fail", primary.addr.port(), 2, 0);
    srv_primary.username = "alice".into();
    srv_primary.password = "wrong".into();
    let srv_backup = local_srv("backup_incomplete", backup.addr.port(), 2, 1);
    cfg.servers = vec![srv_primary.clone(), srv_backup];

    let engine = NzbEngine::new(cfg).unwrap();
    let add = engine
        .add_nzb_bytes(
            "primary-auth-backup-430.nzb",
            fix.nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("primary_auth_backup_430_job".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    engine.download_next_job().await.unwrap();

    let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        job.status,
        JobStatus::Queued,
        "must pause recoverably instead of failing as missing articles"
    );
    assert!(
        job.fail_message.contains("primary_auth_fail")
            && job.fail_message.contains("502 Authentication failed"),
        "expected primary verbatim auth error, got {:?}",
        job.fail_message
    );
    assert!(engine.is_global_paused());
    let segs = engine.store.get_file_segments(&nzo_id, 0).unwrap();
    assert_eq!(
        segs[1].state,
        SegmentState::Pending,
        "missing segment on backup must remain Pending while primary failed auth"
    );

    // Fix primary auth and resume -> completes cleanly!
    *primary_state.auth_error_always.lock() = None;
    srv_primary.password = "fixed".into();
    engine.upsert_server(srv_primary);
    engine.resume_global().await;
    engine.run_until_idle().await.unwrap();

    let done = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(done.status, JobStatus::Completed);
    assert_eq!(
        sha256_hex(&std::fs::read(done.final_dir.unwrap().join("payload.bin")).unwrap()),
        THREE_PART_SHA256
    );
    primary.shutdown();
    backup.shutdown();
}

/// Verifies that a `Required` server hitting a transient `502` simultaneous IP limit enters a
/// recoverable timed pause (without falling over to lower-priority fill servers) and completes
/// cleanly once the limit clears.
#[tokio::test]
async fn test_required_server_transient_502_limit_recovers_via_timed_pause() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();
    let ip_limit_line = "502 max number of simultaneous IP addresses reached: 2";

    let req_state = Arc::new(MockNntpState::default());
    req_state.insert_articles(fix.articles.clone());
    *req_state.auth_error_always.lock() = Some(ip_limit_line.to_string());
    let req_srv = MockNntpServer::start_plain(req_state.clone()).await;

    let fill_state = Arc::new(MockNntpState::default());
    fill_state.insert_articles(fix.articles.clone());
    let fill_srv = MockNntpServer::start_plain(fill_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("required_502_limit"));
    let mut srv_req = local_srv("required_primary", req_srv.addr.port(), 2, 0);
    srv_req.required = true;
    srv_req.username = "alice".into();
    srv_req.password = "secret".into();
    let srv_fill = local_srv("fill_backup", fill_srv.addr.port(), 2, 1);
    cfg.servers = vec![srv_req, srv_fill];

    let engine = NzbEngine::new(cfg).unwrap();
    engine
        .pool
        .set_connection_limit_backoff_base(Duration::from_millis(15));

    let add = engine
        .add_nzb_bytes(
            "required-limit.nzb",
            fix.nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("required_limit_job".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    engine.download_next_job().await.unwrap();

    let diag = engine.diagnostics();
    assert!(diag.global_paused);
    assert!(
        diag.pause_remaining_secs >= 1,
        "Required server hitting temporary 502 limit must enter timed recoverable pause, got diag={diag:?}"
    );
    assert_eq!(
        fill_state.sessions_opened.load(Ordering::SeqCst),
        0,
        "Required server limit must NOT fail over to lower-priority fill server"
    );
    let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(job.status, JobStatus::Queued);
    assert!(job.fail_message.contains(ip_limit_line));

    // Clear limit, wait for timed pause expiry, and confirm automatic recovery
    *req_state.auth_error_always.lock() = None;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(engine.check_timed_pause_expiry());
    engine.run_until_idle().await.unwrap();

    let done = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(done.status, JobStatus::Completed);
    assert_eq!(fill_state.sessions_opened.load(Ordering::SeqCst), 0);
    assert_eq!(
        sha256_hex(&std::fs::read(done.final_dir.unwrap().join("payload.bin")).unwrap()),
        THREE_PART_SHA256
    );
    req_srv.shutdown();
    fill_srv.shutdown();
}

/// Verifies that persistent 502 simultaneous IP limits escalate timed pause intervals across
/// auto-retry rounds, deduplicate warnings/notifications for the same provider+reason, and
/// transition to manual-resume pause once auto-retry rounds are exhausted.
#[tokio::test]
async fn test_persistent_502_limit_escalates_backoff_dedups_warnings_and_caps_auto_retries() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();
    let ip_limit_line = "502 max number of simultaneous IP addresses reached: 2";

    let nntp_state = Arc::new(MockNntpState::default());
    nntp_state.insert_articles(fix.articles.clone());
    *nntp_state.auth_error_always.lock() = Some(ip_limit_line.to_string());
    let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("persistent_502_escalate"));
    cfg.notifications = vec![NotificationChannel {
        name: "pause_audit_webhook".into(),
        enabled: true,
        kind: NotificationChannelKind::Webhook {
            url: "http://127.0.0.1:1/unreachable".into(),
            headers: std::collections::HashMap::new(),
        },
        events: vec![NotifyEvent::PauseResume],
        categories: vec![],
    }];
    let mut srv = local_srv("escalate_srv", nntp.addr.port(), 2, 0);
    srv.username = "alice".into();
    srv.password = "secret".into();
    cfg.servers = vec![srv];
    cfg.max_art_tries = 1;

    let engine = NzbEngine::new(cfg).unwrap();
    engine
        .pool
        .set_connection_limit_backoff_base(Duration::from_millis(10));

    let add = engine
        .add_nzb_bytes(
            "escalate.nzb",
            fix.nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("escalate_job".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    let mut observed_pauses = Vec::new();
    let mut hit_manual_resume = false;
    for _ in 0..10 {
        let ran = engine.download_next_job().await.unwrap();
        assert!(ran);
        let diag = engine.diagnostics();
        assert!(diag.global_paused);
        if diag.pause_remaining_secs == 0 {
            hit_manual_resume = true;
            break;
        }
        observed_pauses.push(diag.pause_remaining_secs);
        // Simulate timed pause expiry without sleeping for minutes by expiring the pause timer
        // through the same auto-retry path (`clear_provider_backoffs_for_auto_retry` via `pause_global_for(1)` -> expiry).
        // Wait: test real escalation directly by waiting for the first short timer, and for later rounds
        // calling `pause_global_for(0)` would reset rounds, so instead force-expire via 1s wait on round 1
        // and verify strict growth on rounds 1 -> 2 -> 3!
        if observed_pauses.len() == 1 {
            tokio::time::sleep(Duration::from_millis(1100)).await;
            assert!(engine.check_timed_pause_expiry());
        } else if observed_pauses.len() == 2 {
            tokio::time::sleep(Duration::from_millis(2100)).await;
            assert!(engine.check_timed_pause_expiry());
        } else {
            break;
        }
    }

    assert!(
        !hit_manual_resume && observed_pauses.len() >= 3,
        "expected at least 3 escalating auto-retry rounds, got {:?} (manual={hit_manual_resume})",
        observed_pauses
    );
    assert!(
        observed_pauses[1] > observed_pauses[0] && observed_pauses[2] > observed_pauses[1],
        "pause intervals must strictly escalate across persistent 502 rounds, got {:?}",
        observed_pauses
    );
    assert_eq!(
        engine.store.list_warnings().unwrap().len(),
        1,
        "repeated identical 502 pauses must deduplicate store warnings"
    );
    assert_eq!(
        engine.notification_records().len(),
        1,
        "repeated identical 502 pauses must deduplicate pause notifications"
    );
    let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(job.warnings.len(), 1);

    // Exhaust remaining auto-retry rounds via direct backoff helper to confirm manual-resume cap
    for _ in 0..8 {
        let _ = engine.pool.next_escalated_pause_for_server_name("escalate_srv");
    }
    let (_, manual_required, _) = engine
        .pool
        .next_escalated_pause_for_server_name("escalate_srv");
    assert!(
        manual_required,
        "persistent 502 rounds must cap auto-retries and require manual resume"
    );
    nntp.shutdown();
}

/// Verifies on-demand PAR2 recovery volume fetching during post-processing when the primary
/// server is in temporary 502 backoff and the backup server lacks the recovery volume (`430`):
/// the job MUST pause recoverably in `Verifying` instead of failing PAR2 repair as unrepairable,
/// and then fetch, repair, and complete cleanly once the primary recovers.
#[tokio::test]
async fn test_par2_recovery_fetch_during_primary_backoff_does_not_fail_on_backup_430() {
    let tmp = TempDir::new().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let slice_size = 16_384usize;
    let payload = make_deterministic_payload(6 * slice_size);
    let expected_sha = sha256_hex(&payload);
    let payload_path = src_dir.join("payload.bin");
    std::fs::write(&payload_path, &payload).unwrap();

    let par2_paths =
        create_par2_set(&[payload_path], &src_dir, "recover", slice_size as u64, &[(0, 2)])
            .unwrap();
    let idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let vol_bytes = std::fs::read(&par2_paths[1]).unwrap();

    let files: Vec<(&str, &[u8])> = vec![
        ("recover.par2", idx_bytes.as_slice()),
        ("payload.bin", payload.as_slice()),
        ("recover.vol00-02.par2", vol_bytes.as_slice()),
    ];
    let (nzb_xml, all_articles) = build_nzb_for_files(
        "par2-backoff",
        &files,
        slice_size,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );
    let payload_mids = collect_file_message_ids(&nzb_xml, "payload.bin");
    let vol_mids = collect_file_message_ids(&nzb_xml, "recover.vol00-02.par2");
    assert_eq!(payload_mids.len(), 6);
    assert!(!vol_mids.is_empty());

    // Primary has everything EXCEPT payload segment 2 (so PAR2 repair is genuinely needed),
    // and primary IS the only server that holds the recovery volume!
    let primary_state = Arc::new(MockNntpState::default());
    primary_state.insert_articles(all_articles.clone());
    primary_state.articles.lock().remove(&payload_mids[2]);
    let primary = MockNntpServer::start_plain(primary_state.clone()).await;

    // Backup has the base par2 and payload (except seg 2), but does NOT have the recovery volume (430).
    let backup_state = Arc::new(MockNntpState::default());
    backup_state.insert_articles(all_articles);
    backup_state.articles.lock().remove(&payload_mids[2]);
    for mid in &vol_mids {
        backup_state.articles.lock().remove(mid);
    }
    let backup = MockNntpServer::start_plain(backup_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("par2_backoff_recovery"));
    let mut srv_primary = local_srv("primary_par2", primary.addr.port(), 2, 0);
    srv_primary.username = "alice".into();
    srv_primary.password = "secret".into();
    let srv_backup = local_srv("backup_no_vol", backup.addr.port(), 2, 1);
    cfg.servers = vec![srv_primary, srv_backup];
    cfg.max_art_tries = 1;

    let engine = NzbEngine::new(cfg).unwrap();
    engine
        .pool
        .set_connection_limit_backoff_base(Duration::from_millis(15));

    let add = engine
        .add_nzb_bytes(
            "par2-backoff.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("par2_backoff_job".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    // Download phase succeeds (with 1 missing data segment; recovery volume held back for PP).
    assert!(engine.download_next_job().await.unwrap());
    let mid_job = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(mid_job.status, JobStatus::Verifying);

    // Disconnect idle connections and put primary under 502 simultaneous IP limit right before PP!
    engine.pool.disconnect_idle().await;
    *primary_state.auth_error_always.lock() =
        Some("502 max number of simultaneous IP addresses reached: 2".to_string());

    // Post-processing attempts on-demand PAR2 recovery fetch; primary hits 502 and backup returns 430.
    // Job must NOT fail as unrepairable — it must pause recoverably in Verifying!
    assert!(engine.postproc_next_job().await.unwrap());
    let paused_job = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        paused_job.status,
        JobStatus::Verifying,
        "PAR2 recovery fetch blocked by primary 502 + backup 430 must stay Verifying, not Failed"
    );
    assert!(engine.is_global_paused());
    assert!(
        !engine.postproc_next_job().await.unwrap(),
        "paused PAR2 job must not busy-loop while provider backoff is active"
    );

    // Primary recovers and timed pause expires -> postproc fetches recovery volume, repairs, and completes!
    *primary_state.auth_error_always.lock() = None;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(engine.check_timed_pause_expiry());
    engine.run_until_idle().await.unwrap();

    let done = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(done.status, JobStatus::Completed);
    assert!(done.fail_message.is_empty());
    assert_eq!(
        sha256_hex(&read_published_payload(&done.final_dir.unwrap())),
        expected_sha
    );

    primary.shutdown();
    backup.shutdown();
}

/// Verifies that an automatic temporary provider limit pause never overwrites or shortens an
/// existing manual indefinite global pause into an auto-expiring timer.
#[tokio::test]
async fn test_temporary_provider_limit_does_not_shorten_existing_manual_pause() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    let nntp_state = Arc::new(MockNntpState::default());
    nntp_state.insert_articles(fix.articles.clone());
    *nntp_state.auth_error_always.lock() =
        Some("502 max number of simultaneous IP addresses reached: 2".to_string());
    let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("manual_pause_preserve"));
    let mut srv = local_srv("limit_srv", nntp.addr.port(), 2, 0);
    srv.username = "alice".into();
    srv.password = "secret".into();
    cfg.servers = vec![srv];
    cfg.max_art_tries = 1;

    let engine = NzbEngine::new(cfg).unwrap();
    engine
        .pool
        .set_connection_limit_backoff_base(Duration::from_millis(15));

    // User manually pauses indefinitely while a Force job still executes and hits a temporary 502 limit.
    engine.pause_global(Some("Manual user pause".into())).await;
    let add = engine
        .add_nzb_bytes(
            "force-during-manual-pause.nzb",
            fix.nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("force_manual_pause_job".into()),
                priority: Some(Priority::Force),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let _nzo_id = add.nzo_ids[0].clone();

    assert!(engine.download_next_job().await.unwrap());

    let diag = engine.diagnostics();
    assert!(diag.global_paused);
    assert!(
        diag.pause_until_ts.is_none(),
        "automatic provider limit backoff must NOT convert an indefinite manual pause into a timed auto-resume"
    );
    assert_eq!(diag.last_pause_reason.as_deref(), Some("Manual user pause"));
    nntp.shutdown();
}

/// Verifies that a single transient `AuthFailed` on a lower-priority or optional backup server
/// does NOT permanently disable it for subsequent jobs (Job 2 probes and completes cleanly),
/// while repeated auth failures on the backup enter bounded cooldown and surface per-job warnings
/// without silently failing or hammering credentials.
#[tokio::test]
async fn test_transient_backup_auth_failure_recovers_on_next_job_and_repeated_failures_cooldown() {
    let tmp = TempDir::new().unwrap();
    let fix1 = build_three_part_fixture();
    let fix2 = build_three_part_fixture();

    // --- Part A: Single transient auth error on backup recovers on Job 2 (both optional=false/true) ---
    for backup_optional in [false, true] {
        let primary_state = Arc::new(MockNntpState::default());
        primary_state.insert_articles(fix1.articles.clone());
        primary_state.articles.lock().remove("part2@nzbrush.invalid");
        let primary = MockNntpServer::start_plain(primary_state.clone()).await;

        let backup_state = Arc::new(MockNntpState::default());
        backup_state.insert_articles(fix1.articles.clone());
        // Only a single transient authentication error during Job 1
        backup_state
            .auth_error_queue
            .lock()
            .push_back("502 Authentication failed".to_string());
        let backup = MockNntpServer::start_plain(backup_state.clone()).await;

        let mut cfg = Config::with_base_dir(
            tmp.path()
                .join(format!("backup_transient_auth_{backup_optional}")),
        );
        let srv_primary = local_srv("primary", primary.addr.port(), 2, 0);
        let mut srv_backup = local_srv("backup", backup.addr.port(), 1, 1);
        srv_backup.optional = backup_optional;
        srv_backup.username = "bob".into();
        srv_backup.password = "secret".into();
        cfg.servers = vec![srv_primary, srv_backup];
        let engine = NzbEngine::new(cfg).unwrap();

        // Job 1 hits primary 430 + backup's single transient auth error -> Job 1 fails, queue stays unpaused
        let add1 = engine
            .add_nzb_bytes(
                "job1.nzb",
                fix1.nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("job1_opt_{backup_optional}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo1 = add1.nzo_ids[0].clone();
        engine.run_until_idle().await.unwrap();
        assert!(!engine.is_global_paused());
        assert_eq!(engine.store.get_job(&nzo1).unwrap().unwrap().status, JobStatus::Failed);
        let sessions_after_job1 = backup_state.sessions_opened.load(Ordering::SeqCst);
        assert_eq!(sessions_after_job1, 1);

        // Job 2 starts immediately: backup MUST be probed again, authenticate cleanly, and supply part2!
        let add2 = engine
            .add_nzb_bytes(
                "job2.nzb",
                fix2.nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("job2_opt_{backup_optional}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo2 = add2.nzo_ids[0].clone();
        engine.run_until_idle().await.unwrap();

        let job2 = engine.store.get_job(&nzo2).unwrap().unwrap();
        assert_eq!(
            job2.status,
            JobStatus::Completed,
            "Job 2 must recover via backup after transient Job 1 auth error (optional={backup_optional})"
        );
        assert!(
            backup_state.sessions_opened.load(Ordering::SeqCst) > sessions_after_job1,
            "backup must be probed on Job 2"
        );
        assert_eq!(
            sha256_hex(&std::fs::read(job2.final_dir.unwrap().join("payload.bin")).unwrap()),
            THREE_PART_SHA256
        );

        primary.shutdown();
        backup.shutdown();
    }

    // --- Part B: Persistent wrong credentials on backup enter cooldown after 2nd failure with per-job warning ---
    {
        let primary_state = Arc::new(MockNntpState::default());
        primary_state.insert_articles(fix1.articles.clone());
        primary_state.articles.lock().remove("part2@nzbrush.invalid");
        let primary = MockNntpServer::start_plain(primary_state.clone()).await;

        let backup_state = Arc::new(MockNntpState::default());
        *backup_state.auth_error_always.lock() = Some("502 Authentication failed".to_string());
        let backup = MockNntpServer::start_plain(backup_state.clone()).await;

        let mut cfg = Config::with_base_dir(tmp.path().join("backup_persistent_auth_cooldown"));
        let srv_primary = local_srv("primary", primary.addr.port(), 2, 0);
        let mut srv_backup = local_srv("backup_bad", backup.addr.port(), 1, 1);
        srv_backup.username = "bob".into();
        srv_backup.password = "wrong".into();
        cfg.servers = vec![srv_primary, srv_backup];
        let engine = NzbEngine::new(cfg).unwrap();

        for idx in 1..=3 {
            let add = engine
                .add_nzb_bytes(
                    &format!("persist_{idx}.nzb"),
                    fix1.nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("persist_job_{idx}")),
                        pp: Some(PostProcessLevel::Delete),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let nzo = add.nzo_ids[0].clone();
            engine.run_until_idle().await.unwrap();
            assert!(!engine.is_global_paused());
            let j = engine.store.get_job(&nzo).unwrap().unwrap();
            assert_eq!(j.status, JobStatus::Failed);
            assert!(
                j.warnings.iter().any(|w| w.contains("backup_bad")),
                "job {idx} must record a per-job warning when backup auth fails or is in cooldown, got {:?}",
                j.warnings
            );
        }

        // Only Job 1 and Job 2 probed backup_bad; Job 3 skipped it during cooldown (no lockout storm!)
        assert_eq!(
            backup_state.sessions_opened.load(Ordering::SeqCst),
            2,
            "persistent bad backup credentials must cool down after 2nd failure instead of hammering every job"
        );

        primary.shutdown();
        backup.shutdown();
    }
}

/// Verifies that bad-password replies containing "try again" still classify as `AuthFailed`
/// (pausing cleanly with bounded sessions, never storming logins or failing the job as missing),
/// while explicit temporary auth-backend unavailability pauses recoverably on a timer and resumes
/// cleanly without marking segments failed.
#[tokio::test]
async fn test_auth_errors_with_try_again_pause_without_retry_storm_and_temp_outage_recovers() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    // Bad-password / account-lockout phrases containing "try again" MUST pause for credential fix
    // with strictly bounded sessions and NEVER mark segments failed or move job to Failed.
    for (idx, line) in [
        "481 Authentication failed, please try again",
        "481 Invalid username or password, please try again",
        "502 Login incorrect, try again",
        "502 Account temporarily locked, try again in 30 minutes",
    ]
    .into_iter()
    .enumerate()
    {
        let nntp_state = Arc::new(MockNntpState::default());
        nntp_state.insert_articles(fix.articles.clone());
        *nntp_state.auth_error_always.lock() = Some(line.to_string());
        let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

        let mut cfg = Config::with_base_dir(tmp.path().join(format!("bad_pw_try_again_{idx}")));
        let mut srv = local_srv("primary", nntp.addr.port(), 2, 0);
        srv.username = "u".into();
        srv.password = "wrong".into();
        cfg.servers = vec![srv];
        let engine = NzbEngine::new(cfg).unwrap();

        let add = engine
            .add_nzb_bytes(
                "badpw.nzb",
                fix.nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("badpw_job_{idx}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();

        engine.run_until_idle().await.unwrap();

        let sessions = nntp_state.sessions_opened.load(Ordering::SeqCst);
        assert!(
            sessions <= 4,
            "reply '{line}' must NOT cause an auth retry storm (got {sessions} sessions)"
        );
        let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            job.status,
            JobStatus::Queued,
            "reply '{line}' must keep job Queued rather than Failed"
        );
        let diag = engine.diagnostics();
        assert!(diag.global_paused);
        assert_eq!(
            diag.pause_remaining_secs, 0,
            "reply '{line}' must enter credential pause requiring user fix"
        );
        let segs = engine.store.get_file_segments(&nzo_id, 0).unwrap();
        assert!(segs.iter().all(|s| s.state == SegmentState::Pending));

        nntp.shutdown();
    }

    // Explicit temporary auth backend unavailability enters timed recoverable pause (NOT Failed!)
    // and completes cleanly once the auth service returns.
    {
        let nntp_state = Arc::new(MockNntpState::default());
        nntp_state.insert_articles(fix.articles.clone());
        *nntp_state.auth_error_always.lock() =
            Some("481 Authentication temporarily unavailable, try again later".to_string());
        let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

        let mut cfg = Config::with_base_dir(tmp.path().join("temp_auth_outage"));
        let mut srv = local_srv("primary", nntp.addr.port(), 2, 0);
        srv.username = "u".into();
        srv.password = "p".into();
        cfg.servers = vec![srv];
        cfg.max_art_tries = 2;
        let engine = NzbEngine::new(cfg).unwrap();
        engine
            .pool
            .set_connection_limit_backoff_base(Duration::from_millis(15));

        let add = engine
            .add_nzb_bytes(
                "temp-auth.nzb",
                fix.nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("temp_auth_outage_job".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();

        engine.download_next_job().await.unwrap();

        let sessions = nntp_state.sessions_opened.load(Ordering::SeqCst);
        assert!(
            sessions <= 6,
            "temporary auth outage must stay bounded via provider backoff (got {sessions})"
        );
        let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(job.status, JobStatus::Queued);
        let diag = engine.diagnostics();
        assert!(diag.global_paused);
        assert!(
            diag.pause_remaining_secs >= 1,
            "temporary auth backend outage must enter timed recoverable pause"
        );
        let segs = engine.store.get_file_segments(&nzo_id, 0).unwrap();
        assert!(segs.iter().all(|s| s.state == SegmentState::Pending));

        // Backend recovers -> timed expiry auto-resumes and completes cleanly
        *nntp_state.auth_error_always.lock() = None;
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(engine.check_timed_pause_expiry());
        engine.run_until_idle().await.unwrap();

        let done = engine.store.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(done.status, JobStatus::Completed);
        assert_eq!(
            sha256_hex(&std::fs::read(done.final_dir.unwrap().join("payload.bin")).unwrap()),
            THREE_PART_SHA256
        );
        nntp.shutdown();
    }
}

/// Verifies that concurrent auth failures across multiple connections of a backup server count
/// as a single cooldown round (never inflating rounds to skip the next job's probe), emit only
/// the auth-failure warning during the job that actually probed it, and recover cleanly on Job 2.
#[tokio::test]
async fn test_multi_connection_backup_concurrent_auth_glitch_recovers_on_next_job() {
    let tmp = TempDir::new().unwrap();
    let payload = make_deterministic_payload(8 * 1024);
    let expected_sha = sha256_hex(&payload);
    let files: Vec<(&str, &[u8])> = vec![("payload.bin", payload.as_slice())];
    let (nzb_xml, all_articles) = build_nzb_for_files(
        "multiconn",
        &files,
        1024,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );
    let mids = collect_file_message_ids(&nzb_xml, "payload.bin");
    assert_eq!(mids.len(), 8);

    // Primary is missing 4 of the 8 segments so all 4 backup connections engage concurrently.
    let primary_state = Arc::new(MockNntpState::default());
    primary_state.insert_articles(all_articles.clone());
    for idx in [0, 2, 4, 6] {
        primary_state.articles.lock().remove(&mids[idx]);
    }
    let primary = MockNntpServer::start_plain(primary_state.clone()).await;

    // Backup has all 8 segments, but its first 4 concurrent sessions fail auth during Job 1.
    let backup_state = Arc::new(MockNntpState::default());
    backup_state.insert_articles(all_articles);
    {
        let mut q = backup_state.auth_error_queue.lock();
        for _ in 0..4 {
            q.push_back("502 Authentication failed".to_string());
        }
    }
    let backup = MockNntpServer::start_plain(backup_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("backup_4conn_glitch"));
    let srv_primary = local_srv("primary", primary.addr.port(), 4, 0);
    let mut srv_backup = local_srv("backup_4conn", backup.addr.port(), 4, 1);
    srv_backup.username = "bob".into();
    srv_backup.password = "secret".into();
    cfg.servers = vec![srv_primary, srv_backup];
    let engine = NzbEngine::new(cfg).unwrap();

    // Job 1 fails because all 4 concurrent backup sessions hit the transient auth wave.
    let add1 = engine
        .add_nzb_bytes(
            "job1.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("job1_multiconn".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo1 = add1.nzo_ids[0].clone();
    engine.run_until_idle().await.unwrap();
    assert!(!engine.is_global_paused());
    let j1 = engine.store.get_job(&nzo1).unwrap().unwrap();
    assert_eq!(j1.status, JobStatus::Failed);
    assert!(
        !j1.warnings
            .iter()
            .any(|w| w.contains("skipped during authentication cooldown")),
        "job that actually attempted backup should not also report it as skipped-in-cooldown: {:?}",
        j1.warnings
    );

    let sessions_after_job1 = backup_state.sessions_opened.load(Ordering::SeqCst);
    // Drain any unused error entries if fewer than 4 workers connected concurrently
    backup_state.auth_error_queue.lock().clear();

    // Job 2 starts immediately: backup must still be eligible for a single-connection probe
    // (because Job 1's concurrent wave counted as only 1 round!) and complete Job 2 cleanly.
    let add2 = engine
        .add_nzb_bytes(
            "job2.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("job2_multiconn".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo2 = add2.nzo_ids[0].clone();
    engine.run_until_idle().await.unwrap();

    let j2 = engine.store.get_job(&nzo2).unwrap().unwrap();
    assert_eq!(
        j2.status,
        JobStatus::Completed,
        "Job 2 must recover via 4-connection backup after single concurrent Job 1 auth glitch"
    );
    assert!(backup_state.sessions_opened.load(Ordering::SeqCst) > sessions_after_job1);
    assert_eq!(
        sha256_hex(&read_published_payload(&j2.final_dir.unwrap())),
        expected_sha
    );

    primary.shutdown();
    backup.shutdown();
}

/// Verifies that when a higher-priority primary server is excluded by retention and a lower-priority
/// backup server becomes the sole available provider for an older post, a single transient auth
/// glitch (`502 Authentication failed`) on that backup enters a single bounded timed auto-retry
/// pause rather than freezing the queue indefinitely, and completes automatically once the timer
/// expires.
#[tokio::test]
async fn test_retention_promoted_backup_transient_auth_recovers_automatically() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    let primary_state = Arc::new(MockNntpState::default());
    let primary = MockNntpServer::start_plain(primary_state.clone()).await;

    let backup_state = Arc::new(MockNntpState::default());
    backup_state.insert_articles(fix.articles.clone());
    backup_state
        .auth_error_queue
        .lock()
        .push_back("502 Authentication failed".to_string());
    let backup = MockNntpServer::start_plain(backup_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("retention_promoted_backup"));
    let mut srv_primary = local_srv("primary_short_ret", primary.addr.port(), 2, 0);
    srv_primary.retention_days = 30; // Excludes 2023 fixture post
    let mut srv_backup = local_srv("backup_long_ret", backup.addr.port(), 1, 1);
    srv_backup.username = "bob".into();
    srv_backup.password = "secret".into();
    cfg.servers = vec![srv_primary, srv_backup];

    let engine = NzbEngine::new(cfg).unwrap();
    engine
        .pool
        .set_connection_limit_backoff_base(Duration::from_millis(15));

    let add = engine
        .add_nzb_bytes(
            "old-post.nzb",
            fix.nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("old_post_job".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    engine.download_next_job().await.unwrap();

    let diag = engine.diagnostics();
    assert!(diag.global_paused);
    assert!(
        diag.pause_remaining_secs >= 1,
        "retention-promoted backup's first transient auth glitch must enter timed recoverable pause, not indefinite manual pause"
    );
    let reason = diag.last_pause_reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("auto-retry once") && reason.contains("backup_long_ret"),
        "expected single-retry auth pause reason, got: {reason:?}"
    );
    let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(job.status, JobStatus::Queued);

    // Wait for timed expiry -> automatic probe on backup succeeds and job completes!
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(engine.check_timed_pause_expiry());
    engine.run_until_idle().await.unwrap();

    let done = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(done.status, JobStatus::Completed);
    assert_eq!(
        sha256_hex(&std::fs::read(done.final_dir.unwrap().join("payload.bin")).unwrap()),
        THREE_PART_SHA256
    );
    primary.shutdown();
    backup.shutdown();
}

/// Verifies that when a retention-promoted sole backup returns a persistent `502 Authentication
/// failed`, round 1 enters a single bounded timed auto-retry pause (`auto-retry once`) and round 2
/// escalates to a manual global authentication pause (`pause_remaining_secs == 0`, reason starting
/// with `"Provider '<name>' authentication failed"`).
#[tokio::test]
async fn test_retention_promoted_backup_persistent_auth_transitions_to_manual_pause() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    let primary_state = Arc::new(MockNntpState::default());
    let primary = MockNntpServer::start_plain(primary_state.clone()).await;

    let backup_state = Arc::new(MockNntpState::default());
    backup_state.insert_articles(fix.articles.clone());
    *backup_state.auth_error_always.lock() = Some("502 Authentication failed".to_string());
    let backup = MockNntpServer::start_plain(backup_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("retention_promoted_backup_perm_auth"));
    let mut srv_primary = local_srv("primary_short_ret", primary.addr.port(), 2, 0);
    srv_primary.retention_days = 30; // Excludes 2023 fixture post
    let mut srv_backup = local_srv("backup_long_ret", backup.addr.port(), 1, 1);
    srv_backup.username = "bob".into();
    srv_backup.password = "secret".into();
    cfg.servers = vec![srv_primary, srv_backup];

    let engine = NzbEngine::new(cfg).unwrap();
    engine
        .pool
        .set_connection_limit_backoff_base(Duration::from_millis(15));

    let add = engine
        .add_nzb_bytes(
            "old-post.nzb",
            fix.nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("old_post_perm_auth".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    // Round 1: bounded single timed auto-retry.
    engine.download_next_job().await.unwrap();
    let diag1 = engine.diagnostics();
    assert!(diag1.global_paused);
    assert!(
        diag1.pause_remaining_secs >= 1,
        "round 1 must enter a single timed retry pause"
    );
    let reason1 = diag1.last_pause_reason.as_deref().unwrap_or("");
    assert!(
        reason1.contains("auto-retry once") && reason1.contains("Authentication failed"),
        "round 1 reason must clarify single auto-retry: {reason1:?}"
    );

    // Wait for timer expiry -> Round 2 sees persistent 502 and transitions to manual auth pause.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(engine.check_timed_pause_expiry());
    engine.download_next_job().await.unwrap();

    let diag2 = engine.diagnostics();
    assert!(
        diag2.global_paused,
        "persistent auth failure on retention-promoted sole backup must stay globally paused"
    );
    assert_eq!(
        diag2.pause_remaining_secs, 0,
        "round 2 persistent auth failure must require manual resume (pause_remaining_secs == 0)"
    );
    let reason2 = diag2.last_pause_reason.as_deref().unwrap_or("");
    assert!(
        reason2.starts_with("Provider 'backup_long_ret' authentication failed"),
        "round 2 unexpected pause reason: {reason2:?}"
    );
    let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(job.status, JobStatus::Queued);
    let segs = engine.store.get_file_segments(&nzo_id, 0).unwrap();
    assert!(segs.iter().all(|s| s.state == SegmentState::Pending));

    primary.shutdown();
    backup.shutdown();
}

/// Verifies that when a higher-priority primary server is excluded by retention and a lower-priority
/// backup server becomes the sole eligible provider for an older post, a temporary authentication
/// error (`481 Authentication temporarily unavailable, try again later`) enters `JobOnly` timed
/// auto-retry and recovers automatically to `Completed` with matching SHA-256 once the timer expires.
#[tokio::test]
async fn test_retention_promoted_backup_temp_481_defers_and_recovers_automatically() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    let primary_state = Arc::new(MockNntpState::default());
    let primary = MockNntpServer::start_plain(primary_state.clone()).await;

    let backup_state = Arc::new(MockNntpState::default());
    backup_state.insert_articles(fix.articles.clone());
    backup_state
        .auth_error_queue
        .lock()
        .push_back("481 Authentication temporarily unavailable, try again later".to_string());
    let backup = MockNntpServer::start_plain(backup_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("retention_promoted_backup_481"));
    let mut srv_primary = local_srv("primary_short_ret", primary.addr.port(), 2, 0);
    srv_primary.retention_days = 30; // Excludes 2023 fixture post
    let mut srv_backup = local_srv("backup_long_ret", backup.addr.port(), 1, 1);
    srv_backup.username = "bob".into();
    srv_backup.password = "secret".into();
    cfg.servers = vec![srv_primary, srv_backup];

    let engine = NzbEngine::new(cfg).unwrap();
    engine
        .pool
        .set_connection_limit_backoff_base(Duration::from_millis(250));

    let add = engine
        .add_nzb_bytes(
            "old-post.nzb",
            fix.nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("old_post_481_job".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    engine.download_next_job().await.unwrap();

    let diag = engine.diagnostics();
    assert!(
        !diag.global_paused,
        "temporary 481 on retention-promoted backup must use JobOnly timed auto-retry while primary is healthy"
    );
    assert!(
        engine.is_job_provider_deferred(&nzo_id),
        "old post must be deferred for timed auto-retry on backup_long_ret"
    );
    let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(job.status, JobStatus::Queued);

    // Wait for timed expiry -> automatic probe on backup succeeds and job completes!
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(engine.check_timed_pause_expiry());
    engine.run_until_idle().await.unwrap();

    let done = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(done.status, JobStatus::Completed);
    assert_eq!(
        sha256_hex(&std::fs::read(done.final_dir.unwrap().join("payload.bin")).unwrap()),
        THREE_PART_SHA256
    );
    primary.shutdown();
    backup.shutdown();
}

/// Verifies that when a healthy primary serves unrelated jobs, a backup server returning a
/// temporary authentication backend outage (`481 Authentication temporarily unavailable, try again later`)
/// or an optional server hitting a connection limit (`502 max number of simultaneous IP addresses reached: 2`)
/// MUST NOT pause the global queue or block subsequent jobs served by the healthy primary.
#[tokio::test]
async fn test_backup_temp_auth_outage_and_optional_limit_do_not_pause_queue_or_block_primary_jobs() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    let scenarios = [
        (
            "non_optional_backup_temp_auth",
            false,
            "481 Authentication temporarily unavailable, try again later",
        ),
        (
            "optional_backup_temp_auth",
            true,
            "481 Authentication temporarily unavailable, try again later",
        ),
        (
            "optional_backup_conn_limit",
            true,
            "502 max number of simultaneous IP addresses reached: 2",
        ),
    ];

    for (label, backup_optional, backup_error_line) in scenarios {
        // Primary has all segments for Job 2, but misses part2 of Job 1 (430 -> triggers failover to backup)
        let primary_state = Arc::new(MockNntpState::default());
        primary_state.insert_articles(fix.articles.clone());
        primary_state.articles.lock().remove("part2@nzbrush.invalid");

        // Build a distinct Job 2 whose segments are all present on healthy primary
        let job2_payload = b"healthy-primary-job2-payload-bytes".to_vec();
        let job2_sha = sha256_hex(&job2_payload);
        let job2_files: Vec<(&str, &[u8])> = vec![("job2.bin", job2_payload.as_slice())];
        let (job2_nzb, job2_articles) = build_nzb_for_files(
            &format!("job2_{label}"),
            &job2_files,
            1024,
            NzbMeta::default(),
            "alt.binaries.test",
            1_700_000_000,
        );
        primary_state.insert_articles(job2_articles);
        let primary = MockNntpServer::start_plain(primary_state.clone()).await;

        let backup_state = Arc::new(MockNntpState::default());
        *backup_state.auth_error_always.lock() = Some(backup_error_line.to_string());
        let backup = MockNntpServer::start_plain(backup_state.clone()).await;

        let mut cfg = Config::with_base_dir(tmp.path().join(label));
        let srv_primary = local_srv("primary_healthy", primary.addr.port(), 2, 0);
        let mut srv_backup = local_srv("backup_degraded", backup.addr.port(), 2, 1);
        srv_backup.optional = backup_optional;
        srv_backup.username = "bob".into();
        srv_backup.password = "secret".into();
        cfg.servers = vec![srv_primary, srv_backup];

        let engine = NzbEngine::new(cfg).unwrap();
        engine
            .pool
            .set_connection_limit_backoff_base(Duration::from_millis(15));

        let add1 = engine
            .add_nzb_bytes(
                "job1.nzb",
                fix.nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("job1_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo1 = add1.nzo_ids[0].clone();

        let add2 = engine
            .add_nzb_bytes(
                "job2.nzb",
                job2_nzb.as_bytes(),
                AddJobOptions {
                    name: Some(format!("job2_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo2 = add2.nzo_ids[0].clone();

        engine.run_until_idle().await.unwrap();

        assert!(
            !engine.is_global_paused(),
            "scenario '{label}' must NOT pause the global queue"
        );
        let j2 = engine.store.get_job(&nzo2).unwrap().unwrap();
        assert_eq!(
            j2.status,
            JobStatus::Completed,
            "scenario '{label}': job2 must complete uninterrupted on healthy primary"
        );
        assert_eq!(
            sha256_hex(&std::fs::read(j2.final_dir.unwrap().join("job2.bin")).unwrap()),
            job2_sha
        );

        let j1 = engine.store.get_job(&nzo1).unwrap().unwrap();
        if !backup_optional {
            assert_eq!(
                j1.status,
                JobStatus::Queued,
                "scenario '{label}': non-optional backup temporary outage must defer job1 per-job rather than failing as missing"
            );
            assert!(engine.is_job_provider_deferred(&nzo1));
            let segs = engine.store.get_file_segments(&nzo1, 0).unwrap();
            assert_eq!(segs[1].state, SegmentState::Pending);

            // Once the backup auth backend recovers and the deferral expires, job1 completes cleanly.
            backup_state.insert_articles(fix.articles.clone());
            *backup_state.auth_error_always.lock() = None;
            tokio::time::sleep(Duration::from_millis(1100)).await;
            assert!(engine.check_timed_pause_expiry());
            engine.run_until_idle().await.unwrap();

            let j1_done = engine.store.get_job(&nzo1).unwrap().unwrap();
            assert_eq!(j1_done.status, JobStatus::Completed);
            assert_eq!(
                sha256_hex(&std::fs::read(j1_done.final_dir.unwrap().join("payload.bin")).unwrap()),
                THREE_PART_SHA256
            );
        } else {
            assert_eq!(
                j1.status,
                JobStatus::Failed,
                "scenario '{label}': optional backup failure should let job1 fail normally rather than stalling queue"
            );
        }

        let warnings = engine.store.list_warnings().unwrap();
        assert!(
            warnings.iter().any(|w| w.text.contains("backup_degraded")),
            "scenario '{label}' should record a warning for backup_degraded, got {:?}",
            warnings
        );

        primary.shutdown();
        backup.shutdown();
    }
}

/// Verifies that a backup server marked `required=true` honors its required contract when
/// encountering a temporary authentication backend outage (`481 Authentication temporarily
/// unavailable, try again later`): it pauses the queue recoverably with segments kept `Pending`
/// and completes once the backup recovers.
#[tokio::test]
async fn test_required_backup_temp_auth_outage_pauses_and_recovers() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    // Primary misses part2 (healthy 430 -> fails over to required backup)
    let primary_state = Arc::new(MockNntpState::default());
    primary_state.insert_articles(fix.articles.clone());
    primary_state.articles.lock().remove("part2@nzbrush.invalid");
    let primary = MockNntpServer::start_plain(primary_state.clone()).await;

    // Required backup initially returns temporary auth unavailable, then recovers
    let backup_state = Arc::new(MockNntpState::default());
    backup_state.insert_articles(fix.articles.clone());
    *backup_state.auth_error_always.lock() =
        Some("481 Authentication temporarily unavailable, try again later".to_string());
    let backup = MockNntpServer::start_plain(backup_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("required_backup_temp_auth"));
    let srv_primary = local_srv("primary", primary.addr.port(), 1, 0);
    let mut srv_backup = local_srv("required_backup", backup.addr.port(), 1, 1);
    srv_backup.required = true;
    srv_backup.username = "bob".into();
    srv_backup.password = "secret".into();
    cfg.servers = vec![srv_primary, srv_backup];

    let engine = NzbEngine::new(cfg).unwrap();
    engine
        .pool
        .set_connection_limit_backoff_base(Duration::from_millis(15));

    let add = engine
        .add_nzb_bytes(
            "required-backup-temp-auth.nzb",
            fix.nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("required_backup_temp_auth_job".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    engine.download_next_job().await.unwrap();

    let diag = engine.diagnostics();
    assert!(
        diag.global_paused && diag.pause_remaining_secs >= 1,
        "required backup temp auth outage must enter timed recoverable pause, got {:?}",
        diag
    );
    let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        job.status,
        JobStatus::Queued,
        "job must stay Queued rather than permanently failing as Missing"
    );
    let segs = engine.store.get_file_segments(&nzo_id, 0).unwrap();
    assert_eq!(segs[1].state, SegmentState::Pending);

    // Clear the transient auth outage, expire timed pause, and verify clean completion
    *backup_state.auth_error_always.lock() = None;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(engine.check_timed_pause_expiry());
    engine.run_until_idle().await.unwrap();

    let done = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(done.status, JobStatus::Completed);
    assert_eq!(
        sha256_hex(&std::fs::read(done.final_dir.unwrap().join("payload.bin")).unwrap()),
        THREE_PART_SHA256
    );

    primary.shutdown();
    backup.shutdown();
}

/// Verifies that when the sole enabled server is marked `optional=true`, a transient `502`
/// connection limit or `481` temporary auth outage recovers via backoff/retry instead of
/// immediately failing all segments as missing.
#[tokio::test]
async fn test_sole_optional_server_transient_limit_and_temp_auth_recover_without_failing() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    for (label, transient_err) in [
        (
            "sole_optional_502_limit",
            "502 max number of simultaneous IP addresses reached: 2",
        ),
        (
            "sole_optional_481_temp_auth",
            "481 Authentication temporarily unavailable, try again later",
        ),
    ] {
        let srv_state = Arc::new(MockNntpState::default());
        srv_state.insert_articles(fix.articles.clone());
        srv_state
            .auth_error_queue
            .lock()
            .push_back(transient_err.to_string());
        let srv = MockNntpServer::start_plain(srv_state.clone()).await;

        let mut cfg = Config::with_base_dir(tmp.path().join(label));
        let mut s = local_srv("sole_optional", srv.addr.port(), 1, 0);
        s.optional = true;
        s.username = "alice".into();
        s.password = "secret".into();
        cfg.servers = vec![s];

        let engine = NzbEngine::new(cfg).unwrap();
        engine
            .pool
            .set_connection_limit_backoff_base(Duration::from_millis(15));

        let add = engine
            .add_nzb_bytes(
                "sole-optional.nzb",
                fix.nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("job_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();

        engine.run_until_idle().await.unwrap();
        if engine.is_global_paused() {
            tokio::time::sleep(Duration::from_millis(1100)).await;
            let _ = engine.check_timed_pause_expiry();
            engine.run_until_idle().await.unwrap();
        }

        let done = engine.store.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "scenario '{label}' must recover and complete instead of failing as missing"
        );
        assert_eq!(
            sha256_hex(&std::fs::read(done.final_dir.unwrap().join("payload.bin")).unwrap()),
            THREE_PART_SHA256
        );
        srv.shutdown();
    }
}
