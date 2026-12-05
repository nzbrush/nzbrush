use nzbrush_api::spawn_http_server;
use nzbrush_core::config::{Config, PostProcessLevel, ServerConfig};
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
