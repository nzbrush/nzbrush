mod auth_and_backup_limits;
#[path = "../common/mod.rs"]
mod common;
mod ordinal_volumes;
mod par2_alias_prefix_safety;

use common::{assert_job_completed_file_sha, EngineTestHarness};
use nzbrush_core::config::{
    Config, NotificationChannel, NotificationChannelKind, NotifyEvent, PostProcessLevel, Priority,
};
use nzbrush_core::par2::create_par2_set;
use nzbrush_core::state::{JobStatus, SegmentState};
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use nzbrush_testkit::fixtures::{
    build_nzb_from_paths, build_nzb_simple, build_three_part_fixture, deterministic_bytes,
    file_segment_message_ids, named_server_cfg, read_published_payload, sha256_hex,
    THREE_PART_SHA256,
};
use nzbrush_testkit::mock_nntp::{MockNntpServer, MockNntpState, ScriptedResponse};
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

const ERR_502_IP_LIMIT: &str = "502 max number of simultaneous IP addresses reached: 2";

fn pause_audit_webhook_channel() -> NotificationChannel {
    NotificationChannel {
        name: "pause_audit_webhook".into(),
        enabled: true,
        kind: NotificationChannelKind::Webhook {
            url: "http://127.0.0.1:1/unreachable".into(),
            headers: std::collections::HashMap::new(),
        },
        events: vec![NotifyEvent::PauseResume],
        categories: vec![],
    }
}

fn seed_legacy_misclassified_par2(
    engine: &NzbEngine,
    nzo_id: &str,
    payload: &[u8],
    slice_size: usize,
    vol_name: &str,
    mark_failed: bool,
) -> usize {
    let job = engine.get_job(nzo_id).unwrap().unwrap();
    std::fs::create_dir_all(&job.work_dir).unwrap();

    let mut partial = vec![0u8; payload.len()];
    partial[..slice_size].copy_from_slice(&payload[..slice_size]);
    std::fs::write(job.work_dir.join("payload.bin"), &partial).unwrap();

    let db_files = engine.get_job_files(nzo_id).unwrap();
    let payload_fidx = db_files
        .iter()
        .find(|f| f.filename == "payload.bin")
        .unwrap()
        .file_index;
    let vol_fidx = db_files
        .iter()
        .find(|f| f.filename == vol_name)
        .unwrap()
        .file_index;

    engine
        .mark_segments_verified_batch(
            nzo_id,
            payload_fidx,
            &[(
                1,
                0,
                slice_size as u64,
                crc32fast::hash(&payload[..slice_size]),
            )],
            slice_size as u64,
        )
        .unwrap();
    engine
        .update_job_file_meta(
            nzo_id,
            payload_fidx,
            Some(payload.len() as u64),
            Some(crc32fast::hash(payload)),
            false,
        )
        .unwrap();

    let raw_conn = rusqlite::Connection::open(engine.state_db_path()).unwrap();
    raw_conn
        .execute(
            "UPDATE job_files SET is_par2_recovery = 0 WHERE nzo_id = ?1 AND file_index = ?2",
            rusqlite::params![nzo_id, vol_fidx as i64],
        )
        .unwrap();
    if mark_failed {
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
    payload_fidx
}

#[tokio::test]
async fn test_par2_range_and_plus_recovery_volume_equivalence_when_optional_volumes_missing() {
    let tmp = TempDir::new().unwrap();
    let payload_dir = tmp.path().join("src");
    std::fs::create_dir_all(&payload_dir).unwrap();

    let payload = deterministic_bytes(192 * 1024, 1);
    let expected_sha = sha256_hex(&payload);
    let payload_path = payload_dir.join("payload.bin");
    std::fs::write(&payload_path, &payload).unwrap();

    let par2_paths =
        create_par2_set(&[payload_path], &payload_dir, "proof", 16_384, &[(0, 2)]).unwrap();
    let idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let vol_bytes = std::fs::read(&par2_paths[1]).unwrap();

    for (label, vol_name) in [
        ("plus", "proof.vol00+02.par2"),
        ("range", "proof.vol00-02.par2"),
        ("ordinal", "proof.vol-01.par"),
        ("ordinal_par2", "proof.vol-01.par2"),
        ("range_upper_zero", "proof.VOL0000-0002.PAR2"),
    ] {
        let files: Vec<(&str, &[u8])> = vec![
            ("payload.bin", &payload),
            ("proof.par2", &idx_bytes),
            (vol_name, &vol_bytes),
        ];
        let (nzb_xml, mut articles) = build_nzb_simple(&format!("equiv-{label}"), &files, 16_384);

        let vol_mids = file_segment_message_ids(&nzb_xml, vol_name);
        assert!(!vol_mids.is_empty());
        for mid in &vol_mids {
            articles.remove(mid);
        }

        let h = EngineTestHarness::builder()
            .base_dir(tmp.path().join(format!("run_{label}")))
            .articles(articles)
            .server_name("sim")
            .connections(4)
            .configure(|cfg| cfg.pre_check = true)
            .build()
            .await;

        let nzo_id = h
            .add_named_nzb(
                &format!("{label}.nzb"),
                &nzb_xml,
                format!("equiv_{label}"),
                PostProcessLevel::Delete,
            )
            .await;

        let db_files = h.engine.get_job_files(&nzo_id).unwrap();
        let idx_rec = db_files
            .iter()
            .find(|f| f.filename == "proof.par2")
            .unwrap();
        assert!(idx_rec.is_par2 && !idx_rec.is_par2_recovery);
        let vol_rec = db_files.iter().find(|f| f.filename == vol_name).unwrap();
        assert!(vol_rec.is_par2 && vol_rec.is_par2_recovery);

        h.run_until_idle().await;

        let job = h.job(&nzo_id);
        assert_eq!(
            job.status,
            JobStatus::Completed,
            "case '{label}' ({vol_name}) must complete when payload is intact and optional vol is missing; fail={}",
            job.fail_message
        );
        assert_eq!(
            sha256_hex(&read_published_payload(&job.final_dir.unwrap())),
            expected_sha
        );

        let requested: HashSet<String> = h.state.requested_ids.lock().iter().cloned().collect();
        for mid in &vol_mids {
            assert!(
                !requested.contains(mid),
                "case '{label}': optional recovery volume article {mid} should not be fetched when payload is intact"
            );
        }

        h.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enable_all_par_fetches_every_recovery_article_even_for_intact_payloads() {
    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("payload.bin");
    let payload = deterministic_bytes(8 * 16_384, 17);
    std::fs::write(&file, &payload).unwrap();
    let par = create_par2_set(
        std::slice::from_ref(&file),
        tmp.path(),
        "proof",
        16_384,
        &[(0, 1), (1, 2)],
    )
    .unwrap();
    let paths = std::iter::once(&file).chain(&par);
    let (xml, articles) = build_nzb_from_paths("intact", paths, 8192);
    assert_eq!(par.len(), 3);

    for (fetch_all, cleanup) in [(false, true), (true, true), (false, false)] {
        let h = EngineTestHarness::builder()
            .articles(articles.clone())
            .configure(move |cfg| {
                cfg.enable_par_cleanup = cleanup;
                if fetch_all {
                    cfg.enable_all_par = true;
                }
            })
            .build()
            .await;
        let id = h
            .add_named_nzb("intact.nzb", &xml, "intact", PostProcessLevel::Delete)
            .await;
        if tokio::time::timeout(Duration::from_secs(8), h.run_until_idle())
            .await
            .is_err()
        {
            panic!("fetch_all={fetch_all}: {:?}", h.job(&id).status);
        }
        let job = h.job(&id);
        assert_eq!(job.status, JobStatus::Completed, "{}", job.fail_message);
        let out = job.final_dir.unwrap();
        assert_eq!(read_published_payload(&out), payload);
        for path in &par {
            assert_eq!(out.join(path.file_name().unwrap()).exists(), !cleanup);
        }
        for volume in &par[1..] {
            let ids = file_segment_message_ids(&xml, volume.file_name().unwrap().to_str().unwrap());
            assert!(ids.len() > 1);
            for id in ids {
                assert_eq!(h.state.requests_for(&id) > 0, fetch_all || !cleanup, "{id}");
            }
        }
        h.shutdown();
    }
}

#[tokio::test]
async fn test_par2_range_recovery_volume_fetches_by_missing_slice_count_and_repairs() {
    let tmp = TempDir::new().unwrap();
    let payload_dir = tmp.path().join("src");
    std::fs::create_dir_all(&payload_dir).unwrap();

    let slice_size = 16_384usize;
    let payload = deterministic_bytes(12 * slice_size, 2);
    let expected_sha = sha256_hex(&payload);
    let payload_path = payload_dir.join("payload.bin");
    std::fs::write(&payload_path, &payload).unwrap();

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
        ("repairset.vol00-01.par2", &vol_1_bytes),
        ("repairset.vol01-03.par2", &vol_2_bytes),
        ("repairset.vol03-07.par2", &vol_4_bytes),
    ];
    let (nzb_xml, mut articles) = build_nzb_simple("range-repair", &files, slice_size);

    let payload_mids = file_segment_message_ids(&nzb_xml, "payload.bin");
    articles.remove(&payload_mids[2]);
    articles.remove(&payload_mids[7]);

    let vol2_mids = file_segment_message_ids(&nzb_xml, "repairset.vol01-03.par2");
    let vol4_mids = file_segment_message_ids(&nzb_xml, "repairset.vol03-07.par2");

    let h = EngineTestHarness::builder()
        .base_dir(tmp.path().join("run_repair"))
        .articles(articles)
        .server_name("sim")
        .connections(4)
        .build()
        .await;

    let (_, job) = h
        .run_named_nzb(
            "range-repair.nzb",
            &nzb_xml,
            "range_repair",
            PostProcessLevel::Delete,
        )
        .await;

    assert_eq!(
        job.status,
        JobStatus::Completed,
        "repair using vol01-03.par2 must succeed; fail={}",
        job.fail_message
    );
    assert_eq!(
        sha256_hex(&read_published_payload(&job.final_dir.unwrap())),
        expected_sha
    );

    let requested: HashSet<String> = h.state.requested_ids.lock().iter().cloned().collect();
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

    h.shutdown();
}

#[tokio::test]
async fn test_historical_misclassified_range_par2_reclassifies_on_retry_and_restart_preserving_verified_segments(
) {
    let tmp = TempDir::new().unwrap();
    let payload_dir = tmp.path().join("src");
    std::fs::create_dir_all(&payload_dir).unwrap();

    let slice_size = 16_384usize;
    let payload = deterministic_bytes(4 * slice_size, 3);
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
    let (nzb_xml, mut articles) = build_nzb_simple("legacy-reclassify", &files, slice_size);

    let vol_mids = file_segment_message_ids(&nzb_xml, "legacy.vol31-63.par2");
    for mid in &vol_mids {
        articles.remove(mid);
    }
    let payload_mids = file_segment_message_ids(&nzb_xml, "payload.bin");
    assert_eq!(payload_mids.len(), 4);

    // Part A: Failed job normal Retry
    {
        let h = EngineTestHarness::builder()
            .base_dir(tmp.path().join("legacy_retry"))
            .articles(articles.clone())
            .server_name("sim")
            .connections(2)
            .build()
            .await;
        let nzo_id = h
            .add_named_nzb(
                "legacy-retry.nzb",
                &nzb_xml,
                "legacy_retry_job",
                PostProcessLevel::Delete,
            )
            .await;
        let payload_fidx = seed_legacy_misclassified_par2(
            &h.engine,
            &nzo_id,
            &payload,
            slice_size,
            "legacy.vol31-63.par2",
            true,
        );

        let retried = h.engine.retry_job(&nzo_id, None, None).unwrap();
        let nzo_id = retried
            .started()
            .expect("failed job is retryable")
            .to_owned();

        let vol_after = h
            .engine
            .get_job_files(&nzo_id)
            .unwrap()
            .into_iter()
            .find(|f| f.filename == "legacy.vol31-63.par2")
            .unwrap();
        assert!(
            vol_after.is_par2_recovery,
            "normal Retry must reclassify legacy.vol31-63.par2 as is_par2_recovery=true"
        );
        let payload_segs = h.engine.get_file_segments(&nzo_id, payload_fidx).unwrap();
        assert_eq!(
            payload_segs[0].state,
            SegmentState::Verified,
            "already-verified segment 1 must be preserved across normal Retry"
        );

        h.run_until_idle().await;

        let done = h.job(&nzo_id);
        assert_eq!(done.status, JobStatus::Completed);
        assert_eq!(
            sha256_hex(&read_published_payload(&done.final_dir.unwrap())),
            expected_sha
        );

        let requested: HashSet<String> = h.state.requested_ids.lock().iter().cloned().collect();
        assert!(
            !requested.contains(&payload_mids[0]),
            "already-verified segment 1 must NOT be re-requested on Retry"
        );
        for mid in &vol_mids {
            assert!(!requested.contains(mid));
        }
        h.shutdown();
    }

    // Part B: Old Queued job restart read-back
    {
        let nntp_state = Arc::new(MockNntpState::default());
        nntp_state.insert_articles(articles);
        let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

        let base_dir = tmp.path().join("legacy_restart");
        let make_cfg = || {
            let mut cfg = Config::with_base_dir(&base_dir);
            cfg.servers = vec![named_server_cfg("sim", nntp.addr.port(), 2, 0)];
            cfg
        };

        let (nzo_id, payload_fidx) = {
            let eng1 = NzbEngine::new(make_cfg()).unwrap();
            let nzo_id = eng1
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
                .unwrap()
                .nzo_ids
                .remove(0);
            let payload_fidx = seed_legacy_misclassified_par2(
                &eng1,
                &nzo_id,
                &payload,
                slice_size,
                "legacy.vol31-63.par2",
                false,
            );
            (nzo_id, payload_fidx)
        };

        let eng2 = NzbEngine::new(make_cfg()).unwrap();
        let vol_reopened = eng2
            .get_job_files(&nzo_id)
            .unwrap()
            .into_iter()
            .find(|f| f.filename == "legacy.vol31-63.par2")
            .unwrap();
        assert!(
            vol_reopened.is_par2_recovery,
            "restart read-back must reclassify legacy.vol31-63.par2 as is_par2_recovery=true"
        );
        let segs_reopened = eng2.get_file_segments(&nzo_id, payload_fidx).unwrap();
        assert_eq!(segs_reopened[0].state, SegmentState::Verified);

        eng2.run_until_idle().await.unwrap();
        let done = eng2.get_job(&nzo_id).unwrap().unwrap();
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

#[tokio::test]
async fn test_nntp_502_simultaneous_ip_limit_recovers_pauses_and_contrasts_with_true_430() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    // Part A: Same Message-ID hits 502 simultaneous IP limit twice, then recovers
    {
        let nntp_state = Arc::new(MockNntpState::default());
        nntp_state.insert_articles(fix.articles.clone());
        {
            let mut q = nntp_state.auth_error_queue.lock();
            q.push_back(ERR_502_IP_LIMIT.to_string());
            q.push_back(ERR_502_IP_LIMIT.to_string());
        }
        let h = EngineTestHarness::builder()
            .base_dir(tmp.path().join("limit_recover"))
            .with_state(nntp_state.clone())
            .server_name("newshosting_sim")
            .connections(2)
            .primary_server_cfg(|srv| {
                srv.username = "alice".into();
                srv.password = "secret".into();
            })
            .configure(|cfg| cfg.max_art_tries = 4)
            .build()
            .await;
        h.engine
            .set_connection_limit_backoff_base(Duration::from_millis(15));

        let (_, job) = h
            .run_named_nzb(
                "recover502.nzb",
                &fix.nzb_xml,
                "recover_after_502",
                PostProcessLevel::Delete,
            )
            .await;

        assert!(job.fail_message.is_empty());
        assert_job_completed_file_sha(&job, "payload.bin", THREE_PART_SHA256);
        assert_eq!(nntp_state.bodies_completed.load(Ordering::SeqCst), 3);
        h.shutdown();
    }

    // Part B: Persistent 502 simultaneous IP limit pauses recoverably with verbatim provider text
    {
        let nntp_state = Arc::new(MockNntpState::default());
        nntp_state.insert_articles(fix.articles.clone());
        *nntp_state.auth_error_always.lock() = Some(ERR_502_IP_LIMIT.to_string());
        let h = EngineTestHarness::builder()
            .base_dir(tmp.path().join("limit_persistent"))
            .with_state(nntp_state.clone())
            .server_name("newshosting_sim")
            .connections(4)
            .primary_server_cfg(|srv| {
                srv.username = "alice".into();
                srv.password = "secret".into();
            })
            .configure(|cfg| {
                cfg.api_key = "testkey".into();
                cfg.max_art_tries = 2;
            })
            .build()
            .await;
        let engine = &h.engine;
        engine.set_connection_limit_backoff_base(Duration::from_millis(15));

        let nzo_id = h
            .add_named_nzb(
                "persistent502.nzb",
                &fix.nzb_xml,
                "persistent_502_job",
                PostProcessLevel::Delete,
            )
            .await;

        assert!(engine.download_next_job().await.unwrap());

        let job = h.job(&nzo_id);
        assert_eq!(job.status, JobStatus::Queued);
        assert!(
            job.fail_message.contains(ERR_502_IP_LIMIT),
            "job recoverable status must include verbatim provider 502 message, got: {}",
            job.fail_message
        );
        assert!(
            engine.get_history_item(&nzo_id).unwrap().is_none(),
            "temporary 502 limit must NOT fail the job into history"
        );
        let segs = engine.get_file_segments(&nzo_id, 0).unwrap();
        assert_eq!(segs.len(), 3);
        for seg in &segs {
            assert_eq!(
                seg.state,
                SegmentState::Pending,
                "untried segment {} must remain Pending, not Missing/Failed",
                seg.seg_number
            );
        }

        let diag = engine.diagnostics();
        assert!(diag.global_paused);
        assert!(diag.pause_remaining_secs >= 1);
        assert!(diag
            .last_pause_reason
            .as_deref()
            .unwrap_or("")
            .contains(ERR_502_IP_LIMIT));

        let sessions_before = nntp_state.sessions_opened.load(Ordering::SeqCst);
        assert!(!engine.download_next_job().await.unwrap());
        assert_eq!(
            nntp_state.sessions_opened.load(Ordering::SeqCst),
            sessions_before,
            "must not busy-loop reconnect during recoverable backoff"
        );

        let api = h.spawn_api("testkey").await;
        let q_json = api.get_json("mode=queue").await;
        assert_eq!(q_json["queue"]["paused"], serde_json::json!(true));
        assert!(q_json["queue"]["pause_reason"]
            .as_str()
            .unwrap_or("")
            .contains(ERR_502_IP_LIMIT));
        assert!(q_json["queue"]["slots"][0]["fail_message"]
            .as_str()
            .unwrap_or("")
            .contains(ERR_502_IP_LIMIT));

        let st_json = api.get_json("mode=fullstatus").await;
        assert!(st_json["status"]["servers"][0]["servererror"]
            .as_str()
            .unwrap_or("")
            .contains(ERR_502_IP_LIMIT));

        let test_res = engine
            .test_server_connection(&engine.config_snapshot().servers[0])
            .await;
        assert!(!test_res.ok);
        assert_eq!(test_res.category, "connection_limit");
        assert!(test_res.message.contains(ERR_502_IP_LIMIT));

        *nntp_state.auth_error_always.lock() = None;
        engine.resume_global().await;
        h.run_until_idle().await;

        let done = h.assert_completed_file_sha(&nzo_id, "payload.bin", THREE_PART_SHA256);
        assert!(done.fail_message.is_empty());

        api.shutdown();
        h.shutdown();
    }

    // Part C: Ordinary credential error (502 Authentication failed) is distinct from IP limit
    {
        let nntp_state = Arc::new(MockNntpState::default());
        nntp_state.insert_articles(fix.articles.clone());
        *nntp_state.auth_error_always.lock() = Some("502 Authentication failed".to_string());
        let h = EngineTestHarness::builder()
            .base_dir(tmp.path().join("auth_error"))
            .with_state(nntp_state)
            .server_name("bad_creds_sim")
            .connections(2)
            .primary_server_cfg(|srv| {
                srv.username = "alice".into();
                srv.password = "wrong".into();
            })
            .build()
            .await;
        let engine = &h.engine;
        let test_res = engine
            .test_server_connection(&engine.config_snapshot().servers[0])
            .await;
        assert!(!test_res.ok);
        assert_eq!(test_res.category, "auth_failed");

        let nzo_id = h
            .add_named_nzb(
                "authfail.nzb",
                &fix.nzb_xml,
                "auth_fail_job",
                PostProcessLevel::Delete,
            )
            .await;

        engine.download_next_job().await.unwrap();

        let job = h.job(&nzo_id);
        assert_eq!(job.status, JobStatus::Queued);
        assert!(job.fail_message.contains("502 Authentication failed"));
        let diag = engine.diagnostics();
        assert!(diag.global_paused);
        assert_eq!(
            diag.pause_remaining_secs, 0,
            "credential error should pause until fixed rather than timed auto-retry"
        );
        let segs = engine.get_file_segments(&nzo_id, 0).unwrap();
        assert!(segs.iter().all(|s| s.state == SegmentState::Pending));
        h.shutdown();
    }

    // Part D: True 430 missing article contrast
    {
        let nntp_state = Arc::new(MockNntpState::default());
        nntp_state.insert_articles(fix.articles.clone());
        nntp_state.push_script("part2@nzbrush.invalid", ScriptedResponse::NotFound430);
        nntp_state.articles.lock().remove("part2@nzbrush.invalid");
        let h = EngineTestHarness::builder()
            .base_dir(tmp.path().join("true_430"))
            .with_state(nntp_state)
            .server_name("sim")
            .connections(2)
            .build()
            .await;

        let (nzo_id, job) = h
            .run_named_nzb(
                "true430.nzb",
                &fix.nzb_xml,
                "true_430_job",
                PostProcessLevel::Delete,
            )
            .await;

        assert_eq!(job.status, JobStatus::Failed);
        assert_eq!(job.fail_message, "Download failed - Not on your server(s)");
        let hist = h.history(&nzo_id);
        assert_eq!(hist.status, "Failed");
        assert_eq!(hist.fail_message, "Download failed - Not on your server(s)");
        let segs = h.engine.get_file_segments(&nzo_id, 0).unwrap();
        assert_eq!(segs[1].state, SegmentState::Missing);
        assert!(!h.engine.is_global_paused());
        h.shutdown();
    }
}

#[tokio::test]
async fn test_force_priority_job_with_auth_failure_does_not_busy_loop() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    let nntp_state = Arc::new(MockNntpState::default());
    nntp_state.insert_articles(fix.articles.clone());
    *nntp_state.auth_error_always.lock() = Some("502 Authentication failed".to_string());

    let h = EngineTestHarness::builder()
        .base_dir(tmp.path().join("force_auth"))
        .with_state(nntp_state.clone())
        .server_name("primary_auth")
        .connections(4)
        .primary_server_cfg(|srv| {
            srv.username = "alice".into();
            srv.password = "wrong".into();
        })
        .configure(|cfg| cfg.notifications = vec![pause_audit_webhook_channel()])
        .build()
        .await;
    let engine = &h.engine;

    let nzo_id = h
        .add_nzb_with_opts(
            "force-auth.nzb",
            &fix.nzb_xml,
            AddJobOptions {
                name: Some("force_auth_job".into()),
                priority: Some(Priority::Force),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .nzo_ids
        .remove(0);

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
    let job = h.job(&nzo_id);
    assert_eq!(job.status, JobStatus::Queued);
    assert!(job.fail_message.contains("502 Authentication failed"));
    assert_eq!(engine.list_warnings().unwrap().len(), 1);
    assert_eq!(engine.notification_records().len(), 1);

    *nntp_state.auth_error_always.lock() = None;
    let mut srv = engine.config_snapshot().servers[0].clone();
    srv.password = "correct".into();
    engine.upsert_server(srv);
    h.run_until_idle().await;

    let done = h.assert_completed_file_sha(&nzo_id, "payload.bin", THREE_PART_SHA256);
    assert!(done.fail_message.is_empty());
    assert!(done.warnings.is_empty());
    h.shutdown();
}

#[tokio::test]
async fn test_healthy_primary_430_with_optional_or_backup_auth_failure_does_not_pause_queue() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    for backup_optional in [true, false] {
        let primary_state = Arc::new(MockNntpState::default());
        primary_state.insert_articles(fix.articles.clone());
        primary_state
            .articles
            .lock()
            .remove("part2@nzbrush.invalid");

        let backup_state = Arc::new(MockNntpState::default());
        *backup_state.auth_error_always.lock() = Some("502 Authentication failed".to_string());

        let h = EngineTestHarness::builder()
            .base_dir(
                tmp.path()
                    .join(format!("primary_430_backup_auth_{backup_optional}")),
            )
            .with_state(primary_state)
            .server_name("primary")
            .connections(2)
            .add_plain_server(backup_state, move |srv| {
                srv.name = "backup_bad_auth".into();
                srv.display_name = "backup_bad_auth".into();
                srv.optional = backup_optional;
                srv.username = "bob".into();
                srv.password = "wrong".into();
            })
            .build()
            .await;
        let (nzo_id, job) = h
            .run_named_nzb(
                "missing-with-bad-backup.nzb",
                &fix.nzb_xml,
                format!("missing_backup_opt_{backup_optional}"),
                PostProcessLevel::Delete,
            )
            .await;

        assert!(
            !h.engine.is_global_paused(),
            "backup auth failure (optional={backup_optional}) must not freeze global queue when primary returned healthy 430"
        );
        assert_eq!(job.status, JobStatus::Failed);
        assert_eq!(job.fail_message, "Download failed - Not on your server(s)");
        let segs = h.engine.get_file_segments(&nzo_id, 0).unwrap();
        assert_eq!(segs[1].state, SegmentState::Missing);

        let warnings = h.engine.list_warnings().unwrap();
        assert!(
            warnings.iter().any(|w| w.text.contains("backup_bad_auth")
                && w.text.contains("502 Authentication failed")),
            "backup auth warning should be recorded (optional={backup_optional}), got {:?}",
            warnings
        );

        h.shutdown();
    }
}

#[tokio::test]
async fn test_primary_auth_failure_with_backup_430_surfaces_auth_error_not_missing() {
    check_primary_auth_backup_miss(false).await;
}

#[tokio::test]
async fn test_pre_check_primary_auth_failure_with_backup_430_recovers() {
    check_primary_auth_backup_miss(true).await;
}

async fn check_primary_auth_backup_miss(pre_check: bool) {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    let primary_state = Arc::new(MockNntpState::default());
    primary_state.insert_articles(fix.articles.clone());
    *primary_state.auth_error_always.lock() = Some("502 Authentication failed".to_string());

    let backup_state = Arc::new(MockNntpState::default());
    backup_state.insert_articles(fix.articles.clone());
    backup_state.articles.lock().remove("part2@nzbrush.invalid");
    if pre_check {
        backup_state.articles.lock().remove("part1@nzbrush.invalid");
    }

    let h = EngineTestHarness::builder()
        .base_dir(tmp.path().join("primary_auth_backup_430"))
        .with_state(primary_state.clone())
        .server_name("primary_auth_fail")
        .connections(2)
        .primary_server_cfg(|srv| {
            srv.username = "alice".into();
            srv.password = "wrong".into();
        })
        .add_plain_server(backup_state, |srv| {
            srv.name = "backup_incomplete".into();
            srv.display_name = "backup_incomplete".into();
        })
        .configure(move |cfg| cfg.pre_check = pre_check)
        .build()
        .await;
    let engine = &h.engine;
    let nzo_id = h
        .add_named_nzb(
            "primary-auth-backup-430.nzb",
            &fix.nzb_xml,
            "primary_auth_backup_430_job",
            PostProcessLevel::Delete,
        )
        .await;

    engine.download_next_job().await.unwrap();

    let job = h.job(&nzo_id);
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
    let segs = engine.get_file_segments(&nzo_id, 0).unwrap();
    assert_eq!(
        segs[1].state,
        SegmentState::Pending,
        "missing segment on backup must remain Pending while primary failed auth"
    );

    *primary_state.auth_error_always.lock() = None;
    let mut srv_primary = engine.config_snapshot().servers[0].clone();
    srv_primary.password = "fixed".into();
    engine.upsert_server(srv_primary);
    engine.resume_global().await;
    h.run_until_idle().await;

    h.assert_completed_file_sha(&nzo_id, "payload.bin", THREE_PART_SHA256);
    h.shutdown();
}

#[tokio::test]
async fn test_required_server_transient_502_limit_recovers_via_timed_pause() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    let req_state = Arc::new(MockNntpState::default());
    req_state.insert_articles(fix.articles.clone());
    *req_state.auth_error_always.lock() = Some(ERR_502_IP_LIMIT.to_string());

    let fill_state = Arc::new(MockNntpState::default());
    fill_state.insert_articles(fix.articles.clone());

    let h = EngineTestHarness::builder()
        .base_dir(tmp.path().join("required_502_limit"))
        .with_state(req_state.clone())
        .server_name("required_primary")
        .connections(2)
        .primary_server_cfg(|srv| {
            srv.required = true;
            srv.username = "alice".into();
            srv.password = "secret".into();
        })
        .add_plain_server(fill_state.clone(), |srv| {
            srv.name = "fill_backup".into();
            srv.display_name = "fill_backup".into();
        })
        .build()
        .await;
    let engine = &h.engine;
    engine.set_connection_limit_backoff_base(Duration::from_millis(15));

    let nzo_id = h
        .add_named_nzb(
            "required-limit.nzb",
            &fix.nzb_xml,
            "required_limit_job",
            PostProcessLevel::Delete,
        )
        .await;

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
    let job = h.job(&nzo_id);
    assert_eq!(job.status, JobStatus::Queued);
    assert!(job.fail_message.contains(ERR_502_IP_LIMIT));

    *req_state.auth_error_always.lock() = None;
    h.expire_timed_pause_and_run().await;

    h.assert_completed_file_sha(&nzo_id, "payload.bin", THREE_PART_SHA256);
    assert_eq!(fill_state.sessions_opened.load(Ordering::SeqCst), 0);
    h.shutdown();
}

#[tokio::test]
async fn test_persistent_502_limit_escalates_backoff_dedups_warnings_and_caps_auto_retries() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    let nntp_state = Arc::new(MockNntpState::default());
    nntp_state.insert_articles(fix.articles.clone());
    *nntp_state.auth_error_always.lock() = Some(ERR_502_IP_LIMIT.to_string());

    let h = EngineTestHarness::builder()
        .base_dir(tmp.path().join("persistent_502_escalate"))
        .with_state(nntp_state)
        .server_name("escalate_srv")
        .connections(2)
        .primary_server_cfg(|srv| {
            srv.username = "alice".into();
            srv.password = "secret".into();
        })
        .configure(|cfg| {
            cfg.notifications = vec![pause_audit_webhook_channel()];
            cfg.max_art_tries = 1;
        })
        .build()
        .await;
    let engine = &h.engine;
    engine.set_connection_limit_backoff_base(Duration::from_millis(10));

    let nzo_id = h
        .add_named_nzb(
            "escalate.nzb",
            &fix.nzb_xml,
            "escalate_job",
            PostProcessLevel::Delete,
        )
        .await;

    let mut observed_pauses = Vec::new();
    let mut hit_manual_resume = false;
    for _ in 0..10 {
        assert!(engine.download_next_job().await.unwrap());
        let diag = engine.diagnostics();
        assert!(diag.global_paused);
        if diag.pause_remaining_secs == 0 {
            hit_manual_resume = true;
            break;
        }
        observed_pauses.push(diag.pause_remaining_secs);
        match observed_pauses.len() {
            1 => {
                assert!(
                    nzbrush_test_support::until(std::time::Duration::from_secs(4), || engine
                        .check_timed_pause_expiry())
                    .await
                );
            }
            2 => {
                assert!(
                    nzbrush_test_support::until(std::time::Duration::from_secs(4), || engine
                        .check_timed_pause_expiry())
                    .await
                );
            }
            _ => break,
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
        engine.list_warnings().unwrap().len(),
        1,
        "repeated identical 502 pauses must deduplicate store warnings"
    );
    assert_eq!(
        engine.notification_records().len(),
        1,
        "repeated identical 502 pauses must deduplicate pause notifications"
    );
    assert_eq!(h.job(&nzo_id).warnings.len(), 1);

    for _ in 0..8 {
        let _ = engine.next_escalated_pause_for_server_name("escalate_srv");
    }
    let (_, manual_required, _) = engine.next_escalated_pause_for_server_name("escalate_srv");
    assert!(
        manual_required,
        "persistent 502 rounds must cap auto-retries and require manual resume"
    );
    h.shutdown();
}

#[tokio::test]
async fn test_par2_recovery_fetch_during_primary_backoff_does_not_fail_on_backup_430() {
    let tmp = TempDir::new().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let slice_size = 16_384usize;
    let payload = deterministic_bytes(6 * slice_size, 6);
    let expected_sha = sha256_hex(&payload);
    let payload_path = src_dir.join("payload.bin");
    std::fs::write(&payload_path, &payload).unwrap();

    let par2_paths = create_par2_set(
        &[payload_path],
        &src_dir,
        "recover",
        slice_size as u64,
        &[(0, 2)],
    )
    .unwrap();
    let idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let vol_bytes = std::fs::read(&par2_paths[1]).unwrap();

    let files: Vec<(&str, &[u8])> = vec![
        ("recover.par2", idx_bytes.as_slice()),
        ("payload.bin", payload.as_slice()),
        ("recover.vol00-02.par2", vol_bytes.as_slice()),
    ];
    let (nzb_xml, all_articles) = build_nzb_simple("par2-backoff", &files, slice_size);
    let payload_mids = file_segment_message_ids(&nzb_xml, "payload.bin");
    let vol_mids = file_segment_message_ids(&nzb_xml, "recover.vol00-02.par2");
    assert_eq!(payload_mids.len(), 6);
    assert!(!vol_mids.is_empty());

    let primary_state = Arc::new(MockNntpState::default());
    primary_state.insert_articles(all_articles.clone());
    primary_state.articles.lock().remove(&payload_mids[2]);

    let backup_state = Arc::new(MockNntpState::default());
    backup_state.insert_articles(all_articles);
    backup_state.articles.lock().remove(&payload_mids[2]);
    for mid in &vol_mids {
        backup_state.articles.lock().remove(mid);
    }

    let h = EngineTestHarness::builder()
        .base_dir(tmp.path().join("par2_backoff_recovery"))
        .with_state(primary_state.clone())
        .server_name("primary_par2")
        .connections(2)
        .primary_server_cfg(|srv| {
            srv.username = "alice".into();
            srv.password = "secret".into();
        })
        .add_plain_server(backup_state, |srv| {
            srv.name = "backup_no_vol".into();
            srv.display_name = "backup_no_vol".into();
        })
        .configure(|cfg| cfg.max_art_tries = 1)
        .build()
        .await;
    let engine = &h.engine;
    engine.set_connection_limit_backoff_base(Duration::from_millis(15));

    let nzo_id = h
        .add_named_nzb(
            "par2-backoff.nzb",
            &nzb_xml,
            "par2_backoff_job",
            PostProcessLevel::Delete,
        )
        .await;

    assert!(engine.download_next_job().await.unwrap());
    assert_eq!(h.job(&nzo_id).status, JobStatus::Verifying);

    engine.disconnect_idle_connections().await;
    *primary_state.auth_error_always.lock() = Some(ERR_502_IP_LIMIT.to_string());

    assert!(engine.postproc_next_job().await.unwrap());
    assert_eq!(
        h.job(&nzo_id).status,
        JobStatus::Verifying,
        "PAR2 recovery fetch blocked by primary 502 + backup 430 must stay Verifying, not Failed"
    );
    assert!(engine.is_global_paused());
    assert!(
        !engine.postproc_next_job().await.unwrap(),
        "paused PAR2 job must not busy-loop while provider backoff is active"
    );

    *primary_state.auth_error_always.lock() = None;
    h.expire_timed_pause_and_run().await;

    let done = h.job(&nzo_id);
    assert_eq!(done.status, JobStatus::Completed);
    assert!(done.fail_message.is_empty());
    assert_eq!(
        sha256_hex(&read_published_payload(&done.final_dir.unwrap())),
        expected_sha
    );
    h.shutdown();
}

#[tokio::test]
async fn test_temporary_provider_limit_does_not_shorten_existing_manual_pause() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    let nntp_state = Arc::new(MockNntpState::default());
    nntp_state.insert_articles(fix.articles.clone());
    *nntp_state.auth_error_always.lock() = Some(ERR_502_IP_LIMIT.to_string());

    let h = EngineTestHarness::builder()
        .base_dir(tmp.path().join("manual_pause_preserve"))
        .with_state(nntp_state)
        .server_name("limit_srv")
        .connections(2)
        .primary_server_cfg(|srv| {
            srv.username = "alice".into();
            srv.password = "secret".into();
        })
        .configure(|cfg| cfg.max_art_tries = 1)
        .build()
        .await;
    let engine = &h.engine;
    engine.set_connection_limit_backoff_base(Duration::from_millis(15));

    engine.pause_global(Some("Manual user pause".into())).await;
    h.add_nzb_with_opts(
        "force-during-manual-pause.nzb",
        &fix.nzb_xml,
        AddJobOptions {
            name: Some("force_manual_pause_job".into()),
            priority: Some(Priority::Force),
            pp: Some(PostProcessLevel::Delete),
            ..Default::default()
        },
    )
    .await;

    assert!(engine.download_next_job().await.unwrap());

    let diag = engine.diagnostics();
    assert!(diag.global_paused);
    assert!(
        diag.pause_until_ts.is_none(),
        "automatic provider limit backoff must NOT convert an indefinite manual pause into a timed auto-resume"
    );
    assert_eq!(diag.last_pause_reason.as_deref(), Some("Manual user pause"));
    h.shutdown();
}

#[tokio::test]
async fn downloading_job_keeps_password_edited_during_body_fetch() {
    use nzbrush_core::rar::create_rar5_volumes;

    let tmp = TempDir::new().unwrap();
    let payload = deterministic_bytes(65536, 9);
    let volumes = create_rar5_volumes(
        &[("demo.bin", &payload)],
        &tmp.path().join("archive"),
        &["demo.rar".into()],
        false,
        Some("newpass"),
    )
    .unwrap();
    let (xml, articles) = build_nzb_from_paths("demo", &volumes, 8192);
    let state = Arc::new(MockNntpState::default());
    state.insert_articles(articles);
    state.rtt_ms.store(40, Ordering::SeqCst);
    let h = EngineTestHarness::builder()
        .base_dir(tmp.path().join("data"))
        .with_state(state.clone())
        .server_name("primary")
        .connections(1)
        .build()
        .await;
    let engine = &h.engine;
    let id = h
        .add_nzb_with_opts(
            "demo.nzb",
            &xml,
            AddJobOptions {
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .nzo_ids
        .remove(0);
    let worker = engine.clone();
    let download = tokio::spawn(async move { worker.download_next_job().await.unwrap() });
    tokio::time::timeout(Duration::from_secs(5), async {
        let polling = nzbrush_test_support::Poll::within(std::time::Duration::from_secs(30));
        while state.requested_ids.lock().is_empty() {
            assert!(!polling.expired(), "condition did not settle");
            polling.retry().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(h.job(&id).status, JobStatus::Downloading);
    assert!(engine
        .change_job_options(&id, None, None, None, Some("newpass".into()))
        .unwrap());
    assert!(download.await.unwrap());
    assert_eq!(h.job(&id).password.as_deref(), Some("newpass"));
    assert!(engine.postproc_next_job().await.unwrap());
    let job = h.job(&id);
    assert_eq!(job.status, JobStatus::Completed, "{}", job.fail_message);
    assert_eq!(
        std::fs::read(job.final_dir.unwrap().join("demo.bin")).unwrap(),
        payload
    );
    h.shutdown();
}

#[tokio::test]
async fn resume_and_retry_clear_only_the_paused_priority() {
    let fix = build_three_part_fixture();
    let state = Arc::new(MockNntpState::default());
    state.insert_articles(fix.articles.clone());
    let server = MockNntpServer::start_plain(state).await;
    for (initial, retry, expected) in [
        (Priority::Paused, false, Priority::Normal),
        (Priority::Paused, true, Priority::Normal),
        (Priority::High, false, Priority::High),
    ] {
        let tmp = TempDir::new().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path());
        cfg.servers = vec![named_server_cfg("primary", server.addr.port(), 1, 0)];
        let engine = NzbEngine::new(cfg).unwrap();
        let id = engine
            .add_nzb_bytes(
                "demo.nzb",
                fix.nzb_xml.as_bytes(),
                AddJobOptions {
                    priority: Some(initial),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids
            .remove(0);
        if initial != Priority::Paused {
            assert!(engine.pause_job(&id).unwrap());
        }
        assert!(!engine.download_next_job().await.unwrap());
        if retry {
            assert_eq!(
                engine
                    .retry_job_async(&id, None, None)
                    .await
                    .unwrap()
                    .started(),
                Some(id.as_str())
            );
        } else {
            assert!(engine.resume_job_async(&id).await.unwrap());
        }
        let job = engine.get_job(&id).unwrap().unwrap();
        assert_eq!(job.status, JobStatus::Queued);
        assert_eq!(job.priority, expected);
        assert!(!job.paused);
        assert!(engine.download_next_job().await.unwrap());
        assert_eq!(
            engine.get_job(&id).unwrap().unwrap().status,
            JobStatus::Verifying
        );
    }
    server.shutdown();
}

#[tokio::test]
async fn pre_check_does_not_reject_a_retry_when_the_first_segment_is_local() {
    let fix = build_three_part_fixture();
    let mut first_articles = fix.articles.clone();
    first_articles.remove("part2@nzbrush.invalid");
    let h = EngineTestHarness::builder()
        .articles(first_articles)
        .server_name("primary")
        .connections(1)
        .configure(|cfg| cfg.pre_check = false)
        .build()
        .await;
    let (id, failed_job) = h.run_nzb("demo.nzb", &fix.nzb_xml).await;
    assert_eq!(failed_job.status, JobStatus::Failed);
    assert_eq!(
        h.engine.get_file_segments(&id, 0).unwrap()[0].state,
        SegmentState::Verified
    );
    let fill = Arc::new(MockNntpState::default());
    fill.insert_articles(fix.articles);
    fill.articles.lock().remove("part1@nzbrush.invalid");
    let replacement = MockNntpServer::start_plain(fill.clone()).await;
    h.engine
        .upsert_server(named_server_cfg("primary", replacement.addr.port(), 1, 0));
    h.engine.update_config(|cfg| cfg.pre_check = true);
    let retry = h.engine.retry_job_async(&id, None, None).await.unwrap();
    h.run_until_idle().await;
    h.assert_completed_file_sha(retry.started().unwrap(), "payload.bin", THREE_PART_SHA256);
    assert_eq!(*fill.requested_ids.lock(), ["part2@nzbrush.invalid"]);
    h.shutdown();
    replacement.shutdown();
}
