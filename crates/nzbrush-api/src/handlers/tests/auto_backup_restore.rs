use super::secrets_and_backups::{assert_no_sentinel_in_bytes, wait_for_job_status};
use super::{sample_nzb, TestApiHarness};
use axum::{
    http::{header, StatusCode},
    routing::get,
    Router,
};
use nzbrush_core::state::JobStatus;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::sync::Notify;

#[tokio::test]
async fn auto_backup_download_and_restore_closed_loop_security_and_conflict_guard() {
    use nzbrush_core::config::{QuotaPeriod, ServerConfig};
    use nzbrush_core::state::HistoryRecord;
    use nzbrush_engine::engine::AddJobOptions;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let api = TestApiHarness::with_custom_state(|st| {
        st.engine.update_config(|cfg| {
            cfg.auto_backup.enabled = true;
            cfg.auto_backup.include_config = true;
            cfg.auto_backup.include_state_db = true;
            cfg.quota_period = QuotaPeriod::Day;
            cfg.quota_size_bytes = 10_000;
        });
    })
    .await;

    // Seed live DB with a queued job, a job stuck in Downloading (to verify queue_repair on restore),
    // a history entry, and recorded quota usage.
    let job_a = api
        .engine
        .add_nzb_bytes(
            "snapshot_job.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions {
                name: Some("SnapshotJob".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let mut stuck_job = api.engine.get_job(&job_a).unwrap().unwrap();
    stuck_job.status = JobStatus::Downloading;
    api.engine.update_job_record(&stuck_job).unwrap();

    api.engine
        .upsert_history_record(&HistoryRecord {
            nzo_id: "hist_before_backup".into(),
            name: "BeforeBackupHistory".into(),
            nzb_name: "before.nzb".into(),
            category: "*".into(),
            pp: "D".into(),
            script: "Default".into(),
            status: "Completed".into(),
            fail_message: String::new(),
            bytes: 4096,
            storage: String::new(),
            path: String::new(),
            completed: 1_700_000_100,
            download_time: 2,
            postproc_time: 1,
            archived: false,
            stage_log: Vec::new(),
            retry_count: 0,
            password: None,
            failure_url: None,
            content_hash: "hash_before_bk".into(),
            perf_telemetry: None,
            stage_timings: None,
        })
        .unwrap();

    // Create an automatic backup pair (redacted config TOML + scrubbed state DB).
    let run = api.post_form_json("mode=run_auto_backup", &[]).await;
    assert_eq!(run["status"], true);
    let bdir = Path::new(run["report"]["backup_dir"].as_str().unwrap()).to_path_buf();
    let cfg_name = run["report"]["config_backup"]["filename"]
        .as_str()
        .unwrap()
        .to_string();
    let db_name = run["report"]["state_db_backup"]["filename"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Auth & method enforcement for download_auto_backup & restore_auto_backup.
    for mode in ["download_auto_backup", "restore_auto_backup"] {
        assert_eq!(
            api.raw_post(&format!("mode={mode}&value={db_name}"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED,
            "{mode} must reject anonymous caller"
        );
        assert_eq!(
            api.raw_post(&format!("mode={mode}&apikey=test-nzb-key&value={db_name}"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN,
            "{mode} must reject scoped NZB key"
        );
        assert_eq!(
            api.raw_get(&format!("mode={mode}&apikey=test-api-key&value={db_name}"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{mode} must reject HTTP GET"
        );
    }

    // 2. POST download_auto_backup downloads exact .db and .toml bytes with security headers.
    let dl_db_resp = api
        .post_form_resp("mode=download_auto_backup", &[("value", db_name.as_str())])
        .await;
    assert_eq!(dl_db_resp.status(), StatusCode::OK);
    assert_eq!(
        dl_db_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/vnd.sqlite3")
    );
    assert_eq!(
        dl_db_resp
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok()),
        Some(format!("attachment; filename=\"{db_name}\"").as_str())
    );
    assert_eq!(
        dl_db_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert!(dl_db_resp
        .headers()
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("no-store"));
    let dl_db_bytes = dl_db_resp.bytes().await.unwrap();
    assert_eq!(
        dl_db_bytes.as_ref(),
        std::fs::read(bdir.join(&db_name)).unwrap().as_slice()
    );

    let dl_cfg_resp = api
        .post_form_resp("mode=download_auto_backup", &[("value", cfg_name.as_str())])
        .await;
    assert_eq!(dl_cfg_resp.status(), StatusCode::OK);
    assert_eq!(
        dl_cfg_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/toml; charset=utf-8")
    );
    assert_eq!(
        dl_cfg_resp
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok()),
        Some(format!("attachment; filename=\"{cfg_name}\"").as_str())
    );
    assert_eq!(
        dl_cfg_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let dl_cfg_bytes = dl_cfg_resp.bytes().await.unwrap();
    assert_eq!(
        dl_cfg_bytes.as_ref(),
        std::fs::read(bdir.join(&cfg_name)).unwrap().as_slice()
    );

    // 3. Traversal, unrecognized filenames, missing files, and symlinks are rejected.
    for bad in [
        "../nzbrush.toml",
        "foo/bar.db",
        "..\\nzbrush.toml",
        "manual_backup.db",
        "",
    ] {
        assert_eq!(
            api.post_form_resp("mode=download_auto_backup", &[("value", bad)])
                .await
                .status(),
            StatusCode::BAD_REQUEST,
            "download_auto_backup must reject '{bad}'"
        );
        assert_eq!(
            api.post_form_resp("mode=restore_auto_backup", &[("value", bad)])
                .await
                .status(),
            StatusCode::BAD_REQUEST,
            "restore_auto_backup must reject '{bad}'"
        );
    }

    assert_eq!(
        api.post_form_resp(
            "mode=download_auto_backup",
            &[("value", "auto_state_20200101_000000.db")]
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        api.post_form_resp(
            "mode=restore_auto_backup",
            &[("value", "auto_state_20200101_000000.db")]
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );

    #[cfg(unix)]
    {
        let outside = bdir.parent().unwrap().join("outside_secret.db");
        std::fs::write(&outside, b"secret-bytes").unwrap();
        let sym_name = "auto_state_20210101_000000.db";
        std::os::unix::fs::symlink(&outside, bdir.join(sym_name)).unwrap();
        assert_eq!(
            api.post_form_resp("mode=download_auto_backup", &[("value", sym_name)])
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            api.post_form_resp("mode=restore_auto_backup", &[("value", sym_name)])
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }

    // 4. Restoring a redacted .toml config snapshot is rejected with 400 Bad Request.
    let toml_restore = api
        .post_form_resp("mode=restore_auto_backup", &[("value", cfg_name.as_str())])
        .await;
    assert_eq!(toml_restore.status(), StatusCode::BAD_REQUEST);

    // 5. Mutate live state after snapshot (delete job_a, add a new job & new history record).
    assert!(api.engine.delete_job(&job_a, false).unwrap());
    let post_job = api
        .engine
        .add_nzb_bytes(
            "after_backup.nzb",
            sample_nzb()
                .replace("seg1@example.invalid", "after-seg1@example.invalid")
                .as_bytes(),
            AddJobOptions {
                name: Some("AfterBackupJob".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    api.engine
        .upsert_history_record(&HistoryRecord {
            nzo_id: "hist_after_backup".into(),
            name: "AfterBackupHistory".into(),
            nzb_name: "after.nzb".into(),
            category: "*".into(),
            pp: "D".into(),
            script: "Default".into(),
            status: "Completed".into(),
            fail_message: String::new(),
            bytes: 2048,
            storage: String::new(),
            path: String::new(),
            completed: 1_700_000_200,
            download_time: 1,
            postproc_time: 1,
            archived: false,
            stage_log: Vec::new(),
            retry_count: 0,
            password: None,
            failure_url: None,
            content_hash: "hash_after_bk".into(),
            perf_telemetry: None,
            stage_timings: None,
        })
        .unwrap();

    // 6. Active download worker in-flight causes restore_auto_backup to return 409 Conflict.
    let nntp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nntp_port = nntp_listener.local_addr().unwrap().port();
    let release_nntp = Arc::new(Notify::new());
    let release_bg = Arc::clone(&release_nntp);
    let nntp_task = tokio::spawn(async move {
        if let Ok((stream, _)) = nntp_listener.accept().await {
            let (reader, mut writer) = stream.into_split();
            let _ = writer.write_all(b"200 Mock NNTP ready\r\n").await;
            let mut lines = BufReader::new(reader).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.to_ascii_uppercase().starts_with("QUIT") {
                    let _ = writer.write_all(b"205 Bye\r\n").await;
                    break;
                }
                if line.to_ascii_uppercase().starts_with("BODY")
                    || line.to_ascii_uppercase().starts_with("ARTICLE")
                {
                    release_bg.notified().await;
                    let _ = writer.write_all(b"430 No such article\r\n").await;
                } else {
                    let _ = writer.write_all(b"200 OK\r\n").await;
                }
            }
        }
    });

    api.engine.upsert_server(ServerConfig {
        name: "mock-stall".into(),
        host: "127.0.0.1".into(),
        port: nntp_port,
        ssl: false,
        connections: 1,
        priority: 0,
        timeout_secs: 15,
        ..ServerConfig::default()
    });
    let worker_eng = Arc::clone(&api.engine);
    let worker_task = tokio::spawn(async move { worker_eng.run_until_idle().await });

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while api.engine.ui_event_fingerprint().active_downloads == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected active download worker to claim job"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let conflict_resp = api
        .post_form_resp("mode=restore_auto_backup", &[("value", db_name.as_str())])
        .await;
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);

    // Pause and release the stalled worker so no downloads are in-flight.
    api.engine
        .pause_global(Some("prepare restore".into()))
        .await;
    release_nntp.notify_waiters();
    let _ = tokio::time::timeout(Duration::from_secs(5), worker_task).await;
    nntp_task.abort();

    // Wait briefly for active_download_ids guard to drop cleanly.
    let idle_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while api.engine.ui_event_fingerprint().active_downloads > 0 {
        assert!(tokio::time::Instant::now() < idle_deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 7. config_lock blocks restore_auto_backup with 403 while download_auto_backup still works.
    api.engine.update_config(|c| c.config_lock = true);
    assert_eq!(
        api.post_form_resp("mode=restore_auto_backup", &[("value", db_name.as_str())])
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        api.post_form_resp("mode=download_auto_backup", &[("value", db_name.as_str())])
            .await
            .status(),
        StatusCode::OK
    );
    api.engine.update_config(|c| c.config_lock = false);

    // 8. POST restore_auto_backup restores the .db snapshot, runs queue_repair, and reloads state.
    let restored = api
        .post_form_json("mode=restore_auto_backup", &[("value", db_name.as_str())])
        .await;
    assert_eq!(restored["status"], true);
    assert_eq!(restored["restored"]["filename"], db_name);
    assert_eq!(restored["restored"]["restart_required"], false);
    assert_eq!(restored["restored"]["reset_jobs"], 1);
    assert!(restored["auto_backup"]["files"].is_array());

    // Pre-snapshot job is back and repaired from Downloading -> Queued; post-snapshot job is gone.
    let restored_job = api.engine.get_job(&job_a).unwrap().expect("job_a restored");
    assert_eq!(restored_job.status, JobStatus::Queued);
    assert!(api.engine.get_job(&post_job).unwrap().is_none());

    // History matches snapshot state (before present, after gone).
    let hist = api.engine.list_history(false, false, None, None).unwrap();
    assert!(hist.iter().any(|h| h.nzo_id == "hist_before_backup"));
    assert!(!hist.iter().any(|h| h.nzo_id == "hist_after_backup"));
}

#[tokio::test]
async fn restore_reconciles_redacted_and_recoverable_fetching_jobs_p2_02() {
    use nzbrush_engine::engine::AddJobOptions;

    let release_initial = Arc::new(Notify::new());
    let release_for_srv = Arc::clone(&release_initial);
    let serve_public_now = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let serve_flag = Arc::clone(&serve_public_now);

    let app = Router::new()
        .route(
            "/secret.nzb",
            get({
                let release = Arc::clone(&release_for_srv);
                let serve_flag = Arc::clone(&serve_flag);
                move || {
                    let release = Arc::clone(&release);
                    let serve_flag = Arc::clone(&serve_flag);
                    async move {
                        if !serve_flag.load(std::sync::atomic::Ordering::SeqCst) {
                            release.notified().await;
                        }
                        (StatusCode::OK, sample_nzb())
                    }
                }
            }),
        )
        .route(
            "/public.nzb",
            get({
                let release = Arc::clone(&release_for_srv);
                let serve_flag = Arc::clone(&serve_flag);
                move || {
                    let release = Arc::clone(&release);
                    let serve_flag = Arc::clone(&serve_flag);
                    async move {
                        if !serve_flag.load(std::sync::atomic::Ordering::SeqCst) {
                            release.notified().await;
                        }
                        let public_nzb = sample_nzb()
                            .replace("seg1@example.invalid", "public-fetch-seg1@example.invalid");
                        (StatusCode::OK, public_nzb)
                    }
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let api = TestApiHarness::with_custom_state(|st| {
        st.engine.update_config(|cfg| {
            cfg.auto_backup.enabled = true;
            cfg.auto_backup.include_config = false;
            cfg.auto_backup.include_state_db = true;
        });
    })
    .await;

    let secret_url = format!("http://127.0.0.1:{port}/secret.nzb?apikey=SecretFetchKey999");
    let public_url = format!("http://127.0.0.1:{port}/public.nzb");

    let secret_id = api
        .engine
        .enqueue_add_url_async(
            secret_url,
            AddJobOptions {
                name: Some("SecretFetchJob".into()),
                ..Default::default()
            },
        )
        .unwrap();
    let public_id = api
        .engine
        .enqueue_add_url_async(
            public_url,
            AddJobOptions {
                name: Some("PublicFetchJob".into()),
                ..Default::default()
            },
        )
        .unwrap();

    // Verify both placeholders are persisted in Fetching state before taking snapshot.
    assert_eq!(
        api.engine.get_job(&secret_id).unwrap().unwrap().status,
        JobStatus::Fetching
    );
    assert_eq!(
        api.engine.get_job(&public_id).unwrap().unwrap().status,
        JobStatus::Fetching
    );

    let run = api.post_form_json("mode=run_auto_backup", &[]).await;
    assert_eq!(run["status"], true);
    let db_name = run["report"]["state_db_backup"]["filename"]
        .as_str()
        .unwrap()
        .to_string();

    // Cancel and clear live placeholders, then release stalled initial HTTP requests and wait
    // for their background fetch tasks to settle before restoring.
    let _ = api.engine.delete_job(&secret_id, false);
    let _ = api.engine.delete_job(&public_id, false);
    serve_public_now.store(true, std::sync::atomic::Ordering::SeqCst);
    release_initial.notify_waiters();

    // Restore snapshot:
    // - secret_id (redacted URL in scrubbed backup) must transition to Failed + History (not stuck in Fetching)
    // - public_id (valid unredacted public URL) must be re-dispatched and complete fetch into Queued!
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let restored = loop {
        let resp = api
            .post_form_resp("mode=restore_auto_backup", &[("value", db_name.as_str())])
            .await;
        if resp.status() == StatusCode::CONFLICT {
            release_initial.notify_waiters();
            assert!(
                tokio::time::Instant::now() < deadline,
                "initial fetch tasks did not clear before restore"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
            continue;
        }
        assert_eq!(resp.status(), StatusCode::OK);
        break resp.json::<serde_json::Value>().await.unwrap();
    };
    assert_eq!(restored["status"], true);

    assert!(
        api.engine.get_job(&secret_id).unwrap().is_none(),
        "redacted Fetching placeholder must be removed from active jobs"
    );
    let hist = api.engine.list_history(false, false, None, None).unwrap();
    let failed_entry = hist
        .iter()
        .find(|h| h.nzo_id == secret_id)
        .expect("redacted Fetching placeholder must be recorded in History as Failed");
    assert_eq!(failed_entry.status, "Failed");
    assert_eq!(
        failed_entry.fail_message,
        "URL fetch source credentials were removed in backup; please re-submit the NZB source."
    );

    wait_for_job_status(&api.engine, &public_id, JobStatus::Queued).await;
    let recovered = api
        .engine
        .get_job(&public_id)
        .unwrap()
        .expect("public Fetching job must recover to Queued");
    assert_eq!(recovered.status, JobStatus::Queued);

    srv_handle.abort();
}

#[tokio::test]
async fn restore_rebuilds_paused_jobs_and_preserves_global_pause_p2_03() {
    use nzbrush_core::config::ServerConfig;
    use nzbrush_engine::engine::AddJobOptions;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let api = TestApiHarness::with_custom_state(|st| {
        st.engine.update_config(|cfg| {
            cfg.auto_backup.enabled = true;
            cfg.auto_backup.include_config = false;
            cfg.auto_backup.include_state_db = true;
        });
    })
    .await;

    // Snapshot has job_a Queued and job_b Paused.
    let job_a = api
        .engine
        .add_nzb_bytes(
            "queued_a.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions {
                name: Some("QueuedInSnapshot".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let job_b = api
        .engine
        .add_nzb_bytes(
            "paused_b.nzb",
            sample_nzb()
                .replace("seg1@example.invalid", "paused-b-seg1@example.invalid")
                .as_bytes(),
            AddJobOptions {
                name: Some("PausedInSnapshot".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    assert!(api.engine.pause_job(&job_b).unwrap());

    let run = api.post_form_json("mode=run_auto_backup", &[]).await;
    assert_eq!(run["status"], true);
    let db_name = run["report"]["state_db_backup"]["filename"]
        .as_str()
        .unwrap()
        .to_string();

    // Mutate live runtime pause state after backup:
    // pause job_a (populates in-memory paused_jobs with job_a), resume job_b, and enable global pause.
    assert!(api.engine.pause_job(&job_a).unwrap());
    assert!(api.engine.resume_job(&job_b).unwrap());
    api.engine
        .pause_global(Some("manual pause before restore".into()))
        .await;
    assert!(api.engine.is_global_paused());

    // Restore snapshot: paused_jobs must drop stale job_a and re-hydrate job_b, while global_paused stays true.
    let restored = api
        .post_form_json("mode=restore_auto_backup", &[("value", db_name.as_str())])
        .await;
    assert_eq!(restored["status"], true);
    assert!(
        api.engine.is_global_paused(),
        "global_paused must be preserved across restore"
    );
    assert_eq!(
        api.engine.get_job(&job_a).unwrap().unwrap().status,
        JobStatus::Queued
    );
    assert_eq!(
        api.engine.get_job(&job_b).unwrap().unwrap().status,
        JobStatus::Paused
    );

    // Unpause globally and run download_next_job against a mock NNTP server returning 430:
    // If stale paused_jobs still held job_a, download_next_job would spuriously re-pause job_a
    // instead of running it to completion/failure!
    let nntp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nntp_port = nntp_listener.local_addr().unwrap().port();
    let nntp_task = tokio::spawn(async move {
        if let Ok((stream, _)) = nntp_listener.accept().await {
            let (reader, mut writer) = stream.into_split();
            let _ = writer.write_all(b"200 Mock NNTP ready\r\n").await;
            let mut lines = BufReader::new(reader).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.to_ascii_uppercase().starts_with("QUIT") {
                    let _ = writer.write_all(b"205 Bye\r\n").await;
                    break;
                }
                if line.to_ascii_uppercase().starts_with("BODY")
                    || line.to_ascii_uppercase().starts_with("ARTICLE")
                {
                    let _ = writer.write_all(b"430 No such article\r\n").await;
                } else {
                    let _ = writer.write_all(b"200 OK\r\n").await;
                }
            }
        }
    });

    api.engine.upsert_server(ServerConfig {
        name: "mock-p2-03".into(),
        host: "127.0.0.1".into(),
        port: nntp_port,
        ssl: false,
        connections: 1,
        priority: 0,
        timeout_secs: 5,
        ..ServerConfig::default()
    });
    api.engine.resume_global().await;
    assert!(api.engine.download_next_job().await.unwrap());

    // job_a ran (must NOT have been spuriously paused back to JobStatus::Paused), while job_b remained Paused.
    if let Some(a_after) = api.engine.get_job(&job_a).unwrap() {
        assert_ne!(
            a_after.status,
            JobStatus::Paused,
            "restored Queued job_a must not be spuriously re-paused by stale paused_jobs"
        );
    }
    assert_eq!(
        api.engine.get_job(&job_b).unwrap().unwrap().status,
        JobStatus::Paused
    );

    nntp_task.abort();
}

#[tokio::test]
async fn backup_error_responses_carry_stable_codes_and_zero_server_paths_p3_02() {
    use nzbrush_core::config::InetExposure;

    let api = TestApiHarness::with_custom_state(|st| {
        st.engine.update_config(|cfg| {
            cfg.auto_backup.enabled = true;
            cfg.auto_backup.include_config = true;
            cfg.auto_backup.include_state_db = true;
            cfg.inet_exposure = InetExposure::FullWeb;
            cfg.xff_trusted_hosts = vec!["127.0.0.1".into()];
        });
    })
    .await;

    let run = api.post_form_json("mode=run_auto_backup", &[]).await;
    assert_eq!(run["status"], true);
    let bdir = Path::new(run["report"]["backup_dir"].as_str().unwrap()).to_path_buf();
    let bdir_str = bdir.display().to_string();
    let admin_str = api.engine.config_snapshot().admin_dir.display().to_string();
    let cfg_name = run["report"]["config_backup"]["filename"]
        .as_str()
        .unwrap()
        .to_string();
    let db_name = run["report"]["state_db_backup"]["filename"]
        .as_str()
        .unwrap()
        .to_string();

    // Plant a corrupt .db snapshot matching the strict filename pattern.
    let corrupt_name = "auto_state_20230101_000000.db";
    std::fs::write(bdir.join(corrupt_name), b"not a valid sqlite database").unwrap();

    let assert_clean_error = |status: StatusCode,
                              body: &serde_json::Value,
                              expected_status: StatusCode,
                              expected_code: &str| {
        assert_eq!(status, expected_status, "body={body}");
        assert_eq!(body["status"], false, "body={body}");
        assert_eq!(body["code"], expected_code, "body={body}");
        let raw = body.to_string();
        assert!(
            !raw.contains(&bdir_str),
            "leaked backup_dir in error: {raw}"
        );
        assert!(
            !raw.contains(&admin_str),
            "leaked admin_dir in error: {raw}"
        );
    };

    // 1. Invalid filename -> invalid_backup_name
    let r = api
        .post_form_resp("mode=download_auto_backup", &[("value", "../nzbrush.toml")])
        .await;
    let s = r.status();
    let v: serde_json::Value = r.json().await.unwrap();
    assert_clean_error(s, &v, StatusCode::BAD_REQUEST, "invalid_backup_name");

    let r = api
        .post_form_resp("mode=restore_auto_backup", &[("value", "manual_backup.db")])
        .await;
    let s = r.status();
    let v: serde_json::Value = r.json().await.unwrap();
    assert_clean_error(s, &v, StatusCode::BAD_REQUEST, "invalid_backup_name");

    // 2. Missing file -> backup_not_found
    let r = api
        .post_form_resp(
            "mode=download_auto_backup",
            &[("value", "auto_state_20200101_000000.db")],
        )
        .await;
    let s = r.status();
    let v: serde_json::Value = r.json().await.unwrap();
    assert_clean_error(s, &v, StatusCode::NOT_FOUND, "backup_not_found");

    let r = api
        .post_form_resp(
            "mode=restore_auto_backup",
            &[("value", "auto_state_20200101_000000.db")],
        )
        .await;
    let s = r.status();
    let v: serde_json::Value = r.json().await.unwrap();
    assert_clean_error(s, &v, StatusCode::NOT_FOUND, "backup_not_found");

    // 3. TOML restore -> unsupported_restore_target
    let r = api
        .post_form_resp("mode=restore_auto_backup", &[("value", cfg_name.as_str())])
        .await;
    let s = r.status();
    let v: serde_json::Value = r.json().await.unwrap();
    assert_clean_error(s, &v, StatusCode::BAD_REQUEST, "unsupported_restore_target");

    // 4. Corrupt DB restore -> invalid_backup_snapshot
    let r = api
        .post_form_resp("mode=restore_auto_backup", &[("value", corrupt_name)])
        .await;
    let s = r.status();
    let v: serde_json::Value = r.json().await.unwrap();
    assert_clean_error(s, &v, StatusCode::BAD_REQUEST, "invalid_backup_snapshot");

    // 5. External caller (via trusted proxy X-Forwarded-For) omits backup_dir across all
    //    auto-backup endpoints (status, run, restore).
    let config: serde_json::Value = api
        .raw_get("mode=get_config&section=misc&apikey=test-api-key")
        .header("x-forwarded-for", "203.0.113.42")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(config["config"]["misc"].is_object());
    assert!(config["config"]["misc"].get("xff_trusted_hosts").is_none());
    for (key, value) in [
        ("xff_trusted_hosts", ""),
        ("batch", r#"[["xff_trusted_hosts",""]]"#),
    ] {
        let response = api
            .raw_post(&format!(
                "mode=set_config&section=misc&keyword={key}&apikey=test-api-key"
            ))
            .header("x-forwarded-for", "203.0.113.42")
            .form(&[("value", value)])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    assert!(config["config"]["misc"].get("backup_dir").is_none());
    let update = api
        .raw_post("mode=set_config&section=misc&keyword=batch&apikey=test-api-key")
        .header("x-forwarded-for", "203.0.113.42")
        .form(&[("value", r#"[["backup_dir","/tmp/not-applied"]]"#)])
        .send()
        .await
        .unwrap();
    assert_eq!(update.status(), StatusCode::FORBIDDEN);
    assert!(api.engine.config_snapshot().backup_dir.is_none());
    let ext_status = api
        .raw_get("mode=auto_backup_status&apikey=test-api-key")
        .header("x-forwarded-for", "203.0.113.42")
        .send()
        .await
        .unwrap();
    assert_eq!(ext_status.status(), StatusCode::OK);
    let ext_status_json: serde_json::Value = ext_status.json().await.unwrap();
    assert_eq!(ext_status_json["status"], true);
    assert!(
        ext_status_json["auto_backup"].get("backup_dir").is_none(),
        "external auto_backup_status must omit server backup_dir: {ext_status_json}"
    );

    let ext_run = api
        .raw_post("mode=run_auto_backup&apikey=test-api-key")
        .header("x-forwarded-for", "203.0.113.42")
        .send()
        .await
        .unwrap();
    assert_eq!(ext_run.status(), StatusCode::OK);
    let ext_run_json: serde_json::Value = ext_run.json().await.unwrap();
    assert_eq!(ext_run_json["status"], true);
    assert!(
        ext_run_json["report"].get("backup_dir").is_none(),
        "external run_auto_backup report must omit server backup_dir: {ext_run_json}"
    );
    assert!(
        ext_run_json["auto_backup"].get("backup_dir").is_none(),
        "external run_auto_backup status must omit server backup_dir: {ext_run_json}"
    );

    let ext_resp = api
        .raw_post(&format!(
            "mode=restore_auto_backup&apikey=test-api-key&value={db_name}"
        ))
        .header("x-forwarded-for", "203.0.113.42")
        .send()
        .await
        .unwrap();
    assert_eq!(ext_resp.status(), StatusCode::OK);
    let ext_json: serde_json::Value = ext_resp.json().await.unwrap();
    assert_eq!(ext_json["status"], true);
    assert!(
        ext_json["auto_backup"].get("backup_dir").is_none(),
        "external restore response must omit server backup_dir: {ext_json}"
    );
}

#[tokio::test]
async fn downloaded_auto_backup_scrubs_braced_filename_and_nzb_title_passwords_p1_02() {
    use nzbrush_core::state::StateStore;
    use nzbrush_engine::engine::AddJobOptions;

    let api = TestApiHarness::with_custom_state(|st| {
        st.engine.update_config(|cfg| {
            cfg.auto_backup.enabled = true;
            cfg.auto_backup.include_config = false;
            cfg.auto_backup.include_state_db = true;
        });
    })
    .await;

    let nzb_with_title_pw = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <head>
    <meta type="title">Movie{{TitleSecret88}}</meta>
  </head>
  <file poster="test@example.com" date="1700000000" subject="Movie{{TitleSecret88}}.rar (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments>
      <segment bytes="1024" number="1">p102-seg1@example.invalid</segment>
    </segments>
  </file>
</nzb>"#;

    let nzo_id = api
        .engine
        .add_nzb_bytes(
            "Example{{BracedSecret99}}.nzb",
            nzb_with_title_pw.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    let run = api.post_form_json("mode=run_auto_backup", &[]).await;
    assert_eq!(run["status"], true);
    let db_name = run["report"]["state_db_backup"]["filename"]
        .as_str()
        .unwrap()
        .to_string();

    let dl_resp = api
        .post_form_resp("mode=download_auto_backup", &[("value", db_name.as_str())])
        .await;
    assert_eq!(dl_resp.status(), StatusCode::OK);
    let dl_bytes = dl_resp.bytes().await.unwrap();

    assert_no_sentinel_in_bytes(
        "downloaded auto_backup .db",
        &dl_bytes,
        &["BracedSecret99", "TitleSecret88"],
    );

    let tmp_dir = TempDir::new().unwrap();
    let downloaded_path = tmp_dir.path().join("downloaded.db");
    std::fs::write(&downloaded_path, &dl_bytes).unwrap();

    let backup_store = StateStore::open(&downloaded_path).unwrap();
    let job = backup_store
        .get_job(&nzo_id)
        .unwrap()
        .expect("job row present in downloaded backup");
    let job_debug = format!("{job:?}");
    let decompressed_xml = backup_store
        .get_job_nzb_xml(&nzo_id)
        .unwrap()
        .unwrap_or_default();

    for secret in ["BracedSecret99", "TitleSecret88"] {
        assert!(
            !job_debug.contains(secret),
            "downloaded backup job columns leaked {secret}: {job_debug}"
        );
        assert!(
            !decompressed_xml.contains(secret),
            "downloaded backup decompressed nzb_xml leaked {secret}: {decompressed_xml}"
        );
    }
}

#[tokio::test]
async fn concurrent_worker_admission_and_restore_serialize_cleanly_p2_01() {
    use nzbrush_core::config::ServerConfig;
    use nzbrush_engine::engine::AddJobOptions;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let api = TestApiHarness::with_custom_state(|st| {
        st.engine.update_config(|cfg| {
            cfg.auto_backup.enabled = true;
            cfg.auto_backup.include_config = false;
            cfg.auto_backup.include_state_db = true;
        });
    })
    .await;

    let job_id = api
        .engine
        .add_nzb_bytes(
            "race_job.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions {
                name: Some("RaceJob".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    let run = api.post_form_json("mode=run_auto_backup", &[]).await;
    assert_eq!(run["status"], true);
    let db_name = run["report"]["state_db_backup"]["filename"]
        .as_str()
        .unwrap()
        .to_string();

    let nntp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nntp_port = nntp_listener.local_addr().unwrap().port();
    let nntp_task = tokio::spawn(async move {
        while let Ok((stream, _)) = nntp_listener.accept().await {
            tokio::spawn(async move {
                let (reader, mut writer) = stream.into_split();
                let _ = writer.write_all(b"200 Mock NNTP ready\r\n").await;
                let mut lines = BufReader::new(reader).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if line.to_ascii_uppercase().starts_with("QUIT") {
                        let _ = writer.write_all(b"205 Bye\r\n").await;
                        break;
                    }
                    if line.to_ascii_uppercase().starts_with("BODY")
                        || line.to_ascii_uppercase().starts_with("ARTICLE")
                    {
                        let _ = writer.write_all(b"430 No such article\r\n").await;
                    } else {
                        let _ = writer.write_all(b"200 OK\r\n").await;
                    }
                }
            });
        }
    });

    api.engine.upsert_server(ServerConfig {
        name: "mock-race".into(),
        host: "127.0.0.1".into(),
        port: nntp_port,
        ssl: false,
        connections: 1,
        priority: 0,
        timeout_secs: 5,
        ..ServerConfig::default()
    });

    // Race worker download/postproc admission against restore_auto_backup concurrently.
    let worker_eng = Arc::clone(&api.engine);
    let dl_fut = async move {
        let _ = worker_eng.download_next_job().await;
    };
    let pp_eng = Arc::clone(&api.engine);
    let pp_fut = async move {
        let _ = pp_eng.postproc_next_job().await;
    };
    let restore_form = [("value", db_name.as_str())];
    let restore_fut = api.post_form_resp("mode=restore_auto_backup", &restore_form);

    let (_, _, resp) = tokio::join!(dl_fut, pp_fut, restore_fut);
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(
        status == StatusCode::OK || status == StatusCode::CONFLICT,
        "concurrent restore must either succeed cleanly or return 409 conflict, got {status}: {body}"
    );
    if status == StatusCode::CONFLICT {
        assert_eq!(body["code"], "restore_conflict");
        // After workers settle, retrying restore succeeds and brings job_id back cleanly.
        let retry_json = api
            .post_form_json("mode=restore_auto_backup", &[("value", db_name.as_str())])
            .await;
        assert_eq!(retry_json["status"], true);
        assert_eq!(
            api.engine.get_job(&job_id).unwrap().unwrap().status,
            JobStatus::Queued
        );
    }

    nntp_task.abort();
}

#[tokio::test]
async fn manual_restore_api_returns_409_during_active_url_fetch_and_rescrubs_legacy_download() {
    use nzbrush_core::state::{HistoryRecord, StateStore};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let api = TestApiHarness::with_custom_state(|st| {
        st.engine.update_config(|cfg| {
            cfg.auto_backup.enabled = true;
            cfg.auto_backup.include_config = false;
            cfg.auto_backup.include_state_db = true;
        });
    })
    .await;

    // 1. Legacy pre-upgrade .db backup (without `backup_scrub_version`) is re-scrubbed on download.
    let bdir = api.engine.config_snapshot().admin_dir.join("backups");
    std::fs::create_dir_all(&bdir).unwrap();
    let legacy_name = "auto_state_20240101_000000.db";
    let legacy_path = bdir.join(legacy_name);
    {
        let legacy_store = StateStore::open(&legacy_path).unwrap();
        legacy_store
            .upsert_history(&HistoryRecord {
                nzo_id: "legacy_api_h1".into(),
                name: "LegacyApi{{ApiLegacyPass99}}".into(),
                nzb_name: "LegacyApi{{ApiLegacyPass99}}.nzb".into(),
                category: "*".into(),
                pp: "D".into(),
                script: "Default".into(),
                status: "Completed".into(),
                fail_message: String::new(),
                bytes: 128,
                storage: String::new(),
                path: String::new(),
                completed: 1_700_000_000,
                download_time: 1,
                postproc_time: 1,
                archived: false,
                stage_log: Vec::new(),
                retry_count: 0,
                password: None,
                failure_url: None,
                content_hash: "legacy_api_hash".into(),
                perf_telemetry: None,
                stage_timings: None,
            })
            .unwrap();
    }
    let dl = api
        .post_form_resp("mode=download_auto_backup", &[("value", legacy_name)])
        .await;
    assert_eq!(dl.status(), StatusCode::OK);
    let dl_bytes = dl.bytes().await.unwrap();
    assert_no_sentinel_in_bytes("legacy backup download", &dl_bytes, &["ApiLegacyPass99"]);

    // 2. Manual `mode=restore` returns 409 Conflict while an async URL fetch is in-flight.
    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let started_tx = Arc::new(parking_lot::Mutex::new(Some(started_tx)));
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let nzb = sample_nzb();
        while let Ok((mut sock, _)) = listener.accept().await {
            let started_c = Arc::clone(&started_tx);
            let release_c = Arc::clone(&release_rx);
            let nzb_c = nzb.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                if let Some(tx) = started_c.lock().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = release_c.lock().await.take() {
                    let _ = rx.await;
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-nzb\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    nzb_c.len(),
                    nzb_c
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let _ = api
        .engine
        .enqueue_add_url_async(
            format!("http://127.0.0.1:{port}/hold.nzb"),
            nzbrush_engine::engine::AddJobOptions::default(),
        )
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), started_rx)
        .await
        .unwrap()
        .unwrap();

    let bk = api.post_form_json("mode=backup", &[]).await;
    assert_eq!(bk["status"], true);
    let restore_conflict = api.post_form_resp("mode=restore", &[]).await;
    assert_eq!(restore_conflict.status(), StatusCode::CONFLICT);
    let conflict_body: serde_json::Value = restore_conflict.json().await.unwrap();
    assert_eq!(conflict_body["code"], "restore_conflict");

    let _ = release_tx.send(());
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let r = api.post_form_resp("mode=restore", &[]).await;
        if r.status() == StatusCode::OK {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "manual restore never cleared 409"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    srv.abort();
}

#[tokio::test]
async fn slow_rss_poll_returns_409_for_both_manual_and_auto_restore_api() {
    use nzbrush_core::config::{RssFeedConfig, RssFilterAction, RssFilterRule};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let api = TestApiHarness::with_custom_state(|st| {
        st.engine.update_config(|cfg| {
            cfg.auto_backup.enabled = true;
            cfg.auto_backup.include_config = false;
            cfg.auto_backup.include_state_db = true;
        });
    })
    .await;

    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let started_tx = Arc::new(parking_lot::Mutex::new(Some(started_tx)));
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let rss_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>ApiSlowRss</title>
  <item><title>SlowApiItem</title><guid>api-slow-rss-1</guid><link>http://127.0.0.1:{port}/item.nzb</link></item>
</channel></rss>"#
        );
        let nzb_xml = sample_nzb();
        while let Ok((mut sock, _)) = listener.accept().await {
            let rss_c = rss_xml.clone();
            let nzb_c = nzb_xml.clone();
            let started_c = Arc::clone(&started_tx);
            let release_c = Arc::clone(&release_rx);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /feed.xml") {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/rss+xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        rss_c.len(),
                        rss_c
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    if let Some(tx) = started_c.lock().take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = release_c.lock().await.take() {
                        let _ = rx.await;
                    }
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/x-nzb\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        nzb_c.len(),
                        nzb_c
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    api.engine.update_config(|cfg| {
        cfg.rss_feeds.push(RssFeedConfig {
            name: "ApiSlowFeed".into(),
            uri: format!("http://127.0.0.1:{port}/feed.xml"),
            uris: Vec::new(),
            enabled: true,
            category: None,
            pp: None,
            script: None,
            priority: None,
            filters: vec![RssFilterRule {
                dupe_mode: None,
                dupe_score: None,
                action: RssFilterAction::Accept,
                pattern: "SlowApiItem".into(),
                category: None,
                pp: None,
                script: None,
                priority: None,
                enabled: true,
            }],
            dupe_by_media: false,
            dupe_score: 0,
            poll_minutes: 0,
            download_initial: false,
            category_source: Default::default(),
            is_cart: false,
            cert_verification: true,
            feed_script: None,
            allow_duplicates: false,
        });
    });

    let run = api.post_form_json("mode=run_auto_backup", &[]).await;
    assert_eq!(run["status"], true);
    let db_name = run["report"]["state_db_backup"]["filename"]
        .as_str()
        .unwrap()
        .to_string();
    let bk = api.post_form_json("mode=backup", &[]).await;
    assert_eq!(bk["status"], true);

    let eng = Arc::clone(&api.engine);
    let rss_task =
        tokio::spawn(async move { eng.poll_single_rss_feed("ApiSlowFeed", true).await.unwrap() });
    tokio::time::timeout(Duration::from_secs(5), started_rx)
        .await
        .unwrap()
        .unwrap();

    // Both manual `mode=restore` and `mode=restore_auto_backup` must return 409 Conflict.
    let manual_resp = api.post_form_resp("mode=restore", &[]).await;
    assert_eq!(manual_resp.status(), StatusCode::CONFLICT);
    assert_eq!(
        manual_resp.json::<serde_json::Value>().await.unwrap()["code"],
        "restore_conflict"
    );

    let auto_resp = api
        .post_form_resp("mode=restore_auto_backup", &[("value", db_name.as_str())])
        .await;
    assert_eq!(auto_resp.status(), StatusCode::CONFLICT);
    assert_eq!(
        auto_resp.json::<serde_json::Value>().await.unwrap()["code"],
        "restore_conflict"
    );

    let _ = release_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), rss_task)
        .await
        .unwrap()
        .unwrap();

    let ok_manual = api.post_form_json("mode=restore", &[]).await;
    assert_eq!(ok_manual["status"], true);
    let ok_auto = api
        .post_form_json("mode=restore_auto_backup", &[("value", db_name.as_str())])
        .await;
    assert_eq!(ok_auto["status"], true);
    srv.abort();
}
