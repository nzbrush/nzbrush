use super::{sample_nzb, test_history_record, SlowMultipartConn, TestApiHarness};
use axum::http::StatusCode;
use nzbrush_core::config::{InetExposure, ServerConfig};
use nzbrush_core::state::JobStatus;
use nzbrush_engine::engine::AddJobOptions;
use reqwest::multipart;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Notify;

async fn spawn_stalling_nntp_server(release: Arc<Notify>) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let (reader, mut writer) = stream.into_split();
            let _ = writer.write_all(b"200 Mock NNTP ready\r\n").await;
            let mut lines = BufReader::new(reader).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("QUIT") {
                    let _ = writer.write_all(b"205 Bye\r\n").await;
                    break;
                }
                if upper.starts_with("BODY") || upper.starts_with("ARTICLE") {
                    release.notified().await;
                    let _ = writer.write_all(b"430 No such article\r\n").await;
                } else {
                    let _ = writer.write_all(b"200 OK\r\n").await;
                }
            }
        }
    });
    (port, handle)
}

async fn login_web_session(
    api: &TestApiHarness,
    username: &str,
    password: &str,
) -> (String, String) {
    let resp = api
        .raw_post("mode=login")
        .form(&[("username", username), ("password", password)])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = resp
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|s| {
            s.split(';')
                .next()
                .filter(|p| p.starts_with("nzbrush_session="))
        })
        .expect("expected nzbrush_session Set-Cookie")
        .to_string();
    let body: serde_json::Value = resp.json().await.unwrap();
    let csrf = body["csrf_token"].as_str().unwrap().to_string();
    (cookie, csrf)
}

#[tokio::test]
async fn fullstatus_and_status_expose_sqlite_storage_metrics() {
    let api = TestApiHarness::with_custom_state(|_| {}).await;

    for mode in ["status", "fullstatus"] {
        let resp = api.get_json(&format!("mode={mode}")).await;
        let db = &resp["status"]["sqlite_storage"];
        assert!(db.is_object(), "{mode} must include sqlite_storage: {resp}");
        assert!(db["main_bytes"].as_u64().unwrap() > 0, "body={db}");
        assert!(db["wal_bytes"].is_u64(), "body={db}");
        assert!(db["page_size"].as_u64().unwrap() > 0, "body={db}");
        assert!(db["page_count"].as_u64().unwrap() > 0, "body={db}");
        assert!(db["freelist_count"].is_u64(), "body={db}");
        assert!(db["allocated_bytes"].as_u64().unwrap() > 0, "body={db}");
        assert!(db["live_bytes"].as_u64().unwrap() > 0, "body={db}");
        assert!(db["freelist_bytes"].is_u64(), "body={db}");
        let ratio = db["freelist_ratio"].as_f64().unwrap();
        assert!((0.0..=1.0).contains(&ratio), "body={db}");
    }
}

#[tokio::test]
async fn sqlite_maintenance_auth_guards_busy_conflict_and_execution() {
    let api = TestApiHarness::with_custom_state(|st| {
        st.engine.update_config(|cfg| {
            cfg.web_username = "admin".into();
            cfg.web_password = "secret-pw".into();
            cfg.xff_trusted_hosts = vec!["127.0.0.1".into()];
        });
    })
    .await;

    // 1. Auth & method checks: anonymous -> 401, nzb_key -> 403, GET -> 405.
    assert_eq!(
        api.raw_post("mode=sqlite_maintenance&action=checkpoint")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        api.raw_post("mode=sqlite_maintenance&apikey=test-nzb-key&action=checkpoint")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        api.raw_get("mode=sqlite_maintenance&apikey=test-api-key&action=checkpoint")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::METHOD_NOT_ALLOWED
    );

    // 2. Cookie session requires CSRF token; valid CSRF succeeds.
    let (cookie, csrf) = login_web_session(&api, "admin", "secret-pw").await;
    assert_eq!(
        api.raw_post("mode=sqlite_maintenance")
            .header(axum::http::header::COOKIE, &cookie)
            .form(&[("action", "checkpoint")])
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    let sess_ok = api
        .raw_post("mode=sqlite_maintenance")
        .header(axum::http::header::COOKIE, &cookie)
        .header("x-csrf-token", &csrf)
        .form(&[("action", "checkpoint")])
        .send()
        .await
        .unwrap();
    assert_eq!(sess_ok.status(), StatusCode::OK);

    // 3. Invalid action -> 400 invalid_maintenance_action.
    for bad_action in ["", "truncate", "drop"] {
        let resp = api
            .post_form_resp("mode=sqlite_maintenance", &[("action", bad_action)])
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["status"], false);
        assert_eq!(body["code"], "invalid_maintenance_action");
    }

    // 4. config_lock -> 403 config_locked.
    api.engine.update_config(|c| c.config_lock = true);
    let locked = api
        .post_form_resp("mode=sqlite_maintenance", &[("action", "checkpoint")])
        .await;
    assert_eq!(locked.status(), StatusCode::FORBIDDEN);
    let locked_body: serde_json::Value = locked.json().await.unwrap();
    assert_eq!(locked_body["status"], false);
    assert_eq!(locked_body["code"], "config_locked");
    api.engine.update_config(|c| c.config_lock = false);

    // 5. External restricted exposure -> 403 forbidden.
    for exposure in [
        InetExposure::ApiOnly,
        InetExposure::FullApi,
        InetExposure::FullWebNoConfig,
    ] {
        api.engine.update_config(|c| c.inet_exposure = exposure);
        let ext = api
            .raw_post("mode=sqlite_maintenance&apikey=test-api-key")
            .header("x-forwarded-for", "203.0.113.55")
            .form(&[("action", "checkpoint")])
            .send()
            .await
            .unwrap();
        assert_eq!(ext.status(), StatusCode::FORBIDDEN, "exposure={exposure:?}");
        let ext_body: serde_json::Value = ext.json().await.unwrap();
        assert_eq!(ext_body["status"], false);
        assert_eq!(ext_body["code"], "forbidden");
    }
    api.engine
        .update_config(|c| c.inet_exposure = InetExposure::FullWeb);

    // 6. Active download worker: checkpoint succeeds (200), vacuum conflicts (409 maintenance_conflict).
    api.engine
        .add_nzb_bytes(
            "busy_maint.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions {
                name: Some("BusyMaintJob".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let release_nntp = Arc::new(Notify::new());
    let (nntp_port, nntp_task) = spawn_stalling_nntp_server(Arc::clone(&release_nntp)).await;
    api.engine.upsert_server(ServerConfig {
        name: "mock-maint-stall".into(),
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
            "expected download worker to become active"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let cp_busy = api
        .post_form_json("mode=sqlite_maintenance", &[("action", "checkpoint")])
        .await;
    assert_eq!(cp_busy["status"], true);
    assert_eq!(cp_busy["report"]["action"], "checkpoint");
    assert!(cp_busy["sqlite_storage"]["main_bytes"].as_u64().unwrap() > 0);
    assert!(cp_busy["sqlite_storage"]["live_bytes"].as_u64().unwrap() > 0);
    assert!(cp_busy["sqlite_storage"]["freelist_ratio"].is_f64());

    let vac_busy = api
        .post_form_resp("mode=sqlite_maintenance", &[("action", "vacuum")])
        .await;
    assert_eq!(vac_busy.status(), StatusCode::CONFLICT);
    let vac_busy_body: serde_json::Value = vac_busy.json().await.unwrap();
    assert_eq!(vac_busy_body["status"], false);
    assert_eq!(vac_busy_body["code"], "maintenance_conflict");

    // Pause and drain active download worker.
    api.engine.pause_global(Some("prepare vacuum".into())).await;
    release_nntp.notify_waiters();
    let _ = tokio::time::timeout(Duration::from_secs(5), worker_task).await;
    nntp_task.abort();

    let idle_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while api.engine.ui_event_fingerprint().active_downloads > 0 {
        assert!(tokio::time::Instant::now() < idle_deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 7. Vacuum succeeds when idle and returns complete metrics.
    let vac_ok = api
        .post_form_json("mode=sqlite_maintenance", &[("action", "VACUUM")])
        .await;
    assert_eq!(vac_ok["status"], true);
    assert_eq!(vac_ok["report"]["action"], "vacuum");
    assert!(vac_ok["report"]["before"]["main_bytes"].as_u64().unwrap() > 0);
    assert!(vac_ok["report"]["after"]["main_bytes"].as_u64().unwrap() > 0);
    assert_eq!(vac_ok["sqlite_storage"], vac_ok["report"]["after"]);
}

#[tokio::test]
async fn restore_uploaded_backup_security_validation_conflict_and_full_restore() {
    let api = TestApiHarness::with_custom_state(|st| {
        st.engine.update_config(|cfg| {
            cfg.auto_backup.enabled = true;
            cfg.auto_backup.include_config = false;
            cfg.auto_backup.include_state_db = true;
            cfg.web_username = "admin".into();
            cfg.web_password = "secret-pw".into();
            cfg.inet_exposure = InetExposure::FullWeb;
            cfg.xff_trusted_hosts = vec!["127.0.0.1".into()];
        });
    })
    .await;

    let admin_str = api.engine.config_snapshot().admin_dir.display().to_string();

    // Seed pre-snapshot state: job_v1 (stuck Downloading to verify repair) + history + older backup ts.
    let job_v1 = api
        .engine
        .add_nzb_bytes(
            "upload_v1.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions {
                name: Some("UploadSnapshotJob".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let mut stuck = api.engine.get_job(&job_v1).unwrap().unwrap();
    stuck.status = JobStatus::Downloading;
    api.engine.update_job_record(&stuck).unwrap();
    api.engine
        .upsert_history_record(&test_history_record(
            "hist_upload_v1",
            "BeforeUploadSnapshot",
            "Completed",
            1_700_000_100,
        ))
        .unwrap();
    api.engine
        .state_store()
        .set_auto_backup_last_run(1_775_000_000)
        .unwrap();

    let snap_path = api.path().join("exported_snapshot.db");
    api.engine.backup_state_db(&snap_path).unwrap();
    let valid_bytes = std::fs::read(&snap_path).unwrap();

    // Advance live DB: delete job_v1, add job_v2, record live indexer_api_calls and newer auto_backup_last_run.
    assert!(api.engine.delete_job(&job_v1, false).unwrap());
    let job_v2 = api
        .engine
        .add_nzb_bytes(
            "upload_v2.nzb",
            sample_nzb()
                .replace("seg1@example.invalid", "v2-seg1@example.invalid")
                .as_bytes(),
            AddJobOptions {
                name: Some("LivePostSnapshotJob".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    api.engine
        .state_store()
        .set_auto_backup_last_run(1_775_500_000)
        .unwrap();
    api.engine
        .state_store()
        .try_reserve_indexer_api_call("idx-upload-live", Some(25), 24, "search", 1_775_500_000)
        .unwrap();

    let build_upload = |filename: &str, bytes: &[u8]| {
        let part = multipart::Part::bytes(bytes.to_vec()).file_name(filename.to_string());
        multipart::Form::new().part("backup_file", part)
    };

    // 1. Auth & method enforcement: anonymous -> 401, nzb_key -> 403, GET -> 405.
    assert_eq!(
        api.raw_post("mode=restore_uploaded_backup")
            .multipart(build_upload("snap.db", &valid_bytes))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        api.raw_post("mode=restore_uploaded_backup&apikey=test-nzb-key")
            .multipart(build_upload("snap.db", &valid_bytes))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        api.raw_get("mode=restore_uploaded_backup&apikey=test-api-key")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::METHOD_NOT_ALLOWED
    );

    // 2. Cookie session without CSRF -> 403.
    let (cookie, csrf) = login_web_session(&api, "admin", "secret-pw").await;
    assert_eq!(
        api.raw_post("mode=restore_uploaded_backup")
            .header(axum::http::header::COOKIE, &cookie)
            .multipart(build_upload("snap.db", &valid_bytes))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 3. config_lock -> 403 config_locked BEFORE streaming body (verified with slow unterminated stream).
    api.engine.update_config(|c| c.config_lock = true);
    let locked_resp = api
        .post_multipart_resp(
            "mode=restore_uploaded_backup",
            build_upload("snap.db", &valid_bytes),
        )
        .await;
    assert_eq!(locked_resp.status(), StatusCode::FORBIDDEN);
    let locked_body: serde_json::Value = locked_resp.json().await.unwrap();
    assert_eq!(locked_body["status"], false);
    assert_eq!(locked_body["code"], "config_locked");

    let slow_locked = SlowMultipartConn::start_file_upload(
        &api.host_port(),
        "/api?mode=restore_uploaded_backup&apikey=test-api-key",
        "lockbound",
        100 * 1024 * 1024,
        "huge.db",
        b"SQLite format 3\0",
    )
    .await;
    let (slow_status, slow_body) = slow_locked
        .read_status_and_json(Duration::from_secs(2))
        .await;
    assert_eq!(slow_status, 403);
    assert_eq!(slow_body["code"], "config_locked");
    api.engine.update_config(|c| c.config_lock = false);

    // 4. External restricted exposure -> 403 forbidden.
    for exposure in [
        InetExposure::ApiOnly,
        InetExposure::FullApi,
        InetExposure::FullWebNoConfig,
    ] {
        api.engine.update_config(|c| c.inet_exposure = exposure);
        let ext = api
            .raw_post("mode=restore_uploaded_backup&apikey=test-api-key")
            .header("x-forwarded-for", "203.0.113.77")
            .multipart(build_upload("snap.db", &valid_bytes))
            .send()
            .await
            .unwrap();
        assert_eq!(ext.status(), StatusCode::FORBIDDEN, "exposure={exposure:?}");
        let ext_body: serde_json::Value = ext.json().await.unwrap();
        assert_eq!(ext_body["status"], false);
        assert_eq!(ext_body["code"], "forbidden");
    }
    api.engine
        .update_config(|c| c.inet_exposure = InetExposure::FullWeb);

    // 5. Missing file -> 400 missing_backup_file.
    let missing_resp = api
        .post_multipart_resp(
            "mode=restore_uploaded_backup",
            multipart::Form::new().text("unused", "1"),
        )
        .await;
    assert_eq!(missing_resp.status(), StatusCode::BAD_REQUEST);
    let missing_body: serde_json::Value = missing_resp.json().await.unwrap();
    assert_eq!(missing_body["code"], "missing_backup_file");

    // 6. Invalid extension -> 400 invalid_backup_name; empty/corrupt -> 400 invalid_backup_snapshot;
    //    live DB remains untouched and zero server paths leak.
    let bad_ext = api
        .post_multipart_resp(
            "mode=restore_uploaded_backup",
            build_upload("config.toml", &valid_bytes),
        )
        .await;
    assert_eq!(bad_ext.status(), StatusCode::BAD_REQUEST);
    let bad_ext_body: serde_json::Value = bad_ext.json().await.unwrap();
    assert_eq!(bad_ext_body["code"], "invalid_backup_name");
    assert!(!bad_ext_body.to_string().contains(&admin_str));

    for (fname, payload) in [
        ("empty.db", &[][..]),
        ("junk.sqlite", b"not a valid sqlite database"[..].as_ref()),
    ] {
        let resp = api
            .post_multipart_resp("mode=restore_uploaded_backup", build_upload(fname, payload))
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "fname={fname}");
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["status"], false);
        assert_eq!(body["code"], "invalid_backup_snapshot");
        assert!(!body.to_string().contains(&admin_str));
    }
    assert!(
        api.engine.get_job(&job_v2).unwrap().is_some(),
        "live DB must remain untouched after rejected uploads"
    );

    // 7. Active download worker -> 409 restore_conflict.
    let release_nntp = Arc::new(Notify::new());
    let (nntp_port, nntp_task) = spawn_stalling_nntp_server(Arc::clone(&release_nntp)).await;
    api.engine.upsert_server(ServerConfig {
        name: "mock-upload-stall".into(),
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
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let conflict_resp = api
        .post_multipart_resp(
            "mode=restore_uploaded_backup",
            build_upload("exported_snapshot.db", &valid_bytes),
        )
        .await;
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);
    let conflict_body: serde_json::Value = conflict_resp.json().await.unwrap();
    assert_eq!(conflict_body["status"], false);
    assert_eq!(conflict_body["code"], "restore_conflict");

    api.engine
        .pause_global(Some("prepare upload restore".into()))
        .await;
    release_nntp.notify_waiters();
    let _ = tokio::time::timeout(Duration::from_secs(5), worker_task).await;
    nntp_task.abort();

    let idle_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while api.engine.ui_event_fingerprint().active_downloads > 0 {
        assert!(tokio::time::Instant::now() < idle_deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 8. Valid external .sqlite3 upload (FullWeb via trusted proxy) succeeds, hides backup_dir,
    //    restores job_v1 (repaired to Queued), drops job_v2, and preserves live indexer_api_calls +
    //    newer auto_backup_last_run!
    let ext_restore = api
        .raw_post("mode=restore_uploaded_backup&apikey=test-api-key")
        .header("x-forwarded-for", "203.0.113.88")
        .multipart(build_upload(
            "../../exports/my_snapshot.sqlite3",
            &valid_bytes,
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(ext_restore.status(), StatusCode::OK);
    let ext_body: serde_json::Value = ext_restore.json().await.unwrap();
    assert_eq!(ext_body["status"], true);
    assert_eq!(ext_body["restored"]["filename"], "my_snapshot.sqlite3");
    assert_eq!(ext_body["restored"]["size_bytes"], valid_bytes.len() as u64);
    assert_eq!(ext_body["restored"]["reset_jobs"], 1);
    assert_eq!(ext_body["restored"]["restart_required"], false);
    assert!(
        ext_body["auto_backup"].get("backup_dir").is_none(),
        "external uploaded restore must omit backup_dir: {ext_body}"
    );

    let restored_v1 = api
        .engine
        .get_job(&job_v1)
        .unwrap()
        .expect("pre-snapshot job_v1 restored");
    assert_eq!(restored_v1.status, JobStatus::Queued);
    assert!(api.engine.get_job(&job_v2).unwrap().is_none());
    assert_eq!(
        api.engine.state_store().get_auto_backup_last_run().unwrap(),
        Some(1_775_500_000)
    );
    assert_eq!(
        api.engine
            .state_store()
            .indexer_api_quota_status("idx-upload-live", Some(25), 24, 1_775_500_100)
            .unwrap()
            .used,
        1
    );

    // 9. Cookie-session + valid X-CSRF-Token upload also works cleanly (and local caller sees backup_dir).
    let sess_restore = api
        .raw_post("mode=restore_uploaded_backup")
        .header(axum::http::header::COOKIE, &cookie)
        .header("x-csrf-token", &csrf)
        .multipart(build_upload("session_snap.db", &valid_bytes))
        .send()
        .await
        .unwrap();
    assert_eq!(sess_restore.status(), StatusCode::OK);
    let sess_body: serde_json::Value = sess_restore.json().await.unwrap();
    assert_eq!(sess_body["status"], true);
    assert_eq!(sess_body["restored"]["filename"], "session_snap.db");
    assert!(sess_body["auto_backup"]["backup_dir"].is_string());
}

#[tokio::test]
async fn restore_uploaded_backup_handles_spilled_file_over_2mib_without_truncation() {
    let api = TestApiHarness::with_custom_state(|_| {}).await;

    // Seed enough history data so the SQLite snapshot exceeds the 2 MiB in-memory spill threshold.
    let big_payload = "X".repeat(64 * 1024);
    for i in 0..40 {
        let mut rec = test_history_record(
            &format!("hist_big_{i:02}"),
            &format!("BigHistory_{i:02}"),
            "Completed",
            1_700_000_000 + i,
        );
        rec.fail_message = big_payload.clone();
        api.engine.upsert_history_record(&rec).unwrap();
    }

    let snap_path = api.path().join("spilled_over_2mib.db");
    api.engine.backup_state_db(&snap_path).unwrap();
    let big_bytes = std::fs::read(&snap_path).unwrap();
    assert!(
        big_bytes.len() > 2 * 1024 * 1024,
        "expected snapshot > 2 MiB to exercise temp-file spill path, got {} bytes",
        big_bytes.len()
    );

    // Clear history from live DB, then restore from the >2 MiB multipart upload.
    api.post_json("mode=history&name=delete&value=all").await;
    assert!(api
        .engine
        .list_history(false, false, None, None)
        .unwrap()
        .is_empty());

    let part =
        multipart::Part::bytes(big_bytes.clone()).file_name("spilled_over_2mib.db".to_string());
    let form = multipart::Form::new().part("backup_file", part);
    let body = api
        .post_multipart_json("mode=restore_uploaded_backup", form)
        .await;
    assert_eq!(body["status"], true);
    assert_eq!(body["restored"]["size_bytes"], big_bytes.len() as u64);

    let restored_hist = api.engine.list_history(false, false, None, None).unwrap();
    assert_eq!(restored_hist.len(), 40);
}

#[tokio::test]
async fn sqlite_maintenance_reports_checkpoint_busy_when_external_reader_holds_wal() {
    let api = TestApiHarness::with_custom_state(|_| {}).await;

    // Seed initial job so the SQLite DB and WAL exist.
    api.engine
        .add_nzb_bytes(
            "wal_busy_init.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions {
                name: Some("WalBusyInit".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // Hold an open external read snapshot across WAL writes.
    let read_hold = api
        .engine
        .state_store()
        .hold_wal_read_snapshot_for_test()
        .unwrap();

    for i in 0..8 {
        let mut rec = test_history_record(
            &format!("wal_busy_hist_{i:02}"),
            &format!("WalBusyHist_{i:02}"),
            "Completed",
            1_700_010_000 + i,
        );
        rec.fail_message = "W".repeat(8 * 1024);
        api.engine.upsert_history_record(&rec).unwrap();
    }

    let busy = api
        .post_form_json("mode=sqlite_maintenance", &[("action", "checkpoint")])
        .await;
    assert_eq!(busy["status"], true);
    assert_eq!(busy["report"]["action"], "checkpoint");
    assert_eq!(
        busy["report"]["checkpoint_busy"], true,
        "expected checkpoint_busy=true while external read transaction holds WAL: {busy}"
    );
    assert!(
        busy["report"]["wal_busy_frames"].as_i64().unwrap() > 0,
        "expected wal_busy_frames > 0: {busy}"
    );

    // Release the external read snapshot and verify a subsequent checkpoint succeeds cleanly.
    drop(read_hold);

    let clean = api
        .post_form_json("mode=sqlite_maintenance", &[("action", "checkpoint")])
        .await;
    assert_eq!(clean["status"], true);
    assert_eq!(clean["report"]["checkpoint_busy"], false);
    assert_eq!(clean["report"]["wal_busy_frames"], 0);
    assert_eq!(clean["sqlite_storage"]["wal_bytes"], 0);
}

#[tokio::test(flavor = "current_thread")]
async fn restore_uploaded_backup_keeps_tokio_heartbeat_responsive_and_cleans_staged_file() {
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

    let api = TestApiHarness::with_custom_state(|_| {}).await;

    // Seed > 2 MiB snapshot so upload exercises multi-chunk async staging directly to disk.
    let big_payload = "Z".repeat(64 * 1024);
    for i in 0..40 {
        let mut rec = test_history_record(
            &format!("hist_hb_{i:02}"),
            &format!("HeartbeatHist_{i:02}"),
            "Completed",
            1_700_020_000 + i,
        );
        rec.fail_message = big_payload.clone();
        api.engine.upsert_history_record(&rec).unwrap();
    }

    let snap_path = api.path().join("heartbeat_over_2mib.db");
    api.engine.backup_state_db(&snap_path).unwrap();
    let big_bytes = std::fs::read(&snap_path).unwrap();
    assert!(
        big_bytes.len() > 2 * 1024 * 1024,
        "expected snapshot > 2 MiB, got {} bytes",
        big_bytes.len()
    );

    api.post_json("mode=history&name=delete&value=all").await;
    assert!(api
        .engine
        .list_history(false, false, None, None)
        .unwrap()
        .is_empty());

    // Run a 10ms heartbeat task on the same single-threaded Tokio runtime during upload + restore.
    let stop = Arc::new(AtomicBool::new(false));
    let ticks = Arc::new(AtomicUsize::new(0));
    let max_gap_ms = Arc::new(AtomicU64::new(0));
    let hb_stop = Arc::clone(&stop);
    let hb_ticks = Arc::clone(&ticks);
    let hb_max_gap = Arc::clone(&max_gap_ms);
    let heartbeat = tokio::spawn(async move {
        let mut prev = tokio::time::Instant::now();
        let mut interval = tokio::time::interval(Duration::from_millis(10));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;
        while !hb_stop.load(Ordering::Relaxed) {
            interval.tick().await;
            let now = tokio::time::Instant::now();
            let gap =
                u64::try_from(now.saturating_duration_since(prev).as_millis()).unwrap_or(u64::MAX);
            hb_max_gap.fetch_max(gap, Ordering::Relaxed);
            prev = now;
            hb_ticks.fetch_add(1, Ordering::Relaxed);
        }
    });

    // Stream the > 2 MiB snapshot in 32 KiB chunks with short yields so upload + async file writes
    // overlap continuously with the single-threaded heartbeat task.
    let expected_len = big_bytes.len() as u64;
    let chunk_stream = futures::stream::unfold((big_bytes, 0usize), |(buf, offset)| async move {
        if offset >= buf.len() {
            return None;
        }
        let end = (offset + 32 * 1024).min(buf.len());
        let piece = buf[offset..end].to_vec();
        tokio::time::sleep(Duration::from_millis(2)).await;
        Some((Ok::<Vec<u8>, std::io::Error>(piece), (buf, end)))
    });
    let part =
        multipart::Part::stream_with_length(reqwest::Body::wrap_stream(chunk_stream), expected_len)
            .file_name("heartbeat_over_2mib.db".to_string());
    let form = multipart::Form::new().part("backup_file", part);

    let body = api
        .post_multipart_json("mode=restore_uploaded_backup", form)
        .await;

    stop.store(true, Ordering::Relaxed);
    let _ = heartbeat.await;

    assert_eq!(body["status"], true);
    assert_eq!(body["restored"]["size_bytes"], expected_len);
    assert_eq!(
        api.engine
            .list_history(false, false, None, None)
            .unwrap()
            .len(),
        40
    );

    let observed_ticks = ticks.load(Ordering::Relaxed);
    let observed_max_gap_ms = max_gap_ms.load(Ordering::Relaxed);
    assert!(
        observed_ticks >= 5,
        "expected Tokio current_thread heartbeat to tick cleanly during >2 MiB upload+restore, ticks={observed_ticks}"
    );
    assert!(
        observed_max_gap_ms < 500,
        "expected no blocking stall on Tokio worker during upload+restore, max_gap_ms={observed_max_gap_ms}"
    );

    // Verify zero staged temp files or SQLite sidecars remain in admin_dir or upload_tmp.
    let admin_dir = api.engine.config_snapshot().admin_dir;
    for dir in [admin_dir.clone(), admin_dir.join("upload_tmp")] {
        let leftover = std::fs::read_dir(&dir)
            .map(|entries| {
                entries
                    .flatten()
                    .filter(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .starts_with(".nzbrush-upload-restore-")
                    })
                    .count()
            })
            .unwrap_or(0);
        assert_eq!(
            leftover,
            0,
            "staged upload temp file must be deleted after restore in {}",
            dir.display()
        );
    }
}

#[tokio::test]
async fn restore_uploaded_backup_rejects_late_mode_field_after_file_part() {
    let api = TestApiHarness::new(false).await;
    let form = multipart::Form::new()
        .part(
            "backup_file",
            multipart::Part::bytes(b"not-a-db".to_vec()).file_name("late_mode.db"),
        )
        .text("mode", "restore_uploaded_backup");
    let resp = api
        .client
        .post(format!("{}?apikey={}", api.base, api.api_key))
        .multipart(form)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["status"], false);
    assert_eq!(body["code"], "invalid_upload_order");
}

#[tokio::test]
async fn preview_backup_restore_covers_retained_and_uploaded_auth_exposure_lock_and_diff_accuracy()
{
    let api = TestApiHarness::with_custom_state(|st| {
        st.engine.update_config(|cfg| {
            cfg.auto_backup.enabled = true;
            cfg.auto_backup.include_config = true;
            cfg.auto_backup.include_state_db = true;
            cfg.web_username = "admin".into();
            cfg.web_password = "secret-pw".into();
            cfg.inet_exposure = InetExposure::FullWeb;
            cfg.xff_trusted_hosts = vec!["127.0.0.1".into()];
        });
    })
    .await;

    let admin_str = api.engine.config_snapshot().admin_dir.display().to_string();

    // Seed snapshot state: 1 queued job + 1 history record, then run auto-backup.
    let job_v1 = api
        .engine
        .add_nzb_bytes(
            "preview_v1.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions {
                name: Some("PreviewSnapJob".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    api.engine
        .upsert_history_record(&test_history_record(
            "hist_prev_v1",
            "PreviewSnapHist",
            "Completed",
            1_700_050_000,
        ))
        .unwrap();

    let run_body = api.post_json("mode=run_auto_backup").await;
    assert_eq!(run_body["status"], true);
    let db_filename = run_body["report"]["state_db_backup"]["filename"]
        .as_str()
        .unwrap()
        .to_string();
    let cfg_filename = run_body["report"]["config_backup"]["filename"]
        .as_str()
        .unwrap()
        .to_string();
    let snap_bytes = std::fs::read(
        api.engine
            .config_snapshot()
            .admin_dir
            .join("backups")
            .join(&db_filename),
    )
    .unwrap();

    // Mutate live DB after snapshot: add job_v2, add live history, add live indexer API call.
    let job_v2 = api
        .engine
        .add_nzb_bytes(
            "preview_v2.nzb",
            sample_nzb()
                .replace("seg1@example.invalid", "prev-v2-seg1@example.invalid")
                .as_bytes(),
            AddJobOptions {
                name: Some("PreviewLiveOnlyJob".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    api.engine
        .upsert_history_record(&test_history_record(
            "hist_prev_live",
            "PreviewLiveHist",
            "Completed",
            1_700_060_000,
        ))
        .unwrap();
    api.engine
        .state_store()
        .try_reserve_indexer_api_call("idx-prev-live", Some(20), 24, "search", 1_775_500_000)
        .unwrap();

    let build_upload = |filename: &str, bytes: &[u8]| {
        let part = multipart::Part::bytes(bytes.to_vec()).file_name(filename.to_string());
        multipart::Form::new().part("backup_file", part)
    };

    // 1. Auth & method guards: anonymous -> 401, nzb_key -> 403, GET -> 405.
    assert_eq!(
        api.raw_post(&format!("mode=preview_backup_restore&value={db_filename}"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        api.raw_post(&format!(
            "mode=preview_backup_restore&apikey=test-nzb-key&value={db_filename}"
        ))
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        api.raw_get(&format!(
            "mode=preview_backup_restore&apikey=test-api-key&value={db_filename}"
        ))
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::METHOD_NOT_ALLOWED
    );

    // 2. Cookie session requires CSRF token on POST (missing CSRF -> 403, valid CSRF -> 200).
    let (cookie, csrf) = login_web_session(&api, "admin", "secret-pw").await;
    assert_eq!(
        api.raw_post(&format!("mode=preview_backup_restore&value={db_filename}"))
            .header(axum::http::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    let sess_resp = api
        .raw_post(&format!("mode=preview_backup_restore&value={db_filename}"))
        .header(axum::http::header::COOKIE, &cookie)
        .header("X-CSRF-Token", &csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(sess_resp.status(), StatusCode::OK);
    let sess_body: serde_json::Value = sess_resp.json().await.unwrap();
    assert_eq!(sess_body["status"], true);
    assert_eq!(sess_body["preview"]["filename"], db_filename);

    // 3. External restricted exposure (ApiOnly / FullApi / FullWebNoConfig) -> 403 forbidden
    //    for both retained and multipart upload preview.
    for exposure in [
        InetExposure::ApiOnly,
        InetExposure::FullApi,
        InetExposure::FullWebNoConfig,
    ] {
        api.engine.update_config(|c| c.inet_exposure = exposure);
        let ext_ret = api
            .raw_post(&format!(
                "mode=preview_backup_restore&apikey=test-api-key&value={db_filename}"
            ))
            .header("X-Forwarded-For", "198.51.100.42")
            .send()
            .await
            .unwrap();
        assert_eq!(ext_ret.status(), StatusCode::FORBIDDEN);
        let ext_ret_body: serde_json::Value = ext_ret.json().await.unwrap();
        assert_eq!(ext_ret_body["code"], "forbidden");

        let ext_up = api
            .raw_post("mode=preview_backup_restore&apikey=test-api-key")
            .header("X-Forwarded-For", "198.51.100.42")
            .multipart(build_upload("snap.db", &snap_bytes))
            .send()
            .await
            .unwrap();
        assert_eq!(ext_up.status(), StatusCode::FORBIDDEN);
        let ext_up_body: serde_json::Value = ext_up.json().await.unwrap();
        assert_eq!(ext_up_body["code"], "forbidden");
    }
    api.engine
        .update_config(|c| c.inet_exposure = InetExposure::FullWeb);

    // 4. config_lock allows retained preview (read-only) but blocks multipart upload preview
    //    BEFORE streaming file bytes.
    api.engine.update_config(|c| c.config_lock = true);
    let locked_retained = api
        .post_json(&format!("mode=preview_backup_restore&value={db_filename}"))
        .await;
    assert_eq!(locked_retained["status"], true);
    assert_eq!(locked_retained["preview"]["snapshot"]["active_jobs"], 1);
    assert_eq!(locked_retained["preview"]["live"]["active_jobs"], 2);

    let slow_locked = SlowMultipartConn::start_file_upload(
        &api.host_port(),
        "/api?mode=preview_backup_restore&apikey=test-api-key",
        "prevlockbound",
        100 * 1024 * 1024,
        "huge.db",
        b"SQLite format 3\0",
    )
    .await;
    let (slow_status, slow_body) = slow_locked
        .read_status_and_json(Duration::from_secs(2))
        .await;
    assert_eq!(slow_status, 403);
    assert_eq!(slow_body["code"], "config_locked");
    api.engine.update_config(|c| c.config_lock = false);

    // 5. Retained validation errors: .toml -> unsupported_restore_target, missing -> backup_not_found,
    //    traversal -> invalid_backup_name.
    let toml_resp = api
        .raw_post(&format!(
            "mode=preview_backup_restore&apikey=test-api-key&value={cfg_filename}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(toml_resp.status(), StatusCode::BAD_REQUEST);
    let toml_body: serde_json::Value = toml_resp.json().await.unwrap();
    assert_eq!(toml_body["code"], "unsupported_restore_target");

    let missing_resp = api
        .raw_post(
            "mode=preview_backup_restore&apikey=test-api-key&value=auto_state_20200101_000000.db",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);
    let missing_body: serde_json::Value = missing_resp.json().await.unwrap();
    assert_eq!(missing_body["code"], "backup_not_found");

    // 6. Late mode field after file part -> 400 invalid_upload_order.
    let late_form = multipart::Form::new()
        .part(
            "backup_file",
            multipart::Part::bytes(b"not-a-db".to_vec()).file_name("late_prev.db"),
        )
        .text("mode", "preview_backup_restore");
    let late_resp = api
        .client
        .post(format!("{}?apikey={}", api.base, api.api_key))
        .multipart(late_form)
        .send()
        .await
        .unwrap();
    assert_eq!(late_resp.status(), StatusCode::BAD_REQUEST);
    let late_body: serde_json::Value = late_resp.json().await.unwrap();
    assert_eq!(late_body["code"], "invalid_upload_order");

    // 7. Corrupt upload -> 400 invalid_backup_snapshot with zero server paths leaked.
    let corrupt_resp = api
        .post_multipart_resp(
            "mode=preview_backup_restore",
            build_upload("corrupt.db", b"definitely-not-a-sqlite-file"),
        )
        .await;
    assert_eq!(corrupt_resp.status(), StatusCode::BAD_REQUEST);
    let corrupt_text = corrupt_resp.text().await.unwrap();
    let corrupt_body: serde_json::Value = serde_json::from_str(&corrupt_text).unwrap();
    assert_eq!(corrupt_body["status"], false);
    assert_eq!(corrupt_body["code"], "invalid_backup_snapshot");
    assert!(
        !corrupt_text.contains(&admin_str),
        "corrupt preview response must not leak admin_dir: {corrupt_text}"
    );

    // 8. Valid multipart upload preview returns accurate diff and leaves live DB untouched.
    let up_body = api
        .post_multipart_json(
            "mode=preview_backup_restore",
            build_upload("uploaded_check.sqlite", &snap_bytes),
        )
        .await;
    assert_eq!(up_body["status"], true);
    let prev = &up_body["preview"];
    assert_eq!(prev["filename"], "uploaded_check.sqlite");
    assert_eq!(prev["size_bytes"], snap_bytes.len() as u64);
    assert!(prev["modified_at"].is_null());
    assert_eq!(prev["schema_migration_needed"], false);
    assert_eq!(prev["snapshot"]["active_jobs"], 1);
    assert_eq!(prev["snapshot"]["history_count"], 1);
    assert_eq!(prev["snapshot"]["newest_history_at"], 1_700_050_000);
    assert_eq!(prev["live"]["active_jobs"], 2);
    assert_eq!(prev["live"]["history_count"], 2);
    assert_eq!(prev["live"]["newest_history_at"], 1_700_060_000);
    assert_eq!(prev["preserved_live_quota_calls"], 1);
    assert_eq!(prev["active_work_conflict"], false);

    // Live DB must still contain both jobs and both history entries!
    assert!(api.engine.get_job(&job_v1).unwrap().is_some());
    assert!(api.engine.get_job(&job_v2).unwrap().is_some());
}

#[tokio::test]
async fn preview_backup_restore_multipart_rejects_locked_or_restricted_before_reading_body() {
    use tokio::io::AsyncReadExt;

    let api = TestApiHarness::with_custom_state(|st| {
        st.engine.update_config(|cfg| {
            cfg.auto_backup.enabled = true;
            cfg.auto_backup.include_config = false;
            cfg.auto_backup.include_state_db = true;
            cfg.web_username = "admin".into();
            cfg.web_password = "secret-pw".into();
            cfg.inet_exposure = InetExposure::FullWeb;
            cfg.xff_trusted_hosts = vec!["127.0.0.1".into()];
        });
    })
    .await;

    let run_body = api.post_json("mode=run_auto_backup").await;
    assert_eq!(run_body["status"], true);
    let db_filename = run_body["report"]["state_db_backup"]["filename"]
        .as_str()
        .unwrap()
        .to_string();
    let (cookie, csrf) = login_web_session(&api, "admin", "secret-pw").await;

    // Helper that sends ONLY HTTP request headers advertising a 10 MiB multipart body
    // while withholding all body bytes (0 body bytes sent), and asserts an immediate response.
    let send_zero_body_multipart = |path_and_query: String, extra_headers: String| {
        let host_port = api.host_port();
        async move {
            let mut stream = tokio::net::TcpStream::connect(&host_port).await.unwrap();
            let raw_req = format!(
                "POST {path_and_query} HTTP/1.1\r\n\
                 Host: {host_port}\r\n\
                 Content-Type: multipart/form-data; boundary=boundary123\r\n\
                 Content-Length: 10485760\r\n\
                 {extra_headers}\
                 Connection: close\r\n\r\n"
            );
            stream.write_all(raw_req.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();

            let mut raw_resp = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut raw_resp))
                .await
                .expect("server must reject before reading multipart body bytes")
                .unwrap();
            let text = String::from_utf8_lossy(&raw_resp);
            let status: u16 = text
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            let body_str = text.split("\r\n\r\n").nth(1).unwrap_or("");
            let body: serde_json::Value = serde_json::from_str(body_str)
                .unwrap_or_else(|e| panic!("invalid JSON body ({e}): {body_str}"));
            (status, body)
        }
    };

    // 1. config_lock = true: API key multipart preview rejects with 403 config_locked after 0 body bytes.
    api.engine.update_config(|c| c.config_lock = true);
    let zero_body_api = SlowMultipartConn::connect_raw_post(
        &api.host_port(),
        "/api?mode=preview_backup_restore&apikey=test-api-key",
        "multipart/form-data; boundary=boundary123",
        10_485_760,
        &[],
    )
    .await;
    let (api_status, api_body) = zero_body_api
        .read_status_and_json(Duration::from_secs(2))
        .await;
    assert_eq!(api_status, 403);
    assert_eq!(api_body["status"], false);
    assert_eq!(api_body["code"], "config_locked");

    // 2. config_lock = true: cookie-session + valid CSRF multipart preview ALSO rejects after 0 body bytes.
    let (sess_status, sess_body) = send_zero_body_multipart(
        "/api?mode=preview_backup_restore".into(),
        format!("Cookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\n"),
    )
    .await;
    assert_eq!(sess_status, 403);
    assert_eq!(sess_body["status"], false);
    assert_eq!(sess_body["code"], "config_locked");

    // 3. Non-multipart retained backup preview remains strictly read-only and allowed when config_lock = true.
    let retained_ok = api
        .post_json(&format!("mode=preview_backup_restore&value={db_filename}"))
        .await;
    assert_eq!(retained_ok["status"], true);
    assert_eq!(retained_ok["preview"]["filename"], db_filename);

    // 4. External restricted exposure rejects multipart preview with 403 forbidden after 0 body bytes.
    api.engine.update_config(|c| {
        c.config_lock = false;
        c.inet_exposure = InetExposure::FullWebNoConfig;
    });
    let (ext_status, ext_body) = send_zero_body_multipart(
        "/api?mode=preview_backup_restore&apikey=test-api-key".into(),
        "X-Forwarded-For: 198.51.100.42\r\n".into(),
    )
    .await;
    assert_eq!(ext_status, 403);
    assert_eq!(ext_body["status"], false);
    assert_eq!(ext_body["code"], "forbidden");
}
