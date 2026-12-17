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
