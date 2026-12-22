use super::super::{sample_nzb, test_history_record, SlowMultipartConn, TestApiHarness};
use crate::handlers::queue::api_status_label;
use crate::handlers::upload::{acquire_upload_permit, append_upload_chunk, StreamedUpload};
use crate::handlers::*;
use nzbrush_core::config::{
    CategoryConfig, IndexerConfig, InetExposure, NotificationChannel, NotificationChannelKind,
    RssFeedConfig, ServerConfig, TlsVerifyLevel, SECRET_MASK,
};
use reqwest::multipart;
use serde_json::Value;
use std::time::Duration;
use tempfile::TempDir;

async fn login_session(
    api: &TestApiHarness,
    user: &str,
    pass: &str,
    extra_header: Option<(&str, &str)>,
) -> (String, String, Value) {
    let mut req = api
        .raw_post("mode=login")
        .form(&[("username", user), ("password", pass)]);
    if let Some((k, v)) = extra_header {
        req = req.header(k, v);
    }
    let resp = req.send().await.unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let set_cookie = resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
    let body: Value = resp.json().await.unwrap();
    (set_cookie, cookie_pair, body)
}

#[tokio::test]
async fn test_upload_buffer_growth_and_concurrency_permit() {
    // Verify bounded growth never exceeds max_bytes and stays <= 1.1x once >= 10 MiB.
    let max_bytes = 24 * 1024 * 1024;
    let chunk = vec![0xABu8; 64 * 1024];
    let mut buf = Vec::new();
    for _ in 0..(max_bytes / chunk.len()) {
        append_upload_chunk(&mut buf, &chunk, max_bytes).unwrap();
        assert!(buf.capacity() <= max_bytes);
        if buf.len() >= 10 * 1024 * 1024 {
            assert!(
                buf.capacity() <= buf.len() + buf.len() / 10 + 1024 * 1024,
                "capacity {} grew too aggressively for len {}",
                buf.capacity(),
                buf.len()
            );
        }
    }
    assert_eq!(buf.len(), max_bytes);
    assert_eq!(buf.capacity(), max_bytes);
    assert!(append_upload_chunk(&mut buf, &[1], max_bytes).is_err());

    // Verify queued concurrency permit helper enforces MAX_CONCURRENT_UPLOADS and times out.
    let sem = tokio::sync::Semaphore::new(MAX_CONCURRENT_UPLOADS);
    let wait = Duration::from_millis(50);
    let p1 = acquire_upload_permit(&sem, wait).await.unwrap();
    let p2 = acquire_upload_permit(&sem, wait).await.unwrap();
    assert!(acquire_upload_permit(&sem, wait).await.is_err());
    drop(p1);
    let _p3 = acquire_upload_permit(&sem, wait).await.unwrap();
    drop(p2);
}

#[tokio::test]
async fn test_concurrent_upload_limit_returns_503() {
    let api = TestApiHarness::with_custom_state(|s| {
        s.upload_permit_wait_timeout = Duration::from_millis(150);
    })
    .await;
    api.engine.pause_global(None).await;

    // Hold all parse-phase permits so an upload finishes streaming and waits in queue.
    let p1 = api
        .state
        .upload_semaphore
        .clone()
        .acquire_owned()
        .await
        .unwrap();
    let p2 = api
        .state
        .upload_semaphore
        .clone()
        .acquire_owned()
        .await
        .unwrap();

    // 1. If permits remain exhausted past the wait timeout, return HTTP 503.
    let resp_503 = api
        .upload_nzb_resp("mode=addfile", "name", "queued_timeout.nzb", sample_nzb())
        .await;
    assert_eq!(resp_503.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    let parsed: Value = resp_503.json().await.unwrap();
    assert_eq!(parsed["status"], false);
    assert_eq!(parsed["error"], "Too many concurrent uploads");

    // 2. If a permit frees before the wait timeout expires, the queued upload succeeds with 200.
    let queued = api.upload_nzb("mode=addfile", "name", "queued_ok.nzb", sample_nzb());
    tokio::pin!(queued);
    assert!(tokio::time::timeout(Duration::from_millis(40), &mut queued)
        .await
        .is_err());
    drop(p1);
    let ok_body = queued.await;
    assert_eq!(ok_body["status"], true);
    assert_eq!(ok_body["nzo_ids"].as_array().unwrap().len(), 1);

    drop(p2);
}

#[tokio::test]
async fn test_eight_concurrent_authenticated_uploads_all_succeed() {
    let api = TestApiHarness::new(false).await;
    api.engine.pause_global(None).await;

    let mut tasks = Vec::new();
    for idx in 0..8 {
        let ep = api.api_client();
        tasks.push(tokio::spawn(async move {
            let resp = ep
                .upload_nzb_resp(
                    "mode=addfile",
                    "name",
                    &format!("concurrent_{idx}.nzb"),
                    sample_nzb(),
                )
                .await;
            let status = resp.status();
            let body: Value = resp.json().await.unwrap();
            (status, body)
        }));
    }

    let mut nzo_ids = std::collections::HashSet::new();
    for task in tasks {
        let (status, body) = task.await.unwrap();
        assert_eq!(status, reqwest::StatusCode::OK, "upload failed: {body}");
        assert_eq!(body["status"], true);
        nzo_ids.insert(body["nzo_ids"][0].as_str().unwrap().to_string());
    }
    assert_eq!(nzo_ids.len(), 8);

    let q = api.get_json("mode=queue").await;
    assert_eq!(q["queue"]["noofslots_total"], 8);
}

#[tokio::test]
async fn test_stalled_upload_returns_408_without_blocking_concurrent_uploads() {
    let api = TestApiHarness::with_custom_state(|s| {
        s.upload_chunk_idle_timeout = Duration::from_millis(200);
        s.upload_total_timeout = Duration::from_secs(5);
    })
    .await;
    api.engine.pause_global(None).await;
    let host_port = api.host_port();

    // Launch 3 stalled authenticated uploads (more than MAX_CONCURRENT_UPLOADS = 2).
    // They must NOT hold parse permits while streaming and must time out with HTTP 408.
    let initial = api.state.upload_stream_semaphore.available_permits();
    let mut stalled_tasks = Vec::new();
    for idx in 0..3 {
        let hp = host_port.clone();
        stalled_tasks.push(tokio::spawn(async move {
            let conn = SlowMultipartConn::start_file_upload(
                &hp,
                "/api?mode=addfile&apikey=test-api-key",
                "boundary123",
                1_048_576,
                &format!("stalled_{idx}.nzb"),
                b"<nzb>",
            )
            .await;
            conn.read_status_and_json(Duration::from_secs(3)).await
        }));
    }

    assert!(
        nzbrush_test_support::until(Duration::from_secs(3), || api
            .state
            .upload_stream_semaphore
            .available_permits()
            == initial - 3)
        .await
    );

    // While all 3 stalled uploads are in flight, a normal authenticated upload must succeed
    // immediately with HTTP 200 without being blocked by the stalled streams.
    let fast_body = tokio::time::timeout(
        Duration::from_millis(150),
        api.upload_nzb("mode=addfile", "name", "fast_upload.nzb", sample_nzb()),
    )
    .await
    .expect("normal upload must not be blocked by stalled uploads");
    assert_eq!(fast_body["status"], true);

    // Verify all 3 stalled uploads receive HTTP 408 Request Timeout.
    for task in stalled_tasks {
        let (code, parsed) = task.await.unwrap();
        assert_eq!(code, 408);
        assert_eq!(parsed["status"], false);
        assert_eq!(parsed["error"], "Upload timed out");
    }

    // Also verify a stalled application/x-www-form-urlencoded POST returns HTTP 408.
    let form_conn = SlowMultipartConn::connect_raw_post(
        &host_port,
        "/api?apikey=test-api-key",
        "application/x-www-form-urlencoded",
        1024,
        b"mode=que",
    )
    .await;
    let (form_code, _) = form_conn.read_status_and_json(Duration::from_secs(3)).await;
    assert_eq!(form_code, 408);
}

#[tokio::test]
async fn test_form_params_override_query_except_apikey() {
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    engine.pause_global(None).await;

    // 1. Multipart form fields override query params (`cat`, `nzbname`), while a valid query
    // `apikey` cannot be clobbered by a form `apikey` field.
    let form = multipart::Form::new()
        .text("apikey", "wrong-form-key")
        .text("cat", "tv")
        .text("nzbname", "FromFormName")
        .part(
            "name",
            multipart::Part::bytes(sample_nzb().into_bytes()).file_name("orig.nzb"),
        );
    let body = api
        .post_multipart_json("mode=addfile&cat=movies&nzbname=FromQueryName", form)
        .await;
    assert_eq!(body["status"], true);
    let job = engine
        .get_job(body["nzo_ids"][0].as_str().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(job.category, "tv");
    assert_eq!(job.name, "FromFormName");

    // 2. When query has no `apikey`, form `apikey` is accepted normally.
    let form2 = multipart::Form::new()
        .text("apikey", "test-api-key")
        .text("mode", "addfile")
        .text("cat", "music")
        .part(
            "name",
            multipart::Part::bytes(sample_nzb().into_bytes()).file_name("second.nzb"),
        );
    let resp2 = api
        .raw_post("cat=ignored_query_cat")
        .multipart(form2)
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), reqwest::StatusCode::OK);
    let body2: Value = resp2.json().await.unwrap();
    assert_eq!(body2["status"], true);
    let job2 = engine
        .get_job(body2["nzo_ids"][0].as_str().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(job2.category, "music");
}

#[test]
fn test_spill_temp_file_uses_admin_upload_tmp_and_cleans_up_on_drop() {
    let tmp = TempDir::new().unwrap();
    let upload_tmp_dir = tmp.path().join("admin").join("upload_tmp");
    assert!(!upload_tmp_dir.exists());

    let mut upload = StreamedUpload::new();
    // Stay under 2 MiB threshold -> remains in memory and does not create upload_tmp.
    let half_meg = vec![b'A'; 512 * 1024];
    for _ in 0..4 {
        upload
            .append(&half_meg, crate::MAX_UPLOAD_FILE_BYTES, &upload_tmp_dir)
            .unwrap();
    }
    assert!(matches!(upload, StreamedUpload::Mem(_)));
    assert!(!upload_tmp_dir.exists());

    // Cross the 2 MiB spill threshold -> creates temp file inside admin_dir/upload_tmp.
    upload
        .append(&[b'B'; 1024], crate::MAX_UPLOAD_FILE_BYTES, &upload_tmp_dir)
        .unwrap();
    assert!(upload_tmp_dir.exists());
    let spilled_path = match &upload {
        StreamedUpload::File { file, len, .. } => {
            assert_eq!(*len, 2 * 1024 * 1024 + 1024);
            let p = file.path().to_path_buf();
            assert_eq!(p.parent(), Some(upload_tmp_dir.as_path()));
            assert!(p.exists());
            p
        }
        StreamedUpload::Mem(_) => panic!("expected upload to spill to disk past 2 MiB"),
    };

    // Dropping StreamedUpload deletes the temp file immediately.
    drop(upload);
    assert!(
        !spilled_path.exists(),
        "spilled temp file must be deleted on drop"
    );
}

#[tokio::test]
async fn test_nzb_key_stream_pool_cannot_starve_full_api_key_uploads() {
    let api = TestApiHarness::with_custom_state(|s| {
        s.nzb_upload_stream_semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(2));
        s.upload_chunk_idle_timeout = Duration::from_millis(500);
        s.upload_min_rate_window = Duration::from_millis(400);
        s.upload_min_rate_bytes = 64 * 1024;
        s.upload_total_timeout = Duration::from_secs(5);
    })
    .await;
    api.engine.pause_global(None).await;
    let host_port = api.host_port();

    // Saturate the dedicated NZB-key stream pool (2 permits) with 4 slow NZB-key uploads.
    let mut nzb_tasks = Vec::new();
    for idx in 0..4 {
        let hp = host_port.clone();
        nzb_tasks.push(tokio::spawn(async move {
            let conn = SlowMultipartConn::start_file_upload(
                &hp,
                "/api?mode=addfile&apikey=test-nzb-key",
                "dripbound",
                1_048_576,
                &format!("drip_{idx}.nzb"),
                b"<nzb>",
            )
            .await;
            conn.read_raw_response(Duration::from_secs(3)).await
        }));
    }

    assert!(
        nzbrush_test_support::until(Duration::from_secs(3), || api
            .state
            .nzb_upload_stream_semaphore
            .available_permits()
            == 0)
        .await
    );
    assert_eq!(
        api.state.nzb_upload_stream_semaphore.available_permits(),
        0,
        "NZB-key stream pool should be fully saturated by the 4 slow NZB-key uploads"
    );
    assert_eq!(
        api.state.upload_stream_semaphore.available_permits(),
        MAX_CONCURRENT_UPLOAD_STREAMS,
        "full API key stream pool must remain completely untouched by NZB-key uploads"
    );

    // A full API key upload must succeed immediately using its own isolated stream pool.
    let body = tokio::time::timeout(
        Duration::from_millis(200),
        api.upload_nzb("mode=addfile", "name", "full_key.nzb", sample_nzb()),
    )
    .await
    .expect("full API key upload must not wait on NZB-key stream pool");
    assert_eq!(body["status"], true);

    for task in nzb_tasks {
        let _ = task.await;
    }
}

#[tokio::test]
async fn test_slow_drip_upload_below_min_rate_returns_408() {
    let api = TestApiHarness::with_custom_state(|s| {
        // Chunk idle timeout is longer than the rate window so ONLY the minimum rate check
        // can terminate a client dripping small chunks every 80ms.
        s.upload_chunk_idle_timeout = Duration::from_secs(2);
        s.upload_min_rate_window = Duration::from_millis(300);
        s.upload_min_rate_bytes = 64 * 1024;
        s.upload_total_timeout = Duration::from_secs(10);
    })
    .await;
    api.engine.pause_global(None).await;

    let conn = SlowMultipartConn::start_file_upload(
        &api.host_port(),
        "/api?mode=addfile&apikey=test-nzb-key",
        "slowdrip",
        1_048_576,
        "drip.nzb",
        b"",
    )
    .await;
    let (code, parsed) = conn
        .drip_and_read_status_json(
            vec![b'A'; 512],
            20,
            Duration::from_millis(80),
            Duration::from_secs(2),
        )
        .await;
    assert_eq!(code, 408);
    assert_eq!(parsed["status"], false);
    assert_eq!(parsed["error"], "Upload timed out");
}

#[test]
fn test_api_status_labels_match_standard_vocabulary() {
    use nzbrush_core::state::JobStatus;
    let allowed = [
        "Queued",
        "Downloading",
        "Paused",
        "Grabbing",
        "Verifying",
        "Repairing",
        "Extracting",
        "Moving",
        "Running",
        "Completed",
        "Failed",
    ];
    for (status, expected) in [
        (JobStatus::Queued, "Queued"),
        (JobStatus::Downloading, "Downloading"),
        (JobStatus::Paused, "Paused"),
        (JobStatus::Fetching, "Grabbing"),
        (JobStatus::Verifying, "Verifying"),
        (JobStatus::Repairing, "Repairing"),
        (JobStatus::Unpacking, "Extracting"),
        (JobStatus::Moving, "Moving"),
        (JobStatus::RunningScript, "Running"),
        (JobStatus::Completed, "Completed"),
        (JobStatus::Failed, "Failed"),
    ] {
        let label = api_status_label(status);
        assert_eq!(label, expected);
        assert!(allowed.contains(&label));
    }
}

#[tokio::test]
async fn test_get_and_set_config_keep_broken_archives_roundtrip() {
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;

    assert!(!engine.config_snapshot().keep_broken_archives);
    let initial = api
        .get_json("mode=get_config&section=misc&keyword=keep_broken_archives")
        .await;
    assert_eq!(initial["config"]["misc"]["keep_broken_archives"], false);

    let set_on = api
        .get_json("mode=set_config&section=misc&keyword=keep_broken_archives&value=1")
        .await;
    assert_eq!(set_on["status"], true);
    assert_eq!(set_on["config"]["misc"]["keep_broken_archives"], true);
    assert!(engine.config_snapshot().keep_broken_archives);

    let after_on = api
        .get_json("mode=get_config&section=misc&keyword=keep_broken_archives")
        .await;
    assert_eq!(after_on["config"]["misc"]["keep_broken_archives"], true);

    let set_off = api
        .get_json("mode=set_config&section=misc&keyword=keep_broken_archives&value=false")
        .await;
    assert_eq!(set_off["status"], true);
    assert_eq!(set_off["config"]["misc"]["keep_broken_archives"], false);
    assert!(!engine.config_snapshot().keep_broken_archives);

    let full_misc = api.get_json("mode=get_config&section=misc").await;
    assert_eq!(full_misc["config"]["misc"]["keep_broken_archives"], false);
}

#[tokio::test]
async fn test_session_csrf_and_method_enforcement() {
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    engine.update_config(|c| {
        c.web_username = "admin".into();
        c.web_password = "pw-secret-1".into();
    });
    let host_port = api.host_port();

    // Login via GET must be rejected (405).
    let get_login = api
        .raw_get("mode=login&username=admin&password=pw-secret-1")
        .send()
        .await
        .unwrap();
    assert_eq!(get_login.status(), reqwest::StatusCode::METHOD_NOT_ALLOWED);

    // Login via POST succeeds, sets SameSite=Strict, returns csrf_token and non-raw session_id.
    let (set_cookie, cookie_pair, login_json) =
        login_session(&api, "admin", "pw-secret-1", None).await;
    assert!(set_cookie.contains("HttpOnly"), "cookie={set_cookie}");
    assert!(
        set_cookie.contains("SameSite=Strict"),
        "cookie={set_cookie}"
    );
    let csrf = login_json["csrf_token"].as_str().unwrap().to_string();
    assert!(!csrf.is_empty());
    assert!(login_json["session_id"]
        .as_str()
        .unwrap()
        .starts_with("sid_"));

    // Cookie-authenticated GET mutation must be rejected with 405.
    let get_mut = api
        .raw_get("mode=pause_pp")
        .header(reqwest::header::COOKIE, &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(get_mut.status(), reqwest::StatusCode::METHOD_NOT_ALLOWED);
    assert!(!engine.diagnostics().pp_paused);

    // Cookie-authenticated POST without X-CSRF-Token must be rejected with 403.
    let no_csrf = api
        .raw_post("mode=pause_pp")
        .header(reqwest::header::COOKIE, &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), reqwest::StatusCode::FORBIDDEN);
    assert!(!engine.diagnostics().pp_paused);

    // Cross-site or same-site (cross-port) Sec-Fetch-Site must be rejected even with CSRF token.
    for sfs in ["cross-site", "same-site"] {
        let bad_sfs = api
            .raw_post("mode=pause_pp")
            .header(reqwest::header::COOKIE, &cookie_pair)
            .header("x-csrf-token", &csrf)
            .header("sec-fetch-site", sfs)
            .send()
            .await
            .unwrap();
        assert_eq!(bad_sfs.status(), reqwest::StatusCode::FORBIDDEN);
    }

    // Mismatched Origin (different port on 127.0.0.1) must be rejected with 403.
    let bad_origin = api
        .raw_post("mode=pause_pp")
        .header(reqwest::header::COOKIE, &cookie_pair)
        .header("x-csrf-token", &csrf)
        .header(reqwest::header::ORIGIN, "http://127.0.0.1:65432")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), reqwest::StatusCode::FORBIDDEN);

    // Valid same-origin POST with matching X-CSRF-Token succeeds.
    let ok_post = api
        .raw_post("mode=pause_pp")
        .header(reqwest::header::COOKIE, &cookie_pair)
        .header("x-csrf-token", &csrf)
        .header("sec-fetch-site", "same-origin")
        .header(reqwest::header::ORIGIN, format!("http://{host_port}"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_post.status(), reqwest::StatusCode::OK);
    assert!(engine.diagnostics().pp_paused);

    // Read-only GET with session cookie continues to work.
    let get_queue = api
        .raw_get("mode=queue")
        .header(reqwest::header::COOKIE, &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(get_queue.status(), reqwest::StatusCode::OK);
}

#[tokio::test]
async fn test_session_lifecycle_rate_limit_and_config_lock_revoke() {
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    engine.update_config(|c| {
        c.web_username = "admin".into();
        c.web_password = "pw1".into();
        c.xff_trusted_hosts = vec!["127.0.0.1".into()];
    });

    // Login via trusted HTTPS proxy sets Secure cookie flag.
    let (set_cookie, cookie_pair, _) =
        login_session(&api, "admin", "pw1", Some(("x-forwarded-proto", "https"))).await;
    assert!(set_cookie.contains("; Secure"), "cookie={set_cookie}");
    let raw_sid = cookie_pair.strip_prefix("nzbrush_session=").unwrap();

    // mode=sessions must NEVER expose raw cookie session id.
    let sess_list = api.get_json("mode=sessions").await;
    let list_txt = serde_json::to_string(&sess_list).unwrap();
    assert!(
        !list_txt.contains(raw_sid),
        "raw session id leaked: {list_txt}"
    );
    let revoke_id = sess_list["sessions"][0]["id"].as_str().unwrap().to_string();

    // Changing web_password invalidates existing session cookies.
    api.post_form_json(
        "mode=set_config",
        &[
            ("section", "misc"),
            ("keyword", "web_password"),
            ("value", "pw2"),
        ],
    )
    .await;
    let after_pw = api
        .raw_get("mode=queue")
        .header(reqwest::header::COOKIE, &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(after_pw.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Log in with new password, lock config, and verify revoke_session STILL works under config_lock.
    let (_, _, sess2) = login_session(&api, "admin", "pw2", None).await;
    let rev2 = sess2["session_id"].as_str().unwrap().to_string();
    assert_ne!(rev2, revoke_id);

    engine.update_config(|c| c.config_lock = true);
    let rev_json = api
        .post_form_json("mode=revoke_session", &[("id", rev2.as_str())])
        .await;
    assert_eq!(rev_json["status"], true);
    engine.update_config(|c| c.config_lock = false);

    // 5 consecutive failed logins trigger HTTP 429 Too Many Requests.
    for _ in 0..5 {
        let r = api
            .raw_post("mode=login")
            .form(&[("username", "admin"), ("password", "wrong")])
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNAUTHORIZED);
    }
    let limited = api
        .raw_post("mode=login")
        .form(&[("username", "admin"), ("password", "pw2")])
        .send()
        .await
        .unwrap();
    assert_eq!(limited.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn test_server_and_indexer_test_never_exfiltrates_stored_credentials() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    engine.update_config(|c| {
        c.servers.push(ServerConfig {
            name: "srvA".into(),
            host: "news.original.invalid".into(),
            port: 563,
            ssl: true,
            username: "u1".into(),
            password: "stored-secret-xyz".into(),
            connections: 2,
            enabled: true,
            ..Default::default()
        });
        c.indexers.push(IndexerConfig {
            name: "idxA".into(),
            url: "http://127.0.0.1:1/original".into(),
            api_key: "IDX-SECRET-999".into(),
            enabled: true,
            categories: vec![],
            ..Default::default()
        });
    });

    // Start a local TCP trap server that sends NNTP greeting and captures everything sent.
    let trap_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap_port = trap_listener.local_addr().unwrap().port();
    let captured = std::sync::Arc::new(parking_lot::Mutex::new(String::new()));
    let captured_bg = captured.clone();
    let trap_handle = tokio::spawn(async move {
        if let Ok((mut sock, _)) = trap_listener.accept().await {
            let _ = sock.write_all(b"200 Trap NNTP Ready\r\n").await;
            let mut buf = [0u8; 4096];
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(600), sock.read(&mut buf)).await
            {
                captured_bg
                    .lock()
                    .push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        }
    });

    // Calling test_server with modified host/port/ssl must NOT forward stored credentials.
    assert_eq!(
        api.get_status(&format!(
            "mode=test_server&name=srvA&host=127.0.0.1&port={trap_port}&ssl=0"
        ))
        .await,
        200
    );
    let _ = trap_handle.await;
    let seen = captured.lock().clone();
    assert!(
        !seen.contains("stored-secret-xyz") && !seen.contains("AUTHINFO"),
        "stored credentials leaked to trap server: {seen}"
    );

    // Masked password with changed host/port must return HTTP 400.
    let trap_port_str = trap_port.to_string();
    let masked_r = api
        .post_form_resp(
            "mode=test_server",
            &[
                ("name", "srvA"),
                ("host", "127.0.0.1"),
                ("port", &trap_port_str),
                ("ssl", "0"),
                ("password", SECRET_MASK),
            ],
        )
        .await;
    assert_eq!(masked_r.status(), reqwest::StatusCode::BAD_REQUEST);

    // test_indexer with changed URL and masked api_key must return HTTP 400.
    let steal_url = format!("http://127.0.0.1:{trap_port}/steal");
    let masked_idx = api
        .post_form_resp(
            "mode=test_indexer",
            &[
                ("name", "idxA"),
                ("url", &steal_url),
                ("api_key", SECRET_MASK),
            ],
        )
        .await;
    assert_eq!(masked_idx.status(), reqwest::StatusCode::BAD_REQUEST);

    // config_lock must block test_server, test_indexer, test_notification, proxy_test, backup, backup_config, browse_dir, benchmark.
    engine.update_config(|c| c.config_lock = true);
    for mode in [
        "test_server",
        "test_indexer",
        "test_notification",
        "proxy_test",
        "backup",
        "backup_config",
        "browse_dir",
        "benchmark",
    ] {
        assert_eq!(
            api.get_status(&format!("mode={mode}")).await,
            403,
            "mode={mode} should be blocked by config_lock"
        );
    }

    // External FullWebNoConfig must also block these modes.
    engine.update_config(|c| {
        c.config_lock = false;
        c.inet_exposure = InetExposure::FullWebNoConfig;
        c.xff_trusted_hosts = vec!["127.0.0.1".into()];
    });
    for mode in [
        "test_server",
        "backup_config",
        "browse_dir",
        "revoke_session",
    ] {
        let ext = api
            .authed_get(&format!("mode={mode}"))
            .header("x-forwarded-for", "203.0.113.42")
            .send()
            .await
            .unwrap();
        assert_eq!(
            ext.status(),
            reqwest::StatusCode::FORBIDDEN,
            "mode={mode} should be blocked for external FullWebNoConfig"
        );
    }
}

#[tokio::test]
async fn test_backup_restore_and_browse_dir_path_boundaries() {
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    let outside = tempfile::tempdir().unwrap();

    // backup_config outside admin_dir must return 403.
    let outside_toml = outside.path().join("escaped.toml");
    let r_bad_cfg = api
        .post_form_resp(
            "mode=backup_config",
            &[("value", outside_toml.to_string_lossy().as_ref())],
        )
        .await;
    assert_eq!(r_bad_cfg.status(), reqwest::StatusCode::FORBIDDEN);
    assert!(!outside_toml.exists());

    // backup_config inside admin_dir succeeds and writes 0600 on Unix.
    let admin_dir = engine.config_snapshot().admin_dir;
    let inside_toml = admin_dir.join("safe_cfg.toml");
    let r_ok_cfg = api
        .post_form_resp(
            "mode=backup_config",
            &[("value", inside_toml.to_string_lossy().as_ref())],
        )
        .await;
    assert_eq!(r_ok_cfg.status(), reqwest::StatusCode::OK);
    assert!(inside_toml.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&inside_toml)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "config backup must have 0600 permissions");
    }

    // backup outside admin_dir / allowed_root_dirs must return 403.
    let outside_db = outside.path().join("escaped.db");
    let r_bad_db = api
        .post_form_resp(
            "mode=backup",
            &[("value", outside_db.to_string_lossy().as_ref())],
        )
        .await;
    assert_eq!(r_bad_db.status(), reqwest::StatusCode::FORBIDDEN);
    assert!(!outside_db.exists());

    // browse_dir on /etc (or outside temp dir) must return 403.
    assert_eq!(
        api.get_status(&format!(
            "mode=browse_dir&path={}",
            outside.path().to_string_lossy()
        ))
        .await,
        403
    );

    // browse_dir inside complete_dir succeeds.
    let comp = engine.config_snapshot().complete_dir;
    let _ = std::fs::create_dir_all(&comp);
    assert_eq!(api.get_status("mode=browse_dir").await, 200);
}

#[tokio::test]
async fn test_history_del_files_protects_shared_omit_subdir_dir() {
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    let comp = engine.config_snapshot().complete_dir;
    let shared_tv = comp.join("tvdir");
    std::fs::create_dir_all(&shared_tv).unwrap();
    std::fs::write(shared_tv.join("ep1.mkv"), b"video1").unwrap();
    std::fs::write(shared_tv.join("ep2.mkv"), b"video2").unwrap();

    engine.update_config(|c| {
        c.categories.push(CategoryConfig {
            name: "tv".into(),
            dir: "tvdir*".into(),
            ..Default::default()
        });
    });

    let now = jiff::Timestamp::now().as_second();
    for (id, name) in [("h_tv_1", "Show.S01E01"), ("h_tv_2", "Show.S01E02")] {
        let mut rec = test_history_record(id, name, "Completed", now);
        rec.category = "tv".into();
        rec.bytes = 6;
        rec.storage = shared_tv.to_string_lossy().into_owned();
        rec.path = rec.storage.clone();
        rec.postproc_time = 1;
        engine.upsert_history_record(&rec).unwrap();
    }

    // Remove the category so tvdir is no longer listed in current categories.
    engine.update_config(|c| c.categories.retain(|cat| cat.name != "tv"));

    let resp = api
        .post_json("mode=history&name=delete&value=h_tv_1&del_files=1")
        .await;
    assert_eq!(
        resp["status"], false,
        "shared directory delete must be refused: {resp}"
    );
    assert!(
        shared_tv.exists(),
        "shared category dir must NOT be deleted"
    );
    assert!(
        shared_tv.join("ep2.mkv").exists(),
        "sibling job file must survive"
    );
}

#[tokio::test]
async fn test_timed_pause_strict_validation_and_cancel_reason() {
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;

    for bad in ["abc", "-5", "0", "1d", "999999999999999999999"] {
        let r = api.post_form_resp("mode=pause", &[("value", bad)]).await;
        assert_eq!(r.status(), reqwest::StatusCode::BAD_REQUEST, "bad={bad}");
        assert!(
            !engine.diagnostics().global_paused,
            "bad={bad} must not pause"
        );
    }

    // 3s timed pause formats accurately as "Timed pause (3s)".
    api.post_form_json("mode=pause", &[("value", "3s")]).await;
    assert_eq!(
        engine.diagnostics().last_pause_reason.as_deref(),
        Some("Timed pause (3s)")
    );

    // cancel_timed_pause clears stale timed-pause reason.
    api.post_json("mode=queue&name=cancel_timed_pause").await;
    let reason = engine.diagnostics().last_pause_reason.unwrap_or_default();
    assert!(
        !reason.starts_with("Timed pause"),
        "stale timed pause reason remained: {reason}"
    );
}

#[tokio::test]
async fn test_url_base_trailing_slashes_and_ui_security_headers() {
    let api = TestApiHarness::with_url_base("/nzb", false).await;
    let addr = api.addr;

    api.engine.update_config(|c| c.language = "zh-Hant".into());

    for path in [
        "/nzb",
        "/nzb/",
        "/nzb/queue",
        "/nzb/queue/",
        "/nzb/history/",
        "/nzb/config",
        "/nzb/config/",
        "/nzb/config/preferences",
        "/nzb/config/server",
        "/nzb/config/server/",
    ] {
        let r = api
            .client
            .get(format!("http://{addr}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK, "path={path}");
        let csp = r
            .headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(csp.contains("script-src 'nonce-"), "csp={csp}");
        assert!(csp.contains("frame-ancestors 'self'"), "csp={csp}");
        assert_eq!(
            r.headers()
                .get("x-frame-options")
                .and_then(|v| v.to_str().ok()),
            Some("SAMEORIGIN")
        );
        assert_eq!(
            r.headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert!(
            r.headers().get("access-control-allow-origin").is_none(),
            "HTML UI must not emit ACAO:*"
        );
        let html = r.text().await.unwrap();
        assert!(html.contains(r#"lang="zh-TW""#));
        assert!(html.contains(r#"src="/nzb/ui/locales/zh-TW.js?v="#));
        assert!(html.contains(r#"src="/nzb/ui/js/core.js?v="#));
        assert!(!html.contains("__V:") && !html.contains("__LOCALE"));
    }
}

const ALL_SCRIPTS: [&str; 12] = [
    "i18n",
    "core",
    "views-main",
    "views-queue",
    "views-history",
    "views-search",
    "views-wizard",
    "views-config-fields",
    "views-config",
    "views-config-providers",
    "views-config-automation",
    "views-status",
];

fn plain_client() -> reqwest::Client {
    reqwest::Client::builder().no_gzip().build().unwrap()
}

/// Pulls `src="..."` URLs of the given path prefix out of the served index HTML.
fn script_srcs(html: &str, prefix: &str) -> Vec<String> {
    html.split(r#"src=""#)
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .filter(|src| src.starts_with(prefix))
        .map(str::to_string)
        .collect()
}

#[tokio::test]
async fn ui_index_references_versioned_scripts_instead_of_inlining_them() {
    let api = TestApiHarness::with_url_base("/nzb", false).await;
    let addr = api.addr;
    api.engine.update_config(|c| c.language = "de".into());
    let resp = plain_client()
        .get(format!("http://{addr}/nzb/queue"))
        .send()
        .await
        .unwrap();
    let csp = resp.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .to_string();
    let nonce = csp
        .split("'nonce-")
        .nth(1)
        .and_then(|rest| rest.split('\'').next())
        .unwrap()
        .to_string();
    let html = resp.text().await.unwrap();
    assert!(
        html.len() < 120_000,
        "index must not inline bundles: {}",
        html.len()
    );
    for name in ALL_SCRIPTS {
        let tag = format!(r#"<script nonce="{nonce}" src="/nzb/ui/js/{name}.js?v="#);
        assert!(html.contains(&tag), "missing nonce script tag for {name}");
    }
    // Execution order is preserved: classic, non-async scripts in the original order.
    let order: Vec<_> = script_srcs(&html, "/nzb/ui/js/");
    let names: Vec<_> = order
        .iter()
        .map(|u| u.rsplit('/').next().unwrap().split('?').next().unwrap())
        .collect();
    let expected: Vec<String> = ALL_SCRIPTS.iter().map(|n| format!("{n}.js")).collect();
    assert_eq!(names, expected);
    assert!(!html.contains("async src") && !html.contains(" defer"));
    // Only the active language is referenced; the others are lazy-load URLs.
    assert_eq!(script_srcs(&html, "/nzb/ui/locales/").len(), 1);
    assert!(html.contains(&format!(
        r#"<script nonce="{nonce}" src="/nzb/ui/locales/de.js?v="#
    )));
    assert!(html.contains(r#"window.NZB_LOCALE_URLS = {"#));
    assert!(html.contains(r#""ja":"/nzb/ui/locales/ja.js?v="#));
}

#[tokio::test]
async fn ui_assets_are_immutable_typed_and_versioned_by_content() {
    let api = TestApiHarness::with_url_base("/nzb", false).await;
    let addr = api.addr;
    let client = plain_client();
    let html = client
        .get(format!("http://{addr}/nzb/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let mut urls = script_srcs(&html, "/nzb/ui/js/");
    urls.push("/nzb/ui/locales/zh-TW.js?v=x".into());
    urls.push("/nzb/ui/locales/zh.js?v=x".into());
    let css = html
        .split(r#"href=""#)
        .find_map(|r| {
            r.split('"')
                .next()
                .filter(|u| u.starts_with("/nzb/ui/app.css"))
        })
        .unwrap();
    urls.push(css.to_string());
    let mut bodies = std::collections::HashSet::new();
    for url in urls {
        let r = client
            .get(format!("http://{addr}{url}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK, "{url}");
        let h = r.headers().clone();
        let expected = if url.contains("app.css") {
            "text/css"
        } else {
            "text/javascript"
        };
        assert!(
            h["content-type"].to_str().unwrap().starts_with(expected),
            "{url}"
        );
        assert!(
            h["cache-control"].to_str().unwrap().contains("immutable"),
            "{url}"
        );
        assert_eq!(h["x-content-type-options"], "nosniff");
        assert!(
            bodies.insert(r.text().await.unwrap()),
            "duplicate body {url}"
        );
    }
    for bad in [
        "/nzb/ui/js/nope.js",
        "/nzb/ui/locales/en.js",
        "/nzb/ui/locales/zh",
    ] {
        let r = client
            .get(format!("http://{addr}{bad}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::NOT_FOUND, "{bad}");
    }
}

#[tokio::test]
async fn ui_assets_are_gzipped_on_request_but_api_and_sse_are_not() {
    use std::io::Read;
    let api = TestApiHarness::new(false).await;
    let addr = api.addr;
    let client = plain_client();
    for path in [
        "/",
        "/queue",
        "/ui/app.css",
        "/ui/js/views-main.js",
        "/ui/locales/ja.js",
    ] {
        let plain = client
            .get(format!("http://{addr}{path}"))
            .send()
            .await
            .unwrap();
        assert!(plain.headers().get("content-encoding").is_none(), "{path}");
        let plain_len = plain.bytes().await.unwrap().len();
        let r = client
            .get(format!("http://{addr}{path}"))
            .header("accept-encoding", "gzip")
            .send()
            .await
            .unwrap();
        assert_eq!(r.headers()["content-encoding"], "gzip", "{path}");
        assert!(r.headers()["vary"]
            .to_str()
            .unwrap()
            .to_ascii_lowercase()
            .contains("accept-encoding"));
        let gz = r.bytes().await.unwrap();
        assert!(
            gz.len() * 2 < plain_len,
            "{path}: {} vs {plain_len}",
            gz.len()
        );
        let mut inflated = Vec::new();
        flate2::read::GzDecoder::new(&gz[..])
            .read_to_end(&mut inflated)
            .unwrap();
        assert_eq!(inflated.len(), plain_len, "{path}");
    }
    for path in ["/api?mode=version&output=json", "/metrics", "/healthz"] {
        let r = client
            .get(format!("http://{addr}{path}"))
            .header("accept-encoding", "gzip")
            .send()
            .await
            .unwrap();
        assert!(r.headers().get("content-encoding").is_none(), "{path}");
    }
    let sse = client
        .get(format!("http://{addr}/ui/events"))
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert!(sse.headers().get("content-encoding").is_none());
}

#[tokio::test]
async fn test_error_redaction_masked_url_rehydration_and_validation() {
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    // Bind and drop a listener to guarantee an unreachable local port for instant connection refused.
    let dead_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    engine.update_config(|c| {
        c.proxy.socks5_url = Some(format!("socks5://pu:PROXYSECRET@127.0.0.1:{dead_port}"));
        c.indexers.push(IndexerConfig {
            name: "fast".into(),
            url: format!("http://127.0.0.1:{dead_port}/fast/api"),
            api_key: "IDXSECRET999".into(),
            enabled: true,
            categories: vec![],
            ..Default::default()
        });
        c.rss_feeds.push(RssFeedConfig {
            name: "feed1".into(),
            uri: format!("http://127.0.0.1:{dead_port}/rss?apikey=RSSSECRET999"),
            uris: vec![],
            enabled: true,
            category: None,
            pp: None,
            script: None,
            priority: None,
            filters: vec![],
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
        c.notifications.push(NotificationChannel {
            name: "hook1".into(),
            enabled: true,
            kind: NotificationChannelKind::Webhook {
                url: format!("http://127.0.0.1:{dead_port}/hook?token=HOOKSECRET123"),
                headers: std::collections::HashMap::new(),
            },
            events: vec![],
            categories: vec![],
        });
    });

    // None of test_indexer, rss_preview, rss_now, test_notification, notification_records may leak secrets.
    let idx_err = api.post_text("mode=test_indexer&name=fast").await;
    assert!(
        !idx_err.contains("IDXSECRET999"),
        "test_indexer leaked: {idx_err}"
    );

    let rss_prev = api.post_text("mode=rss_preview&name=feed1").await;
    assert!(
        !rss_prev.contains("RSSSECRET999"),
        "rss_preview leaked: {rss_prev}"
    );

    let rss_now = api.post_text("mode=rss_now").await;
    assert!(
        !rss_now.contains("RSSSECRET999"),
        "rss_now leaked: {rss_now}"
    );

    let notif_test = api
        .post_text("mode=test_notification&name=hook1&use_saved=1")
        .await;
    assert!(
        !notif_test.contains("HOOKSECRET123"),
        "test_notification leaked: {notif_test}"
    );

    let notif_recs = api.get_text("mode=notification_records").await;
    assert!(
        !notif_recs.contains("HOOKSECRET123"),
        "notification_records leaked: {notif_recs}"
    );

    // Masked URL edits preserve secrets AND apply non-secret edits!
    let px_url = format!("socks5://pu:{SECRET_MASK}@127.0.0.1:18800");
    api.post_form_json("mode=set_proxy", &[("socks5_url", &px_url)])
        .await;
    assert_eq!(
        engine.config_snapshot().proxy.socks5_url.as_deref(),
        Some("socks5://pu:PROXYSECRET@127.0.0.1:18800")
    );

    let wh_url = format!("http://127.0.0.1:18799/hook?token={SECRET_MASK}");
    api.post_form_json(
        "mode=set_notification",
        &[("name", "hook1"), ("kind", "webhook"), ("url", &wh_url)],
    )
    .await;
    let stored_wh = match &engine.config_snapshot().notifications[0].kind {
        NotificationChannelKind::Webhook { url, .. } => url.clone(),
        _ => String::new(),
    };
    assert_eq!(stored_wh, "http://127.0.0.1:18799/hook?token=HOOKSECRET123");

    let rss_uris = format!(
        "http://127.0.0.1:{dead_port}/rss?apikey={SECRET_MASK}\nhttp://127.0.0.1:18735/second"
    );
    api.post_form_json("mode=set_rss", &[("name", "feed1"), ("uris", &rss_uris)])
        .await;
    assert_eq!(
        engine.config_snapshot().rss_feeds[0].effective_uris(),
        vec![
            format!("http://127.0.0.1:{dead_port}/rss?apikey=RSSSECRET999"),
            "http://127.0.0.1:18735/second".to_string()
        ]
    );

    // Unknown RSS filter action and unknown notification event return 400.
    let bad_rss_filter = api
        .post_form_resp(
            "mode=set_rss",
            &[
                ("name", "feed1"),
                (
                    "filters_json",
                    r#"[{"action":"require","pattern":"1080p"}]"#,
                ),
            ],
        )
        .await;
    assert_eq!(bad_rss_filter.status(), reqwest::StatusCode::BAD_REQUEST);

    let bad_notif_evt = api
        .post_form_resp(
            "mode=set_notification",
            &[
                ("name", "hook1"),
                ("kind", "webhook"),
                ("events", "complete,not_a_real_event"),
            ],
        )
        .await;
    assert_eq!(bad_notif_evt.status(), reqwest::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_search_download_token_scope_and_single_use() {
    use crate::search_tokens::{SearchTokenEntry, TokenResourceRef};

    let api = TestApiHarness::with_custom_state(|_| {}).await;
    let saved = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "tok-idx"),
                ("url", "http://127.0.0.1:1/api"),
                ("api_key", "SECRET-TOK-VAL"),
                ("enabled", "1"),
            ],
        )
        .await;
    let idx_id = saved["indexer"]["id"].as_str().unwrap().to_string();
    let idx_ver = saved["indexer"]["credential_version"].as_u64().unwrap();

    let now = jiff::Timestamp::now().as_second();
    {
        let mut store = api.state.search_tokens.lock();
        store.insert_entry(
            "st_tok_1".into(),
            SearchTokenEntry {
                release_id: None,
                indexer_id: idx_id.clone(),
                credential_version: idx_ver,
                resource: TokenResourceRef::KeylessIndexerResource {
                    base_url_without_key: "http://127.0.0.1:1/file.nzb".into(),
                    key_param: Some("apikey".into()),
                },
                created_at: now,
            },
            now,
        );
        store.insert_entry(
            "st_tok_expired".into(),
            SearchTokenEntry {
                release_id: None,
                indexer_id: idx_id,
                credential_version: idx_ver,
                resource: TokenResourceRef::ExternalUrl("http://127.0.0.1:1/old.nzb".into()),
                created_at: now.saturating_sub(7200),
            },
            now,
        );
    }

    // NZB-only key cannot redeem download_token (403).
    let nzb_try = api
        .post_form_resp(
            "mode=addurl&apikey=test-nzb-key",
            &[("download_token", "st_tok_1")],
        )
        .await;
    assert_eq!(nzb_try.status(), reqwest::StatusCode::FORBIDDEN);

    // Expired token rejected with 400.
    let exp_try = api
        .post_form_resp("mode=addurl", &[("download_token", "st_tok_expired")])
        .await;
    assert_eq!(exp_try.status(), reqwest::StatusCode::BAD_REQUEST);

    // First redemption with full ApiKey succeeds and consumes token.
    let ok_try = api
        .post_form_resp("mode=addurl", &[("download_token", "st_tok_1")])
        .await;
    assert_eq!(ok_try.status(), reqwest::StatusCode::OK);

    // Second redemption of same token rejected with 400 (single-use).
    let replay = api
        .post_form_resp("mode=addurl", &[("download_token", "st_tok_1")])
        .await;
    assert_eq!(replay.status(), reqwest::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_backup_protects_live_db_and_existing_external_files_with_0600() {
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    let cfg = engine.config_snapshot();
    let live_db = engine.state_db_path().to_path_buf();
    let live_db_size_before = std::fs::metadata(&live_db).unwrap().len();
    assert!(live_db_size_before > 0);

    // Pointing mode=backup at the live SQLite database must fail with 400 and keep DB intact.
    let r_self = api
        .post_form_resp(
            "mode=backup",
            &[("value", live_db.to_string_lossy().as_ref())],
        )
        .await;
    assert_eq!(r_self.status(), reqwest::StatusCode::BAD_REQUEST);
    assert_eq!(
        std::fs::metadata(&live_db).unwrap().len(),
        live_db_size_before
    );

    // Pointing mode=backup_config at the live SQLite database must also fail with 400.
    let r_cfg_on_db = api
        .post_form_resp(
            "mode=backup_config",
            &[("value", live_db.to_string_lossy().as_ref())],
        )
        .await;
    assert_eq!(r_cfg_on_db.status(), reqwest::StatusCode::BAD_REQUEST);

    // Preexisting file inside allowed_root_dirs (outside admin_dir) must not be overwritten.
    let keep_file = cfg.complete_dir.join("keep.txt");
    std::fs::create_dir_all(&cfg.complete_dir).unwrap();
    std::fs::write(&keep_file, b"important-user-data").unwrap();
    engine.update_config(|c| c.allowed_root_dirs.push(cfg.complete_dir.clone()));

    let r_overwrite = api
        .post_form_resp(
            "mode=backup",
            &[("value", keep_file.to_string_lossy().as_ref())],
        )
        .await;
    assert_eq!(r_overwrite.status(), reqwest::StatusCode::BAD_REQUEST);
    assert_eq!(std::fs::read(&keep_file).unwrap(), b"important-user-data");

    // Fresh backup inside admin_dir succeeds and is created with 0600 permissions.
    let good_db = cfg.admin_dir.join("clean_snapshot.db");
    api.post_form_json(
        "mode=backup",
        &[("value", good_db.to_string_lossy().as_ref())],
    )
    .await;
    assert!(std::fs::metadata(&good_db).unwrap().len() > 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&good_db).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[tokio::test]
async fn test_session_csrf_trusted_reverse_proxy_forwarded_host_and_trailing_api_slash() {
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    engine.update_config(|c| {
        c.web_username = "admin".into();
        c.web_password = "pw-proxy".into();
    });

    // Trailing slash on /api/ succeeds.
    let slash_api = api
        .client
        .get(format!("{}/?mode=version", api.base))
        .send()
        .await
        .unwrap();
    assert_eq!(slash_api.status(), reqwest::StatusCode::OK);

    // Log in via session cookie.
    let (_, cookie_pair, login_json) = login_session(&api, "admin", "pw-proxy", None).await;
    let csrf = login_json["csrf_token"].as_str().unwrap().to_string();

    let session_post = |mode: &str| {
        api.raw_post(&format!("mode={mode}"))
            .header(reqwest::header::COOKIE, &cookie_pair)
            .header("x-csrf-token", &csrf)
            .header("sec-fetch-site", "same-origin")
    };

    // Without xff_trusted_hosts, X-Forwarded-Host must NOT be trusted for Origin validation.
    let untrusted = session_post("pause_pp")
        .header(reqwest::header::ORIGIN, "https://nas.example.test")
        .header("x-forwarded-host", "nas.example.test")
        .send()
        .await
        .unwrap();
    assert_eq!(untrusted.status(), reqwest::StatusCode::FORBIDDEN);

    // Once 127.0.0.1 is a trusted proxy, X-Forwarded-Host and Forwarded host= match Origin.
    engine.update_config(|c| c.xff_trusted_hosts = vec!["127.0.0.1".into()]);
    let trusted_xfh = session_post("pause_pp")
        .header(reqwest::header::ORIGIN, "https://nas.example.test")
        .header("x-forwarded-host", "nas.example.test")
        .send()
        .await
        .unwrap();
    assert_eq!(trusted_xfh.status(), reqwest::StatusCode::OK);

    let trusted_fwd = session_post("resume_pp")
        .header(reqwest::header::ORIGIN, "https://nas.example.test:8443")
        .header(
            "forwarded",
            "for=10.0.0.5;proto=https;host=\"nas.example.test:8443\"",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(trusted_fwd.status(), reqwest::StatusCode::OK);
}

#[tokio::test]
async fn test_set_proxy_atomic_and_test_server_tls_downgrade_guard() {
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    engine.update_config(|c| {
        c.proxy.socks5_url = Some("socks5://pu:pw@127.0.0.1:1080".into());
        c.servers.push(ServerConfig {
            name: "tlsSrv".into(),
            host: "news.example.invalid".into(),
            port: 563,
            ssl: true,
            ssl_verify: TlsVerifyLevel::Strict,
            username: "u1".into(),
            password: "stored-tls-secret".into(),
            connections: 2,
            enabled: true,
            ..Default::default()
        });
    });

    // Atomic set_proxy: valid socks5_url paired with invalid http_proxy must NOT modify socks5_url.
    let r_bad = api
        .post_form_resp(
            "mode=set_proxy",
            &[
                ("socks5_url", "socks5://127.0.0.1:1081"),
                ("http_proxy", "missing-scheme"),
            ],
        )
        .await;
    assert_eq!(r_bad.status(), reqwest::StatusCode::BAD_REQUEST);
    assert_eq!(
        engine.config_snapshot().proxy.socks5_url.as_deref(),
        Some("socks5://pu:pw@127.0.0.1:1080")
    );

    // Downgrading ssl_verify from Strict to Disabled on test_server with masked password must fail with 400.
    let r_downgrade = api
        .post_form_resp(
            "mode=test_server",
            &[
                ("name", "tlsSrv"),
                ("ssl_verify", "0"),
                ("password", SECRET_MASK),
            ],
        )
        .await;
    assert_eq!(r_downgrade.status(), reqwest::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn set_proxy_validates_only_the_active_nntp_tunnel_before_saving() {
    let api = TestApiHarness::new(false).await;
    let https = "https://127.0.0.1:8443";
    api.post_form_json(
        "mode=set_proxy",
        &[("https_proxy", https), ("nntp_over_http_connect", "0")],
    )
    .await;
    for field in [
        ("nntp_over_http_connect", "1"),
        ("socks5_url", "socks4://localhost:1080"),
    ] {
        let res = api.post_form_resp("mode=set_proxy", &[field]).await;
        assert_eq!(res.status(), reqwest::StatusCode::BAD_REQUEST);
        let cfg = api.engine.config_snapshot();
        assert_eq!(cfg.proxy.https_proxy.as_deref(), Some(https));
        assert_eq!(
            cfg.proxy.nntp_over_http_connect,
            nzbrush_core::config::NntpHttpConnectMode::Disabled
        );
        assert!(cfg.proxy.socks5_url.is_none());
    }
}

#[tokio::test]
async fn set_proxy_tri_state_defaults_preserves_disabled_and_validates_clear() {
    use nzbrush_core::config::NntpHttpConnectMode;

    let api = TestApiHarness::new(false).await;
    let proxy_url = "http://127.0.0.1:8080";

    // 1. Fresh config (Auto): setting http_proxy without nntp_over_http_connect routes NNTP over HTTP CONNECT.
    let saved = api
        .post_form_json("mode=set_proxy", &[("http_proxy", proxy_url)])
        .await;
    assert_eq!(saved["proxy"]["nntp_over_http_connect"], "auto");
    let explained = api
        .get_json("mode=proxy_explain&target_url=https://indexer.example/api&nntp_host=news.example&nntp_port=563")
        .await;
    assert_eq!(explained["proxy"]["routes"]["nntp"]["mode"], "http_connect");
    assert_eq!(explained["proxy"]["routes"]["nntp"]["proxy_url"], proxy_url);

    // 2. Explicit opt-out persists across clearing and re-adding http_proxy via API without override.
    api.post_form_json("mode=set_proxy", &[("nntp_over_http_connect", "0")])
        .await;
    api.post_form_json("mode=set_proxy", &[("clear_http_proxy", "1")])
        .await;
    api.post_form_json("mode=set_proxy", &[("http_proxy", "http://127.0.0.1:8081")])
        .await;
    assert_eq!(
        api.engine.config_snapshot().proxy.nntp_over_http_connect,
        NntpHttpConnectMode::Disabled
    );
    let explained_direct = api
        .get_json("mode=proxy_explain&target_url=https://indexer.example/api&nntp_host=news.example&nntp_port=563")
        .await;
    assert_eq!(
        explained_direct["proxy"]["routes"]["nntp"]["mode"],
        "direct"
    );

    // 3. Invalid mode strings are rejected with 400 instead of silently falling back.
    let bad = api
        .post_form_resp("mode=set_proxy", &[("nntp_over_http_connect", "nope")])
        .await;
    assert_eq!(bad.status(), reqwest::StatusCode::BAD_REQUEST);
    assert_eq!(
        api.engine.config_snapshot().proxy.nntp_over_http_connect,
        NntpHttpConnectMode::Disabled
    );

    // 4. Auto mode accepts an https://-only proxy for HTTP traffic and reports direct NNTP cleanly.
    api.post_form_json(
        "mode=set_proxy",
        &[
            ("clear_http_proxy", "1"),
            ("https_proxy", "https://127.0.0.1:8443"),
            ("nntp_over_http_connect", "auto"),
        ],
    )
    .await;
    let explained_https = api
        .get_json("mode=proxy_explain&target_url=https://indexer.example/api&nntp_host=news.example&nntp_port=563")
        .await;
    assert_eq!(explained_https["proxy"]["routes"]["nntp"]["mode"], "direct");
    assert!(explained_https["proxy"]["routes"]["nntp"]["reason"]
        .as_str()
        .unwrap_or("")
        .contains("unsupported scheme"));

    // 5. Enabled mode + SOCKS5 + https:// proxy rejects `clear_socks5=1` with 400 and preserves SOCKS5.
    api.post_form_json(
        "mode=set_proxy",
        &[
            ("socks5_url", "socks5://127.0.0.1:7777"),
            ("https_proxy", "https://127.0.0.1:8443"),
            ("nntp_over_http_connect", "enabled"),
        ],
    )
    .await;
    let clear_err = api
        .post_form_resp("mode=set_proxy", &[("clear_socks5", "1")])
        .await;
    assert_eq!(clear_err.status(), reqwest::StatusCode::BAD_REQUEST);
    assert_eq!(
        api.engine.config_snapshot().proxy.socks5_url.as_deref(),
        Some("socks5://127.0.0.1:7777")
    );

    // 6. Typos (e.g. `htp://`) and hostless URLs (`https://`) are rejected with 400 in Auto,
    //    Disabled, and SOCKS5-priority configs without clobbering existing valid proxy URLs.
    api.post_form_json(
        "mode=set_proxy",
        &[
            ("clear_socks5", "1"),
            ("clear_https_proxy", "1"),
            ("http_proxy", "http://127.0.0.1:8080"),
            ("nntp_over_http_connect", "auto"),
        ],
    )
    .await;
    for (field, bad_val) in [
        ("http_proxy", "htp://127.0.0.1:8080"),
        ("https_proxy", "https://"),
        ("http_proxy", "http://127.0.0.1:0"),
        ("http_proxy", "socks4://127.0.0.1:1080"),
    ] {
        let res = api
            .post_form_resp("mode=set_proxy", &[(field, bad_val)])
            .await;
        assert_eq!(
            res.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "set_proxy must reject malformed {field}={bad_val:?}"
        );
        assert_eq!(
            api.engine.config_snapshot().proxy.http_proxy.as_deref(),
            Some("http://127.0.0.1:8080"),
            "rejected proxy edit must preserve previous valid http_proxy"
        );
    }

    // 7. Blank `socks5_url` already in memory does not block clearing HTTP/HTTPS proxies.
    api.engine.update_config(|c| {
        c.proxy.socks5_url = Some("   ".into());
    });
    let cleared = api
        .post_form_json("mode=set_proxy", &[("clear_http_proxy", "1")])
        .await;
    assert_eq!(cleared["status"], true);
    assert!(api.engine.config_snapshot().proxy.socks5_url.is_none());
    assert!(api.engine.config_snapshot().proxy.http_proxy.is_none());

    // 8. Legacy/upgraded malformed configs (port 0, mixed typo + valid https, invalid IPv4)
    //    surface `mode == "error"` in `proxy_explain` matching actual connection validation.
    for (http_p, https_p, expected_substr) in [
        (Some("http://127.0.0.1:0"), None, "port cannot be 0"),
        (
            Some("htp://127.0.0.1:8080"),
            Some("https://127.0.0.1:8443"),
            "Unsupported proxy scheme",
        ),
        (None, Some("https://192.168.1.256:8080"), "invalid IPv4"),
    ] {
        api.engine.update_config(|c| {
            c.proxy.socks5_url = None;
            c.proxy.http_proxy = http_p.map(String::from);
            c.proxy.https_proxy = https_p.map(String::from);
            c.proxy.nntp_over_http_connect = nzbrush_core::config::NntpHttpConnectMode::Auto;
        });
        let explained = api
            .get_json("mode=proxy_explain&target_url=https://indexer.example/api&nntp_host=news.example&nntp_port=563")
            .await;
        assert_eq!(
            explained["proxy"]["routes"]["nntp"]["mode"], "error",
            "legacy malformed config ({http_p:?}, {https_p:?}) must report error, not direct/http_connect"
        );
        assert!(
            explained["proxy"]["routes"]["nntp"]["reason"]
                .as_str()
                .unwrap_or("")
                .contains(expected_substr),
            "expected reason containing {expected_substr:?}, got {:?}",
            explained["proxy"]["routes"]["nntp"]["reason"]
        );
    }

    // 9. Handwritten TOML `socks5_url` edge cases stay consistent between `proxy_explain` and dialer:
    //    - `socks5://127.0.0.1:0` reports `error` with invalid port
    //    - `http://...` placed in `socks5_url` is skipped for SOCKS5 (matching `connect_tcp_with_proxy`)
    api.engine.update_config(|c| {
        c.proxy.socks5_url = Some("socks5://127.0.0.1:0".into());
        c.proxy.http_proxy = None;
        c.proxy.https_proxy = None;
    });
    let explained_socks_p0 = api
        .get_json("mode=proxy_explain&target_url=https://indexer.example/api&nntp_host=news.example&nntp_port=563")
        .await;
    assert_eq!(
        explained_socks_p0["proxy"]["routes"]["nntp"]["mode"],
        "error"
    );
    assert!(explained_socks_p0["proxy"]["routes"]["nntp"]["reason"]
        .as_str()
        .unwrap_or("")
        .contains("invalid port"));

    api.engine.update_config(|c| {
        c.proxy.socks5_url = Some("http://127.0.0.1:8080".into());
        c.proxy.http_proxy = None;
        c.proxy.https_proxy = None;
    });
    let explained_http_in_socks = api
        .get_json("mode=proxy_explain&target_url=https://indexer.example/api&nntp_host=news.example&nntp_port=563")
        .await;
    assert_eq!(
        explained_http_in_socks["proxy"]["routes"]["nntp"]["mode"],
        "direct"
    );
}

#[tokio::test]
async fn rss_scores_survive_partial_edits_and_reject_invalid_rules() {
    let api = TestApiHarness::new(false).await;
    let result = api
        .post_form_json(
            "mode=set_rss",
            &[
                ("name", "scores"),
                ("uri", "http://127.0.0.1:18735/feed"),
                ("dupe_by_media", "1"),
                ("dupe_score", "-10"),
                ("cert_verification", "no"),
                (
                    "filters_json",
                    r#"[{"action":"accept","pattern":"1080p","dupe_score":0}]"#,
                ),
            ],
        )
        .await;
    assert_eq!(result["status"], true, "{result}");
    for bad in [
        ("dupe_score", "2147483648"),
        ("cert_verification", "typo"),
        ("feed_script", "../not-allowed.sh"),
        (
            "filters_json",
            r#"[{"action":"reject","pattern":"1080p","dupe_score":4}]"#,
        ),
        (
            "filters_json",
            r#"[{"action":"accept","pattern":"4K","dupe_score":1.5}]"#,
        ),
    ] {
        let resp = api
            .post_form_resp("mode=set_rss", &[("name", "scores"), bad])
            .await;
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    }
    let updated = api
        .post_form_json(
            "mode=set_rss",
            &[("name", "scores"), ("poll_minutes", "30")],
        )
        .await;
    let feed = &updated["feed"];
    assert_eq!(feed["dupe_by_media"], true);
    assert_eq!(feed["dupe_score"], -10);
    assert_eq!(feed["cert_verification"], false);
    assert_eq!(feed["filters"][0]["dupe_score"], 0);
}

#[tokio::test]
async fn session_restart_preserves_cookie_and_csrf_but_not_revoked_logins() {
    async fn reboot(api: TestApiHarness) -> TestApiHarness {
        let cfg = api.engine.config_snapshot();
        let tmp = api.into_temp_dir();
        let engine = nzbrush_engine::engine::NzbEngine::new(cfg).unwrap();
        TestApiHarness::from_state(tmp, crate::ApiState::new(engine)).await
    }
    async fn status(api: &TestApiHarness, cookie: &str) -> u16 {
        api.raw_get("mode=queue")
            .header(reqwest::header::COOKIE, cookie)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }
    let api = TestApiHarness::new(false).await;
    api.engine.update_config(|c| {
        c.web_username = "admin".into();
        c.web_password = "pw-session".into();
    });
    let (_, cookie, login) = login_session(&api, "admin", "pw-session", None).await;
    let (_, second, _) = login_session(&api, "admin", "pw-session", None).await;
    let api = reboot(api).await;
    assert_eq!(status(&api, &cookie).await, 200);
    let resp = api
        .raw_post("mode=logout")
        .header(reqwest::header::COOKIE, &cookie)
        .header("x-csrf-token", login["csrf_token"].as_str().unwrap())
        .header(
            reqwest::header::ORIGIN,
            format!("http://{}", api.host_port()),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let api = reboot(api).await;
    assert_eq!(status(&api, &cookie).await, 401);
    assert_eq!(status(&api, &second).await, 200);
    api.engine
        .update_config(|c| c.web_password = "changed-offline".into());
    let api = reboot(api).await;
    assert_eq!(status(&api, &second).await, 401);
}
