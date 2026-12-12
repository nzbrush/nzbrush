use super::queue::api_status_label;
use super::tests::{sample_nzb, setup_test_api};
use super::upload::append_upload_chunk;
use super::*;
use nzbrush_core::config::ServerConfig;
use nzbrush_core::state::HistoryRecord;
use nzbrush_engine::engine::NzbEngine;
use reqwest::multipart;
use tempfile::TempDir;

async fn setup_test_api_with_custom_state(
    customize: impl FnOnce(&mut crate::ApiState),
) -> (
    TempDir,
    crate::ApiState,
    String,
    tokio::task::JoinHandle<()>,
) {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("nzbrush.toml");
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    cfg.nzb_key = "test-nzb-key".into();
    cfg.servers = vec![ServerConfig {
        name: "sim1".into(),
        display_name: "sim1".into(),
        host: "127.0.0.1".into(),
        port: 1190,
        connections: 2,
        priority: 0,
        enabled: true,
        timeout_secs: 60,
        ..Default::default()
    }];
    cfg.save_toml(&cfg_path).unwrap();
    let engine = NzbEngine::with_config_path(cfg, cfg_path).unwrap();

    let mut state = crate::ApiState::new(engine);
    customize(&mut state);
    let router = crate::build_router_with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    let base = format!("http://{addr}/api");
    (tmp, state, base, handle)
}

#[tokio::test]
async fn test_upload_buffer_growth_and_concurrency_permit() {
    // Verify bounded growth never exceeds max_bytes and stays <= 1.1x once >= 10 MiB.
    let max_bytes = 24 * 1024 * 1024;
    let chunk = vec![0xABu8; 64 * 1024];
    let mut buf = Vec::new();
    for _ in 0..(24 * 1024 * 1024 / chunk.len()) {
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
    let sem = tokio::sync::Semaphore::new(super::MAX_CONCURRENT_UPLOADS);
    let wait = std::time::Duration::from_millis(50);
    let p1 = super::acquire_upload_permit(&sem, wait).await.unwrap();
    let p2 = super::acquire_upload_permit(&sem, wait).await.unwrap();
    assert!(super::acquire_upload_permit(&sem, wait).await.is_err());
    drop(p1);
    let _p3 = super::acquire_upload_permit(&sem, wait).await.unwrap();
    drop(p2);
}

#[tokio::test]
async fn test_concurrent_upload_limit_returns_503() {
    let (_tmp, state, base, handle) = setup_test_api_with_custom_state(|s| {
        s.upload_permit_wait_timeout = std::time::Duration::from_millis(150);
    })
    .await;
    state.engine.pause_global(None).await;
    let client = reqwest::Client::new();

    // Hold all parse-phase permits so an upload finishes streaming and waits in queue.
    let p1 = state
        .upload_semaphore
        .clone()
        .acquire_owned()
        .await
        .unwrap();
    let p2 = state
        .upload_semaphore
        .clone()
        .acquire_owned()
        .await
        .unwrap();

    // 1. If permits remain exhausted past the wait timeout, return HTTP 503.
    let form_timeout = multipart::Form::new().part(
        "name",
        multipart::Part::bytes(sample_nzb().into_bytes()).file_name("queued_timeout.nzb"),
    );
    let resp_503 = client
        .post(format!("{base}?mode=addfile&apikey=test-api-key"))
        .multipart(form_timeout)
        .send()
        .await
        .unwrap();
    assert_eq!(resp_503.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    let parsed: Value = resp_503.json().await.unwrap();
    assert_eq!(parsed["status"], false);
    assert_eq!(parsed["error"], "Too many concurrent uploads");

    // 2. If a permit frees before the wait timeout expires, the queued upload succeeds with 200.
    let release_task = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        drop(p1);
    });
    let form_ok = multipart::Form::new().part(
        "name",
        multipart::Part::bytes(sample_nzb().into_bytes()).file_name("queued_ok.nzb"),
    );
    let resp_200 = client
        .post(format!("{base}?mode=addfile&apikey=test-api-key"))
        .multipart(form_ok)
        .send()
        .await
        .unwrap();
    assert_eq!(resp_200.status(), reqwest::StatusCode::OK);
    let ok_body: Value = resp_200.json().await.unwrap();
    assert_eq!(ok_body["status"], true);
    assert_eq!(ok_body["nzo_ids"].as_array().unwrap().len(), 1);

    release_task.await.unwrap();
    drop(p2);
    handle.abort();
}

#[tokio::test]
async fn test_eight_concurrent_authenticated_uploads_all_succeed() {
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    engine.pause_global(None).await;
    let client = reqwest::Client::new();

    let mut tasks = Vec::new();
    for idx in 0..8 {
        let client = client.clone();
        let url = format!("{base}?mode=addfile&apikey=test-api-key");
        tasks.push(tokio::spawn(async move {
            let form = multipart::Form::new().part(
                "name",
                multipart::Part::bytes(sample_nzb().into_bytes())
                    .file_name(format!("concurrent_{idx}.nzb")),
            );
            let resp = client.post(url).multipart(form).send().await.unwrap();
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
        let id = body["nzo_ids"][0].as_str().unwrap().to_string();
        nzo_ids.insert(id);
    }
    assert_eq!(nzo_ids.len(), 8);

    let q: Value = client
        .get(format!("{base}?mode=queue&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q["queue"]["noofslots_total"], 8);

    handle.abort();
}

#[tokio::test]
async fn test_stalled_upload_returns_408_without_blocking_concurrent_uploads() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let (_tmp, state, base, handle) = setup_test_api_with_custom_state(|s| {
        s.upload_chunk_idle_timeout = std::time::Duration::from_millis(200);
        s.upload_total_timeout = std::time::Duration::from_secs(5);
    })
    .await;
    state.engine.pause_global(None).await;
    let host_port = base
        .strip_prefix("http://")
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .to_string();

    // Launch 3 stalled authenticated uploads (more than MAX_CONCURRENT_UPLOADS = 2).
    // They must NOT hold parse permits while streaming and must time out with HTTP 408.
    let mut stalled_tasks = Vec::new();
    for idx in 0..3 {
        let hp = host_port.clone();
        stalled_tasks.push(tokio::spawn(async move {
            let mut stream = TcpStream::connect(&hp).await.unwrap();
            let partial_req = format!(
                "POST /api?mode=addfile&apikey=test-api-key HTTP/1.1\r\n\
                 Host: {hp}\r\n\
                 Content-Type: multipart/form-data; boundary=boundary123\r\n\
                 Content-Length: 1048576\r\n\
                 Connection: close\r\n\r\n\
                 --boundary123\r\n\
                 Content-Disposition: form-data; name=\"name\"; filename=\"stalled_{idx}.nzb\"\r\n\
                 Content-Type: application/octet-stream\r\n\r\n\
                 <nzb>"
            );
            stream.write_all(partial_req.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();

            let mut raw_resp = Vec::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(3),
                stream.read_to_end(&mut raw_resp),
            )
            .await
            .expect("stalled upload must time out promptly with 408")
            .unwrap();
            String::from_utf8_lossy(&raw_resp).into_owned()
        }));
    }

    // Give stalled streams a brief moment to enter field.chunk().await.
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    // While all 3 stalled uploads are in flight, a normal authenticated upload must succeed
    // immediately with HTTP 200 without being blocked by the stalled streams.
    let client = reqwest::Client::new();
    let form = multipart::Form::new().part(
        "name",
        multipart::Part::bytes(sample_nzb().into_bytes()).file_name("fast_upload.nzb"),
    );
    let fast_resp = tokio::time::timeout(
        std::time::Duration::from_millis(150),
        client
            .post(format!("{base}?mode=addfile&apikey=test-api-key"))
            .multipart(form)
            .send(),
    )
    .await
    .expect("normal upload must not be blocked by stalled uploads")
    .unwrap();
    assert_eq!(fast_resp.status(), reqwest::StatusCode::OK);
    let fast_body: Value = fast_resp.json().await.unwrap();
    assert_eq!(fast_body["status"], true);

    // Verify all 3 stalled uploads receive HTTP 408 Request Timeout.
    for task in stalled_tasks {
        let resp_text = task.await.unwrap();
        assert!(
            resp_text.starts_with("HTTP/1.1 408"),
            "expected HTTP 408, got: {resp_text}"
        );
        let (_, json_body) = resp_text.split_once("\r\n\r\n").unwrap();
        let parsed: Value = serde_json::from_str(json_body).unwrap();
        assert_eq!(parsed["status"], false);
        assert_eq!(parsed["error"], "Upload timed out");
    }

    // Also verify a stalled application/x-www-form-urlencoded POST returns HTTP 408.
    let mut form_stream = TcpStream::connect(&host_port).await.unwrap();
    let stalled_form = format!(
        "POST /api?apikey=test-api-key HTTP/1.1\r\n\
         Host: {host_port}\r\n\
         Content-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: 1024\r\n\
         Connection: close\r\n\r\n\
         mode=que"
    );
    form_stream
        .write_all(stalled_form.as_bytes())
        .await
        .unwrap();
    form_stream.flush().await.unwrap();
    let mut form_raw = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        form_stream.read_to_end(&mut form_raw),
    )
    .await
    .expect("stalled urlencoded POST must time out with 408")
    .unwrap();
    let form_resp = String::from_utf8_lossy(&form_raw);
    assert!(
        form_resp.starts_with("HTTP/1.1 408"),
        "expected HTTP 408 for stalled urlencoded body, got: {form_resp}"
    );

    handle.abort();
}

#[tokio::test]
async fn test_form_params_override_query_except_apikey() {
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    engine.pause_global(None).await;
    let client = reqwest::Client::new();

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
    let resp = client
        .post(format!(
            "{base}?mode=addfile&apikey=test-api-key&cat=movies&nzbname=FromQueryName"
        ))
        .multipart(form)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], true);
    let nzo_id = body["nzo_ids"][0].as_str().unwrap();

    let job = engine.get_job(nzo_id).unwrap().unwrap();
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
    let resp2 = client
        .post(format!("{base}?cat=ignored_query_cat"))
        .multipart(form2)
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), reqwest::StatusCode::OK);
    let body2: Value = resp2.json().await.unwrap();
    assert_eq!(body2["status"], true);
    let nzo_id2 = body2["nzo_ids"][0].as_str().unwrap();
    let job2 = engine.get_job(nzo_id2).unwrap().unwrap();
    assert_eq!(job2.category, "music");

    handle.abort();
}

#[test]
fn test_spill_temp_file_uses_admin_upload_tmp_and_cleans_up_on_drop() {
    let tmp = TempDir::new().unwrap();
    let upload_tmp_dir = tmp.path().join("admin").join("upload_tmp");
    assert!(!upload_tmp_dir.exists());

    let mut upload = super::StreamedUpload::new();
    // Stay under 2 MiB threshold -> remains in memory and does not create upload_tmp.
    let half_meg = vec![b'A'; 512 * 1024];
    for _ in 0..4 {
        upload
            .append(&half_meg, crate::MAX_UPLOAD_FILE_BYTES, &upload_tmp_dir)
            .unwrap();
    }
    assert!(matches!(upload, super::StreamedUpload::Mem(_)));
    assert!(!upload_tmp_dir.exists());

    // Cross the 2 MiB spill threshold -> creates temp file inside admin_dir/upload_tmp.
    upload
        .append(&[b'B'; 1024], crate::MAX_UPLOAD_FILE_BYTES, &upload_tmp_dir)
        .unwrap();
    assert!(upload_tmp_dir.exists());
    let spilled_path = match &upload {
        super::StreamedUpload::File { file, len, .. } => {
            assert_eq!(*len, 2 * 1024 * 1024 + 1024);
            let p = file.path().to_path_buf();
            assert_eq!(p.parent(), Some(upload_tmp_dir.as_path()));
            assert!(p.exists());
            p
        }
        super::StreamedUpload::Mem(_) => panic!("expected upload to spill to disk past 2 MiB"),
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let (_tmp, state, base, handle) = setup_test_api_with_custom_state(|s| {
        s.nzb_upload_stream_semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(2));
        s.upload_chunk_idle_timeout = std::time::Duration::from_millis(500);
        s.upload_min_rate_window = std::time::Duration::from_millis(400);
        s.upload_min_rate_bytes = 64 * 1024;
        s.upload_total_timeout = std::time::Duration::from_secs(5);
    })
    .await;
    state.engine.pause_global(None).await;
    let host_port = base
        .strip_prefix("http://")
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .to_string();

    // Saturate the dedicated NZB-key stream pool (2 permits) with 4 slow NZB-key uploads.
    let mut nzb_tasks = Vec::new();
    for idx in 0..4 {
        let hp = host_port.clone();
        nzb_tasks.push(tokio::spawn(async move {
            let mut stream = TcpStream::connect(&hp).await.unwrap();
            let req = format!(
                "POST /api?mode=addfile&apikey=test-nzb-key HTTP/1.1\r\n\
                 Host: {hp}\r\n\
                 Content-Type: multipart/form-data; boundary=dripbound\r\n\
                 Content-Length: 1048576\r\n\
                 Connection: close\r\n\r\n\
                 --dripbound\r\n\
                 Content-Disposition: form-data; name=\"name\"; filename=\"drip_{idx}.nzb\"\r\n\
                 Content-Type: application/octet-stream\r\n\r\n\
                 <nzb>"
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
            let mut raw = Vec::new();
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                stream.read_to_end(&mut raw),
            )
            .await;
            String::from_utf8_lossy(&raw).into_owned()
        }));
    }

    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    assert_eq!(
        state.nzb_upload_stream_semaphore.available_permits(),
        0,
        "NZB-key stream pool should be fully saturated by the 4 slow NZB-key uploads"
    );
    assert_eq!(
        state.upload_stream_semaphore.available_permits(),
        super::MAX_CONCURRENT_UPLOAD_STREAMS,
        "full API key stream pool must remain completely untouched by NZB-key uploads"
    );

    // A full API key upload must succeed immediately using its own isolated stream pool.
    let client = reqwest::Client::new();
    let form = multipart::Form::new().part(
        "name",
        multipart::Part::bytes(sample_nzb().into_bytes()).file_name("full_key.nzb"),
    );
    let resp = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        client
            .post(format!("{base}?mode=addfile&apikey=test-api-key"))
            .multipart(form)
            .send(),
    )
    .await
    .expect("full API key upload must not wait on NZB-key stream pool")
    .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], true);

    for task in nzb_tasks {
        let _ = task.await;
    }
    handle.abort();
}

#[tokio::test]
async fn test_slow_drip_upload_below_min_rate_returns_408() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let (_tmp, state, base, handle) = setup_test_api_with_custom_state(|s| {
        // Chunk idle timeout is longer than the rate window so ONLY the minimum rate check
        // can terminate a client dripping small chunks every 80ms.
        s.upload_chunk_idle_timeout = std::time::Duration::from_secs(2);
        s.upload_min_rate_window = std::time::Duration::from_millis(300);
        s.upload_min_rate_bytes = 64 * 1024;
        s.upload_total_timeout = std::time::Duration::from_secs(10);
    })
    .await;
    state.engine.pause_global(None).await;
    let host_port = base
        .strip_prefix("http://")
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .to_string();

    let mut stream = TcpStream::connect(&host_port).await.unwrap();
    let req = format!(
        "POST /api?mode=addfile&apikey=test-nzb-key HTTP/1.1\r\n\
         Host: {host_port}\r\n\
         Content-Type: multipart/form-data; boundary=slowdrip\r\n\
         Content-Length: 1048576\r\n\
         Connection: close\r\n\r\n\
         --slowdrip\r\n\
         Content-Disposition: form-data; name=\"name\"; filename=\"drip.nzb\"\r\n\
         Content-Type: application/octet-stream\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let (mut reader, mut writer) = stream.into_split();
    let dripper = tokio::spawn(async move {
        let chunk = vec![b'A'; 512];
        for _ in 0..20 {
            if writer.write_all(&chunk).await.is_err() {
                break;
            }
            let _ = writer.flush().await;
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        }
    });

    let mut raw_resp = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        reader.read_to_end(&mut raw_resp),
    )
    .await
    .expect("slow-drip upload below min rate must time out promptly")
    .unwrap();
    dripper.abort();

    let resp_text = String::from_utf8_lossy(&raw_resp);
    assert!(
        resp_text.starts_with("HTTP/1.1 408"),
        "expected HTTP 408 for slow-drip upload, got: {resp_text}"
    );
    let (_, json_body) = resp_text.split_once("\r\n\r\n").unwrap();
    let parsed: Value = serde_json::from_str(json_body).unwrap();
    assert_eq!(parsed["status"], false);
    assert_eq!(parsed["error"], "Upload timed out");

    handle.abort();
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
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    let client = reqwest::Client::new();

    // Default is false
    assert!(!engine.config_snapshot().keep_broken_archives);
    let initial: Value = client
        .get(format!(
            "{base}?mode=get_config&section=misc&keyword=keep_broken_archives&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(initial["config"]["misc"]["keep_broken_archives"], false);

    // Enable via set_config
    let set_on: Value = client
        .get(format!(
            "{base}?mode=set_config&section=misc&keyword=keep_broken_archives&value=1&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(set_on["status"], true);
    assert_eq!(set_on["config"]["misc"]["keep_broken_archives"], true);
    assert!(engine.config_snapshot().keep_broken_archives);

    let after_on: Value = client
        .get(format!(
            "{base}?mode=get_config&section=misc&keyword=keep_broken_archives&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(after_on["config"]["misc"]["keep_broken_archives"], true);

    // Disable via set_config
    let set_off: Value = client
        .get(format!(
            "{base}?mode=set_config&section=misc&keyword=keep_broken_archives&value=false&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(set_off["status"], true);
    assert_eq!(set_off["config"]["misc"]["keep_broken_archives"], false);
    assert!(!engine.config_snapshot().keep_broken_archives);

    let full_misc: Value = client
        .get(format!(
            "{base}?mode=get_config&section=misc&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(full_misc["config"]["misc"]["keep_broken_archives"], false);

    handle.abort();
}

#[tokio::test]
async fn test_session_csrf_and_method_enforcement() {
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    engine.update_config(|c| {
        c.web_username = "admin".into();
        c.web_password = "pw-secret-1".into();
    });
    let client = reqwest::Client::new();
    let host_port = base
        .strip_prefix("http://")
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .to_string();

    // Login via GET must be rejected (405).
    let get_login = client
        .get(format!(
            "{base}?mode=login&username=admin&password=pw-secret-1"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(get_login.status(), reqwest::StatusCode::METHOD_NOT_ALLOWED);

    // Login via POST succeeds, sets SameSite=Strict, returns csrf_token and non-raw session_id.
    let login_resp = client
        .post(format!("{base}?mode=login"))
        .form(&[("username", "admin"), ("password", "pw-secret-1")])
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), reqwest::StatusCode::OK);
    let set_cookie = login_resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.contains("HttpOnly"), "cookie={set_cookie}");
    assert!(
        set_cookie.contains("SameSite=Strict"),
        "cookie={set_cookie}"
    );
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
    let login_json: Value = login_resp.json().await.unwrap();
    let csrf = login_json["csrf_token"].as_str().unwrap().to_string();
    assert!(!csrf.is_empty());
    assert!(login_json["session_id"]
        .as_str()
        .unwrap()
        .starts_with("sid_"));

    // Cookie-authenticated GET mutation must be rejected with 405.
    let get_mut = client
        .get(format!("{base}?mode=pause_pp"))
        .header(reqwest::header::COOKIE, &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(get_mut.status(), reqwest::StatusCode::METHOD_NOT_ALLOWED);
    assert!(!engine.diagnostics().pp_paused);

    // Cookie-authenticated POST without X-CSRF-Token must be rejected with 403.
    let no_csrf = client
        .post(format!("{base}?mode=pause_pp"))
        .header(reqwest::header::COOKIE, &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), reqwest::StatusCode::FORBIDDEN);
    assert!(!engine.diagnostics().pp_paused);

    // Cross-site or same-site (cross-port) Sec-Fetch-Site must be rejected even with CSRF token.
    for sfs in ["cross-site", "same-site"] {
        let bad_sfs = client
            .post(format!("{base}?mode=pause_pp"))
            .header(reqwest::header::COOKIE, &cookie_pair)
            .header("x-csrf-token", &csrf)
            .header("sec-fetch-site", sfs)
            .send()
            .await
            .unwrap();
        assert_eq!(bad_sfs.status(), reqwest::StatusCode::FORBIDDEN);
    }

    // Mismatched Origin (different port on 127.0.0.1) must be rejected with 403.
    let bad_origin = client
        .post(format!("{base}?mode=pause_pp"))
        .header(reqwest::header::COOKIE, &cookie_pair)
        .header("x-csrf-token", &csrf)
        .header(reqwest::header::ORIGIN, "http://127.0.0.1:65432")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), reqwest::StatusCode::FORBIDDEN);

    // Valid same-origin POST with matching X-CSRF-Token succeeds.
    let ok_post = client
        .post(format!("{base}?mode=pause_pp"))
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
    let get_queue = client
        .get(format!("{base}?mode=queue"))
        .header(reqwest::header::COOKIE, &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(get_queue.status(), reqwest::StatusCode::OK);

    handle.abort();
}

#[tokio::test]
async fn test_session_lifecycle_rate_limit_and_config_lock_revoke() {
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    engine.update_config(|c| {
        c.web_username = "admin".into();
        c.web_password = "pw1".into();
        c.xff_trusted_hosts = vec!["127.0.0.1".into()];
    });
    let client = reqwest::Client::new();

    // Login via trusted HTTPS proxy sets Secure cookie flag.
    let login_resp = client
        .post(format!("{base}?mode=login"))
        .header("x-forwarded-proto", "https")
        .form(&[("username", "admin"), ("password", "pw1")])
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), reqwest::StatusCode::OK);
    let set_cookie = login_resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.contains("; Secure"), "cookie={set_cookie}");
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
    let raw_sid = cookie_pair.strip_prefix("nzbrush_session=").unwrap();

    // mode=sessions must NEVER expose raw cookie session id.
    let sess_list: Value = client
        .get(format!("{base}?mode=sessions&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let list_txt = serde_json::to_string(&sess_list).unwrap();
    assert!(
        !list_txt.contains(raw_sid),
        "raw session id leaked: {list_txt}"
    );
    let revoke_id = sess_list["sessions"][0]["id"].as_str().unwrap().to_string();

    // Changing web_password invalidates existing session cookies.
    let chg = client
        .post(format!("{base}?mode=set_config&apikey=test-api-key"))
        .form(&[
            ("section", "misc"),
            ("keyword", "web_password"),
            ("value", "pw2"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(chg.status(), reqwest::StatusCode::OK);
    let after_pw = client
        .get(format!("{base}?mode=queue"))
        .header(reqwest::header::COOKIE, &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(after_pw.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Log in with new password, lock config, and verify revoke_session STILL works under config_lock.
    let login2 = client
        .post(format!("{base}?mode=login"))
        .form(&[("username", "admin"), ("password", "pw2")])
        .send()
        .await
        .unwrap();
    assert_eq!(login2.status(), reqwest::StatusCode::OK);
    let sess2: Value = login2.json().await.unwrap();
    let rev2 = sess2["session_id"].as_str().unwrap().to_string();
    assert_ne!(rev2, revoke_id);

    engine.update_config(|c| c.config_lock = true);
    let rev_resp = client
        .post(format!("{base}?mode=revoke_session&apikey=test-api-key"))
        .form(&[("id", rev2.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), reqwest::StatusCode::OK);
    let rev_json: Value = rev_resp.json().await.unwrap();
    assert_eq!(rev_json["status"], true);
    engine.update_config(|c| c.config_lock = false);

    // 5 consecutive failed logins trigger HTTP 429 Too Many Requests.
    for _ in 0..5 {
        let r = client
            .post(format!("{base}?mode=login"))
            .form(&[("username", "admin"), ("password", "wrong")])
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNAUTHORIZED);
    }
    let limited = client
        .post(format!("{base}?mode=login"))
        .form(&[("username", "admin"), ("password", "pw2")])
        .send()
        .await
        .unwrap();
    assert_eq!(limited.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

    handle.abort();
}

#[tokio::test]
async fn test_server_and_indexer_test_never_exfiltrates_stored_credentials() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    engine.update_config(|c| {
        c.servers.push(nzbrush_core::config::ServerConfig {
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
        c.indexers.push(nzbrush_core::config::IndexerConfig {
            name: "idxA".into(),
            url: "http://127.0.0.1:1/original".into(),
            api_key: "IDX-SECRET-999".into(),
            enabled: true,
            categories: vec![],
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
                tokio::time::timeout(std::time::Duration::from_millis(600), sock.read(&mut buf))
                    .await
            {
                captured_bg
                    .lock()
                    .push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        }
    });

    let client = reqwest::Client::new();
    // Calling test_server with modified host/port/ssl must NOT forward stored credentials.
    let r = client
        .get(format!(
            "{base}?mode=test_server&name=srvA&host=127.0.0.1&port={trap_port}&ssl=0&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::OK);
    let _ = trap_handle.await;
    let seen = captured.lock().clone();
    assert!(
        !seen.contains("stored-secret-xyz") && !seen.contains("AUTHINFO"),
        "stored credentials leaked to trap server: {seen}"
    );

    // Masked password with changed host/port must return HTTP 400.
    let masked_r = client
        .post(format!("{base}?mode=test_server&apikey=test-api-key"))
        .form(&[
            ("name", "srvA"),
            ("host", "127.0.0.1"),
            ("port", &trap_port.to_string()),
            ("ssl", "0"),
            ("password", nzbrush_core::config::SECRET_MASK),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(masked_r.status(), reqwest::StatusCode::BAD_REQUEST);

    // test_indexer with changed URL and masked api_key must return HTTP 400.
    let masked_idx = client
        .post(format!("{base}?mode=test_indexer&apikey=test-api-key"))
        .form(&[
            ("name", "idxA"),
            ("url", &format!("http://127.0.0.1:{trap_port}/steal")),
            ("api_key", nzbrush_core::config::SECRET_MASK),
        ])
        .send()
        .await
        .unwrap();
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
        let locked = client
            .get(format!("{base}?mode={mode}&apikey=test-api-key"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            locked.status(),
            reqwest::StatusCode::FORBIDDEN,
            "mode={mode} should be blocked by config_lock"
        );
    }

    // External FullWebNoConfig must also block these modes.
    engine.update_config(|c| {
        c.config_lock = false;
        c.inet_exposure = nzbrush_core::config::InetExposure::FullWebNoConfig;
        c.xff_trusted_hosts = vec!["127.0.0.1".into()];
    });
    for mode in [
        "test_server",
        "backup_config",
        "browse_dir",
        "revoke_session",
    ] {
        let ext = client
            .get(format!("{base}?mode={mode}&apikey=test-api-key"))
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

    handle.abort();
}

#[tokio::test]
async fn test_backup_restore_and_browse_dir_path_boundaries() {
    let (tmp, engine, base, handle) = setup_test_api(false).await;
    let outside = tempfile::tempdir().unwrap();
    let client = reqwest::Client::new();

    // backup_config outside admin_dir must return 403.
    let outside_toml = outside.path().join("escaped.toml");
    let r_bad_cfg = client
        .post(format!("{base}?mode=backup_config&apikey=test-api-key"))
        .form(&[("value", outside_toml.to_string_lossy().as_ref())])
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_cfg.status(), reqwest::StatusCode::FORBIDDEN);
    assert!(!outside_toml.exists());

    // backup_config inside admin_dir succeeds and writes 0600 on Unix.
    let admin_dir = engine.config_snapshot().admin_dir;
    let inside_toml = admin_dir.join("safe_cfg.toml");
    let r_ok_cfg = client
        .post(format!("{base}?mode=backup_config&apikey=test-api-key"))
        .form(&[("value", inside_toml.to_string_lossy().as_ref())])
        .send()
        .await
        .unwrap();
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
    let r_bad_db = client
        .post(format!("{base}?mode=backup&apikey=test-api-key"))
        .form(&[("value", outside_db.to_string_lossy().as_ref())])
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_db.status(), reqwest::StatusCode::FORBIDDEN);
    assert!(!outside_db.exists());

    // browse_dir on /etc (or outside temp dir) must return 403.
    let r_bad_browse = client
        .get(format!(
            "{base}?mode=browse_dir&path={}&apikey=test-api-key",
            outside.path().to_string_lossy()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_browse.status(), reqwest::StatusCode::FORBIDDEN);

    // browse_dir inside complete_dir succeeds.
    let comp = engine.config_snapshot().complete_dir;
    let _ = std::fs::create_dir_all(&comp);
    let r_ok_browse = client
        .get(format!("{base}?mode=browse_dir&apikey=test-api-key"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok_browse.status(), reqwest::StatusCode::OK);
    let _ = tmp;
    handle.abort();
}

#[tokio::test]
async fn test_history_del_files_protects_shared_omit_subdir_dir() {
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    let comp = engine.config_snapshot().complete_dir;
    let shared_tv = comp.join("tvdir");
    std::fs::create_dir_all(&shared_tv).unwrap();
    std::fs::write(shared_tv.join("ep1.mkv"), b"video1").unwrap();
    std::fs::write(shared_tv.join("ep2.mkv"), b"video2").unwrap();

    engine.update_config(|c| {
        c.categories.push(nzbrush_core::config::CategoryConfig {
            name: "tv".into(),
            dir: "tvdir*".into(),
            ..Default::default()
        });
    });

    let now = jiff::Timestamp::now().as_second();
    for (id, name) in [("h_tv_1", "Show.S01E01"), ("h_tv_2", "Show.S01E02")] {
        engine
            .upsert_history_record(&HistoryRecord {
                nzo_id: id.into(),
                name: name.into(),
                nzb_name: format!("{name}.nzb"),
                category: "tv".into(),
                pp: "D".into(),
                script: String::new(),
                status: "Completed".into(),
                fail_message: String::new(),
                bytes: 6,
                storage: shared_tv.to_string_lossy().into_owned(),
                path: shared_tv.to_string_lossy().into_owned(),
                completed: now,
                download_time: 1,
                postproc_time: 1,
                archived: false,
                stage_log: vec![],
                retry_count: 0,
                password: None,
                failure_url: None,
                content_hash: String::new(),
                perf_telemetry: None,
            })
            .unwrap();
    }

    // Remove the category so tvdir is no longer listed in current categories.
    engine.update_config(|c| c.categories.retain(|cat| cat.name != "tv"));

    let client = reqwest::Client::new();
    let resp: Value = client
        .post(format!(
            "{base}?mode=history&name=delete&value=h_tv_1&del_files=1&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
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

    handle.abort();
}

#[tokio::test]
async fn test_timed_pause_strict_validation_and_cancel_reason() {
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    let client = reqwest::Client::new();

    for bad in ["abc", "-5", "0", "1d", "999999999999999999999"] {
        let r = client
            .post(format!("{base}?mode=pause&apikey=test-api-key"))
            .form(&[("value", bad)])
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::BAD_REQUEST, "bad={bad}");
        assert!(
            !engine.diagnostics().global_paused,
            "bad={bad} must not pause"
        );
    }

    // 3s timed pause formats accurately as "Timed pause (3s)".
    let r_ok = client
        .post(format!("{base}?mode=pause&apikey=test-api-key"))
        .form(&[("value", "3s")])
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), reqwest::StatusCode::OK);
    assert_eq!(
        engine.diagnostics().last_pause_reason.as_deref(),
        Some("Timed pause (3s)")
    );

    // cancel_timed_pause clears stale timed-pause reason.
    let r_cancel = client
        .post(format!(
            "{base}?mode=queue&name=cancel_timed_pause&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r_cancel.status(), reqwest::StatusCode::OK);
    let reason = engine.diagnostics().last_pause_reason.unwrap_or_default();
    assert!(
        !reason.starts_with("Timed pause"),
        "stale timed pause reason remained: {reason}"
    );

    handle.abort();
}

#[tokio::test]
async fn test_url_base_trailing_slashes_and_ui_security_headers() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path());
    cfg.api_key = "test-api-key".into();
    cfg.url_base = "/nzb".into();
    let engine = NzbEngine::new(cfg).unwrap();
    let (addr, handle) = crate::spawn_http_server(engine, "127.0.0.1:0")
        .await
        .unwrap();
    let client = reqwest::Client::new();

    for path in [
        "/nzb",
        "/nzb/",
        "/nzb/queue",
        "/nzb/queue/",
        "/nzb/history/",
        "/nzb/config",
        "/nzb/config/",
        "/nzb/config/server",
        "/nzb/config/server/",
    ] {
        let r = client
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
    }

    handle.abort();
}

#[tokio::test]
async fn test_error_redaction_masked_url_rehydration_and_validation() {
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    // Bind and drop a listener to guarantee an unreachable local port for instant connection refused.
    let dead_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    engine.update_config(|c| {
        c.proxy.socks5_url = Some(format!("socks5://pu:PROXYSECRET@127.0.0.1:{dead_port}"));
        c.indexers.push(nzbrush_core::config::IndexerConfig {
            name: "fast".into(),
            url: format!("http://127.0.0.1:{dead_port}/fast/api"),
            api_key: "IDXSECRET999".into(),
            enabled: true,
            categories: vec![],
        });
        c.rss_feeds.push(nzbrush_core::config::RssFeedConfig {
            name: "feed1".into(),
            uri: format!("http://127.0.0.1:{dead_port}/rss?apikey=RSSSECRET999"),
            uris: vec![],
            enabled: true,
            category: None,
            pp: None,
            script: None,
            priority: None,
            filters: vec![],
            is_cart: false,
            allow_duplicates: false,
        });
        c.notifications
            .push(nzbrush_core::config::NotificationChannel {
                name: "hook1".into(),
                enabled: true,
                kind: nzbrush_core::config::NotificationChannelKind::Webhook {
                    url: format!("http://127.0.0.1:{dead_port}/hook?token=HOOKSECRET123"),
                    headers: std::collections::HashMap::new(),
                },
                events: vec![],
                categories: vec![],
            });
    });

    let client = reqwest::Client::new();

    // None of test_indexer, rss_preview, rss_now, test_notification, notification_records may leak secrets.
    let idx_err = client
        .post(format!(
            "{base}?mode=test_indexer&name=fast&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !idx_err.contains("IDXSECRET999"),
        "test_indexer leaked: {idx_err}"
    );

    let rss_prev = client
        .post(format!(
            "{base}?mode=rss_preview&name=feed1&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !rss_prev.contains("RSSSECRET999"),
        "rss_preview leaked: {rss_prev}"
    );

    let rss_now = client
        .post(format!("{base}?mode=rss_now&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !rss_now.contains("RSSSECRET999"),
        "rss_now leaked: {rss_now}"
    );

    let notif_test = client
        .post(format!(
            "{base}?mode=test_notification&name=hook1&use_saved=1&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !notif_test.contains("HOOKSECRET123"),
        "test_notification leaked: {notif_test}"
    );

    let notif_recs = client
        .get(format!(
            "{base}?mode=notification_records&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !notif_recs.contains("HOOKSECRET123"),
        "notification_records leaked: {notif_recs}"
    );

    // Masked URL edits preserve secrets AND apply non-secret edits!
    let mask = nzbrush_core::config::SECRET_MASK;
    let px_upd = client
        .post(format!("{base}?mode=set_proxy&apikey=test-api-key"))
        .form(&[("socks5_url", format!("socks5://pu:{mask}@127.0.0.1:18800"))])
        .send()
        .await
        .unwrap();
    assert_eq!(px_upd.status(), reqwest::StatusCode::OK);
    assert_eq!(
        engine.config_snapshot().proxy.socks5_url.as_deref(),
        Some("socks5://pu:PROXYSECRET@127.0.0.1:18800")
    );

    let wh_upd = client
        .post(format!("{base}?mode=set_notification&apikey=test-api-key"))
        .form(&[
            ("name", "hook1"),
            ("kind", "webhook"),
            ("url", &format!("http://127.0.0.1:18799/hook?token={mask}")),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(wh_upd.status(), reqwest::StatusCode::OK);
    let stored_wh = match &engine.config_snapshot().notifications[0].kind {
        nzbrush_core::config::NotificationChannelKind::Webhook { url, .. } => url.clone(),
        _ => String::new(),
    };
    assert_eq!(stored_wh, "http://127.0.0.1:18799/hook?token=HOOKSECRET123");

    let rss_upd = client
        .post(format!("{base}?mode=set_rss&apikey=test-api-key"))
        .form(&[
            ("name", "feed1"),
            (
                "uris",
                &format!(
                    "http://127.0.0.1:{dead_port}/rss?apikey={mask}\nhttp://127.0.0.1:18735/second"
                ),
            ),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(rss_upd.status(), reqwest::StatusCode::OK);
    let stored_rss = engine.config_snapshot().rss_feeds[0].effective_uris();
    assert_eq!(
        stored_rss,
        vec![
            format!("http://127.0.0.1:{dead_port}/rss?apikey=RSSSECRET999"),
            "http://127.0.0.1:18735/second".to_string()
        ]
    );

    // Unknown RSS filter action and unknown notification event return 400.
    let bad_rss_filter = client
        .post(format!("{base}?mode=set_rss&apikey=test-api-key"))
        .form(&[
            ("name", "feed1"),
            (
                "filters_json",
                r#"[{"action":"require","pattern":"1080p"}]"#,
            ),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_rss_filter.status(), reqwest::StatusCode::BAD_REQUEST);

    let bad_notif_evt = client
        .post(format!("{base}?mode=set_notification&apikey=test-api-key"))
        .form(&[
            ("name", "hook1"),
            ("kind", "webhook"),
            ("events", "complete,not_a_real_event"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_notif_evt.status(), reqwest::StatusCode::BAD_REQUEST);

    handle.abort();
}

#[tokio::test]
async fn test_search_download_token_scope_and_single_use() {
    let (_tmp, state, base, handle) = setup_test_api_with_custom_state(|_| {}).await;
    let now = jiff::Timestamp::now().as_second();
    state.search_tokens.lock().insert(
        "st_tok_1".into(),
        ("http://127.0.0.1:1/file.nzb?apikey=SECRET".into(), now),
    );
    state.search_tokens.lock().insert(
        "st_tok_expired".into(),
        (
            "http://127.0.0.1:1/old.nzb".into(),
            now.saturating_sub(7200),
        ),
    );

    let client = reqwest::Client::new();
    // NZB-only key cannot redeem download_token (403).
    let nzb_try = client
        .post(format!("{base}?mode=addurl&apikey=test-nzb-key"))
        .form(&[("download_token", "st_tok_1")])
        .send()
        .await
        .unwrap();
    assert_eq!(nzb_try.status(), reqwest::StatusCode::FORBIDDEN);

    // Expired token rejected with 400.
    let exp_try = client
        .post(format!("{base}?mode=addurl&apikey=test-api-key"))
        .form(&[("download_token", "st_tok_expired")])
        .send()
        .await
        .unwrap();
    assert_eq!(exp_try.status(), reqwest::StatusCode::BAD_REQUEST);

    // First redemption with full ApiKey succeeds and consumes token.
    let ok_try = client
        .post(format!("{base}?mode=addurl&apikey=test-api-key"))
        .form(&[("download_token", "st_tok_1")])
        .send()
        .await
        .unwrap();
    assert_eq!(ok_try.status(), reqwest::StatusCode::OK);

    // Second redemption of same token rejected with 400 (single-use).
    let replay = client
        .post(format!("{base}?mode=addurl&apikey=test-api-key"))
        .form(&[("download_token", "st_tok_1")])
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), reqwest::StatusCode::BAD_REQUEST);

    handle.abort();
}

#[tokio::test]
async fn test_backup_protects_live_db_and_existing_external_files_with_0600() {
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    let cfg = engine.config_snapshot();
    let live_db = engine.state_db_path().to_path_buf();
    let live_db_size_before = std::fs::metadata(&live_db).unwrap().len();
    assert!(live_db_size_before > 0);

    let client = reqwest::Client::new();

    // Pointing mode=backup at the live SQLite database must fail with 400 and keep DB intact.
    let r_self = client
        .post(format!("{base}?mode=backup&apikey=test-api-key"))
        .form(&[("value", live_db.to_string_lossy().as_ref())])
        .send()
        .await
        .unwrap();
    assert_eq!(r_self.status(), reqwest::StatusCode::BAD_REQUEST);
    assert_eq!(
        std::fs::metadata(&live_db).unwrap().len(),
        live_db_size_before
    );

    // Pointing mode=backup_config at the live SQLite database must also fail with 400.
    let r_cfg_on_db = client
        .post(format!("{base}?mode=backup_config&apikey=test-api-key"))
        .form(&[("value", live_db.to_string_lossy().as_ref())])
        .send()
        .await
        .unwrap();
    assert_eq!(r_cfg_on_db.status(), reqwest::StatusCode::BAD_REQUEST);

    // Preexisting file inside allowed_root_dirs (outside admin_dir) must not be overwritten.
    let keep_file = cfg.complete_dir.join("keep.txt");
    std::fs::create_dir_all(&cfg.complete_dir).unwrap();
    std::fs::write(&keep_file, b"important-user-data").unwrap();
    engine.update_config(|c| c.allowed_root_dirs.push(cfg.complete_dir.clone()));

    let r_overwrite = client
        .post(format!("{base}?mode=backup&apikey=test-api-key"))
        .form(&[("value", keep_file.to_string_lossy().as_ref())])
        .send()
        .await
        .unwrap();
    assert_eq!(r_overwrite.status(), reqwest::StatusCode::BAD_REQUEST);
    assert_eq!(std::fs::read(&keep_file).unwrap(), b"important-user-data");

    // Fresh backup inside admin_dir succeeds and is created with 0600 permissions.
    let good_db = cfg.admin_dir.join("clean_snapshot.db");
    let r_ok = client
        .post(format!("{base}?mode=backup&apikey=test-api-key"))
        .form(&[("value", good_db.to_string_lossy().as_ref())])
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), reqwest::StatusCode::OK);
    assert!(std::fs::metadata(&good_db).unwrap().len() > 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&good_db).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    handle.abort();
}

#[tokio::test]
async fn test_session_csrf_trusted_reverse_proxy_forwarded_host_and_trailing_api_slash() {
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    engine.update_config(|c| {
        c.web_username = "admin".into();
        c.web_password = "pw-proxy".into();
    });
    let client = reqwest::Client::new();

    // Trailing slash on /api/ succeeds.
    let slash_api = client
        .get(format!("{base}/?mode=version"))
        .send()
        .await
        .unwrap();
    assert_eq!(slash_api.status(), reqwest::StatusCode::OK);

    // Log in via session cookie.
    let login = client
        .post(format!("{base}?mode=login"))
        .form(&[("username", "admin"), ("password", "pw-proxy")])
        .send()
        .await
        .unwrap();
    let cookie_pair = login
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let csrf = login.json::<Value>().await.unwrap()["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Without xff_trusted_hosts, X-Forwarded-Host must NOT be trusted for Origin validation.
    let untrusted = client
        .post(format!("{base}?mode=pause_pp"))
        .header(reqwest::header::COOKIE, &cookie_pair)
        .header("x-csrf-token", &csrf)
        .header("sec-fetch-site", "same-origin")
        .header(reqwest::header::ORIGIN, "https://nas.example.test")
        .header("x-forwarded-host", "nas.example.test")
        .send()
        .await
        .unwrap();
    assert_eq!(untrusted.status(), reqwest::StatusCode::FORBIDDEN);

    // Once 127.0.0.1 is a trusted proxy, X-Forwarded-Host and Forwarded host= match Origin.
    engine.update_config(|c| c.xff_trusted_hosts = vec!["127.0.0.1".into()]);
    let trusted_xfh = client
        .post(format!("{base}?mode=pause_pp"))
        .header(reqwest::header::COOKIE, &cookie_pair)
        .header("x-csrf-token", &csrf)
        .header("sec-fetch-site", "same-origin")
        .header(reqwest::header::ORIGIN, "https://nas.example.test")
        .header("x-forwarded-host", "nas.example.test")
        .send()
        .await
        .unwrap();
    assert_eq!(trusted_xfh.status(), reqwest::StatusCode::OK);

    let trusted_fwd = client
        .post(format!("{base}?mode=resume_pp"))
        .header(reqwest::header::COOKIE, &cookie_pair)
        .header("x-csrf-token", &csrf)
        .header("sec-fetch-site", "same-origin")
        .header(reqwest::header::ORIGIN, "https://nas.example.test:8443")
        .header(
            "forwarded",
            "for=10.0.0.5;proto=https;host=\"nas.example.test:8443\"",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(trusted_fwd.status(), reqwest::StatusCode::OK);

    handle.abort();
}

#[tokio::test]
async fn test_set_proxy_atomic_and_test_server_tls_downgrade_guard() {
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    engine.update_config(|c| {
        c.proxy.socks5_url = Some("socks5://pu:pw@127.0.0.1:1080".into());
        c.servers.push(nzbrush_core::config::ServerConfig {
            name: "tlsSrv".into(),
            host: "news.example.invalid".into(),
            port: 563,
            ssl: true,
            ssl_verify: nzbrush_core::config::TlsVerifyLevel::Strict,
            username: "u1".into(),
            password: "stored-tls-secret".into(),
            connections: 2,
            enabled: true,
            ..Default::default()
        });
    });
    let client = reqwest::Client::new();

    // Atomic set_proxy: valid socks5_url paired with invalid http_proxy must NOT modify socks5_url.
    let r_bad = client
        .post(format!("{base}?mode=set_proxy&apikey=test-api-key"))
        .form(&[
            ("socks5_url", "socks5://127.0.0.1:1081"),
            ("http_proxy", "missing-scheme"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad.status(), reqwest::StatusCode::BAD_REQUEST);
    assert_eq!(
        engine.config_snapshot().proxy.socks5_url.as_deref(),
        Some("socks5://pu:pw@127.0.0.1:1080")
    );

    // Downgrading ssl_verify from Strict to Disabled on test_server with masked password must fail with 400.
    let r_downgrade = client
        .post(format!("{base}?mode=test_server&apikey=test-api-key"))
        .form(&[
            ("name", "tlsSrv"),
            ("ssl_verify", "0"),
            ("password", nzbrush_core::config::SECRET_MASK),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(r_downgrade.status(), reqwest::StatusCode::BAD_REQUEST);

    handle.abort();
}

#[tokio::test]
async fn set_proxy_validates_only_the_active_nntp_tunnel_before_saving() {
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    let client = reqwest::Client::new();
    let url = format!("{base}?mode=set_proxy&apikey=test-api-key");
    let https = "https://127.0.0.1:8443";
    let res = client
        .post(&url)
        .form(&[("https_proxy", https), ("nntp_over_http_connect", "0")])
        .send()
        .await
        .unwrap();
    assert!(res.status().is_success());
    for field in [
        ("nntp_over_http_connect", "1"),
        ("socks5_url", "socks4://localhost:1080"),
    ] {
        let res = client.post(&url).form(&[field]).send().await.unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::BAD_REQUEST);
        let cfg = engine.config_snapshot();
        assert_eq!(cfg.proxy.https_proxy.as_deref(), Some(https));
        assert!(!cfg.proxy.nntp_over_http_connect);
        assert!(cfg.proxy.socks5_url.is_none());
    }
    handle.abort();
}
