use super::*;

#[tokio::test]
async fn test_unauthenticated_multipart_upload_rejects_without_reading_file_or_warning() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    let host_port = base
        .strip_prefix("http://")
        .unwrap()
        .split('/')
        .next()
        .unwrap();

    let mut stream = TcpStream::connect(host_port).await.unwrap();
    // Advertise a 10 MiB body, send only the multipart file field header, and withhold the
    // file payload bytes. The handler must return 401 immediately without waiting to read
    // the file field and must not record a warning.
    let part_header = "--boundary123\r\n\
        Content-Disposition: form-data; name=\"name\"; filename=\"huge.nzb\"\r\n\
        Content-Type: application/octet-stream\r\n\r\n";
    let req = format!(
        "POST /api?mode=addfile HTTP/1.1\r\n\
         Host: {host_port}\r\n\
         Content-Type: multipart/form-data; boundary=boundary123\r\n\
         Content-Length: 10485760\r\n\
         Connection: close\r\n\r\n\
         {part_header}"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut raw_resp = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_end(&mut raw_resp),
    )
    .await
    .expect("server must respond 401 without waiting for file payload bytes")
    .unwrap();

    let resp_text = String::from_utf8_lossy(&raw_resp);
    assert!(
        resp_text.starts_with("HTTP/1.1 401"),
        "expected HTTP 401, got: {resp_text}"
    );
    let (_, json_body) = resp_text.split_once("\r\n\r\n").unwrap();
    let parsed: Value = serde_json::from_str(json_body).unwrap();
    assert_eq!(parsed["status"], false);
    assert_eq!(parsed["error"], "API Key Required");

    let warnings = engine.list_warnings().unwrap();
    assert!(
        warnings.is_empty(),
        "unauthenticated multipart upload must not record warnings, got: {warnings:?}"
    );

    handle.abort();
}

#[tokio::test]
async fn test_invalid_query_apikey_rejects_before_reading_body() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    let host_port = base
        .strip_prefix("http://")
        .unwrap()
        .split('/')
        .next()
        .unwrap();

    let mut stream = TcpStream::connect(host_port).await.unwrap();
    // Advertise a 10 MiB multipart body and send zero body bytes. Early auth on query
    // `apikey` must return 401 immediately without reading the body.
    let req = format!(
        "POST /api?mode=addfile&apikey=invalid-key HTTP/1.1\r\n\
         Host: {host_port}\r\n\
         Content-Type: multipart/form-data; boundary=boundary123\r\n\
         Content-Length: 10485760\r\n\
         Connection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut raw_resp = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_end(&mut raw_resp),
    )
    .await
    .expect("server must respond 401 before reading any body bytes")
    .unwrap();

    let resp_text = String::from_utf8_lossy(&raw_resp);
    assert!(
        resp_text.starts_with("HTTP/1.1 401"),
        "expected HTTP 401, got: {resp_text}"
    );
    let (_, json_body) = resp_text.split_once("\r\n\r\n").unwrap();
    let parsed: Value = serde_json::from_str(json_body).unwrap();
    assert_eq!(parsed["status"], false);
    assert_eq!(parsed["error"], "API Key Incorrect");

    let warnings = engine.list_warnings().unwrap();
    assert!(
        warnings.is_empty(),
        "invalid apikey rejection must not record warnings, got: {warnings:?}"
    );

    handle.abort();
}

#[tokio::test]
async fn test_post_api_flexible_content_types() {
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    let client = reqwest::Client::new();

    // 1. application/x-www-form-urlencoded: mode=version
    let r_ver = client
        .post(&base)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body("mode=version")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ver.status(), 200);
    let v_body: Value = r_ver.json().await.unwrap();
    assert_eq!(v_body["version"], super::super::API_VERSION);

    // 2. application/x-www-form-urlencoded: mode=queue&apikey=...
    let r_queue = client
        .post(&base)
        .header(
            reqwest::header::CONTENT_TYPE,
            "Application/X-WWW-Form-Urlencoded; charset=utf-8",
        )
        .body("mode=queue&apikey=test-api-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r_queue.status(), 200);
    let q_body: Value = r_queue.json().await.unwrap();
    assert!(q_body["queue"].is_object());

    // 3. Form body keys override query parameters (except a non-empty query apikey)
    let r_prec = client
        .post(format!("{base}?mode=version&apikey=test-api-key"))
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body("mode=queue&apikey=ignored-body-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r_prec.status(), 200);
    let p_body: Value = r_prec.json().await.unwrap();
    assert!(p_body["queue"].is_object());

    // 4. Query-only empty-body POST: pause
    let r_pause = client
        .post(format!("{base}?mode=pause&apikey=test-api-key"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_pause.status(), 200);
    let pause_body: Value = r_pause.json().await.unwrap();
    assert_eq!(pause_body["status"], true);
    assert!(engine.diagnostics().global_paused);

    // 5. POST with application/json body: resume (body ignored, query params dispatched)
    let r_resume = client
        .post(format!("{base}?mode=resume&apikey=test-api-key"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(r#"{"unused":true}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r_resume.status(), 200);
    let resume_body: Value = r_resume.json().await.unwrap();
    assert_eq!(resume_body["status"], true);
    assert!(!engine.diagnostics().global_paused);

    handle.abort();
}

#[tokio::test]
async fn test_auth_error_log_sanitizes_mode_and_throttles_per_client_ip() {
    let _logging_lock = lock_global_logging_test().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(dir.path());
    cfg.api_key = "test-api-key".into();
    cfg.xff_trusted_hosts = vec!["127.0.0.1".into()];
    cfg.logging.log_to_file = false;
    cfg.logging.log_level = 2;
    let engine = NzbEngine::new(cfg).unwrap();
    let cfg_snap = engine.config_snapshot();
    let rt = nzbrush_core::logging::init_global_logging(
        &cfg_snap.logging,
        cfg_snap.effective_log_dir(),
        nzbrush_core::logging::ConsoleSink::None,
        None,
    );
    engine.attach_logging_runtime(rt);
    engine.update_config(|c| c.logging.log_to_file = false);
    engine.apply_logging_config();

    let (addr, handle) = spawn_http_server(engine.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let base = format!("http://{addr}/api");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Newline injection & oversized mode from dedicated RFC 5737 test IP 203.0.113.42
    let injected_mode = "queue\n2026-12-10T00:00:00.000Z INFO [ingest] forged-line";
    let resp_inject = client
        .get(&base)
        .header("x-forwarded-for", "203.0.113.42")
        .query(&[("mode", injected_mode), ("apikey", "bad-secret-key-111")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp_inject.status(), 401);

    let huge_mode = "x".repeat(200);
    let resp_huge = client
        .get(&base)
        .header("x-forwarded-for", "203.0.113.42")
        .query(&[
            ("mode", huge_mode.as_str()),
            ("apikey", "bad-secret-key-222"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp_huge.status(), 401);

    let inject_logs: Value = client
        .get(format!(
            "{base}?mode=get_logs&component=api&level=0&limit=50&q=203.0.113.42&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let inject_entries = inject_logs["entries"].as_array().unwrap();
    assert_eq!(inject_entries.len(), 2, "got: {inject_entries:?}");
    for e in inject_entries {
        let msg = e["message"].as_str().unwrap();
        assert!(
            !msg.contains('\n') && !msg.contains('\r'),
            "raw newline leaked into auth warning: {msg:?}"
        );
        assert!(msg.contains("client_ip=203.0.113.42"), "{msg}");
        assert!(!msg.contains("bad-secret-key-"), "{msg}");
    }
    assert!(
        inject_entries.iter().any(|e| {
            let msg = e["message"].as_str().unwrap();
            msg.contains("mode=xxxxxxxx") && msg.contains("...") && !msg.contains(&huge_mode)
        }),
        "oversized mode should be truncated: {inject_entries:?}"
    );

    // 2. Burst of 15 bad auth requests from 203.0.113.43 must be throttled to <= 5 WARNs
    for i in 0..15 {
        let r = client
            .get(&base)
            .header("x-forwarded-for", "203.0.113.43")
            .query(&[("mode", "pause"), ("apikey", &format!("bad-burst-key-{i}"))])
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
    }

    let burst_warns: Value = client
        .get(format!(
            "{base}?mode=get_logs&component=api&level=0&limit=50&q=203.0.113.43&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let warn_count = burst_warns["entries"].as_array().unwrap().len();
    assert_eq!(
        warn_count, 5,
        "15 burst auth failures from same IP must be capped at 5 WARNs per 60s window"
    );

    handle.abort();
}

#[test]
fn test_auth_log_throttle_global_and_per_ip_budgets() {
    use super::super::{AuthLogDecision, AuthLogThrottle};
    use std::time::{Duration, Instant};

    let t0 = Instant::now();

    // 1. Rotating through 60 distinct IPs within 60s:
    //    50 EmitWarn + 1 EmitGlobalCapSummary + 9 Throttled.
    let mut global_throttle = AuthLogThrottle::new(t0);
    let mut emit_warns = 0usize;
    let mut cap_summaries = 0usize;
    let mut throttled = 0usize;
    for i in 0..60 {
        let ip = format!("198.51.100.{}", i + 1);
        match global_throttle.check(&ip, t0) {
            AuthLogDecision::EmitWarn {
                per_ip_suppressed_prior,
                global_suppressed_prior,
            } => {
                assert_eq!(per_ip_suppressed_prior, 0);
                assert_eq!(global_suppressed_prior, 0);
                emit_warns += 1;
            }
            AuthLogDecision::EmitGlobalCapSummary {
                global_cap,
                window_secs,
            } => {
                assert_eq!(global_cap, 50);
                assert_eq!(window_secs, 60);
                cap_summaries += 1;
            }
            AuthLogDecision::Throttled { suppressed } => {
                assert!(suppressed >= 2);
                throttled += 1;
            }
        }
    }
    assert_eq!(emit_warns, 50);
    assert_eq!(cap_summaries, 1);
    assert_eq!(throttled, 9);

    // 2. Advancing clock by 61s resets global window and reports exact prior global suppressed
    //    count (10) separately from the fresh IP's per-IP count (0).
    let t1 = t0 + Duration::from_secs(61);
    assert_eq!(
        global_throttle.check("198.51.100.200", t1),
        AuthLogDecision::EmitWarn {
            per_ip_suppressed_prior: 0,
            global_suppressed_prior: 10,
        }
    );
    // Subsequent WARN in the same new window reports 0 prior suppressed for both counters.
    assert_eq!(
        global_throttle.check("198.51.100.201", t1),
        AuthLogDecision::EmitWarn {
            per_ip_suppressed_prior: 0,
            global_suppressed_prior: 0,
        }
    );

    // 3. Single IP burst of 15 hits emits 5 EmitWarn + 10 Throttled, then carries per-IP 10 after 61s.
    let mut per_ip_throttle = AuthLogThrottle::new(t0);
    let mut ip_warns = 0usize;
    let mut ip_throttled = 0usize;
    for _ in 0..15 {
        match per_ip_throttle.check("203.0.113.99", t0) {
            AuthLogDecision::EmitWarn {
                per_ip_suppressed_prior,
                global_suppressed_prior,
            } => {
                assert_eq!(per_ip_suppressed_prior, 0);
                assert_eq!(global_suppressed_prior, 0);
                ip_warns += 1;
            }
            AuthLogDecision::Throttled { suppressed } => {
                ip_throttled += 1;
                assert_eq!(suppressed, ip_throttled as u64);
            }
            AuthLogDecision::EmitGlobalCapSummary { .. } => {
                panic!("single-IP burst of 15 hits must not trigger global cap");
            }
        }
    }
    assert_eq!(ip_warns, 5);
    assert_eq!(ip_throttled, 10);
    assert_eq!(
        per_ip_throttle.check("203.0.113.99", t1),
        AuthLogDecision::EmitWarn {
            per_ip_suppressed_prior: 10,
            global_suppressed_prior: 0,
        }
    );
}

#[tokio::test]
async fn test_xff_spoofed_local_ip_rejected_and_logged_with_real_client_ip() {
    let _logging_lock = lock_global_logging_test().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(dir.path());
    cfg.api_key = "test-api-key".into();
    cfg.inet_exposure = nzbrush_core::config::InetExposure::LocalOnly;
    cfg.xff_trusted_hosts = vec!["127.0.0.1".into()];
    cfg.logging.log_to_file = false;
    cfg.logging.log_level = 2;
    let engine = NzbEngine::new(cfg).unwrap();
    let cfg_snap = engine.config_snapshot();
    let rt = nzbrush_core::logging::init_global_logging(
        &cfg_snap.logging,
        cfg_snap.effective_log_dir(),
        nzbrush_core::logging::ConsoleSink::None,
        None,
    );
    engine.attach_logging_runtime(rt);
    engine.update_config(|c| c.logging.log_to_file = false);
    engine.apply_logging_config();

    let (addr, handle) = spawn_http_server(engine.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let base = format!("http://{addr}/api");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // Attacker spoofs `127.0.0.1` leftmost while trusted proxy appends external `198.51.100.77`:
    // `LocalOnly` MUST reject with 403 and log `client_ip=198.51.100.77` (not `127.0.0.1`).
    let spoofed_resp = client
        .get(format!("{base}?mode=queue&apikey=test-api-key"))
        .header("x-forwarded-for", "127.0.0.1, 198.51.100.77")
        .send()
        .await
        .unwrap();
    assert_eq!(spoofed_resp.status(), 403);

    // Legitimate local proxy-forwarded request (`127.0.0.1` only) still succeeds.
    let local_resp = client
        .get(format!("{base}?mode=queue&apikey=test-api-key"))
        .header("x-forwarded-for", "127.0.0.1")
        .send()
        .await
        .unwrap();
    assert_eq!(local_resp.status(), 200);

    let logs: Value = client
        .get(format!(
            "{base}?mode=get_logs&component=api&level=0&limit=50&q=198.51.100.77&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let entries = logs["entries"].as_array().unwrap();
    assert!(
        entries.iter().any(|e| {
            let msg = e["message"].as_str().unwrap_or("");
            msg.contains("client_ip=198.51.100.77") && msg.contains("status=403")
        }),
        "expected 403 warning attributed to real client IP 198.51.100.77, got: {entries:?}"
    );

    handle.abort();
}

#[tokio::test]
async fn test_xff_non_utf8_and_malformed_rejected_under_local_only() {
    let _logging_lock = lock_global_logging_test().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(dir.path());
    cfg.api_key = "test-api-key".into();
    cfg.inet_exposure = nzbrush_core::config::InetExposure::LocalOnly;
    cfg.xff_trusted_hosts = vec!["127.0.0.1".into()];
    cfg.logging.log_to_file = false;
    cfg.logging.log_level = 2;
    let engine = NzbEngine::new(cfg).unwrap();
    let cfg_snap = engine.config_snapshot();
    let rt = nzbrush_core::logging::init_global_logging(
        &cfg_snap.logging,
        cfg_snap.effective_log_dir(),
        nzbrush_core::logging::ConsoleSink::None,
        None,
    );
    engine.attach_logging_runtime(rt);
    engine.update_config(|c| c.logging.log_to_file = false);
    engine.apply_logging_config();

    let (addr, handle) = spawn_http_server(engine.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let base = format!("http://{addr}/api");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Raw non-UTF-8 prefix `\xff, 198.51.100.7` MUST parse the rightmost valid IP and return 403
    let raw_non_utf8 = reqwest::header::HeaderValue::from_bytes(b"\xff, 198.51.100.7").unwrap();
    let non_utf8_resp = client
        .get(format!("{base}?mode=queue&apikey=test-api-key"))
        .header("x-forwarded-for", raw_non_utf8)
        .send()
        .await
        .unwrap();
    assert_eq!(non_utf8_resp.status(), 403);

    // 2. Malformed `X-Forwarded-For: unknown` MUST fail closed with 403 under LocalOnly
    let unknown_resp = client
        .get(format!("{base}?mode=queue&apikey=test-api-key"))
        .header("x-forwarded-for", "unknown")
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_resp.status(), 403);

    // Verify the non-UTF-8 spoof rejection logged the real external client IP 198.51.100.7
    let logs: Value = client
        .get(format!(
            "{base}?mode=get_logs&component=api&level=0&limit=50&q=198.51.100.7&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let entries = logs["entries"].as_array().unwrap();
    assert!(
        entries.iter().any(|e| {
            let msg = e["message"].as_str().unwrap_or("");
            msg.contains("client_ip=198.51.100.7") && msg.contains("status=403")
        }),
        "expected 403 warning attributed to real client IP 198.51.100.7, got: {entries:?}"
    );

    handle.abort();
}
