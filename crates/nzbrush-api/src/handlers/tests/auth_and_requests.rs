use super::*;

#[tokio::test]
async fn test_unauthenticated_multipart_upload_rejects_without_reading_file_or_warning() {
    let api = TestApiHarness::new(false).await;
    // Advertise a 10 MiB body, send only the multipart file field header, and withhold the
    // file payload bytes. The handler must return 401 immediately without waiting to read
    // the file field and must not record a warning.
    let conn = SlowMultipartConn::start_file_upload(
        &api.host_port(),
        "/api?mode=addfile",
        "boundary123",
        10_485_760,
        "huge.nzb",
        b"",
    )
    .await;
    let (code, parsed) = conn.read_status_and_json(Duration::from_secs(5)).await;
    assert_eq!(code, 401);
    assert_eq!(parsed["status"], false);
    assert_eq!(parsed["error"], "API Key Required");

    let warnings = api.engine.list_warnings().unwrap();
    assert!(
        warnings.is_empty(),
        "unauthenticated multipart upload must not record warnings, got: {warnings:?}"
    );
}

#[tokio::test]
async fn test_invalid_query_apikey_rejects_before_reading_body() {
    let api = TestApiHarness::new(false).await;
    // Advertise a 10 MiB multipart body and send zero body bytes. Early auth on query
    // `apikey` must return 401 immediately without reading the body.
    let conn = SlowMultipartConn::connect_raw_post(
        &api.host_port(),
        "/api?mode=addfile&apikey=invalid-key",
        "multipart/form-data; boundary=boundary123",
        10_485_760,
        b"",
    )
    .await;
    let (code, parsed) = conn.read_status_and_json(Duration::from_secs(5)).await;
    assert_eq!(code, 401);
    assert_eq!(parsed["status"], false);
    assert_eq!(parsed["error"], "API Key Incorrect");

    let warnings = api.engine.list_warnings().unwrap();
    assert!(
        warnings.is_empty(),
        "invalid apikey rejection must not record warnings, got: {warnings:?}"
    );
}

#[tokio::test]
async fn test_post_api_flexible_content_types() {
    let api = TestApiHarness::new(false).await;

    // 1. application/x-www-form-urlencoded: mode=version
    let r_ver = api
        .raw_post("")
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
    let r_queue = api
        .raw_post("")
        .header(
            reqwest::header::CONTENT_TYPE,
            "Application/X-WWW-Form-Urlencoded; charset=utf-8",
        )
        .body("mode=queue&apikey=test-api-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r_queue.status(), 200);
    assert!(r_queue.json::<Value>().await.unwrap()["queue"].is_object());

    // 3. Form body keys override query parameters (except a non-empty query apikey)
    let r_prec = api
        .authed_post("mode=version")
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body("mode=queue&apikey=ignored-body-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r_prec.status(), 200);
    assert!(r_prec.json::<Value>().await.unwrap()["queue"].is_object());

    // 4. Query-only empty-body POST: pause
    let pause_body = api.post_json("mode=pause").await;
    assert_eq!(pause_body["status"], true);
    assert!(api.engine.diagnostics().global_paused);

    // 5. POST with application/json body: resume (body ignored, query params dispatched)
    let r_resume = api
        .authed_post("mode=resume")
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(r#"{"unused":true}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r_resume.status(), 200);
    assert_eq!(r_resume.json::<Value>().await.unwrap()["status"], true);
    assert!(!api.engine.diagnostics().global_paused);
}

#[tokio::test]
async fn test_auth_error_log_sanitizes_mode_and_throttles_per_client_ip() {
    let _logging_lock = lock_global_logging_test().await;
    let api = TestApiHarness::with_memory_logging(|cfg| {
        cfg.xff_trusted_hosts = vec!["127.0.0.1".into()];
    })
    .await;

    // 1. Newline injection & oversized mode from dedicated RFC 5737 test IP 203.0.113.42
    let injected_mode = "queue\n2026-12-10T00:00:00.000Z INFO [ingest] forged-line";
    let resp_inject = api
        .raw_get("")
        .header("x-forwarded-for", "203.0.113.42")
        .query(&[("mode", injected_mode), ("apikey", "bad-secret-key-111")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp_inject.status(), 401);

    let huge_mode = "x".repeat(200);
    let resp_huge = api
        .raw_get("")
        .header("x-forwarded-for", "203.0.113.42")
        .query(&[
            ("mode", huge_mode.as_str()),
            ("apikey", "bad-secret-key-222"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp_huge.status(), 401);

    let inject_logs = api
        .get_json("mode=get_logs&component=api&level=0&limit=50&q=203.0.113.42")
        .await;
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
        let r = api
            .raw_get("")
            .header("x-forwarded-for", "203.0.113.43")
            .query(&[("mode", "pause"), ("apikey", &format!("bad-burst-key-{i}"))])
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
    }

    let burst_warns = api
        .get_json("mode=get_logs&component=api&level=0&limit=50&q=203.0.113.43")
        .await;
    let warn_count = burst_warns["entries"].as_array().unwrap().len();
    assert_eq!(
        warn_count, 5,
        "15 burst auth failures from same IP must be capped at 5 WARNs per 60s window"
    );
}

#[test]
fn test_auth_log_throttle_global_and_per_ip_budgets() {
    use super::super::{AuthLogDecision, AuthLogThrottle};
    use std::time::Duration;

    let t0 = nzbrush_test_support::epoch();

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
    let api = TestApiHarness::with_memory_logging(|cfg| {
        cfg.inet_exposure = nzbrush_core::config::InetExposure::LocalOnly;
        cfg.xff_trusted_hosts = vec!["127.0.0.1".into()];
    })
    .await;

    // Attacker spoofs `127.0.0.1` leftmost while trusted proxy appends external `198.51.100.77`:
    // `LocalOnly` MUST reject with 403 and log `client_ip=198.51.100.77` (not `127.0.0.1`).
    let spoofed_resp = api
        .authed_get("mode=queue")
        .header("x-forwarded-for", "127.0.0.1, 198.51.100.77")
        .send()
        .await
        .unwrap();
    assert_eq!(spoofed_resp.status(), 403);

    // Legitimate local proxy-forwarded request (`127.0.0.1` only) still succeeds.
    let local_resp = api
        .authed_get("mode=queue")
        .header("x-forwarded-for", "127.0.0.1")
        .send()
        .await
        .unwrap();
    assert_eq!(local_resp.status(), 200);

    let logs = api
        .get_json("mode=get_logs&component=api&level=0&limit=50&q=198.51.100.77")
        .await;
    let entries = logs["entries"].as_array().unwrap();
    assert!(
        entries.iter().any(|e| {
            let msg = e["message"].as_str().unwrap_or("");
            msg.contains("client_ip=198.51.100.77") && msg.contains("status=403")
        }),
        "expected 403 warning attributed to real client IP 198.51.100.77, got: {entries:?}"
    );
}

#[tokio::test]
async fn test_xff_non_utf8_and_malformed_rejected_under_local_only() {
    let _logging_lock = lock_global_logging_test().await;
    let api = TestApiHarness::with_memory_logging(|cfg| {
        cfg.inet_exposure = nzbrush_core::config::InetExposure::LocalOnly;
        cfg.xff_trusted_hosts = vec!["127.0.0.1".into()];
    })
    .await;

    // 1. Raw non-UTF-8 prefix `\xff, 198.51.100.7` MUST parse the rightmost valid IP and return 403
    let raw_non_utf8 = reqwest::header::HeaderValue::from_bytes(b"\xff, 198.51.100.7").unwrap();
    let non_utf8_resp = api
        .authed_get("mode=queue")
        .header("x-forwarded-for", raw_non_utf8)
        .send()
        .await
        .unwrap();
    assert_eq!(non_utf8_resp.status(), 403);

    // 2. Malformed `X-Forwarded-For: unknown` MUST fail closed with 403 under LocalOnly
    let unknown_resp = api
        .authed_get("mode=queue")
        .header("x-forwarded-for", "unknown")
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_resp.status(), 403);

    let logs = api
        .get_json("mode=get_logs&component=api&level=0&limit=50&q=198.51.100.7")
        .await;
    let entries = logs["entries"].as_array().unwrap();
    assert!(
        entries.iter().any(|e| {
            let msg = e["message"].as_str().unwrap_or("");
            msg.contains("client_ip=198.51.100.7") && msg.contains("status=403")
        }),
        "expected 403 warning attributed to real client IP 198.51.100.7, got: {entries:?}"
    );
}

#[tokio::test]
async fn test_healthz_unauthenticated_with_lock_login_and_local_only() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path());
    cfg.api_key = "super-secret-api-key".into();
    cfg.web_username = "admin".into();
    cfg.web_password = "super-secret-password".into();
    cfg.config_lock = true;
    cfg.inet_exposure = nzbrush_core::config::InetExposure::LocalOnly;
    cfg.xff_trusted_hosts = vec!["127.0.0.1".into()];
    let engine = NzbEngine::new(cfg).unwrap();
    let api = TestApiHarness::from_state(tmp, ApiState::new(engine)).await;

    // Even without credentials and with a spoofed/external X-Forwarded-For header under
    // LocalOnly + config_lock + web login, /healthz must remain accessible and minimal.
    let resp = api
        .client
        .get(format!("http://{}/healthz", api.addr))
        .header("x-forwarded-for", "198.51.100.42")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        resp.headers()
            .get(reqwest::header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let raw = resp.text().await.unwrap();
    assert!(!raw.contains("super-secret-api-key"));
    assert!(!raw.contains("super-secret-password"));
    let body: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(
        body,
        serde_json::json!({
            "status": "ok",
            "service": "nzbrush"
        })
    );
}

#[tokio::test]
async fn test_healthz_with_url_base_and_config_lock() {
    let api = TestApiHarness::with_url_base("/nzbrush", true).await;

    for path in ["/healthz", "/nzbrush/healthz"] {
        let resp = api
            .client
            .get(format!("http://{}{path}", api.addr))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "GET {path} should return 200");
        assert_eq!(
            resp.headers()
                .get(reqwest::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            resp.headers()
                .get(reqwest::header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        let body: Value = resp.json().await.unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "status": "ok",
                "service": "nzbrush"
            })
        );
    }
}

#[tokio::test]
async fn test_healthz_returns_503_after_shutdown_requested() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path());
    cfg.api_key = "test-api-key".into();
    let engine = NzbEngine::new(cfg).unwrap();
    let router = crate::build_router_with_state(ApiState::new(engine.clone()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let url = format!("http://{addr}/healthz");

    let ok_resp = client.get(&url).send().await.unwrap();
    assert_eq!(ok_resp.status(), 200);
    assert_eq!(
        ok_resp.json::<Value>().await.unwrap(),
        serde_json::json!({
            "status": "ok",
            "service": "nzbrush"
        })
    );

    engine.request_shutdown();

    let shutting_down_resp = client.get(&url).send().await.unwrap();
    assert_eq!(shutting_down_resp.status(), 503);
    assert_eq!(
        shutting_down_resp
            .headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        shutting_down_resp
            .headers()
            .get(reqwest::header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        shutting_down_resp.json::<Value>().await.unwrap(),
        serde_json::json!({
            "status": "shutting_down",
            "service": "nzbrush"
        })
    );

    server.abort();
}
