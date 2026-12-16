use super::tests::{test_history_record, TestApiHarness};
use crate::metrics::escape_prometheus_label_value;
use crate::{ApiState, WebSession};
use nzbrush_core::config::{Config, InetExposure, ServerConfig};
use nzbrush_core::state::StageTimings;
use nzbrush_engine::engine::NzbEngine;
use serde_json::Value;

#[test]
fn prometheus_label_escaping_handles_backslash_quote_and_newline() {
    assert_eq!(
        escape_prometheus_label_value("srv\\\"a\nb\\c"),
        r#"srv\\\"a\nb\\c"#
    );
}

#[tokio::test]
async fn metrics_endpoint_enforces_strict_auth_and_exposure() {
    let tmp = tempfile::TempDir::new().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path());
    cfg.api_key = "secret-admin-key-999".into();
    cfg.nzb_key = "secret-nzb-key-888".into();
    cfg.web_username = "admin".into();
    cfg.web_password = "super-secret-web-password".into();
    cfg.inet_exposure = InetExposure::LocalOnly;
    cfg.xff_trusted_hosts = vec!["127.0.0.1".into()];
    cfg.servers = vec![ServerConfig {
        name: "prov\"a\\b\nc".into(),
        display_name: "prov".into(),
        host: "secret-news-host.example.invalid".into(),
        port: 563,
        username: "secret-nntp-user".into(),
        password: "secret-nntp-password".into(),
        connections: 4,
        priority: 0,
        enabled: true,
        ssl: true,
        timeout_secs: 30,
        ..Default::default()
    }];
    let engine = NzbEngine::new(cfg).unwrap();
    let state = ApiState::new(engine);
    let now = jiff::Timestamp::now().as_second();
    state.sessions.lock().insert(
        "valid-session-token".into(),
        WebSession {
            id: "valid-session-token".into(),
            revoke_id: "rev-1".into(),
            csrf_token: "csrf-1".into(),
            username: "admin".into(),
            created_at: now,
            last_seen: now,
            expires_at: now + 3600,
            remote_ip: "127.0.0.1".into(),
            user_agent: "test".into(),
        },
    );
    let (addr, handle) = crate::spawn_http_server_with_state(state.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let client = reqwest::Client::new();
    let metrics_url = format!("http://{addr}/metrics");

    // 1. Unauthenticated -> 401
    let r_unauth = client.get(&metrics_url).send().await.unwrap();
    assert_eq!(r_unauth.status(), 401);

    // 2. Invalid key -> 401
    let r_bad = client
        .get(&metrics_url)
        .header("X-Api-Key", "wrong-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad.status(), 401);

    let r_bad_bearer = client
        .get(&metrics_url)
        .header("Authorization", "Bearer wrong-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_bearer.status(), 401);

    // 3. Add-Only NZB key -> 403 across all key transport mechanisms
    let r_nzb_hdr = client
        .get(&metrics_url)
        .header("X-Api-Key", "secret-nzb-key-888")
        .send()
        .await
        .unwrap();
    assert_eq!(r_nzb_hdr.status(), 403);

    let r_nzb_bearer = client
        .get(&metrics_url)
        .header("Authorization", "Bearer secret-nzb-key-888")
        .send()
        .await
        .unwrap();
    assert_eq!(r_nzb_bearer.status(), 403);

    let r_nzb_query = client
        .get(format!("{metrics_url}?apikey=secret-nzb-key-888"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_nzb_query.status(), 403);

    // 4. External client via trusted proxy blocked by InetExposure::LocalOnly -> 403
    let r_ext_blocked = client
        .get(&metrics_url)
        .header("X-Api-Key", "secret-admin-key-999")
        .header("X-Forwarded-For", "198.51.100.42")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ext_blocked.status(), 403);

    // 5. External client with InetExposure::AddNzb still blocked -> 403
    state
        .engine
        .update_config(|c| c.inet_exposure = InetExposure::AddNzb);
    let r_ext_addnzb = client
        .get(&metrics_url)
        .header("Authorization", "Bearer secret-admin-key-999")
        .header("X-Forwarded-For", "198.51.100.42")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ext_addnzb.status(), 403);

    // 6. External client with InetExposure::ApiOnly allowed -> 200
    state
        .engine
        .update_config(|c| c.inet_exposure = InetExposure::ApiOnly);
    let r_ext_ok = client
        .get(&metrics_url)
        .header("Authorization", "Bearer secret-admin-key-999")
        .header("X-Forwarded-For", "198.51.100.42")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ext_ok.status(), 200);

    // 7. Admin key via X-Api-Key -> 200 + Prometheus format + label escaping + zero secret leakage
    let r_ok = client
        .get(&metrics_url)
        .header("X-Api-Key", "secret-admin-key-999")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), 200);
    assert_eq!(
        r_ok.headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    let body = r_ok.text().await.unwrap();
    for expected in [
        "# TYPE nzbrush_download_bytes_per_second gauge",
        "# TYPE nzbrush_download_bytes_total counter",
        "# TYPE nzbrush_disk_write_bytes_total counter",
        "# TYPE nzbrush_queue_jobs gauge",
        "nzbrush_queue_jobs{status=\"Queued\"} 0",
        "# TYPE nzbrush_paused gauge",
        "nzbrush_paused 0",
        "# TYPE nzbrush_quota_paused gauge",
        "# TYPE nzbrush_pp_paused gauge",
        "# TYPE nzbrush_quota_limit_bytes gauge",
        "# TYPE nzbrush_quota_used_bytes gauge",
        "# TYPE nzbrush_free_disk_bytes gauge",
        "nzbrush_free_disk_bytes{dir=\"download\"}",
        "nzbrush_free_disk_bytes{dir=\"complete\"}",
        "# TYPE nzbrush_provider_active_connections gauge",
        r#"nzbrush_provider_active_connections{provider="prov\"a\\b\nc"} 0"#,
        "# TYPE nzbrush_provider_bytes_total counter",
        r#"nzbrush_provider_bytes_total{provider="prov\"a\\b\nc"} 0"#,
        "# TYPE nzbrush_provider_articles_total counter",
        r#"nzbrush_provider_articles_total{provider="prov\"a\\b\nc",result="ok"} 0"#,
        r#"nzbrush_provider_articles_total{provider="prov\"a\\b\nc",result="failed"} 0"#,
    ] {
        assert!(
            body.contains(expected),
            "expected Prometheus metric line `{expected}` in:\n{body}"
        );
    }
    for secret in [
        "secret-admin-key-999",
        "secret-nzb-key-888",
        "super-secret-web-password",
        "secret-news-host.example.invalid",
        "secret-nntp-user",
        "secret-nntp-password",
    ] {
        assert!(
            !body.contains(secret),
            "Prometheus /metrics must never leak `{secret}`"
        );
    }

    // 8. Admin key via query `apikey` -> 200
    let r_query_ok = client
        .get(format!("{metrics_url}?apikey=secret-admin-key-999"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_query_ok.status(), 200);

    // 9. Valid `nzbrush_session` cookie -> 200
    let r_cookie_ok = client
        .get(&metrics_url)
        .header("Cookie", "nzbrush_session=valid-session-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r_cookie_ok.status(), 200);

    handle.abort();
}

#[tokio::test]
async fn metrics_endpoint_mounted_under_url_base_and_root() {
    let api = TestApiHarness::with_url_base("/nzbrush", false).await;
    let root_url = format!("http://{}/metrics", api.addr);
    let prefixed_url = format!("http://{}/nzbrush/metrics", api.addr);

    let r1 = api
        .client
        .get(&root_url)
        .header("X-Api-Key", "test-api-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    assert!(r1.text().await.unwrap().contains("nzbrush_paused 0"));

    let r2 = api
        .client
        .get(&prefixed_url)
        .header("Authorization", "Bearer test-api-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);
    assert!(r2.text().await.unwrap().contains("nzbrush_paused 0"));
}

#[tokio::test]
async fn telemetry_history_api_auth_and_payload() {
    let api = TestApiHarness::with_custom_state(|_| {}).await;

    // Unauthenticated -> 401
    let r_unauth = api.raw_get("mode=telemetry_history").send().await.unwrap();
    assert_eq!(r_unauth.status(), 401);

    // Add-Only NZB key -> 403
    let r_nzb = api
        .raw_get("mode=telemetry_history&apikey=test-nzb-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r_nzb.status(), 403);

    // Record two samples on the engine and verify API output
    api.engine.record_telemetry_sample();
    api.engine.record_telemetry_sample();

    let body: Value = api.get_json("mode=telemetry_history").await;
    assert_eq!(body["status"], true);
    assert_eq!(body["interval_secs"], 5);
    assert_eq!(body["capacity"], 180);
    let samples = body["samples"].as_array().expect("samples array");
    assert_eq!(samples.len(), 2);
    assert!(samples[0]["ts"].as_i64().unwrap() > 0);
    assert_eq!(samples[0]["download_bps"], 0);
    assert_eq!(samples[0]["disk_write_bps"], 0);
    assert_eq!(samples[0]["active_conns"], 0);
    let providers = samples[0]["providers"].as_array().expect("providers array");
    assert_eq!(providers.len(), 1);
    assert_eq!(providers[0]["name"], "sim1");
    assert_eq!(providers[0]["tried_delta"], 0);
    assert_eq!(providers[0]["failed_delta"], 0);
}

#[tokio::test]
async fn history_api_exposes_stage_timings_when_present() {
    let api = TestApiHarness::new(false).await;
    let mut with_timings =
        test_history_record("hist_st_1", "TimedRelease", "Completed", 1_700_002_000);
    with_timings.download_time = 12;
    with_timings.postproc_time = 7;
    with_timings.stage_timings = Some(StageTimings {
        download_secs: 12,
        verify_secs: 2,
        repair_secs: 0,
        unpack_secs: 4,
        move_secs: 1,
        script_secs: 0,
    });
    api.engine.upsert_history_record(&with_timings).unwrap();

    let legacy = test_history_record(
        "hist_st_legacy",
        "LegacyRelease",
        "Completed",
        1_700_001_000,
    );
    api.engine.upsert_history_record(&legacy).unwrap();

    let body = api.get_json("mode=history").await;
    let slots = body["history"]["slots"].as_array().unwrap();
    let timed = slots
        .iter()
        .find(|s| s["nzo_id"] == "hist_st_1")
        .expect("timed slot");
    assert_eq!(timed["stage_timings"]["download_secs"], 12);
    assert_eq!(timed["stage_timings"]["verify_secs"], 2);
    assert_eq!(timed["stage_timings"]["repair_secs"], 0);
    assert_eq!(timed["stage_timings"]["unpack_secs"], 4);
    assert_eq!(timed["stage_timings"]["move_secs"], 1);
    assert_eq!(timed["stage_timings"]["script_secs"], 0);

    let untimed = slots
        .iter()
        .find(|s| s["nzo_id"] == "hist_st_legacy")
        .expect("legacy slot");
    assert!(untimed.get("stage_timings").is_none());
}
