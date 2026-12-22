use super::super::{test_history_record, TestApiHarness};
use crate::metrics::escape_prometheus_label_value;
use crate::{ApiState, WebSession};
use nzbrush_core::config::{Config, InetExposure, PostProcessLevel, ServerConfig};
use nzbrush_core::state::{ServerStatsRecord, StageTimings, StateStore};
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Notify;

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
    let verifier =
        crate::sessions::verifier(&state.engine.config_snapshot(), "valid-session-token");
    state.sessions.lock().insert(
        verifier.clone(),
        WebSession {
            lifetime_days: Some(7),
            id: verifier,
            revoke_id: "rev-1".into(),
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
    let build_info = format!(
        "nzbrush_build_info{{version=\"{}\",commit=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION"),
        crate::BUILD_COMMIT.unwrap_or("unknown")
    );
    for expected in [
        "# TYPE nzbrush_build_info gauge",
        build_info.as_str(),
        "# TYPE nzbrush_jobs_finished_total counter",
        "nzbrush_jobs_finished_total{result=\"completed\"} 0",
        "nzbrush_jobs_finished_total{result=\"failed\"} 0",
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
        "# HELP nzbrush_provider_articles_missing_total ",
        "# TYPE nzbrush_provider_articles_missing_total counter",
        r#"nzbrush_provider_articles_missing_total{server="prov\"a\\b\nc"} 0"#,
        "# HELP nzbrush_provider_articles_errors_total ",
        "# TYPE nzbrush_provider_articles_errors_total counter",
        r#"nzbrush_provider_articles_errors_total{server="prov\"a\\b\nc"} 0"#,
        "# HELP nzbrush_provider_articles_unclassified_total ",
        "# TYPE nzbrush_provider_articles_unclassified_total counter",
        r#"nzbrush_provider_articles_unclassified_total{server="prov\"a\\b\nc"} 0"#,
        "# HELP nzbrush_server_pipeline_target_depth ",
        "# TYPE nzbrush_server_pipeline_target_depth gauge",
        r#"nzbrush_server_pipeline_target_depth{server="prov\"a\\b\nc"} "#,
        "# HELP nzbrush_server_first_byte_ewma_seconds ",
        "# TYPE nzbrush_server_first_byte_ewma_seconds gauge",
        r#"nzbrush_server_first_byte_ewma_seconds{server="prov\"a\\b\nc"} 0.000000"#,
        "# HELP nzbrush_server_auth_locked ",
        "# TYPE nzbrush_server_auth_locked gauge",
        r#"nzbrush_server_auth_locked{server="prov\"a\\b\nc"} 0"#,
        "# HELP nzbrush_server_backoff_seconds ",
        "# TYPE nzbrush_server_backoff_seconds gauge",
        r#"nzbrush_server_backoff_seconds{server="prov\"a\\b\nc"} 0"#,
        "# HELP nzbrush_download_pressure_streams ",
        "# TYPE nzbrush_download_pressure_streams gauge",
        r#"nzbrush_download_pressure_streams{signal="disk"} 0"#,
        r#"nzbrush_download_pressure_streams{signal="memory"} 0"#,
        r#"nzbrush_download_pressure_streams{signal="admission"} 0"#,
        r#"nzbrush_download_pressure_streams{signal="request_limit"} 0"#,
        r#"nzbrush_download_pressure_streams{signal="byte_limit"} 0"#,
        r#"nzbrush_download_pressure_streams{signal="awaiting_response"} 0"#,
        r#"nzbrush_download_pressure_streams{signal="tail"} 0"#,
        r#"nzbrush_download_pressure_streams{signal="draining"} 0"#,
        r#"nzbrush_download_pressure_streams{signal="handles"} 0"#,
        r#"nzbrush_download_pressure_streams{signal="unknown"} 0"#,
        "# HELP nzbrush_download_pressure_inflight_requests ",
        "# TYPE nzbrush_download_pressure_inflight_requests gauge",
        "nzbrush_download_pressure_inflight_requests 0",
        "# HELP nzbrush_download_pressure_remaining_articles ",
        "# TYPE nzbrush_download_pressure_remaining_articles gauge",
        "nzbrush_download_pressure_remaining_articles 0",
        "# HELP nzbrush_sqlite_main_bytes ",
        "# TYPE nzbrush_sqlite_main_bytes gauge",
        "# HELP nzbrush_sqlite_wal_bytes ",
        "# TYPE nzbrush_sqlite_wal_bytes gauge",
        "# HELP nzbrush_sqlite_live_bytes ",
        "# TYPE nzbrush_sqlite_live_bytes gauge",
        "# HELP nzbrush_sqlite_freelist_bytes ",
        "# TYPE nzbrush_sqlite_freelist_bytes gauge",
        "# HELP nzbrush_sqlite_freelist_ratio ",
        "# TYPE nzbrush_sqlite_freelist_ratio gauge",
    ] {
        assert!(
            body.contains(expected),
            "expected Prometheus metric line `{expected}` in:\n{body}"
        );
    }
    let tmp_path_str = tmp.path().to_string_lossy().to_string();
    for secret in [
        "secret-admin-key-999",
        "secret-nzb-key-888",
        "super-secret-web-password",
        "secret-news-host.example.invalid",
        "secret-nntp-user",
        "secret-nntp-password",
        tmp_path_str.as_str(),
        "state.db",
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

fn find_metric_value<'a>(body: &'a str, prefix: &str) -> &'a str {
    body.lines()
        .find_map(|line| line.strip_prefix(prefix))
        .unwrap_or_else(|| panic!("missing metric prefix `{prefix}` in:\n{body}"))
        .trim()
}

fn ieee_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_reports_pipeline_sqlite_storage_and_live_download_pressure_without_leakage() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nntp_addr = listener.local_addr().unwrap();
    let body_seen = Arc::new(Notify::new());
    let release_body = Arc::new(Notify::new());
    let body_seen_srv = Arc::clone(&body_seen);
    let release_body_srv = Arc::clone(&release_body);

    let payload = b"AAAAAAAAAAAAAAAA";
    let crc = ieee_crc32(payload);
    let yenc_body = format!(
        "=ybegin line=128 size={} name=secret_payload.bin\r\n{}\r\n=yend size={} crc32={crc:08x}\r\n.\r\n",
        payload.len(),
        "k".repeat(payload.len()),
        payload.len()
    );

    let nntp_task = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let (read_half, mut write_half) = stream.into_split();
            let _ = write_half.write_all(b"200 mock nntp ready\r\n").await;
            let mut reader = BufReader::new(read_half);
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                let cmd = line.trim();
                if cmd.eq_ignore_ascii_case("QUIT") {
                    let _ = write_half.write_all(b"205 bye\r\n").await;
                    break;
                } else if cmd.to_ascii_uppercase().starts_with("GROUP ") {
                    let _ = write_half
                        .write_all(b"211 1 1 1 alt.binaries.test\r\n")
                        .await;
                } else if cmd.to_ascii_uppercase().starts_with("BODY ") {
                    body_seen_srv.notify_one();
                    release_body_srv.notified().await;
                    let resp =
                        format!("222 0 <pressure-seg-1@example.invalid> body\r\n{yenc_body}");
                    let _ = write_half.write_all(resp.as_bytes()).await;
                } else {
                    let _ = write_half.write_all(b"500 unknown\r\n").await;
                }
            }
        }
    });

    let tmp = tempfile::TempDir::new().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path());
    cfg.api_key = "metrics-live-admin-key".into();
    cfg.articles_per_request = 3;
    cfg.max_inflight_articles = 1;
    cfg.servers = vec![ServerConfig {
        name: "mock-primary".into(),
        display_name: "mock-primary".into(),
        host: nntp_addr.ip().to_string(),
        port: nntp_addr.port(),
        connections: 1,
        priority: 0,
        enabled: true,
        ssl: false,
        timeout_secs: 30,
        articles_per_request: Some(3),
        ..Default::default()
    }];
    let engine = NzbEngine::new(cfg).unwrap();
    let state = ApiState::new(Arc::clone(&engine));
    let (api_addr, api_handle) = crate::spawn_http_server_with_state(state, "127.0.0.1:0")
        .await
        .unwrap();
    let client = reqwest::Client::new();
    let metrics_url = format!("http://{api_addr}/metrics");

    let scrape = || async {
        let resp = client
            .get(&metrics_url)
            .header("X-Api-Key", "metrics-live-admin-key")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        resp.text().await.unwrap()
    };

    // 1. Idle baseline: SQLite metrics populated, pipeline matches server config, pressure is 0.
    let idle_body = scrape().await;
    let main_bytes: u64 = find_metric_value(&idle_body, "nzbrush_sqlite_main_bytes ")
        .parse()
        .unwrap();
    let live_bytes: u64 = find_metric_value(&idle_body, "nzbrush_sqlite_live_bytes ")
        .parse()
        .unwrap();
    let freelist_ratio: f64 = find_metric_value(&idle_body, "nzbrush_sqlite_freelist_ratio ")
        .parse()
        .unwrap();
    assert!(main_bytes > 0, "expected non-zero sqlite main_bytes");
    assert!(live_bytes > 0, "expected non-zero sqlite live_bytes");
    assert!((0.0..=1.0).contains(&freelist_ratio));
    assert_eq!(
        find_metric_value(
            &idle_body,
            r#"nzbrush_server_pipeline_target_depth{server="mock-primary"} "#
        ),
        "3"
    );
    assert_eq!(
        find_metric_value(&idle_body, "nzbrush_download_pressure_inflight_requests "),
        "0"
    );
    assert_eq!(
        find_metric_value(&idle_body, "nzbrush_download_pressure_remaining_articles "),
        "0"
    );

    // 2. Submit a sensitive-named NZB and pause the NNTP response so live download pressure fires.
    let nzb = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="poster@example.invalid" date="1700000000" subject="TopSecretRelease_DoNotLeak - &quot;secret_payload.bin&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments>
      <segment bytes="16" number="1">pressure-seg-1@example.invalid</segment>
    </segments>
  </file>
</nzb>"#;
    let nzo_id = engine
        .add_nzb_bytes(
            "TopSecretRelease_DoNotLeak.nzb",
            nzb.as_bytes(),
            AddJobOptions {
                name: Some("TopSecretRelease_DoNotLeak".into()),
                pp: Some(PostProcessLevel::Download),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids
        .into_iter()
        .next()
        .unwrap();

    let dl_engine = Arc::clone(&engine);
    let dl_task = tokio::spawn(async move { dl_engine.download_next_job().await });

    tokio::time::timeout(Duration::from_secs(10), async {
        body_seen.notified().await;
        // Wait for the stream pressure probe (500ms period) to record an active sample.
        let polling = nzbrush_test_support::Poll::within(std::time::Duration::from_secs(30));
        loop {
            if !engine.download_pressure().is_empty() {
                break;
            }
            assert!(!polling.expired(), "condition did not settle");
            polling.retry().await;
        }
    })
    .await
    .expect("live download pressure sample should appear while BODY is gated");

    let active_body = scrape().await;
    let total_pressure_streams: usize = [
        "disk",
        "memory",
        "admission",
        "request_limit",
        "byte_limit",
        "awaiting_response",
        "tail",
        "draining",
        "handles",
        "unknown",
    ]
    .iter()
    .map(|sig| {
        find_metric_value(
            &active_body,
            &format!(r#"nzbrush_download_pressure_streams{{signal="{sig}"}} "#),
        )
        .parse::<usize>()
        .unwrap()
    })
    .sum();
    assert_eq!(
        total_pressure_streams, 1,
        "expected exactly 1 active pressure stream across canonical signals:\n{active_body}"
    );
    assert_eq!(
        find_metric_value(&active_body, "nzbrush_download_pressure_inflight_requests "),
        "1"
    );
    assert_eq!(
        find_metric_value(
            &active_body,
            "nzbrush_download_pressure_remaining_articles "
        ),
        "1"
    );

    // Ensure no job ID, job name, filename, secret key, or filesystem path leaks into /metrics.
    let tmp_path_str = tmp.path().to_string_lossy().to_string();
    for forbidden in [
        nzo_id.as_str(),
        "TopSecretRelease_DoNotLeak",
        "secret_payload.bin",
        "metrics-live-admin-key",
        tmp_path_str.as_str(),
    ] {
        assert!(
            !active_body.contains(forbidden),
            "Prometheus /metrics must never leak `{forbidden}`"
        );
    }

    // 3. Release NNTP BODY response, let download finish, and verify pressure returns to 0
    //    while first-byte EWMA latency becomes positive.
    release_body.notify_one();
    assert!(tokio::time::timeout(Duration::from_secs(10), dl_task)
        .await
        .expect("download finishes after release")
        .unwrap()
        .unwrap());

    let done_body = scrape().await;
    assert_eq!(
        find_metric_value(&done_body, "nzbrush_download_pressure_inflight_requests "),
        "0"
    );
    assert_eq!(
        find_metric_value(&done_body, "nzbrush_download_pressure_remaining_articles "),
        "0"
    );
    let ewma_secs: f64 = find_metric_value(
        &done_body,
        r#"nzbrush_server_first_byte_ewma_seconds{server="mock-primary"} "#,
    )
    .parse()
    .unwrap();
    assert!(
        ewma_secs > 0.0,
        "expected positive first-byte EWMA seconds after gated NNTP fetch, got {ewma_secs}"
    );

    api_handle.abort();
    nntp_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provider_quality_analytics_status_server_stats_and_metrics() {
    let payload_a = b"PRIMARY_PAYLOAD!";
    let payload_b = b"BACKUP_PAYLOAD_12345678901234567";
    let payload_c = b"BACKUP_ERR_FALLBACK_PAYLOAD_1234";
    let make_yenc = |data: &[u8], name: &str| {
        let crc = ieee_crc32(data);
        let enc: Vec<u8> = data.iter().map(|&b| b.wrapping_add(42)).collect();
        let mut out = format!("=ybegin line=128 size={} name={name}\r\n", data.len()).into_bytes();
        out.extend_from_slice(&enc);
        out.extend_from_slice(
            format!("\r\n=yend size={} crc32={crc:08x}\r\n.\r\n", data.len()).as_bytes(),
        );
        out
    };
    let yenc_a = make_yenc(payload_a, "a.bin");
    let yenc_b = make_yenc(payload_b, "b.bin");
    let yenc_c = make_yenc(payload_c, "c.bin");

    // Primary serves seg-a (222), returns 430 for seg-b, returns 500 for seg-c.
    let primary_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary_addr = primary_listener.local_addr().unwrap();
    let primary_task = tokio::spawn(async move {
        while let Ok((stream, _)) = primary_listener.accept().await {
            let yenc_a = yenc_a.clone();
            tokio::spawn(async move {
                let (read_half, mut write_half) = stream.into_split();
                let _ = write_half.write_all(b"200 primary ready\r\n").await;
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                loop {
                    line.clear();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let cmd = line.trim();
                    if cmd.eq_ignore_ascii_case("QUIT") {
                        let _ = write_half.write_all(b"205 bye\r\n").await;
                        break;
                    } else if cmd.to_ascii_uppercase().starts_with("GROUP ") {
                        let _ = write_half
                            .write_all(b"211 1 1 1 alt.binaries.test\r\n")
                            .await;
                    } else if cmd.contains("<qa-seg-a@example.invalid>") {
                        let _ = write_half
                            .write_all(b"222 0 <qa-seg-a@example.invalid> body\r\n")
                            .await;
                        let _ = write_half.write_all(&yenc_a).await;
                    } else if cmd.contains("<qa-seg-b@example.invalid>") {
                        let _ = write_half.write_all(b"430 No such article\r\n").await;
                    } else if cmd.contains("<qa-seg-c@example.invalid>") {
                        let _ = write_half.write_all(b"500 internal fault\r\n").await;
                    } else {
                        let _ = write_half.write_all(b"430 No such article\r\n").await;
                    }
                }
            });
        }
    });

    // Backup serves seg-b and seg-c cleanly.
    let backup_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backup_addr = backup_listener.local_addr().unwrap();
    let backup_task = tokio::spawn(async move {
        while let Ok((stream, _)) = backup_listener.accept().await {
            let yenc_b = yenc_b.clone();
            let yenc_c = yenc_c.clone();
            tokio::spawn(async move {
                let (read_half, mut write_half) = stream.into_split();
                let _ = write_half.write_all(b"200 backup ready\r\n").await;
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                loop {
                    line.clear();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let cmd = line.trim();
                    if cmd.eq_ignore_ascii_case("QUIT") {
                        let _ = write_half.write_all(b"205 bye\r\n").await;
                        break;
                    } else if cmd.to_ascii_uppercase().starts_with("GROUP ") {
                        let _ = write_half
                            .write_all(b"211 1 1 1 alt.binaries.test\r\n")
                            .await;
                    } else if cmd.contains("<qa-seg-b@example.invalid>") {
                        let _ = write_half
                            .write_all(b"222 0 <qa-seg-b@example.invalid> body\r\n")
                            .await;
                        let _ = write_half.write_all(&yenc_b).await;
                    } else if cmd.contains("<qa-seg-c@example.invalid>") {
                        let _ = write_half
                            .write_all(b"222 0 <qa-seg-c@example.invalid> body\r\n")
                            .await;
                        let _ = write_half.write_all(&yenc_c).await;
                    } else {
                        let _ = write_half.write_all(b"430 No such article\r\n").await;
                    }
                }
            });
        }
    });

    let tmp = tempfile::TempDir::new().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path());
    cfg.api_key = "qa-admin-key".into();
    cfg.servers = vec![
        ServerConfig {
            name: "qa-primary".into(),
            display_name: "Primary".into(),
            host: primary_addr.ip().to_string(),
            port: primary_addr.port(),
            connections: 1,
            priority: 0,
            enabled: true,
            ssl: false,
            timeout_secs: 15,
            articles_per_request: Some(1),
            ..Default::default()
        },
        ServerConfig {
            name: "qa-backup".into(),
            display_name: "Backup".into(),
            host: backup_addr.ip().to_string(),
            port: backup_addr.port(),
            connections: 1,
            priority: 1,
            optional: true,
            enabled: true,
            ssl: false,
            timeout_secs: 15,
            articles_per_request: Some(1),
            ..Default::default()
        },
        ServerConfig {
            name: "qa-idle".into(),
            display_name: "Idle".into(),
            host: "127.0.0.1".into(),
            port: 119,
            connections: 1,
            priority: 2,
            optional: true,
            enabled: false,
            ssl: false,
            timeout_secs: 15,
            ..Default::default()
        },
    ];
    let engine = NzbEngine::new(cfg).unwrap();
    let state = ApiState::new(Arc::clone(&engine));
    let (api_addr, api_handle) = crate::spawn_http_server_with_state(state, "127.0.0.1:0")
        .await
        .unwrap();
    let client = reqwest::Client::new();

    let nzb = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p@example.invalid" date="1700000000" subject="QA - &quot;a.bin&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="16" number="1">qa-seg-a@example.invalid</segment></segments>
  </file>
  <file poster="p@example.invalid" date="1700000000" subject="QA - &quot;b.bin&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="32" number="1">qa-seg-b@example.invalid</segment></segments>
  </file>
  <file poster="p@example.invalid" date="1700000000" subject="QA - &quot;c.bin&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="32" number="1">qa-seg-c@example.invalid</segment></segments>
  </file>
</nzb>"#;

    engine
        .add_nzb_bytes(
            "qa.nzb",
            nzb.as_bytes(),
            AddJobOptions {
                name: Some("QA".into()),
                pp: Some(PostProcessLevel::Download),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(engine.download_next_job().await.unwrap());

    // 1. Verify mode=fullstatus quality analytics fields
    let fullstatus: Value = client
        .get(format!("http://{api_addr}/api?mode=fullstatus&output=json"))
        .header("X-Api-Key", "qa-admin-key")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let servers = fullstatus["status"]["servers"].as_array().unwrap();
    let p_row = servers
        .iter()
        .find(|s| s["servername"] == "qa-primary")
        .unwrap();
    let b_row = servers
        .iter()
        .find(|s| s["servername"] == "qa-backup")
        .unwrap();
    let i_row = servers
        .iter()
        .find(|s| s["servername"] == "qa-idle")
        .unwrap();

    assert_eq!(p_row["articles_tried"], 3);
    assert_eq!(p_row["articles_success"], 1);
    assert_eq!(p_row["articles_missing"], 1);
    assert_eq!(p_row["articles_unclassified"], 0);
    assert_eq!(p_row["articles_failed"], 2);
    assert_eq!(p_row["articles_other_errors"], 1);
    assert_eq!(p_row["articles_transport_errors"], 1);
    assert_eq!(p_row["completion_rate_pct"], 33.33);
    assert_eq!(p_row["missing_rate_pct"], 33.33);
    assert_eq!(p_row["error_rate_pct"], 33.33);
    assert_eq!(p_row["unclassified_rate_pct"], 0.0);
    let p_bytes = p_row["bytes_total"].as_u64().unwrap();
    let b_bytes = b_row["bytes_total"].as_u64().unwrap();
    assert!(p_bytes > 0);
    assert!(b_bytes > p_bytes);
    let p_share = p_row["traffic_share_pct"].as_f64().unwrap();
    let b_share = b_row["traffic_share_pct"].as_f64().unwrap();
    assert!((p_share + b_share - 100.0).abs() <= 0.05);

    assert_eq!(b_row["articles_tried"], 2);
    assert_eq!(b_row["articles_success"], 2);
    assert_eq!(b_row["articles_missing"], 0);
    assert_eq!(b_row["articles_unclassified"], 0);
    assert_eq!(b_row["articles_failed"], 0);
    assert_eq!(b_row["articles_other_errors"], 0);
    assert_eq!(b_row["articles_transport_errors"], 0);
    assert_eq!(b_row["completion_rate_pct"], 100.0);
    assert_eq!(b_row["missing_rate_pct"], 0.0);
    assert_eq!(b_row["error_rate_pct"], 0.0);
    assert_eq!(b_row["unclassified_rate_pct"], 0.0);

    // Idle server with 0 attempts returns null rates and 0.0% traffic share
    assert_eq!(i_row["articles_tried"], 0);
    assert!(i_row["completion_rate_pct"].is_null());
    assert!(i_row["missing_rate_pct"].is_null());
    assert!(i_row["error_rate_pct"].is_null());
    assert!(i_row["unclassified_rate_pct"].is_null());
    assert_eq!(i_row["traffic_share_pct"], 0.0);

    // 2. Verify mode=server_stats exposes articles_missing, articles_unclassified, articles_other_errors & legacy alias
    let ss: Value = client
        .get(format!(
            "http://{api_addr}/api?mode=server_stats&output=json"
        ))
        .header("X-Api-Key", "qa-admin-key")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ss["servers"]["qa-primary"]["articles_missing"], 1);
    assert_eq!(ss["servers"]["qa-primary"]["articles_unclassified"], 0);
    assert_eq!(ss["servers"]["qa-primary"]["articles_other_errors"], 1);
    assert_eq!(ss["servers"]["qa-primary"]["articles_transport_errors"], 1);
    assert_eq!(ss["servers"]["qa-backup"]["articles_missing"], 0);
    assert_eq!(ss["servers"]["qa-backup"]["articles_unclassified"], 0);
    assert_eq!(ss["servers"]["qa-backup"]["articles_other_errors"], 0);
    assert_eq!(ss["servers"]["qa-backup"]["articles_transport_errors"], 0);

    // 3. Verify /metrics exposes split missing, error, and unclassified counters
    let metrics_body = client
        .get(format!("http://{api_addr}/metrics"))
        .header("X-Api-Key", "qa-admin-key")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(
        find_metric_value(
            &metrics_body,
            r#"nzbrush_provider_articles_missing_total{server="qa-primary"} "#
        ),
        "1"
    );
    assert_eq!(
        find_metric_value(
            &metrics_body,
            r#"nzbrush_provider_articles_errors_total{server="qa-primary"} "#
        ),
        "1"
    );
    assert_eq!(
        find_metric_value(
            &metrics_body,
            r#"nzbrush_provider_articles_unclassified_total{server="qa-primary"} "#
        ),
        "0"
    );
    assert_eq!(
        find_metric_value(
            &metrics_body,
            r#"nzbrush_provider_articles_missing_total{server="qa-backup"} "#
        ),
        "0"
    );
    assert_eq!(
        find_metric_value(
            &metrics_body,
            r#"nzbrush_provider_articles_errors_total{server="qa-backup"} "#
        ),
        "0"
    );
    assert_eq!(
        find_metric_value(
            &metrics_body,
            r#"nzbrush_provider_articles_unclassified_total{server="qa-backup"} "#
        ),
        "0"
    );

    api_handle.abort();
    primary_task.abort();
    backup_task.abort();
}

#[tokio::test]
async fn legacy_unclassified_article_failures_excluded_from_other_errors_and_metrics() {
    let tmp = tempfile::TempDir::new().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path());
    cfg.api_key = "legacy-qa-key".into();
    cfg.servers = vec![
        ServerConfig {
            name: "legacy-only".into(),
            display_name: "Legacy Only".into(),
            host: "127.0.0.1".into(),
            port: 119,
            connections: 1,
            priority: 0,
            enabled: false,
            ssl: false,
            ..Default::default()
        },
        ServerConfig {
            name: "legacy-mixed".into(),
            display_name: "Legacy Mixed".into(),
            host: "127.0.0.1".into(),
            port: 119,
            connections: 1,
            priority: 1,
            enabled: false,
            ssl: false,
            ..Default::default()
        },
    ];

    std::fs::create_dir_all(&cfg.admin_dir).unwrap();
    let store = StateStore::open(cfg.admin_dir.join("nzbrush_state.db")).unwrap();
    store
        .upsert_server_stats(&ServerStatsRecord {
            server_name: "legacy-only".into(),
            bytes_total: 4096,
            articles_tried: 10,
            articles_success: 8,
            articles_failed: 2,
            articles_missing: 0,
            articles_unclassified: 2,
            ..Default::default()
        })
        .unwrap();
    store
        .upsert_server_stats(&ServerStatsRecord {
            server_name: "legacy-mixed".into(),
            bytes_total: 2048,
            articles_tried: 10,
            articles_success: 5,
            articles_failed: 5,
            articles_missing: 1,
            articles_unclassified: 3,
            ..Default::default()
        })
        .unwrap();
    drop(store);

    let engine = NzbEngine::new(cfg).unwrap();
    let state = ApiState::new(Arc::clone(&engine));
    let (api_addr, api_handle) = crate::spawn_http_server_with_state(state, "127.0.0.1:0")
        .await
        .unwrap();
    let client = reqwest::Client::new();

    let fullstatus: Value = client
        .get(format!("http://{api_addr}/api?mode=fullstatus&output=json"))
        .header("X-Api-Key", "legacy-qa-key")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let servers = fullstatus["status"]["servers"].as_array().unwrap();
    let only = servers
        .iter()
        .find(|s| s["servername"] == "legacy-only")
        .unwrap();
    let mixed = servers
        .iter()
        .find(|s| s["servername"] == "legacy-mixed")
        .unwrap();

    assert_eq!(only["articles_failed"], 2);
    assert_eq!(only["articles_missing"], 0);
    assert_eq!(only["articles_unclassified"], 2);
    assert_eq!(only["articles_other_errors"], 0);
    assert_eq!(only["articles_transport_errors"], 0);
    assert_eq!(only["error_rate_pct"], 0.0);
    assert_eq!(only["unclassified_rate_pct"], 20.0);

    assert_eq!(mixed["articles_failed"], 5);
    assert_eq!(mixed["articles_missing"], 1);
    assert_eq!(mixed["articles_unclassified"], 3);
    assert_eq!(mixed["articles_other_errors"], 1);
    assert_eq!(mixed["articles_transport_errors"], 1);
    assert_eq!(mixed["missing_rate_pct"], 10.0);
    assert_eq!(mixed["error_rate_pct"], 10.0);
    assert_eq!(mixed["unclassified_rate_pct"], 30.0);

    let ss: Value = client
        .get(format!(
            "http://{api_addr}/api?mode=server_stats&output=json"
        ))
        .header("X-Api-Key", "legacy-qa-key")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ss["servers"]["legacy-only"]["articles_unclassified"], 2);
    assert_eq!(ss["servers"]["legacy-only"]["articles_other_errors"], 0);
    assert_eq!(ss["servers"]["legacy-only"]["articles_transport_errors"], 0);
    assert_eq!(ss["servers"]["legacy-mixed"]["articles_unclassified"], 3);
    assert_eq!(ss["servers"]["legacy-mixed"]["articles_other_errors"], 1);
    assert_eq!(
        ss["servers"]["legacy-mixed"]["articles_transport_errors"],
        1
    );

    let metrics_body = client
        .get(format!("http://{api_addr}/metrics"))
        .header("X-Api-Key", "legacy-qa-key")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics_body.contains(
        "# HELP nzbrush_provider_articles_errors_total Total non-430 article failures (protocol, transport, and decode errors) per provider."
    ));
    assert!(metrics_body.contains(
        "# HELP nzbrush_provider_articles_unclassified_total Legacy pre-upgrade article failures whose 430 vs error breakdown was not recorded."
    ));
    assert_eq!(
        find_metric_value(
            &metrics_body,
            r#"nzbrush_provider_articles_errors_total{server="legacy-only"} "#
        ),
        "0"
    );
    assert_eq!(
        find_metric_value(
            &metrics_body,
            r#"nzbrush_provider_articles_unclassified_total{server="legacy-only"} "#
        ),
        "2"
    );
    assert_eq!(
        find_metric_value(
            &metrics_body,
            r#"nzbrush_provider_articles_errors_total{server="legacy-mixed"} "#
        ),
        "1"
    );
    assert_eq!(
        find_metric_value(
            &metrics_body,
            r#"nzbrush_provider_articles_unclassified_total{server="legacy-mixed"} "#
        ),
        "3"
    );

    api_handle.abort();
}
