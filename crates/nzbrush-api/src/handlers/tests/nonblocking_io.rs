use super::{sample_nzb, test_history_record, TestApiHarness};
use crate::web_api::run_blocking_api;
use axum::http::StatusCode;
use nzbrush_engine::engine::AddJobOptions;
use serde_json::Value;

async fn seed_concurrent_fixture(api: &TestApiHarness) -> String {
    let subdir = api
        .engine
        .config_snapshot()
        .complete_dir
        .join("browse_child");
    std::fs::create_dir_all(&subdir).expect("create browse_dir child");

    let nzo_id = api
        .engine
        .add_nzb_bytes(
            "nonblocking_fixture.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions {
                name: Some("NonBlockingFixtureJob".into()),
                ..Default::default()
            },
        )
        .await
        .expect("add sample nzb")
        .nzo_ids[0]
        .clone();

    api.engine
        .upsert_history_record(&test_history_record(
            "hist_nonblocking_1",
            "NonBlockingHistoryItem",
            "Completed",
            1_700_000_500,
        ))
        .expect("seed history record");

    nzo_id
}

async fn assert_concurrent_offloaded_endpoints(api: &TestApiHarness, nzo_id: &str, prefix: &str) {
    let client = reqwest::Client::new();
    let metrics_url = format!("http://{}/metrics", api.host_port());
    let api_key = api.api_key.clone();

    let status_fut = api.get_json("mode=status");
    let fullstatus_fut = api.get_json("mode=fullstatus");
    let queue_fut = api.get_json("mode=queue");
    let history_fut = api.get_json("mode=history");
    let browse_fut = api.get_json("mode=browse_dir");
    let backup_db_name = format!("{prefix}_state.db");
    let backup_cfg_name = format!("{prefix}_config.toml");
    let backup_db_form = [("value", backup_db_name.as_str())];
    let backup_cfg_form = [("value", backup_cfg_name.as_str())];
    let get_files_params = [("value", nzo_id)];
    let backup_db_fut = api.post_form_json("mode=backup", &backup_db_form);
    let backup_cfg_fut = api.post_form_json("mode=backup_config", &backup_cfg_form);
    let get_files_fut = api.get_json_params("mode=get_files", &get_files_params);
    let server_stats_fut = api.get_json("mode=server_stats");
    let warnings_fut = api.get_json("mode=warnings");
    let rss_items_fut = api.get_json("mode=rss_items");
    let ui_prefs_fut = api.get_json("mode=get_ui_prefs");
    let metrics_fut = async {
        let resp = client
            .get(&metrics_url)
            .header("X-Api-Key", &api_key)
            .send()
            .await
            .expect("GET /metrics");
        let status = resp.status();
        let body = resp.text().await.expect("read /metrics body");
        (status, body)
    };

    let (
        status_json,
        fullstatus_json,
        queue_json,
        history_json,
        browse_json,
        backup_db_json,
        backup_cfg_json,
        get_files_json,
        server_stats_json,
        warnings_json,
        rss_items_json,
        ui_prefs_json,
        (metrics_status, metrics_body),
    ) = tokio::join!(
        status_fut,
        fullstatus_fut,
        queue_fut,
        history_fut,
        browse_fut,
        backup_db_fut,
        backup_cfg_fut,
        get_files_fut,
        server_stats_fut,
        warnings_fut,
        rss_items_fut,
        ui_prefs_fut,
        metrics_fut,
    );

    assert!(status_json["status"].is_object());
    assert!(status_json["status"]["queue_count"].as_u64().unwrap_or(0) >= 1);
    assert!(status_json["status"]["diagnostics"].is_null());

    assert!(fullstatus_json["status"].is_object());
    assert!(fullstatus_json["status"]["diagnostics"].is_object());
    assert!(fullstatus_json["status"]["download_pressure"].is_array());

    assert!(queue_json["queue"].is_object());
    assert!(queue_json["queue"]["noofslots"].as_u64().unwrap_or(0) >= 1);
    assert!(queue_json["queue"]["slots"].is_array());

    assert!(history_json["history"].is_object());
    assert!(history_json["history"]["noofslots"].as_u64().unwrap_or(0) >= 1);
    assert!(history_json["history"]["slots"].is_array());

    assert_eq!(browse_json["status"], Value::Bool(true));
    let dirs = browse_json["directories"]
        .as_array()
        .expect("browse_dir directories array");
    assert!(
        dirs.iter()
            .any(|entry| entry["name"].as_str() == Some("browse_child")),
        "expected browse_child in {dirs:?}"
    );

    assert_eq!(backup_db_json["status"], Value::Bool(true));
    assert_eq!(backup_db_json["scope"], "state_database");
    assert_eq!(backup_db_json["redacted"], Value::Bool(true));
    let db_path = backup_db_json["path"].as_str().expect("backup db path");
    assert!(std::path::Path::new(db_path).is_file());

    assert_eq!(backup_cfg_json["status"], Value::Bool(true));
    assert_eq!(backup_cfg_json["scope"], "config_toml");
    assert_eq!(backup_cfg_json["redacted"], Value::Bool(true));
    let cfg_path = backup_cfg_json["path"].as_str().expect("backup cfg path");
    assert!(std::path::Path::new(cfg_path).is_file());

    let files = get_files_json["files"].as_array().expect("files array");
    assert_eq!(files.len(), 3);

    assert!(server_stats_json["servers"].is_object());
    assert!(warnings_json["warnings"].is_array());
    assert_eq!(rss_items_json["status"], Value::Bool(true));
    assert!(rss_items_json["items"].is_array());
    assert_eq!(ui_prefs_json["status"], Value::Bool(true));
    assert!(ui_prefs_json["prefs"].is_object());

    assert_eq!(metrics_status, StatusCode::OK);
    assert!(metrics_body.contains("nzbrush_sqlite_main_bytes"));
    assert!(metrics_body.contains("nzbrush_free_disk_bytes"));
}

#[tokio::test]
async fn offloaded_handlers_succeed_concurrently_on_current_thread_runtime() {
    let api = TestApiHarness::new(false).await;
    let nzo_id = seed_concurrent_fixture(&api).await;

    assert_concurrent_offloaded_endpoints(&api, &nzo_id, "ct").await;

    // Verify offloaded write handlers (set_ui_prefs, queue mutation, restore_config) preserve contracts.
    let set_prefs = api
        .post_form_json(
            "mode=set_ui_prefs",
            &[("prefs", r#"{"density":"compact"}"#)],
        )
        .await;
    assert_eq!(set_prefs["status"], Value::Bool(true));
    assert_eq!(set_prefs["prefs"]["density"], "compact");

    let set_pw = api
        .post_form_json(
            "mode=queue",
            &[
                ("name", "set_password"),
                ("value", &nzo_id),
                ("value2", "topsecret"),
            ],
        )
        .await;
    assert_eq!(set_pw["status"], Value::Bool(true));

    let restore_cfg = api
        .post_form_json(
            "mode=restore_config",
            &[("value", "ct_config.toml"), ("preserve_keys", "1")],
        )
        .await;
    assert_eq!(restore_cfg["status"], Value::Bool(true));
    assert_eq!(restore_cfg["scope"], "config_toml");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offloaded_handlers_succeed_concurrently_on_multi_thread_runtime() {
    let api = TestApiHarness::new(false).await;
    let nzo_id = seed_concurrent_fixture(&api).await;

    let ((), ()) = tokio::join!(
        assert_concurrent_offloaded_endpoints(&api, &nzo_id, "mt_a"),
        assert_concurrent_offloaded_endpoints(&api, &nzo_id, "mt_b"),
    );
}

#[tokio::test]
async fn run_blocking_api_maps_join_error_to_500_json() {
    let (status, payload) = run_blocking_api("synthetic_panic", || {
        panic!("simulated blocking task failure");
    })
    .await;

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(payload["status"], Value::Bool(false));
    assert!(payload["error"]
        .as_str()
        .unwrap_or_default()
        .contains("synthetic_panic"));
}
