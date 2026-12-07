use super::tests::setup_test_api;
use crate::spawn_http_server;
use nzbrush_core::{config::Config, state::HistoryRecord};
use nzbrush_engine::engine::NzbEngine;
use serde_json::{json, Value};
use std::time::Duration;

async fn call(base: &str, query: &str) -> Value {
    reqwest::get(format!("{base}?apikey=test-api-key&{query}"))
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap()
}

#[tokio::test]
async fn sabconnect_history_and_notification_contract_under_url_base() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path());
    cfg.url_base = "/nzb/".into();
    cfg.api_key = "test-api-key".into();
    let engine = NzbEngine::new(cfg).unwrap();
    let (addr, task) = spawn_http_server(engine.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let ordinary = format!("http://{addr}/nzb/api");
    let extension = format!("http://{addr}/nzb/sabconnect/api");
    let now = jiff::Timestamp::now().as_second();
    for (i, (name, archive, status)) in [
        ("recent", false, "Completed"),
        ("archived", true, "Completed"),
        ("missing", false, "Failed"),
    ]
    .into_iter()
    .enumerate()
    {
        let rec = HistoryRecord {
            nzo_id: format!("job-{i}"),
            name: name.into(),
            nzb_name: format!("{name}.nzb"),
            category: "tv".into(),
            pp: "D".into(),
            script: String::new(),
            status: status.into(),
            fail_message: if status == "Failed" {
                "Missing articles".into()
            } else {
                String::new()
            },
            bytes: 1024,
            storage: String::new(),
            path: String::new(),
            completed: now - i as i64,
            download_time: 1,
            postproc_time: 0,
            archived: archive,
            stage_log: vec![],
            retry_count: 0,
            password: None,
            failure_url: None,
            content_hash: String::new(),
        };
        engine.upsert_history_record(&rec).unwrap();
    }
    let names = |value: &Value| {
        value["history"]["slots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["name"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let mixed = call(&extension, "mode=history&archive=1&start=0&limit=10").await;
    assert_eq!(names(&mixed), ["recent", "archived", "missing"]);
    let page = call(&extension, "mode=history&archive=1&start=1&limit=1").await;
    assert_eq!(names(&page), ["archived"]);
    assert_eq!(page["history"]["noofslots"], 3);
    assert_eq!(
        names(&call(&ordinary, "mode=history&archive=1").await),
        ["archived"]
    );
    let notifications = call(&extension, "mode=history&limit=10").await;
    assert_eq!(names(&notifications), ["recent", "missing"]);
    let slots = &notifications["history"]["slots"];
    assert_eq!(slots[0]["completed"], now);
    assert_eq!(slots[0]["status"], "Completed");
    assert_eq!(slots[0]["category"], "tv");
    assert_eq!(slots[1]["status"], "Failed");
    assert_eq!(slots[1]["fail_message"], "Missing articles");
    let unauthorized = reqwest::get(format!("{extension}?mode=history&apikey=incorrect"))
        .await
        .unwrap();
    assert_eq!(unauthorized.status(), 401);
    task.abort();
}

#[tokio::test]
async fn sabconnect_timed_pause_and_cancel() {
    let (_tmp, _engine, base, task) = setup_test_api(false).await;
    let base = base.replace("/api", "/sabconnect/api");
    for cancel in ["0", "", "invalid"] {
        assert_eq!(
            call(&base, "mode=config&name=set_pause&value=15").await,
            json!({"status": true})
        );
        let queue = call(&base, "mode=queue").await;
        assert_eq!(queue["queue"]["paused"], true);
        let time = queue["queue"]["pause_int"].as_str().unwrap();
        assert!(time.starts_with("14:") || time == "15:00", "{time}");
        assert_eq!(
            call(&base, &format!("mode=config&name=set_pause&value={cancel}")).await["status"],
            true
        );
        let queue = call(&base, "mode=queue").await;
        assert_eq!(queue["queue"]["paused"], false);
    }
    task.abort();
}

#[tokio::test]
async fn sabconnect_shutdown_acknowledges_then_closes_listener() {
    let (_tmp, engine, base, task) = setup_test_api(false).await;
    let base = base.replace("/api", "/sabconnect/api");
    assert_eq!(call(&base, "mode=shutdown").await["status"], true);
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), engine.wait_for_shutdown())
        .await
        .unwrap();
    assert!(!engine.restart_requested());
    assert!(reqwest::get(format!("{base}?mode=version")).await.is_err());
}

#[test]
fn sabconnect_speed_with_client_suffix() {
    for (rate, label) in [
        (0.0, "0B/s"),
        (512.0, "512B/s"),
        (1536.0, "1.5 KB/s"),
        (1_048_576.0, "1.00 MB/s"),
    ] {
        assert_eq!(format!("{}B/s", super::format_speed(rate)), label);
    }
}
