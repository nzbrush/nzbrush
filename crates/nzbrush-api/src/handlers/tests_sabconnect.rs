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
    cfg.config_lock = true;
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
    assert_eq!(call(&ordinary, "mode=queue").await["queue"]["speed"], "0 B");
    assert_eq!(call(&extension, "mode=queue").await["queue"]["speed"], "0");
    let mixed = call(&extension, "mode=history&archive=1&start=0&limit=10").await;
    assert_eq!(names(&mixed), ["recent", "archived", "missing"]);
    let page = call(&extension, "mode=history&archive=1&start=1&limit=1").await;
    assert_eq!(names(&page), ["archived"]);
    assert_eq!(page["history"]["noofslots"], 3);
    assert_eq!(page["history"]["total_bytes"], 3072);
    let empty = call(&extension, "mode=history&archive=1&start=20&limit=1").await;
    assert!(names(&empty).is_empty());
    assert_eq!(empty["history"]["noofslots_total"], 3);
    assert_eq!(empty["history"]["last_history_update"], now);
    let filtered = call(
        &extension,
        "mode=history&archive=1&failed_only=1&cat=tv&search=missing",
    )
    .await;
    assert_eq!(names(&filtered), ["missing"]);
    assert_eq!(filtered["history"]["noofslots_total"], 3);
    assert_eq!(filtered["history"]["total_bytes"], 1024);
    let locked = reqwest::get(format!(
        "{extension}?mode=config&name=set_pause&value=15&apikey=test-api-key"
    ))
    .await
    .unwrap();
    assert_eq!(locked.status(), 403);
    assert_eq!(
        call(&extension, "mode=queue").await["queue"]["paused"],
        false
    );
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
    // Insert in reverse ID order, with the same completion second on both pages.
    for id in ["job-2", "job-1", "job-0"] {
        let mut rec = engine.get_history_item(id).unwrap().unwrap();
        rec.completed = now;
        engine.upsert_history_record(&rec).unwrap();
    }
    for url in [&ordinary, &extension] {
        for (start, name) in [(0, "recent"), (1, "missing")] {
            let query = format!("mode=history&archive=0&cat=tv&start={start}&limit=1");
            assert_eq!(names(&call(url, &query).await), [name]);
        }
    }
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
    for cancel in ["0", "", "invalid", "15.5", "-1"] {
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
    call(&base, "mode=config&name=set_pause&value=1").await;
    for value in ["525601", "18446744073709551616"] {
        let url = format!("{base}?mode=config&name=set_pause&value={value}&apikey=test-api-key");
        assert_eq!(reqwest::get(url).await.unwrap().status(), 400);
        assert_eq!(call(&base, "mode=queue").await["queue"]["paused"], true);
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
        assert_eq!(
            format!("{}B/s", super::queue::queue_speed(rate, true)),
            label
        );
    }
}

#[tokio::test]
async fn set_pause_through_trusted_proxy_obeys_exposure_key_and_lock() {
    use nzbrush_core::config::InetExposure::*;
    let (_tmp, engine, base, task) = setup_test_api(false).await;
    let base = base.replace("/api", "/sabconnect/api");
    let client = reqwest::Client::new();
    let remote = |req: reqwest::RequestBuilder| req.header("X-Forwarded-For", "203.0.113.15");
    engine.update_config(|cfg| {
        cfg.xff_trusted_hosts = vec!["127.0.0.1".into()];
        cfg.nzb_key = "add-only-key".into();
    });
    for (level, allowed) in [
        (LocalOnly, false),
        (AddNzb, false),
        (ApiOnly, true),
        (FullApi, true),
        (FullWebNoConfig, true),
        (FullWeb, true),
    ] {
        engine.update_config(|cfg| cfg.inet_exposure = level);
        let req = client.get(&base).query(&[
            ("mode", "config"),
            ("name", "set_pause"),
            ("value", "1"),
            ("apikey", "test-api-key"),
        ]);
        let resp = remote(req).send().await.unwrap();
        assert_eq!(
            resp.status().as_u16(),
            if allowed { 200 } else { 403 },
            "{level:?}"
        );
        assert_eq!(engine.is_global_paused(), allowed);
        engine.resume_global().await;
    }
    engine.update_config(|cfg| cfg.inet_exposure = FullWebNoConfig);
    let config_url = format!("{base}?mode=config&apikey=test-api-key");
    let form = |name| {
        client
            .post(&config_url)
            .form(&[("name", name), ("value", "15")])
    };
    assert_eq!(
        remote(form("set_pause")).send().await.unwrap().status(),
        200
    );
    assert!(engine.is_global_paused());
    engine.resume_global().await;
    assert_eq!(
        remote(form("speedlimit")).send().await.unwrap().status(),
        403
    );
    let limited = format!("{base}?mode=config&name=set_pause&value=1&apikey=add-only-key");
    assert_eq!(
        remote(client.get(limited)).send().await.unwrap().status(),
        403
    );
    engine.update_config(|cfg| cfg.config_lock = true);
    assert_eq!(
        remote(form("set_pause")).send().await.unwrap().status(),
        403
    );
    assert!(!engine.is_global_paused());
    let ordinary = format!("{base}?mode=pause&apikey=test-api-key");
    assert_eq!(
        remote(client.get(ordinary)).send().await.unwrap().status(),
        200
    );
    assert!(engine.is_global_paused());
    task.abort();
}
