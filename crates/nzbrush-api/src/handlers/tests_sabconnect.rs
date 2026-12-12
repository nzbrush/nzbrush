use super::tests::setup_test_api;
use crate::spawn_http_server;
use nzbrush_core::{
    config::Config,
    state::{HistoryRecord, JobPerfTelemetry},
};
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
            perf_telemetry: None,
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
    assert_eq!(
        empty["history"]["last_history_update"],
        engine.history_update_seq()
    );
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

/// Jobs past their transfer leave the Queue and lead History on both endpoints under a URL
/// base: waiting rows read `Queued`, filters and paging run over the merged list, `ppslots`
/// counts matching active rows before slicing, and `last_history_update` moves with stages.
#[tokio::test]
async fn active_postproc_rows_merge_into_history_on_both_endpoints() {
    use nzbrush_core::state::JobStatus;
    use nzbrush_engine::engine::AddJobOptions;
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
    for (i, status) in ["Completed", "Failed"].into_iter().enumerate() {
        let rec = HistoryRecord {
            nzo_id: format!("final-{i}"),
            name: format!("final{i}"),
            nzb_name: format!("final{i}.nzb"),
            category: "tv".into(),
            pp: "D".into(),
            script: String::new(),
            status: status.into(),
            fail_message: String::new(),
            bytes: 1024,
            storage: String::new(),
            path: String::new(),
            completed: now - i as i64,
            download_time: 1,
            postproc_time: 1,
            archived: false,
            stage_log: vec![],
            retry_count: 0,
            password: None,
            failure_url: None,
            content_hash: String::new(),
            perf_telemetry: None,
        };
        engine.upsert_history_record(&rec).unwrap();
    }
    let mut ids = Vec::new();
    for i in 0..4 {
        let nzb = super::tests::sample_nzb()
            .replace("@example.invalid", &format!("-{i}@example.invalid"));
        let opts = AddJobOptions {
            name: Some(format!("active{i}")),
            category: Some("*".into()),
            ..Default::default()
        };
        let out = engine
            .add_nzb_bytes(&format!("active{i}.nzb"), nzb.as_bytes(), opts)
            .await
            .unwrap();
        ids.push(out.nzo_ids[0].clone());
    }
    // ids[0..2] wait for PP, ids[2] is extracting, ids[3] is still downloader work.
    for (id, status) in [
        (&ids[0], JobStatus::Verifying),
        (&ids[1], JobStatus::Verifying),
        (&ids[2], JobStatus::Unpacking),
    ] {
        let mut job = engine.get_job(id).unwrap().unwrap();
        job.status = status;
        engine.update_job_record(&job).unwrap();
    }
    let slot_ids = |v: &Value, key: &str| -> Vec<String> {
        v[key]["slots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["nzo_id"].as_str().unwrap().to_owned())
            .collect()
    };
    for url in [&ordinary, &extension] {
        let queue = call(url, "mode=queue").await;
        assert_eq!(slot_ids(&queue, "queue"), [ids[3].clone()], "{url}");
        assert_eq!(queue["queue"]["noofslots_total"], 1);
        assert_eq!(queue["queue"]["pp_waiting"], 2);

        let all = call(url, "mode=history").await;
        let h = &all["history"];
        assert_eq!(h["ppslots"], 3, "{url}");
        assert_eq!(h["noofslots"], 5);
        assert_eq!(h["total_bytes"], 2048, "active rows carry no final bytes");
        let statuses: Vec<_> = h["slots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["status"].clone())
            .collect();
        assert_eq!(
            statuses,
            ["Queued", "Queued", "Extracting", "Completed", "Failed"]
        );
        assert_eq!(h["slots"][0]["loaded"], false);
        assert_eq!(h["slots"][0]["retry"], false);

        // A page straddling the active/final boundary keeps whole-query counts.
        let page = call(url, "mode=history&start=2&limit=2").await;
        assert_eq!(slot_ids(&page, "history"), [ids[2].as_str(), "final-0"]);
        assert_eq!(page["history"]["ppslots"], 3);
        assert_eq!(page["history"]["noofslots"], 5);
        let tail = call(url, "mode=history&start=4&limit=5").await;
        assert_eq!(slot_ids(&tail, "history"), ["final-1"]);

        let failed = call(url, "mode=history&failed_only=1").await;
        assert_eq!(slot_ids(&failed, "history"), ["final-1"]);
        assert_eq!(failed["history"]["ppslots"], 0);
        let by_id = call(url, &format!("mode=history&nzo_ids={},final-0", ids[1])).await;
        assert_eq!(slot_ids(&by_id, "history"), [ids[1].as_str(), "final-0"]);
        assert_eq!(by_id["history"]["ppslots"], 1);
        let waiting = call(url, "mode=history&status=Queued").await;
        assert_eq!(
            slot_ids(&waiting, "history"),
            [ids[0].clone(), ids[1].clone()]
        );
        let tv = call(url, "mode=history&cat=tv").await;
        assert_eq!(tv["history"]["ppslots"], 0);
        assert_eq!(tv["history"]["noofslots"], 2);
        let search = call(url, "mode=history&search=active2").await;
        assert_eq!(slot_ids(&search, "history"), [ids[2].clone()]);
    }
    // An explicit archive query lists archived rows only; sabconnect++'s archive view is
    // the mixed list and keeps the active rows in front.
    let archived = call(&ordinary, "mode=history&archive=1").await;
    assert_eq!(archived["history"]["ppslots"], 0);
    assert_eq!(archived["history"]["noofslots"], 0);
    let mixed = call(&extension, "mode=history&archive=1&limit=4").await;
    assert_eq!(mixed["history"]["ppslots"], 3);
    assert_eq!(slot_ids(&mixed, "history")[3], "final-0");

    // The update marker answers "unchanged" and moves on every PP stage change.
    let seq = call(&ordinary, "mode=history").await["history"]["last_history_update"]
        .as_i64()
        .unwrap();
    for url in [&ordinary, &extension] {
        let same = call(url, &format!("mode=history&last_history_update={seq}")).await;
        assert_eq!(same, json!({ "history": false }));
    }
    let mut job = engine.get_job(&ids[2]).unwrap().unwrap();
    job.status = JobStatus::Moving;
    engine.update_job_record(&job).unwrap();
    let moved = call(
        &extension,
        &format!("mode=history&last_history_update={seq}"),
    )
    .await;
    assert!(moved["history"]["last_history_update"].as_i64().unwrap() > seq);
    assert_eq!(moved["history"]["slots"][2]["status"], "Moving");
    // Same-status writes (progress) leave it alone.
    let seq = moved["history"]["last_history_update"].as_i64().unwrap();
    engine.update_job_record(&job).unwrap();
    assert_eq!(engine.history_update_seq(), seq);
    // Leaving PP moves it again.
    job.status = JobStatus::Completed;
    engine.update_job_record(&job).unwrap();
    assert!(engine.history_update_seq() > seq);
    task.abort();
}

#[tokio::test]
async fn cancel_pp_and_retry_answer_alike_on_both_endpoints_under_url_base() {
    use nzbrush_core::state::JobStatus;
    use nzbrush_engine::engine::AddJobOptions;
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path());
    cfg.url_base = "/nzb/".into();
    cfg.api_key = "test-api-key".into();
    let engine = NzbEngine::new(cfg).unwrap();
    let (addr, task) = spawn_http_server(engine.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    engine.pause_global(None).await;
    engine.pause_pp();
    let id = engine
        .add_nzb_bytes(
            "waiting.nzb",
            super::tests::sample_nzb().as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let mut job = engine.get_job(&id).unwrap().unwrap();
    job.status = JobStatus::Verifying;
    job.paused = false;
    engine.update_job_record(&job).unwrap();
    let not_found = json!({"status": false, "error": "item does not exist"});
    for path in ["/nzb/api", "/nzb/sabconnect/api"] {
        let url = format!("http://{addr}{path}");
        assert_eq!(call(&url, "mode=cancel_pp").await, not_found, "{path}");
        assert_eq!(
            call(
                &url,
                &format!("mode=cancel_pp&value={id},NZBrush_nzo_bogus")
            )
            .await,
            json!({"status": true, "nzo_ids": [id]}),
            "{path}"
        );
        assert_eq!(call(&url, "mode=retry").await, not_found, "{path}");
        assert_eq!(
            call(&url, "mode=retry_all").await,
            json!({"status": []}),
            "{path}"
        );
        let history = call(&url, "mode=history").await;
        assert_eq!(history["history"]["ppslots"], 1, "{path}");
        assert_eq!(history["history"]["slots"][0]["nzo_id"], id.as_str());
        assert_eq!(history["history"]["slots"][0]["status"], "Queued");
    }
    // A waiting job is reported but left alone.
    assert_eq!(
        engine.get_job(&id).unwrap().unwrap().status,
        JobStatus::Verifying
    );
    task.abort();
}

#[tokio::test]
async fn history_api_exposes_additive_perf_telemetry_preserving_sabnzbd_seconds() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path());
    cfg.url_base = "/nzb/".into();
    cfg.api_key = "test-api-key".into();
    let engine = NzbEngine::new(cfg).unwrap();
    let (addr, task) = spawn_http_server(engine.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let now = jiff::Timestamp::now().as_second();

    let telemetry = JobPerfTelemetry {
        last_article_received_ms: Some(1840),
        last_request_finished_ms: Some(1845),
        network_drain_ms: 5,
        download_drain_ms: 12,
        supplemental_par2_download_ms: 65,
        disk_write_wait_ms: 28,
        disk_write_p95_ms: 4,
        db_commit_ms: 9,
        direct_unpack_ms: 310,
        direct_unpack_drain_ms: 95,
        direct_unpack_queued_peak_vols: 3,
        direct_unpack_queued_peak_bytes: 1_572_864,
        direct_unpack_bytes_per_sec: 8_250_000,
        par2_verify_ms: 14,
        par2_reread_bytes: 0,
        par2_repair_ms: 0,
        unpack_ms: 0,
        publish_ms: 7,
        script_ms: 0,
        publish_method: Some("direct_unpack_dir_rename".into()),
        postproc_total_ms: 86,
        time_to_complete_ms: Some(116),
        time_to_complete_wall_ms: Some(181),
    };

    engine
        .upsert_history_record(&HistoryRecord {
            nzo_id: "job-with-perf".into(),
            name: "perf_job".into(),
            nzb_name: "perf_job.nzb".into(),
            category: "tv".into(),
            pp: "D".into(),
            script: String::new(),
            status: "Completed".into(),
            fail_message: String::new(),
            bytes: 4 * 1024 * 1024,
            storage: "/tmp/complete/perf_job".into(),
            path: "/tmp/incomplete/perf_job".into(),
            completed: now,
            download_time: 2,
            postproc_time: 1,
            archived: false,
            stage_log: vec![],
            retry_count: 0,
            password: None,
            failure_url: None,
            content_hash: String::new(),
            perf_telemetry: Some(telemetry.clone()),
        })
        .unwrap();

    engine
        .upsert_history_record(&HistoryRecord {
            nzo_id: "job-legacy".into(),
            name: "legacy_job".into(),
            nzb_name: "legacy_job.nzb".into(),
            category: "tv".into(),
            pp: "D".into(),
            script: String::new(),
            status: "Completed".into(),
            fail_message: String::new(),
            bytes: 1024,
            storage: String::new(),
            path: String::new(),
            completed: now - 10,
            download_time: 5,
            postproc_time: 0,
            archived: false,
            stage_log: vec![],
            retry_count: 0,
            password: None,
            failure_url: None,
            content_hash: String::new(),
            perf_telemetry: None,
        })
        .unwrap();

    for path in ["/nzb/api", "/nzb/sabconnect/api"] {
        let url = format!("http://{addr}{path}");
        let resp = call(&url, "mode=history&limit=10").await;
        let slots = resp["history"]["slots"].as_array().unwrap();
        assert_eq!(slots.len(), 2, "{path}");

        let s_perf = &slots[0];
        assert_eq!(s_perf["nzo_id"], "job-with-perf");
        assert_eq!(s_perf["download_time"], 2);
        assert_eq!(s_perf["postproc_time"], 1);
        assert_eq!(s_perf["postproc_time_ms"], 86);
        assert_eq!(s_perf["time_to_complete_ms"], 116);
        assert_eq!(
            s_perf["perf_telemetry"]["publish_method"],
            "direct_unpack_dir_rename"
        );
        assert_eq!(
            s_perf["perf_telemetry"]["supplemental_par2_download_ms"],
            65
        );
        assert_eq!(
            s_perf["perf_telemetry"]["direct_unpack_queued_peak_vols"],
            3
        );
        assert_eq!(s_perf["perf_telemetry"]["time_to_complete_wall_ms"], 181);
        let parsed: JobPerfTelemetry =
            serde_json::from_value(s_perf["perf_telemetry"].clone()).unwrap();
        assert_eq!(parsed, telemetry);

        let s_legacy = &slots[1];
        assert_eq!(s_legacy["nzo_id"], "job-legacy");
        assert_eq!(s_legacy["download_time"], 5);
        assert_eq!(s_legacy["postproc_time"], 0);
        assert!(s_legacy.get("perf_telemetry").is_none());
        assert!(s_legacy.get("postproc_time_ms").is_none());
        assert!(s_legacy.get("time_to_complete_ms").is_none());
    }

    task.abort();
}
