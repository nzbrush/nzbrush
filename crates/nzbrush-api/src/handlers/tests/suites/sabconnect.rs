use super::super::{sample_nzb, test_history_record, TestApiHarness};
use nzbrush_core::state::{JobPerfTelemetry, JobStatus};
use nzbrush_engine::engine::AddJobOptions;
use serde_json::{json, Value};
use std::time::Duration;

#[tokio::test]
async fn sabconnect_history_and_notification_contract_under_url_base() {
    let api = TestApiHarness::with_url_base("/nzb/", true).await;
    let engine = &api.engine;
    let ordinary = api.api_client();
    let extension = api.sabconnect();
    let now = jiff::Timestamp::now().as_second();
    for (i, (name, archive, status)) in [
        ("recent", false, "Completed"),
        ("archived", true, "Completed"),
        ("missing", false, "Failed"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut rec = test_history_record(&format!("job-{i}"), name, status, now - i as i64);
        rec.category = "tv".into();
        if status == "Failed" {
            rec.fail_message = "Missing articles".into();
        }
        rec.bytes = 1024;
        rec.archived = archive;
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
    assert_eq!(
        ordinary.get_json("mode=queue").await["queue"]["speed"],
        "0 B"
    );
    assert_eq!(
        extension.get_json("mode=queue").await["queue"]["speed"],
        "0"
    );
    let mixed = extension
        .get_json("mode=history&archive=1&start=0&limit=10")
        .await;
    assert_eq!(names(&mixed), ["recent", "archived", "missing"]);
    let page = extension
        .get_json("mode=history&archive=1&start=1&limit=1")
        .await;
    assert_eq!(names(&page), ["archived"]);
    assert_eq!(page["history"]["noofslots"], 3);
    assert_eq!(page["history"]["total_bytes"], 3072);
    let empty = extension
        .get_json("mode=history&archive=1&start=20&limit=1")
        .await;
    assert!(names(&empty).is_empty());
    assert_eq!(empty["history"]["noofslots_total"], 3);
    assert_eq!(
        empty["history"]["last_history_update"],
        engine.history_update_seq()
    );
    let filtered = extension
        .get_json("mode=history&archive=1&failed_only=1&cat=tv&search=missing")
        .await;
    assert_eq!(names(&filtered), ["missing"]);
    assert_eq!(filtered["history"]["noofslots_total"], 3);
    assert_eq!(filtered["history"]["total_bytes"], 1024);
    assert_eq!(
        extension
            .get_status("mode=config&name=set_pause&value=15")
            .await,
        403
    );
    assert_eq!(
        extension.get_json("mode=queue").await["queue"]["paused"],
        false
    );
    assert_eq!(
        names(&ordinary.get_json("mode=history&archive=1").await),
        ["archived"]
    );
    let notifications = extension.get_json("mode=history&limit=10").await;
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
    for ep in [&ordinary, &extension] {
        for (start, name) in [(0, "recent"), (1, "missing")] {
            let query = format!("mode=history&archive=0&cat=tv&start={start}&limit=1");
            assert_eq!(names(&ep.get_json(&query).await), [name]);
        }
    }
    assert_eq!(
        extension.get_status("mode=history&apikey=incorrect").await,
        401
    );
}

#[tokio::test]
async fn sabconnect_timed_pause_and_cancel() {
    let api = TestApiHarness::new(false).await;
    let ext = api.sabconnect();
    for cancel in ["0", "", "invalid", "15.5", "-1"] {
        assert_eq!(
            ext.get_json("mode=config&name=set_pause&value=15").await,
            json!({"status": true})
        );
        let queue = ext.get_json("mode=queue").await;
        assert_eq!(queue["queue"]["paused"], true);
        let time = queue["queue"]["pause_int"].as_str().unwrap();
        assert!(time.starts_with("14:") || time == "15:00", "{time}");
        assert_eq!(
            ext.get_json(&format!("mode=config&name=set_pause&value={cancel}"))
                .await["status"],
            true
        );
        assert_eq!(ext.get_json("mode=queue").await["queue"]["paused"], false);
    }
    ext.get_json("mode=config&name=set_pause&value=1").await;
    for value in ["525601", "18446744073709551616"] {
        assert_eq!(
            ext.get_status(&format!("mode=config&name=set_pause&value={value}"))
                .await,
            400
        );
        assert_eq!(ext.get_json("mode=queue").await["queue"]["paused"], true);
    }
}

#[tokio::test]
async fn sabconnect_shutdown_acknowledges_then_closes_listener() {
    let mut api = TestApiHarness::new(false).await;
    let ext = api.sabconnect();
    let task = api.take_server_handle();
    assert_eq!(ext.get_json("mode=shutdown").await["status"], true);
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), api.engine.wait_for_shutdown())
        .await
        .unwrap();
    assert!(!api.engine.restart_requested());
    assert!(ext.raw_get("mode=version").send().await.is_err());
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
            format!("{}B/s", crate::handlers::queue::queue_speed(rate, true)),
            label
        );
    }
}

#[tokio::test]
async fn set_pause_through_trusted_proxy_obeys_exposure_key_and_lock() {
    use nzbrush_core::config::InetExposure::*;
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    let ext = api.sabconnect();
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
        let resp = remote(ext.authed_get("mode=config&name=set_pause&value=1"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            if allowed { 200 } else { 403 },
            "{level:?}"
        );
        assert_eq!(engine.is_global_paused(), allowed);
        engine.resume_global().await;
    }
    engine.update_config(|cfg| cfg.inet_exposure = FullWebNoConfig);
    let form = |name| {
        ext.authed_post("mode=config")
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
    assert_eq!(
        remote(ext.authed_get("mode=config&name=set_pause&value=1&apikey=add-only-key"))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    engine.update_config(|cfg| cfg.config_lock = true);
    assert_eq!(
        remote(form("set_pause")).send().await.unwrap().status(),
        403
    );
    assert!(!engine.is_global_paused());
    assert_eq!(
        remote(ext.authed_get("mode=pause"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert!(engine.is_global_paused());
}

/// Jobs past their transfer leave the Queue and lead History on both endpoints under a URL
/// base: waiting rows read `Queued`, filters and paging run over the merged list, `ppslots`
/// counts matching active rows before slicing, and `last_history_update` moves with stages.
#[tokio::test]
async fn active_postproc_rows_merge_into_history_on_both_endpoints() {
    let api = TestApiHarness::with_url_base("/nzb/", false).await;
    let engine = &api.engine;
    let ordinary = api.api_client();
    let extension = api.sabconnect();
    let now = jiff::Timestamp::now().as_second();
    for (i, status) in ["Completed", "Failed"].into_iter().enumerate() {
        let mut rec = test_history_record(
            &format!("final-{i}"),
            &format!("final{i}"),
            status,
            now - i as i64,
        );
        rec.category = "tv".into();
        rec.bytes = 1024;
        rec.postproc_time = 1;
        engine.upsert_history_record(&rec).unwrap();
    }
    let mut ids = Vec::new();
    for i in 0..4 {
        let nzb = sample_nzb().replace("@example.invalid", &format!("-{i}@example.invalid"));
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
    for ep in [&ordinary, &extension] {
        let queue = ep.get_json("mode=queue").await;
        assert_eq!(slot_ids(&queue, "queue"), [ids[3].clone()], "{}", ep.base);
        assert_eq!(queue["queue"]["noofslots_total"], 1);
        assert_eq!(queue["queue"]["pp_waiting"], 2);

        let all = ep.get_json("mode=history").await;
        let h = &all["history"];
        assert_eq!(h["ppslots"], 3, "{}", ep.base);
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
        let page = ep.get_json("mode=history&start=2&limit=2").await;
        assert_eq!(slot_ids(&page, "history"), [ids[2].as_str(), "final-0"]);
        assert_eq!(page["history"]["ppslots"], 3);
        assert_eq!(page["history"]["noofslots"], 5);
        let tail = ep.get_json("mode=history&start=4&limit=5").await;
        assert_eq!(slot_ids(&tail, "history"), ["final-1"]);

        let failed = ep.get_json("mode=history&failed_only=1").await;
        assert_eq!(slot_ids(&failed, "history"), ["final-1"]);
        assert_eq!(failed["history"]["ppslots"], 0);
        let by_id = ep
            .get_json(&format!("mode=history&nzo_ids={},final-0", ids[1]))
            .await;
        assert_eq!(slot_ids(&by_id, "history"), [ids[1].as_str(), "final-0"]);
        assert_eq!(by_id["history"]["ppslots"], 1);
        let waiting = ep.get_json("mode=history&status=Queued").await;
        assert_eq!(
            slot_ids(&waiting, "history"),
            [ids[0].clone(), ids[1].clone()]
        );
        let tv = ep.get_json("mode=history&cat=tv").await;
        assert_eq!(tv["history"]["ppslots"], 0);
        assert_eq!(tv["history"]["noofslots"], 2);
        let combined = ep
            .get_json("mode=history&cat=tv,movies&search=category:TV+status:failed+FINAL&limit=1")
            .await;
        assert_eq!(slot_ids(&combined, "history"), ["final-1"]);
        assert_eq!(combined["history"]["noofslots_total"], 5);
        assert_eq!(combined["history"]["total_bytes"], 1024);
        let conflict = ep
            .get_json("mode=history&status=Completed&search=status:FAILED")
            .await;
        assert_eq!(conflict["history"]["noofslots"], 0);
        let search = ep.get_json("mode=history&search=active2").await;
        assert_eq!(slot_ids(&search, "history"), [ids[2].clone()]);
    }
    // An explicit archive query lists archived rows only; sabconnect++'s archive view is
    // the mixed list and keeps the active rows in front.
    let archived = ordinary.get_json("mode=history&archive=1").await;
    assert_eq!(archived["history"]["ppslots"], 0);
    assert_eq!(archived["history"]["noofslots"], 0);
    let mixed = extension.get_json("mode=history&archive=1&limit=4").await;
    assert_eq!(mixed["history"]["ppslots"], 3);
    assert_eq!(slot_ids(&mixed, "history")[3], "final-0");

    // The update marker answers "unchanged" and moves on every PP stage change.
    let seq = ordinary.get_json("mode=history").await["history"]["last_history_update"]
        .as_i64()
        .unwrap();
    for ep in [&ordinary, &extension] {
        let same = ep
            .get_json(&format!("mode=history&last_history_update={seq}"))
            .await;
        assert_eq!(same, json!({ "history": false }));
    }
    let mut job = engine.get_job(&ids[2]).unwrap().unwrap();
    job.status = JobStatus::Moving;
    engine.update_job_record(&job).unwrap();
    let moved = extension
        .get_json(&format!("mode=history&last_history_update={seq}"))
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
}

#[tokio::test]
async fn cancel_pp_and_retry_answer_alike_on_both_endpoints_under_url_base() {
    let api = TestApiHarness::with_url_base("/nzb/", false).await;
    let engine = &api.engine;
    engine.pause_global(None).await;
    engine.pause_pp();
    let id = engine
        .add_nzb_bytes(
            "waiting.nzb",
            sample_nzb().as_bytes(),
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
    for ep in [api.api_client(), api.sabconnect()] {
        assert_eq!(
            ep.get_json("mode=cancel_pp").await,
            not_found,
            "{}",
            ep.base
        );
        assert_eq!(
            ep.get_json(&format!("mode=cancel_pp&value={id},NZBrush_nzo_bogus"))
                .await,
            json!({"status": true, "nzo_ids": [id]}),
            "{}",
            ep.base
        );
        assert_eq!(ep.get_json("mode=retry").await, not_found, "{}", ep.base);
        assert_eq!(
            ep.get_json("mode=retry_all").await,
            json!({"status": []}),
            "{}",
            ep.base
        );
        let history = ep.get_json("mode=history").await;
        assert_eq!(history["history"]["ppslots"], 1, "{}", ep.base);
        assert_eq!(history["history"]["slots"][0]["nzo_id"], id.as_str());
        assert_eq!(history["history"]["slots"][0]["status"], "Queued");
    }
    // A waiting job is reported but left alone.
    assert_eq!(
        engine.get_job(&id).unwrap().unwrap().status,
        JobStatus::Verifying
    );
}

#[tokio::test]
async fn history_api_exposes_additive_perf_telemetry_preserving_sabnzbd_seconds() {
    let api = TestApiHarness::with_url_base("/nzb/", false).await;
    let engine = &api.engine;
    let now = jiff::Timestamp::now().as_second();

    let telemetry = JobPerfTelemetry {
        timeline: vec![],
        tail: Some(nzbrush_core::state::DownloadTailTelemetry {
            last_1pct_ms: Some(34),
            hedges_sent: 2,
            hedges_won: 1,
            hedge_copy_wire_bytes: 428,
            ..Default::default()
        }),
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

    let mut perf_rec = test_history_record("job-with-perf", "perf_job", "Completed", now);
    perf_rec.category = "tv".into();
    perf_rec.bytes = 4 * 1024 * 1024;
    perf_rec.storage = "/tmp/complete/perf_job".into();
    perf_rec.path = "/tmp/incomplete/perf_job".into();
    perf_rec.download_time = 2;
    perf_rec.postproc_time = 1;
    perf_rec.perf_telemetry = Some(telemetry.clone());
    perf_rec.perf_telemetry.as_mut().unwrap().timeline.push(
        nzbrush_core::state::DownloadInterval {
            ms: 1000,
            bytes: 1048576,
            ..Default::default()
        },
    );
    engine.upsert_history_record(&perf_rec).unwrap();
    let mut failed = perf_rec.clone();
    failed.nzo_id = "legacy-failed-trace".into();
    failed.status = "Failed".into();
    failed.completed = now - 20;
    failed.stage_timings = None;
    engine.upsert_history_record(&failed).unwrap();
    let trace = api
        .api_client()
        .get_json("mode=history_inspect&value=job-with-perf&timeline=1")
        .await;
    assert_eq!(trace["timeline"][0]["bytes"], 1048576);

    let mut legacy_rec = test_history_record("job-legacy", "legacy_job", "Completed", now - 10);
    legacy_rec.category = "tv".into();
    legacy_rec.bytes = 1024;
    legacy_rec.download_time = 5;
    engine.upsert_history_record(&legacy_rec).unwrap();

    for ep in [api.api_client(), api.sabconnect()] {
        let resp = ep.get_json("mode=history&limit=10").await;
        let slots = resp["history"]["slots"].as_array().unwrap();
        assert_eq!(slots.len(), 3, "{}", ep.base);
        assert_eq!(slots[2]["has_timeline"], true);
        assert!(slots[2].get("perf_telemetry").is_none());
        assert!(slots[2].get("postproc_time_ms").is_none());

        let s_perf = &slots[0];
        assert_eq!(s_perf["nzo_id"], "job-with-perf");
        assert_eq!(s_perf["has_timeline"], true);
        assert!(s_perf["perf_telemetry"].get("timeline").is_none());
        assert_eq!(s_perf["perf_telemetry"]["tail"]["last_1pct_ms"], 34);
        assert_eq!(
            s_perf["perf_telemetry"]["tail"]["hedge_copy_wire_bytes"],
            428
        );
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
}
