use super::super::{make_stored_zip, sample_nzb, test_history_record, TestApiHarness};
use nzbrush_core::config::{CategoryConfig, PostProcessLevel};
use nzbrush_core::state::JobStatus;
use nzbrush_engine::engine::AddJobOptions;
use reqwest::multipart;
use serde_json::{json, Value};

/// `retry` / `retry_all` answer like RC3: a started retry returns the new attempt ID, a refused
/// one `{"status": false, "error": ...}` with HTTP 200, and `retry_all` lists the new IDs.
#[tokio::test]
async fn test_retry_and_retry_all_response_shapes() {
    use axum::routing::get;
    use axum::Router;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let api = TestApiHarness::new(false).await;
    let engine = api.engine.clone();

    let hits = std::sync::Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let router = Router::new().route(
        "/getnzb",
        get(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            async { axum::http::StatusCode::NOT_FOUND }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let nf_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    assert_eq!(
        api.get_json("mode=retry").await,
        json!({"status": false, "error": "item does not exist"})
    );
    let bogus = api.get_json("mode=retry&value=NZBrush_nzo_bogus").await;
    assert_eq!(bogus["status"], false);
    assert!(bogus["error"].is_string());
    assert_eq!(api.get_json("mode=retry_all").await, json!({"status": []}));

    let wait_failed = |id: String| {
        let engine = engine.clone();
        async move {
            let wait = nzbrush_test_support::Poll::within(std::time::Duration::from_millis(4000));
            while !wait.expired() {
                if engine
                    .get_history_item(&id)
                    .unwrap()
                    .is_some_and(|h| h.status == "Failed")
                {
                    return;
                }
                wait.retry().await;
            }
            panic!("{id} never failed");
        }
    };
    let url = format!("http://{addr}/getnzb?id=7");
    let added = api
        .get_json_params("mode=addurl", &[("name", url.as_str()), ("pp", "1")])
        .await;
    let first = added["nzo_ids"][0].as_str().unwrap().to_owned();
    wait_failed(first.clone()).await;
    let hist = api.get_json("mode=history").await;
    let slot = &hist["history"]["slots"][0];
    assert_eq!(slot["nzo_id"], first.as_str());
    assert_eq!(slot["retry"], true);

    let retried = api.get_json(&format!("mode=retry&value={first}")).await;
    assert_eq!(retried["status"], true);
    let second = retried["nzo_id"].as_str().unwrap().to_owned();
    assert_ne!(second, first);
    let again = api.get_json(&format!("mode=retry&value={first}")).await;
    assert_eq!(again["status"], false);
    wait_failed(second.clone()).await;
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    let all = api.get_json("mode=retry_all").await;
    let ids = all["status"].as_array().unwrap();
    assert_eq!(ids.len(), 1);
    let third = ids[0].as_str().unwrap().to_owned();
    assert_ne!(third, second);
    wait_failed(third.clone()).await;
    assert_eq!(hits.load(Ordering::SeqCst), 3);

    // An NZB uploaded with the retry of a failed URL fetch replaces the source: the dead
    // URL is not requested again and the new attempt keeps the request's options.
    let form = multipart::Form::new().text("value", third.clone()).part(
        "nzbfile",
        multipart::Part::bytes(sample_nzb().into_bytes()).file_name("manual.nzb"),
    );
    let replaced: Value = api
        .post_multipart_json(&format!("mode=retry&value={third}"), form)
        .await;
    assert_eq!(replaced["status"], true, "{replaced}");
    let manual = replaced["nzo_id"].as_str().unwrap();
    assert_ne!(manual, third.as_str());
    let job = engine.get_job(manual).unwrap().unwrap();
    assert_eq!(job.source.kind, "upload");
    assert_eq!(job.pp_level, PostProcessLevel::Repair);
    assert!(engine.get_history_item(&third).unwrap().is_none());
    assert!(
        !nzbrush_test_support::until(std::time::Duration::from_millis(200), || hits
            .load(Ordering::SeqCst)
            != 3)
        .await
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        3,
        "the failed URL is not replayed"
    );
    engine.delete_job(manual, true).unwrap();

    // A failed row with nothing left to retry from is not retryable, but an uploaded NZB
    // starts a new attempt in its place.
    let now = jiff::Timestamp::now().as_second();
    let mut rec = test_history_record("hist-gone", "GoneJob", "Failed", now);
    rec.nzb_name = "gone.nzb".into();
    rec.fail_message = "Download failed".into();
    engine.upsert_history_record(&rec).unwrap();

    let hist = api.get_json("mode=history&nzo_ids=hist-gone").await;
    assert_eq!(hist["history"]["slots"][0]["retry"], false);
    let refused = api.get_json("mode=retry&value=hist-gone").await;
    assert_eq!(refused["status"], false);
    let form = multipart::Form::new().text("value", "hist-gone").part(
        "nzbfile",
        multipart::Part::bytes(sample_nzb().into_bytes()).file_name("gone.nzb"),
    );
    let replaced = api
        .post_multipart_json("mode=retry&value=hist-gone", form)
        .await;
    assert_eq!(replaced["status"], true, "{replaced}");
    let new_id = replaced["nzo_id"].as_str().unwrap();
    assert_ne!(new_id, "hist-gone");
    assert!(engine.get_history_item("hist-gone").unwrap().is_none());
    assert_eq!(engine.get_job(new_id).unwrap().unwrap().name, "GoneJob");

    nf_handle.abort();
}

#[tokio::test]
async fn test_cancel_pp_response_shapes() {
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    let not_found = json!({"status": false, "error": "item does not exist"});

    assert_eq!(api.get_json("mode=cancel_pp").await, not_found);
    assert_eq!(
        api.get_json("mode=cancel_pp&value=NZBrush_nzo_bogus").await,
        not_found
    );

    // A job waiting for a post-processing slot is reported and left alone.
    engine.pause_global(None).await;
    engine.pause_pp();
    let id = engine
        .add_nzb_bytes(
            "sample.nzb",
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
    assert_eq!(
        api.get_json(&format!("mode=cancel_pp&value={id},NZBrush_nzo_bogus"))
            .await,
        json!({"status": true, "nzo_ids": [id]})
    );
    assert_eq!(
        engine.get_job(&id).unwrap().unwrap().status,
        JobStatus::Verifying
    );

    // A queued download is not post-processing.
    let queued = engine
        .add_nzb_bytes(
            "sample2.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions {
                name: Some("other".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    assert_eq!(
        api.get_json(&format!("mode=cancel_pp&value={queued}"))
            .await,
        not_found
    );
}

#[tokio::test]
async fn test_retry_supplemental_zip_and_replacement_category_password_preservation() {
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    engine.pause_global(None).await;
    engine.update_config(|c| {
        c.categories.push(CategoryConfig {
            name: "movies".into(),
            ..Default::default()
        });
    });

    // 1. Failed unpublished job retried via `mode=retry` with an uploaded `.zip` supplemental
    //    container carrying `{{SuppPw99}}` in the uploaded filename.
    let old_id = engine
        .add_nzb_bytes(
            "base.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let mut failed_job = engine.get_job(&old_id).unwrap().unwrap();
    failed_job.status = JobStatus::Failed;
    failed_job.fail_message = "Missing articles".into();
    engine.update_job_record(&failed_job).unwrap();

    let mut base_rec = test_history_record(&old_id, "BaseJob", "Failed", 1_700_000_000);
    base_rec.nzb_name = "base.nzb".into();
    base_rec.pp = "U".into();
    base_rec.fail_message = "Missing articles".into();
    base_rec.bytes = 128;
    engine.upsert_history_record(&base_rec).unwrap();

    let zip_bytes = make_stored_zip(
        "extra_recovery.nzb",
        br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="t@test" date="1700000000" subject="&quot;extra.par2&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="256" number="1">extra_par2@retry.test</segment></segments>
  </file>
</nzb>"#,
    );

    let form = multipart::Form::new().text("value", old_id.clone()).part(
        "nzbfile",
        multipart::Part::bytes(zip_bytes).file_name("supplemental{{SuppPw99}}.zip"),
    );
    let retry_resp = api
        .post_multipart_json(&format!("mode=retry&value={old_id}"), form)
        .await;
    assert_eq!(retry_resp["status"], true, "{retry_resp}");
    let new_id = retry_resp["nzo_id"].as_str().unwrap();
    let retried_job = engine.get_job(new_id).unwrap().unwrap();
    assert_eq!(retried_job.password.as_deref(), Some("SuppPw99"));

    // 2. Replacement NZB retry on a History-only failed row in default category `"*"` preserves
    //    `hist.password` AND lets `{{movies}}` auto-categorize instead of forcing `"*"`!
    let mut hist_only =
        test_history_record("NZBrush_nzo_hist_only", "HistOnly", "Failed", 1_700_000_010);
    hist_only.nzb_name = "hist.nzb".into();
    hist_only.pp = "U".into();
    hist_only.fail_message = "URL fetch failed".into();
    hist_only.download_time = 0;
    hist_only.password = Some("SavedHistPw".into());
    engine.upsert_history_record(&hist_only).unwrap();

    let repl_form = multipart::Form::new()
        .text("value", "NZBrush_nzo_hist_only")
        .part(
            "nzbfile",
            multipart::Part::bytes(sample_nzb().into_bytes())
                .file_name("{{movies}}Replacement.nzb"),
        );
    let repl_resp = api
        .post_multipart_json("mode=retry&value=NZBrush_nzo_hist_only", repl_form)
        .await;
    assert_eq!(repl_resp["status"], true, "{repl_resp}");
    let repl_id = repl_resp["nzo_id"].as_str().unwrap();
    let repl_job = engine.get_job(repl_id).unwrap().unwrap();
    assert_eq!(repl_job.category, "movies");
    assert_eq!(repl_job.password.as_deref(), Some("SavedHistPw"));
}

#[tokio::test]
async fn test_retry_postproc_only_api_and_can_repostprocess_flag() {
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    engine.pause_global(None).await;
    engine.pause_pp();

    let now = jiff::Timestamp::now().as_second();

    // 1. Failed job WITH downloaded payload file on disk -> can_repostprocess = true.
    let with_files_id = engine
        .add_nzb_bytes(
            "with_files.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let mut job_with_files = engine.get_job(&with_files_id).unwrap().unwrap();
    std::fs::create_dir_all(&job_with_files.work_dir).unwrap();
    let payload_file = job_with_files.work_dir.join("part1.dat");
    std::fs::write(&payload_file, b"already-downloaded-bytes").unwrap();
    job_with_files.status = JobStatus::Failed;
    job_with_files.fail_message = "Wrong archive password".into();
    engine.update_job_record(&job_with_files).unwrap();
    let mut rec_with_files =
        test_history_record(&with_files_id, "WithFilesJob", "Failed", now - 10);
    rec_with_files.fail_message = "Wrong archive password".into();
    engine.upsert_history_record(&rec_with_files).unwrap();

    // 2. Failed job WITHOUT downloaded payload files -> can_repostprocess = false.
    let no_files_id = engine
        .add_nzb_bytes(
            "no_files.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let mut job_no_files = engine.get_job(&no_files_id).unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&job_no_files.work_dir);
    job_no_files.status = JobStatus::Failed;
    job_no_files.fail_message = "Missing articles".into();
    engine.update_job_record(&job_no_files).unwrap();
    let mut rec_no_files = test_history_record(&no_files_id, "NoFilesJob", "Failed", now - 20);
    rec_no_files.fail_message = "Missing articles".into();
    engine.upsert_history_record(&rec_no_files).unwrap();

    // 3. Completed history entry -> can_repostprocess = false.
    let rec_done = test_history_record("hist-completed", "DoneJob", "Completed", now - 30);
    engine.upsert_history_record(&rec_done).unwrap();

    // Verify `can_repostprocess` in `mode=history`.
    let hist = api.get_json("mode=history").await;
    let slots = hist["history"]["slots"].as_array().unwrap();
    let slot_with = slots.iter().find(|s| s["nzo_id"] == with_files_id).unwrap();
    let slot_without = slots.iter().find(|s| s["nzo_id"] == no_files_id).unwrap();
    let slot_done = slots
        .iter()
        .find(|s| s["nzo_id"] == "hist-completed")
        .unwrap();
    assert_eq!(slot_with["retry"], true);
    assert_eq!(slot_with["can_repostprocess"], true);
    assert_eq!(slot_without["retry"], true);
    assert_eq!(slot_without["can_repostprocess"], false);
    assert_eq!(slot_done["retry"], false);
    assert_eq!(slot_done["can_repostprocess"], false);

    // Reject combining `postproc_only=1` with a supplemental NZB file (HTTP 400).
    let bad_form = multipart::Form::new()
        .text("value", with_files_id.clone())
        .text("postproc_only", "1")
        .part(
            "nzbfile",
            multipart::Part::bytes(sample_nzb().into_bytes()).file_name("extra.nzb"),
        );
    let bad_resp = api
        .post_multipart_resp(&format!("mode=retry&value={with_files_id}"), bad_form)
        .await;
    assert_eq!(bad_resp.status(), 400);
    let bad_body: Value = bad_resp.json().await.unwrap();
    assert_eq!(bad_body["status"], false);

    // Refuses cleanly when downloaded files are missing.
    let refused = api
        .post_json(&format!("mode=retry&value={no_files_id}&postproc_only=1"))
        .await;
    assert_eq!(refused["status"], false);
    assert!(refused["error"]
        .as_str()
        .unwrap_or("")
        .contains("no longer present"));

    // Succeeds for the failed job with payload files, updates password, and skips download into Verifying.
    let ok_resp = api
        .post_json(&format!(
            "mode=retry&value={with_files_id}&postproc_only=1&password=FixedPw"
        ))
        .await;
    assert_eq!(ok_resp["status"], true, "{ok_resp}");
    let new_id = ok_resp["nzo_id"].as_str().unwrap().to_owned();
    assert_ne!(new_id, with_files_id);
    assert!(engine.get_history_item(&with_files_id).unwrap().is_none());
    let updated_job = engine.get_job(&new_id).unwrap().unwrap();
    assert_eq!(updated_job.status, JobStatus::Verifying);
    assert_eq!(updated_job.password.as_deref(), Some("FixedPw"));
    assert_eq!(
        std::fs::read(&payload_file).unwrap(),
        b"already-downloaded-bytes"
    );

    // Also verify `repostprocess=1` alias on a second failed job.
    let alias_id = engine
        .add_nzb_bytes(
            "alias.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let mut alias_job = engine.get_job(&alias_id).unwrap().unwrap();
    std::fs::create_dir_all(&alias_job.work_dir).unwrap();
    std::fs::write(alias_job.work_dir.join("part1.dat"), b"payload").unwrap();
    alias_job.status = JobStatus::Failed;
    engine.update_job_record(&alias_job).unwrap();
    engine
        .upsert_history_record(&test_history_record(&alias_id, "AliasJob", "Failed", now))
        .unwrap();
    let alias_resp = api
        .post_json(&format!("mode=retry&value={alias_id}&repostprocess=1"))
        .await;
    assert_eq!(alias_resp["status"], true, "{alias_resp}");
    let alias_new_id = alias_resp["nzo_id"].as_str().unwrap();
    assert_eq!(
        engine.get_job(alias_new_id).unwrap().unwrap().status,
        JobStatus::Verifying
    );
}

#[tokio::test]
async fn history_without_a_job_marks_the_legacy_estimate() {
    let api = TestApiHarness::with_custom_state(|_| {}).await;
    let mut h = test_history_record("legacy", "demo", "Completed", 1_797_503_820);
    h.download_time = 39;
    h.postproc_time = 0;
    api.engine.upsert_history_record(&h).unwrap();
    let history = api.get_json("mode=history").await;
    let slot = &history["history"]["slots"][0];
    assert_eq!(slot["time_added"], h.completed - 39);
    assert_eq!(slot["time_added_estimated"], true);
    assert_eq!(slot["has_saved_nzb"], false);
}

#[tokio::test]
async fn history_rerun_and_export_keep_original_and_reject_active_duplicates() {
    let api = TestApiHarness::with_custom_state(|_| {}).await;
    let engine = &api.engine;
    engine.pause_global(None).await;
    engine.update_config(|cfg| cfg.no_dupes = nzbrush_core::config::DupAction::Ignore);
    let xml=sample_nzb().replacen("  <file",r#"  <head><meta type="password">TestSecret789</meta><meta type="retry_password_1">private2</meta><meta type="link">private3</meta></head>
  <file"#,1);
    let id = engine
        .add_nzb_bytes(
            "Demo.Release{{TestSecret789}}.nzb",
            xml.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let export = format!("mode=history_export_nzb&value={id}");
    let again = format!("mode=history_rerun&value={id}");
    for query in [&again, &export] {
        assert_eq!(
            api.raw_post(&format!("{query}&apikey=test-nzb-key"))
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        assert_eq!(api.get_resp(query).await.status(), 405);
        assert_eq!(api.post_resp(query).await.status(), 404);
    }
    let unavailable = api.post_resp(&format!("{export}&output=xml")).await;
    assert_eq!(unavailable.status(), 404);
    assert_eq!(
        unavailable.headers()["content-type"],
        "application/xml; charset=utf-8"
    );
    assert!(unavailable
        .text()
        .await
        .unwrap()
        .contains("<error>No saved NZB</error>"));
    let mut job = engine.get_job(&id).unwrap().unwrap();
    let original_segments = engine.get_file_segments(&id, 0).unwrap();
    assert!(!original_segments.is_empty());
    job.status = JobStatus::Completed;
    job.published = true;
    engine.update_job_record(&job).unwrap();
    assert!(engine.get_file_segments(&id, 0).unwrap().is_empty());
    assert!(!engine.get_job_files(&id).unwrap().is_empty());
    let mut h = test_history_record(&id, "demo", "Completed", jiff::Timestamp::now().as_second());
    h.archived = true;
    engine.upsert_history_record(&h).unwrap();
    let archived = api.get_json("mode=history&archive=1").await;
    let slot = &archived["history"]["slots"][0];
    assert_eq!(slot["has_saved_nzb"], true);
    assert_eq!(slot["time_added"], job.created_at);
    assert_eq!(slot["time_added_estimated"], false);
    let file = api.post_resp(&export).await;
    assert_eq!(file.status(), 200);
    assert_eq!(file.headers()["content-type"], "application/x-nzb");
    assert!(file.headers()["cache-control"]
        .to_str()
        .unwrap()
        .contains("no-store"));
    let text = file.text().await.unwrap();
    assert!(!text.contains("TestSecret789") && !text.contains("private") && !text.contains("sec:"));
    let reparsed = nzbrush_core::nzb::parse_nzb(text.as_bytes(), false)
        .unwrap()
        .document;
    assert_eq!(reparsed.content_hash, job.content_hash);
    let (a, b) = tokio::join!(api.post_resp(&again), api.post_resp(&again));
    let (ok, other) = if a.status() == 200 { (a, b) } else { (b, a) };
    assert_eq!(ok.status(), 200);
    assert_eq!(other.status(), 409);
    let result = ok.json::<Value>().await.unwrap();
    let new_id = result["nzo_id"].as_str().unwrap();
    assert_ne!(new_id, id);
    let new = engine.get_job(new_id).unwrap().unwrap();
    assert_ne!(new.work_dir, job.work_dir);
    assert_eq!(
        engine.get_file_segments(new_id, 0).unwrap().len(),
        original_segments.len()
    );
    assert_eq!(new.category, job.category);
    assert_eq!(new.pp_level, job.pp_level);
    assert_eq!(new.password.as_deref(), Some("TestSecret789"));
    assert_eq!(
        new.source.original_filename.as_deref(),
        Some("Demo.Release.nzb")
    );
    assert_eq!(new.bytes_downloaded, 0);
    assert_eq!(new.status, JobStatus::Queued);
    assert!(engine.get_history_item(&id).unwrap().unwrap().archived);
    assert!(engine.get_job(&id).unwrap().unwrap().published);
    assert_eq!(api.post_resp(&export).await.status(), 200);
}

#[cfg(unix)]
#[tokio::test]
async fn history_rerun_reports_pre_queue_decisions() {
    use std::os::unix::fs::PermissionsExt;
    let api = TestApiHarness::with_custom_state(|_| {}).await;
    let engine = &api.engine;
    engine.pause_global(None).await;
    let id = engine
        .add_nzb_bytes(
            "demo.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let mut job = engine.get_job(&id).unwrap().unwrap();
    job.status = JobStatus::Completed;
    engine.update_job_record(&job).unwrap();
    engine
        .upsert_history_record(&test_history_record(
            &id,
            "demo",
            "Completed",
            jiff::Timestamp::now().as_second(),
        ))
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("policy.sh");
    engine.update_config(|cfg| {
        cfg.script_dir = Some(dir.path().to_owned());
        cfg.pre_script = Some("policy.sh".into());
    });
    for (decision, code) in [(0, "pre_queue_rejected"), (2, "pre_queue_failed")] {
        std::fs::write(&script, format!("#!/bin/sh\necho {decision}\n")).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let r = api
            .post_resp(&format!("mode=history_rerun&value={id}"))
            .await;
        assert_eq!(r.status(), 422);
        let data = r.json::<Value>().await.unwrap();
        assert_eq!(data["code"], code);
        assert_eq!(data["status"], false);
        if decision == 0 {
            assert!(data["nzo_id"].is_null());
        } else {
            let new = data["nzo_id"].as_str().unwrap();
            assert_ne!(new, id);
            assert_eq!(
                engine.get_history_item(new).unwrap().unwrap().status,
                "Failed"
            );
        }
        assert_eq!(
            engine.get_job(&id).unwrap().unwrap().status,
            JobStatus::Completed
        );
    }
    // An existing duplicate must win over the script, including its side effects.
    let rerun = format!("mode=history_rerun&value={id}");
    std::fs::write(&script, "#!/bin/sh\necho 1\n").unwrap();
    assert_eq!(api.post_resp(&rerun).await.status(), 200);
    std::fs::write(&script, "#!/bin/sh\necho called > called.txt\necho 0\n").unwrap();
    assert_eq!(api.post_resp(&rerun).await.status(), 409);
    assert!(!dir.path().join("called.txt").exists());
    assert_eq!(
        api.post_resp(&format!("mode=history_export_nzb&value={id}"))
            .await
            .status(),
        200
    );
}

#[tokio::test]
async fn history_rerun_preserves_literal_braces_after_rename() {
    let api = TestApiHarness::with_custom_state(|_| {}).await;
    let engine = &api.engine;
    engine.pause_global(None).await;
    let id = engine
        .add_nzb_bytes(
            "demo.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let title = "{{Series}} Movie {{Directors Cut}}";
    assert!(engine
        .change_job_options(&id, Some(title.into()), None, None, None)
        .unwrap());
    let mut job = engine.get_job(&id).unwrap().unwrap();
    job.status = JobStatus::Completed;
    engine.update_job_record(&job).unwrap();
    engine
        .upsert_history_record(&test_history_record(
            &id,
            title,
            "Completed",
            jiff::Timestamp::now().as_second(),
        ))
        .unwrap();
    let response = api
        .post_resp(&format!("mode=history_rerun&value={id}"))
        .await;
    assert_eq!(response.status(), 200);
    let data = response.json::<Value>().await.unwrap();
    let new = engine
        .get_job(data["nzo_id"].as_str().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(new.name, title);
    assert_eq!(new.category, job.category);
    assert_eq!(new.password, None);
    assert_eq!(new.source.original_filename.as_deref(), Some("demo.nzb"));
}

#[tokio::test]
async fn test_retry_space_padded_password_unlocks_paused_queue_and_failed_history_end_to_end() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::config::EncryptedArchivePolicy;

    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    engine.pause_global(None).await;

    let space_pw = " SpaceSecret ";
    let expected_payload = b"space-padded-password-end-to-end-payload-bytes";
    let archive_build_dir = tempfile::tempdir().unwrap();
    let rar_paths = create_rar5_volumes(
        &[("secret_note.txt", expected_payload.as_slice())],
        archive_build_dir.path(),
        &["encrypted_bundle.rar".to_string()],
        false,
        Some(space_pw),
    )
    .unwrap();
    let rar_bytes = std::fs::read(&rar_paths[0]).unwrap();

    async fn seed_downloaded_encrypted_rar_job(
        engine: &nzbrush_engine::engine::NzbEngine,
        tag: &str,
        rar_bytes: &[u8],
        initial_wrong_pw: Option<&str>,
    ) -> String {
        let len = rar_bytes.len();
        let nzb = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p@example.invalid" date="1700000000" subject="{tag} - &quot;encrypted_bundle.rar&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="{len}" number="1">{tag}-encseg@example.invalid</segment></segments>
  </file>
</nzb>"#
        );
        let id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Encrypted_{tag}")),
                    password: initial_wrong_pw.map(ToOwned::to_owned),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();
        let mut job = engine.get_job(&id).unwrap().unwrap();
        std::fs::create_dir_all(&job.work_dir).unwrap();
        std::fs::write(job.work_dir.join("encrypted_bundle.rar"), rar_bytes).unwrap();
        engine
            .state_store()
            .mark_segment_verified(&id, 0, 1, 0, len as u64, 0)
            .unwrap();
        engine
            .state_store()
            .update_job_file_meta(&id, 0, Some(len as u64), None, true)
            .unwrap();
        job.bytes_total = len as u64;
        job.bytes_downloaded = len as u64;
        job.status = JobStatus::Verifying;
        engine.update_job_record(&job).unwrap();
        id
    }

    // --- Part A: Password-paused Queue job unlocked in-place via `POST mode=retry` ---
    engine.update_config(|c| {
        c.pause_on_pwrar = EncryptedArchivePolicy::Pause;
    });
    let queue_id = seed_downloaded_encrypted_rar_job(engine, "q_pw", &rar_bytes, None).await;
    assert!(engine.postproc_next_job().await.unwrap());

    let paused_job = engine.get_job(&queue_id).unwrap().unwrap();
    assert_eq!(paused_job.status, JobStatus::Paused);
    assert!(
        paused_job
            .fail_message
            .contains("archive requires a password"),
        "unexpected fail_message: {}",
        paused_job.fail_message
    );

    let q_before = api.get_json("mode=queue").await;
    let q_slot = q_before["queue"]["slots"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["nzo_id"] == queue_id)
        .expect("paused job must appear in queue");
    assert_eq!(q_slot["status"], "Paused");
    assert_eq!(q_slot["needs_password"], true);

    let q_retry = api
        .post_form_json(
            "mode=retry",
            &[("value", queue_id.as_str()), ("password", space_pw)],
        )
        .await;
    assert_eq!(q_retry["status"], true, "{q_retry}");
    assert_eq!(
        q_retry["nzo_id"], queue_id,
        "in-place retry keeps same nzo_id"
    );

    let resumed_job = engine.get_job(&queue_id).unwrap().unwrap();
    assert_eq!(resumed_job.status, JobStatus::Verifying);
    assert_eq!(resumed_job.password.as_deref(), Some(space_pw));

    let read_published = |storage: &str| -> Vec<u8> {
        let p = std::path::Path::new(storage);
        let file_path = if p.is_file() {
            p.to_path_buf()
        } else {
            p.join("secret_note.txt")
        };
        std::fs::read(&file_path)
            .unwrap_or_else(|e| panic!("failed reading {}: {e}", file_path.display()))
    };

    assert!(engine.postproc_next_job().await.unwrap());
    let done_q_hist = engine.get_history_item(&queue_id).unwrap().unwrap();
    assert_eq!(
        done_q_hist.status, "Completed",
        "{}",
        done_q_hist.fail_message
    );
    assert_eq!(read_published(&done_q_hist.storage), expected_payload);

    // --- Part B: Password-failed History job unlocked via `POST mode=retry` (`postproc_only=1`) ---
    engine.update_config(|c| {
        c.pause_on_pwrar = EncryptedArchivePolicy::Abort;
    });
    let failed_id =
        seed_downloaded_encrypted_rar_job(engine, "h_pw", &rar_bytes, Some("WrongPw")).await;
    assert!(engine.postproc_next_job().await.unwrap());

    let h_before = api.get_json("mode=history").await;
    let h_slot = h_before["history"]["slots"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["nzo_id"] == failed_id)
        .expect("failed job must appear in history");
    assert_eq!(h_slot["status"], "Failed");
    assert_eq!(h_slot["can_repostprocess"], true);
    assert_eq!(h_slot["needs_password"], true);
    assert!(h_slot["fail_message"]
        .as_str()
        .unwrap_or("")
        .contains("tried password sources:"));

    let inspection = api
        .get_json(&format!("mode=history_inspect&value={failed_id}"))
        .await;
    assert_eq!(inspection["diagnosis"]["kind"], "password", "{inspection}");
    assert_eq!(inspection["diagnosis"]["plan"], "postproc");
    assert_eq!(
        api.post_resp(&format!("mode=retry&value={failed_id}&retry_plan=restart"))
            .await
            .status(),
        409
    );
    let h_retry = api
        .post_form_json(
            "mode=retry",
            &[
                ("value", failed_id.as_str()),
                ("retry_plan", "postproc"),
                ("password", space_pw),
            ],
        )
        .await;
    assert_eq!(h_retry["status"], true, "{h_retry}");
    let new_id = h_retry["nzo_id"].as_str().unwrap().to_string();
    assert_ne!(new_id, failed_id);

    let rekeyed_job = engine.get_job(&new_id).unwrap().unwrap();
    assert_eq!(rekeyed_job.status, JobStatus::Verifying);
    assert_eq!(rekeyed_job.password.as_deref(), Some(space_pw));

    assert!(engine.postproc_next_job().await.unwrap());
    let done_h_hist = engine.get_history_item(&new_id).unwrap().unwrap();
    assert_eq!(
        done_h_hist.status, "Completed",
        "{}",
        done_h_hist.fail_message
    );
    assert_eq!(read_published(&done_h_hist.storage), expected_payload);
    let snapshot = api
        .get_json(&format!("mode=history_inspect&value={new_id}"))
        .await;
    assert!(
        !snapshot["files"].as_array().unwrap().is_empty(),
        "{snapshot}"
    );
    assert_eq!(snapshot["more"], false);

    let h_after = api.get_json("mode=history").await;
    for slot in h_after["history"]["slots"].as_array().unwrap() {
        assert_eq!(slot["needs_password"], false, "completed slot: {slot}");
    }
}

#[tokio::test]
async fn queue_delete_preview_checks_disk_and_progress() {
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    engine.pause_global(None).await;
    let id = engine
        .add_nzb_bytes(
            "movie.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let query = format!("mode=queue&name=delete_preview&value={id},absent");
    let mut job = engine.get_job(&id).unwrap().unwrap();
    assert_eq!(api.post_json(&query).await["pristine_ids"], json!([id]));
    let file = job.work_dir.join("movie.part");
    std::fs::write(&file, []).unwrap();
    assert_eq!(api.post_json(&query).await["pristine_ids"], json!([]));
    std::fs::remove_file(&file).unwrap();
    job.bytes_downloaded = 1;
    job.status = JobStatus::Paused;
    engine.update_job_record(&job).unwrap();
    assert_eq!(api.post_json(&query).await["pristine_ids"], json!([]));
    std::fs::write(&file, b"late").unwrap();
    let result = api
        .post_json(&format!(
            "mode=queue&name=delete&value={id}&del_files=1&delete_file_ids=other"
        ))
        .await;
    assert_eq!(result["status"], true);
    assert!(engine.get_job(&id).unwrap().is_none());
    assert!(file.exists());
}
