use super::tests::{sample_nzb, setup_test_api};
use nzbrush_core::state::HistoryRecord;
use nzbrush_engine::engine::AddJobOptions;
use reqwest::multipart;
use serde_json::Value;

/// `retry` / `retry_all` answer like RC3: a started retry returns the new attempt ID, a refused
/// one `{"status": false, "error": ...}` with HTTP 200, and `retry_all` lists the new IDs.
#[tokio::test]
async fn test_retry_and_retry_all_response_shapes() {
    use axum::routing::get;
    use axum::Router;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    let client = reqwest::Client::new();
    let api = |q: &str| format!("{base}?apikey=test-api-key&output=json&{q}");
    let get_json = |url: String| {
        let client = client.clone();
        async move {
            let resp = client.get(url).send().await.unwrap();
            assert_eq!(resp.status(), 200);
            resp.json::<Value>().await.unwrap()
        }
    };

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

    let missing = get_json(api("mode=retry")).await;
    assert_eq!(
        missing,
        serde_json::json!({"status": false, "error": "item does not exist"})
    );
    let bogus = get_json(api("mode=retry&value=NZBrush_nzo_bogus")).await;
    assert_eq!(bogus["status"], false);
    assert!(bogus["error"].is_string());
    assert_eq!(
        get_json(api("mode=retry_all")).await,
        serde_json::json!({"status": []})
    );

    let wait_failed = |id: String| {
        let engine = engine.clone();
        async move {
            for _ in 0..200 {
                if engine
                    .get_history_item(&id)
                    .unwrap()
                    .is_some_and(|h| h.status == "Failed")
                {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            panic!("{id} never failed");
        }
    };
    let url = format!("http://{addr}/getnzb?id=7");
    let added = client
        .get(api("mode=addurl"))
        .query(&[("name", url.as_str()), ("pp", "1")])
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let first = added["nzo_ids"][0].as_str().unwrap().to_owned();
    wait_failed(first.clone()).await;
    let hist = get_json(api("mode=history")).await;
    let slot = &hist["history"]["slots"][0];
    assert_eq!(slot["nzo_id"], first.as_str());
    assert_eq!(slot["retry"], true);

    let retried = get_json(api(&format!("mode=retry&value={first}"))).await;
    assert_eq!(retried["status"], true);
    let second = retried["nzo_id"].as_str().unwrap().to_owned();
    assert_ne!(second, first);
    let again = get_json(api(&format!("mode=retry&value={first}"))).await;
    assert_eq!(again["status"], false);
    wait_failed(second.clone()).await;
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    let all = get_json(api("mode=retry_all")).await;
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
    let replaced: Value = client
        .post(api(&format!("mode=retry&value={third}")))
        .multipart(form)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(replaced["status"], true, "{replaced}");
    let manual = replaced["nzo_id"].as_str().unwrap();
    assert_ne!(manual, third.as_str());
    let job = engine.get_job(manual).unwrap().unwrap();
    assert_eq!(job.source.kind, "upload");
    assert_eq!(job.pp_level, nzbrush_core::config::PostProcessLevel::Repair);
    assert!(engine.get_history_item(&third).unwrap().is_none());
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        3,
        "the failed URL is not replayed"
    );
    engine.delete_job(manual, true).unwrap();

    // A failed row with nothing left to retry from is not retryable, but an uploaded NZB
    // starts a new attempt in its place.
    let now = jiff::Timestamp::now().as_second();
    let rec = HistoryRecord {
        nzo_id: "hist-gone".into(),
        name: "GoneJob".into(),
        nzb_name: "gone.nzb".into(),
        category: "*".into(),
        pp: "D".into(),
        script: String::new(),
        status: "Failed".into(),
        fail_message: "Download failed".into(),
        bytes: 0,
        storage: String::new(),
        path: String::new(),
        completed: now,
        download_time: 1,
        postproc_time: 0,
        archived: false,
        stage_log: Vec::new(),
        retry_count: 0,
        password: None,
        failure_url: None,
        content_hash: String::new(),
        perf_telemetry: None,
    };
    engine.upsert_history_record(&rec).unwrap();
    let hist = get_json(api("mode=history&nzo_ids=hist-gone")).await;
    assert_eq!(hist["history"]["slots"][0]["retry"], false);
    let refused = get_json(api("mode=retry&value=hist-gone")).await;
    assert_eq!(refused["status"], false);
    let form = multipart::Form::new().text("value", "hist-gone").part(
        "nzbfile",
        multipart::Part::bytes(sample_nzb().into_bytes()).file_name("gone.nzb"),
    );
    let replaced: Value = client
        .post(api("mode=retry&value=hist-gone"))
        .multipart(form)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(replaced["status"], true, "{replaced}");
    let new_id = replaced["nzo_id"].as_str().unwrap();
    assert_ne!(new_id, "hist-gone");
    assert!(engine.get_history_item("hist-gone").unwrap().is_none());
    assert_eq!(engine.get_job(new_id).unwrap().unwrap().name, "GoneJob");

    nf_handle.abort();
    handle.abort();
}

#[tokio::test]
async fn test_cancel_pp_response_shapes() {
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    let client = reqwest::Client::new();
    let api = |q: &str| format!("{base}?apikey=test-api-key&output=json&{q}");
    let get_json = |url: String| {
        let client = client.clone();
        async move {
            let resp = client.get(url).send().await.unwrap();
            assert_eq!(resp.status(), 200);
            resp.json::<Value>().await.unwrap()
        }
    };
    let not_found = serde_json::json!({"status": false, "error": "item does not exist"});

    assert_eq!(get_json(api("mode=cancel_pp")).await, not_found);
    assert_eq!(
        get_json(api("mode=cancel_pp&value=NZBrush_nzo_bogus")).await,
        not_found
    );

    // A job waiting for a post-processing slot is reported and left alone.
    engine.pause_global(None).await;
    engine.pause_pp();
    let add = engine
        .add_nzb_bytes(
            "sample.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap();
    let id = add.nzo_ids[0].clone();
    let mut job = engine.get_job(&id).unwrap().unwrap();
    job.status = nzbrush_core::state::JobStatus::Verifying;
    job.paused = false;
    engine.update_job_record(&job).unwrap();
    assert_eq!(
        get_json(api(&format!("mode=cancel_pp&value={id},NZBrush_nzo_bogus"))).await,
        serde_json::json!({"status": true, "nzo_ids": [id]})
    );
    assert_eq!(
        engine.get_job(&id).unwrap().unwrap().status,
        nzbrush_core::state::JobStatus::Verifying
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
        get_json(api(&format!("mode=cancel_pp&value={queued}"))).await,
        not_found
    );

    handle.abort();
}

#[tokio::test]
async fn test_retry_supplemental_zip_and_replacement_category_password_preservation() {
    use nzbrush_core::config::CategoryConfig;

    fn make_stored_zip(entry_name: &str, data: &[u8]) -> Vec<u8> {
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
        crc = !crc;
        let name_b = entry_name.as_bytes();
        let data_len = data.len() as u32;
        let name_len = name_b.len() as u16;
        let mut out = Vec::new();
        out.extend_from_slice(b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00");
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_b);
        out.extend_from_slice(data);
        let cd_offset = out.len() as u32;
        out.extend_from_slice(b"PK\x01\x02\x14\x00\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00");
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(name_b);
        let cd_len = (out.len() as u32) - cd_offset;
        out.extend_from_slice(b"PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00");
        out.extend_from_slice(&cd_len.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    engine.pause_global(None).await;
    engine.update_config(|c| {
        c.categories.push(CategoryConfig {
            name: "movies".into(),
            ..Default::default()
        });
    });
    let client = reqwest::Client::new();
    let api = |q: &str| format!("{base}?apikey=test-api-key&output=json&{q}");

    // 1. Failed unpublished job retried via `mode=retry` with an uploaded `.zip` supplemental
    //    container carrying `{{SuppPw99}}` in the uploaded filename.
    let add = engine
        .add_nzb_bytes(
            "base.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap();
    let old_id = add.nzo_ids[0].clone();
    let mut failed_job = engine.get_job(&old_id).unwrap().unwrap();
    failed_job.status = nzbrush_core::state::JobStatus::Failed;
    failed_job.fail_message = "Missing articles".into();
    engine.update_job_record(&failed_job).unwrap();
    engine
        .upsert_history_record(&HistoryRecord {
            nzo_id: old_id.clone(),
            name: "BaseJob".into(),
            nzb_name: "base.nzb".into(),
            category: "*".into(),
            pp: "U".into(),
            script: String::new(),
            status: "Failed".into(),
            fail_message: "Missing articles".into(),
            bytes: 128,
            storage: String::new(),
            path: String::new(),
            completed: 1_700_000_000,
            download_time: 1,
            postproc_time: 0,
            archived: false,
            stage_log: Vec::new(),
            retry_count: 0,
            password: None,
            failure_url: None,
            content_hash: String::new(),
            perf_telemetry: None,
        })
        .unwrap();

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
    let retry_resp: Value = client
        .post(api(&format!("mode=retry&value={old_id}")))
        .multipart(form)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(retry_resp["status"], true, "{retry_resp}");
    let new_id = retry_resp["nzo_id"].as_str().unwrap();
    let retried_job = engine.get_job(new_id).unwrap().unwrap();
    assert_eq!(retried_job.password.as_deref(), Some("SuppPw99"));

    // 2. Replacement NZB retry on a History-only failed row in default category `"*"` preserves
    //    `hist.password` AND lets `{{movies}}` auto-categorize instead of forcing `"*"`!
    engine
        .upsert_history_record(&HistoryRecord {
            nzo_id: "NZBrush_nzo_hist_only".into(),
            name: "HistOnly".into(),
            nzb_name: "hist.nzb".into(),
            category: "*".into(),
            pp: "U".into(),
            script: String::new(),
            status: "Failed".into(),
            fail_message: "URL fetch failed".into(),
            bytes: 0,
            storage: String::new(),
            path: String::new(),
            completed: 1_700_000_010,
            download_time: 0,
            postproc_time: 0,
            archived: false,
            stage_log: Vec::new(),
            retry_count: 0,
            password: Some("SavedHistPw".into()),
            failure_url: None,
            content_hash: String::new(),
            perf_telemetry: None,
        })
        .unwrap();

    let repl_form = multipart::Form::new()
        .text("value", "NZBrush_nzo_hist_only")
        .part(
            "nzbfile",
            multipart::Part::bytes(sample_nzb().into_bytes())
                .file_name("{{movies}}Replacement.nzb"),
        );
    let repl_resp: Value = client
        .post(api("mode=retry&value=NZBrush_nzo_hist_only"))
        .multipart(repl_form)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(repl_resp["status"], true, "{repl_resp}");
    let repl_id = repl_resp["nzo_id"].as_str().unwrap();
    let repl_job = engine.get_job(repl_id).unwrap().unwrap();
    assert_eq!(repl_job.category, "movies");
    assert_eq!(repl_job.password.as_deref(), Some("SavedHistPw"));

    handle.abort();
}
