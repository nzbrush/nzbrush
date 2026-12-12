use super::*;

#[tokio::test]
async fn test_addfile_malformed_returns_200_and_records_warnings() {
    let (_tmp, _engine, base, handle) = setup_test_api(false).await;
    let client = reqwest::Client::new();

    for (fname, payload) in [
        ("empty.nzb", Vec::new()),
        ("not_xml.nzb", b"hello not xml".to_vec()),
        (
            "bad_utf8.nzb",
            b"<nzb><file subject=\"\xff\xfe\"></file></nzb>".to_vec(),
        ),
        (
            "truncated.nzb",
            sample_nzb().as_bytes()[..sample_nzb().len() / 2].to_vec(),
        ),
    ] {
        let form =
            multipart::Form::new().part("name", multipart::Part::bytes(payload).file_name(fname));
        let resp = client
            .post(format!("{base}?mode=addfile&apikey=test-api-key"))
            .multipart(form)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "malformed {fname} must return HTTP 200");
        let body: Value = resp.json().await.unwrap();
        assert_eq!(
            body["status"], false,
            "malformed {fname} must have status=false"
        );
        assert_eq!(body["nzo_ids"], serde_json::json!([]));
        assert!(body["error"].as_str().is_some());
    }

    let w_resp: Value = client
        .get(format!("{base}?mode=warnings&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let warnings = w_resp["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 4);
    assert_eq!(warnings[0]["type"], "WARNING");
    assert!(warnings[0]["text"].as_str().is_some());
    assert!(warnings[0]["time"].as_i64().is_some());

    let clear_resp: Value = client
        .get(format!(
            "{base}?mode=warnings&name=clear&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(clear_resp["status"], true);

    let w_after: Value = client
        .get(format!("{base}?mode=warnings&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(w_after["warnings"].as_array().unwrap().is_empty());

    handle.abort();
}

#[tokio::test]
async fn test_incomplete_label_and_queue_schema_fields() {
    let (_tmp, engine, base, handle) = setup_test_api(true).await;
    engine.pause_global(None).await;
    let client = reqwest::Client::new();

    // 1. Valid NZB -> labels: []
    let form_ok = multipart::Form::new().part(
        "name",
        multipart::Part::bytes(sample_nzb().into_bytes()).file_name("ok.nzb"),
    );
    let r_ok: Value = client
        .post(format!("{base}?mode=addfile&apikey=test-api-key"))
        .multipart(form_ok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_ok["status"], true);
    let ok_id = r_ok["nzo_ids"][0].as_str().unwrap().to_string();

    // 2. Truncated NZB under allow_incomplete_nzb=true -> labels: ["INCOMPLETE"]
    let trunc = format!(
        "{}<file subject=\"broken\" date=\"1700000000\"><segments>",
        &sample_nzb()[..sample_nzb().rfind("<file").unwrap()]
    );
    let form_inc = multipart::Form::new().part(
        "name",
        multipart::Part::bytes(trunc.into_bytes()).file_name("trunc.nzb"),
    );
    let r_inc: Value = client
        .post(format!("{base}?mode=addfile&apikey=test-api-key"))
        .multipart(form_inc)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_inc["status"], true);
    let inc_id = r_inc["nzo_ids"][0].as_str().unwrap().to_string();

    let q: Value = client
        .get(format!("{base}?mode=queue&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let queue = &q["queue"];
    for key in [
        "cache_art",
        "cache_size",
        "diskspace1",
        "diskspace1_norm",
        "diskspace2",
        "diskspace2_norm",
        "diskspacetotal1",
        "diskspacetotal2",
        "finish",
        "finishaction",
        "have_quota",
        "have_warnings",
        "left_quota",
        "pause_int",
        "quota",
    ] {
        assert!(queue.get(key).is_some(), "queue missing field {key}");
    }

    let slots = queue["slots"].as_array().unwrap();
    let slot_ok = slots.iter().find(|s| s["nzo_id"] == ok_id).unwrap();
    let slot_inc = slots.iter().find(|s| s["nzo_id"] == inc_id).unwrap();
    let job = engine.get_job(&ok_id).unwrap().unwrap();
    assert!(job.bytes_total > 0);
    assert_eq!(slot_ok["activity"], slot_ok["status"]);
    assert_eq!(slot_ok["bytes_total"], job.bytes_total);
    assert_eq!(slot_ok["bytes_downloaded"], job.bytes_downloaded);
    assert_eq!(
        slot_ok["bytes_left"],
        job.bytes_total - job.bytes_downloaded
    );
    assert_eq!(slot_ok["labels"], serde_json::json!([]));
    assert_eq!(slot_inc["labels"], serde_json::json!(["INCOMPLETE"]));
    for key in [
        "avg_age",
        "direct_unpack",
        "labels",
        "mbmissing",
        "password",
        "time_added",
        "unpackopts",
    ] {
        assert!(slot_ok.get(key).is_some(), "queue slot missing field {key}");
    }

    // The manifest may include reserve PAR2 volumes even after the download phase.
    // Filtering the queue to this job must not hide another job from the global estimate.
    let mut verifying = job;
    verifying.status = nzbrush_core::state::JobStatus::Verifying;
    verifying.bytes_downloaded = verifying.bytes_total - 1024;
    engine.update_job_record(&verifying).unwrap();
    let filtered: Value = client
        .get(format!(
            "{base}?mode=queue&apikey=test-api-key&nzo_ids={ok_id}"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let queue = &filtered["queue"];
    let other = engine.get_job(&inc_id).unwrap().unwrap();
    assert_eq!(
        queue["download_estimate"]["bytes_left"],
        other.bytes_total - other.bytes_downloaded
    );
    // Past its transfer the job belongs to History: it waits there as `Queued`.
    assert_eq!(queue["slots"], serde_json::json!([]));
    assert_eq!(queue["noofslots"], 0);
    assert_eq!(queue["pp_waiting"], 1);
    let history: Value = client
        .get(format!(
            "{base}?mode=history&apikey=test-api-key&nzo_ids={ok_id}"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(history["history"]["ppslots"], 1);
    assert_eq!(history["history"]["noofslots"], 1);
    assert_eq!(history["history"]["slots"][0]["nzo_id"], ok_id);
    assert_eq!(history["history"]["slots"][0]["status"], "Queued");
    assert_eq!(history["history"]["slots"][0]["loaded"], false);

    handle.abort();
}

#[tokio::test]
async fn test_paused_all_semantics() {
    let (_tmp, _engine, base, handle) = setup_test_api(false).await;
    let client = reqwest::Client::new();

    // Global pause sets paused=true, paused_all=false
    client
        .get(format!("{base}?mode=pause&apikey=test-api-key"))
        .send()
        .await
        .unwrap();
    let q: Value = client
        .get(format!("{base}?mode=queue&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q["queue"]["paused"], true);
    assert_eq!(q["queue"]["pp_paused"], false);
    assert_eq!(q["queue"]["paused_all"], false);

    // pause_all sets both paused and pp_paused -> paused_all=true
    client
        .get(format!("{base}?mode=pause_all&apikey=test-api-key"))
        .send()
        .await
        .unwrap();
    let q2: Value = client
        .get(format!("{base}?mode=queue&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q2["queue"]["paused"], true);
    assert_eq!(q2["queue"]["pp_paused"], true);
    assert_eq!(q2["queue"]["paused_all"], true);

    handle.abort();
}

#[tokio::test]
async fn test_move_nzf_bulk_strict_validation() {
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    engine.pause_global(None).await;
    let add = engine
        .add_nzb_bytes(
            "sample.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();
    let client = reqwest::Client::new();

    let files_before: Value = client
        .get(format!(
            "{base}?mode=get_files&value={nzo_id}&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let f_arr = files_before["files"].as_array().unwrap();
    assert_eq!(f_arr[0]["bytes"], "10240.00");
    let nzf2 = f_arr[2]["nzf_id"].as_str().unwrap().to_string();

    // 1. name=up without size -> error & unchanged order
    let err_resp: Value = client
        .get(format!(
            "{base}?mode=move_nzf_bulk&name=up&value={nzo_id}&nzf_ids={nzf2}&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(err_resp["status"], false);
    assert_eq!(err_resp["error"], "expects one parameter");

    // 2. mode=queue&name=move_nzf_bulk -> ignored, returns queue, order unchanged
    let q_form: Value = client
        .get(format!(
            "{base}?mode=queue&name=move_nzf_bulk&value={nzo_id}&nzf_ids={nzf2}&value2=top&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(q_form.get("queue").is_some());

    let files_after: Value = client
        .get(format!(
            "{base}?mode=get_files&value={nzo_id}&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let names_after: Vec<&str> = files_after["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["filename"].as_str().unwrap())
        .collect();
    assert_eq!(names_after, vec!["part1.dat", "part2.dat", "part3.dat"]);

    handle.abort();
}

#[tokio::test]
async fn test_history_status_and_server_stats_schema() {
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    let now = jiff::Timestamp::now().as_second();
    let rec = HistoryRecord {
        nzo_id: "hist-1".into(),
        name: "SampleJob".into(),
        nzb_name: "sample.nzb".into(),
        category: "*".into(),
        pp: "D".into(),
        script: "dump.sh".into(),
        status: "Completed".into(),
        fail_message: String::new(),
        bytes: 1_048_576,
        storage: "/tmp/complete/SampleJob".into(),
        path: "/tmp/incomplete/SampleJob".into(),
        completed: now,
        download_time: 2,
        postproc_time: 1,
        archived: false,
        stage_log: Vec::new(),
        retry_count: 0,
        password: None,
        failure_url: None,
        content_hash: "abcdef0123456789".into(),
        perf_telemetry: None,
    };
    engine.upsert_history_record(&rec).unwrap();
    engine
        .insert_script_log(&ScriptLogRecord {
            id: 0,
            nzo_id: "hist-1".into(),
            script_name: "dump.sh".into(),
            stage: "postproc".into(),
            exit_code: 0,
            output: "line one\nsecond line of script output\n".into(),
            started_at: now - 1,
            finished_at: now,
        })
        .unwrap();

    let client = reqwest::Client::new();
    let h_resp: Value = client
        .get(format!("{base}?mode=history&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let hist = &h_resp["history"];
    for k in [
        "day_size",
        "week_size",
        "month_size",
        "total_size",
        "last_history_update",
        "ppslots",
    ] {
        assert!(hist.get(k).is_some(), "history missing {k}");
    }
    let slot = &hist["slots"][0];
    assert_eq!(slot["retry"], false);
    assert_eq!(slot["script_line"], "second line of script output");
    assert_eq!(slot["downloaded"], 1_048_576);
    assert_eq!(slot["loaded"], false);
    assert_eq!(slot["md5sum"], "abcdef0123456789");

    let st_resp: Value = client
        .get(format!("{base}?mode=fullstatus&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let st = &st_resp["status"];
    assert_eq!(st["confighelpuri"], "");
    assert!(st["new_release"].is_null());
    assert!(st["new_rel_url"].is_null());
    assert!(st["pid"].as_u64().is_some());
    assert!(st["servers"].as_array().is_some());
    assert!(st["warnings"].as_array().is_some());

    let ss_resp: Value = client
        .get(format!("{base}?mode=server_stats&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let today = super::super::status::local_today_key();
    let sim1 = &ss_resp["servers"]["sim1"];
    let daily_map = sim1["daily"].as_object().unwrap();
    assert!(daily_map.get(&today).and_then(Value::as_u64).is_some());
    let tried_map = sim1["articles_tried"].as_object().unwrap();
    let failed_map = sim1["articles_failed"].as_object().unwrap();
    assert!(tried_map.get(&today).and_then(Value::as_u64).is_some());
    assert!(failed_map.get(&today).and_then(Value::as_u64).is_some());

    handle.abort();
}

#[tokio::test]
async fn test_addlocalfile_and_addurl_malformed_nzb_handling() {
    use axum::routing::get;
    use axum::Router;

    let (tmp, engine, base, handle) = setup_test_api(false).await;
    engine.pause_global(None).await;
    let client = reqwest::Client::new();

    let nzb_dir = tmp.path().join("nzbs");
    std::fs::create_dir_all(&nzb_dir).unwrap();

    let valid = sample_nzb();
    let trunc = valid[..valid.len() / 2].to_string();
    let no_files = r#"<?xml version="1.0" encoding="UTF-8"?><nzb xmlns="http://www.newzbin.com/DTD/2003/nzb"></nzb>"#.to_string();
    let variants: Vec<(&str, Vec<u8>)> = vec![
        ("cz_not_xml.nzb", b"not xml at all".to_vec()),
        ("cz_truncated.nzb", trunc.into_bytes()),
        ("cz_empty_file.nzb", Vec::new()),
        ("cz_no_files.nzb", no_files.into_bytes()),
    ];

    for (fname, data) in &variants {
        std::fs::write(nzb_dir.join(fname), data).unwrap();
    }
    std::fs::write(nzb_dir.join("valid.nzb"), valid.as_bytes()).unwrap();

    // Serve files over local HTTP for addurl testing
    let serve_dir = nzb_dir.clone();
    let file_router = Router::new().route(
        "/:fname",
        get(
            move |axum::extract::Path(fname): axum::extract::Path<String>| {
                let dir = serve_dir.clone();
                async move {
                    match std::fs::read(dir.join(&fname)) {
                        Ok(bytes) => (axum::http::StatusCode::OK, bytes),
                        Err(_) => (axum::http::StatusCode::NOT_FOUND, Vec::new()),
                    }
                }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let file_addr = listener.local_addr().unwrap();
    let file_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, file_router).await;
    });

    // 1. addlocalfile on each malformed variant -> HTTP 200, status=false, nzo_ids=[], warning recorded, no queue/history
    for (fname, _) in &variants {
        let path = nzb_dir.join(fname);
        let resp = client
            .get(format!("{base}?mode=addlocalfile&apikey=test-api-key"))
            .query(&[("name", path.to_string_lossy().as_ref())])
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            200,
            "addlocalfile {fname} must return HTTP 200"
        );
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["status"], false);
        assert_eq!(body["nzo_ids"], serde_json::json!([]));
        assert!(body["error"].as_str().is_some());
    }
    assert!(engine.list_active_jobs().unwrap().is_empty());
    assert!(engine
        .list_history(false, false, None, None)
        .unwrap()
        .is_empty());
    assert_eq!(engine.list_warnings().unwrap().len(), 4);

    // 2. addurl on each malformed variant -> HTTP 200, status=true, nzo_ids=[id], Failed history entry
    for (fname, _) in &variants {
        let url = format!("http://{file_addr}/{fname}");
        let resp = client
            .get(format!("{base}?mode=addurl&apikey=test-api-key"))
            .query(&[("name", url.as_str())])
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "addurl {fname} must return HTTP 200");
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["status"], true);
        let ids = body["nzo_ids"].as_array().unwrap();
        assert_eq!(ids.len(), 1);
        let id = ids[0].as_str().unwrap();

        let mut entry = None;
        for _ in 0..100 {
            let hist = engine.list_history(false, false, None, None).unwrap();
            if let Some(found) = hist.into_iter().find(|h| h.nzo_id == id) {
                entry = Some(found);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let entry = entry.expect("failed history entry missing");
        assert_eq!(entry.status, "Failed");
        assert_eq!(
            entry.fail_message,
            format!("URL Fetching failed; Empty NZB file {fname}")
        );
    }
    assert!(engine.list_active_jobs().unwrap().is_empty());
    assert_eq!(engine.list_warnings().unwrap().len(), 8);

    // 3. addurl on valid NZB -> HTTP 200, status=true, enqueued
    let ok_url = format!("http://{file_addr}/valid.nzb");
    let ok_resp = client
        .get(format!("{base}?mode=addurl&apikey=test-api-key"))
        .query(&[("name", ok_url.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), 200);
    let ok_body: Value = ok_resp.json().await.unwrap();
    assert_eq!(ok_body["status"], true);
    assert_eq!(ok_body["nzo_ids"].as_array().unwrap().len(), 1);
    assert_eq!(engine.list_active_jobs().unwrap().len(), 1);

    file_handle.abort();
    handle.abort();
}

#[test]
fn test_redact_urls_in_text_preserves_punctuation_and_masks_schemes() {
    let input = "error sending request for url (http://127.0.0.1:9/getnzb?id=2&apikey=RefusedKey123): \
                 via socks5h://pxu:PxPass456@127.0.0.1:1080, fallback 'https://u:WebPass789@example.invalid/dl?token=Tok999'; \
                 alt socks4://s4u:S4Pass@127.0.0.1:1081: and \"socks5://s5u:S5Pass@127.0.0.1:1082\"";
    let out = super::super::redact_urls_in_text(input);
    for secret in [
        "RefusedKey123",
        "PxPass456",
        "WebPass789",
        "Tok999",
        "S4Pass",
        "S5Pass",
    ] {
        assert!(!out.contains(secret), "secret '{secret}' leaked in: {out}");
    }
    assert!(out.contains("for url (http://127.0.0.1:9/getnzb?id=2&apikey="));
    assert!(out.contains("): via socks5h://pxu:"));
    assert!(out.contains("@127.0.0.1:1080, fallback 'https://u:"));
    assert!(out.contains("'; alt socks4://s4u:"));
    assert!(out.contains("@127.0.0.1:1081: and \"socks5://s5u:"));
    assert!(out.ends_with("@127.0.0.1:1082\""));
}

#[tokio::test]
async fn test_addurl_failure_redacts_secrets_in_response_history_and_warnings() {
    use axum::routing::get;
    use axum::Router;

    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    let client = reqwest::Client::new();

    // Local 404 endpoint to exercise HTTP error URL redaction alongside connection-refused.
    let not_found_router = Router::new().route(
        "/getnzb",
        get(|| async { axum::http::StatusCode::NOT_FOUND }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nf_addr = listener.local_addr().unwrap();
    let nf_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, not_found_router).await;
    });

    let secret_refused = "SuperSecretAddUrlKey999";
    let secret_404 = "SuperSecret404Key888";
    let urls = [
        format!("http://127.0.0.1:9/getnzb?id=2&apikey={secret_refused}"),
        format!("http://{nf_addr}/getnzb?id=1&apikey={secret_404}"),
    ];

    for target_url in &urls {
        let resp = client
            .get(format!("{base}?mode=addurl&apikey=test-api-key"))
            .query(&[("name", target_url.as_str())])
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let resp_text = resp.text().await.unwrap();
        assert!(
            !resp_text.contains(secret_refused) && !resp_text.contains(secret_404),
            "secret leaked in addurl response: {resp_text}"
        );
    }

    // Wait briefly for both background addurl fetches to fail into history.
    for _ in 0..150 {
        if engine.list_history(false, false, None, None).unwrap().len() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let hist_text = client
        .get(format!("{base}?mode=history&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let warn_text = client
        .get(format!("{base}?mode=warnings&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let status_text = client
        .get(format!("{base}?mode=fullstatus&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    for (label, body) in [
        ("history", &hist_text),
        ("warnings", &warn_text),
        ("fullstatus", &status_text),
    ] {
        for secret in [secret_refused, secret_404] {
            assert!(
                !body.contains(secret),
                "secret '{secret}' leaked in {label} JSON: {body}"
            );
        }
    }

    // Also assert persisted store records themselves do not hold the raw secret.
    let stored_hist = engine.list_history(false, false, None, None).unwrap();
    assert_eq!(stored_hist.len(), 2);
    for rec in &stored_hist {
        for secret in [secret_refused, secret_404] {
            assert!(!rec.name.contains(secret));
            assert!(!rec.fail_message.contains(secret));
            for st in &rec.stage_log {
                for a in &st.actions {
                    assert!(!a.contains(secret));
                }
            }
        }
    }
    let stored_warnings = engine.list_warnings().unwrap();
    assert!(stored_warnings.len() >= 2);
    for w in &stored_warnings {
        for secret in [secret_refused, secret_404] {
            assert!(!w.text.contains(secret));
        }
    }

    nf_handle.abort();
    handle.abort();
}

#[tokio::test]
async fn test_speedlimit_display_when_bandwidth_max_active_at_100_percent() {
    let (tmp, engine, base, handle) = setup_test_api(false).await;
    let client = reqwest::Client::new();

    // Initially unlimited (bandwidth_max = 0, no limit) -> "0" / "0"
    let q0: Value = client
        .get(format!("{base}?mode=queue&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q0["queue"]["speedlimit"], "0");
    assert_eq!(q0["queue"]["speedlimit_abs"], "0");

    // Configure bandwidth_max = 50M (52,428,800 B/s) with no percentage override
    let set_max: Value = client
        .get(format!(
            "{base}?mode=set_config&section=misc&keyword=bandwidth_max&value=50M&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(set_max["status"], true);
    assert_eq!(set_max["bandwidth_max"], 52_428_800u64);

    let q1: Value = client
        .get(format!("{base}?mode=queue&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q1["queue"]["speedlimit"], "100");
    assert_eq!(q1["queue"]["speedlimit_abs"], "52428800");

    let st1: Value = client
        .get(format!("{base}?mode=status&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st1["status"]["speedlimit"], "100");
    assert_eq!(st1["status"]["speedlimit_abs"], "52428800");

    // Set a transient percentage override (40% = 20,971,520 B/s)
    let set_pct: Value = client
        .get(format!(
            "{base}?mode=config&name=speedlimit&value=40&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(set_pct["status"], true);
    let q_pct: Value = client
        .get(format!("{base}?mode=queue&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q_pct["queue"]["speedlimit"], "40");
    assert_eq!(q_pct["queue"]["speedlimit_abs"], "20971520");

    // Explicitly setting speedlimit=0 disables limit -> "0" / "0"
    client
        .get(format!(
            "{base}?mode=config&name=speedlimit&value=0&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap();
    let q_zero: Value = client
        .get(format!("{base}?mode=queue&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q_zero["queue"]["speedlimit"], "0");
    assert_eq!(q_zero["queue"]["speedlimit_abs"], "0");

    // Simulate restart from persisted TOML: speedlimit_percent resets to None, bandwidth_max=50M persists
    handle.abort();
    drop(engine);

    let reloaded_cfg = Config::load_toml(&tmp.path().join("nzbrush.toml")).unwrap();
    assert_eq!(reloaded_cfg.bandwidth_max_bps, 52_428_800);
    assert_eq!(reloaded_cfg.speedlimit_percent, None);
    let engine2 = NzbEngine::new(reloaded_cfg).unwrap();
    let (addr2, handle2) = spawn_http_server(engine2, "127.0.0.1:0").await.unwrap();
    let base2 = format!("http://{addr2}/api");

    let q_after: Value = client
        .get(format!("{base2}?mode=queue&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q_after["queue"]["speedlimit"], "100");
    assert_eq!(q_after["queue"]["speedlimit_abs"], "52428800");

    let st_after: Value = client
        .get(format!("{base2}?mode=status&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st_after["status"]["speedlimit"], "100");
    assert_eq!(st_after["status"]["speedlimit_abs"], "52428800");

    handle2.abort();
}

#[tokio::test]
async fn test_addfile_accepts_large_nzb_over_2mib() {
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    engine.pause_global(None).await;
    let client = reqwest::Client::new();

    // Build a valid > 2.5 MiB NZB to confirm the Axum body limit exceeds its 2 MiB default.
    let mut big_nzb = String::with_capacity(3 * 1024 * 1024);
    big_nzb.push_str(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n",
    );
    for f in 0..30usize {
        big_nzb.push_str(&format!(
            "  <file poster=\"p@example.invalid\" date=\"1700000000\" subject=\"Big [{}/30] - &quot;part{f:03}.bin&quot; yEnc (1/1000)\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments>\n",
            f + 1
        ));
        for s in 1..=1000usize {
            big_nzb.push_str(&format!(
                "      <segment bytes=\"750000\" number=\"{s}\">f{f:03}s{s:04}-padding-segment-id@example.invalid</segment>\n"
            ));
        }
        big_nzb.push_str("    </segments>\n  </file>\n");
    }
    big_nzb.push_str("</nzb>\n");
    assert!(
        big_nzb.len() > 2 * 1024 * 1024,
        "test NZB must exceed 2 MiB, got {} bytes",
        big_nzb.len()
    );

    let form = multipart::Form::new().part(
        "name",
        multipart::Part::bytes(big_nzb.into_bytes()).file_name("large_release.nzb"),
    );
    let resp = client
        .post(format!("{base}?mode=addfile&apikey=test-api-key"))
        .multipart(form)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], true);
    assert_eq!(body["nzo_ids"].as_array().unwrap().len(), 1);

    handle.abort();
}

#[tokio::test]
async fn test_multipart_body_limit_and_error_reporting() {
    assert_eq!(crate::MAX_API_BODY_BYTES, (256 + 4) * 1024 * 1024);

    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    engine.pause_global(None).await;
    let client = reqwest::Client::new();

    // Send a truncated/broken multipart body (missing closing boundary) so multipart reading errors out.
    let broken_body = "--testboundary\r\n\
        Content-Disposition: form-data; name=\"name\"; filename=\"broken.nzb\"\r\n\
        Content-Type: application/octet-stream\r\n\r\n\
        <nzb>partial-without-closing-boundary";
    let resp = client
        .post(format!("{base}?mode=addfile&apikey=test-api-key"))
        .header(
            reqwest::header::CONTENT_TYPE,
            "multipart/form-data; boundary=testboundary",
        )
        .body(broken_body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], false);
    assert_eq!(body["nzo_ids"], serde_json::json!([]));
    let err = body["error"].as_str().unwrap_or("");
    assert!(
        err.starts_with("Multipart upload error:"),
        "expected explicit multipart error, got: {err}"
    );
    assert!(
        !err.contains("Missing multipart"),
        "must not fall through to missing multipart error: {err}"
    );

    let warnings = engine.list_warnings().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w.text.starts_with("Multipart upload error:")),
        "expected warning recorded for multipart upload error, got: {warnings:?}"
    );

    handle.abort();
}

#[tokio::test]
async fn test_queue_and_history_limit_zero_and_start_semantics() {
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    engine.pause_global(None).await;
    let client = reqwest::Client::new();

    // Enqueue 3 active jobs
    for i in 1..=3 {
        let nzb = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="test@example.com" date="170000000{i}" subject="Job{i} &quot;file{i}.bin&quot; yEnc (1/1)">
<groups><group>alt.binaries.test</group></groups>
<segments><segment bytes="1024" number="1">job{i}-seg1@example.invalid</segment></segments>
  </file>
</nzb>"#
        );
        let form = multipart::Form::new().part(
            "name",
            multipart::Part::bytes(nzb.into_bytes()).file_name(format!("job{i}.nzb")),
        );
        let resp = client
            .post(format!(
                "{base}?mode=addfile&nzbname=Job{i}&apikey=test-api-key"
            ))
            .multipart(form)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["status"], true);
    }

    // Insert 1 history item
    let hist_rec = HistoryRecord {
        nzo_id: "NZBrush_nzo_hist_limit0_1".to_string(),
        name: "CompletedJob1".to_string(),
        nzb_name: "completed1.nzb".to_string(),
        category: "*".to_string(),
        pp: "D".to_string(),
        script: String::new(),
        status: "Completed".to_string(),
        fail_message: String::new(),
        bytes: 2048,
        storage: String::new(),
        path: String::new(),
        completed: jiff::Timestamp::now().as_second(),
        download_time: 1,
        postproc_time: 0,
        archived: false,
        stage_log: Vec::new(),
        retry_count: 0,
        password: None,
        failure_url: None,
        content_hash: "hash1".to_string(),
        perf_telemetry: None,
    };
    engine.upsert_history_record(&hist_rec).unwrap();

    // 1. queue (no params) -> 3 slots, noofslots=3, noofslots_total=3
    let q_default: Value = client
        .get(format!("{base}?mode=queue&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q_default["queue"]["slots"].as_array().unwrap().len(), 3);
    assert_eq!(q_default["queue"]["noofslots"], 3);
    assert_eq!(q_default["queue"]["noofslots_total"], 3);

    // 2. queue&limit=0 -> 3 slots, noofslots=3, noofslots_total=3
    let q_lim0: Value = client
        .get(format!("{base}?mode=queue&limit=0&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q_lim0["queue"]["slots"].as_array().unwrap().len(), 3);
    assert_eq!(q_lim0["queue"]["noofslots"], 3);
    assert_eq!(q_lim0["queue"]["noofslots_total"], 3);

    // 3. queue&start=1&limit=0 -> 3 slots (limit=0 is unlimited AND ignores start on queue)
    let q_start1_lim0: Value = client
        .get(format!(
            "{base}?mode=queue&start=1&limit=0&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q_start1_lim0["queue"]["slots"].as_array().unwrap().len(), 3);
    assert_eq!(q_start1_lim0["queue"]["noofslots"], 3);
    assert_eq!(q_start1_lim0["queue"]["noofslots_total"], 3);

    // 4. queue&limit=2 -> 2 slots, noofslots=3 (filtered total), noofslots_total=3
    let q_lim2: Value = client
        .get(format!("{base}?mode=queue&limit=2&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q_lim2["queue"]["slots"].as_array().unwrap().len(), 2);
    assert_eq!(q_lim2["queue"]["noofslots"], 3);
    assert_eq!(q_lim2["queue"]["noofslots_total"], 3);
    assert_eq!(q_lim2["queue"]["slots"][0]["index"], 0);
    assert_eq!(q_lim2["queue"]["slots"][1]["index"], 1);

    // 5. queue&start=1&limit=2 -> 2 slots (skips 1, takes 2), noofslots=3
    let q_start1_lim2: Value = client
        .get(format!(
            "{base}?mode=queue&start=1&limit=2&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q_start1_lim2["queue"]["slots"].as_array().unwrap().len(), 2);
    assert_eq!(q_start1_lim2["queue"]["noofslots"], 3);
    assert_eq!(q_start1_lim2["queue"]["noofslots_total"], 3);
    assert_eq!(q_start1_lim2["queue"]["slots"][0]["index"], 1);
    assert_eq!(q_start1_lim2["queue"]["slots"][1]["index"], 2);

    // 6. history (no params) -> 1 slot, noofslots=1
    let h_default: Value = client
        .get(format!("{base}?mode=history&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(h_default["history"]["slots"].as_array().unwrap().len(), 1);
    assert_eq!(h_default["history"]["noofslots"], 1);

    // 7. history&limit=0 -> 1 slot (limit=0 means unlimited)
    let h_lim0: Value = client
        .get(format!("{base}?mode=history&limit=0&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(h_lim0["history"]["slots"].as_array().unwrap().len(), 1);
    assert_eq!(h_lim0["history"]["noofslots"], 1);

    // 8. history&start=1&limit=0 -> 0 slots (history still applies start, then takes unlimited)
    let h_start1_lim0: Value = client
        .get(format!(
            "{base}?mode=history&start=1&limit=0&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        h_start1_lim0["history"]["slots"].as_array().unwrap().len(),
        0
    );
    assert_eq!(h_start1_lim0["history"]["noofslots"], 1);

    // 9. history&limit=2 -> 1 slot
    let h_lim2: Value = client
        .get(format!("{base}?mode=history&limit=2&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(h_lim2["history"]["slots"].as_array().unwrap().len(), 1);
    assert_eq!(h_lim2["history"]["noofslots"], 1);

    handle.abort();
}

#[test]
fn test_server_stats_date_key_uses_given_timezone() {
    use jiff::tz::{Offset, TimeZone};

    // 2026-12-03 20:30:00 UTC is 2026-12-04 04:30:00 +08:00
    let ts = Offset::UTC
        .to_timestamp(jiff::civil::date(2026, 12, 3).at(20, 30, 0, 0))
        .unwrap();
    assert_eq!(
        super::super::status::format_date_key_in_tz(ts, &TimeZone::UTC),
        "2026-12-03"
    );
    let tz_plus8 = TimeZone::fixed(Offset::constant(8));
    assert_eq!(
        super::super::status::format_date_key_in_tz(ts, &tz_plus8),
        "2026-12-04"
    );
    let tz_minus5 = TimeZone::fixed(Offset::constant(-5));
    assert_eq!(
        super::super::status::format_date_key_in_tz(ts, &tz_minus5),
        "2026-12-03"
    );
}

#[tokio::test]
async fn test_fetching_job_status_maps_to_grabbing_in_queue() {
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    engine.pause_global(None).await;
    let client = reqwest::Client::new();

    let form = multipart::Form::new().part(
        "name",
        multipart::Part::bytes(sample_nzb().into_bytes()).file_name("grab_test.nzb"),
    );
    let add_resp: Value = client
        .post(format!("{base}?mode=addfile&apikey=test-api-key"))
        .multipart(form)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let nzo_id = add_resp["nzo_ids"][0].as_str().unwrap().to_string();

    let mut job = engine.get_job(&nzo_id).unwrap().unwrap();
    job.status = nzbrush_core::state::JobStatus::Fetching;
    engine.update_job_record(&job).unwrap();

    let q: Value = client
        .get(format!("{base}?mode=queue&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let slots = q["queue"]["slots"].as_array().unwrap();
    assert_eq!(slots.len(), 1);
    assert_eq!(slots[0]["nzo_id"], nzo_id);
    assert_eq!(slots[0]["status"], "Grabbing");

    handle.abort();
}

#[tokio::test]
async fn test_addfile_zip_container_preserves_outer_category_prefix_and_password() {
    use nzbrush_core::config::CategoryConfig;

    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    engine.pause_global(None).await;
    engine.update_config(|c| {
        c.categories.push(CategoryConfig {
            name: "movies".into(),
            ..Default::default()
        });
    });
    let client = reqwest::Client::new();

    let data = sample_nzb().into_bytes();
    let mut crc = 0xFFFF_FFFFu32;
    for &b in &data {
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
    let name_b = b"inner_entry.nzb";
    let data_len = data.len() as u32;
    let name_len = name_b.len() as u16;
    let mut zip_bytes = Vec::new();
    zip_bytes.extend_from_slice(b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00");
    zip_bytes.extend_from_slice(&crc.to_le_bytes());
    zip_bytes.extend_from_slice(&data_len.to_le_bytes());
    zip_bytes.extend_from_slice(&data_len.to_le_bytes());
    zip_bytes.extend_from_slice(&name_len.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(name_b);
    zip_bytes.extend_from_slice(&data);
    let cd_offset = zip_bytes.len() as u32;
    zip_bytes.extend_from_slice(b"PK\x01\x02\x14\x00\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00");
    zip_bytes.extend_from_slice(&crc.to_le_bytes());
    zip_bytes.extend_from_slice(&data_len.to_le_bytes());
    zip_bytes.extend_from_slice(&data_len.to_le_bytes());
    zip_bytes.extend_from_slice(&name_len.to_le_bytes());
    zip_bytes.extend_from_slice(&[0u8; 16]);
    zip_bytes.extend_from_slice(name_b);
    let cd_len = (zip_bytes.len() as u32) - cd_offset;
    zip_bytes.extend_from_slice(b"PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00");
    zip_bytes.extend_from_slice(&cd_len.to_le_bytes());
    zip_bytes.extend_from_slice(&cd_offset.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());

    let form = multipart::Form::new().part(
        "name",
        multipart::Part::bytes(zip_bytes).file_name("{{movies}}Release{{ContainerPw}}.zip"),
    );
    let add_resp: Value = client
        .post(format!("{base}?mode=addfile&apikey=test-api-key"))
        .multipart(form)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(add_resp["status"], true, "{add_resp}");
    let nzo_id = add_resp["nzo_ids"][0].as_str().unwrap();
    let job = engine.get_job(nzo_id).unwrap().unwrap();
    assert_eq!(job.category, "movies");
    assert_eq!(job.password.as_deref(), Some("ContainerPw"));
    assert_eq!(
        job.source.original_filename.as_deref(),
        Some("{{movies}}Release{{ContainerPw}}.zip")
    );

    handle.abort();
}
