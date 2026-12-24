use super::*;
use serde_json::json;

#[tokio::test]
async fn test_addfile_malformed_returns_200_and_records_warnings() {
    let api = TestApiHarness::new(false).await;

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
        let body = api.upload_nzb("mode=addfile", "name", fname, payload).await;
        assert_eq!(
            body["status"], false,
            "malformed {fname} must have status=false"
        );
        assert_eq!(body["nzo_ids"], json!([]));
        assert!(body["error"].as_str().is_some());
    }

    let w_resp = api.get_json("mode=warnings").await;
    let warnings = w_resp["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 4);
    assert_eq!(warnings[0]["type"], "WARNING");
    assert!(warnings[0]["text"].as_str().is_some());
    assert!(warnings[0]["time"].as_i64().is_some());

    assert_eq!(
        api.get_json("mode=warnings&name=clear").await["status"],
        true
    );
    assert!(api.get_json("mode=warnings").await["warnings"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn queue_and_files_preserve_sub_mib_byte_counts_for_media_clients() {
    let api = TestApiHarness::new(false).await;
    api.engine.pause_global(None).await;
    let xml = r#"<nzb><file subject="small.mkv yEnc (1/1)" poster="user" date="1700000000">
        <groups><group>alt.test</group></groups>
        <segments><segment bytes="65536" number="1">test@example.invalid</segment></segments>
    </file></nzb>"#;
    let response = api
        .upload_nzb("mode=addfile", "name", "small.nzb", xml)
        .await;
    let id = response["nzo_ids"][0].as_str().unwrap();
    let queue = api.get_json("mode=queue").await;
    let files = api.get_json(&format!("mode=get_files&value={id}")).await;
    for row in [
        &queue["queue"],
        &queue["queue"]["slots"][0],
        &files["files"][0],
    ] {
        for field in ["mb", "mbleft"] {
            assert_eq!(row[field], "0.0625");
        }
    }
}

#[tokio::test]
async fn queue_stream_counter_advances_before_durable_progress() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let api = TestApiHarness::new(false).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    api.engine.upsert_server(ServerConfig {
        port: listener.local_addr().unwrap().port(),
        connections: 1,
        ssl: false,
        ..default_test_server()
    });
    let xml = r#"<nzb><file subject="movie.mkv yEnc (1/2)" poster="user" date="1700000000">
        <groups><group>alt.test</group></groups>
        <segments>
            <segment bytes="4" number="1">one@example.invalid</segment>
            <segment bytes="4" number="2">two@example.invalid</segment>
        </segments></file></nzb>"#;
    let added = api
        .upload_nzb("mode=addfile", "name", "movie.nzb", xml)
        .await;
    let id = added["nzo_ids"][0].as_str().unwrap();
    let queued = api.get_json("mode=queue").await;
    let slot = &queued["queue"]["slots"][0];
    assert!(slot.get("download_stream_id").is_none());
    assert!(slot.get("download_counter").is_none());

    // Leave the second part outstanding so the first stays in the write cache.
    let server = tokio::spawn(async move {
        const FIRST: &str = concat!(
            "222 0 <one@example.invalid>\r\n",
            "=ybegin part=1 total=2 line=128 size=8 name=movie.mkv\r\n",
            "=ypart begin=1 end=4\r\nabcd\r\n",
            "=yend size=4 part=1 pcrc32=ae48ff24\r\n.\r\n",
        );
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, mut writer) = stream.into_split();
        writer.write_all(b"200 ready\r\n").await.unwrap();
        let mut lines = BufReader::new(reader).lines();
        while let Some(line) = lines.next_line().await.unwrap() {
            if !line.starts_with("BODY ") {
                writer.write_all(b"200 OK\r\n").await.unwrap();
            } else if line.contains("one@example.invalid") {
                writer.write_all(FIRST.as_bytes()).await.unwrap();
            }
        }
    });
    let engine = api.engine.clone();
    let worker = tokio::spawn(async move { engine.download_next_job().await });
    assert!(
        nzbrush_test_support::until(Duration::from_secs(5), || {
            api.engine.ui_event_fingerprint().download_counter > 0
        })
        .await
    );
    let live = api.get_json("mode=queue").await;
    let slot = &live["queue"]["slots"][0];
    assert_eq!(slot["nzo_id"], id);
    assert_eq!(slot["bytes_downloaded"], 0);
    assert_eq!(slot["download_counter"], live["queue"]["download_counter"]);
    assert!(slot["download_counter"].as_u64().unwrap() > 0);
    let stream_id = slot["download_stream_id"].as_str().unwrap();
    assert_ne!(stream_id, id);
    let again = api.get_json("mode=queue").await;
    assert_eq!(again["queue"]["slots"][0]["download_stream_id"], stream_id);

    api.engine.pause_global(None).await;
    server.abort();
    tokio::time::timeout(Duration::from_secs(5), worker)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(api.engine.download_stream_counter(id).is_none());
}

#[tokio::test]
async fn test_incomplete_label_and_queue_schema_fields() {
    let api = TestApiHarness::new(true).await;
    let engine = &api.engine;
    engine.pause_global(None).await;

    // 1. Valid NZB -> labels: []
    let r_ok = api
        .upload_nzb("mode=addfile", "name", "ok.nzb", sample_nzb())
        .await;
    assert_eq!(r_ok["status"], true);
    let ok_id = r_ok["nzo_ids"][0].as_str().unwrap().to_string();

    // 2. Truncated NZB under allow_incomplete_nzb=true -> labels: ["INCOMPLETE"]
    let trunc = format!(
        "{}<file subject=\"broken\" date=\"1700000000\"><segments>",
        &sample_nzb()[..sample_nzb().rfind("<file").unwrap()]
    );
    let r_inc = api
        .upload_nzb("mode=addfile", "name", "trunc.nzb", trunc)
        .await;
    assert_eq!(r_inc["status"], true);
    let inc_id = r_inc["nzo_ids"][0].as_str().unwrap().to_string();

    let q = api.get_json("mode=queue").await;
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
    assert_eq!(slot_ok["labels"], json!([]));
    assert_eq!(slot_inc["labels"], json!(["INCOMPLETE"]));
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
    let filtered = api.get_json(&format!("mode=queue&nzo_ids={ok_id}")).await;
    let queue = &filtered["queue"];
    let other = engine.get_job(&inc_id).unwrap().unwrap();
    assert_eq!(
        queue["download_estimate"]["bytes_left"],
        other.bytes_total - other.bytes_downloaded
    );
    // Past its transfer the job belongs to History: it waits there as `Queued`.
    assert_eq!(queue["slots"], json!([]));
    assert_eq!(queue["noofslots"], 0);
    assert_eq!(queue["pp_waiting"], 1);
    let history = api.get_json(&format!("mode=history&nzo_ids={ok_id}")).await;
    assert_eq!(history["history"]["ppslots"], 1);
    assert_eq!(history["history"]["noofslots"], 1);
    assert_eq!(history["history"]["slots"][0]["nzo_id"], ok_id);
    assert_eq!(history["history"]["slots"][0]["status"], "Queued");
    assert_eq!(history["history"]["slots"][0]["loaded"], false);
}

#[tokio::test]
async fn test_paused_all_semantics() {
    let api = TestApiHarness::new(false).await;

    // Global pause sets paused=true, paused_all=false
    api.get_json("mode=pause").await;
    let q = api.get_json("mode=queue").await;
    assert_eq!(q["queue"]["paused"], true);
    assert_eq!(q["queue"]["pp_paused"], false);
    assert_eq!(q["queue"]["paused_all"], false);

    // pause_all sets both paused and pp_paused -> paused_all=true
    api.get_json("mode=pause_all").await;
    let q2 = api.get_json("mode=queue").await;
    assert_eq!(q2["queue"]["paused"], true);
    assert_eq!(q2["queue"]["pp_paused"], true);
    assert_eq!(q2["queue"]["paused_all"], true);
}

#[tokio::test]
async fn test_move_nzf_bulk_strict_validation() {
    let api = TestApiHarness::new(false).await;
    api.engine.pause_global(None).await;
    let nzo_id = api
        .engine
        .add_nzb_bytes(
            "sample.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    let files_before = api
        .get_json(&format!("mode=get_files&value={nzo_id}"))
        .await;
    let f_arr = files_before["files"].as_array().unwrap();
    assert_eq!(f_arr[0]["bytes"], "10240.00");
    let nzf2 = f_arr[2]["nzf_id"].as_str().unwrap().to_string();

    // 1. name=up without size -> error & unchanged order
    let err_resp = api
        .get_json(&format!(
            "mode=move_nzf_bulk&name=up&value={nzo_id}&nzf_ids={nzf2}"
        ))
        .await;
    assert_eq!(err_resp["status"], false);
    assert_eq!(err_resp["error"], "expects one parameter");

    // 2. mode=queue&name=move_nzf_bulk -> ignored, returns queue, order unchanged
    let q_form = api
        .get_json(&format!(
            "mode=queue&name=move_nzf_bulk&value={nzo_id}&nzf_ids={nzf2}&value2=top"
        ))
        .await;
    assert!(q_form.get("queue").is_some());

    let files_after = api
        .get_json(&format!("mode=get_files&value={nzo_id}"))
        .await;
    let names_after: Vec<&str> = files_after["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["filename"].as_str().unwrap())
        .collect();
    assert_eq!(names_after, vec!["part1.dat", "part2.dat", "part3.dat"]);
}

#[tokio::test]
async fn test_history_status_and_server_stats_schema() {
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    let now = jiff::Timestamp::now().as_second();
    let mut rec = test_history_record("hist-1", "SampleJob", "Completed", now);
    rec.nzb_name = "sample.nzb".into();
    rec.script = "dump.sh".into();
    rec.bytes = 65_536;
    rec.storage = "/tmp/complete/SampleJob".into();
    rec.path = "/tmp/incomplete/SampleJob".into();
    rec.download_time = 2;
    rec.postproc_time = 1;
    rec.content_hash = "abcdef0123456789".into();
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

    let h_resp = api.get_json("mode=history").await;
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
    assert_eq!(slot["downloaded"], 65_536);
    assert_eq!(slot["bytes"], 65_536);
    assert_eq!(slot["loaded"], false);
    assert_eq!(slot["md5sum"], "abcdef0123456789");

    let st_resp = api.get_json("mode=fullstatus").await;
    let st = &st_resp["status"];
    assert_eq!(st["commit_id"], json!(option_env!("NZBRUSH_GIT_COMMIT")));
    assert_eq!(st["confighelpuri"], "");
    assert!(st["new_release"].is_null());
    assert!(st["new_rel_url"].is_null());
    assert!(st["pid"].as_u64().is_some());
    assert!(st["servers"].as_array().is_some());
    assert!(st["warnings"].as_array().is_some());

    let ss_resp = api.get_json("mode=server_stats").await;
    let today = super::super::status::local_today_key();
    let sim1 = &ss_resp["servers"]["sim1"];
    assert!(sim1["daily"]
        .as_object()
        .unwrap()
        .get(&today)
        .and_then(Value::as_u64)
        .is_some());
    assert!(sim1["articles_tried"]
        .as_object()
        .unwrap()
        .get(&today)
        .and_then(Value::as_u64)
        .is_some());
    assert!(sim1["articles_failed"]
        .as_object()
        .unwrap()
        .get(&today)
        .and_then(Value::as_u64)
        .is_some());
}

#[tokio::test]
async fn test_addlocalfile_and_addurl_malformed_nzb_handling() {
    use axum::routing::get;
    use axum::Router;

    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    engine.pause_global(None).await;

    let nzb_dir = api.path().join("nzbs");
    std::fs::create_dir_all(&nzb_dir).unwrap();

    let valid = sample_nzb();
    let trunc = valid[..valid.len() / 2].to_string();
    let no_files =
        r#"<?xml version="1.0" encoding="UTF-8"?><nzb xmlns="http://www.newzbin.com/DTD/2003/nzb"></nzb>"#
            .to_string();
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
        let body = api
            .get_json_params(
                "mode=addlocalfile",
                &[("name", path.to_string_lossy().as_ref())],
            )
            .await;
        assert_eq!(body["status"], false);
        assert_eq!(body["nzo_ids"], json!([]));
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
        let body = api
            .get_json_params("mode=addurl", &[("name", url.as_str())])
            .await;
        assert_eq!(body["status"], true);
        let ids = body["nzo_ids"].as_array().unwrap();
        assert_eq!(ids.len(), 1);
        let id = ids[0].as_str().unwrap();

        assert!(super::secrets_and_backups::wait_for_history_item(engine, id).await);
        let entry = engine
            .get_history_item(id)
            .unwrap()
            .expect("failed history entry missing");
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
    let ok_body = api
        .get_json_params("mode=addurl", &[("name", ok_url.as_str())])
        .await;
    assert_eq!(ok_body["status"], true);
    assert_eq!(ok_body["nzo_ids"].as_array().unwrap().len(), 1);
    assert_eq!(engine.list_active_jobs().unwrap().len(), 1);

    file_handle.abort();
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

    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;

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
        let resp = api
            .authed_get("mode=addurl")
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

    let wait = nzbrush_test_support::Poll::within(std::time::Duration::from_millis(10000));
    while !wait.expired() {
        if engine.list_history(false, false, None, None).unwrap().len() >= 2 {
            break;
        }
        wait.retry().await;
    }

    let hist_text = api.get_text("mode=history").await;
    let warn_text = api.get_text("mode=warnings").await;
    let status_text = api.get_text("mode=fullstatus").await;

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
}

#[tokio::test]
async fn test_speedlimit_display_when_bandwidth_max_active_at_100_percent() {
    let api = TestApiHarness::new(false).await;

    // Initially unlimited (bandwidth_max = 0, no limit) -> "0" / "0"
    let q0 = api.get_json("mode=queue").await;
    assert_eq!(q0["queue"]["speedlimit"], "0");
    assert_eq!(q0["queue"]["speedlimit_abs"], "0");

    // Configure bandwidth_max = 50M (52,428,800 B/s) with no percentage override
    let set_max = api
        .get_json("mode=set_config&section=misc&keyword=bandwidth_max&value=50M")
        .await;
    assert_eq!(set_max["status"], true);
    assert_eq!(set_max["bandwidth_max"], 52_428_800u64);

    let q1 = api.get_json("mode=queue").await;
    assert_eq!(q1["queue"]["speedlimit"], "100");
    assert_eq!(q1["queue"]["speedlimit_abs"], "52428800");

    let st1 = api.get_json("mode=status").await;
    assert_eq!(st1["status"]["speedlimit"], "100");
    assert_eq!(st1["status"]["speedlimit_abs"], "52428800");

    // Set a transient percentage override (40% = 20,971,520 B/s)
    let set_pct = api.get_json("mode=config&name=speedlimit&value=40").await;
    assert_eq!(set_pct["status"], true);
    let q_pct = api.get_json("mode=queue").await;
    assert_eq!(q_pct["queue"]["speedlimit"], "40");
    assert_eq!(q_pct["queue"]["speedlimit_abs"], "20971520");

    // Explicitly setting speedlimit=0 disables limit -> "0" / "0"
    api.get_json("mode=config&name=speedlimit&value=0").await;
    let q_zero = api.get_json("mode=queue").await;
    assert_eq!(q_zero["queue"]["speedlimit"], "0");
    assert_eq!(q_zero["queue"]["speedlimit_abs"], "0");

    // Simulate restart from persisted TOML: speedlimit_percent resets to None, bandwidth_max=50M persists
    let tmp = api.into_temp_dir();
    let reloaded_cfg = Config::load_toml(&tmp.path().join("nzbrush.toml")).unwrap();
    assert_eq!(reloaded_cfg.bandwidth_max_bps, 52_428_800);
    assert_eq!(reloaded_cfg.speedlimit_percent, None);
    let engine2 = NzbEngine::new(reloaded_cfg).unwrap();
    let api2 = TestApiHarness::from_state(tmp, ApiState::new(engine2)).await;

    let q_after = api2.get_json("mode=queue").await;
    assert_eq!(q_after["queue"]["speedlimit"], "100");
    assert_eq!(q_after["queue"]["speedlimit_abs"], "52428800");

    let st_after = api2.get_json("mode=status").await;
    assert_eq!(st_after["status"]["speedlimit"], "100");
    assert_eq!(st_after["status"]["speedlimit_abs"], "52428800");
}

#[tokio::test]
async fn test_addfile_accepts_large_nzb_over_2mib() {
    let api = TestApiHarness::new(false).await;
    api.engine.pause_global(None).await;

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

    let body = api
        .upload_nzb("mode=addfile", "name", "large_release.nzb", big_nzb)
        .await;
    assert_eq!(body["status"], true);
    assert_eq!(body["nzo_ids"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn test_multipart_body_limit_and_error_reporting() {
    assert_eq!(crate::MAX_API_BODY_BYTES, (256 + 4) * 1024 * 1024);

    let api = TestApiHarness::new(false).await;
    api.engine.pause_global(None).await;

    // Send a truncated/broken multipart body (missing closing boundary) so multipart reading errors out.
    let broken_body = "--testboundary\r\n\
        Content-Disposition: form-data; name=\"name\"; filename=\"broken.nzb\"\r\n\
        Content-Type: application/octet-stream\r\n\r\n\
        <nzb>partial-without-closing-boundary";
    let resp = api
        .authed_post("mode=addfile")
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
    assert_eq!(body["nzo_ids"], json!([]));
    let err = body["error"].as_str().unwrap_or("");
    assert!(
        err.starts_with("Multipart upload error:"),
        "expected explicit multipart error, got: {err}"
    );
    assert!(
        !err.contains("Missing multipart"),
        "must not fall through to missing multipart error: {err}"
    );

    let warnings = api.engine.list_warnings().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w.text.starts_with("Multipart upload error:")),
        "expected warning recorded for multipart upload error, got: {warnings:?}"
    );
}

#[tokio::test]
async fn test_queue_and_history_limit_zero_and_start_semantics() {
    let api = TestApiHarness::new(false).await;
    api.engine.pause_global(None).await;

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
        let body = api
            .upload_nzb(
                &format!("mode=addfile&nzbname=Job{i}"),
                "name",
                &format!("job{i}.nzb"),
                nzb,
            )
            .await;
        assert_eq!(body["status"], true);
    }

    // Insert 1 history item
    let mut hist_rec = test_history_record(
        "NZBrush_nzo_hist_limit0_1",
        "CompletedJob1",
        "Completed",
        jiff::Timestamp::now().as_second(),
    );
    hist_rec.nzb_name = "completed1.nzb".into();
    hist_rec.bytes = 2048;
    hist_rec.content_hash = "hash1".into();
    api.engine.upsert_history_record(&hist_rec).unwrap();

    api.engine
        .update_config(|cfg| cfg.auto_sort = "remaining asc".into());
    // 1..=3. queue (no params, limit=0, start=1&limit=0) -> 3 slots, noofslots=3, noofslots_total=3
    for q_str in [
        "mode=queue",
        "mode=queue&limit=0",
        "mode=queue&start=1&limit=0",
    ] {
        let q = api.get_json(q_str).await;
        assert_eq!(q["queue"]["slots"].as_array().unwrap().len(), 3, "{q_str}");
        assert_eq!(q["queue"]["noofslots"], 3, "{q_str}");
        assert_eq!(q["queue"]["noofslots_total"], 3, "{q_str}");
        assert_eq!(q["queue"]["auto_sort"], "remaining asc", "{q_str}");
    }

    // 4. queue&limit=2 -> 2 slots, noofslots=3 (filtered total), noofslots_total=3
    let q_lim2 = api.get_json("mode=queue&limit=2").await;
    assert_eq!(q_lim2["queue"]["slots"].as_array().unwrap().len(), 2);
    assert_eq!(q_lim2["queue"]["noofslots"], 3);
    assert_eq!(q_lim2["queue"]["noofslots_total"], 3);
    assert_eq!(q_lim2["queue"]["slots"][0]["index"], 0);
    assert_eq!(q_lim2["queue"]["slots"][1]["index"], 1);

    // 5. queue&start=1&limit=2 -> 2 slots (skips 1, takes 2), noofslots=3
    let q_start1_lim2 = api.get_json("mode=queue&start=1&limit=2").await;
    assert_eq!(q_start1_lim2["queue"]["slots"].as_array().unwrap().len(), 2);
    assert_eq!(q_start1_lim2["queue"]["noofslots"], 3);
    assert_eq!(q_start1_lim2["queue"]["noofslots_total"], 3);
    assert_eq!(q_start1_lim2["queue"]["slots"][0]["index"], 1);
    assert_eq!(q_start1_lim2["queue"]["slots"][1]["index"], 2);

    // 6, 7, 9. history (no params, limit=0, limit=2) -> 1 slot, noofslots=1
    for h_str in [
        "mode=history",
        "mode=history&limit=0",
        "mode=history&limit=2",
    ] {
        let h = api.get_json(h_str).await;
        assert_eq!(
            h["history"]["slots"].as_array().unwrap().len(),
            1,
            "{h_str}"
        );
        assert_eq!(h["history"]["noofslots"], 1, "{h_str}");
    }

    // 8. history&start=1&limit=0 -> 0 slots (history still applies start, then takes unlimited)
    let h_start1_lim0 = api.get_json("mode=history&start=1&limit=0").await;
    assert_eq!(
        h_start1_lim0["history"]["slots"].as_array().unwrap().len(),
        0
    );
    assert_eq!(h_start1_lim0["history"]["noofslots"], 1);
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
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    engine.pause_global(None).await;

    let add_resp = api
        .upload_nzb("mode=addfile", "name", "grab_test.nzb", sample_nzb())
        .await;
    let nzo_id = add_resp["nzo_ids"][0].as_str().unwrap().to_string();

    let mut job = engine.get_job(&nzo_id).unwrap().unwrap();
    job.status = nzbrush_core::state::JobStatus::Fetching;
    engine.update_job_record(&job).unwrap();

    let q = api.get_json("mode=queue").await;
    let slots = q["queue"]["slots"].as_array().unwrap();
    assert_eq!(slots.len(), 1);
    assert_eq!(slots[0]["nzo_id"], nzo_id);
    assert_eq!(slots[0]["status"], "Grabbing");
}

#[tokio::test]
async fn test_addfile_zip_container_preserves_outer_category_prefix_and_password() {
    use nzbrush_core::config::CategoryConfig;

    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    engine.pause_global(None).await;
    engine.update_config(|c| {
        c.categories.push(CategoryConfig {
            name: "movies".into(),
            ..Default::default()
        });
    });

    let zip_bytes = make_stored_zip("inner_entry.nzb", sample_nzb().as_bytes());
    let add_resp = api
        .upload_nzb(
            "mode=addfile",
            "name",
            "{{movies}}Release{{ContainerPw}}.zip",
            zip_bytes,
        )
        .await;
    assert_eq!(add_resp["status"], true, "{add_resp}");
    let nzo_id = add_resp["nzo_ids"][0].as_str().unwrap();
    let job = engine.get_job(nzo_id).unwrap().unwrap();
    assert_eq!(job.category, "movies");
    assert_eq!(job.password.as_deref(), Some("ContainerPw"));
    assert_eq!(
        job.source.original_filename.as_deref(),
        Some("{{movies}}Release{{ContainerPw}}.zip")
    );
}

#[tokio::test]
async fn test_queue_batch_change_cat_priority_pause_resume() {
    use nzbrush_core::config::{CategoryConfig, Priority};

    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    engine.pause_global(None).await;
    engine.update_config(|c| {
        c.categories.push(CategoryConfig {
            name: "movies".into(),
            ..Default::default()
        });
        c.categories.push(CategoryConfig {
            name: "tv".into(),
            ..Default::default()
        });
    });

    let id1 = api
        .upload_nzb("mode=addfile", "name", "job1.nzb", sample_nzb())
        .await["nzo_ids"][0]
        .as_str()
        .unwrap()
        .to_string();
    let id2 = api
        .upload_nzb("mode=addfile", "name", "job2.nzb", sample_nzb())
        .await["nzo_ids"][0]
        .as_str()
        .unwrap()
        .to_string();

    // Empty IDs on change_cat and priority return HTTP 400 Bad Request.
    let empty_cat = api
        .post_resp("mode=queue&name=change_cat&value=&value2=movies")
        .await;
    assert_eq!(empty_cat.status(), 400);
    let empty_cat_body: Value = empty_cat.json().await.unwrap();
    assert_eq!(empty_cat_body["status"], false);
    assert_eq!(empty_cat_body["updated"], 0);
    assert_eq!(empty_cat_body["total"], 0);

    let empty_prio = api
        .post_resp("mode=queue&name=priority&value=&value2=1")
        .await;
    assert_eq!(empty_prio.status(), 400);
    let empty_prio_body: Value = empty_prio.json().await.unwrap();
    assert_eq!(empty_prio_body["status"], false);
    assert_eq!(empty_prio_body["updated"], 0);
    assert_eq!(empty_prio_body["total"], 0);

    // Batch change_cat across multiple job IDs.
    let cat_resp = api
        .post_json(&format!(
            "mode=queue&name=change_cat&value={id1},{id2}&value2=movies"
        ))
        .await;
    assert_eq!(cat_resp["status"], true);
    assert_eq!(cat_resp["updated"], 2);
    assert_eq!(cat_resp["total"], 2);
    assert_eq!(engine.get_job(&id1).unwrap().unwrap().category, "movies");
    assert_eq!(engine.get_job(&id2).unwrap().unwrap().category, "movies");

    // Batch priority across multiple job IDs.
    let prio_resp = api
        .post_json(&format!(
            "mode=queue&name=priority&value={id1},{id2}&value2=1"
        ))
        .await;
    assert_eq!(prio_resp["status"], true);
    assert_eq!(prio_resp["updated"], 2);
    assert_eq!(prio_resp["total"], 2);
    assert_eq!(
        engine.get_job(&id1).unwrap().unwrap().priority,
        Priority::High
    );
    assert_eq!(
        engine.get_job(&id2).unwrap().unwrap().priority,
        Priority::High
    );

    // Partial batch reports accurate updated/total counts and status=false.
    let partial_resp = api
        .post_json(&format!(
            "mode=queue&name=change_cat&value={id1},NZBrush_nzo_missing&value2=tv"
        ))
        .await;
    assert_eq!(partial_resp["status"], false);
    assert_eq!(partial_resp["updated"], 1);
    assert_eq!(partial_resp["total"], 2);
    assert_eq!(engine.get_job(&id1).unwrap().unwrap().category, "tv");

    // Batch pause & resume report updated/total counts.
    let pause_resp = api
        .post_json(&format!("mode=queue&name=pause&value={id1},{id2}"))
        .await;
    assert_eq!(pause_resp["status"], true);
    assert_eq!(pause_resp["updated"], 2);
    assert_eq!(pause_resp["total"], 2);

    let resume_resp = api
        .post_json(&format!("mode=queue&name=resume&value={id1},{id2}"))
        .await;
    assert_eq!(resume_resp["status"], true);
    assert_eq!(resume_resp["updated"], 2);
    assert_eq!(resume_resp["total"], 2);
}

#[tokio::test]
async fn test_history_combined_status_cat_archive_search_pagination() {
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    let now = jiff::Timestamp::now().as_second();

    let rows = [
        (
            "h-tv-fail-1",
            "Alpha Show S01E01",
            "tv",
            "Failed",
            false,
            now - 10,
        ),
        (
            "h-tv-fail-2",
            "Alpha Show S01E02",
            "tv",
            "Failed",
            false,
            now - 20,
        ),
        (
            "h-tv-done-1",
            "Alpha Show S01E03",
            "tv",
            "Completed",
            false,
            now - 30,
        ),
        (
            "h-mov-fail-1",
            "Alpha Movie",
            "movies",
            "Failed",
            false,
            now - 40,
        ),
        (
            "h-tv-fail-arch",
            "Alpha Archived",
            "tv",
            "Failed",
            true,
            now - 50,
        ),
    ];
    for (id, name, cat, status, archived, completed) in rows {
        let mut rec = test_history_record(id, name, status, completed);
        rec.category = cat.into();
        rec.archived = archived;
        rec.bytes = 2048;
        engine.upsert_history_record(&rec).unwrap();
    }

    // Combined status=failed + cat=TV (case-insensitive) + search=alpha with pagination.
    let page1 = api
        .get_json("mode=history&status=failed&cat=TV&search=alpha&start=0&limit=1")
        .await;
    assert_eq!(page1["history"]["noofslots"], 2);
    assert_eq!(page1["history"]["noofslots_total"], 4);
    assert_eq!(page1["history"]["slots"].as_array().unwrap().len(), 1);
    assert_eq!(page1["history"]["slots"][0]["nzo_id"], "h-tv-fail-1");

    let page2 = api
        .get_json("mode=history&status=failed&cat=TV&search=alpha&start=1&limit=1")
        .await;
    assert_eq!(page2["history"]["noofslots"], 2);
    assert_eq!(page2["history"]["slots"].as_array().unwrap().len(), 1);
    assert_eq!(page2["history"]["slots"][0]["nzo_id"], "h-tv-fail-2");

    // Archived view combined with status=failed + cat=tv.
    let arch = api
        .get_json("mode=history&archive=1&status=failed&cat=tv&search=alpha")
        .await;
    assert_eq!(arch["history"]["noofslots"], 1);
    assert_eq!(arch["history"]["noofslots_total"], 1);
    assert_eq!(arch["history"]["slots"][0]["nzo_id"], "h-tv-fail-arch");

    // Wildcard/blank cat should not filter out rows.
    let wildcard_cat = api.get_json("mode=history&status=completed&cat=*").await;
    assert_eq!(wildcard_cat["history"]["noofslots"], 1);
    assert_eq!(wildcard_cat["history"]["slots"][0]["nzo_id"], "h-tv-done-1");

    let blank_cat = api
        .get_json("mode=history&status=completed&cat=%20,%20")
        .await;
    assert_eq!(blank_cat["history"]["noofslots"], 1);

    // Mutually exclusive failed_only=1 & completed_only=1 yields 0 matches.
    let both = api
        .get_json("mode=history&failed_only=1&completed_only=1")
        .await;
    assert_eq!(both["history"]["noofslots"], 0);
    assert_eq!(both["history"]["slots"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn test_queue_switch_and_batch_move_across_tiers_postproc_and_filters() {
    use nzbrush_core::config::{CategoryConfig, Priority};
    use nzbrush_core::state::JobStatus;

    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    engine.pause_global(None).await;
    engine.pause_pp();
    engine.update_config(|c| {
        c.categories.push(CategoryConfig {
            name: "movies".into(),
            ..Default::default()
        });
        c.categories.push(CategoryConfig {
            name: "tv".into(),
            ..Default::default()
        });
    });

    async fn add_unique_job(
        engine: &NzbEngine,
        tag: &str,
        name: &str,
        cat: &str,
        prio: Priority,
    ) -> String {
        let nzb = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p@example.invalid" date="1700000000" subject="{tag} - &quot;{tag}.bin&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="4096" number="1">{tag}-seg@example.invalid</segment></segments>
  </file>
</nzb>"#
        );
        let id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb.as_bytes(),
                AddJobOptions {
                    name: Some(name.into()),
                    category: Some(cat.into()),
                    priority: Some(prio),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();
        id
    }

    // Hidden PP job placed first in Force tier so its SQLite queue_order precedes movable jobs.
    let pp_verifying = add_unique_job(
        engine,
        "pp_ver",
        "Hidden Verifying",
        "movies",
        Priority::Force,
    )
    .await;
    let mut j_ver = engine.get_job(&pp_verifying).unwrap().unwrap();
    j_ver.status = JobStatus::Verifying;
    engine.update_job_record(&j_ver).unwrap();

    // Force tier movable jobs
    let f1 = add_unique_job(engine, "f1", "Alpha Force 1", "movies", Priority::Force).await;
    let f2 = add_unique_job(engine, "f2", "Beta Force 2", "tv", Priority::Force).await;

    // High tier movable jobs + hidden Unpacking job
    let h1 = add_unique_job(engine, "h1", "Alpha High 1", "movies", Priority::High).await;
    let pp_unpacking =
        add_unique_job(engine, "pp_unp", "Hidden Unpacking", "tv", Priority::High).await;
    let mut j_unp = engine.get_job(&pp_unpacking).unwrap().unwrap();
    j_unp.status = JobStatus::Unpacking;
    engine.update_job_record(&j_unp).unwrap();
    let h2 = add_unique_job(engine, "h2", "Beta High 2", "tv", Priority::High).await;
    let h3 = add_unique_job(engine, "h3", "Gamma High 3", "tv", Priority::High).await;

    // Normal tier movable jobs + visible PAR2 recovery-fetching PP job in the middle
    let n1 = add_unique_job(engine, "n1", "Alpha Norm 1", "movies", Priority::Normal).await;
    let pp_fetching = add_unique_job(
        engine,
        "pp_fetch",
        "Beta Fetching PP",
        "tv",
        Priority::Normal,
    )
    .await;
    let mut j_fetch = engine.get_job(&pp_fetching).unwrap().unwrap();
    j_fetch.status = JobStatus::Repairing;
    j_fetch.fail_message = "Unpacking failed, archive requires a password".into();
    engine.update_job_record(&j_fetch).unwrap();
    engine.set_par2_fetch_for_test(&pp_fetching, Some((524_288, 2_097_152)));

    let n2 = add_unique_job(engine, "n2", "Beta Norm 2", "tv", Priority::Normal).await;
    let n3 = add_unique_job(engine, "n3", "Gamma Norm 3", "movies", Priority::Normal).await;
    let n4 = add_unique_job(engine, "n4", "Delta Norm 4", "tv", Priority::Normal).await;

    // Low tier singleton
    let l1 = add_unique_job(engine, "l1", "Solo Low 1", "tv", Priority::Low).await;

    // Paused priority tier (`Priority::Paused` stays in its own -2 tier when set via set_job_priority)
    let p1 = add_unique_job(engine, "p1", "Alpha Paused 1", "movies", Priority::Normal).await;
    let p2 = add_unique_job(engine, "p2", "Beta Paused 2", "tv", Priority::Normal).await;
    engine
        .state_store()
        .set_job_priority(&p1, Priority::Paused)
        .unwrap();
    engine
        .state_store()
        .set_job_priority(&p2, Priority::Paused)
        .unwrap();

    // 1. Unfiltered `mode=queue`: hidden PP jobs excluded, PAR2 `Fetching` included as immovable,
    //    and `can_move_up` / `can_move_down` strictly respect priority tier boundaries.
    let q = api.get_json("mode=queue").await;
    let slots = q["queue"]["slots"].as_array().unwrap();
    let slot_ids: Vec<&str> = slots
        .iter()
        .map(|s| s["nzo_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        slot_ids,
        vec![
            f1.as_str(),
            f2.as_str(),
            h1.as_str(),
            h2.as_str(),
            h3.as_str(),
            n1.as_str(),
            pp_fetching.as_str(),
            n2.as_str(),
            n3.as_str(),
            n4.as_str(),
            l1.as_str(),
            p1.as_str(),
            p2.as_str(),
        ]
    );
    let find_slot = |arr: &[Value], id: &str| -> Value {
        arr.iter()
            .find(|s| s["nzo_id"] == id)
            .unwrap_or_else(|| panic!("missing slot {id}"))
            .clone()
    };

    for (idx, id, up, down) in [
        (0usize, f1.as_str(), false, true),
        (1, f2.as_str(), true, false),
        (2, h1.as_str(), false, true),
        (3, h2.as_str(), true, true),
        (4, h3.as_str(), true, false),
        (5, n1.as_str(), false, true),
        (6, pp_fetching.as_str(), false, false),
        (7, n2.as_str(), true, true),
        (8, n3.as_str(), true, true),
        (9, n4.as_str(), true, false),
        (10, l1.as_str(), false, false),
        (11, p1.as_str(), false, true),
        (12, p2.as_str(), true, false),
    ] {
        let s = find_slot(slots, id);
        assert_eq!(s["index"], idx, "slot {id} index");
        assert_eq!(s["can_move_up"], up, "slot {id} can_move_up");
        assert_eq!(s["can_move_down"], down, "slot {id} can_move_down");
    }
    let fetch_slot = find_slot(slots, &pp_fetching);
    assert_eq!(fetch_slot["status"], "Fetching");
    assert_eq!(fetch_slot["activity"], "Fetching");
    assert_eq!(fetch_slot["needs_password"], false);

    // 2. Filtered `mode=queue` (`cat=tv` and `search=Beta`) preserves true unfiltered `index`
    //    and unfiltered tier-wide `can_move_up` / `can_move_down`.
    let q_tv = api.get_json("mode=queue&cat=tv").await;
    let tv_slots = q_tv["queue"]["slots"].as_array().unwrap();
    let tv_f2 = find_slot(tv_slots, &f2);
    assert_eq!(tv_f2["index"], 1);
    assert_eq!(tv_f2["can_move_up"], true); // `f1` is in `movies`, above `f2` in Force tier
    assert_eq!(tv_f2["can_move_down"], false);
    let tv_n2 = find_slot(tv_slots, &n2);
    assert_eq!(tv_n2["index"], 7);
    assert_eq!(tv_n2["can_move_up"], true); // `n1` is in `movies`, above `n2` in Normal tier
    assert_eq!(tv_n2["can_move_down"], true);

    let q_beta = api.get_json("mode=queue&search=Beta").await;
    let beta_slots = q_beta["queue"]["slots"].as_array().unwrap();
    let beta_p2 = find_slot(beta_slots, &p2);
    assert_eq!(beta_p2["index"], 12);
    assert_eq!(beta_p2["can_move_up"], true);
    assert_eq!(beta_p2["can_move_down"], false);

    // 3. `mode=switch`: hidden PP and PAR2 `Fetching` jobs do not shift movable indices,
    //    cannot be moved or targeted, and cross-tier numeric targets clamp to tier without mutating priority.
    for (bad_src, bad_tgt) in [
        (pp_verifying.as_str(), "0"),
        (pp_unpacking.as_str(), "0"),
        (pp_fetching.as_str(), "0"),
        (f2.as_str(), pp_verifying.as_str()),
        (n2.as_str(), pp_fetching.as_str()),
    ] {
        let rej = api
            .post_json(&format!("mode=switch&value={bad_src}&value2={bad_tgt}"))
            .await;
        assert_eq!(
            rej["status"], false,
            "expected rejection for {bad_src} -> {bad_tgt}"
        );
        assert_eq!(rej["result"]["position"], -1);
    }

    // `pp_verifying` sits at SQLite queue_order=1 in Force tier, yet `switch(f2, 0)` places `f2`
    // at movable position 0 ahead of `f1`.
    let sw_force = api
        .post_json(&format!("mode=switch&value={f2}&value2=0"))
        .await;
    assert_eq!(sw_force["status"], true);
    assert_eq!(sw_force["result"]["position"], 0);
    assert_eq!(sw_force["result"]["priority"], Priority::Force.as_i32());

    // `switch(n4, 0)` never mutates `n4`'s priority and reports its true movable position (5,
    // at the top of the Normal tier after `[f2, f1, h1, h2, h3]`).
    let sw_cross = api
        .post_json(&format!("mode=switch&value={n4}&value2=0"))
        .await;
    assert_eq!(sw_cross["status"], true);
    assert_eq!(sw_cross["result"]["position"], 5);
    assert_eq!(sw_cross["result"]["priority"], Priority::Normal.as_i32());
    assert_eq!(
        engine.get_job(&n4).unwrap().unwrap().priority,
        Priority::Normal
    );

    // Helper returning movable Normal-tier IDs in current queue order.
    let normal_movable_order = || -> Vec<String> {
        engine
            .list_active_jobs()
            .unwrap()
            .into_iter()
            .filter(|j| !j.status.is_postproc() && j.priority == Priority::Normal)
            .map(|j| j.nzo_id)
            .collect()
    };
    assert_eq!(
        normal_movable_order(),
        vec![n4.clone(), n1.clone(), n2.clone(), n3.clone()]
    );

    // 4. `mode=queue&name=move` validation errors & postproc rejection.
    assert_eq!(
        api.post_resp("mode=queue&name=move&value=&value2=top")
            .await
            .status(),
        400
    );
    assert_eq!(
        api.post_resp(&format!("mode=queue&name=move&value={n1}&value2="))
            .await
            .status(),
        400
    );
    assert_eq!(
        api.post_resp(&format!("mode=queue&name=move&value={n1}&value2=sideways"))
            .await
            .status(),
        400
    );
    assert_eq!(
        api.post_resp(&format!("mode=queue&name=move&value={n1}&value2=before:"))
            .await
            .status(),
        400
    );

    let move_pp_src = api
        .post_json(&format!(
            "mode=queue&name=move&value={pp_fetching}&value2=top"
        ))
        .await;
    assert_eq!(move_pp_src["status"], false);
    assert_eq!(move_pp_src["updated"], 0);
    assert_eq!(move_pp_src["moved"], 0);
    assert_eq!(move_pp_src["failed_ids"], json!([pp_fetching]));

    let move_pp_tgt = api
        .post_json(&format!(
            "mode=queue&name=move&value={n1}&value2=before:{pp_fetching}"
        ))
        .await;
    assert_eq!(move_pp_tgt["status"], false);
    assert!(move_pp_tgt["error"]
        .as_str()
        .unwrap_or("")
        .contains("post-processing"));

    // 5. Multi-select `bottom`, `up`, `down`, `top` preserve relative queue order regardless of
    //    selection click order and never cross priority tiers.
    // Start: [n4, n1, n2, n3]. Move {n1, n4} (reverse click order) to bottom -> [n2, n3, n4, n1].
    let mv_bot = api
        .post_json(&format!(
            "mode=queue&name=move&value={n1},{n4}&value2=bottom"
        ))
        .await;
    assert_eq!(mv_bot["status"], true);
    assert_eq!(mv_bot["updated"], 2);
    assert_eq!(mv_bot["moved"], 2);
    assert_eq!(
        normal_movable_order(),
        vec![n2.clone(), n3.clone(), n4.clone(), n1.clone()]
    );

    // Move non-adjacent {n1, n3} `up` -> [n3, n2, n1, n4].
    let mv_up1 = api
        .post_json(&format!("mode=queue&name=move&value={n1},{n3}&value2=up"))
        .await;
    assert_eq!(mv_up1["status"], true);
    assert_eq!(mv_up1["moved"], 2);
    assert_eq!(
        normal_movable_order(),
        vec![n3.clone(), n2.clone(), n1.clone(), n4.clone()]
    );

    // Move {n3, n1} `up` again when `n3` is already at top of Normal tier -> `n3` stays pinned in
    // Normal tier (does not jump into High tier) while `n1` steps above `n2` -> [n3, n1, n2, n4].
    let mv_up2 = api
        .post_json(&format!("mode=queue&name=move&value={n3},{n1}&value2=up"))
        .await;
    assert_eq!(mv_up2["status"], true);
    assert_eq!(mv_up2["updated"], 2);
    assert_eq!(mv_up2["moved"], 1);
    assert_eq!(
        normal_movable_order(),
        vec![n3.clone(), n1.clone(), n2.clone(), n4.clone()]
    );
    assert_eq!(
        engine.get_job(&n3).unwrap().unwrap().priority,
        Priority::Normal
    );

    // Move adjacent {n3, n1} `down` -> [n2, n3, n1, n4].
    let mv_down = api
        .post_json(&format!("mode=queue&name=move&value={n1},{n3}&value2=down"))
        .await;
    assert_eq!(mv_down["status"], true);
    assert_eq!(mv_down["moved"], 2);
    assert_eq!(
        normal_movable_order(),
        vec![n2.clone(), n3.clone(), n1.clone(), n4.clone()]
    );

    // Move {n4, n3} `top` -> [n3, n4, n2, n1].
    let mv_top = api
        .post_json(&format!("mode=queue&name=move&value={n4},{n3}&value2=top"))
        .await;
    assert_eq!(mv_top["status"], true);
    assert_eq!(mv_top["moved"], 2);
    assert_eq!(
        normal_movable_order(),
        vec![n3.clone(), n4.clone(), n2.clone(), n1.clone()]
    );

    // 6. Same-tier `BEFORE:<id>` and `After:<id>` preserve relative order and exact ID case.
    let mv_before = api
        .post_json(&format!(
            "mode=queue&name=move&value={n1},{n2}&value2=BEFORE:{n4}"
        ))
        .await;
    assert_eq!(mv_before["status"], true);
    assert_eq!(
        normal_movable_order(),
        vec![n3.clone(), n2.clone(), n1.clone(), n4.clone()]
    );

    let mv_after = api
        .post_json(&format!(
            "mode=queue&name=move&value={n2},{n3}&value2=After:{n4}"
        ))
        .await;
    assert_eq!(mv_after["status"], true);
    assert_eq!(
        normal_movable_order(),
        vec![n1.clone(), n4.clone(), n3.clone(), n2.clone()]
    );

    // Dropping a contiguous (`n1,n4`) or non-contiguous (`n1,n2`) multi-select onto any
    // anchor belonging to the selection itself is a no-op (`moved == 0`) and never flips order.
    for (val, spec) in [
        (format!("{n1},{n4}"), format!("before:{n1}")),
        (format!("{n1},{n4}"), format!("after:{n4}")),
        (format!("{n1},{n2}"), format!("before:{n1}")),
        (format!("{n1},{n2}"), format!("after:{n2}")),
    ] {
        let noop = api
            .post_json(&format!("mode=queue&name=move&value={val}&value2={spec}"))
            .await;
        assert_eq!(noop["status"], true);
        assert_eq!(noop["updated"], 2);
        assert_eq!(noop["moved"], 0);
        assert_eq!(
            normal_movable_order(),
            vec![n1.clone(), n4.clone(), n3.clone(), n2.clone()]
        );
    }

    // 7. Cross-priority `before:<id>` / `after:<id>` returns a clear error without mutating
    //    any job's priority or queue_order.
    let cross_before = api
        .post_json(&format!(
            "mode=queue&name=move&value={n1}&value2=before:{h1}"
        ))
        .await;
    assert_eq!(cross_before["status"], false);
    assert_eq!(cross_before["updated"], 0);
    assert_eq!(cross_before["moved"], 0);
    assert_eq!(cross_before["failed_ids"], json!([n1]));
    assert!(cross_before["error"]
        .as_str()
        .unwrap_or("")
        .contains("priority"));
    assert_eq!(
        engine.get_job(&n1).unwrap().unwrap().priority,
        Priority::Normal
    );
    assert_eq!(
        normal_movable_order(),
        vec![n1.clone(), n4.clone(), n3.clone(), n2.clone()]
    );

    engine.set_par2_fetch_for_test(&pp_fetching, None);
}

#[tokio::test]
async fn test_needs_password_flag_on_queue_and_history_slots() {
    use nzbrush_core::state::JobStatus;

    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    engine.pause_global(None).await;
    engine.pause_pp();

    async fn add_job_with_state(
        engine: &NzbEngine,
        tag: &str,
        status: JobStatus,
        fail_msg: &str,
    ) -> String {
        let nzb = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p@example.invalid" date="1700000000" subject="{tag} - &quot;{tag}.rar&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="2048" number="1">{tag}-pwseg@example.invalid</segment></segments>
  </file>
</nzb>"#
        );
        let id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();
        let mut job = engine.get_job(&id).unwrap().unwrap();
        job.status = status;
        job.paused = status == JobStatus::Paused;
        job.fail_message = fail_msg.into();
        engine.update_job_record(&job).unwrap();
        id
    }

    let q_missing_pw = add_job_with_state(
        engine,
        "q_missing_pw",
        JobStatus::Paused,
        "Unpacking failed, archive requires a password",
    )
    .await;
    let q_rejected_pw = add_job_with_state(
        engine,
        "q_rejected_pw",
        JobStatus::Paused,
        "Recursive unpack depth 1 failed: decryption or integrity check failed (tried password sources: manual)",
    )
    .await;
    let q_manual_pause = add_job_with_state(engine, "q_manual", JobStatus::Paused, "").await;
    let q_disk_full = add_job_with_state(
        engine,
        "q_disk_full",
        JobStatus::Paused,
        "Low disk space in incomplete folder (96 MB remaining)",
    )
    .await;
    let q_unwanted_ext = add_job_with_state(
        engine,
        "q_unwanted_ext",
        JobStatus::Paused,
        "Paused: unwanted file extension .exe detected",
    )
    .await;
    let pp_active = add_job_with_state(
        engine,
        "pp_active_row",
        JobStatus::Verifying,
        "Unpacking failed, archive requires a password",
    )
    .await;

    let q = api.get_json("mode=queue").await;
    let q_slots = q["queue"]["slots"].as_array().unwrap();
    let q_flag = |id: &str| -> bool {
        q_slots.iter().find(|s| s["nzo_id"] == id).unwrap()["needs_password"]
            .as_bool()
            .unwrap()
    };
    assert!(q_flag(&q_missing_pw));
    assert!(q_flag(&q_rejected_pw));
    assert!(!q_flag(&q_manual_pause));
    assert!(!q_flag(&q_disk_full));
    assert!(!q_flag(&q_unwanted_ext));

    // History cases:
    let now = jiff::Timestamp::now().as_second();

    // 1. Failed history with backing `jobs` row (retry=true) + missing password -> needs_password=true.
    let h_retry_pw = add_job_with_state(
        engine,
        "h_retry_pw",
        JobStatus::Failed,
        "Unpacking failed, archive requires a password",
    )
    .await;
    let mut rec1 = test_history_record(&h_retry_pw, "HistRetryPw", "Failed", now - 5);
    rec1.fail_message = "Unpacking failed, archive requires a password".into();
    engine.upsert_history_record(&rec1).unwrap();

    // 2. Failed history with payload on disk (can_repostprocess=true) + rejected password -> needs_password=true.
    let h_repost_pw = add_job_with_state(
        engine,
        "h_repost_pw",
        JobStatus::Failed,
        "Recursive unpack depth 1 failed: decryption or integrity check failed (tried password sources: manual)",
    )
    .await;
    let job_repost = engine.get_job(&h_repost_pw).unwrap().unwrap();
    std::fs::create_dir_all(&job_repost.work_dir).unwrap();
    std::fs::write(
        job_repost.work_dir.join("h_repost_pw.rar"),
        b"encrypted-bytes",
    )
    .unwrap();
    let mut rec2 = test_history_record(&h_repost_pw, "HistRepostPw", "Failed", now - 10);
    rec2.fail_message = job_repost.fail_message.clone();
    engine.upsert_history_record(&rec2).unwrap();

    // 3. Orphaned failed history row (neither retry nor can_repostprocess available) -> needs_password=false.
    let mut rec_orphan = test_history_record("hist-orphan-pw", "HistOrphanPw", "Failed", now - 15);
    rec_orphan.fail_message = "Unpacking failed, archive requires a password".into();
    engine.upsert_history_record(&rec_orphan).unwrap();

    // 4. Failed history row with retry available, but non-password error -> needs_password=false.
    let h_par2_fail = add_job_with_state(
        engine,
        "h_par2_fail",
        JobStatus::Failed,
        "PAR2 verification failed: need 8 more blocks",
    )
    .await;
    let mut rec_par2 = test_history_record(&h_par2_fail, "HistPar2Fail", "Failed", now - 20);
    rec_par2.fail_message = "PAR2 verification failed: need 8 more blocks".into();
    engine.upsert_history_record(&rec_par2).unwrap();

    // 5. Completed history row -> needs_password=false.
    let rec_done = test_history_record("hist-done-ok", "HistDoneOk", "Completed", now - 25);
    engine.upsert_history_record(&rec_done).unwrap();

    let h = api.get_json("mode=history").await;
    let h_slots = h["history"]["slots"].as_array().unwrap();
    let h_slot = |id: &str| -> &Value {
        h_slots
            .iter()
            .find(|s| s["nzo_id"] == id)
            .unwrap_or_else(|| panic!("missing history slot {id}"))
    };

    assert_eq!(h_slot(&pp_active)["needs_password"], false);
    assert_eq!(h_slot(&h_retry_pw)["retry"], true);
    assert_eq!(h_slot(&h_retry_pw)["needs_password"], true);
    assert_eq!(h_slot(&h_repost_pw)["can_repostprocess"], true);
    assert_eq!(h_slot(&h_repost_pw)["needs_password"], true);
    assert_eq!(h_slot("hist-orphan-pw")["retry"], false);
    assert_eq!(h_slot("hist-orphan-pw")["can_repostprocess"], false);
    assert_eq!(h_slot("hist-orphan-pw")["needs_password"], false);
    assert_eq!(h_slot(&h_par2_fail)["retry"], true);
    assert_eq!(h_slot(&h_par2_fail)["needs_password"], false);
    assert_eq!(h_slot("hist-done-ok")["needs_password"], false);
}

#[tokio::test]
async fn published_repaired_files_are_finished_after_segment_cleanup() {
    let api = TestApiHarness::new(false).await;
    api.engine.pause_global(None).await;
    let id = api
        .engine
        .add_nzb_bytes(
            "sample.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let mut job = api.engine.get_job(&id).unwrap().unwrap();
    let query = format!("mode=get_files&value={id}");
    job.status = nzbrush_core::state::JobStatus::Completed;
    api.engine.update_job_record(&job).unwrap();
    let before = api.get_json(&query).await;
    assert_eq!(before["files"][0]["status"], "active");
    assert_eq!(before["files"][0]["bytes_left"], 10240);
    job.published = true;
    api.engine.update_job_record(&job).unwrap();
    assert!(api.engine.get_file_segments(&id, 0).unwrap().is_empty());
    let after = api.get_json(&query).await;
    assert_eq!(after["files"][0]["status"], "finished");
    assert_eq!(after["files"][0]["bytes_left"], 0);
    assert_eq!(after["files"][0]["mbleft"], "0.00");
}

#[tokio::test]
async fn reshape_queue_is_post_only_and_file_ids_must_match() {
    let api = TestApiHarness::new(false).await;
    api.engine.pause_global(None).await;
    let id = api
        .engine
        .add_nzb_bytes(
            "sample.nzb",
            sample_nzb().replace(".dat", ".mp4").as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let query = format!("mode=reshape_queue&name=split&value={id}&nzf_ids={id}_1");
    assert_eq!(api.get_status(&query).await, 405);
    assert_eq!(api.post_resp(&query).await.status(), 409);
    api.engine.pause_job(&id).unwrap();
    assert_eq!(
        api.post_resp(&format!(
            "mode=reshape_queue&name=split&value={id}&nzf_ids=other_1"
        ))
        .await
        .status(),
        400
    );
    let pair = api.post_json(&query).await;
    let ids = pair["nzo_ids"].as_array().unwrap();
    assert_eq!(ids.len(), 2);
    let merged = api
        .post_json(&format!(
            "mode=reshape_queue&name=merge&value={},{}",
            ids[0].as_str().unwrap(),
            ids[1].as_str().unwrap()
        ))
        .await;
    assert_eq!(merged["nzo_ids"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn queue_file_controls_preserve_siblings_and_explicit_pause() {
    use nzbrush_core::state::{JobStatus, SegmentState};
    let api = TestApiHarness::new(false).await;
    api.engine.pause_global(None).await;
    let id = api
        .engine
        .add_nzb_bytes(
            "sample.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let query = format!("mode=get_files&value={id}");
    let edit = |action: &str, index: usize| {
        format!("mode=queue&name={action}_nzf&value={id}&value2={id}_{index}")
    };
    let store = api.engine.state_store();
    let job = api.engine.get_job(&id).unwrap().unwrap();
    api.engine.pause_job(&id).unwrap();
    assert_eq!(api.get_status(&edit("pause", 0)).await, 405);
    assert_eq!(
        api.post_resp(&format!(
            "mode=queue&name=pause_nzf&value={id}&value2=foreign_0"
        ))
        .await
        .status(),
        409
    );
    assert_eq!(api.post_resp(&edit("pause", 0)).await.status(), 200);
    let data = api.get_json(&query).await;
    assert_eq!(data["files"][0]["paused"], true);
    assert_eq!(data["files"][0]["segments_total"], 1);
    assert_eq!(data["files"][1]["paused"], false);
    // A release added paused can be edited before its first transfer.
    assert_eq!(
        api.post_resp(&format!("mode=queue&name=resume&value={id}"))
            .await
            .status(),
        200
    );
    assert_eq!(
        api.engine.get_job(&id).unwrap().unwrap().status,
        JobStatus::Queued
    );
    assert_eq!(api.get_json(&query).await["files"][0]["paused"], true);
    assert!(api.engine.resume_group(&id).unwrap());
    assert_eq!(api.get_json(&query).await["files"][0]["paused"], false);
    api.engine.pause_job(&id).unwrap();
    assert_eq!(api.post_resp(&edit("pause", 0)).await.status(), 200);
    assert_eq!(api.post_resp(&edit("resume", 0)).await.status(), 200);
    assert_eq!(
        api.engine.get_job(&id).unwrap().unwrap().status,
        JobStatus::Paused
    );
    store
        .mark_segment_verified(&id, 0, 1, 0, 10240, 123)
        .unwrap();
    store
        .mark_segments_state_batch(&id, 1, &[(1, SegmentState::Missing, 2)])
        .unwrap();
    let data = api.get_json(&query).await;
    assert_eq!(data["files"][0]["segments_verified"], 1);
    assert_eq!(data["files"][1]["segments_missing"], 1);
    assert_eq!(data["files"][1]["attempts"], 2);
    let path = job
        .work_dir
        .join(data["files"][1]["filename"].as_str().unwrap());
    std::fs::create_dir_all(&job.work_dir).unwrap();
    std::fs::write(&path, b"broken").unwrap();
    assert_eq!(api.post_resp(&edit("retry", 1)).await.status(), 200);
    let data = api.get_json(&query).await;
    assert_eq!(data["files"][0]["segments_verified"], 1);
    assert_eq!(data["files"][1]["segments_missing"], 0);
    assert_eq!(data["files"][1]["attempts"], 0);
    assert!(!path.exists());
    assert_eq!(
        api.engine.get_job(&id).unwrap().unwrap().status,
        JobStatus::Paused
    );
    assert_eq!(api.post_resp(&edit("delete", 1)).await.status(), 200);
    assert_eq!(
        api.get_json(&query).await["files"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn nntp_benchmark_is_a_post_only_admin_diagnostic() {
    let api = TestApiHarness::new(false).await;
    let q = "mode=nntp_benchmark&name=start&value=nonexistent&size_mib=100";
    assert_eq!(api.get_status(q).await, 405);
    assert_eq!(api.post_resp(q).await.status(), 409);
    for arg in [
        "&server=not-configured",
        "&connections=3",
        "&server=sim1&connections=20",
    ] {
        assert_eq!(api.post_resp(&format!("{q}{arg}")).await.status(), 400);
    }
    assert_eq!(
        api.post_resp("mode=nntp_benchmark&name=status&value=unknown")
            .await
            .status(),
        404
    );
    api.engine.update_config(|cfg| cfg.config_lock = true);
    assert_eq!(api.post_resp(q).await.status(), 403);
}
