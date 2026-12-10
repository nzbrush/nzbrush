use crate::spawn_http_server;
use nzbrush_core::config::{Config, ServerConfig};
use nzbrush_core::state::{HistoryRecord, ScriptLogRecord};
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use reqwest::multipart;
use serde_json::Value;
use tempfile::TempDir;

static GLOBAL_LOGGING_TEST_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> =
    std::sync::OnceLock::new();

async fn lock_global_logging_test() -> tokio::sync::MutexGuard<'static, ()> {
    GLOBAL_LOGGING_TEST_LOCK
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await
}

pub(crate) fn sample_nzb() -> String {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="poster@example.invalid" date="1700000000" subject="Test [1/3] - &quot;part1.dat&quot; yEnc (1/1)">
<groups><group>alt.binaries.test</group></groups>
<segments>
  <segment bytes="10240" number="1">seg1@example.invalid</segment>
</segments>
  </file>
  <file poster="poster@example.invalid" date="1700000000" subject="Test [2/3] - &quot;part2.dat&quot; yEnc (1/1)">
<groups><group>alt.binaries.test</group></groups>
<segments>
  <segment bytes="20480" number="1">seg2@example.invalid</segment>
</segments>
  </file>
  <file poster="poster@example.invalid" date="1700000000" subject="Test [3/3] - &quot;part3.dat&quot; yEnc (1/1)">
<groups><group>alt.binaries.test</group></groups>
<segments>
  <segment bytes="30720" number="1">seg3@example.invalid</segment>
</segments>
  </file>
</nzb>"#
        .to_string()
}

pub(super) async fn setup_test_api(
    allow_incomplete: bool,
) -> (
    TempDir,
    std::sync::Arc<NzbEngine>,
    String,
    tokio::task::JoinHandle<()>,
) {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("nzbrush.toml");
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    cfg.allow_incomplete_nzb = allow_incomplete;
    cfg.servers = vec![ServerConfig {
        name: "sim1".into(),
        display_name: "sim1".into(),
        host: "127.0.0.1".into(),
        port: 1190,
        connections: 2,
        priority: 0,
        enabled: true,
        timeout_secs: 60,
        ..Default::default()
    }];
    cfg.save_toml(&cfg_path).unwrap();
    let engine = NzbEngine::with_config_path(cfg, cfg_path).unwrap();
    let (addr, handle) = spawn_http_server(engine.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let base = format!("http://{addr}/api");
    (tmp, engine, base, handle)
}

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
async fn test_get_config_and_set_config_sections() {
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    let client = reqwest::Client::new();

    // get_config&section=servers returns ONLY servers
    let srv_cfg: Value = client
        .get(format!(
            "{base}?mode=get_config&section=servers&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cfg_obj = srv_cfg["config"].as_object().unwrap();
    assert_eq!(cfg_obj.len(), 1);
    assert!(cfg_obj.contains_key("servers"));

    // set_config&section=misc&keyword=bandwidth_max&value=100M
    let bw_set: Value = client
        .get(format!(
            "{base}?mode=set_config&section=misc&keyword=bandwidth_max&value=100M&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bw_set["status"], true);
    assert_eq!(bw_set["config"]["misc"]["bandwidth_max"], "100M");

    // get_config&section=misc&keyword=bandwidth_max
    let bw_get: Value = client
        .get(format!(
            "{base}?mode=get_config&section=misc&keyword=bandwidth_max&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bw_get["config"].as_object().unwrap().len(), 1);
    assert_eq!(bw_get["config"]["misc"].as_object().unwrap().len(), 1);
    assert_eq!(bw_get["config"]["misc"]["bandwidth_max"], "100M");

    // Update existing server sim1 preserving host & port
    let upd: Value = client
        .get(format!(
            "{base}?mode=set_config&section=servers&keyword=sim1&connections=7&priority=3&retention=1234&timeout=33&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(upd["status"], true);
    let s1 = &upd["config"]["servers"][0];
    assert_eq!(s1["name"], "sim1");
    assert_eq!(s1["host"], "127.0.0.1");
    assert_eq!(s1["port"], 1190);
    assert_eq!(s1["connections"], 7);
    assert_eq!(s1["priority"], 3);
    assert_eq!(s1["retention"], 1234);
    assert_eq!(s1["timeout"], 33);

    // Add new server sim2
    let add: Value = client
        .get(format!(
            "{base}?mode=set_config&section=servers&keyword=sim2&host=127.0.0.1&port=1191&connections=3&enable=1&priority=5&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(add["status"], true);
    assert_eq!(engine.config_snapshot().servers.len(), 2);

    // Delete sim2 via del_config
    let del: Value = client
        .get(format!(
            "{base}?mode=del_config&section=servers&keyword=sim2&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del["status"], true);
    assert_eq!(engine.config_snapshot().servers.len(), 1);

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
    let today = super::status::local_today_key();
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
async fn test_get_config_masks_all_secrets_and_preserves_password_on_masked_write() {
    use nzbrush_core::config::{
        IndexerConfig, NotificationChannel, NotificationChannelKind, SmtpTlsMode, SECRET_MASK,
    };
    use std::collections::HashMap;

    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    engine.update_config(|c| {
        c.servers[0].password = "AuditSecret123".into();
        c.servers.push(ServerConfig {
            name: "nopass".into(),
            display_name: "nopass".into(),
            host: "127.0.0.1".into(),
            port: 1199,
            password: String::new(),
            ..Default::default()
        });
        c.proxy.socks5_url = Some("socks5://pxuser:PxSecret111@127.0.0.1:1080".into());
        c.proxy.http_proxy = Some("http://hpuser:HttpProxySecret222@127.0.0.1:8080".into());
        c.proxy.https_proxy = Some("https://hpsuser:HttpsProxySecret333@127.0.0.1:8443".into());
        c.indexers.push(IndexerConfig {
            name: "idx1".into(),
            url: "https://idxuser:IdxUrlSecret@indexer.invalid/api?apikey=IdxQuerySecret".into(),
            api_key: "IndexerSecret444".into(),
            enabled: true,
            categories: vec![],
        });
        let mut wh_headers = HashMap::new();
        wh_headers.insert("Authorization".into(), "Bearer HeaderSecret999".into());
        wh_headers.insert("X-Custom-Tag".into(), "safe-tag".into());
        c.notifications = vec![
            NotificationChannel {
                name: "smtp1".into(),
                enabled: true,
                kind: NotificationChannelKind::Smtp {
                    host: "smtp.invalid".into(),
                    port: 587,
                    username: "mailer".into(),
                    password: "SmtpSecret456".into(),
                    from: "a@example.invalid".into(),
                    to: vec!["b@example.invalid".into()],
                    template: None,
                    tls_mode: SmtpTlsMode::StartTls,
                    custom_ca_pem: Some(
                        "-----BEGIN CERTIFICATE-----\nCaSecretCert\n-----END CERTIFICATE-----"
                            .into(),
                    ),
                },
                events: vec![],
                categories: vec![],
            },
            NotificationChannel {
                name: "wh1".into(),
                enabled: true,
                kind: NotificationChannelKind::Webhook {
                    url: "https://user:whpass@hooks.invalid/cb?token=WhTok789".into(),
                    headers: wh_headers,
                },
                events: vec![],
                categories: vec![],
            },
            NotificationChannel {
                name: "ap1".into(),
                enabled: true,
                kind: NotificationChannelKind::Apprise {
                    urls: vec!["tgram://123456:AppriseSecret000/98765".into()],
                },
                events: vec![],
                categories: vec![],
            },
        ];
    });

    let client = reqwest::Client::new();
    let forbidden = [
        "AuditSecret123",
        "SmtpSecret456",
        "CaSecretCert",
        "whpass",
        "WhTok789",
        "HeaderSecret999",
        "AppriseSecret000",
        "PxSecret111",
        "HttpProxySecret222",
        "HttpsProxySecret333",
        "IndexerSecret444",
        "IdxUrlSecret",
        "IdxQuerySecret",
    ];

    for query in [
        "mode=get_config",
        "mode=get_config&section=servers",
        "mode=get_config&section=ncenter",
        "mode=get_config&section=misc",
        "mode=get_config&section=proxy",
        "mode=get_config&section=indexers",
        "mode=fullstatus",
    ] {
        let body: Value = client
            .get(format!("{base}?{query}&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let serialized = serde_json::to_string(&body).unwrap();
        for secret in forbidden {
            assert!(
                !serialized.contains(secret),
                "secret '{secret}' leaked in {query}: {serialized}"
            );
        }
    }

    // Verify masked vs empty password formatting and non-sensitive webhook header preservation
    let full_cfg: Value = client
        .get(format!("{base}?mode=get_config&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let servers = full_cfg["config"]["servers"].as_array().unwrap();
    let sim1 = servers.iter().find(|s| s["name"] == "sim1").unwrap();
    let nopass = servers.iter().find(|s| s["name"] == "nopass").unwrap();
    assert_eq!(sim1["password"], SECRET_MASK);
    assert_eq!(nopass["password"], "");

    let channels = full_cfg["config"]["ncenter"]["channels"]
        .as_array()
        .unwrap();
    let wh = channels.iter().find(|c| c["name"] == "wh1").unwrap();
    assert_eq!(wh["kind"]["headers"]["Authorization"], SECRET_MASK);
    assert_eq!(wh["kind"]["headers"]["X-Custom-Tag"], "safe-tag");
    let ap = channels.iter().find(|c| c["name"] == "ap1").unwrap();
    assert_eq!(ap["kind"]["urls"][0], SECRET_MASK);

    // Sending SECRET_MASK back via set_config&section=servers preserves stored password
    let upd_cfg: Value = client
        .get(format!(
            "{base}?mode=set_config&section=servers&keyword=sim1&password={SECRET_MASK}&connections=9&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(upd_cfg["status"], true);
    assert_eq!(upd_cfg["config"]["servers"][0]["password"], SECRET_MASK);
    assert_eq!(
        engine.config_snapshot().servers[0].password,
        "AuditSecret123"
    );
    assert_eq!(engine.config_snapshot().servers[0].connections, 9);

    // Sending SECRET_MASK back via set_server also preserves stored password
    let upd_srv: Value = client
        .get(format!(
            "{base}?mode=set_server&name=sim1&host=127.0.0.1&port=1190&password={SECRET_MASK}&connections=5&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(upd_srv["status"], true);
    assert_eq!(
        engine.config_snapshot().servers[0].password,
        "AuditSecret123"
    );
    assert_eq!(engine.config_snapshot().servers[0].connections, 5);

    // Brand-new server created with password=SECRET_MASK stores empty password
    let new_cfg: Value = client
        .get(format!(
            "{base}?mode=set_config&section=servers&keyword=brandnew1&host=127.0.0.1&port=1192&password={SECRET_MASK}&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(new_cfg["status"], true);
    let bn1 = engine
        .config_snapshot()
        .servers
        .into_iter()
        .find(|s| s.name == "brandnew1")
        .unwrap();
    assert_eq!(bn1.password, "");

    let new_srv: Value = client
        .get(format!(
            "{base}?mode=set_server&name=brandnew2&host=127.0.0.1&port=1193&password={SECRET_MASK}&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(new_srv["status"], true);
    let bn2 = engine
        .config_snapshot()
        .servers
        .into_iter()
        .find(|s| s.name == "brandnew2")
        .unwrap();
    assert_eq!(bn2.password, "");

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

#[tokio::test]
async fn test_nscript_parameters_config_roundtrip() {
    let (tmp, _engine, base, handle) = setup_test_api(false).await;
    let client = reqwest::Client::new();

    // Set via section=nscript
    let set_resp: Value = client
        .get(format!(
            "{base}?mode=set_config&section=nscript&keyword=nscript_parameters&apikey=test-api-key"
        ))
        .query(&[("value", "--tag alpha --verbose")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(set_resp["status"], true);
    assert_eq!(
        set_resp["config"]["nscript"]["nscript_parameters"],
        "--tag alpha --verbose"
    );

    // Verify via get_config (nscript, ncenter, and full)
    let ns_get: Value = client
        .get(format!(
            "{base}?mode=get_config&section=nscript&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        ns_get["config"]["nscript"]["nscript_parameters"],
        "--tag alpha --verbose"
    );

    let nc_get: Value = client
        .get(format!(
            "{base}?mode=get_config&section=ncenter&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        nc_get["config"]["ncenter"]["nscript_parameters"],
        "--tag alpha --verbose"
    );

    // Verify persisted to TOML on disk
    let reloaded = Config::load_toml(&tmp.path().join("nzbrush.toml")).unwrap();
    assert_eq!(reloaded.nscript_parameters, "--tag alpha --verbose");

    // Also update via section=misc
    let set_misc: Value = client
        .get(format!(
            "{base}?mode=set_config&section=misc&keyword=nscript_parameters&apikey=test-api-key"
        ))
        .query(&[("value", "--mode beta")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(set_misc["status"], true);
    let reloaded2 = Config::load_toml(&tmp.path().join("nzbrush.toml")).unwrap();
    assert_eq!(reloaded2.nscript_parameters, "--mode beta");

    handle.abort();
}

#[test]
fn test_redact_urls_in_text_preserves_punctuation_and_masks_schemes() {
    let input = "error sending request for url (http://127.0.0.1:9/getnzb?id=2&apikey=RefusedKey123): \
                 via socks5h://pxu:PxPass456@127.0.0.1:1080, fallback 'https://u:WebPass789@example.invalid/dl?token=Tok999'; \
                 alt socks4://s4u:S4Pass@127.0.0.1:1081: and \"socks5://s5u:S5Pass@127.0.0.1:1082\"";
    let out = super::redact_urls_in_text(input);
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
        super::status::format_date_key_in_tz(ts, &TimeZone::UTC),
        "2026-12-03"
    );
    let tz_plus8 = TimeZone::fixed(Offset::constant(8));
    assert_eq!(
        super::status::format_date_key_in_tz(ts, &tz_plus8),
        "2026-12-04"
    );
    let tz_minus5 = TimeZone::fixed(Offset::constant(-5));
    assert_eq!(
        super::status::format_date_key_in_tz(ts, &tz_minus5),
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
async fn test_unauthenticated_multipart_upload_rejects_without_reading_file_or_warning() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    let host_port = base
        .strip_prefix("http://")
        .unwrap()
        .split('/')
        .next()
        .unwrap();

    let mut stream = TcpStream::connect(host_port).await.unwrap();
    // Advertise a 10 MiB body, send only the multipart file field header, and withhold the
    // file payload bytes. The handler must return 401 immediately without waiting to read
    // the file field and must not record a warning.
    let part_header = "--boundary123\r\n\
        Content-Disposition: form-data; name=\"name\"; filename=\"huge.nzb\"\r\n\
        Content-Type: application/octet-stream\r\n\r\n";
    let req = format!(
        "POST /api?mode=addfile HTTP/1.1\r\n\
         Host: {host_port}\r\n\
         Content-Type: multipart/form-data; boundary=boundary123\r\n\
         Content-Length: 10485760\r\n\
         Connection: close\r\n\r\n\
         {part_header}"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut raw_resp = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_end(&mut raw_resp),
    )
    .await
    .expect("server must respond 401 without waiting for file payload bytes")
    .unwrap();

    let resp_text = String::from_utf8_lossy(&raw_resp);
    assert!(
        resp_text.starts_with("HTTP/1.1 401"),
        "expected HTTP 401, got: {resp_text}"
    );
    let (_, json_body) = resp_text.split_once("\r\n\r\n").unwrap();
    let parsed: Value = serde_json::from_str(json_body).unwrap();
    assert_eq!(parsed["status"], false);
    assert_eq!(parsed["error"], "API Key Required");

    let warnings = engine.list_warnings().unwrap();
    assert!(
        warnings.is_empty(),
        "unauthenticated multipart upload must not record warnings, got: {warnings:?}"
    );

    handle.abort();
}

#[tokio::test]
async fn test_invalid_query_apikey_rejects_before_reading_body() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    let host_port = base
        .strip_prefix("http://")
        .unwrap()
        .split('/')
        .next()
        .unwrap();

    let mut stream = TcpStream::connect(host_port).await.unwrap();
    // Advertise a 10 MiB multipart body and send zero body bytes. Early auth on query
    // `apikey` must return 401 immediately without reading the body.
    let req = format!(
        "POST /api?mode=addfile&apikey=invalid-key HTTP/1.1\r\n\
         Host: {host_port}\r\n\
         Content-Type: multipart/form-data; boundary=boundary123\r\n\
         Content-Length: 10485760\r\n\
         Connection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut raw_resp = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_end(&mut raw_resp),
    )
    .await
    .expect("server must respond 401 before reading any body bytes")
    .unwrap();

    let resp_text = String::from_utf8_lossy(&raw_resp);
    assert!(
        resp_text.starts_with("HTTP/1.1 401"),
        "expected HTTP 401, got: {resp_text}"
    );
    let (_, json_body) = resp_text.split_once("\r\n\r\n").unwrap();
    let parsed: Value = serde_json::from_str(json_body).unwrap();
    assert_eq!(parsed["status"], false);
    assert_eq!(parsed["error"], "API Key Incorrect");

    let warnings = engine.list_warnings().unwrap();
    assert!(
        warnings.is_empty(),
        "invalid apikey rejection must not record warnings, got: {warnings:?}"
    );

    handle.abort();
}

#[tokio::test]
async fn test_post_api_flexible_content_types() {
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    let client = reqwest::Client::new();

    // 1. application/x-www-form-urlencoded: mode=version
    let r_ver = client
        .post(&base)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body("mode=version")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ver.status(), 200);
    let v_body: Value = r_ver.json().await.unwrap();
    assert_eq!(v_body["version"], super::API_VERSION);

    // 2. application/x-www-form-urlencoded: mode=queue&apikey=...
    let r_queue = client
        .post(&base)
        .header(
            reqwest::header::CONTENT_TYPE,
            "Application/X-WWW-Form-Urlencoded; charset=utf-8",
        )
        .body("mode=queue&apikey=test-api-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r_queue.status(), 200);
    let q_body: Value = r_queue.json().await.unwrap();
    assert!(q_body["queue"].is_object());

    // 3. Form body keys override query parameters (except a non-empty query apikey)
    let r_prec = client
        .post(format!("{base}?mode=version&apikey=test-api-key"))
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body("mode=queue&apikey=ignored-body-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r_prec.status(), 200);
    let p_body: Value = r_prec.json().await.unwrap();
    assert!(p_body["queue"].is_object());

    // 4. Query-only empty-body POST: pause
    let r_pause = client
        .post(format!("{base}?mode=pause&apikey=test-api-key"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_pause.status(), 200);
    let pause_body: Value = r_pause.json().await.unwrap();
    assert_eq!(pause_body["status"], true);
    assert!(engine.diagnostics().global_paused);

    // 5. POST with application/json body: resume (body ignored, query params dispatched)
    let r_resume = client
        .post(format!("{base}?mode=resume&apikey=test-api-key"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(r#"{"unused":true}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r_resume.status(), 200);
    let resume_body: Value = r_resume.json().await.unwrap();
    assert_eq!(resume_body["status"], true);
    assert!(!engine.diagnostics().global_paused);

    handle.abort();
}

#[tokio::test]
async fn test_quick_check_ext_ignore_config_api_and_special_reset() {
    use serde_json::json;

    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    let client = reqwest::Client::new();

    // 1. Default get_config exposes SABnzbd RC3 default ["nfo", "sfv", "srr"].
    let cfg_body: Value = client
        .get(format!("{base}?mode=get_config&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        cfg_body["config"]["misc"]["quick_check_ext_ignore"],
        json!(["nfo", "sfv", "srr"])
    );

    // 2. set_config normalizes leading dots/casing and persists to live Config.
    let set_body: Value = client
        .post(format!(
            "{base}?mode=set_config&section=misc&keyword=quick_check_ext_ignore&value=.NFO,%20sfv,%20.TXT&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(set_body["status"], true);
    assert_eq!(
        set_body["config"]["misc"]["quick_check_ext_ignore"],
        json!(["nfo", "sfv", "txt"])
    );
    assert_eq!(
        engine.config_snapshot().quick_check_ext_ignore,
        vec!["nfo", "sfv", "txt"]
    );

    // 3. Clearing to empty CSV disables quick_check_ext_ignore.
    let clear_body: Value = client
        .post(format!(
            "{base}?mode=set_config&section=misc&keyword=quick_check_ext_ignore&value=&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(clear_body["status"], true);
    assert_eq!(
        clear_body["config"]["misc"]["quick_check_ext_ignore"],
        json!([])
    );
    assert!(engine.config_snapshot().quick_check_ext_ignore.is_empty());

    // 4. special_meta lists quick_check_ext_ignore and reset_special restores defaults.
    let sp_body: Value = client
        .get(format!("{base}?mode=special_meta&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let item = sp_body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["key"] == "quick_check_ext_ignore")
        .expect("quick_check_ext_ignore must be present in special_meta");
    assert_eq!(item["default"], "nfo,sfv,srr");
    assert_eq!(item["current"], "");
    assert_eq!(item["is_default"], false);

    let reset_body: Value = client
        .post(format!(
            "{base}?mode=reset_special&key=quick_check_ext_ignore&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reset_body["status"], true);
    assert_eq!(
        engine.config_snapshot().quick_check_ext_ignore,
        vec!["nfo", "sfv", "srr"]
    );

    handle.abort();
}

#[tokio::test]
async fn test_logging_config_get_and_set_api() {
    use nzbrush_core::config::{LogFormat, LoggingConfig};

    let (tmp, engine, base, handle) = setup_test_api(false).await;
    let client = reqwest::Client::new();
    let expected_log_dir = engine.config_snapshot().admin_dir.join("logs");
    let expected_log_file = expected_log_dir.join("nzbrush.log");

    // 1. Default get_config returns real [logging] defaults and misc.api_logging.
    let full_cfg: Value = client
        .get(format!("{base}?mode=get_config&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let log_sec = &full_cfg["config"]["logging"];
    assert_eq!(log_sec["log_level"], 1);
    assert_eq!(log_sec["log_to_file"], true);
    assert_eq!(log_sec["max_log_size"], 5_242_880);
    assert_eq!(log_sec["log_backups"], 5);
    assert_eq!(log_sec["log_format"], "text");
    assert_eq!(log_sec["api_logging"], false);
    assert_eq!(
        log_sec["log_dir"],
        expected_log_dir.to_string_lossy().as_ref()
    );
    assert_eq!(
        log_sec["logfile"],
        expected_log_file.to_string_lossy().as_ref()
    );
    assert_eq!(full_cfg["config"]["misc"]["api_logging"], false);

    // Filtered section=logging&keyword=log_format
    let kw_cfg: Value = client
        .get(format!(
            "{base}?mode=get_config&section=logging&keyword=log_format&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(kw_cfg["config"]["logging"].as_object().unwrap().len(), 1);
    assert_eq!(kw_cfg["config"]["logging"]["log_format"], "text");

    // fullstatus exposes real logfile and logging metadata.
    let st_body: Value = client
        .get(format!("{base}?mode=fullstatus&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let st = &st_body["status"];
    assert_eq!(st["logfile"], expected_log_file.to_string_lossy().as_ref());
    assert_eq!(st["log_to_file"], true);
    assert_eq!(st["log_format"], "text");
    assert_eq!(st["max_log_size"], 5_242_880);
    assert_eq!(st["log_backups"], 5);
    assert_eq!(st["loglevel"], "1");
    assert!(st["log_output_mode"]
        .as_str()
        .unwrap()
        .contains("rotating file"));

    // 2. set_config logging.log_level (numeric, label, clamp, invalid rejection)
    let r: Value = client
        .post(format!(
            "{base}?mode=set_config&section=logging&keyword=log_level&value=trace&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["status"], true);
    assert_eq!(r["config"]["logging"]["log_level"], 3);
    assert_eq!(engine.log_level(), 3);
    assert_eq!(engine.config_snapshot().logging.log_level, 3);

    let r_clamp: Value = client
        .post(format!(
            "{base}?mode=set_config&section=logging&keyword=log_level&value=99&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_clamp["status"], true);
    assert_eq!(r_clamp["config"]["logging"]["log_level"], 3);

    let bad_lvl = client
        .post(format!(
            "{base}?mode=set_config&section=logging&keyword=log_level&value=bogus&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_lvl.status(), 400);
    let bad_lvl_body: Value = bad_lvl.json().await.unwrap();
    assert_eq!(bad_lvl_body["status"], false);

    // 3. set_config logging.max_log_size ("10M", min/max clamp, invalid rejection)
    let r_10m: Value = client
        .post(format!(
            "{base}?mode=set_config&section=logging&keyword=max_log_size&value=10M&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_10m["status"], true);
    assert_eq!(r_10m["config"]["logging"]["max_log_size"], 10 * 1024 * 1024);
    assert_eq!(
        engine.config_snapshot().logging.max_log_size,
        10 * 1024 * 1024
    );

    let r_min: Value = client
        .post(format!(
            "{base}?mode=set_config&section=logging&keyword=max_log_size&value=100&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_min["status"], true);
    assert_eq!(
        r_min["config"]["logging"]["max_log_size"],
        LoggingConfig::MIN_MAX_LOG_SIZE
    );

    let r_max: Value = client
        .post(format!(
            "{base}?mode=set_config&section=logging&keyword=max_log_size&value=2G&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_max["status"], true);
    assert_eq!(
        r_max["config"]["logging"]["max_log_size"],
        LoggingConfig::MAX_MAX_LOG_SIZE
    );

    let bad_size = client
        .post(format!(
            "{base}?mode=set_config&section=logging&keyword=max_log_size&value=50%25&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_size.status(), 400);
    assert_eq!(bad_size.json::<Value>().await.unwrap()["status"], false);

    // 4. set_config logging.log_backups (valid + clamp)
    let r_bk: Value = client
        .post(format!(
            "{base}?mode=set_config&section=logging&keyword=log_backups&value=12&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_bk["status"], true);
    assert_eq!(r_bk["config"]["logging"]["log_backups"], 12);

    let r_bk_max: Value = client
        .post(format!(
            "{base}?mode=set_config&section=logging&keyword=log_backups&value=999&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_bk_max["status"], true);
    assert_eq!(
        r_bk_max["config"]["logging"]["log_backups"],
        LoggingConfig::MAX_LOG_BACKUPS
    );

    // 5. set_config logging.log_to_file
    let r_ltf: Value = client
        .post(format!(
            "{base}?mode=set_config&section=logging&keyword=log_to_file&value=false&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_ltf["status"], true);
    assert_eq!(r_ltf["config"]["logging"]["log_to_file"], false);
    assert!(!engine.config_snapshot().logging.log_to_file);

    let r_ltf_on: Value = client
        .post(format!(
            "{base}?mode=set_config&section=logging&keyword=log_to_file&value=1&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_ltf_on["status"], true);
    assert_eq!(r_ltf_on["config"]["logging"]["log_to_file"], true);

    // 6. set_config logging.log_format ("json" and invalid value rejection)
    let r_fmt: Value = client
        .post(format!(
            "{base}?mode=set_config&section=logging&keyword=log_format&value=json&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_fmt["status"], true);
    assert_eq!(r_fmt["config"]["logging"]["log_format"], "json");
    assert_eq!(engine.config_snapshot().logging.log_format, LogFormat::Json);

    let bad_fmt = client
        .post(format!(
            "{base}?mode=set_config&section=logging&keyword=log_format&value=xml&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_fmt.status(), 400);
    let bad_fmt_body: Value = bad_fmt.json().await.unwrap();
    assert_eq!(bad_fmt_body["status"], false);
    assert!(bad_fmt_body["error"].as_str().is_some());
    assert_eq!(engine.config_snapshot().logging.log_format, LogFormat::Json);

    // 7. set_config logging.api_logging and SABnzbd-compatible misc.api_logging
    let r_api_on: Value = client
        .post(format!(
            "{base}?mode=set_config&section=logging&keyword=api_logging&value=1&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_api_on["status"], true);
    assert_eq!(r_api_on["config"]["logging"]["api_logging"], true);
    assert!(engine.config_snapshot().logging.api_logging);

    let r_api_off: Value = client
        .post(format!(
            "{base}?mode=set_config&section=misc&keyword=api_logging&value=0&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_api_off["status"], true);
    assert_eq!(r_api_off["config"]["misc"]["api_logging"], false);
    assert!(!engine.config_snapshot().logging.api_logging);

    // 8. set_config logging.log_dir (custom dir + empty reset to default)
    let custom_log_dir = tmp.path().join("custom_logs");
    let custom_dir_str = custom_log_dir.to_string_lossy().into_owned();
    let r_dir: Value = client
        .post(format!("{base}?mode=set_config&apikey=test-api-key"))
        .form(&[
            ("section", "logging"),
            ("keyword", "log_dir"),
            ("value", custom_dir_str.as_str()),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_dir["status"], true);
    assert_eq!(r_dir["config"]["logging"]["log_dir"], custom_dir_str);
    assert!(
        custom_log_dir.is_dir(),
        "apply_logging_config should create custom log_dir"
    );
    assert_eq!(
        engine.config_snapshot().log_file_path(),
        custom_log_dir.join("nzbrush.log")
    );

    let r_dir_reset: Value = client
        .post(format!(
            "{base}?mode=set_config&section=logging&keyword=log_dir&value=&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_dir_reset["status"], true);
    assert_eq!(
        r_dir_reset["config"]["logging"]["log_dir"],
        expected_log_dir.to_string_lossy().as_ref()
    );
    assert!(engine.config_snapshot().logging.log_dir.is_none());

    handle.abort();
}

#[tokio::test]
async fn test_set_loglevel_and_get_logs_filtering() {
    use nzbrush_core::config::LoggingConfig;

    let _logging_lock = lock_global_logging_test().await;
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    let client = reqwest::Client::new();

    // Attach unified LoggingRuntime (stderr disabled, file disabled so temp dir drop is clean)
    let cfg_snap = engine.config_snapshot();
    let rt_cfg = LoggingConfig {
        log_level: 3,
        log_to_file: false,
        ..Default::default()
    };
    let rt = nzbrush_core::logging::init_global_logging(
        &rt_cfg,
        cfg_snap.effective_log_dir(),
        nzbrush_core::logging::ConsoleSink::None,
        None,
    );
    engine.attach_logging_runtime(rt);
    engine.update_config(|c| c.logging.log_to_file = false);
    engine.apply_logging_config();

    // 1. set_loglevel persists cfg.logging.log_level and supports level 3 (TRACE)
    let lvl_resp: Value = client
        .post(format!(
            "{base}?mode=set_loglevel&level=3&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(lvl_resp["status"], true);
    assert_eq!(lvl_resp["loglevel"], 3);
    assert_eq!(engine.log_level(), 3);
    assert_eq!(engine.config_snapshot().logging.log_level, 3);

    // Clamping > 3 returns 3
    let lvl_clamp: Value = client
        .post(format!(
            "{base}?mode=set_loglevel&value=7&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(lvl_clamp["status"], true);
    assert_eq!(lvl_clamp["loglevel"], 3);

    // 2. Emit structured tracing events across distinct nzo_id, component, and severity levels
    tracing::info!(
        component = "download",
        nzo_id = "nzo-log-filter-a",
        "phase1-alpha-download-event"
    );
    tracing::debug!(
        component = "par2",
        nzo_id = "nzo-log-filter-a",
        "phase1-beta-par2-verify"
    );
    tracing::trace!(
        component = "nntp",
        nzo_id = "nzo-log-filter-b",
        "phase1-gamma-nntp-frame"
    );

    // 3. Default get_logs preserves backwards-compatible payload fields plus new logging metadata
    let default_logs: Value = client
        .get(format!("{base}?mode=get_logs&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(default_logs["status"], true);
    assert_eq!(default_logs["loglevel"], 3);
    assert_eq!(
        default_logs["logfile"],
        engine
            .config_snapshot()
            .log_file_path()
            .to_string_lossy()
            .as_ref()
    );
    assert!(default_logs["output_mode"]
        .as_str()
        .unwrap()
        .contains("in-memory ring buffer"));
    assert_eq!(default_logs["log_to_file"], false);
    assert_eq!(default_logs["log_format"], "text");
    assert_eq!(default_logs["max_log_size"], 5_242_880);
    assert_eq!(default_logs["log_backups"], 5);
    assert!(default_logs["entries"].as_array().is_some());

    // 4. Filter by nzo_id
    let by_job: Value = client
        .get(format!(
            "{base}?mode=get_logs&nzo_id=nzo-log-filter-a&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let job_entries = by_job["entries"].as_array().unwrap();
    assert_eq!(job_entries.len(), 2);
    assert!(job_entries
        .iter()
        .all(|e| e["nzo_id"] == "nzo-log-filter-a"));

    // 5. Filter by nzo_id + component
    let by_comp: Value = client
        .get(format!(
            "{base}?mode=get_logs&nzo_id=nzo-log-filter-a&component=par2&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let comp_entries = by_comp["entries"].as_array().unwrap();
    assert_eq!(comp_entries.len(), 1);
    assert_eq!(comp_entries[0]["component"], "par2");
    assert!(comp_entries[0]["message"]
        .as_str()
        .unwrap()
        .contains("phase1-beta-par2-verify"));

    // 6. Filter by nzo_id + max level
    let by_level: Value = client
        .get(format!(
            "{base}?mode=get_logs&nzo_id=nzo-log-filter-a&loglevel=1&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let level_entries = by_level["entries"].as_array().unwrap();
    assert_eq!(level_entries.len(), 1);
    assert!(level_entries[0]["message"]
        .as_str()
        .unwrap()
        .contains("phase1-alpha-download-event"));

    // 7. Filter by q / search
    let by_q: Value = client
        .get(format!(
            "{base}?mode=get_logs&q=phase1-gamma-nntp&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let q_entries = by_q["entries"].as_array().unwrap();
    assert_eq!(q_entries.len(), 1);
    assert_eq!(q_entries[0]["nzo_id"], "nzo-log-filter-b");
    assert_eq!(q_entries[0]["level"], 3);

    // 8. Verify api_logging audit trace (DEBUG for action, TRACE for polling) + auth rejection WARN without secret leak
    let enable_audit: Value = client
        .post(format!(
            "{base}?mode=set_config&section=logging&keyword=api_logging&value=true&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(enable_audit["status"], true);

    let bad_auth = client
        .get(format!(
            "{base}?mode=pause&apikey=super-secret-wrong-key-98765"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_auth.status(), 401);

    let _ = client
        .get(format!("{base}?mode=version&apikey=test-api-key"))
        .send()
        .await
        .unwrap();
    let _ = client
        .get(format!("{base}?mode=pause&apikey=test-api-key"))
        .send()
        .await
        .unwrap();

    let api_logs: Value = client
        .get(format!(
            "{base}?mode=get_logs&component=api&level=3&limit=200&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let api_entries = api_logs["entries"].as_array().unwrap();
    assert!(
        api_entries.iter().any(|e| {
            e["level_name"] == "WARNING"
                && e["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("status=401") && m.contains("mode=pause"))
        }),
        "expected WARNING auth rejection log entry, got: {api_entries:?}"
    );
    assert!(
        api_entries.iter().all(|e| {
            !e["message"]
                .as_str()
                .unwrap_or("")
                .contains("super-secret-wrong-key-98765")
        }),
        "invalid API key must never be logged"
    );
    assert!(
        api_entries.iter().any(|e| {
            e["level_name"] == "DEBUG"
                && e["message"].as_str().is_some_and(|m| {
                    m.contains("API request")
                        && m.contains("mode=pause")
                        && m.contains("status=200")
                })
        }),
        "expected DEBUG API audit log for action mode=pause, got: {api_entries:?}"
    );
    assert!(
        api_entries.iter().any(|e| {
            e["level_name"] == "TRACE"
                && e["message"].as_str().is_some_and(|m| {
                    m.contains("API request")
                        && m.contains("mode=version")
                        && m.contains("status=200")
                })
        }),
        "expected TRACE API audit log for polling mode=version, got: {api_entries:?}"
    );

    // 9. special_meta exposes api_logging and reset_special resets it to false
    let sp_meta: Value = client
        .get(format!("{base}?mode=special_meta&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let api_log_item = sp_meta["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|it| it["key"] == "api_logging")
        .expect("special_meta must include api_logging");
    assert_eq!(api_log_item["default"], false);
    assert_eq!(api_log_item["current"], true);
    assert_eq!(api_log_item["is_default"], false);

    let reset_resp: Value = client
        .post(format!(
            "{base}?mode=reset_special&key=api_logging&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reset_resp["status"], true);
    assert!(!engine.config_snapshot().logging.api_logging);

    handle.abort();
}

#[tokio::test]
async fn test_auth_error_log_sanitizes_mode_and_throttles_per_client_ip() {
    let _logging_lock = lock_global_logging_test().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(dir.path());
    cfg.api_key = "test-api-key".into();
    cfg.xff_trusted_hosts = vec!["127.0.0.1".into()];
    cfg.logging.log_to_file = false;
    cfg.logging.log_level = 2;
    let engine = NzbEngine::new(cfg).unwrap();
    let cfg_snap = engine.config_snapshot();
    let rt = nzbrush_core::logging::init_global_logging(
        &cfg_snap.logging,
        cfg_snap.effective_log_dir(),
        nzbrush_core::logging::ConsoleSink::None,
        None,
    );
    engine.attach_logging_runtime(rt);
    engine.update_config(|c| c.logging.log_to_file = false);
    engine.apply_logging_config();

    let (addr, handle) = spawn_http_server(engine.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let base = format!("http://{addr}/api");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Newline injection & oversized mode from dedicated RFC 5737 test IP 203.0.113.42
    let injected_mode = "queue\n2026-12-10T00:00:00.000Z INFO [ingest] forged-line";
    let resp_inject = client
        .get(&base)
        .header("x-forwarded-for", "203.0.113.42")
        .query(&[("mode", injected_mode), ("apikey", "bad-secret-key-111")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp_inject.status(), 401);

    let huge_mode = "x".repeat(200);
    let resp_huge = client
        .get(&base)
        .header("x-forwarded-for", "203.0.113.42")
        .query(&[
            ("mode", huge_mode.as_str()),
            ("apikey", "bad-secret-key-222"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp_huge.status(), 401);

    let inject_logs: Value = client
        .get(format!(
            "{base}?mode=get_logs&component=api&level=0&limit=50&q=203.0.113.42&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let inject_entries = inject_logs["entries"].as_array().unwrap();
    assert_eq!(inject_entries.len(), 2, "got: {inject_entries:?}");
    for e in inject_entries {
        let msg = e["message"].as_str().unwrap();
        assert!(
            !msg.contains('\n') && !msg.contains('\r'),
            "raw newline leaked into auth warning: {msg:?}"
        );
        assert!(msg.contains("client_ip=203.0.113.42"), "{msg}");
        assert!(!msg.contains("bad-secret-key-"), "{msg}");
    }
    assert!(
        inject_entries.iter().any(|e| {
            let msg = e["message"].as_str().unwrap();
            msg.contains("mode=xxxxxxxx") && msg.contains("...") && !msg.contains(&huge_mode)
        }),
        "oversized mode should be truncated: {inject_entries:?}"
    );

    // 2. Burst of 15 bad auth requests from 203.0.113.43 must be throttled to <= 5 WARNs
    for i in 0..15 {
        let r = client
            .get(&base)
            .header("x-forwarded-for", "203.0.113.43")
            .query(&[("mode", "pause"), ("apikey", &format!("bad-burst-key-{i}"))])
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
    }

    let burst_warns: Value = client
        .get(format!(
            "{base}?mode=get_logs&component=api&level=0&limit=50&q=203.0.113.43&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let warn_count = burst_warns["entries"].as_array().unwrap().len();
    assert_eq!(
        warn_count, 5,
        "15 burst auth failures from same IP must be capped at 5 WARNs per 60s window"
    );

    handle.abort();
}

#[test]
fn test_auth_log_throttle_global_and_per_ip_budgets() {
    use super::{AuthLogDecision, AuthLogThrottle};
    use std::time::{Duration, Instant};

    let t0 = Instant::now();

    // 1. Rotating through 60 distinct IPs within 60s:
    //    50 EmitWarn + 1 EmitGlobalCapSummary + 9 Throttled.
    let mut global_throttle = AuthLogThrottle::new(t0);
    let mut emit_warns = 0usize;
    let mut cap_summaries = 0usize;
    let mut throttled = 0usize;
    for i in 0..60 {
        let ip = format!("198.51.100.{}", i + 1);
        match global_throttle.check(&ip, t0) {
            AuthLogDecision::EmitWarn {
                per_ip_suppressed_prior,
                global_suppressed_prior,
            } => {
                assert_eq!(per_ip_suppressed_prior, 0);
                assert_eq!(global_suppressed_prior, 0);
                emit_warns += 1;
            }
            AuthLogDecision::EmitGlobalCapSummary {
                global_cap,
                window_secs,
            } => {
                assert_eq!(global_cap, 50);
                assert_eq!(window_secs, 60);
                cap_summaries += 1;
            }
            AuthLogDecision::Throttled { suppressed } => {
                assert!(suppressed >= 2);
                throttled += 1;
            }
        }
    }
    assert_eq!(emit_warns, 50);
    assert_eq!(cap_summaries, 1);
    assert_eq!(throttled, 9);

    // 2. Advancing clock by 61s resets global window and reports exact prior global suppressed
    //    count (10) separately from the fresh IP's per-IP count (0).
    let t1 = t0 + Duration::from_secs(61);
    assert_eq!(
        global_throttle.check("198.51.100.200", t1),
        AuthLogDecision::EmitWarn {
            per_ip_suppressed_prior: 0,
            global_suppressed_prior: 10,
        }
    );
    // Subsequent WARN in the same new window reports 0 prior suppressed for both counters.
    assert_eq!(
        global_throttle.check("198.51.100.201", t1),
        AuthLogDecision::EmitWarn {
            per_ip_suppressed_prior: 0,
            global_suppressed_prior: 0,
        }
    );

    // 3. Single IP burst of 15 hits emits 5 EmitWarn + 10 Throttled, then carries per-IP 10 after 61s.
    let mut per_ip_throttle = AuthLogThrottle::new(t0);
    let mut ip_warns = 0usize;
    let mut ip_throttled = 0usize;
    for _ in 0..15 {
        match per_ip_throttle.check("203.0.113.99", t0) {
            AuthLogDecision::EmitWarn {
                per_ip_suppressed_prior,
                global_suppressed_prior,
            } => {
                assert_eq!(per_ip_suppressed_prior, 0);
                assert_eq!(global_suppressed_prior, 0);
                ip_warns += 1;
            }
            AuthLogDecision::Throttled { suppressed } => {
                ip_throttled += 1;
                assert_eq!(suppressed, ip_throttled as u64);
            }
            AuthLogDecision::EmitGlobalCapSummary { .. } => {
                panic!("single-IP burst of 15 hits must not trigger global cap");
            }
        }
    }
    assert_eq!(ip_warns, 5);
    assert_eq!(ip_throttled, 10);
    assert_eq!(
        per_ip_throttle.check("203.0.113.99", t1),
        AuthLogDecision::EmitWarn {
            per_ip_suppressed_prior: 10,
            global_suppressed_prior: 0,
        }
    );
}

#[tokio::test]
async fn test_xff_spoofed_local_ip_rejected_and_logged_with_real_client_ip() {
    let _logging_lock = lock_global_logging_test().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(dir.path());
    cfg.api_key = "test-api-key".into();
    cfg.inet_exposure = nzbrush_core::config::InetExposure::LocalOnly;
    cfg.xff_trusted_hosts = vec!["127.0.0.1".into()];
    cfg.logging.log_to_file = false;
    cfg.logging.log_level = 2;
    let engine = NzbEngine::new(cfg).unwrap();
    let cfg_snap = engine.config_snapshot();
    let rt = nzbrush_core::logging::init_global_logging(
        &cfg_snap.logging,
        cfg_snap.effective_log_dir(),
        nzbrush_core::logging::ConsoleSink::None,
        None,
    );
    engine.attach_logging_runtime(rt);
    engine.update_config(|c| c.logging.log_to_file = false);
    engine.apply_logging_config();

    let (addr, handle) = spawn_http_server(engine.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let base = format!("http://{addr}/api");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // Attacker spoofs `127.0.0.1` leftmost while trusted proxy appends external `198.51.100.77`:
    // `LocalOnly` MUST reject with 403 and log `client_ip=198.51.100.77` (not `127.0.0.1`).
    let spoofed_resp = client
        .get(format!("{base}?mode=queue&apikey=test-api-key"))
        .header("x-forwarded-for", "127.0.0.1, 198.51.100.77")
        .send()
        .await
        .unwrap();
    assert_eq!(spoofed_resp.status(), 403);

    // Legitimate local proxy-forwarded request (`127.0.0.1` only) still succeeds.
    let local_resp = client
        .get(format!("{base}?mode=queue&apikey=test-api-key"))
        .header("x-forwarded-for", "127.0.0.1")
        .send()
        .await
        .unwrap();
    assert_eq!(local_resp.status(), 200);

    let logs: Value = client
        .get(format!(
            "{base}?mode=get_logs&component=api&level=0&limit=50&q=198.51.100.77&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let entries = logs["entries"].as_array().unwrap();
    assert!(
        entries.iter().any(|e| {
            let msg = e["message"].as_str().unwrap_or("");
            msg.contains("client_ip=198.51.100.77") && msg.contains("status=403")
        }),
        "expected 403 warning attributed to real client IP 198.51.100.77, got: {entries:?}"
    );

    handle.abort();
}

#[tokio::test]
async fn test_xff_non_utf8_and_malformed_rejected_under_local_only() {
    let _logging_lock = lock_global_logging_test().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(dir.path());
    cfg.api_key = "test-api-key".into();
    cfg.inet_exposure = nzbrush_core::config::InetExposure::LocalOnly;
    cfg.xff_trusted_hosts = vec!["127.0.0.1".into()];
    cfg.logging.log_to_file = false;
    cfg.logging.log_level = 2;
    let engine = NzbEngine::new(cfg).unwrap();
    let cfg_snap = engine.config_snapshot();
    let rt = nzbrush_core::logging::init_global_logging(
        &cfg_snap.logging,
        cfg_snap.effective_log_dir(),
        nzbrush_core::logging::ConsoleSink::None,
        None,
    );
    engine.attach_logging_runtime(rt);
    engine.update_config(|c| c.logging.log_to_file = false);
    engine.apply_logging_config();

    let (addr, handle) = spawn_http_server(engine.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let base = format!("http://{addr}/api");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Raw non-UTF-8 prefix `\xff, 198.51.100.7` MUST parse the rightmost valid IP and return 403
    let raw_non_utf8 = reqwest::header::HeaderValue::from_bytes(b"\xff, 198.51.100.7").unwrap();
    let non_utf8_resp = client
        .get(format!("{base}?mode=queue&apikey=test-api-key"))
        .header("x-forwarded-for", raw_non_utf8)
        .send()
        .await
        .unwrap();
    assert_eq!(non_utf8_resp.status(), 403);

    // 2. Malformed `X-Forwarded-For: unknown` MUST fail closed with 403 under LocalOnly
    let unknown_resp = client
        .get(format!("{base}?mode=queue&apikey=test-api-key"))
        .header("x-forwarded-for", "unknown")
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_resp.status(), 403);

    // Verify the non-UTF-8 spoof rejection logged the real external client IP 198.51.100.7
    let logs: Value = client
        .get(format!(
            "{base}?mode=get_logs&component=api&level=0&limit=50&q=198.51.100.7&apikey=test-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let entries = logs["entries"].as_array().unwrap();
    assert!(
        entries.iter().any(|e| {
            let msg = e["message"].as_str().unwrap_or("");
            msg.contains("client_ip=198.51.100.7") && msg.contains("status=403")
        }),
        "expected 403 warning attributed to real client IP 198.51.100.7, got: {entries:?}"
    );

    handle.abort();
}

#[tokio::test]
async fn test_set_config_validates_xff_trusted_hosts_cidr() {
    let (_tmp, engine, base, handle) = setup_test_api(false).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Valid comma-separated IPs, IPv4/IPv6 CIDRs, and wildcard succeed and persist.
    let valid_resp = client
        .post(&base)
        .query(&[
            ("mode", "set_config"),
            ("section", "misc"),
            ("keyword", "xff_trusted_hosts"),
            ("value", "127.0.0.1,10.0.0.0/8,fd00::/8,*"),
            ("apikey", "test-api-key"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(valid_resp.status(), 200);
    let valid_body: Value = valid_resp.json().await.unwrap();
    let expected_hosts = vec![
        "127.0.0.1".to_string(),
        "10.0.0.0/8".to_string(),
        "fd00::/8".to_string(),
        "*".to_string(),
    ];
    assert_eq!(valid_body["status"], true);
    assert_eq!(
        valid_body["config"]["misc"]["xff_trusted_hosts"],
        serde_json::json!(expected_hosts)
    );
    assert_eq!(engine.config_snapshot().xff_trusted_hosts, expected_hosts);

    // 2. Invalid CIDRs / hostnames return HTTP 400 and leave previous config untouched.
    for invalid in [
        "fd00::/129",
        "10.0.0.0/33",
        "invalid-host",
        "127.0.0.1,invalid-host",
    ] {
        let resp = client
            .post(&base)
            .query(&[
                ("mode", "set_config"),
                ("section", "misc"),
                ("keyword", "xff_trusted_hosts"),
                ("value", invalid),
                ("apikey", "test-api-key"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            400,
            "expected HTTP 400 for invalid xff_trusted_hosts value '{invalid}'"
        );
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["status"], false);
        assert!(
            body["error"].as_str().is_some_and(|e| !e.is_empty()),
            "expected error message for '{invalid}', got: {body:?}"
        );
        assert_eq!(
            engine.config_snapshot().xff_trusted_hosts,
            expected_hosts,
            "invalid update '{invalid}' must not mutate previous xff_trusted_hosts"
        );
    }

    // 3. Empty string clears xff_trusted_hosts cleanly.
    let clear_resp = client
        .post(&base)
        .query(&[
            ("mode", "set_config"),
            ("section", "misc"),
            ("keyword", "xff_trusted_hosts"),
            ("value", ""),
            ("apikey", "test-api-key"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(clear_resp.status(), 200);
    let clear_body: Value = clear_resp.json().await.unwrap();
    assert_eq!(clear_body["status"], true);
    assert_eq!(
        clear_body["config"]["misc"]["xff_trusted_hosts"],
        serde_json::json!([])
    );
    assert!(engine.config_snapshot().xff_trusted_hosts.is_empty());

    handle.abort();
}
