use super::*;
use serde_json::json;

#[tokio::test]
async fn test_get_config_and_set_config_sections() {
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;

    // get_config&section=servers returns ONLY servers
    let srv_cfg = api.get_json("mode=get_config&section=servers").await;
    let cfg_obj = srv_cfg["config"].as_object().unwrap();
    assert_eq!(cfg_obj.len(), 1);
    assert!(cfg_obj.contains_key("servers"));

    // set_config&section=misc&keyword=bandwidth_max&value=100M
    let bw_set = api
        .get_json("mode=set_config&section=misc&keyword=bandwidth_max&value=100M")
        .await;
    assert_eq!(bw_set["status"], true);
    assert_eq!(bw_set["config"]["misc"]["bandwidth_max"], "100M");

    // get_config&section=misc&keyword=bandwidth_max
    let bw_get = api
        .get_json("mode=get_config&section=misc&keyword=bandwidth_max")
        .await;
    assert_eq!(bw_get["config"].as_object().unwrap().len(), 1);
    assert_eq!(bw_get["config"]["misc"].as_object().unwrap().len(), 1);
    assert_eq!(bw_get["config"]["misc"]["bandwidth_max"], "100M");

    // Update existing server sim1 preserving host & port
    let upd = api
        .get_json("mode=set_config&section=servers&keyword=sim1&connections=7&priority=3&retention=1234&timeout=33")
        .await;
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
    let add = api
        .get_json("mode=set_config&section=servers&keyword=sim2&host=127.0.0.1&port=1191&connections=3&enable=1&priority=5")
        .await;
    assert_eq!(add["status"], true);
    assert_eq!(engine.config_snapshot().servers.len(), 2);

    // Delete sim2 via del_config
    let del = api
        .get_json("mode=del_config&section=servers&keyword=sim2")
        .await;
    assert_eq!(del["status"], true);
    assert_eq!(engine.config_snapshot().servers.len(), 1);
}

#[tokio::test]
async fn test_get_config_masks_all_secrets_and_preserves_password_on_masked_write() {
    use nzbrush_core::config::{
        IndexerConfig, NotificationChannel, NotificationChannelKind, SmtpTlsMode, SECRET_MASK,
    };
    use std::collections::HashMap;

    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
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
            ..Default::default()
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
        let serialized = serde_json::to_string(&api.get_json(query).await).unwrap();
        for secret in forbidden {
            assert!(
                !serialized.contains(secret),
                "secret '{secret}' leaked in {query}: {serialized}"
            );
        }
    }

    // Verify masked vs empty password formatting and non-sensitive webhook header preservation
    let full_cfg = api.get_json("mode=get_config").await;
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
    let upd_cfg = api
        .get_json(&format!(
            "mode=set_config&section=servers&keyword=sim1&password={SECRET_MASK}&connections=9"
        ))
        .await;
    assert_eq!(upd_cfg["status"], true);
    assert_eq!(upd_cfg["config"]["servers"][0]["password"], SECRET_MASK);
    assert_eq!(
        engine.config_snapshot().servers[0].password,
        "AuditSecret123"
    );
    assert_eq!(engine.config_snapshot().servers[0].connections, 9);

    // Sending SECRET_MASK back via set_server also preserves stored password
    let upd_srv = api
        .get_json(&format!(
            "mode=set_server&name=sim1&host=127.0.0.1&port=1190&password={SECRET_MASK}&connections=5"
        ))
        .await;
    assert_eq!(upd_srv["status"], true);
    assert_eq!(
        engine.config_snapshot().servers[0].password,
        "AuditSecret123"
    );
    assert_eq!(engine.config_snapshot().servers[0].connections, 5);

    // Brand-new server created with password=SECRET_MASK stores empty password
    let new_cfg = api
        .get_json(&format!(
            "mode=set_config&section=servers&keyword=brandnew1&host=127.0.0.1&port=1192&password={SECRET_MASK}"
        ))
        .await;
    assert_eq!(new_cfg["status"], true);
    let bn1 = engine
        .config_snapshot()
        .servers
        .into_iter()
        .find(|s| s.name == "brandnew1")
        .unwrap();
    assert_eq!(bn1.password, "");

    let new_srv = api
        .get_json(&format!(
            "mode=set_server&name=brandnew2&host=127.0.0.1&port=1193&password={SECRET_MASK}"
        ))
        .await;
    assert_eq!(new_srv["status"], true);
    let bn2 = engine
        .config_snapshot()
        .servers
        .into_iter()
        .find(|s| s.name == "brandnew2")
        .unwrap();
    assert_eq!(bn2.password, "");
}

#[tokio::test]
async fn test_nscript_parameters_config_roundtrip() {
    let api = TestApiHarness::new(false).await;

    // Set via section=nscript
    let set_resp = api
        .get_json_params(
            "mode=set_config&section=nscript&keyword=nscript_parameters",
            &[("value", "--tag alpha --verbose")],
        )
        .await;
    assert_eq!(set_resp["status"], true);
    assert_eq!(
        set_resp["config"]["nscript"]["nscript_parameters"],
        "--tag alpha --verbose"
    );

    // Verify via get_config (nscript and ncenter)
    let ns_get = api.get_json("mode=get_config&section=nscript").await;
    assert_eq!(
        ns_get["config"]["nscript"]["nscript_parameters"],
        "--tag alpha --verbose"
    );

    let nc_get = api.get_json("mode=get_config&section=ncenter").await;
    assert_eq!(
        nc_get["config"]["ncenter"]["nscript_parameters"],
        "--tag alpha --verbose"
    );

    // Verify persisted to TOML on disk
    let reloaded = Config::load_toml(&api.path().join("nzbrush.toml")).unwrap();
    assert_eq!(reloaded.nscript_parameters, "--tag alpha --verbose");

    // Also update via section=misc
    let set_misc = api
        .get_json_params(
            "mode=set_config&section=misc&keyword=nscript_parameters",
            &[("value", "--mode beta")],
        )
        .await;
    assert_eq!(set_misc["status"], true);
    let reloaded2 = Config::load_toml(&api.path().join("nzbrush.toml")).unwrap();
    assert_eq!(reloaded2.nscript_parameters, "--mode beta");
}

#[tokio::test]
async fn special_meta_only_offers_script_tool_paths() {
    let api = TestApiHarness::new(false).await;
    let meta = api.get_json("mode=special_meta").await;
    let items = meta["items"].as_array().unwrap();
    assert!(!items.iter().any(|item| item["key"] == "par2_bin"));
    let resp = api
        .post_resp("mode=set_config&section=misc&keyword=par2_bin&value=par2")
        .await;
    assert_eq!(resp.status(), 400);
    for (key, variable) in [("unrar_bin", "RAR_COMMAND"), ("sevenz_bin", "7ZIP_COMMAND")] {
        let item = items.iter().find(|item| item["key"] == key).unwrap();
        assert!(item["description"].as_str().unwrap().contains(variable));
    }
}

#[tokio::test]
async fn test_quick_check_ext_ignore_config_api_and_special_reset() {
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;

    // 1. Default get_config exposes SABnzbd RC3 default ["nfo", "sfv", "srr"].
    let cfg_body = api.get_json("mode=get_config").await;
    assert_eq!(
        cfg_body["config"]["misc"]["quick_check_ext_ignore"],
        json!(["nfo", "sfv", "srr"])
    );

    // 2. set_config normalizes leading dots/casing and persists to live Config.
    let set_body = api
        .post_json(
            "mode=set_config&section=misc&keyword=quick_check_ext_ignore&value=.NFO,%20sfv,%20.TXT",
        )
        .await;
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
    let clear_body = api
        .post_json("mode=set_config&section=misc&keyword=quick_check_ext_ignore&value=")
        .await;
    assert_eq!(clear_body["status"], true);
    assert_eq!(
        clear_body["config"]["misc"]["quick_check_ext_ignore"],
        json!([])
    );
    assert!(engine.config_snapshot().quick_check_ext_ignore.is_empty());

    // 4. special_meta lists quick_check_ext_ignore and reset_special restores defaults.
    let sp_body = api.get_json("mode=special_meta").await;
    let item = sp_body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["key"] == "quick_check_ext_ignore")
        .expect("quick_check_ext_ignore must be present in special_meta");
    assert_eq!(item["default"], "nfo,sfv,srr");
    assert_eq!(item["current"], "");
    assert_eq!(item["is_default"], false);

    let reset_body = api
        .post_json("mode=reset_special&key=quick_check_ext_ignore")
        .await;
    assert_eq!(reset_body["status"], true);
    assert_eq!(
        engine.config_snapshot().quick_check_ext_ignore,
        vec!["nfo", "sfv", "srr"]
    );
}

#[tokio::test]
async fn test_logging_config_get_and_set_api() {
    use nzbrush_core::config::{LogFormat, LoggingConfig};

    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    let expected_log_dir = engine.config_snapshot().admin_dir.join("logs");
    let expected_log_file = expected_log_dir.join("nzbrush.log");

    // 1. Default get_config returns real [logging] defaults and misc.api_logging.
    let full_cfg = api.get_json("mode=get_config").await;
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
    let kw_cfg = api
        .get_json("mode=get_config&section=logging&keyword=log_format")
        .await;
    assert_eq!(kw_cfg["config"]["logging"].as_object().unwrap().len(), 1);
    assert_eq!(kw_cfg["config"]["logging"]["log_format"], "text");

    // fullstatus exposes real logfile and logging metadata.
    let st_body = api.get_json("mode=fullstatus").await;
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
    let r = api
        .post_json("mode=set_config&section=logging&keyword=log_level&value=trace")
        .await;
    assert_eq!(r["status"], true);
    assert_eq!(r["config"]["logging"]["log_level"], 3);
    assert_eq!(engine.log_level(), 3);
    assert_eq!(engine.config_snapshot().logging.log_level, 3);

    let r_clamp = api
        .post_json("mode=set_config&section=logging&keyword=log_level&value=99")
        .await;
    assert_eq!(r_clamp["status"], true);
    assert_eq!(r_clamp["config"]["logging"]["log_level"], 3);

    let bad_lvl = api
        .post_resp("mode=set_config&section=logging&keyword=log_level&value=bogus")
        .await;
    assert_eq!(bad_lvl.status(), 400);
    assert_eq!(bad_lvl.json::<Value>().await.unwrap()["status"], false);

    // 3. set_config logging.max_log_size ("10M", min/max clamp, invalid rejection)
    let r_10m = api
        .post_json("mode=set_config&section=logging&keyword=max_log_size&value=10M")
        .await;
    assert_eq!(r_10m["status"], true);
    assert_eq!(r_10m["config"]["logging"]["max_log_size"], 10 * 1024 * 1024);
    assert_eq!(
        engine.config_snapshot().logging.max_log_size,
        10 * 1024 * 1024
    );

    let r_min = api
        .post_json("mode=set_config&section=logging&keyword=max_log_size&value=100")
        .await;
    assert_eq!(r_min["status"], true);
    assert_eq!(
        r_min["config"]["logging"]["max_log_size"],
        LoggingConfig::MIN_MAX_LOG_SIZE
    );

    let r_max = api
        .post_json("mode=set_config&section=logging&keyword=max_log_size&value=2G")
        .await;
    assert_eq!(r_max["status"], true);
    assert_eq!(
        r_max["config"]["logging"]["max_log_size"],
        LoggingConfig::MAX_MAX_LOG_SIZE
    );

    let bad_size = api
        .post_resp("mode=set_config&section=logging&keyword=max_log_size&value=50%25")
        .await;
    assert_eq!(bad_size.status(), 400);
    assert_eq!(bad_size.json::<Value>().await.unwrap()["status"], false);

    // 4. set_config logging.log_backups (valid + clamp)
    let r_bk = api
        .post_json("mode=set_config&section=logging&keyword=log_backups&value=12")
        .await;
    assert_eq!(r_bk["status"], true);
    assert_eq!(r_bk["config"]["logging"]["log_backups"], 12);

    let r_bk_max = api
        .post_json("mode=set_config&section=logging&keyword=log_backups&value=999")
        .await;
    assert_eq!(r_bk_max["status"], true);
    assert_eq!(
        r_bk_max["config"]["logging"]["log_backups"],
        LoggingConfig::MAX_LOG_BACKUPS
    );

    // 5. set_config logging.log_to_file
    let r_ltf = api
        .post_json("mode=set_config&section=logging&keyword=log_to_file&value=false")
        .await;
    assert_eq!(r_ltf["status"], true);
    assert_eq!(r_ltf["config"]["logging"]["log_to_file"], false);
    assert!(!engine.config_snapshot().logging.log_to_file);

    let r_ltf_on = api
        .post_json("mode=set_config&section=logging&keyword=log_to_file&value=1")
        .await;
    assert_eq!(r_ltf_on["status"], true);
    assert_eq!(r_ltf_on["config"]["logging"]["log_to_file"], true);

    // 6. set_config logging.log_format ("json" and invalid value rejection)
    let r_fmt = api
        .post_json("mode=set_config&section=logging&keyword=log_format&value=json")
        .await;
    assert_eq!(r_fmt["status"], true);
    assert_eq!(r_fmt["config"]["logging"]["log_format"], "json");
    assert_eq!(engine.config_snapshot().logging.log_format, LogFormat::Json);

    let bad_fmt = api
        .post_resp("mode=set_config&section=logging&keyword=log_format&value=xml")
        .await;
    assert_eq!(bad_fmt.status(), 400);
    let bad_fmt_body: Value = bad_fmt.json().await.unwrap();
    assert_eq!(bad_fmt_body["status"], false);
    assert!(bad_fmt_body["error"].as_str().is_some());
    assert_eq!(engine.config_snapshot().logging.log_format, LogFormat::Json);

    // 7. set_config logging.api_logging and SABnzbd-compatible misc.api_logging
    let r_api_on = api
        .post_json("mode=set_config&section=logging&keyword=api_logging&value=1")
        .await;
    assert_eq!(r_api_on["status"], true);
    assert_eq!(r_api_on["config"]["logging"]["api_logging"], true);
    assert!(engine.config_snapshot().logging.api_logging);

    let r_api_off = api
        .post_json("mode=set_config&section=misc&keyword=api_logging&value=0")
        .await;
    assert_eq!(r_api_off["status"], true);
    assert_eq!(r_api_off["config"]["misc"]["api_logging"], false);
    assert!(!engine.config_snapshot().logging.api_logging);

    // 8. set_config logging.log_dir (custom dir + empty reset to default)
    let custom_log_dir = api.path().join("custom_logs");
    let custom_dir_str = custom_log_dir.to_string_lossy().into_owned();
    let r_dir = api
        .post_form_json(
            "mode=set_config",
            &[
                ("section", "logging"),
                ("keyword", "log_dir"),
                ("value", custom_dir_str.as_str()),
            ],
        )
        .await;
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

    let r_dir_reset = api
        .post_json("mode=set_config&section=logging&keyword=log_dir&value=")
        .await;
    assert_eq!(r_dir_reset["status"], true);
    assert_eq!(
        r_dir_reset["config"]["logging"]["log_dir"],
        expected_log_dir.to_string_lossy().as_ref()
    );
    assert!(engine.config_snapshot().logging.log_dir.is_none());
}

#[tokio::test]
async fn test_set_loglevel_and_get_logs_filtering() {
    use nzbrush_core::config::LoggingConfig;

    let _logging_lock = lock_global_logging_test().await;
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;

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
    let lvl_resp = api.post_json("mode=set_loglevel&level=3").await;
    assert_eq!(lvl_resp["status"], true);
    assert_eq!(lvl_resp["loglevel"], 3);
    assert_eq!(engine.log_level(), 3);
    assert_eq!(engine.config_snapshot().logging.log_level, 3);

    // Clamping > 3 returns 3
    let lvl_clamp = api.post_json("mode=set_loglevel&value=7").await;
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
    let default_logs = api.get_json("mode=get_logs").await;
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
    let by_job = api.get_json("mode=get_logs&nzo_id=nzo-log-filter-a").await;
    let job_entries = by_job["entries"].as_array().unwrap();
    assert_eq!(job_entries.len(), 2);
    assert!(job_entries
        .iter()
        .all(|e| e["nzo_id"] == "nzo-log-filter-a"));

    // 5. Filter by nzo_id + component
    let by_comp = api
        .get_json("mode=get_logs&nzo_id=nzo-log-filter-a&component=par2")
        .await;
    let comp_entries = by_comp["entries"].as_array().unwrap();
    assert_eq!(comp_entries.len(), 1);
    assert_eq!(comp_entries[0]["component"], "par2");
    assert!(comp_entries[0]["message"]
        .as_str()
        .unwrap()
        .contains("phase1-beta-par2-verify"));

    // 6. Filter by nzo_id + max level
    let by_level = api
        .get_json("mode=get_logs&nzo_id=nzo-log-filter-a&loglevel=1")
        .await;
    let level_entries = by_level["entries"].as_array().unwrap();
    assert_eq!(level_entries.len(), 1);
    assert!(level_entries[0]["message"]
        .as_str()
        .unwrap()
        .contains("phase1-alpha-download-event"));

    // 7. Filter by q / search
    let by_q = api.get_json("mode=get_logs&q=phase1-gamma-nntp").await;
    let q_entries = by_q["entries"].as_array().unwrap();
    assert_eq!(q_entries.len(), 1);
    assert_eq!(q_entries[0]["nzo_id"], "nzo-log-filter-b");
    assert_eq!(q_entries[0]["level"], 3);

    // 8. Verify api_logging audit trace (DEBUG for action, TRACE for polling) + auth rejection WARN without secret leak
    let enable_audit = api
        .post_json("mode=set_config&section=logging&keyword=api_logging&value=true")
        .await;
    assert_eq!(enable_audit["status"], true);

    // Other API tests can exhaust the process-wide loopback WARN budget.
    // Use a dedicated test client so only this rejection can satisfy the assertion.
    let audit_ip = "203.0.113.44";
    engine.update_config(|cfg| cfg.xff_trusted_hosts = vec!["127.0.0.1".into()]);
    let rejected = api
        .raw_get("mode=pause&apikey=super-secret-wrong-key-98765")
        .header("x-forwarded-for", audit_ip)
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), 401);

    let _ = api.get_resp("mode=version").await;
    let _ = api.get_resp("mode=pause").await;

    let api_logs = api
        .get_json("mode=get_logs&component=api&level=3&limit=200")
        .await;
    let api_entries = api_logs["entries"].as_array().unwrap();
    let client_field = format!("client_ip={audit_ip}");
    assert!(
        api_entries.iter().any(|e| {
            e["level_name"] == "WARNING"
                && e["message"].as_str().is_some_and(|m| {
                    m.contains(&client_field)
                        && m.contains("status=401")
                        && m.contains("mode=pause")
                })
        }),
        "expected WARNING for the rejected pause request from {audit_ip}"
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
    let sp_meta = api.get_json("mode=special_meta").await;
    let api_log_item = sp_meta["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|it| it["key"] == "api_logging")
        .expect("special_meta must include api_logging");
    assert_eq!(api_log_item["default"], false);
    assert_eq!(api_log_item["current"], true);
    assert_eq!(api_log_item["is_default"], false);

    let reset_resp = api.post_json("mode=reset_special&key=api_logging").await;
    assert_eq!(reset_resp["status"], true);
    assert!(!engine.config_snapshot().logging.api_logging);
}

#[tokio::test]
async fn test_set_config_validates_xff_trusted_hosts_cidr() {
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;

    // 1. Valid comma-separated IPs, IPv4/IPv6 CIDRs, and wildcard succeed and persist.
    let valid_resp = api
        .authed_post("mode=set_config")
        .query(&[
            ("section", "misc"),
            ("keyword", "xff_trusted_hosts"),
            ("value", "127.0.0.1,10.0.0.0/8,fd00::/8,*"),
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
        json!(expected_hosts)
    );
    assert_eq!(engine.config_snapshot().xff_trusted_hosts, expected_hosts);

    // 2. Invalid CIDRs / hostnames return HTTP 400 and leave previous config untouched.
    for invalid in [
        "fd00::/129",
        "10.0.0.0/33",
        "invalid-host",
        "127.0.0.1,invalid-host",
    ] {
        let resp = api
            .authed_post("mode=set_config")
            .query(&[
                ("section", "misc"),
                ("keyword", "xff_trusted_hosts"),
                ("value", invalid),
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
    let clear_resp = api
        .authed_post("mode=set_config")
        .query(&[
            ("section", "misc"),
            ("keyword", "xff_trusted_hosts"),
            ("value", ""),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(clear_resp.status(), 200);
    let clear_body: Value = clear_resp.json().await.unwrap();
    assert_eq!(clear_body["status"], true);
    assert_eq!(clear_body["config"]["misc"]["xff_trusted_hosts"], json!([]));
    assert!(engine.config_snapshot().xff_trusted_hosts.is_empty());
}

#[tokio::test]
async fn misc_batch_validates_all_entries_before_publishing_or_saving() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("settings.toml");
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    cfg.direct_write = false;
    let engine = NzbEngine::with_config_path(cfg, path.clone()).unwrap();
    let api = TestApiHarness::from_state(tmp, ApiState::new(engine)).await;
    let query = "mode=set_config&section=misc&keyword=batch";
    let good = r#"[["direct_write","1"],["par2_threads","7"],["port","9123"],["start_paused","1"],["size_limit","4.5G"],["rss_filenames","1"],["enable_all_par","1"],["replace_underscores","1"],["complete_free","1G"],["download_free","2G"],["max_url_retries","0"]]"#;
    let reply = api.post_form_json(query, &[("value", good)]).await;
    assert_eq!(reply["restart_required"], true);
    let saved = Config::load_toml(&path).unwrap();
    assert!(saved.direct_write);
    assert_eq!(saved.par2_threads, 7);
    assert_eq!(saved.port, 9123);
    assert!(
        saved.start_paused
            && saved.rss_filenames
            && saved.enable_all_par
            && saved.replace_underscores
    );
    assert_eq!(saved.size_limit, 4608 << 20);
    assert_eq!(saved.complete_free, 1 << 30);
    assert_eq!(saved.min_free_space_bytes, 2 << 30);
    assert_eq!(saved.max_url_retries, 0);
    assert!(!api.engine.is_global_paused());
    let bytes = std::fs::read(&path).unwrap();
    for (invalid, value) in [
        ("par2_threads", "invalid"),
        ("rss_rate_secs", "invalid"),
        ("flat_unpack", "invalid"),
        ("unknown", "invalid"),
        ("quota_period", "monthly"),
        ("quota_size", "50%"),
        ("bandwidth_max", "50%"),
        ("cache_limit", "50%"),
        ("min_free_space_bytes", "50%"),
        ("complete_free", "50%"),
        ("size_limit", "-1"),
        ("max_url_retries", "256"),
    ] {
        let patch = json!([["direct_write", "0"], [invalid, value]]).to_string();
        let response = api.post_form_resp(query, &[("value", &patch)]).await;
        assert_eq!(response.status(), 400);
        assert_eq!(response.json::<Value>().await.unwrap()["keyword"], invalid);
        assert!(api.engine.config_snapshot().direct_write);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
}

#[tokio::test]
async fn extended_settings_round_trip_through_the_api_and_disk() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("test.toml");
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    let engine = NzbEngine::with_config_path(cfg, path.clone()).unwrap();
    let api = TestApiHarness::from_state(tmp, ApiState::new(engine)).await;
    let query = "mode=set_config&section=misc&keyword=batch";
    assert_eq!(api.get_resp("mode=network_selftest").await.status(), 405);
    assert_eq!(api.post_resp("mode=network_selftest").await.status(), 400);
    let flags = [
        "fulldisk_autoresume",
        "wait_for_dfolder",
        "preserve_paused_state",
        "pause_on_post_processing",
        "queue_complete_pers",
        "direct_decode",
        "enable_filejoin",
        "enable_tsjoin",
        "enable_unrar",
        "enable_7zip",
        "enable_tar",
        "ignore_unrar_dates",
        "enable_par_cleanup",
        "process_unpacked_par2",
        "enable_season_sorting",
        "warn_dupl_jobs",
        "dupes_propercheck",
        "backup_for_duplicates",
        "ipv6_servers",
        "ipv6_hosting",
        "no_penalties",
        "fast_fail",
        "extension_allowlist",
        "tray_icon",
        "auto_browser",
        "helpful_warnings",
        "api_warnings",
    ];
    let before = api.get_json("mode=get_config&section=misc").await;
    let mut entries = flags
        .iter()
        .map(|&k| {
            let b = before["config"]["misc"][k]
                .as_bool()
                .unwrap_or_else(|| panic!("missing {k}"));
            (k, if b { "0" } else { "1" })
        })
        .collect::<Vec<_>>();
    entries.extend([
        ("auto_sort", "remaining asc"),
        ("ssdp_broadcast_interval", "38"),
        ("verify_xff_header", "0"),
        ("x_frame_options", "0"),
        ("frame_ancestors", "https://ui.example:443/"),
        ("quota_timezone", "Asia/Singapore"),
        ("nice", "10"),
        ("ionice", "idle"),
        ("ipv6_staging", "1"),
        ("selftest_path", "/test.bin"),
        ("publish_conflict", "skip"),
        ("selftest_host", "ip.example.org"),
        ("local_ranges", "127.0.0.1, 10.2.0.0/16"),
        ("quota_day", "7 19:30"),
        ("quota_period", "week"),
        ("permissions", "0775"),
        ("wait_ext_drive", "17"),
        ("nomedia_marker", ".nomedia"),
        ("outgoing_nntp_ip", "127.0.0.1"),
        ("unwanted_extensions", "mkv, srt"),
        ("unwanted_extensions_mode", "1"),
        ("req_completion_rate", "100.2"),
        ("par2_file_threads", "3"),
        ("direct_unpack_threads", "2"),
        ("ext_rename_ignore", "xml, nfo"),
        ("rss_odd_titles", "example.org/"),
        ("max_foldername_length", "90"),
    ]);
    let patch = serde_json::to_string(&entries).unwrap();
    let reply = api.post_form_json(query, &[("value", &patch)]).await;
    assert_eq!(reply["status"], true, "{reply}");
    assert_eq!(reply["restart_required"], true);
    let saved = Config::load_toml(&path).unwrap();
    let after = api.get_json("mode=get_config&section=misc").await;
    let disk = serde_json::to_value(&saved).unwrap();
    for k in flags {
        assert_ne!(
            before["config"]["misc"][k], after["config"]["misc"][k],
            "{k}"
        );
        assert_eq!(after["config"]["misc"][k], disk[k], "{k}");
    }
    assert!(!saved.verify_xff_header);
    assert!(!saved.x_frame_options);
    assert_eq!(saved.frame_ancestors, ["https://ui.example"]);
    assert_eq!(
        saved.publish_conflict,
        nzbrush_core::config::PublishConflict::Skip
    );
    assert_eq!(saved.ssdp_broadcast_interval, 38);
    assert_eq!(saved.local_ranges, ["127.0.0.1", "10.2.0.0/16"]);
    assert_eq!(saved.rss_odd_titles, ["example.org"]);
    assert_eq!(saved.ext_rename_ignore, ["xml", "nfo"]);
    assert_eq!(saved.req_completion_rate, 100.2);
    assert_eq!(saved.quota_day, "7 19:30");
    assert_eq!(saved.permissions, "0775");
    let bytes = std::fs::read(&path).unwrap();
    for (k, v) in [
        ("ssdp_broadcast_interval", "601"),
        ("frame_ancestors", "https://ui.example/x"),
        ("quota_timezone", "Wrong/Zone"),
        ("nice", "20"),
        ("ionice", "8"),
        ("selftest_path", "/test.bin?key=bad"),
        ("publish_conflict", "bogus"),
        ("selftest_host", "untrusted.invalid/?q=test"),
        ("local_ranges", "10.0.0.0/99"),
        ("host_whitelist", "example.com:555"),
        ("quota_day", "8 12:30"),
        ("outgoing_nntp_ip", "invalid"),
        ("permissions", "4755"),
        ("auto_sort", "bogus"),
        ("nomedia_marker", "../marker"),
        ("unwanted_extensions", "re:("),
        ("wait_ext_drive", "61"),
        ("req_completion_rate", "NaN"),
        ("max_foldername_length", "0"),
        ("rss_odd_titles", "host/path?token=secret"),
        ("direct_unpack_threads", "5"),
        ("par2_file_threads", "65"),
    ] {
        let patch = json!([["quota_day", "1"], [k, v]]).to_string();
        assert_eq!(
            api.post_form_resp(query, &[("value", &patch)])
                .await
                .status(),
            400,
            "{k}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "{k}");
    }
}

#[tokio::test]
async fn disable_web_login_persists_both_fields_or_keeps_both() {
    for fail in [false, true] {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("settings.toml");
        if fail {
            std::fs::create_dir(&path).unwrap();
        }
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.api_key = "test-api-key".into();
        cfg.web_username = "operator".into();
        cfg.web_password = "test-password".into();
        let engine = NzbEngine::with_config_path(cfg, path.clone()).unwrap();
        let api = TestApiHarness::from_state(tmp, ApiState::new(engine)).await;
        let response = api
            .post_form_resp(
                "mode=set_config&section=misc&keyword=disable_web_login",
                &[("value", "1")],
            )
            .await;
        let live = api.engine.config_snapshot();
        if fail {
            assert_eq!(response.status(), 500);
            assert_eq!(live.web_username, "operator");
            assert_eq!(live.web_password, "test-password");
        } else {
            assert_eq!(response.status(), 200);
            assert!(live.web_username.is_empty() && live.web_password.is_empty());
            let saved = Config::load_toml(&path).unwrap();
            assert!(saved.web_username.is_empty() && saved.web_password.is_empty());
        }
    }
}

#[tokio::test]
async fn misc_batch_special_save_and_reset_keep_live_config_on_disk_error() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("directory-not-toml");
    std::fs::create_dir(&path).unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    cfg.direct_write = false;
    cfg.par2_threads = 7;
    let engine = NzbEngine::with_config_path(cfg, path).unwrap();
    let api = TestApiHarness::from_state(tmp, ApiState::new(engine)).await;
    for (query, value) in [
        (
            "mode=set_config&section=misc&keyword=batch",
            r#"[["direct_write","1"],["par2_threads","9"]]"#,
        ),
        ("mode=set_config&section=misc&keyword=par2_threads", "9"),
        ("mode=reset_special&key=par2_threads", ""),
    ] {
        let response = api.post_form_resp(query, &[("value", value)]).await;
        assert_eq!(response.status(), 500, "{query}");
        let live = api.engine.config_snapshot();
        assert!(!live.direct_write);
        assert_eq!(live.par2_threads, 7);
    }
}

#[tokio::test]
async fn history_retention_rejects_invalid_policies() {
    let api = TestApiHarness::new(false).await;
    let body = api
        .post_json("mode=set_config&section=misc&keyword=history_retention&value=KEEP:001")
        .await;
    assert_eq!(body["config"]["misc"]["history_retention"], "keep:1");
    assert_eq!(api.engine.config_snapshot().history_retention, "keep:1");
    for value in [
        "keep:100",
        "days:30",
        "archive",
        "all",
        "days:0",
        "keep:0",
        "days:-1",
        "keep:4294967296",
        "other",
    ] {
        let response = api
            .authed_post("mode=set_config")
            .query(&[
                ("section", "misc"),
                ("keyword", "history_retention"),
                ("value", value),
            ])
            .send()
            .await
            .unwrap();
        if matches!(value, "keep:100" | "days:30" | "archive" | "all") {
            assert_eq!(response.status(), 200);
            assert_eq!(api.engine.config_snapshot().history_retention, value);
        } else {
            assert_eq!(response.status(), 400);
            assert_eq!(api.engine.config_snapshot().history_retention, "all");
        }
    }
}

#[tokio::test]
async fn special_timing_matches_live_capacity_and_reset() {
    let api = TestApiHarness::new(false).await;
    for (key, value, effect) in [
        ("max_open_file_handles", 1024, "hot"),
        ("max_open_file_handles", 4, "restart"),
        ("max_inflight_articles", 32, "next_use"),
        ("articles_per_request", 5, "next_use"),
        ("max_art_tries", 7, "next_use"),
        ("watch_dir_scan_secs", 10, "next_cycle"),
    ] {
        let body = api
            .post_json(&format!(
                "mode=set_config&section=misc&keyword={key}&value={value}"
            ))
            .await;
        assert_eq!(body["effect"], effect, "{key}: {body}");
        assert_eq!(body["restart_required"], effect == "restart");
    }
    let meta = api.get_json("mode=special_meta").await;
    let item = meta["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["key"] == "max_open_file_handles")
        .unwrap();
    assert_eq!(item["effect"], "restart");
    let reset = api
        .post_json("mode=reset_special&key=max_open_file_handles")
        .await;
    assert_eq!(reset["restart_required"], true);
}

#[tokio::test]
async fn batch_line_speed_survives_restart_without_temporary_percentage() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("settings.toml");
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    cfg.bandwidth_max_bps = 1024;
    let engine = NzbEngine::with_config_path(cfg, path.clone()).unwrap();
    engine.set_speed_limit_spec(512, Some(50));
    let api = TestApiHarness::from_state(tmp, ApiState::new(engine)).await;
    let reply = api
        .post_form_json(
            "mode=set_config&section=misc&keyword=batch",
            &[("value", r#"[["bandwidth_max","4M"]]"#)],
        )
        .await;
    assert_eq!(reply["status"], true);
    assert_eq!(api.engine.diagnostics().bandwidth_limit_bps, 2 << 20);
    let saved = Config::load_toml(&path).unwrap();
    assert_eq!(saved.bandwidth_max_bps, 4 << 20);
    assert_eq!(saved.speedlimit_percent, None);
    let restarted = NzbEngine::new(saved).unwrap();
    assert_eq!(restarted.diagnostics().bandwidth_limit_bps, 4 << 20);
}

#[tokio::test]
async fn listener_restart_only_when_settings_change() {
    let api = TestApiHarness::new(false).await;
    let cfg = api.engine.config_snapshot();
    let form = json!([
        ["host", cfg.host],
        ["port", cfg.port.to_string()],
        ["url_base", cfg.url_base],
        ["language", "ja"]
    ])
    .to_string();
    let reply = api
        .post_form_json(
            "mode=set_config&section=misc&keyword=batch",
            &[("value", &form)],
        )
        .await;
    assert_eq!(reply["status"], true);
    assert_ne!(reply["restart_required"], true);
    let reply = api
        .post_form_json(
            "mode=set_config&section=misc&keyword=url_base",
            &[("value", "/new-base")],
        )
        .await;
    assert_eq!(reply["restart_required"], true);
}

#[tokio::test]
async fn pending_restart_tracks_listener_and_open_handle_changes_and_clears_on_revert() {
    let api = TestApiHarness::new(false).await;
    let initial = api.engine.config_snapshot();
    let initial_host = initial.host.clone();
    let initial_port = initial.port;
    let initial_handles = initial.max_open_file_handles.max(4);

    // 1. Fresh engine has no pending restart in get_config, status, or fullstatus.
    let cfg_body = api.get_json("mode=get_config").await;
    assert_eq!(cfg_body["pending_restart"], false);
    assert_eq!(cfg_body["pending_restart_fields"], json!([]));
    assert_eq!(cfg_body["config"]["misc"]["pending_restart"], false);
    assert_eq!(
        cfg_body["config"]["misc"]["pending_restart_fields"],
        json!([])
    );

    for mode in ["mode=status", "mode=fullstatus"] {
        let st_body = api.get_json(mode).await;
        assert_eq!(st_body["status"]["pending_restart"], false, "{mode}");
        assert_eq!(
            st_body["status"]["pending_restart_fields"],
            json!([]),
            "{mode}"
        );
    }

    // 2. Increasing max_open_file_handles takes effect live without requiring a restart.
    let raised_handles = initial_handles + 16;
    let res = api
        .post_json(&format!(
            "mode=set_config&section=misc&keyword=max_open_file_handles&value={raised_handles}"
        ))
        .await;
    assert_eq!(res["status"], true);
    assert_eq!(api.engine.live_open_handles_capacity(), raised_handles);
    let cfg_body = api.get_json("mode=get_config").await;
    assert_eq!(cfg_body["config"]["misc"]["pending_restart"], false);
    assert_eq!(
        cfg_body["config"]["misc"]["pending_restart_fields"],
        json!([])
    );

    // 3. Changing host, port, url_base, and decreasing max_open_file_handles populates all 4 fields
    // in deterministic order across get_config and status/fullstatus.
    let alt_host = if initial_host == "0.0.0.0" {
        "127.0.0.1"
    } else {
        "0.0.0.0"
    };
    let alt_port = if initial_port == 18080 { 18081 } else { 18080 };
    let form = json!([
        ["host", alt_host],
        ["port", alt_port.to_string()],
        ["url_base", "/nzbrush/"],
        ["max_open_file_handles", (raised_handles - 8).to_string()],
    ])
    .to_string();
    let batch = api
        .post_form_json(
            "mode=set_config&section=misc&keyword=batch",
            &[("value", &form)],
        )
        .await;
    assert_eq!(batch["status"], true);
    assert_eq!(batch["restart_required"], true);

    let expected_all = json!(["host", "port", "url_base", "max_open_file_handles"]);
    let cfg_body = api.get_json("mode=get_config").await;
    assert_eq!(cfg_body["pending_restart"], true);
    assert_eq!(cfg_body["pending_restart_fields"], expected_all);
    assert_eq!(cfg_body["config"]["misc"]["pending_restart"], true);
    assert_eq!(
        cfg_body["config"]["misc"]["pending_restart_fields"],
        expected_all
    );

    for mode in ["mode=status", "mode=fullstatus"] {
        let st_body = api.get_json(mode).await;
        assert_eq!(st_body["status"]["pending_restart"], true, "{mode}");
        assert_eq!(
            st_body["status"]["pending_restart_fields"], expected_all,
            "{mode}"
        );
    }

    // 4. Reverting port and url_base ("/" normalizes equal to startup "") clears those two fields.
    let revert_partial =
        json!([["port", initial_port.to_string()], ["url_base", "/"],]).to_string();
    let res = api
        .post_form_json(
            "mode=set_config&section=misc&keyword=batch",
            &[("value", &revert_partial)],
        )
        .await;
    assert_eq!(res["status"], true);

    let cfg_body = api.get_json("mode=get_config").await;
    assert_eq!(cfg_body["config"]["misc"]["pending_restart"], true);
    assert_eq!(
        cfg_body["config"]["misc"]["pending_restart_fields"],
        json!(["host", "max_open_file_handles"])
    );

    // 5. Reverting host and raising max_open_file_handles back to live capacity clears pending_restart.
    let revert_rest = json!([
        ["host", initial_host],
        ["max_open_file_handles", raised_handles.to_string()],
    ])
    .to_string();
    let res = api
        .post_form_json(
            "mode=set_config&section=misc&keyword=batch",
            &[("value", &revert_rest)],
        )
        .await;
    assert_eq!(res["status"], true);

    let cfg_body = api.get_json("mode=get_config").await;
    assert_eq!(cfg_body["pending_restart"], false);
    assert_eq!(cfg_body["pending_restart_fields"], json!([]));
    assert_eq!(cfg_body["config"]["misc"]["pending_restart"], false);
    assert_eq!(
        cfg_body["config"]["misc"]["pending_restart_fields"],
        json!([])
    );

    let st_body = api.get_json("mode=status").await;
    assert_eq!(st_body["status"]["pending_restart"], false);
    assert_eq!(st_body["status"]["pending_restart_fields"], json!([]));
    assert_eq!(cfg_body["restart_requested"], false);
}

#[tokio::test]
async fn cli_listener_overrides_exclude_pinned_fields_from_pending_restart_and_expose_metadata() {
    let api = TestApiHarness::new(false).await;
    let initial = api.engine.config_snapshot();
    let alt_host = if initial.host == "0.0.0.0" {
        "127.0.0.1"
    } else {
        "0.0.0.0"
    };
    let alt_port = if initial.port == 18082 { 18083 } else { 18082 };

    // 1. Default engine has no CLI overrides.
    let cfg_body = api.get_json("mode=get_config").await;
    assert_eq!(
        cfg_body["config"]["misc"]["cli_overridden_fields"],
        json!([])
    );

    // 2. Pin host only (as in Docker default `--host 0.0.0.0` without `--port`).
    api.engine.set_listener_overrides(true, false);
    let cfg_body = api.get_json("mode=get_config&section=misc").await;
    assert_eq!(
        cfg_body["config"]["misc"]["cli_overridden_fields"],
        json!(["host"])
    );

    // Changing only the CLI-pinned host must NOT claim pending_restart.
    let host_change = api
        .post_json(&format!(
            "mode=set_config&section=misc&keyword=host&value={alt_host}"
        ))
        .await;
    assert_eq!(host_change["status"], true);
    assert_ne!(host_change["restart_required"], json!(true));
    assert_eq!(api.engine.pending_restart_fields(), Vec::<&str>::new());

    let cfg_body = api.get_json("mode=get_config").await;
    assert_eq!(cfg_body["pending_restart"], false);
    assert_eq!(cfg_body["pending_restart_fields"], json!([]));
    assert_eq!(
        cfg_body["config"]["misc"]["cli_overridden_fields"],
        json!(["host"])
    );

    // Changing non-pinned port + url_base still reports pending_restart for those fields only.
    let batch_form = json!([["port", alt_port.to_string()], ["url_base", "/nzb"],]).to_string();
    let batch = api
        .post_form_json(
            "mode=set_config&section=misc&keyword=batch",
            &[("value", &batch_form)],
        )
        .await;
    assert_eq!(batch["status"], true);
    assert_eq!(batch["restart_required"], true);
    assert_eq!(
        api.engine.pending_restart_fields(),
        vec!["port", "url_base"]
    );

    // 3. Pinning both host and port excludes both from pending_restart_fields.
    api.engine.set_listener_overrides(true, true);
    assert_eq!(api.engine.pending_restart_fields(), vec!["url_base"]);
    let cfg_body = api.get_json("mode=get_config").await;
    assert_eq!(cfg_body["pending_restart"], true);
    assert_eq!(cfg_body["pending_restart_fields"], json!(["url_base"]));
    assert_eq!(
        cfg_body["config"]["misc"]["cli_overridden_fields"],
        json!(["host", "port"])
    );

    // 4. Clearing overrides restores tracking for all modified listener fields.
    api.engine.set_listener_overrides(false, false);
    assert_eq!(
        api.engine.pending_restart_fields(),
        vec!["host", "port", "url_base"]
    );
}

#[tokio::test]
async fn live_pressure_and_provider_targets_are_fullstatus_only() {
    let api = TestApiHarness::new(false).await;
    let base = api.get_json("mode=status").await;
    assert!(base["status"].get("download_pressure").is_none());
    assert!(base["status"]["servers"][0].get("pipeline").is_none());
    let full = api.get_json("mode=fullstatus").await;
    assert_eq!(full["status"]["download_pressure"], json!([]));
    assert!(base["status"]["servers"][0]
        .get("adaptive_decisions")
        .is_none());
    assert_eq!(
        full["status"]["servers"][0]["adaptive_decisions"],
        json!([])
    );
    let pipeline = &full["status"]["servers"][0]["pipeline"];
    assert!(pipeline["target_depth"].as_u64().unwrap() >= 1);
    assert_eq!(pipeline["backoff_secs"], 0);
    assert_eq!(pipeline["auth_locked"], false);
}

#[tokio::test]
async fn sorting_hunch_preview_agrees_with_saved_rule() {
    let api = TestApiHarness::new(false).await;
    let rule = [
        ("name", "Hunch"),
        ("sort_type", "tv"),
        ("template", "%G.I<title>/S%0sE%0e.%GI<video_codec>.%ext"),
        ("min_size_bytes", "0"),
    ];
    let sample = [("sample", "River.City.Season.2.Episode.3.Pilot.1080p.x264")];
    let draft = [rule.as_slice(), sample.as_slice()].concat();
    let preview = api.post_form_json("mode=preview_sorting", &draft).await;
    assert_eq!(preview["parsed"]["episode"], 3);
    assert_eq!(
        preview["preview_path"].as_str().unwrap().replace('\\', "/"),
        "River.City/S02E03.H.264.mkv"
    );
    api.post_form_json("mode=set_sorting", &rule).await;
    let saved = api.post_form_json("mode=preview_sorting", &sample).await;
    assert_eq!(preview["preview_path"], saved["preview_path"]);
}

#[tokio::test]
async fn sorting_preview_and_save_agree_on_rename_threshold() {
    let api = TestApiHarness::new(false).await;
    let mut rule = vec![
        ("name", "TV"),
        ("sort_type", "tv"),
        ("template", "%sn/S%0sE%0e.%ext"),
        ("min_size_bytes", "100"),
    ];
    let sample = [("sample", "Example.S01E02"), ("size_bytes", "99")];
    let mut draft = rule.clone();
    draft.extend(sample);
    let preview = api.post_form_json("mode=preview_sorting", &draft).await;
    assert_eq!(
        preview["preview_path"].as_str().unwrap().replace('\\', "/"),
        "Example/Example.S01E02.mkv"
    );
    assert!(api.engine.config_snapshot().sorting.is_empty());
    let saved = api.post_form_json("mode=set_sorting", &rule).await;
    assert_eq!(saved["rule"]["min_size_bytes"], 100);
    let actual = api.post_form_json("mode=preview_sorting", &sample).await;
    assert_eq!(preview["preview_path"], actual["preview_path"]);
    let at_limit = api
        .post_form_json("mode=preview_sorting", &[sample[0], ("size_bytes", "100")])
        .await;
    assert_eq!(
        at_limit["preview_path"]
            .as_str()
            .unwrap()
            .replace('\\', "/"),
        "Example/S01E02.mkv"
    );
    rule[3] = ("min_size_bytes", "-1");
    let invalid = api.post_form_resp("mode=set_sorting", &rule).await;
    assert_eq!(invalid.status(), 400);
    assert_eq!(api.engine.config_snapshot().sorting[0].min_size_bytes, 100);
}

#[tokio::test]
async fn special_performance_settings_and_provider_overrides() {
    let api = TestApiHarness::new(false).await;
    let keys = [
        ("storage_io_profile", "hdd"),
        ("adaptive_pipeline", "0"),
        ("adaptive_connections", "0"),
        ("max_concurrent_downloads", "3"),
        ("max_pipeline_depth", "21"),
        ("tail_hedging", "0"),
        ("tail_hedge_delay_ms", "500"),
        ("download_timeline", "0"),
    ];
    for (k, v) in keys {
        let body = api
            .post_json(&format!(
                "mode=set_config&section=misc&keyword={k}&value={v}"
            ))
            .await;
        assert_eq!(body["status"], true, "{k}: {body}");
    }
    let meta = api.get_json("mode=special_meta").await;
    for (k, v) in [
        ("storage_io_profile", json!("HDD")),
        ("max_concurrent_downloads", json!(3)),
        ("max_concurrent_unpack", json!(1)),
        ("max_pipeline_depth", json!(2)),
    ] {
        let item = meta["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["key"] == k)
            .unwrap();
        assert_eq!(item["effective"], v);
    }
    let resp = api
        .post_json("mode=set_config&section=misc&keyword=max_concurrent_unpack&value=4")
        .await;
    assert_eq!(resp["status"], true);
    for (key, value) in [
        ("storage_io_profile", "bad"),
        ("tail_hedge_delay_ms", "499"),
        ("max_pipeline_depth", "65"),
        ("max_concurrent_downloads", "0"),
        ("max_concurrent_downloads", "5"),
        ("max_concurrent_unpack", "5"),
        ("tail_hedging", "maybe"),
    ] {
        let resp = api
            .authed_post("mode=set_config")
            .query(&[("section", "misc"), ("keyword", key), ("value", value)])
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400, "{key}");
    }
    let server = "mode=set_server&name=tuning&host=example.invalid";
    let resp = api
        .post_json(&format!(
            "{server}&adaptive_pipeline=1&adaptive_connections=1&max_pipeline_depth=7"
        ))
        .await;
    assert_eq!(resp["server"]["adaptive_pipeline"], true);
    let resolved = || {
        let cfg = api.engine.config_snapshot();
        cfg.runtime_server(
            cfg.servers
                .iter()
                .find(|s| s.name == "tuning")
                .unwrap()
                .clone(),
        )
    };
    assert!(resolved().adaptive_pipeline);
    assert_eq!(resolved().adaptive_connections, Some(true));
    assert_eq!(resolved().max_pipeline_depth, 7);
    let resp = api
        .post_json(&format!(
            "{server}&adaptive_pipeline=Inherit&adaptive_connections=%20INHERIT%20&max_pipeline_depth=0"
        ))
        .await;
    assert_eq!(resp["status"], true);
    assert!(resp["server"]["adaptive_connections"].is_null());
    assert!(resp["server"]["adaptive_pipeline"].is_null());
    assert!(!resolved().adaptive_pipeline);
    assert_eq!(resolved().adaptive_connections, Some(false));
    assert_eq!(resolved().max_pipeline_depth, 21);
    for k in keys.iter().map(|p| p.0).chain(["max_concurrent_unpack"]) {
        let body = api.post_json(&format!("mode=reset_special&key={k}")).await;
        assert_eq!(body["status"], true, "{k}");
    }
    assert!(resolved().adaptive_pipeline);
    assert_eq!(resolved().adaptive_connections, Some(true));
    assert_eq!(api.engine.config_snapshot().download_job_limit(), 1);
    assert_eq!(resolved().max_pipeline_depth, 0);
}

#[tokio::test]
async fn special_depth_tracks_fixed_base_and_adaptive_ceiling() {
    let api = TestApiHarness::new(false).await;
    for (key, value, expected, fixed) in [
        ("articles_per_request", 2, 12, false),
        ("adaptive_pipeline", 0, 2, true),
        ("max_pipeline_depth", 1, 1, true),
        ("max_pipeline_depth", 0, 2, true),
        ("adaptive_pipeline", 1, 12, false),
        ("articles_per_request", 16, 16, false),
    ] {
        let result = api
            .post_json(&format!(
                "mode=set_config&section=misc&keyword={key}&value={value}"
            ))
            .await;
        assert_eq!(result["status"], true);
        let meta = api.get_json("mode=special_meta").await;
        let item = meta["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["key"] == "max_pipeline_depth")
            .unwrap();
        assert_eq!(item["effective"], expected);
        assert_eq!(item["fixed_depth"], fixed);
    }
}

#[tokio::test]
async fn history_archive_default_can_be_overridden_explicitly() {
    let api = TestApiHarness::new(false).await;
    api.engine
        .upsert_history_record(&test_history_record("arch1", "one", "Completed", 21))
        .unwrap();
    api.engine.update_config(|c| c.disable_archive = false);
    let route = "mode=history&name=delete&value=arch1";
    assert_eq!(api.post_json(route).await["archived"], 1);
    assert!(
        api.engine
            .get_history_item("arch1")
            .unwrap()
            .unwrap()
            .archived
    );
    assert_eq!(
        api.post_json(&format!("{route}&permanent=1")).await["status"],
        true
    );
    for (id, archived) in [("old", true), ("old2", true), ("live", false)] {
        let mut row = test_history_record(id, id, "Completed", 22);
        row.archived = archived;
        api.engine.upsert_history_record(&row).unwrap();
    }
    let delete = "mode=history&name=delete";
    assert_eq!(
        api.post_json(&format!("{delete}&value=old&permanent=0"))
            .await["archived"],
        1
    );
    assert_eq!(
        api.post_json(&format!("{delete}&value=old")).await["removed"],
        1
    );
    assert!(api.engine.get_history_item("old").unwrap().is_none());
    assert_eq!(
        api.post_json(&format!(
            "{delete}&value=completed&archive=1&archived_only=1"
        ))
        .await["status"],
        true
    );
    assert!(api.engine.get_history_item("old2").unwrap().is_none());
    assert!(
        !api.engine
            .get_history_item("live")
            .unwrap()
            .unwrap()
            .archived
    );
    assert!(api.engine.get_history_item("arch1").unwrap().is_none());
}

#[tokio::test]
async fn private_ca_can_be_saved_and_cleared_without_accepting_keys() {
    let api = TestApiHarness::new(false).await;
    let network = api.engine.config_snapshot().nntp_network();
    let route = "mode=set_config&section=misc&keyword=https_ca_pem";
    let key = rcgen::KeyPair::generate().unwrap();
    let mut p = rcgen::CertificateParams::default();
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let pem = p.self_signed(&key).unwrap().pem();
    assert_eq!(
        api.post_form_json(route, &[("value", &pem)]).await["status"],
        true
    );
    let bad = api
        .post_form_resp(route, &[("value", &key.serialize_pem())])
        .await;
    assert_eq!(bad.status(), 400);
    assert!(!bad.text().await.unwrap().contains("PRIVATE KEY"));
    assert_eq!(api.engine.config_snapshot().proxy.https_ca_pem, pem.trim());
    assert_eq!(api.engine.config_snapshot().nntp_network(), network);
    assert_eq!(
        api.post_form_json(route, &[("value", "")]).await["status"],
        true
    );
    assert!(api.engine.config_snapshot().proxy.https_ca_pem.is_empty());
}

#[tokio::test]
async fn named_nntp_proxy_binding_and_redaction() {
    let api = TestApiHarness::new(false).await;
    for (name, url) in [
        ("primary", "socks5h://user:proxyPassword@localhost:1080"),
        ("secondary", "http://localhost:8080"),
    ] {
        let body = api
            .post_form_json(
                "mode=set_proxy",
                &[("proxy_name", name), ("proxy_url", url)],
            )
            .await;
        assert_eq!(body["status"], true);
        assert!(!body.to_string().contains("proxyPassword"));
    }
    let save = "mode=set_server&name=bound&host=news.invalid&proxy_name=";
    let body = api.post_json(&format!("{save}primary")).await;
    assert_eq!(body["server"]["proxy_name"], "primary");
    let snapshot = api.engine.config_snapshot();
    assert!(!format!("{:?}", snapshot.proxy).contains("proxyPassword"));
    assert!(!serde_json::to_string(&snapshot.redacted_for_backup())
        .unwrap()
        .contains("proxyPassword"));
    let cfg = api.get_json("mode=get_config&section=proxy").await;
    assert!(!cfg.to_string().contains("proxyPassword"));
    assert_eq!(
        cfg["config"]["proxy"]["named_proxies"],
        json!(["primary", "secondary"])
    );
    let route = api.engine.explain_proxy_routes(
        "https://example.test",
        "news.invalid",
        snapshot
            .servers
            .iter()
            .find(|s| s.name == "bound")
            .unwrap()
            .port,
    );
    assert_eq!(route["routes"]["nntp"]["mode"], "socks5");
    assert!(!route.to_string().contains("proxyPassword"));
    let delete = "mode=set_proxy&proxy_name=primary&delete_named=1";
    assert_eq!(api.authed_post(delete).send().await.unwrap().status(), 409);
    assert_eq!(
        api.authed_post(&format!("{save}unknown"))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    let body = api.post_json(&format!("{save}direct")).await;
    assert_eq!(body["server"]["use_proxy"], false);
    let roundtrip = api.post_json(&format!("{save}&use_proxy=0")).await;
    assert_eq!(roundtrip["server"]["use_proxy"], false);
    assert_eq!(roundtrip["server"]["proxy_name"], "");
    assert_eq!(api.post_json(delete).await["status"], true);
    let body = api.post_json(&format!("{save}global")).await;
    assert_eq!(body["server"]["use_proxy"], true);
    assert_eq!(body["server"]["proxy_name"], "");
}

#[tokio::test]
async fn special_postproc_controls_roundtrip_and_reset() {
    let api = TestApiHarness::new(false).await;
    let keys = [
        ("par2_time_limit_secs", "60"),
        ("sequential_postproc", "1"),
        ("pause_on_repair", "1"),
        ("pause_on_unpack", "1"),
        ("pause_on_script", "1"),
        ("postproc_success_scripts", "one,two"),
        ("postproc_failure_scripts", "failed"),
    ];
    for (k, v) in keys {
        let body = api
            .post_json(&format!(
                "mode=set_config&section=misc&keyword={k}&value={v}"
            ))
            .await;
        assert_eq!(body["status"], true, "{k}: {body}");
    }
    let c = api.engine.config_snapshot();
    use nzbrush_core::config::PostprocStrategy;
    assert_eq!(c.effective_postproc_strategy(), PostprocStrategy::Serial);
    assert!(c.sequential_postproc && c.pause_on_repair && c.pause_on_unpack && c.pause_on_script);
    assert_eq!(c.par2_time_limit_secs, 60);
    assert_eq!(c.postproc_success_scripts, ["one", "two"]);
    assert_eq!(c.postproc_failure_scripts, ["failed"]);
    for (k, _) in keys {
        let body = api.post_json(&format!("mode=reset_special&key={k}")).await;
        assert_eq!(body["status"], true, "{k}: {body}");
    }
    let c = api.engine.config_snapshot();
    assert!(
        !c.sequential_postproc && !c.pause_on_repair && !c.pause_on_unpack && !c.pause_on_script
    );
    assert_eq!(c.effective_postproc_strategy(), PostprocStrategy::Balanced);
    let set = "mode=set_config&section=misc&keyword=postproc_strategy&value=";
    assert_eq!(
        api.post_json(&format!("{set}parallel")).await["status"],
        true
    );
    assert_eq!(
        api.engine.config_snapshot().effective_postproc_strategy(),
        PostprocStrategy::Parallel
    );
    assert_eq!(
        api.authed_post(&format!("{set}unknown"))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(
        api.post_json("mode=reset_special&key=postproc_strategy")
            .await["status"],
        true
    );
    assert_eq!(
        api.engine.config_snapshot().effective_postproc_strategy(),
        PostprocStrategy::Balanced
    );
    assert_eq!(c.par2_time_limit_secs, 0);
    assert!(c.postproc_success_scripts.is_empty() && c.postproc_failure_scripts.is_empty());
}

#[tokio::test]
async fn hard_linking_preview_controls_round_trip_and_reset() {
    let api = TestApiHarness::new(false).await;
    let meta = api.get_json("mode=special_meta").await;
    let entries = meta["items"].as_array().unwrap();
    for (key, default, input, expected) in [
        (
            "hard_linking",
            serde_json::json!(false),
            "1",
            serde_json::json!(true),
        ),
        (
            "hard_linking_ignore_ext",
            serde_json::json!(".zip,.7z,.rar,*.7z.###,*.r##"),
            "*.rar, *.a##",
            serde_json::json!(["*.rar", "*.a##"]),
        ),
    ] {
        assert_eq!(
            entries.iter().find(|e| e["key"] == key).unwrap()["default"],
            default
        );
        let update = api
            .post_form_json(
                "mode=set_config&section=misc",
                &[("keyword", key), ("value", input)],
            )
            .await;
        assert_eq!(update["config"]["misc"][key], expected, "{update}");
        let reset = api
            .post_json(&format!("mode=reset_special&key={key}"))
            .await;
        assert_eq!(reset["status"], true);
    }
}

fn schema_fields(schema: &Value) -> Vec<Value> {
    schema["sections"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|s| s["groups"].as_array().unwrap().clone())
        .flat_map(|g| g["fields"].as_array().unwrap().clone())
        .collect()
}

#[tokio::test]
async fn settings_schema_covers_every_setting_and_saves_what_it_shows() {
    use crate::handlers::config::{declared_keys, SCHEMA_EXCLUDED};
    use std::collections::HashSet;
    // Saving log_dir reapplies the global logging setup.
    let _logging = lock_global_logging_test().await;
    let api = TestApiHarness::new(false).await;
    let schema = api.get_json("mode=settings_schema").await;
    assert_eq!(schema["status"], true);
    let fields = schema_fields(&schema);
    let shown: Vec<&str> = fields.iter().map(|f| f["key"].as_str().unwrap()).collect();
    let unique: HashSet<&str> = shown.iter().copied().collect();
    assert_eq!(unique.len(), shown.len(), "a key appears twice: {shown:?}");

    let excluded: HashSet<&str> = SCHEMA_EXCLUDED.iter().map(|(key, _)| *key).collect();
    let declared: HashSet<&str> = declared_keys().into_iter().collect();
    let special: HashSet<&str> = crate::web_api::special_keys().collect();
    let misc = api.get_json("mode=get_config&section=misc").await;
    let known: HashSet<String> = misc["config"]["misc"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .chain(special.iter().map(|k| k.to_string()))
        .collect();
    for key in &known {
        let key = key.as_str();
        assert!(
            declared.contains(key) || special.contains(key) || excluded.contains(key),
            "{key} is neither in the settings schema nor excluded from it"
        );
    }
    for key in &excluded {
        assert!(
            known.contains(*key),
            "{key} is excluded but no longer exists"
        );
        assert!(!unique.contains(key), "{key} is both shown and excluded");
    }
    for key in special.difference(&excluded) {
        assert!(unique.contains(key), "Special setting {key} is not shown");
    }

    for f in &fields {
        let kind = f["kind"].as_str().unwrap();
        assert!(!f["label"].as_str().unwrap().is_empty(), "{f}");
        assert!(f["effect"].is_string(), "{f}");
        if kind == "bool" {
            assert!(f["value"].is_boolean(), "{f}");
        } else {
            assert!(f["value"].is_string(), "{f}");
        }
        if matches!(kind, "choice" | "script") {
            let value = &f["value"];
            assert!(
                f["options"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|o| &o["value"] == value),
                "the current value is not an option: {f}"
            );
        }
    }

    // Saving every value exactly as shown must succeed and change nothing.
    let before = api.engine.config_snapshot();
    let pairs: Vec<Value> = fields
        .iter()
        .map(|f| {
            let value = match &f["value"] {
                Value::Bool(b) => if *b { "1" } else { "0" }.to_string(),
                other => other.as_str().unwrap().to_string(),
            };
            json!([f["key"], value])
        })
        .collect();
    for chunk in pairs.chunks(100) {
        let batch = serde_json::to_string(chunk).unwrap();
        let reply = api
            .post_form_json(
                "mode=set_config&section=misc&keyword=batch",
                &[("value", batch.as_str())],
            )
            .await;
        assert_eq!(reply["status"], true, "{reply}");
    }
    let after = api.get_json("mode=settings_schema").await;
    assert_eq!(schema_fields(&after), fields);
    assert_eq!(
        serde_json::to_value(api.engine.config_snapshot()).unwrap(),
        serde_json::to_value(&before).unwrap()
    );
}

#[tokio::test]
async fn settings_schema_hides_local_only_settings_from_remote_callers() {
    use crate::handlers::config::handle_settings_schema;
    let api = TestApiHarness::new(false).await;
    let cfg = api.engine.config_snapshot();
    let keys = |local| {
        let (_, body) = handle_settings_schema(&api.engine, &cfg, local);
        schema_fields(&body)
            .iter()
            .map(|f| f["key"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let local = keys(true);
    let remote = keys(false);
    for key in ["backup_dir", "https_ca_pem"] {
        assert!(local.iter().any(|k| k == key), "{key}");
        assert!(!remote.iter().any(|k| k == key), "{key}");
    }
}

async fn save_list_item(api: &TestApiHarness, mode: &str, form: &[(&str, &str)]) -> Value {
    let resp = api.post_form_resp(&format!("mode={mode}"), form).await;
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], true, "{mode} {form:?}: {body}");
    body
}

/// A list field's value as an editor sends it.
fn list_text(value: &Value) -> String {
    match value {
        Value::Bool(b) => if *b { "1" } else { "0" }.to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// The request an editor sends to save `item` unchanged.
fn list_item_params(list: &Value, item: &Value) -> Vec<(String, String)> {
    let values = &item["values"];
    let fields = list["fields"].as_array().unwrap();
    let mut out = Vec::new();
    if let Some(key) = list["key"].as_str().filter(|k| !k.is_empty()) {
        if !fields.iter().any(|f| f["key"] == key) {
            out.push((key.to_string(), item["key"].as_str().unwrap().to_string()));
        }
    }
    for f in fields {
        let key = f["key"].as_str().unwrap();
        if let Some(when) = f.get("when") {
            let current = list_text(&values[when["key"].as_str().unwrap()]);
            if !when["values"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str() == Some(current.as_str()))
            {
                continue;
            }
        }
        let param = f["param"].as_str().unwrap_or(key);
        out.push((param.to_string(), list_text(&values[key])));
    }
    if let Some(send) = item["send"].as_object() {
        for (k, v) in send {
            out.push((k.clone(), list_text(v)));
        }
    }
    out
}

#[tokio::test]
async fn settings_schema_lists_show_every_item_and_save_it_unchanged() {
    use std::collections::HashSet;
    let api = TestApiHarness::new(false).await;
    for (mode, form) in [
        (
            "set_server",
            vec![
                ("name", "srv-test"),
                ("displayname", "Backup news"),
                ("host", "news.example.com"),
                ("port", "563"),
                ("ssl", "1"),
                ("ssl_verify", "2"),
                ("username", "reader"),
                ("password", "server-pass-7731"),
                ("connections", "8"),
                ("priority", "1"),
                ("retention_days", "3000"),
                ("quota_bytes", "500G"),
                ("expire_date", "2027-12-31"),
                ("articles_per_request", "4"),
                ("adaptive_pipeline", "0"),
                ("adaptive_connections", "1"),
                ("max_pipeline_depth", "8"),
                ("proxy_name", "direct"),
                ("notes", "first line\nsecond line"),
                ("server_group", "2"),
                ("send_group", "1"),
                ("optional", "1"),
                ("timeout", "30"),
                ("ip_version", "v4_only"),
            ],
        ),
        (
            "set_category",
            vec![
                ("name", "tv"),
                ("dir", "tv"),
                ("order", "3"),
                ("priority", "1"),
                ("pp", "2"),
                ("script", "None"),
                ("aliases", "TV*, Series"),
                ("groups", "tv, alt.binaries.tv"),
            ],
        ),
        (
            "set_indexer",
            vec![
                ("name", "idx"),
                ("url", "https://indexer.example/api"),
                ("api_key", "indexer-key-5521"),
                ("categories", "5000,2000"),
                ("api_limit_count", "100"),
                ("api_limit_window_hours", "24"),
                ("use_proxy", "0"),
            ],
        ),
        (
            "set_proxy",
            vec![
                (
                    "socks5_url",
                    "socks5h://user:proxy-pass-9912@127.0.0.1:1080",
                ),
                ("no_proxy", "localhost,.internal"),
                ("nntp_over_http_connect", "disabled"),
            ],
        ),
        (
            "set_proxy",
            vec![
                ("proxy_name", "tunnel"),
                ("proxy_url", "socks5://u:named-pass-3381@10.0.0.1:1080"),
            ],
        ),
        (
            "set_notification",
            vec![
                ("name", "hook"),
                ("kind", "webhook"),
                ("url", "https://hooks.example/x?token=hook-token-4410"),
                ("events", "complete,failed"),
            ],
        ),
        (
            "set_notification",
            vec![
                ("name", "mail"),
                ("kind", "smtp"),
                ("host", "smtp.example.com"),
                ("port", "587"),
                ("tls_mode", "starttls"),
                ("username", "mailer"),
                ("password", "smtp-pass-6620"),
                ("from", "nzbrush@example.com"),
                ("to", "me@example.com, you@example.com"),
                ("events", "queue_done"),
            ],
        ),
        (
            "set_notification",
            vec![
                ("name", "apprise"),
                ("kind", "apprise"),
                ("urls", "tgram://bot-token-8812/chat\nmailto://example.com"),
                ("enabled", "0"),
            ],
        ),
        (
            "set_notification",
            vec![
                ("name", "desk"),
                ("kind", "desktop"),
                ("events", "complete"),
                ("categories", "tv"),
            ],
        ),
        (
            "set_schedule",
            vec![
                ("action", "speedlimit"),
                ("arg", "5M"),
                ("hour", "1"),
                ("minute", "30"),
                ("days", "1,2"),
            ],
        ),
        (
            "set_schedule",
            vec![
                ("action", "set_priority"),
                ("arg", "tv"),
                ("arg2", "1"),
                ("hour", "7"),
                ("minute", "0"),
            ],
        ),
        (
            "set_schedule",
            vec![
                ("action", "disable_server"),
                ("arg", "srv-test"),
                ("hour", "23"),
                ("minute", "5"),
                ("enabled", "0"),
            ],
        ),
        (
            "set_schedule",
            vec![("action", "pause"), ("hour", "2"), ("minute", "15")],
        ),
        (
            "set_sorting",
            vec![
                ("name", "tvsort"),
                ("sort_type", "tv"),
                ("template", "%sn/Season %s/%sn - S%0sE%0e.%ext"),
                ("categories", "tv"),
                ("min_size_bytes", "50M"),
                ("multipart_label", "CD%1"),
                ("enabled", "1"),
            ],
        ),
        (
            "set_rss",
            vec![
                ("name", "feed"),
                ("uris", "https://feed.example/rss?apikey=feed-key-2290&t=1"),
                ("category", "tv"),
                ("priority", "1"),
                ("pp", "3"),
                ("category_source", "nzb_first"),
                ("dupe_score", "5"),
                (
                    "filters_json",
                    r#"[{"action":"accept","pattern":"1080p","category":"tv","pp":2,"priority":1,"dupe_score":7,"dupe_mode":"all"},{"action":"reject","pattern":"cam","enabled":false}]"#,
                ),
            ],
        ),
    ] {
        save_list_item(&api, mode, &form).await;
    }

    let schema = api.get_json("mode=settings_schema").await;
    let lists = schema["lists"].as_array().unwrap().clone();
    let ids: Vec<&str> = lists.iter().map(|l| l["id"].as_str().unwrap()).collect();
    assert_eq!(
        ids,
        [
            "servers",
            "categories",
            "indexers",
            "proxy",
            "named_proxies",
            "notifications",
            "schedules",
            "sorting",
            "rss"
        ]
    );
    let shown = serde_json::to_string(&lists).unwrap();
    for secret in [
        "server-pass-7731",
        "indexer-key-5521",
        "proxy-pass-9912",
        "named-pass-3381",
        "hook-token-4410",
        "smtp-pass-6620",
        "bot-token-8812",
        "feed-key-2290",
    ] {
        assert!(!shown.contains(secret), "{secret} is shown");
    }
    let expected_items = [
        ("servers", 2),
        ("categories", 2),
        ("indexers", 1),
        ("proxy", 1),
        ("named_proxies", 1),
        ("notifications", 4),
        ("schedules", 4),
        ("sorting", 1),
        ("rss", 1),
    ];
    for (list, (id, count)) in lists.iter().zip(expected_items) {
        assert_eq!(list["items"].as_array().unwrap().len(), count, "{id}");
        let fields = list["fields"].as_array().unwrap();
        let keys: Vec<&str> = fields.iter().map(|f| f["key"].as_str().unwrap()).collect();
        let unique: HashSet<&str> = keys.iter().copied().collect();
        assert_eq!(unique.len(), keys.len(), "{id}: a field appears twice");
        assert!(!list["title"].as_str().unwrap().is_empty());
        assert!(list["save"].is_string());
        for item in list["items"].as_array().unwrap() {
            assert!(!item["title"].as_str().unwrap().is_empty(), "{id}: {item}");
            for f in fields {
                let key = f["key"].as_str().unwrap();
                let value = &item["values"][key];
                match f["kind"].as_str().unwrap() {
                    "bool" => assert!(value.is_boolean(), "{id}.{key}: {value}"),
                    "rules" => assert!(value.is_array(), "{id}.{key}: {value}"),
                    _ => assert!(value.is_string(), "{id}.{key}: {value}"),
                }
                let shown = f
                    .get("when")
                    .map(|w| {
                        let current = list_text(&item["values"][w["key"].as_str().unwrap()]);
                        w["values"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|v| v == &json!(current))
                    })
                    .unwrap_or(true);
                if shown && f["kind"] == "choice" && !f["options"].as_array().unwrap().is_empty() {
                    assert!(
                        f["options"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|o| o["value"] == *value),
                        "{id}.{key}: {value} is not an option"
                    );
                }
            }
        }
    }

    // Saving every item exactly as shown must succeed and change nothing.
    let before = serde_json::to_value(api.engine.config_snapshot()).unwrap();
    for list in &lists {
        let mode = list["save"].as_str().unwrap();
        for item in list["items"].as_array().unwrap() {
            let params = list_item_params(list, item);
            let form: Vec<(&str, &str)> = params
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            save_list_item(&api, mode, &form).await;
        }
    }
    // Every indexer save takes a new revision, which the next save must send.
    let unrevised = |mut v: Value| {
        for idx in v["indexers"].as_array_mut().unwrap() {
            idx.as_object_mut().unwrap().remove("revision");
        }
        v
    };
    let after = unrevised(serde_json::to_value(api.engine.config_snapshot()).unwrap());
    let before = unrevised(before);
    for key in before.as_object().unwrap().keys() {
        assert_eq!(after[key], before[key], "saving as shown changed {key}");
    }
    let unsent = |mut v: Value| {
        for list in v.as_array_mut().unwrap() {
            for item in list["items"].as_array_mut().unwrap() {
                item.as_object_mut().unwrap().remove("send");
            }
        }
        v
    };
    let again = api.get_json("mode=settings_schema").await;
    assert_eq!(
        unsent(again["lists"].clone()),
        unsent(schema["lists"].clone())
    );
}

#[tokio::test]
async fn settings_schema_job_options_apply_to_a_queued_job() {
    let api = TestApiHarness::with_custom_state(|state| {
        state.engine.update_config(|cfg| {
            cfg.categories.push(nzbrush_core::config::CategoryConfig {
                name: "movies".into(),
                ..Default::default()
            });
        });
    })
    .await;
    api.engine.pause_global(None).await;
    let job = api
        .upload_nzb("mode=addfile", "name", "options.nzb", sample_nzb())
        .await;
    let id = job["nzo_ids"][0].as_str().unwrap().to_string();
    let schema = api.get_json("mode=settings_schema").await;
    let values = |key: &str| -> Vec<(String, String)> {
        schema["job_options"][key]
            .as_array()
            .unwrap_or_else(|| panic!("job_options has no {key}"))
            .iter()
            .map(|o| {
                (
                    o["value"].as_str().unwrap().to_string(),
                    o["label"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    };
    async fn slot_of(api: &TestApiHarness, id: &str) -> Value {
        let queue = api.get_json("mode=queue").await;
        queue["queue"]["slots"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["nzo_id"] == id)
            .unwrap()
            .clone()
    }
    let categories = values("categories");
    assert_eq!(
        categories
            .iter()
            .map(|(v, _)| v.as_str())
            .collect::<Vec<_>>(),
        ["*", "movies"]
    );
    for (cat, _) in &categories {
        let r = api
            .get_json(&format!(
                "mode=queue&name=change_cat&value={id}&value2={cat}"
            ))
            .await;
        assert_eq!(r["status"], true, "category {cat}: {r}");
        assert_eq!(slot_of(&api, &id).await["cat"], cat.as_str());
    }
    let priorities = values("priorities");
    assert_eq!(priorities.len(), 5);
    for (value, label) in &priorities {
        let r = api
            .get_json(&format!(
                "mode=queue&name=priority&value={id}&value2={value}"
            ))
            .await;
        assert_eq!(r["status"], true, "priority {value}: {r}");
        assert_eq!(slot_of(&api, &id).await["priority"], label.as_str());
    }
    for (value, _) in values("pp") {
        let r = api
            .get_json(&format!(
                "mode=queue&name=change_opts&value={id}&value2={value}"
            ))
            .await;
        assert_eq!(r["status"], true, "pp {value}: {r}");
        assert_eq!(slot_of(&api, &id).await["pp"].to_string(), value);
    }
    let scripts = values("scripts");
    assert_eq!(scripts[0].0, "None");
    for (value, _) in scripts {
        let r = api
            .get_json(&format!(
                "mode=queue&name=change_script&value={id}&value2={value}"
            ))
            .await;
        assert_eq!(r["status"], true, "script {value}: {r}");
        assert_eq!(slot_of(&api, &id).await["script"], value.as_str());
    }
}

#[tokio::test]
async fn settings_schema_lists_add_an_item_from_its_new_values() {
    let api = TestApiHarness::new(false).await;
    let schema = api.get_json("mode=settings_schema").await;
    let samples = [
        ("host", "news.example.com"),
        ("url", "https://indexer.example/api"),
        ("template", "%t/%t.%ext"),
        ("uris", "https://feed.example/rss"),
        ("proxy_url", "socks5://127.0.0.1:1080"),
    ];
    for list in schema["lists"].as_array().unwrap() {
        let id = list["id"].as_str().unwrap();
        if list["single"] == true {
            assert!(list.get("new").is_none(), "{id}");
            continue;
        }
        let mut values = list["new"].clone();
        for f in list["fields"].as_array().unwrap() {
            let key = f["key"].as_str().unwrap();
            assert!(values.get(key).is_some(), "{id}: new has no {key}");
            if f["required"] == true {
                let sample = if key == "name" || key == "proxy_name" {
                    "added"
                } else {
                    samples.iter().find(|(k, _)| *k == key).unwrap().1
                };
                values[key] = json!(sample);
            }
        }
        let key = match list["new_key"].as_str().unwrap() {
            "client" => "srv-added",
            "typed" | "engine" => "",
            other => panic!("{id}: unknown new_key {other}"),
        };
        let item = json!({ "key": key, "values": values });
        let params: Vec<(String, String)> = list_item_params(list, &item)
            .into_iter()
            .filter(|(k, v)| !(k == list["key"].as_str().unwrap() && v.is_empty()))
            .collect();
        let form: Vec<(&str, &str)> = params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        save_list_item(&api, list["save"].as_str().unwrap(), &form).await;
        let count = list["items"].as_array().unwrap().len();
        let after = api.get_json("mode=settings_schema").await;
        let now = after["lists"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["id"] == id)
            .unwrap()["items"]
            .as_array()
            .unwrap()
            .len();
        assert_eq!(now, count + 1, "{id}: no item was added");
    }
}

#[tokio::test]
async fn settings_schema_lists_edit_every_saved_field() {
    // Each stored field is either edited, or named here with the reason it is not.
    let not_edited: &[(&str, &str, &str)] = &[
        ("servers", "name", "the item's key"),
        ("servers", "display_name", "edited as displayname"),
        ("servers", "timeout_secs", "edited as timeout"),
        ("servers", "use_proxy", "edited through proxy_name"),
        ("servers", "custom_ca_pem", "imported in the Web UI"),
        ("indexers", "id", "bookkeeping"),
        ("indexers", "revision", "bookkeeping, sent back unchanged"),
        ("indexers", "credential_version", "bookkeeping"),
        ("proxy", "named_proxies", "its own list"),
        ("proxy", "https_ca_pem", "a general setting"),
        ("notifications", "type", "edited as kind"),
        ("notifications", "custom_ca_pem", "imported in the Web UI"),
        ("notifications", "headers", "set in the Web UI"),
        ("schedules", "id", "the item's key"),
        ("schedules", "priority", "ordering, sent back unchanged"),
        ("schedules", "action", "edited as action and its argument"),
        ("rss", "uri", "edited in uris"),
    ];
    let api = TestApiHarness::new(false).await;
    let cfg = serde_json::to_value(api.engine.config_snapshot()).unwrap();
    let schema = api.get_json("mode=settings_schema").await;
    let samples: [(&str, Value); 7] = [
        ("servers", cfg["servers"][0].clone()),
        (
            "categories",
            serde_json::to_value(nzbrush_core::config::CategoryConfig::default()).unwrap(),
        ),
        (
            "indexers",
            serde_json::to_value(nzbrush_core::config::IndexerConfig::default()).unwrap(),
        ),
        ("proxy", cfg["proxy"].clone()),
        (
            "notifications",
            json!({"name": "", "enabled": true, "events": [], "categories": [],
                   "kind": {"type": "smtp", "host": "", "port": 25, "username": "",
                            "password": "", "from": "", "to": [], "template": null,
                            "tls_mode": "plain", "custom_ca_pem": null}}),
        ),
        (
            "sorting",
            json!({"name": "", "enabled": true, "sort_type": "tv", "template": "",
                   "categories": [], "min_size_bytes": 0, "multipart_label": ""}),
        ),
        (
            "rss",
            serde_json::to_value(
                serde_json::from_value::<nzbrush_core::config::RssFeedConfig>(
                    json!({"name": "", "uri": ""}),
                )
                .unwrap(),
            )
            .unwrap(),
        ),
    ];
    for (id, sample) in samples {
        let list = schema["lists"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["id"] == id)
            .unwrap();
        let fields: Vec<&str> = list["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["key"].as_str().unwrap())
            .collect();
        let mut stored: Vec<(String, &Value)> = Vec::new();
        for (key, value) in sample.as_object().unwrap() {
            match value.as_object() {
                Some(inner) if key == "kind" => {
                    stored.extend(inner.iter().map(|(k, v)| (k.clone(), v)));
                }
                _ => stored.push((key.clone(), value)),
            }
        }
        for (key, _) in stored {
            let skipped = not_edited.iter().any(|(l, k, _)| *l == id && *k == key);
            assert!(
                fields.contains(&key.as_str()) || skipped,
                "{id}.{key} is stored but has no field"
            );
        }
    }
}

/// Sends a list tool's or action's form, and returns the reply.
async fn send_list_form(api: &TestApiHarness, mode: &str, form: &[(String, String)]) -> Value {
    let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let resp = api.post_form_resp(&format!("mode={mode}"), &form).await;
    resp.json().await.unwrap()
}

fn schema_list<'a>(schema: &'a Value, id: &str) -> &'a Value {
    schema["lists"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["id"] == id)
        .unwrap_or_else(|| panic!("no list {id}"))
}

#[tokio::test]
async fn settings_schema_list_extras_reach_working_requests() {
    let api = TestApiHarness::new(false).await;
    for name in ["first", "second"] {
        save_list_item(
            &api,
            "set_sorting",
            &[
                ("name", name),
                ("sort_type", "tv"),
                ("template", "%sn/%sn S%0sE%0e.%ext"),
                ("enabled", "1"),
            ],
        )
        .await;
    }
    save_list_item(
        &api,
        "set_rss",
        &[
            ("name", "feed"),
            ("uris", "https://feed.example.invalid/rss"),
        ],
    )
    .await;
    let schema = api.get_json("mode=settings_schema").await;

    // Sorting: reordering sends every key, and the tool previews with its values.
    let sorting = schema_list(&schema, "sorting");
    let keys: Vec<&str> = sorting["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["key"].as_str().unwrap())
        .collect();
    assert_eq!(keys, ["first", "second"]);
    let reply = send_list_form(
        &api,
        sorting["reorder"].as_str().unwrap(),
        &[("order".into(), "second,first".into())],
    )
    .await;
    assert_eq!(reply["status"], true, "{reply}");
    let after = api.get_json("mode=settings_schema").await;
    let order: Vec<&str> = schema_list(&after, "sorting")["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["key"].as_str().unwrap())
        .collect();
    assert_eq!(order, ["second", "first"]);

    let tool_form = |tool: &Value| -> Vec<(String, String)> {
        tool["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                let key = f["key"].as_str().unwrap();
                let value = list_text(&tool["values"][key]);
                (f["param"].as_str().unwrap_or(key).to_string(), value)
            })
            .collect()
    };
    let preview = &sorting["tools"][0];
    for f in preview["fields"].as_array().unwrap() {
        let key = f["key"].as_str().unwrap();
        assert!(preview["values"].get(key).is_some(), "no value for {key}");
    }
    let reply = send_list_form(&api, preview["mode"].as_str().unwrap(), &tool_form(preview)).await;
    assert_eq!(reply["status"], true, "{reply}");
    assert_eq!(reply["matched_rule"], "second", "{reply}");
    assert_eq!(
        reply["preview_path"], "Example Show/Example Show S02E05.mkv",
        "{reply}"
    );

    // Proxy: the routes tool works on its starting values, and needs no network.
    let proxy = schema_list(&schema, "proxy");
    let explain = proxy["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == "proxy_explain")
        .unwrap();
    let reply = send_list_form(&api, explain["mode"].as_str().unwrap(), &tool_form(explain)).await;
    assert_eq!(reply["status"], true, "{reply}");
    assert_eq!(
        reply["proxy"]["routes"]["nntp"]["mode"], "direct",
        "{reply}"
    );
    assert!(proxy["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["mode"] == "proxy_test" && t["fields"][0]["required"] == true));

    // RSS: the row actions name the feed with the list's key parameter.
    let rss = schema_list(&schema, "rss");
    assert_eq!(rss["draft_preview"], "rss_preview");
    let actions = rss["actions"].as_array().unwrap();
    let modes: Vec<&str> = actions
        .iter()
        .map(|a| a["mode"].as_str().unwrap())
        .collect();
    assert_eq!(
        modes,
        [
            "rss_preview",
            "rss_read",
            "rss_force_download",
            "rss_clear_downloaded"
        ]
    );
    let clear = actions.iter().find(|a| a["id"] == "clear").unwrap();
    assert!(clear["confirm"].as_str().is_some_and(|c| !c.is_empty()));
    let key = rss["key"].as_str().unwrap().to_string();
    let reply = send_list_form(
        &api,
        clear["mode"].as_str().unwrap(),
        &[(key, "feed".into())],
    )
    .await;
    assert_eq!(reply["status"], true, "{reply}");
    assert_eq!(reply["cleared"], 0, "{reply}");

    // Notifications: the records request answers with a list.
    let notifications = schema_list(&schema, "notifications");
    let reply = api
        .get_json(&format!(
            "mode={}",
            notifications["records"].as_str().unwrap()
        ))
        .await;
    assert!(reply["records"].is_array(), "{reply}");

    // Lists without extras say nothing about them.
    let servers = schema_list(&schema, "servers");
    for key in ["reorder", "actions", "draft_preview", "tools", "records"] {
        assert!(servers.get(key).is_none(), "servers has {key}");
    }
}
