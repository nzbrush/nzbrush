use super::*;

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
