use super::*;
use crate::MAX_MIGRATE_INI_BYTES;
use nzbrush_core::config::{IndexerConfig, QuotaPeriod, SortType, SortingRule};

async fn harness_with_config(configure: impl FnOnce(&mut Config)) -> TestApiHarness {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("nzbrush.toml");
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    cfg.nzb_key = "test-nzb-key".into();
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
    configure(&mut cfg);
    cfg.save_toml(&cfg_path).unwrap();
    let engine = NzbEngine::with_config_path(cfg, cfg_path).unwrap();
    TestApiHarness::from_state(tmp, ApiState::new(engine)).await
}

fn sample_sabnzbd_ini() -> String {
    r#"[misc]
api_key = SENTINEL_SAB_API_KEY_9988
nzb_key = SENTINEL_SAB_NZB_KEY_7766
web_password = SENTINEL_WEB_PASS_6655
email_server = smtp.example.test:587
email_account = mailer@example.test
email_pwd = SENTINEL_EMAIL_PWD_5544
socks5_proxy_url = socks5://proxyuser:SENTINEL_PROXY_PASS_3322@proxy.internal:1080
download_dir = /legacy/incomplete
complete_dir = /legacy/complete
port = 9999
url_base = /legacy
direct_unpack = 0
flat_unpack = 1
enable_recursive = 0
pre_check = 1
top_only = 1
max_art_tries = 7
history_retention = 14d
quota_period = m
quota_size = 500G
schedlines = "0 1 * * * bad_action https://user:SENTINEL_SCHED_SECRET_1122@example.test/?apikey=SENTINEL_SAB_API_KEY_9988"

[servers]
[[primary_usenet]]
host = news.primary.example
port = 563
username = SENTINEL_SRV_USER_8899
password = SENTINEL_SRV_PASS_4411
connections = 12
ssl = 1
priority = 0
enable = 1

[[sim1]]
host = news.overwritten.example
port = 563
username = sim_user_new
password = SENTINEL_SIM1_PASS_2211
connections = 16
ssl = 1
priority = 2
enable = 1

[[broken_srv]]
host = ""
port = 119
password = SENTINEL_BROKEN_PASS_0099

[categories]
[[*]]
order = 0
pp = 3
dir = /legacy/default
priority = 0

[[tv]]
order = 1
pp = 3
dir = /legacy/tv
priority = 1

[[movies]]
order = 2
pp = 3
dir = /legacy/movies
priority = 0

[sorters]
[[TV Sorter]]
name = TV Sorter
order = 0
sort_type = 1
sort_string = "%sn/Season %s/%sn - S%0sE%0e.%ext"
sort_cats = tv,
is_active = 1

[[Movie Sorter]]
name = Movie Sorter
order = 1
sort_type = 3
sort_string = "%title (%y)/%title (%y).%ext"
sort_cats = movies,
is_active = 0
"#
    .to_string()
}

#[tokio::test]
async fn test_migrate_preview_parses_sections_and_never_leaks_secrets() {
    let api = TestApiHarness::new(false).await;
    let before_cfg = api.engine.config_snapshot();
    let ini = sample_sabnzbd_ini();

    let part = multipart::Part::bytes(ini.into_bytes()).file_name("sabnzbd.ini");
    let form = multipart::Form::new().part("ini_file", part);
    let resp = api.post_multipart_resp("mode=migrate_preview", form).await;
    assert_eq!(resp.status(), 200);
    let raw_body = resp.text().await.unwrap();

    // Assert NO sentinel secret ever appears anywhere in the JSON response.
    for secret in [
        "SENTINEL_SAB_API_KEY_9988",
        "SENTINEL_SAB_NZB_KEY_7766",
        "SENTINEL_WEB_PASS_6655",
        "SENTINEL_EMAIL_PWD_5544",
        "SENTINEL_PROXY_PASS_3322",
        "SENTINEL_SCHED_SECRET_1122",
        "SENTINEL_SRV_USER_8899",
        "SENTINEL_SRV_PASS_4411",
        "SENTINEL_SIM1_PASS_2211",
        "SENTINEL_BROKEN_PASS_0099",
    ] {
        assert!(
            !raw_body.contains(secret),
            "secret '{secret}' leaked into migrate_preview response: {raw_body}"
        );
    }

    let body: Value = serde_json::from_str(&raw_body).unwrap();
    assert_eq!(body["status"], true);

    let servers = body["servers"].as_array().unwrap();
    assert_eq!(servers.len(), 3);
    let primary = servers
        .iter()
        .find(|s| s["name"] == "primary_usenet")
        .unwrap();
    assert_eq!(primary["host"], "news.primary.example");
    assert_eq!(primary["port"], 563);
    assert_eq!(primary["connections"], 12);
    assert_eq!(primary["ssl"], true);
    assert_eq!(primary["priority"], 0);
    assert_eq!(primary["enabled"], true);
    assert_eq!(primary["has_password"], true);
    assert_eq!(primary["exists"], false);
    assert!(primary.get("password").is_none());
    assert!(primary.get("username").is_none());

    let sim1 = servers.iter().find(|s| s["name"] == "sim1").unwrap();
    assert_eq!(sim1["exists"], true);

    let categories = body["categories"].as_array().unwrap();
    assert_eq!(categories.len(), 3);
    let tv = categories.iter().find(|c| c["name"] == "tv").unwrap();
    assert_eq!(tv["dir"], "/legacy/tv");
    assert_eq!(tv["priority"], 1);
    assert_eq!(tv["pp"], 3);
    assert_eq!(tv["exists"], false);
    let star = categories.iter().find(|c| c["name"] == "*").unwrap();
    assert_eq!(star["exists"], true);

    let sorting = body["sorting"].as_array().unwrap();
    assert_eq!(sorting.len(), 2);
    assert_eq!(sorting[0]["name"], "TV Sorter");
    assert_eq!(sorting[0]["sort_type"], "tv");
    assert_eq!(sorting[0]["is_active"], true);
    assert_eq!(sorting[0]["exists"], false);
    assert_eq!(sorting[1]["name"], "Movie Sorter");
    assert_eq!(sorting[1]["sort_type"], "movie");
    assert_eq!(sorting[1]["is_active"], false);

    let sw = body["switches"].as_array().unwrap();
    assert_eq!(sw.len(), 9);
    let find_sw = |name: &str| {
        sw.iter()
            .find(|item| item["name"] == name)
            .unwrap_or_else(|| panic!("missing switch '{name}' in preview: {sw:?}"))
    };
    let check_sw = |name: &str, current: Value, incoming: Value, action: &str| {
        let item = find_sw(name);
        assert_eq!(item["current"], current, "current mismatch for {name}");
        assert_eq!(item["incoming"], incoming, "incoming mismatch for {name}");
        assert_eq!(item["action"], action, "action mismatch for {name}");
    };
    check_sw(
        "direct_unpack",
        serde_json::json!(before_cfg.direct_unpack),
        serde_json::json!(false),
        "update",
    );
    check_sw(
        "flat_unpack",
        serde_json::json!(before_cfg.flat_unpack),
        serde_json::json!(true),
        "update",
    );
    check_sw(
        "recursive_unpack",
        serde_json::json!(before_cfg.recursive_unpack),
        serde_json::json!(false),
        "update",
    );
    check_sw(
        "pre_check",
        serde_json::json!(before_cfg.pre_check),
        serde_json::json!(true),
        "update",
    );
    check_sw(
        "top_only",
        serde_json::json!(before_cfg.top_only),
        serde_json::json!(true),
        "update",
    );
    check_sw(
        "max_art_tries",
        serde_json::json!(before_cfg.max_art_tries),
        serde_json::json!(7),
        "update",
    );
    check_sw(
        "history_retention",
        serde_json::json!(before_cfg.history_retention),
        serde_json::json!("days:14"),
        "update",
    );
    check_sw(
        "quota_period",
        serde_json::json!(before_cfg.quota_period),
        serde_json::json!("month"),
        "update",
    );
    check_sw(
        "quota_size",
        serde_json::json!(before_cfg.quota_size_bytes),
        serde_json::json!(500u64 * 1024 * 1024 * 1024),
        "update",
    );

    let warnings = body["warnings"].as_array().unwrap();
    assert!(
        warnings.len() >= 2,
        "expected broken server + bad schedule warnings, got: {warnings:?}"
    );

    // Dry-run preview must NOT mutate live config.
    let after_cfg = api.engine.config_snapshot();
    assert_eq!(after_cfg.servers.len(), before_cfg.servers.len());
    assert_eq!(after_cfg.categories.len(), before_cfg.categories.len());
    assert_eq!(after_cfg.sorting.len(), before_cfg.sorting.len());
    assert_eq!(after_cfg.flat_unpack, before_cfg.flat_unpack);
}

#[tokio::test]
async fn test_migrate_apply_selective_flags_preserves_fields_syncs_pool_and_persists() {
    let api = harness_with_config(|cfg| {
        cfg.web_username = "admin_keep".into();
        cfg.web_password = "keep_web_pass".into();
        cfg.host = "127.0.0.1".into();
        cfg.port = 8080;
        cfg.url_base = "/keep-base".into();
        cfg.sorting.push(SortingRule {
            name: "TV Sorter".into(),
            enabled: false,
            sort_type: SortType::Generic,
            template: "%fn.%ext".into(),
            categories: vec![],
            min_size_bytes: 0,
            multipart_label: String::new(),
        });
        cfg.indexers.push(IndexerConfig {
            id: "idx-keep".into(),
            name: "keep_indexer".into(),
            url: "https://indexer.example.test".into(),
            api_key: "keep-indexer-key".into(),
            enabled: true,
            ..Default::default()
        });
    })
    .await;

    let before = api.engine.config_snapshot();
    let ini = sample_sabnzbd_ini();

    // 1. Default flags: import servers/categories/sorting, skip existing, do NOT import switches.
    let res1 = api
        .post_form_json("mode=migrate_apply", &[("ini_text", ini.as_str())])
        .await;
    assert_eq!(res1["status"], true);
    assert_eq!(res1["imported"]["servers"], 2); // primary_usenet + broken_srv
    assert_eq!(res1["skipped"]["servers"], 1); // sim1 existed
    assert_eq!(res1["imported"]["categories"], 2); // tv + movies
    assert_eq!(res1["skipped"]["categories"], 1); // * existed
    assert_eq!(res1["imported"]["sorting"], 1); // Movie Sorter
    assert_eq!(res1["skipped"]["sorting"], 1); // TV Sorter existed
    assert_eq!(res1["imported"]["switches"], 0);

    let after1 = api.engine.config_snapshot();
    // Existing sim1 was preserved, primary_usenet was added.
    let sim1 = after1.servers.iter().find(|s| s.name == "sim1").unwrap();
    assert_eq!(sim1.host, "127.0.0.1");
    assert_eq!(sim1.port, 1190);
    let primary = after1
        .servers
        .iter()
        .find(|s| s.name == "primary_usenet")
        .unwrap();
    assert_eq!(primary.host, "news.primary.example");
    assert_eq!(primary.password, "SENTINEL_SRV_PASS_4411");

    // Verify switches untouched on default apply.
    assert_eq!(after1.flat_unpack, before.flat_unpack);
    assert_eq!(after1.max_art_tries, before.max_art_tries);
    assert_eq!(after1.quota_period, before.quota_period);

    // Verify existing TV Sorter untouched.
    let tv_rule = after1
        .sorting
        .iter()
        .find(|r| r.name == "TV Sorter")
        .unwrap();
    assert_eq!(tv_rule.template, "%fn.%ext");

    // Verify imported server is live in engine.pool via server_stats!
    let stats = api.get_json("mode=server_stats").await;
    assert!(
        stats["servers"].get("primary_usenet").is_some(),
        "expected primary_usenet synced into live pool, got: {stats}"
    );

    // Verify persisted TOML contains migrated entries and existing indexer secret remains
    // externalized via SecretStore (not plaintext TOML).
    let toml_path = api.engine.config_path().unwrap();
    let toml_text = std::fs::read_to_string(&toml_path).unwrap();
    assert!(toml_text.contains("primary_usenet"));
    assert!(
        !toml_text.contains("keep-indexer-key"),
        "existing indexer API key must remain externalized via SecretStore"
    );
    let reloaded = Config::load_toml(&toml_path).unwrap();
    assert!(reloaded.servers.iter().any(|s| s.name == "primary_usenet"));
    assert!(reloaded.categories.iter().any(|c| c.name == "tv"));
    assert!(reloaded.sorting.iter().any(|r| r.name == "Movie Sorter"));

    // Verify sensitive/host/path/indexer fields were NEVER overwritten.
    assert_eq!(after1.api_key, before.api_key);
    assert_eq!(after1.nzb_key, before.nzb_key);
    assert_eq!(after1.web_username, before.web_username);
    assert_eq!(after1.web_password, before.web_password);
    assert_eq!(after1.host, before.host);
    assert_eq!(after1.port, before.port);
    assert_eq!(after1.url_base, before.url_base);
    assert_eq!(after1.download_dir, before.download_dir);
    assert_eq!(after1.complete_dir, before.complete_dir);
    assert_eq!(after1.admin_dir, before.admin_dir);
    assert_eq!(after1.indexers.len(), 1);
    assert_eq!(after1.indexers[0].name, "keep_indexer");
    assert_eq!(after1.indexers[0].api_key, "keep-indexer-key");

    // 2. Selective apply with overwrite_existing=1 + import_switches=1, import_categories=0.
    let res2 = api
        .post_form_json(
            "mode=migrate_apply",
            &[
                ("ini_text", ini.as_str()),
                ("import_servers", "1"),
                ("import_categories", "0"),
                ("import_sorting", "1"),
                ("import_switches", "1"),
                ("overwrite_existing", "1"),
            ],
        )
        .await;
    assert_eq!(res2["status"], true);
    assert_eq!(res2["imported"]["servers"], 3);
    assert_eq!(res2["skipped"]["servers"], 0);
    assert_eq!(res2["imported"]["categories"], 0);
    assert_eq!(res2["skipped"]["categories"], 0);
    assert_eq!(res2["imported"]["sorting"], 2);
    assert_eq!(res2["skipped"]["sorting"], 0);
    assert_eq!(res2["imported"]["switches"], 9);

    let after2 = api.engine.config_snapshot();
    let sim1_after = after2.servers.iter().find(|s| s.name == "sim1").unwrap();
    assert_eq!(sim1_after.host, "news.overwritten.example");
    assert_eq!(sim1_after.connections, 16);

    let tv_rule_after = after2
        .sorting
        .iter()
        .find(|r| r.name == "TV Sorter")
        .unwrap();
    assert_eq!(tv_rule_after.sort_type, SortType::Tv);
    assert!(tv_rule_after.enabled);

    assert!(!after2.direct_unpack);
    assert!(after2.flat_unpack);
    assert!(!after2.recursive_unpack);
    assert!(after2.pre_check);
    assert!(after2.top_only);
    assert_eq!(after2.max_art_tries, 7);
    assert_eq!(after2.history_retention, "days:14");
    assert_eq!(after2.quota_period, QuotaPeriod::Month);
    assert_eq!(after2.quota_size_bytes, 500u64 * 1024 * 1024 * 1024);

    // Sensitive/host/path/indexer fields STILL untouched!
    assert_eq!(after2.api_key, before.api_key);
    assert_eq!(after2.nzb_key, before.nzb_key);
    assert_eq!(after2.web_username, before.web_username);
    assert_eq!(after2.web_password, before.web_password);
    assert_eq!(after2.download_dir, before.download_dir);
    assert_eq!(after2.complete_dir, before.complete_dir);
    assert_eq!(after2.admin_dir, before.admin_dir);
    assert_eq!(after2.indexers.len(), 1);
}

#[tokio::test]
async fn test_migrate_security_config_lock_nzb_key_post_only_and_csrf() {
    let ini = sample_sabnzbd_ini();

    // 1. config_lock = true blocks both migrate_preview and migrate_apply with 403.
    let locked = harness_with_config(|cfg| {
        cfg.config_lock = true;
    })
    .await;
    for mode in ["migrate_preview", "migrate_apply"] {
        let resp = locked
            .post_form_resp(&format!("mode={mode}"), &[("ini_text", ini.as_str())])
            .await;
        assert_eq!(resp.status(), 403, "{mode} must be blocked by config_lock");
    }

    // 2. Add-only nzb_key returns 403 on both modes; GET returns 405; cookie session requires CSRF.
    let api = harness_with_config(|cfg| {
        cfg.web_username = "admin".into();
        cfg.web_password = "admin-pass-123".into();
    })
    .await;

    for mode in ["migrate_preview", "migrate_apply"] {
        let nzb_resp = api
            .raw_post(&format!("mode={mode}&apikey=test-nzb-key"))
            .form(&[("ini_text", ini.as_str())])
            .send()
            .await
            .unwrap();
        assert_eq!(
            nzb_resp.status(),
            403,
            "{mode} must reject add-only nzb_key with 403"
        );

        let get_resp = api.get_resp(&format!("mode={mode}")).await;
        assert_eq!(
            get_resp.status(),
            405,
            "{mode} must reject HTTP GET with 405"
        );
    }

    // Cookie session login -> CSRF check.
    let login_resp = api
        .raw_post("mode=login")
        .form(&[("username", "admin"), ("password", "admin-pass-123")])
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), 200);
    let cookie = login_resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let login_json: Value = login_resp.json().await.unwrap();
    let csrf = login_json["csrf_token"].as_str().unwrap().to_string();

    // Missing CSRF header -> 403.
    let no_csrf = api
        .raw_post("mode=migrate_preview")
        .header(reqwest::header::COOKIE, &cookie)
        .form(&[("ini_text", ini.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), 403);

    // Valid CSRF header -> 200.
    let with_csrf = api
        .raw_post("mode=migrate_preview")
        .header(reqwest::header::COOKIE, &cookie)
        .header("X-CSRF-Token", &csrf)
        .form(&[("ini_text", ini.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(with_csrf.status(), 200);
}

#[tokio::test]
async fn test_migrate_empty_large_and_oversized_ini_limits() {
    let api = TestApiHarness::new(false).await;

    // 1. Missing / empty INI -> 400.
    let missing = api.post_resp("mode=migrate_preview").await;
    assert_eq!(missing.status(), 400);

    let empty = api
        .post_form_resp("mode=migrate_preview", &[("ini_text", "   \n  ")])
        .await;
    assert_eq!(empty.status(), 400);

    // 2. Large INI (~128 KiB, > 64 KiB MAX_FORM_TEXT_BYTES, < 512 KiB MAX_MIGRATE_INI_BYTES) succeeds
    //    via both multipart upload and urlencoded form.
    let mut medium_ini = sample_sabnzbd_ini();
    medium_ini.push_str("\n# ");
    medium_ini.push_str(&"a".repeat(120 * 1024));
    assert!(medium_ini.len() > crate::MAX_FORM_TEXT_BYTES);
    assert!(medium_ini.len() < MAX_MIGRATE_INI_BYTES);

    let part = multipart::Part::bytes(medium_ini.as_bytes().to_vec()).file_name("big.ini");
    let mp_ok = api
        .post_multipart_resp(
            "mode=migrate_preview",
            multipart::Form::new().part("ini_file", part),
        )
        .await;
    assert_eq!(mp_ok.status(), 200);

    let form_ok = api
        .post_form_resp("mode=migrate_preview", &[("ini_text", medium_ini.as_str())])
        .await;
    assert_eq!(form_ok.status(), 200);

    // 3. Oversized INI (> 512 KiB) returns 413 Payload Too Large on both multipart and form.
    let oversized = format!("[misc]\n# {}\n", "x".repeat(MAX_MIGRATE_INI_BYTES + 1024));
    let over_part = multipart::Part::bytes(oversized.as_bytes().to_vec()).file_name("huge.ini");
    let mp_over = api
        .post_multipart_resp(
            "mode=migrate_preview",
            multipart::Form::new().part("ini_file", over_part),
        )
        .await;
    assert_eq!(mp_over.status(), 413);

    let form_over = api
        .post_form_resp("mode=migrate_preview", &[("ini_text", oversized.as_str())])
        .await;
    assert_eq!(form_over.status(), 413);
}

#[tokio::test]
async fn test_migrate_minimal_ini_switch_plan_alignment_and_preservation() {
    const EXISTING_QUOTA: u64 = 250 * 1024 * 1024 * 1024;
    let api = harness_with_config(|cfg| {
        cfg.direct_unpack = false;
        cfg.history_retention = "days:30".into();
        cfg.quota_period = QuotaPeriod::Week;
        cfg.quota_size_bytes = EXISTING_QUOTA;
    })
    .await;

    let minimal_ini = "[misc]\ndirect_unpack = 1\n";

    // Preview must contain ONLY `direct_unpack`, NOT default values for absent switches.
    let preview = api
        .post_form_json("mode=migrate_preview", &[("ini_text", minimal_ini)])
        .await;
    assert_eq!(preview["status"], true);
    let switches = preview["switches"].as_array().unwrap();
    assert_eq!(
        switches.len(),
        1,
        "expected only direct_unpack: {switches:?}"
    );
    assert_eq!(switches[0]["name"], "direct_unpack");
    assert_eq!(switches[0]["current"], false);
    assert_eq!(switches[0]["incoming"], true);
    assert_eq!(switches[0]["action"], "update");

    // Applying switches updates ONLY `direct_unpack` and preserves history_retention & quota settings.
    let applied = api
        .post_form_json(
            "mode=migrate_apply",
            &[("ini_text", minimal_ini), ("import_switches", "1")],
        )
        .await;
    assert_eq!(applied["status"], true);
    assert_eq!(applied["imported"]["switches"], 1);

    let after = api.engine.config_snapshot();
    assert!(after.direct_unpack);
    assert_eq!(after.history_retention, "days:30");
    assert_eq!(after.quota_period, QuotaPeriod::Week);
    assert_eq!(after.quota_size_bytes, EXISTING_QUOTA);

    // Re-previewing after apply shows `action = "unchanged"`.
    let preview_after = api
        .post_form_json("mode=migrate_preview", &[("ini_text", minimal_ini)])
        .await;
    let switches_after = preview_after["switches"].as_array().unwrap();
    assert_eq!(switches_after.len(), 1);
    assert_eq!(switches_after[0]["name"], "direct_unpack");
    assert_eq!(switches_after[0]["current"], true);
    assert_eq!(switches_after[0]["incoming"], true);
    assert_eq!(switches_after[0]["action"], "unchanged");
}

#[tokio::test]
async fn test_migrate_invalid_quota_preserves_existing_and_valid_units_apply() {
    const GIB: u64 = 1024 * 1024 * 1024;
    const TIB: u64 = 1024 * 1024 * 1024 * 1024;
    const EXISTING_QUOTA: u64 = 250 * GIB;

    let api = harness_with_config(|cfg| {
        cfg.quota_period = QuotaPeriod::Month;
        cfg.quota_size_bytes = EXISTING_QUOTA;
    })
    .await;

    // Invalid quota_size and quota_period must not appear in switches, must emit warnings,
    // and must preserve live quota settings on apply.
    for bad in ["50%", "invalid", "-5G"] {
        let ini = format!("[misc]\nquota_size = {bad}\nquota_period = bogus\n");
        let pv = api
            .post_form_json("mode=migrate_preview", &[("ini_text", ini.as_str())])
            .await;
        assert_eq!(pv["status"], true);
        assert!(
            pv["switches"].as_array().unwrap().is_empty(),
            "invalid quota '{bad}' must not appear in preview switches: {pv}"
        );
        let pv_warns = pv["warnings"].as_array().unwrap();
        assert!(pv_warns
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("quota_size")));
        assert!(pv_warns
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("quota_period")));

        let ap = api
            .post_form_json(
                "mode=migrate_apply",
                &[("ini_text", ini.as_str()), ("import_switches", "1")],
            )
            .await;
        assert_eq!(ap["status"], true);
        assert_eq!(ap["imported"]["switches"], 0);
        let cfg = api.engine.config_snapshot();
        assert_eq!(cfg.quota_size_bytes, EXISTING_QUOTA);
        assert_eq!(cfg.quota_period, QuotaPeriod::Month);
    }

    // Valid 1TB and 500GiB update cleanly, and explicit 0 disables quota.
    for (raw, expected) in [("1TB", TIB), ("500GiB", 500 * GIB), ("0", 0)] {
        let ini = format!("[misc]\nquota_size = {raw}\n");
        let ap = api
            .post_form_json(
                "mode=migrate_apply",
                &[("ini_text", ini.as_str()), ("import_switches", "1")],
            )
            .await;
        assert_eq!(ap["status"], true);
        assert_eq!(ap["imported"]["switches"], 1);
        assert!(ap["warnings"].as_array().unwrap().is_empty());
        assert_eq!(api.engine.config_snapshot().quota_size_bytes, expected);
    }
}

#[tokio::test]
async fn test_migrate_switches_preserve_missing_disk_thresholds_and_invalid_actions() {
    use nzbrush_core::config::{DupAction, EncryptedArchivePolicy};
    let api = harness_with_config(|cfg| {
        cfg.complete_free = 777;
        cfg.no_series_dupes = DupAction::Tag;
        cfg.pre_check = true;
    })
    .await;
    let ini = "[misc]\ndownload_free=1.5G\ndirscan_speed=7\npropagation_delay=45\nno_dupes=1\nno_smart_dupes=2\npause_on_pwrar=1\nignore_samples=1\npar2_threads=4\nno_series_dupes=9\npre_check=invalid\npre_script=unsafe\ninet_exposure=5";
    let preview = api
        .post_form_json("mode=migrate_preview", &[("ini_text", ini)])
        .await;
    let switches = preview["switches"].as_array().unwrap();
    assert_eq!(switches.len(), 8);
    assert!(switches
        .iter()
        .any(|s| s["name"] == "min_free_space_bytes" && s["incoming"] == 1536 << 20));
    let apply = api
        .post_form_json(
            "mode=migrate_apply",
            &[("ini_text", ini), ("import_switches", "1")],
        )
        .await;
    assert_eq!(apply["imported"]["switches"], 8);
    let cfg = api.engine.config_snapshot();
    assert_eq!(cfg.complete_free, 777);
    assert_eq!(cfg.min_free_space_bytes, 1536 << 20);
    assert_eq!(cfg.no_series_dupes, DupAction::Tag);
    assert!(cfg.pre_check);
    assert_eq!(cfg.no_dupes, DupAction::Ignore);
    assert_eq!(cfg.no_smart_dupes, DupAction::Pause);
    assert_eq!(cfg.pause_on_pwrar, EncryptedArchivePolicy::Pause);
    assert_eq!(
        (
            cfg.watch_dir_scan_secs,
            cfg.propagation_delay_mins,
            cfg.ignore_samples,
            cfg.par2_threads
        ),
        (7, 45, 1, 4)
    );
    let ini = "[misc]\ndownload_free=bogus\ncomplete_free=512M";
    let apply = api
        .post_form_json(
            "mode=migrate_apply",
            &[("ini_text", ini), ("import_switches", "1")],
        )
        .await;
    assert_eq!(apply["imported"]["switches"], 1);
    let cfg = api.engine.config_snapshot();
    assert_eq!(cfg.min_free_space_bytes, 1536 << 20);
    assert_eq!(cfg.complete_free, 512 << 20);
}

#[tokio::test]
async fn test_migrate_csv_and_logging_preview_match_apply() {
    let api = harness_with_config(|cfg| {
        cfg.history_retention = "days:60".into();
        cfg.logging.api_logging = false;
    })
    .await;
    let ini = "[misc]\ncleanup_list=*.tmp, \"a,b.jpg\"\nquick_check_ext_ignore=.NFO,.srr\napi_logging=yes\nhistory_retention_option=number-archive";
    let preview = api
        .post_form_json("mode=migrate_preview", &[("ini_text", ini)])
        .await;
    assert_eq!(preview["switches"].as_array().unwrap().len(), 3);
    assert!(!api.engine.config_snapshot().logging.api_logging);
    let apply = api
        .post_form_json(
            "mode=migrate_apply",
            &[("ini_text", ini), ("import_switches", "1")],
        )
        .await;
    assert_eq!(apply["imported"]["switches"], 3);
    let cfg = api.engine.config_snapshot();
    assert_eq!(cfg.cleanup_list, ["*.tmp", "a,b.jpg"]);
    assert_eq!(cfg.quick_check_ext_ignore, ["nfo", "srr"]);
    assert!(cfg.logging.api_logging);
    assert_eq!(cfg.history_retention, "days:60");
}

#[tokio::test]
async fn migrate_checks_partial_quota_against_live_period_and_reports_restart() {
    let api = harness_with_config(|cfg| {
        cfg.quota_period = QuotaPeriod::Week;
        cfg.quota_day = "2".into();
        cfg.tray_icon = false;
    })
    .await;
    let ini = "[misc]\nquota_day = 15\ntray_icon = 1\n";
    for mode in ["migrate_preview", "migrate_apply"] {
        let res = api
            .post_form_json(
                &format!("mode={mode}"),
                &[("ini_text", ini), ("import_switches", "1")],
            )
            .await;
        assert_eq!(res["status"], true);
        assert!(res["warnings"].to_string().contains("quota_day"));
        if mode == "migrate_preview" {
            assert!(!res["switches"].to_string().contains("quota_day"));
        } else {
            assert_eq!(res["restart_required"], true);
        }
    }
    assert_eq!(api.engine.config_snapshot().quota_day, "2");
}

#[tokio::test]
async fn migrate_nzbget_conf_preserves_directories_and_requires_explicit_disabled_automation() {
    let api = harness_with_config(|cfg| {
        cfg.categories.push(nzbrush_core::config::CategoryConfig {
            name: "Movies".to_owned(),
            dir: "my-films".to_owned(),
            ..Default::default()
        })
    })
    .await;
    let before = api.engine.config_snapshot();
    let text = "InterDir=/old/download\nDestDir=/old/completed\nControlPassword=CONTROL_SECRET\nServer2.Host=news.example.test\nServer2.Password=SERVER_SECRET\nCategory1.Name=Movies\nCategory1.DestDir=/old/movies\nCategory1.Aliases=film\nFeed1.Name=Films\nFeed1.URL=https://example.test/rss?token=RSS_SECRET\nTask1.Time=13:40\nTask1.Command=PauseDownload\nDownloadRate=1024\nParTimeLimit=20\n";
    let part = multipart::Part::bytes(text.as_bytes()).file_name("nzbget.conf");
    let form = multipart::Form::new().part("ini_file", part);
    let preview = api.post_multipart_resp("mode=migrate_preview", form).await;
    assert_eq!(preview.status(), 200);
    let json = preview.text().await.unwrap();
    for private in ["CONTROL_SECRET", "SERVER_SECRET", "RSS_SECRET", "/old/"] {
        assert!(!json.contains(private));
    }
    let preview: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(preview["format"], "nzbget");
    assert_eq!(preview["rss_feeds"], 1);
    assert_eq!(preview["schedules"], 1);
    assert_eq!(preview["categories"][0]["dir"], "my-films");
    assert_eq!(
        api.engine.config_snapshot().servers.len(),
        before.servers.len()
    );
    let default = api
        .post_form_json("mode=migrate_apply", &[("ini_text", text)])
        .await;
    assert_eq!(default["imported"]["servers"], 1);
    assert_eq!(default["imported"]["rss_feeds"], 0);
    assert_eq!(default["imported"]["schedules"], 0);
    let params = [
        ("ini_text", text),
        ("import_rss", "1"),
        ("import_schedules", "1"),
        ("import_switches", "1"),
        ("overwrite_existing", "1"),
    ];
    let result = api.post_form_json("mode=migrate_apply", &params).await;
    assert_eq!(result["imported"]["rss_feeds"], 1);
    assert_eq!(result["imported"]["schedules"], 1);
    let cfg = api.engine.config_snapshot();
    assert_eq!(cfg.download_dir, before.download_dir);
    assert_eq!(cfg.complete_dir, before.complete_dir);
    assert_eq!(
        cfg.categories
            .iter()
            .find(|c| c.name == "Movies")
            .unwrap()
            .dir,
        "my-films"
    );
    assert_eq!(cfg.bandwidth_limit_bps, 1024 * 1024);
    assert_eq!(cfg.par2_time_limit_secs, 1200);
    assert!(!cfg.rss_feeds[0].enabled);
    assert!(!cfg.schedules[0].enabled);
    let again = api.post_form_json("mode=migrate_apply", &params[..4]).await;
    assert_eq!(again["skipped"]["rss_feeds"], 1);
    assert_eq!(again["skipped"]["schedules"], 1);
}
