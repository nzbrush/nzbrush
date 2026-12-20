use super::secrets_and_backups::{
    assert_no_sentinel_in_bytes, assert_no_sentinel_in_db_and_wal, assert_no_sentinel_in_file,
    wait_for_job_status, MockHardeningServer, SENTINEL_FAIL_SECRET, SENTINEL_SECRET,
};
use super::{sample_nzb, TestApiHarness};
use crate::ApiState;
use axum::{
    http::{header, StatusCode},
    response::IntoResponse,
    routing::get,
    Router,
};
use nzbrush_core::config::{Config, RssFeedConfig, RssFilterAction, RssFilterRule};
use nzbrush_core::state::JobStatus;
use nzbrush_engine::engine::NzbEngine;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::sync::Notify;

#[tokio::test]
async fn test_p1_03_signed_external_urls_and_rss_never_leak_to_db_wal_or_backup() {
    let srv = MockHardeningServer::spawn(false).await;
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("nzbrush.toml");
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    cfg.nzb_key = "test-nzb-key".into();
    cfg.save_toml(&cfg_path).unwrap();

    let engine = NzbEngine::with_config_path(cfg, cfg_path.clone()).unwrap();
    let api = TestApiHarness::from_state(tmp, ApiState::new(engine)).await;

    let matrix: Vec<(String, &str, Vec<&str>)> = vec![
        (
            format!(
                "{}/get?sig=SENTINEL_SIG_ALPHA99&expires=1799999999",
                srv.base_url
            ),
            "/get?sig=SENTINEL_SIG_ALPHA99&expires=1799999999",
            vec!["SENTINEL_SIG_ALPHA99"],
        ),
        (
            format!(
                "{}/get?h=SENTINEL_H_BETA88&i=999&t=1799999999",
                srv.base_url
            ),
            "/get?h=SENTINEL_H_BETA88&i=999&t=1799999999",
            vec!["SENTINEL_H_BETA88"],
        ),
        (
            format!(
                "{}/get?X-Amz-Signature=SENTINEL_AMZ_SIG77&X-Amz-Credential=SENTINEL_CRED_66",
                srv.base_url
            ),
            "/get?X-Amz-Signature=SENTINEL_AMZ_SIG77&X-Amz-Credential=SENTINEL_CRED_66",
            vec!["SENTINEL_AMZ_SIG77", "SENTINEL_CRED_66"],
        ),
        (
            format!(
                "{}/get?api%5Fkey=SENTINEL_ENC_KEY55&custom=SENTINEL_CUSTOM%2BVAL44",
                srv.base_url
            ),
            "/get?api%5Fkey=SENTINEL_ENC_KEY55&custom=SENTINEL_CUSTOM%2BVAL44",
            vec![
                "SENTINEL_ENC_KEY55",
                "SENTINEL_CUSTOM+VAL44",
                "SENTINEL_CUSTOM%2BVAL44",
                "SENTINEL_CUSTOM",
            ],
        ),
        (
            format!(
                "{}/dl/SENTINEL_PATH_TOKEN_AABBCCDDEEFF00112233/release.nzb",
                srv.base_url
            ),
            "/dl/SENTINEL_PATH_TOKEN_AABBCCDDEEFF00112233/release.nzb",
            vec![
                "SENTINEL_PATH_TOKEN_AABBCCDDEEFF00112233",
                "SENTINEL_PATH_TOKEN",
            ],
        ),
    ];

    let mut all_sentinels: Vec<&str> = vec![
        "SENTINEL_RSS_SIG_111",
        "SENTINEL_RSS_H_222",
        "SENTINEL_RSS_CUSTOM+333",
        "SENTINEL_RSS_CUSTOM%2B333",
        "SENTINEL_RSS_CUSTOM",
        "SENTINEL_RSS_PATH_TOKEN_AABBCCDDEEFF001122",
        "SENTINEL_RSS_PATH_TOKEN",
        "SENTINEL_RSS_GUID_SIG_444",
        SENTINEL_FAIL_SECRET,
    ];

    // 1. Submit all 5 external signed URL shapes via mode=addurl and verify outbound fetches receive
    //    the exact original full signed URLs.
    for (idx, (full_url, expected_path_and_query, sentinels)) in matrix.iter().enumerate() {
        all_sentinels.extend(sentinels.iter().copied());
        let resp = api
            .post_form_json("mode=addurl", &[("name", full_url.as_str())])
            .await;
        assert_eq!(resp["status"], true, "matrix[{idx}] addurl failed: {resp}");
        let nzo_id = resp["nzo_ids"][0].as_str().unwrap().to_string();
        assert!(
            wait_for_job_status(&api.engine, &nzo_id, JobStatus::Queued).await,
            "matrix[{idx}] signed URL fetch should reach Queued"
        );
        let recorded = srv.recorded();
        assert!(
            recorded.iter().any(|u| u == expected_path_and_query),
            "matrix[{idx}] mock server must receive exact original signed URL '{expected_path_and_query}', got: {recorded:?}"
        );
    }

    // 2. Poll an RSS feed whose item URL and GUID carry non-standard signed params & opaque path token,
    //    then re-evaluate to verify SecretStore resolution still sends the exact signed URL!
    let rss_feed_url = format!("{}/rss_signed", srv.base_url);
    let set_rss = api
        .post_form_json(
            "mode=set_rss",
            &[
                ("name", "signed-rss"),
                ("uris", rss_feed_url.as_str()),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(set_rss["status"], true);

    let rss_now = api
        .post_form_json("mode=rss_now", &[("name", "signed-rss")])
        .await;
    assert_eq!(rss_now["status"], true);

    // Re-evaluate stored RSS item with an Accept rule and verify the exact signed URL is fetched.
    srv.clear_recorded();
    api.engine
        .save_rss_feed_atomic(RssFeedConfig {
            name: "signed-rss".into(),
            uri: rss_feed_url,
            uris: Vec::new(),
            enabled: true,
            category: None,
            pp: None,
            script: None,
            priority: None,
            filters: vec![RssFilterRule {
                dupe_mode: None,
                dupe_score: None,
                action: RssFilterAction::Accept,
                pattern: "SignedRssRelease".into(),
                category: None,
                pp: None,
                script: None,
                priority: None,
                enabled: true,
            }],
            dupe_by_media: false,
            dupe_score: 0,
            poll_minutes: 0,
            download_initial: false,
            category_source: Default::default(),
            is_cart: false,
            cert_verification: true,
            feed_script: None,
            allow_duplicates: false,
        })
        .unwrap();
    let added = api.engine.reevaluate_rss_feed("signed-rss").await.unwrap();
    assert_eq!(
        added.len(),
        1,
        "re-evaluated signed RSS item should enqueue cleanly from SecretStore"
    );
    let expected_rss_uri =
        "/get?sig=SENTINEL_RSS_SIG_111&h=SENTINEL_RSS_H_222&custom=SENTINEL_RSS_CUSTOM%2B333";
    assert!(
        srv.recorded().iter().any(|u| u == expected_rss_uri),
        "RSS re-evaluation must send exact signed URL '{expected_rss_uri}', got: {:?}",
        srv.recorded()
    );

    // 3. Assert ZERO occurrences of ANY sentinel in live SQLite .db, live -wal, and exported backup!
    assert_no_sentinel_in_db_and_wal(
        "p1-03 live sqlite",
        api.engine.state_db_path(),
        &all_sentinels,
    );

    let admin_dir = api.engine.config_snapshot().admin_dir;
    let db_backup = admin_dir.join("p1_03_export.db");
    let bk_resp = api
        .post_form_json("mode=backup", &[("value", "p1_03_export.db")])
        .await;
    assert_eq!(bk_resp["status"], true);
    assert_eq!(bk_resp["redacted"], true);
    assert_no_sentinel_in_file("p1-03 sqlite backup", &db_backup, &all_sentinels);
}

#[tokio::test]
async fn test_p2_01_archive_passwords_protected_in_db_wal_backup_and_recovered_on_restart() {
    use nzbrush_core::state::{HistoryRecord, StateStore};

    let srv = MockHardeningServer::spawn(true).await;
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("nzbrush.toml");
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    cfg.nzb_key = "test-nzb-key".into();
    cfg.save_toml(&cfg_path).unwrap();

    let pw_addurl = "SENTINEL_ARCHIVE_PW_ADDURL_9012!+Key";
    let pw_addfile = "SENTINEL_ARCHIVE_PW_ADDFILE_8123!+Key";
    let pw_indexer = "SENTINEL_INDEXER_PW_HDR_7234!+Key";
    let pw_history = "SENTINEL_HISTORY_PW_REC_6345!+Key";
    let all_pw_sentinels = [pw_addurl, pw_addfile, pw_indexer, pw_history];

    let (addurl_nzo, addfile_nzo, db_backup_path, state_db_path) = {
        let engine = NzbEngine::with_config_path(cfg, cfg_path.clone()).unwrap();
        let api =
            TestApiHarness::from_state(TempDir::new().unwrap(), ApiState::new(Arc::clone(&engine)))
                .await;

        // 1. Submit archive password via mode=addurl (stays in Fetching placeholder + pending_fetches).
        let fetch_url = format!("{}/get?sig=SignedFetch99", srv.base_url);
        let url_resp = api
            .post_form_json(
                "mode=addurl",
                &[("name", fetch_url.as_str()), ("password", pw_addurl)],
            )
            .await;
        assert_eq!(url_resp["status"], true);
        let addurl_nzo = url_resp["nzo_ids"][0].as_str().unwrap().to_string();

        // 2. Submit archive password via mode=addfile (live job) + indexer header password + history row.
        let part = reqwest::multipart::Part::bytes(sample_nzb().into_bytes())
            .file_name("protected_archive.nzb")
            .mime_str("application/x-nzb")
            .unwrap();
        let form = reqwest::multipart::Form::new()
            .part("nzbfile", part)
            .text("password", pw_addfile);
        let file_resp: serde_json::Value = api
            .client
            .post(api.url("mode=addfile"))
            .multipart(form)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(file_resp["status"], true);
        let addfile_nzo = file_resp["nzo_ids"][0].as_str().unwrap().to_string();

        let store_handle = StateStore::open_with_secret_store(
            engine.state_db_path(),
            Arc::clone(engine.secret_store()),
        )
        .unwrap();
        store_handle
            .set_job_indexer_password(&addfile_nzo, pw_indexer)
            .unwrap();
        let hist = HistoryRecord {
            nzo_id: "hist_pw_p2_01".into(),
            name: "ProtectedHist".into(),
            nzb_name: "protected_archive.nzb".into(),
            category: "*".into(),
            pp: "D".into(),
            script: "Default".into(),
            status: "Completed".into(),
            fail_message: String::new(),
            bytes: 1024,
            storage: String::new(),
            path: String::new(),
            completed: 1_700_000_000,
            download_time: 1,
            postproc_time: 1,
            archived: false,
            stage_log: Vec::new(),
            retry_count: 0,
            password: Some(pw_history.into()),
            failure_url: None,
            content_hash: "hash_p2_01".into(),
            perf_telemetry: None,
            stage_timings: None,
        };
        engine.upsert_history_record(&hist).unwrap();

        // 3. Export SQLite backup before shutdown.
        let admin_dir = engine.config_snapshot().admin_dir;
        let db_backup = admin_dir.join("p2_01_export.db");
        let bk_resp = api
            .post_form_json("mode=backup", &[("value", "p2_01_export.db")])
            .await;
        assert_eq!(bk_resp["status"], true);
        assert_eq!(bk_resp["redacted"], true);

        engine.request_shutdown();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let db_path = engine.state_db_path().to_path_buf();
        assert_no_sentinel_in_db_and_wal("p2-01 live sqlite", &db_path, &all_pw_sentinels);
        assert_no_sentinel_in_file("p2-01 sqlite backup", &db_backup, &all_pw_sentinels);

        (addurl_nzo, addfile_nzo, db_backup, db_path)
    };

    // 4. Reopen NzbEngine on the same admin_dir (restart recovery) and verify exact plaintext
    //    passwords are recovered transparently (and never "sec:...").
    let reloaded = Config::load_toml(&cfg_path).unwrap();
    let engine2 = NzbEngine::with_config_path(reloaded, cfg_path.clone()).unwrap();

    let rec_url_job = engine2.get_job(&addurl_nzo).unwrap().unwrap();
    assert_eq!(rec_url_job.password.as_deref(), Some(pw_addurl));

    let rec_file_job = engine2.get_job(&addfile_nzo).unwrap().unwrap();
    assert_eq!(rec_file_job.password.as_deref(), Some(pw_addfile));

    let reopened_store = StateStore::open_with_secret_store(
        engine2.state_db_path(),
        Arc::clone(engine2.secret_store()),
    )
    .unwrap();
    assert_eq!(
        reopened_store
            .get_job_indexer_password(&addfile_nzo)
            .unwrap()
            .as_deref(),
        Some(pw_indexer)
    );

    let hist_list = engine2.list_history(false, false, None, None).unwrap();
    let rec_hist = hist_list
        .iter()
        .find(|h| h.nzo_id == "hist_pw_p2_01")
        .expect("reopened history row");
    assert_eq!(rec_hist.password.as_deref(), Some(pw_history));

    // 5. Verify both an exported backup AND a raw DB opened without the matching SecretStore
    //    return None instead of leaking raw "sec:<uuid>" references.
    let backup_store = StateStore::open(&db_backup_path).unwrap();
    assert_eq!(
        backup_store
            .get_job(&addfile_nzo)
            .unwrap()
            .unwrap()
            .password,
        None
    );
    assert_eq!(
        backup_store.get_job_indexer_password(&addfile_nzo).unwrap(),
        None
    );
    assert_eq!(
        backup_store
            .get_history_item("hist_pw_p2_01")
            .unwrap()
            .unwrap()
            .password,
        None
    );

    let orphan_dir = TempDir::new().unwrap();
    let orphan_ss = Arc::new(nzbrush_core::SecretStore::open(orphan_dir.path()).unwrap());
    let orphan_store = StateStore::open_with_secret_store(&state_db_path, orphan_ss).unwrap();
    assert_eq!(
        orphan_store
            .get_job(&addfile_nzo)
            .unwrap()
            .unwrap()
            .password,
        None
    );
    assert_eq!(
        orphan_store.get_job_indexer_password(&addfile_nzo).unwrap(),
        None
    );
    assert_eq!(
        orphan_store
            .get_history_item("hist_pw_p2_01")
            .unwrap()
            .unwrap()
            .password,
        None
    );
}

#[tokio::test]
async fn test_p1_02_mixed_apikey_and_signature_download_url_protected_in_db_wal_and_backup() {
    const MIXED_SIG: &str = "SENTINEL_MIXED_SIG_998877";
    const MIXED_H: &str = "SENTINEL_MIXED_H_665544";
    let sentinels = [SENTINEL_SECRET, MIXED_SIG, MIXED_H];

    // Spawn a local mock Newznab server returning a mixed download URL containing BOTH
    // `apikey=<indexer_key>` AND independent signature params (`sig` + `h`), gated on `/api?t=get`.
    let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
    let nzb_gate = Arc::new(Notify::new());
    let block_nzb = Arc::new(std::sync::atomic::AtomicBool::new(true));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let base_bg = base_url.clone();
    let rec_bg = Arc::clone(&recorded);
    let gate_bg = Arc::clone(&nzb_gate);
    let block_bg = Arc::clone(&block_nzb);

    let srv_handle = tokio::spawn(async move {
        let app = Router::new().route(
            "/api",
            get(move |req: axum::extract::Request| {
                let base = base_bg.clone();
                let rec = Arc::clone(&rec_bg);
                let gate = Arc::clone(&gate_bg);
                let block = Arc::clone(&block_bg);
                async move {
                    let uri = req.uri().to_string();
                    rec.lock().push(uri);
                    let query = req.uri().query().unwrap_or("");
                    let params: HashMap<String, String> =
                        url::form_urlencoded::parse(query.as_bytes())
                            .map(|(k, v)| (k.into_owned(), v.into_owned()))
                            .collect();
                    if params.get("t").map(String::as_str) == Some("get") {
                        if block.load(std::sync::atomic::Ordering::SeqCst) {
                            gate.notified().await;
                        }
                        return (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/x-nzb")],
                            sample_nzb(),
                        )
                            .into_response();
                    }
                    let apikey = params.get("apikey").map(String::as_str).unwrap_or("");
                    let enc_key: String =
                        url::form_urlencoded::byte_serialize(apikey.as_bytes()).collect();
                    let dl_url = format!(
                        "{base}/api?t=get&amp;id=99&amp;apikey={enc_key}&amp;sig={MIXED_SIG}&amp;h={MIXED_H}"
                    );
                    let guid_url = format!(
                        "{base}/details/99?apikey={enc_key}&amp;sig={MIXED_SIG}&amp;h={MIXED_H}"
                    );
                    let xml = format!(
                        r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:newznab="http://www.newznab.com/DTD/2010/feeds/attributes/">
  <channel>
    <item>
      <title>Mixed.Signed.Release.1080p</title>
      <guid isPermaLink="true">{guid_url}</guid>
      <link>{dl_url}</link>
      <enclosure url="{dl_url}" length="61440" type="application/x-nzb" />
      <newznab:attr name="category" value="2000" />
    </item>
  </channel>
</rss>"#
                    );
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/xml")],
                        xml,
                    )
                        .into_response()
                }
            }),
        );
        let _ = axum::serve(listener, app).await;
    });

    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("nzbrush.toml");
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    cfg.search_enabled = true;
    cfg.proxy.no_proxy = vec!["*".into()];
    cfg.save_toml(&cfg_path).unwrap();

    let engine = NzbEngine::with_config_path(cfg, cfg_path).unwrap();
    let api = TestApiHarness::from_state(tmp, ApiState::new(Arc::clone(&engine))).await;

    api.post_form_json(
        "mode=set_indexer",
        &[
            ("name", "idx-mixed"),
            ("url", &format!("{base_url}/api")),
            ("api_key", SENTINEL_SECRET),
            ("enabled", "1"),
        ],
    )
    .await;

    // 1. Search returns mixed URL item; response must NOT leak indexer key or independent sig/h.
    let search_json = api.get_json("mode=search_indexers&q=mixed").await;
    assert_no_sentinel_in_bytes(
        "p1-02 search response",
        search_json.to_string().as_bytes(),
        &sentinels,
    );
    let download_token = search_json["search"]["items"][0]["download_token"]
        .as_str()
        .expect("expected download_token")
        .to_string();

    // 2. Redeem token -> enqueue fetch (stays pending in SQLite + WAL while server blocks on gate).
    let add_json = api
        .post_form_json("mode=addurl", &[("download_token", &download_token)])
        .await;
    assert_eq!(add_json["status"], true);
    let nzo_id = add_json["nzo_ids"][0].as_str().unwrap().to_string();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 3. Export SQLite backup while fetch is pending and audit live .db, -wal, AND backup bytes.
    let admin_dir = engine.config_snapshot().admin_dir;
    let pending_backup = admin_dir.join("p1_02_pending_backup.db");
    let bk_resp = api
        .post_form_json("mode=backup", &[("value", "p1_02_pending_backup.db")])
        .await;
    assert_eq!(bk_resp["status"], true);
    assert_eq!(bk_resp["redacted"], true);

    assert_no_sentinel_in_db_and_wal("p1-02 pending sqlite", engine.state_db_path(), &sentinels);
    assert_no_sentinel_in_file("p1-02 pending backup", &pending_backup, &sentinels);

    // 4. Unblock download -> verify outbound request receives exact full params (apikey + sig + h)
    //    and downloads cleanly without modifying the indexer.
    block_nzb.store(false, std::sync::atomic::Ordering::SeqCst);
    nzb_gate.notify_waiters();
    assert!(
        wait_for_job_status(&engine, &nzo_id, JobStatus::Queued).await,
        "mixed signed indexer download must succeed cleanly when indexer is unchanged"
    );

    let dl_uri = recorded
        .lock()
        .iter()
        .find(|u| u.contains("t=get"))
        .cloned()
        .expect("expected outbound t=get request");
    let parsed_dl = url::Url::parse(&format!("{base_url}{dl_uri}")).unwrap();
    let pairs: HashMap<String, String> = parsed_dl.query_pairs().into_owned().collect();
    assert_eq!(pairs.get("t").map(String::as_str), Some("get"));
    assert_eq!(pairs.get("id").map(String::as_str), Some("99"));
    assert_eq!(
        pairs.get("apikey").map(String::as_str),
        Some(SENTINEL_SECRET)
    );
    assert_eq!(pairs.get("sig").map(String::as_str), Some(MIXED_SIG));
    assert_eq!(pairs.get("h").map(String::as_str), Some(MIXED_H));

    // 5. Post-download live .db, -wal, and backup remain 100% sentinel-free.
    let post_backup = admin_dir.join("p1_02_post_backup.db");
    let bk_post = api
        .post_form_json("mode=backup", &[("value", "p1_02_post_backup.db")])
        .await;
    assert_eq!(bk_post["status"], true);
    assert_no_sentinel_in_db_and_wal("p1-02 post sqlite", engine.state_db_path(), &sentinels);
    assert_no_sentinel_in_file("p1-02 post backup", &post_backup, &sentinels);

    srv_handle.abort();
}

#[tokio::test]
async fn test_p2_01_nzb_xml_meta_password_protected_in_db_wal_and_backup() {
    use nzbrush_core::state::StateStore;

    const META_PW: &str = "SENTINEL_NZB_META_PW_88412!+Secret";
    let sentinels = [META_PW];
    let nzb_with_meta_pw = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <head>
    <meta type="title">MetaPwRelease</meta>
    <meta type="password">{META_PW}</meta>
  </head>
  <file poster="poster@example.com" date="1700000000" subject="MetaPwRelease &quot;payload.rar&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments>
      <segment bytes="1024" number="1">meta-pw-seg-1@example.com</segment>
    </segments>
  </file>
</nzb>"#
    );

    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("nzbrush.toml");
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    cfg.save_toml(&cfg_path).unwrap();

    let (nzo_id, db_backup_path, state_db_path) = {
        let engine = NzbEngine::with_config_path(cfg, cfg_path.clone()).unwrap();
        let api =
            TestApiHarness::from_state(TempDir::new().unwrap(), ApiState::new(Arc::clone(&engine)))
                .await;

        let part = reqwest::multipart::Part::bytes(nzb_with_meta_pw.into_bytes())
            .file_name("meta_pw_release.nzb")
            .mime_str("application/x-nzb")
            .unwrap();
        let form = reqwest::multipart::Form::new().part("nzbfile", part);
        let resp: serde_json::Value = api
            .client
            .post(api.url("mode=addfile"))
            .multipart(form)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resp["status"], true);
        let nzo_id = resp["nzo_ids"][0].as_str().unwrap().to_string();

        let admin_dir = engine.config_snapshot().admin_dir;
        let db_backup = admin_dir.join("p2_01_meta_pw_backup.db");
        let bk_resp = api
            .post_form_json("mode=backup", &[("value", "p2_01_meta_pw_backup.db")])
            .await;
        assert_eq!(bk_resp["status"], true);
        assert_eq!(bk_resp["redacted"], true);

        let db_path = engine.state_db_path().to_path_buf();
        assert_no_sentinel_in_db_and_wal("p2-01 meta live sqlite", &db_path, &sentinels);
        assert_no_sentinel_in_file("p2-01 meta sqlite backup", &db_backup, &sentinels);

        engine.request_shutdown();
        tokio::time::sleep(Duration::from_millis(50)).await;
        (nzo_id, db_backup, db_path)
    };

    // Reopen NzbEngine + StateStore: verify get_job and get_job_nzb_xml recover exact META_PW.
    let reloaded = Config::load_toml(&cfg_path).unwrap();
    let engine2 = NzbEngine::with_config_path(reloaded, cfg_path).unwrap();
    assert_eq!(
        engine2
            .get_job(&nzo_id)
            .unwrap()
            .unwrap()
            .password
            .as_deref(),
        Some(META_PW)
    );
    let reopened_store = StateStore::open_with_secret_store(
        engine2.state_db_path(),
        Arc::clone(engine2.secret_store()),
    )
    .unwrap();
    let resolved_xml = reopened_store.get_job_nzb_xml(&nzo_id).unwrap().unwrap();
    assert_eq!(
        nzbrush_core::nzb::extract_nzb_meta_password(&resolved_xml).as_deref(),
        Some(META_PW)
    );

    // Exported backup AND unattached raw DB must NEVER return "sec:..." as a password.
    let backup_store = StateStore::open(&db_backup_path).unwrap();
    let backup_xml = backup_store.get_job_nzb_xml(&nzo_id).unwrap().unwrap();
    assert!(nzbrush_core::nzb::extract_nzb_meta_passwords(&backup_xml).is_empty());
    assert!(!backup_xml.contains("sec:"));
    assert_eq!(
        nzbrush_core::nzb::parse_nzb(backup_xml.as_bytes(), false)
            .unwrap()
            .document
            .files
            .len(),
        1
    );

    let raw_store = StateStore::open(&state_db_path).unwrap();
    let raw_xml = raw_store.get_job_nzb_xml(&nzo_id).unwrap().unwrap();
    assert!(nzbrush_core::nzb::extract_nzb_meta_passwords(&raw_xml).is_empty());
    assert!(!raw_xml.contains("sec:"));
}

#[tokio::test]
async fn auto_backup_config_validation_status_and_manual_run_api() {
    let api = TestApiHarness::with_custom_state(|_| {}).await;

    // 1. Default get_config exposes all 5 auto_backup_* misc keys.
    let cfg_resp = api.get_json("mode=get_config&section=misc").await;
    let misc = &cfg_resp["config"]["misc"];
    assert_eq!(misc["auto_backup_enabled"], false);
    assert_eq!(misc["auto_backup_interval"], "daily");
    assert_eq!(misc["auto_backup_retention"], 7);
    assert_eq!(misc["auto_backup_include_config"], true);
    assert_eq!(misc["auto_backup_include_state_db"], true);

    // 2. Strict validation rejects invalid interval & out-of-range retention with HTTP 400
    //    and rolls back batch updates atomically.
    for (kw, bad_val) in [
        ("auto_backup_retention", "0"),
        ("auto_backup_retention", "366"),
        ("auto_backup_retention", "999"),
        ("auto_backup_retention", "not-a-number"),
        ("auto_backup_interval", "hourly"),
        ("auto_backup_interval", ""),
    ] {
        let resp = api
            .post_form_resp(
                "mode=set_config",
                &[("section", "misc"), ("keyword", kw), ("value", bad_val)],
            )
            .await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for {kw}={bad_val}"
        );
    }

    // Batch with a valid change followed by an invalid retention MUST roll back completely.
    let bad_batch = serde_json::json!([
        ["auto_backup_enabled", "1"],
        ["auto_backup_interval", "weekly"],
        ["auto_backup_retention", "0"]
    ])
    .to_string();
    let batch_err = api
        .post_form_resp(
            "mode=set_config",
            &[
                ("section", "misc"),
                ("keyword", "batch"),
                ("value", &bad_batch),
            ],
        )
        .await;
    assert_eq!(batch_err.status(), StatusCode::BAD_REQUEST);
    let after_rollback = api.get_json("mode=get_config&section=misc").await;
    assert_eq!(
        after_rollback["config"]["misc"]["auto_backup_enabled"],
        false
    );
    assert_eq!(
        after_rollback["config"]["misc"]["auto_backup_interval"],
        "daily"
    );
    assert_eq!(after_rollback["config"]["misc"]["auto_backup_retention"], 7);

    // 3. Valid batch save updates all 5 keys atomically.
    let good_batch = serde_json::json!([
        ["auto_backup_enabled", "1"],
        ["auto_backup_interval", "weekly"],
        ["auto_backup_retention", "2"],
        ["auto_backup_include_config", "1"],
        ["auto_backup_include_state_db", "1"]
    ])
    .to_string();
    let batch_ok = api
        .post_form_json(
            "mode=set_config",
            &[
                ("section", "misc"),
                ("keyword", "batch"),
                ("value", &good_batch),
            ],
        )
        .await;
    assert_eq!(batch_ok["status"], true);

    // 4. Auth checks for auto_backup_status (GET/POST, admin only, NZB-only -> 403).
    assert_eq!(
        api.raw_get("mode=auto_backup_status")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        api.raw_get("mode=auto_backup_status&apikey=test-nzb-key")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    let status_get = api.get_json("mode=auto_backup_status").await;
    assert_eq!(status_get["status"], true);
    assert_eq!(status_get["auto_backup"]["enabled"], true);
    assert_eq!(status_get["auto_backup"]["interval"], "weekly");
    assert_eq!(status_get["auto_backup"]["retention_count"], 2);
    assert!(status_get["auto_backup"]["last_run_at"].is_null());
    assert!(status_get["auto_backup"]["next_due_at"].is_i64());
    assert_eq!(
        status_get["auto_backup"]["files"].as_array().unwrap().len(),
        0
    );
    let status_post = api.post_form_json("mode=auto_backup_status", &[]).await;
    assert_eq!(status_post["status"], true);

    // 5. Auth & method checks for run_auto_backup (POST-only -> 405 on GET, NZB-only -> 403, anonymous -> 401).
    assert_eq!(
        api.raw_post("mode=run_auto_backup")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        api.raw_post("mode=run_auto_backup&apikey=test-nzb-key")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        api.raw_get("mode=run_auto_backup&apikey=test-api-key")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::METHOD_NOT_ALLOWED
    );

    // 6. POST run_auto_backup succeeds, writes redacted config + scrubbed DB, and updates status.
    let run1 = api.post_form_json("mode=run_auto_backup", &[]).await;
    assert_eq!(run1["status"], true);
    assert!(run1["report"]["config_backup"]["filename"]
        .as_str()
        .unwrap()
        .starts_with("auto_config_"));
    assert!(run1["report"]["state_db_backup"]["filename"]
        .as_str()
        .unwrap()
        .starts_with("auto_state_"));
    assert!(run1["auto_backup"]["last_run_at"].is_i64());
    assert_eq!(run1["auto_backup"]["files"].as_array().unwrap().len(), 2);

    // Verify backup files are redacted (no API key / NZB key).
    let bdir = Path::new(run1["report"]["backup_dir"].as_str().unwrap());
    let cfg_bk = bdir.join(
        run1["report"]["config_backup"]["filename"]
            .as_str()
            .unwrap(),
    );
    let cfg_bk_text = std::fs::read_to_string(&cfg_bk).unwrap();
    assert!(!cfg_bk_text.contains("test-api-key"));
    assert!(!cfg_bk_text.contains("test-nzb-key"));

    // 7. When both targets are disabled, run_auto_backup returns 400 Bad Request.
    let disable_targets = serde_json::json!([
        ["auto_backup_include_config", "0"],
        ["auto_backup_include_state_db", "0"]
    ])
    .to_string();
    api.post_form_json(
        "mode=set_config",
        &[
            ("section", "misc"),
            ("keyword", "batch"),
            ("value", &disable_targets),
        ],
    )
    .await;
    let none_resp = api.post_form_resp("mode=run_auto_backup", &[]).await;
    assert_eq!(none_resp.status(), StatusCode::BAD_REQUEST);

    // 8. When config_lock is enabled, run_auto_backup returns 403 while auto_backup_status still works.
    api.engine.update_config(|c| c.config_lock = true);
    let locked_run = api.post_form_resp("mode=run_auto_backup", &[]).await;
    assert_eq!(locked_run.status(), StatusCode::FORBIDDEN);
    let locked_status = api.get_json("mode=auto_backup_status").await;
    assert_eq!(locked_status["status"], true);
}
