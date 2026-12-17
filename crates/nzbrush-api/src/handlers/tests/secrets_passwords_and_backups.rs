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
                action: RssFilterAction::Accept,
                pattern: "SignedRssRelease".into(),
                category: None,
                pp: None,
                script: None,
                priority: None,
                enabled: true,
            }],
            is_cart: false,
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

#[tokio::test]
async fn auto_backup_download_and_restore_closed_loop_security_and_conflict_guard() {
    use nzbrush_core::config::{QuotaPeriod, ServerConfig};
    use nzbrush_core::state::HistoryRecord;
    use nzbrush_engine::engine::AddJobOptions;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let api = TestApiHarness::with_custom_state(|st| {
        st.engine.update_config(|cfg| {
            cfg.auto_backup.enabled = true;
            cfg.auto_backup.include_config = true;
            cfg.auto_backup.include_state_db = true;
            cfg.quota_period = QuotaPeriod::Day;
            cfg.quota_size_bytes = 10_000;
        });
    })
    .await;

    // Seed live DB with a queued job, a job stuck in Downloading (to verify queue_repair on restore),
    // a history entry, and recorded quota usage.
    let job_a = api
        .engine
        .add_nzb_bytes(
            "snapshot_job.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions {
                name: Some("SnapshotJob".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let mut stuck_job = api.engine.get_job(&job_a).unwrap().unwrap();
    stuck_job.status = JobStatus::Downloading;
    api.engine.update_job_record(&stuck_job).unwrap();

    api.engine
        .upsert_history_record(&HistoryRecord {
            nzo_id: "hist_before_backup".into(),
            name: "BeforeBackupHistory".into(),
            nzb_name: "before.nzb".into(),
            category: "*".into(),
            pp: "D".into(),
            script: "Default".into(),
            status: "Completed".into(),
            fail_message: String::new(),
            bytes: 4096,
            storage: String::new(),
            path: String::new(),
            completed: 1_700_000_100,
            download_time: 2,
            postproc_time: 1,
            archived: false,
            stage_log: Vec::new(),
            retry_count: 0,
            password: None,
            failure_url: None,
            content_hash: "hash_before_bk".into(),
            perf_telemetry: None,
            stage_timings: None,
        })
        .unwrap();

    // Create an automatic backup pair (redacted config TOML + scrubbed state DB).
    let run = api.post_form_json("mode=run_auto_backup", &[]).await;
    assert_eq!(run["status"], true);
    let bdir = Path::new(run["report"]["backup_dir"].as_str().unwrap()).to_path_buf();
    let cfg_name = run["report"]["config_backup"]["filename"]
        .as_str()
        .unwrap()
        .to_string();
    let db_name = run["report"]["state_db_backup"]["filename"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Auth & method enforcement for download_auto_backup & restore_auto_backup.
    for mode in ["download_auto_backup", "restore_auto_backup"] {
        assert_eq!(
            api.raw_post(&format!("mode={mode}&value={db_name}"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED,
            "{mode} must reject anonymous caller"
        );
        assert_eq!(
            api.raw_post(&format!("mode={mode}&apikey=test-nzb-key&value={db_name}"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN,
            "{mode} must reject scoped NZB key"
        );
        assert_eq!(
            api.raw_get(&format!("mode={mode}&apikey=test-api-key&value={db_name}"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{mode} must reject HTTP GET"
        );
    }

    // 2. POST download_auto_backup downloads exact .db and .toml bytes with security headers.
    let dl_db_resp = api
        .post_form_resp("mode=download_auto_backup", &[("value", db_name.as_str())])
        .await;
    assert_eq!(dl_db_resp.status(), StatusCode::OK);
    assert_eq!(
        dl_db_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/vnd.sqlite3")
    );
    assert_eq!(
        dl_db_resp
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok()),
        Some(format!("attachment; filename=\"{db_name}\"").as_str())
    );
    assert_eq!(
        dl_db_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert!(dl_db_resp
        .headers()
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("no-store"));
    let dl_db_bytes = dl_db_resp.bytes().await.unwrap();
    assert_eq!(
        dl_db_bytes.as_ref(),
        std::fs::read(bdir.join(&db_name)).unwrap().as_slice()
    );

    let dl_cfg_resp = api
        .post_form_resp("mode=download_auto_backup", &[("value", cfg_name.as_str())])
        .await;
    assert_eq!(dl_cfg_resp.status(), StatusCode::OK);
    assert_eq!(
        dl_cfg_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/toml; charset=utf-8")
    );
    assert_eq!(
        dl_cfg_resp
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok()),
        Some(format!("attachment; filename=\"{cfg_name}\"").as_str())
    );
    assert_eq!(
        dl_cfg_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let dl_cfg_bytes = dl_cfg_resp.bytes().await.unwrap();
    assert_eq!(
        dl_cfg_bytes.as_ref(),
        std::fs::read(bdir.join(&cfg_name)).unwrap().as_slice()
    );

    // 3. Traversal, unrecognized filenames, missing files, and symlinks are rejected.
    for bad in [
        "../nzbrush.toml",
        "foo/bar.db",
        "..\\nzbrush.toml",
        "manual_backup.db",
        "",
    ] {
        assert_eq!(
            api.post_form_resp("mode=download_auto_backup", &[("value", bad)])
                .await
                .status(),
            StatusCode::BAD_REQUEST,
            "download_auto_backup must reject '{bad}'"
        );
        assert_eq!(
            api.post_form_resp("mode=restore_auto_backup", &[("value", bad)])
                .await
                .status(),
            StatusCode::BAD_REQUEST,
            "restore_auto_backup must reject '{bad}'"
        );
    }

    assert_eq!(
        api.post_form_resp(
            "mode=download_auto_backup",
            &[("value", "auto_state_20200101_000000.db")]
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        api.post_form_resp(
            "mode=restore_auto_backup",
            &[("value", "auto_state_20200101_000000.db")]
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );

    #[cfg(unix)]
    {
        let outside = bdir.parent().unwrap().join("outside_secret.db");
        std::fs::write(&outside, b"secret-bytes").unwrap();
        let sym_name = "auto_state_20210101_000000.db";
        std::os::unix::fs::symlink(&outside, bdir.join(sym_name)).unwrap();
        assert_eq!(
            api.post_form_resp("mode=download_auto_backup", &[("value", sym_name)])
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            api.post_form_resp("mode=restore_auto_backup", &[("value", sym_name)])
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }

    // 4. Restoring a redacted .toml config snapshot is rejected with 400 Bad Request.
    let toml_restore = api
        .post_form_resp("mode=restore_auto_backup", &[("value", cfg_name.as_str())])
        .await;
    assert_eq!(toml_restore.status(), StatusCode::BAD_REQUEST);

    // 5. Mutate live state after snapshot (delete job_a, add a new job & new history record).
    assert!(api.engine.delete_job(&job_a, false).unwrap());
    let post_job = api
        .engine
        .add_nzb_bytes(
            "after_backup.nzb",
            sample_nzb()
                .replace("seg1@example.invalid", "after-seg1@example.invalid")
                .as_bytes(),
            AddJobOptions {
                name: Some("AfterBackupJob".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    api.engine
        .upsert_history_record(&HistoryRecord {
            nzo_id: "hist_after_backup".into(),
            name: "AfterBackupHistory".into(),
            nzb_name: "after.nzb".into(),
            category: "*".into(),
            pp: "D".into(),
            script: "Default".into(),
            status: "Completed".into(),
            fail_message: String::new(),
            bytes: 2048,
            storage: String::new(),
            path: String::new(),
            completed: 1_700_000_200,
            download_time: 1,
            postproc_time: 1,
            archived: false,
            stage_log: Vec::new(),
            retry_count: 0,
            password: None,
            failure_url: None,
            content_hash: "hash_after_bk".into(),
            perf_telemetry: None,
            stage_timings: None,
        })
        .unwrap();

    // 6. Active download worker in-flight causes restore_auto_backup to return 409 Conflict.
    let nntp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nntp_port = nntp_listener.local_addr().unwrap().port();
    let release_nntp = Arc::new(Notify::new());
    let release_bg = Arc::clone(&release_nntp);
    let nntp_task = tokio::spawn(async move {
        if let Ok((stream, _)) = nntp_listener.accept().await {
            let (reader, mut writer) = stream.into_split();
            let _ = writer.write_all(b"200 Mock NNTP ready\r\n").await;
            let mut lines = BufReader::new(reader).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.to_ascii_uppercase().starts_with("QUIT") {
                    let _ = writer.write_all(b"205 Bye\r\n").await;
                    break;
                }
                if line.to_ascii_uppercase().starts_with("BODY")
                    || line.to_ascii_uppercase().starts_with("ARTICLE")
                {
                    release_bg.notified().await;
                    let _ = writer.write_all(b"430 No such article\r\n").await;
                } else {
                    let _ = writer.write_all(b"200 OK\r\n").await;
                }
            }
        }
    });

    api.engine.upsert_server(ServerConfig {
        name: "mock-stall".into(),
        host: "127.0.0.1".into(),
        port: nntp_port,
        ssl: false,
        connections: 1,
        priority: 0,
        timeout_secs: 15,
        ..ServerConfig::default()
    });
    let worker_eng = Arc::clone(&api.engine);
    let worker_task = tokio::spawn(async move { worker_eng.run_until_idle().await });

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while api.engine.ui_event_fingerprint().active_downloads == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected active download worker to claim job"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let conflict_resp = api
        .post_form_resp("mode=restore_auto_backup", &[("value", db_name.as_str())])
        .await;
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);

    // Pause and release the stalled worker so no downloads are in-flight.
    api.engine
        .pause_global(Some("prepare restore".into()))
        .await;
    release_nntp.notify_waiters();
    let _ = tokio::time::timeout(Duration::from_secs(5), worker_task).await;
    nntp_task.abort();

    // Wait briefly for active_download_ids guard to drop cleanly.
    let idle_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while api.engine.ui_event_fingerprint().active_downloads > 0 {
        assert!(tokio::time::Instant::now() < idle_deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 7. config_lock blocks restore_auto_backup with 403 while download_auto_backup still works.
    api.engine.update_config(|c| c.config_lock = true);
    assert_eq!(
        api.post_form_resp("mode=restore_auto_backup", &[("value", db_name.as_str())])
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        api.post_form_resp("mode=download_auto_backup", &[("value", db_name.as_str())])
            .await
            .status(),
        StatusCode::OK
    );
    api.engine.update_config(|c| c.config_lock = false);

    // 8. POST restore_auto_backup restores the .db snapshot, runs queue_repair, and reloads state.
    let restored = api
        .post_form_json("mode=restore_auto_backup", &[("value", db_name.as_str())])
        .await;
    assert_eq!(restored["status"], true);
    assert_eq!(restored["restored"]["filename"], db_name);
    assert_eq!(restored["restored"]["restart_required"], false);
    assert_eq!(restored["restored"]["reset_jobs"], 1);
    assert!(restored["auto_backup"]["files"].is_array());

    // Pre-snapshot job is back and repaired from Downloading -> Queued; post-snapshot job is gone.
    let restored_job = api.engine.get_job(&job_a).unwrap().expect("job_a restored");
    assert_eq!(restored_job.status, JobStatus::Queued);
    assert!(api.engine.get_job(&post_job).unwrap().is_none());

    // History matches snapshot state (before present, after gone).
    let hist = api.engine.list_history(false, false, None, None).unwrap();
    assert!(hist.iter().any(|h| h.nzo_id == "hist_before_backup"));
    assert!(!hist.iter().any(|h| h.nzo_id == "hist_after_backup"));
}

#[tokio::test]
async fn restore_reconciles_redacted_and_recoverable_fetching_jobs_p2_02() {
    use nzbrush_engine::engine::AddJobOptions;

    let release_initial = Arc::new(Notify::new());
    let release_for_srv = Arc::clone(&release_initial);
    let serve_public_now = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let serve_flag = Arc::clone(&serve_public_now);

    let app = Router::new()
        .route(
            "/secret.nzb",
            get({
                let release = Arc::clone(&release_for_srv);
                move || {
                    let release = Arc::clone(&release);
                    async move {
                        release.notified().await;
                        (StatusCode::OK, sample_nzb())
                    }
                }
            }),
        )
        .route(
            "/public.nzb",
            get({
                let release = Arc::clone(&release_for_srv);
                let serve_flag = Arc::clone(&serve_flag);
                move || {
                    let release = Arc::clone(&release);
                    let serve_flag = Arc::clone(&serve_flag);
                    async move {
                        if !serve_flag.load(std::sync::atomic::Ordering::SeqCst) {
                            release.notified().await;
                        }
                        let public_nzb = sample_nzb()
                            .replace("seg1@example.invalid", "public-fetch-seg1@example.invalid");
                        (StatusCode::OK, public_nzb)
                    }
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let api = TestApiHarness::with_custom_state(|st| {
        st.engine.update_config(|cfg| {
            cfg.auto_backup.enabled = true;
            cfg.auto_backup.include_config = false;
            cfg.auto_backup.include_state_db = true;
        });
    })
    .await;

    let secret_url = format!("http://127.0.0.1:{port}/secret.nzb?apikey=SecretFetchKey999");
    let public_url = format!("http://127.0.0.1:{port}/public.nzb");

    let secret_id = api
        .engine
        .enqueue_add_url_async(
            secret_url,
            AddJobOptions {
                name: Some("SecretFetchJob".into()),
                ..Default::default()
            },
        )
        .unwrap();
    let public_id = api
        .engine
        .enqueue_add_url_async(
            public_url,
            AddJobOptions {
                name: Some("PublicFetchJob".into()),
                ..Default::default()
            },
        )
        .unwrap();

    // Verify both placeholders are persisted in Fetching state before taking snapshot.
    assert_eq!(
        api.engine.get_job(&secret_id).unwrap().unwrap().status,
        JobStatus::Fetching
    );
    assert_eq!(
        api.engine.get_job(&public_id).unwrap().unwrap().status,
        JobStatus::Fetching
    );

    let run = api.post_form_json("mode=run_auto_backup", &[]).await;
    assert_eq!(run["status"], true);
    let db_name = run["report"]["state_db_backup"]["filename"]
        .as_str()
        .unwrap()
        .to_string();

    // Cancel and clear live placeholders, then release stalled initial HTTP requests.
    let _ = api.engine.delete_job(&secret_id, false);
    let _ = api.engine.delete_job(&public_id, false);
    serve_public_now.store(true, std::sync::atomic::Ordering::SeqCst);
    release_initial.notify_waiters();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Restore snapshot:
    // - secret_id (redacted URL in scrubbed backup) must transition to Failed + History (not stuck in Fetching)
    // - public_id (valid unredacted public URL) must be re-dispatched and complete fetch into Queued!
    let restored = api
        .post_form_json("mode=restore_auto_backup", &[("value", db_name.as_str())])
        .await;
    assert_eq!(restored["status"], true);

    assert!(
        api.engine.get_job(&secret_id).unwrap().is_none(),
        "redacted Fetching placeholder must be removed from active jobs"
    );
    let hist = api.engine.list_history(false, false, None, None).unwrap();
    let failed_entry = hist
        .iter()
        .find(|h| h.nzo_id == secret_id)
        .expect("redacted Fetching placeholder must be recorded in History as Failed");
    assert_eq!(failed_entry.status, "Failed");
    assert_eq!(
        failed_entry.fail_message,
        "URL fetch source credentials were removed in backup; please re-submit the NZB source."
    );

    wait_for_job_status(&api.engine, &public_id, JobStatus::Queued).await;
    let recovered = api
        .engine
        .get_job(&public_id)
        .unwrap()
        .expect("public Fetching job must recover to Queued");
    assert_eq!(recovered.status, JobStatus::Queued);

    srv_handle.abort();
}

#[tokio::test]
async fn restore_rebuilds_paused_jobs_and_preserves_global_pause_p2_03() {
    use nzbrush_core::config::ServerConfig;
    use nzbrush_engine::engine::AddJobOptions;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let api = TestApiHarness::with_custom_state(|st| {
        st.engine.update_config(|cfg| {
            cfg.auto_backup.enabled = true;
            cfg.auto_backup.include_config = false;
            cfg.auto_backup.include_state_db = true;
        });
    })
    .await;

    // Snapshot has job_a Queued and job_b Paused.
    let job_a = api
        .engine
        .add_nzb_bytes(
            "queued_a.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions {
                name: Some("QueuedInSnapshot".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let job_b = api
        .engine
        .add_nzb_bytes(
            "paused_b.nzb",
            sample_nzb()
                .replace("seg1@example.invalid", "paused-b-seg1@example.invalid")
                .as_bytes(),
            AddJobOptions {
                name: Some("PausedInSnapshot".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    assert!(api.engine.pause_job(&job_b).unwrap());

    let run = api.post_form_json("mode=run_auto_backup", &[]).await;
    assert_eq!(run["status"], true);
    let db_name = run["report"]["state_db_backup"]["filename"]
        .as_str()
        .unwrap()
        .to_string();

    // Mutate live runtime pause state after backup:
    // pause job_a (populates in-memory paused_jobs with job_a), resume job_b, and enable global pause.
    assert!(api.engine.pause_job(&job_a).unwrap());
    assert!(api.engine.resume_job(&job_b).unwrap());
    api.engine
        .pause_global(Some("manual pause before restore".into()))
        .await;
    assert!(api.engine.is_global_paused());

    // Restore snapshot: paused_jobs must drop stale job_a and re-hydrate job_b, while global_paused stays true.
    let restored = api
        .post_form_json("mode=restore_auto_backup", &[("value", db_name.as_str())])
        .await;
    assert_eq!(restored["status"], true);
    assert!(
        api.engine.is_global_paused(),
        "global_paused must be preserved across restore"
    );
    assert_eq!(
        api.engine.get_job(&job_a).unwrap().unwrap().status,
        JobStatus::Queued
    );
    assert_eq!(
        api.engine.get_job(&job_b).unwrap().unwrap().status,
        JobStatus::Paused
    );

    // Unpause globally and run download_next_job against a mock NNTP server returning 430:
    // If stale paused_jobs still held job_a, download_next_job would spuriously re-pause job_a
    // instead of running it to completion/failure!
    let nntp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nntp_port = nntp_listener.local_addr().unwrap().port();
    let nntp_task = tokio::spawn(async move {
        if let Ok((stream, _)) = nntp_listener.accept().await {
            let (reader, mut writer) = stream.into_split();
            let _ = writer.write_all(b"200 Mock NNTP ready\r\n").await;
            let mut lines = BufReader::new(reader).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.to_ascii_uppercase().starts_with("QUIT") {
                    let _ = writer.write_all(b"205 Bye\r\n").await;
                    break;
                }
                if line.to_ascii_uppercase().starts_with("BODY")
                    || line.to_ascii_uppercase().starts_with("ARTICLE")
                {
                    let _ = writer.write_all(b"430 No such article\r\n").await;
                } else {
                    let _ = writer.write_all(b"200 OK\r\n").await;
                }
            }
        }
    });

    api.engine.upsert_server(ServerConfig {
        name: "mock-p2-03".into(),
        host: "127.0.0.1".into(),
        port: nntp_port,
        ssl: false,
        connections: 1,
        priority: 0,
        timeout_secs: 5,
        ..ServerConfig::default()
    });
    api.engine.resume_global().await;
    assert!(api.engine.download_next_job().await.unwrap());

    // job_a ran (must NOT have been spuriously paused back to JobStatus::Paused), while job_b remained Paused.
    if let Some(a_after) = api.engine.get_job(&job_a).unwrap() {
        assert_ne!(
            a_after.status,
            JobStatus::Paused,
            "restored Queued job_a must not be spuriously re-paused by stale paused_jobs"
        );
    }
    assert_eq!(
        api.engine.get_job(&job_b).unwrap().unwrap().status,
        JobStatus::Paused
    );

    nntp_task.abort();
}

#[tokio::test]
async fn backup_error_responses_carry_stable_codes_and_zero_server_paths_p3_02() {
    use nzbrush_core::config::InetExposure;

    let api = TestApiHarness::with_custom_state(|st| {
        st.engine.update_config(|cfg| {
            cfg.auto_backup.enabled = true;
            cfg.auto_backup.include_config = true;
            cfg.auto_backup.include_state_db = true;
            cfg.inet_exposure = InetExposure::FullWeb;
            cfg.xff_trusted_hosts = vec!["127.0.0.1".into()];
        });
    })
    .await;

    let run = api.post_form_json("mode=run_auto_backup", &[]).await;
    assert_eq!(run["status"], true);
    let bdir = Path::new(run["report"]["backup_dir"].as_str().unwrap()).to_path_buf();
    let bdir_str = bdir.display().to_string();
    let admin_str = api.engine.config_snapshot().admin_dir.display().to_string();
    let cfg_name = run["report"]["config_backup"]["filename"]
        .as_str()
        .unwrap()
        .to_string();
    let db_name = run["report"]["state_db_backup"]["filename"]
        .as_str()
        .unwrap()
        .to_string();

    // Plant a corrupt .db snapshot matching the strict filename pattern.
    let corrupt_name = "auto_state_20230101_000000.db";
    std::fs::write(bdir.join(corrupt_name), b"not a valid sqlite database").unwrap();

    let assert_clean_error = |status: StatusCode,
                              body: &serde_json::Value,
                              expected_status: StatusCode,
                              expected_code: &str| {
        assert_eq!(status, expected_status, "body={body}");
        assert_eq!(body["status"], false, "body={body}");
        assert_eq!(body["code"], expected_code, "body={body}");
        let raw = body.to_string();
        assert!(
            !raw.contains(&bdir_str),
            "leaked backup_dir in error: {raw}"
        );
        assert!(
            !raw.contains(&admin_str),
            "leaked admin_dir in error: {raw}"
        );
    };

    // 1. Invalid filename -> invalid_backup_name
    let r = api
        .post_form_resp("mode=download_auto_backup", &[("value", "../nzbrush.toml")])
        .await;
    let s = r.status();
    let v: serde_json::Value = r.json().await.unwrap();
    assert_clean_error(s, &v, StatusCode::BAD_REQUEST, "invalid_backup_name");

    let r = api
        .post_form_resp("mode=restore_auto_backup", &[("value", "manual_backup.db")])
        .await;
    let s = r.status();
    let v: serde_json::Value = r.json().await.unwrap();
    assert_clean_error(s, &v, StatusCode::BAD_REQUEST, "invalid_backup_name");

    // 2. Missing file -> backup_not_found
    let r = api
        .post_form_resp(
            "mode=download_auto_backup",
            &[("value", "auto_state_20200101_000000.db")],
        )
        .await;
    let s = r.status();
    let v: serde_json::Value = r.json().await.unwrap();
    assert_clean_error(s, &v, StatusCode::NOT_FOUND, "backup_not_found");

    let r = api
        .post_form_resp(
            "mode=restore_auto_backup",
            &[("value", "auto_state_20200101_000000.db")],
        )
        .await;
    let s = r.status();
    let v: serde_json::Value = r.json().await.unwrap();
    assert_clean_error(s, &v, StatusCode::NOT_FOUND, "backup_not_found");

    // 3. TOML restore -> unsupported_restore_target
    let r = api
        .post_form_resp("mode=restore_auto_backup", &[("value", cfg_name.as_str())])
        .await;
    let s = r.status();
    let v: serde_json::Value = r.json().await.unwrap();
    assert_clean_error(s, &v, StatusCode::BAD_REQUEST, "unsupported_restore_target");

    // 4. Corrupt DB restore -> invalid_backup_snapshot
    let r = api
        .post_form_resp("mode=restore_auto_backup", &[("value", corrupt_name)])
        .await;
    let s = r.status();
    let v: serde_json::Value = r.json().await.unwrap();
    assert_clean_error(s, &v, StatusCode::BAD_REQUEST, "invalid_backup_snapshot");

    // 5. External caller (via trusted proxy X-Forwarded-For) omits backup_dir across all
    //    auto-backup endpoints (status, run, restore).
    let ext_status = api
        .raw_get("mode=auto_backup_status&apikey=test-api-key")
        .header("x-forwarded-for", "203.0.113.42")
        .send()
        .await
        .unwrap();
    assert_eq!(ext_status.status(), StatusCode::OK);
    let ext_status_json: serde_json::Value = ext_status.json().await.unwrap();
    assert_eq!(ext_status_json["status"], true);
    assert!(
        ext_status_json["auto_backup"].get("backup_dir").is_none(),
        "external auto_backup_status must omit server backup_dir: {ext_status_json}"
    );

    let ext_run = api
        .raw_post("mode=run_auto_backup&apikey=test-api-key")
        .header("x-forwarded-for", "203.0.113.42")
        .send()
        .await
        .unwrap();
    assert_eq!(ext_run.status(), StatusCode::OK);
    let ext_run_json: serde_json::Value = ext_run.json().await.unwrap();
    assert_eq!(ext_run_json["status"], true);
    assert!(
        ext_run_json["report"].get("backup_dir").is_none(),
        "external run_auto_backup report must omit server backup_dir: {ext_run_json}"
    );
    assert!(
        ext_run_json["auto_backup"].get("backup_dir").is_none(),
        "external run_auto_backup status must omit server backup_dir: {ext_run_json}"
    );

    let ext_resp = api
        .raw_post(&format!(
            "mode=restore_auto_backup&apikey=test-api-key&value={db_name}"
        ))
        .header("x-forwarded-for", "203.0.113.42")
        .send()
        .await
        .unwrap();
    assert_eq!(ext_resp.status(), StatusCode::OK);
    let ext_json: serde_json::Value = ext_resp.json().await.unwrap();
    assert_eq!(ext_json["status"], true);
    assert!(
        ext_json["auto_backup"].get("backup_dir").is_none(),
        "external restore response must omit server backup_dir: {ext_json}"
    );
}

#[tokio::test]
async fn downloaded_auto_backup_scrubs_braced_filename_and_nzb_title_passwords_p1_02() {
    use nzbrush_core::state::StateStore;
    use nzbrush_engine::engine::AddJobOptions;

    let api = TestApiHarness::with_custom_state(|st| {
        st.engine.update_config(|cfg| {
            cfg.auto_backup.enabled = true;
            cfg.auto_backup.include_config = false;
            cfg.auto_backup.include_state_db = true;
        });
    })
    .await;

    let nzb_with_title_pw = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <head>
    <meta type="title">Movie{{TitleSecret88}}</meta>
  </head>
  <file poster="test@example.com" date="1700000000" subject="Movie{{TitleSecret88}}.rar (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments>
      <segment bytes="1024" number="1">p102-seg1@example.invalid</segment>
    </segments>
  </file>
</nzb>"#;

    let nzo_id = api
        .engine
        .add_nzb_bytes(
            "Example{{BracedSecret99}}.nzb",
            nzb_with_title_pw.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    let run = api.post_form_json("mode=run_auto_backup", &[]).await;
    assert_eq!(run["status"], true);
    let db_name = run["report"]["state_db_backup"]["filename"]
        .as_str()
        .unwrap()
        .to_string();

    let dl_resp = api
        .post_form_resp("mode=download_auto_backup", &[("value", db_name.as_str())])
        .await;
    assert_eq!(dl_resp.status(), StatusCode::OK);
    let dl_bytes = dl_resp.bytes().await.unwrap();

    assert_no_sentinel_in_bytes(
        "downloaded auto_backup .db",
        &dl_bytes,
        &["BracedSecret99", "TitleSecret88"],
    );

    let tmp_dir = TempDir::new().unwrap();
    let downloaded_path = tmp_dir.path().join("downloaded.db");
    std::fs::write(&downloaded_path, &dl_bytes).unwrap();

    let backup_store = StateStore::open(&downloaded_path).unwrap();
    let job = backup_store
        .get_job(&nzo_id)
        .unwrap()
        .expect("job row present in downloaded backup");
    let job_debug = format!("{job:?}");
    let decompressed_xml = backup_store
        .get_job_nzb_xml(&nzo_id)
        .unwrap()
        .unwrap_or_default();

    for secret in ["BracedSecret99", "TitleSecret88"] {
        assert!(
            !job_debug.contains(secret),
            "downloaded backup job columns leaked {secret}: {job_debug}"
        );
        assert!(
            !decompressed_xml.contains(secret),
            "downloaded backup decompressed nzb_xml leaked {secret}: {decompressed_xml}"
        );
    }
}

#[tokio::test]
async fn concurrent_worker_admission_and_restore_serialize_cleanly_p2_01() {
    use nzbrush_core::config::ServerConfig;
    use nzbrush_engine::engine::AddJobOptions;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let api = TestApiHarness::with_custom_state(|st| {
        st.engine.update_config(|cfg| {
            cfg.auto_backup.enabled = true;
            cfg.auto_backup.include_config = false;
            cfg.auto_backup.include_state_db = true;
        });
    })
    .await;

    let job_id = api
        .engine
        .add_nzb_bytes(
            "race_job.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions {
                name: Some("RaceJob".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    let run = api.post_form_json("mode=run_auto_backup", &[]).await;
    assert_eq!(run["status"], true);
    let db_name = run["report"]["state_db_backup"]["filename"]
        .as_str()
        .unwrap()
        .to_string();

    let nntp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nntp_port = nntp_listener.local_addr().unwrap().port();
    let nntp_task = tokio::spawn(async move {
        while let Ok((stream, _)) = nntp_listener.accept().await {
            tokio::spawn(async move {
                let (reader, mut writer) = stream.into_split();
                let _ = writer.write_all(b"200 Mock NNTP ready\r\n").await;
                let mut lines = BufReader::new(reader).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if line.to_ascii_uppercase().starts_with("QUIT") {
                        let _ = writer.write_all(b"205 Bye\r\n").await;
                        break;
                    }
                    if line.to_ascii_uppercase().starts_with("BODY")
                        || line.to_ascii_uppercase().starts_with("ARTICLE")
                    {
                        let _ = writer.write_all(b"430 No such article\r\n").await;
                    } else {
                        let _ = writer.write_all(b"200 OK\r\n").await;
                    }
                }
            });
        }
    });

    api.engine.upsert_server(ServerConfig {
        name: "mock-race".into(),
        host: "127.0.0.1".into(),
        port: nntp_port,
        ssl: false,
        connections: 1,
        priority: 0,
        timeout_secs: 5,
        ..ServerConfig::default()
    });

    // Race worker download/postproc admission against restore_auto_backup concurrently.
    let worker_eng = Arc::clone(&api.engine);
    let dl_fut = async move {
        let _ = worker_eng.download_next_job().await;
    };
    let pp_eng = Arc::clone(&api.engine);
    let pp_fut = async move {
        let _ = pp_eng.postproc_next_job().await;
    };
    let restore_form = [("value", db_name.as_str())];
    let restore_fut = api.post_form_resp("mode=restore_auto_backup", &restore_form);

    let (_, _, resp) = tokio::join!(dl_fut, pp_fut, restore_fut);
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(
        status == StatusCode::OK || status == StatusCode::CONFLICT,
        "concurrent restore must either succeed cleanly or return 409 conflict, got {status}: {body}"
    );
    if status == StatusCode::CONFLICT {
        assert_eq!(body["code"], "restore_conflict");
        // After workers settle, retrying restore succeeds and brings job_id back cleanly.
        let retry_json = api
            .post_form_json("mode=restore_auto_backup", &[("value", db_name.as_str())])
            .await;
        assert_eq!(retry_json["status"], true);
        assert_eq!(
            api.engine.get_job(&job_id).unwrap().unwrap().status,
            JobStatus::Queued
        );
    }

    nntp_task.abort();
}
