use super::tests::{sample_nzb, TestApiHarness};
use crate::ApiState;
use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::get,
    Router,
};
use nzbrush_core::config::{
    Config, IndexerConfig, NotificationChannel, NotificationChannelKind, RssFeedConfig,
    RssFilterAction, RssFilterRule, ServerConfig, SECRET_MASK,
};
use nzbrush_core::state::JobStatus;
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::sync::Notify;

const SENTINEL_SECRET: &str = "SentinelKey_9481!+Spec";
const SENTINEL_RSS_SECRET: &str = "RssSentinel_7319!+Feed";
const SENTINEL_EXT_SECRET: &str = "ExtSentinel_5123!+Sign";
const SENTINEL_FAIL_SECRET: &str = "FailSentinel_8241!+Url";
const SENTINEL_PW_SECRET: &str = "PwSentinel_6402!+Arch";

fn assert_no_sentinel_in_bytes(label: &str, bytes: &[u8], secrets: &[&str]) {
    let text = String::from_utf8_lossy(bytes);
    for secret in secrets {
        assert!(
            !text.contains(secret),
            "[{label}] raw sentinel '{secret}' leaked!"
        );
        let prefix = secret.split('!').next().unwrap_or(secret);
        assert!(
            !text.contains(prefix),
            "[{label}] sentinel prefix '{prefix}' (possible encoded form) leaked!"
        );
    }
}

fn assert_no_sentinel_in_file(label: &str, path: &Path, secrets: &[&str]) {
    if let Ok(bytes) = std::fs::read(path) {
        assert_no_sentinel_in_bytes(label, &bytes, secrets);
    }
}

fn assert_no_sentinel_in_db_and_wal(label: &str, db_path: &Path, secrets: &[&str]) {
    assert_no_sentinel_in_file(&format!("{label}:db"), db_path, secrets);
    let fname = db_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let wal_path = db_path.with_file_name(format!("{fname}-wal"));
    assert_no_sentinel_in_file(&format!("{label}:wal"), &wal_path, secrets);
}

#[derive(Clone)]
struct MockHardeningServer {
    base_url: String,
    recorded_urls: Arc<Mutex<Vec<String>>>,
    nzb_gate: Arc<Notify>,
    block_nzb: Arc<std::sync::atomic::AtomicBool>,
    handle: Arc<tokio::task::JoinHandle<()>>,
}

impl Drop for MockHardeningServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

#[derive(Clone)]
struct MockSrvState {
    base_url: String,
    recorded_urls: Arc<Mutex<Vec<String>>>,
    nzb_gate: Arc<Notify>,
    block_nzb: Arc<std::sync::atomic::AtomicBool>,
}

impl MockHardeningServer {
    async fn spawn(block_nzb_initially: bool) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let recorded_urls = Arc::new(Mutex::new(Vec::new()));
        let nzb_gate = Arc::new(Notify::new());
        let block_nzb = Arc::new(std::sync::atomic::AtomicBool::new(block_nzb_initially));

        let st = MockSrvState {
            base_url: base_url.clone(),
            recorded_urls: Arc::clone(&recorded_urls),
            nzb_gate: Arc::clone(&nzb_gate),
            block_nzb: Arc::clone(&block_nzb),
        };

        let app = Router::new()
            .route("/api", get(mock_newznab_handler))
            .route("/get", get(mock_nzb_handler))
            .route("/dl/*rest", get(mock_nzb_handler))
            .route("/rss", get(mock_rss_handler))
            .route("/rss2", get(mock_rss_handler))
            .route("/rss_signed", get(mock_signed_rss_handler))
            .with_state(st);

        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Self {
            base_url,
            recorded_urls,
            nzb_gate,
            block_nzb,
            handle: Arc::new(handle),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    fn recorded(&self) -> Vec<String> {
        self.recorded_urls.lock().clone()
    }

    fn clear_recorded(&self) {
        self.recorded_urls.lock().clear();
    }

    fn unblock_nzb(&self) {
        self.block_nzb
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.nzb_gate.notify_waiters();
    }
}

async fn mock_newznab_handler(
    State(st): State<MockSrvState>,
    req: axum::extract::Request,
) -> impl IntoResponse {
    let uri = req.uri().to_string();
    st.recorded_urls.lock().push(uri.clone());

    let query = req.uri().query().unwrap_or("");
    let params: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let mode = params.get("t").map(String::as_str).unwrap_or("search");
    let apikey = params.get("apikey").map(String::as_str).unwrap_or("");

    if mode == "get" {
        if st.block_nzb.load(std::sync::atomic::Ordering::SeqCst) {
            st.nzb_gate.notified().await;
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-nzb"),
        );
        let fail_url = format!("{}/get?id=fail&apikey={SENTINEL_FAIL_SECRET}", st.base_url);
        headers.insert("x-dnzb-failure", HeaderValue::from_str(&fail_url).unwrap());
        return (StatusCode::OK, headers, sample_nzb()).into_response();
    }

    let encoded_key: String = url::form_urlencoded::byte_serialize(apikey.as_bytes()).collect();
    let dl_url = format!(
        "{}/api?t=get&amp;id=42&amp;apikey={encoded_key}",
        st.base_url
    );
    let guid_url = format!("{}/details/42?apikey={encoded_key}", st.base_url);
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:newznab="http://www.newznab.com/DTD/2010/feeds/attributes/">
  <channel>
    <item>
      <title>Sample.Release.1080p key={apikey}</title>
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

async fn mock_nzb_handler(
    State(st): State<MockSrvState>,
    req: axum::extract::Request,
) -> impl IntoResponse {
    let uri = req.uri().to_string();
    st.recorded_urls.lock().push(uri);
    if st.block_nzb.load(std::sync::atomic::Ordering::SeqCst) {
        st.nzb_gate.notified().await;
    }
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-nzb"),
    );
    let fail_url = format!("{}/get?id=fail&apikey={SENTINEL_FAIL_SECRET}", st.base_url);
    headers.insert("x-dnzb-failure", HeaderValue::from_str(&fail_url).unwrap());
    (StatusCode::OK, headers, sample_nzb()).into_response()
}

async fn mock_rss_handler(
    State(st): State<MockSrvState>,
    Query(params): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let key = params
        .get("apikey")
        .map(String::as_str)
        .unwrap_or(SENTINEL_RSS_SECRET);
    let enc_key: String = url::form_urlencoded::byte_serialize(key.as_bytes()).collect();
    let item_url = format!("{}/get?id=rss1&amp;apikey={enc_key}", st.base_url);
    let guid = format!("{}/guid/rss1?apikey={enc_key}", st.base_url);
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <item>
      <title>Show.S01E01.1080p echo={key}</title>
      <guid>{guid}</guid>
      <enclosure url="{item_url}" length="61440" type="application/x-nzb" />
      <category>TV</category>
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

async fn mock_signed_rss_handler(State(st): State<MockSrvState>) -> impl IntoResponse {
    let item_url = format!(
        "{}/get?sig=SENTINEL_RSS_SIG_111&amp;h=SENTINEL_RSS_H_222&amp;custom=SENTINEL_RSS_CUSTOM%2B333",
        st.base_url
    );
    let guid = format!(
        "{}/dl/SENTINEL_RSS_PATH_TOKEN_AABBCCDDEEFF001122/item.nzb?sig=SENTINEL_RSS_GUID_SIG_444",
        st.base_url
    );
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <item>
      <title>SignedRssRelease.S01E01.1080p</title>
      <guid>{guid}</guid>
      <enclosure url="{item_url}" length="61440" type="application/x-nzb" />
      <category>TV</category>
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

async fn wait_for_job_status(engine: &NzbEngine, nzo_id: &str, expected: JobStatus) -> bool {
    for _ in 0..80 {
        if let Ok(Some(j)) = engine.get_job(nzo_id) {
            if j.status == expected {
                return true;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    false
}

async fn wait_for_history_item(engine: &NzbEngine, nzo_id: &str) -> bool {
    for _ in 0..80 {
        if let Ok(list) = engine.list_history(false, false, None, None) {
            if list.iter().any(|h| h.nzo_id == nzo_id) {
                return true;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    false
}

#[tokio::test]
async fn test_sentinel_never_leaks_in_api_db_wal_toml_or_backups() {
    let srv = MockHardeningServer::spawn(false).await;
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("nzbrush.toml");
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    cfg.nzb_key = "test-nzb-key".into();
    cfg.save_toml(&cfg_path).unwrap();

    let engine = NzbEngine::with_config_path(cfg, cfg_path.clone()).unwrap();
    let api = TestApiHarness::from_state(tmp, ApiState::new(engine)).await;

    let all_sentinels = [
        SENTINEL_SECRET,
        SENTINEL_RSS_SECRET,
        SENTINEL_EXT_SECRET,
        SENTINEL_FAIL_SECRET,
        SENTINEL_PW_SECRET,
    ];

    // 1. Save indexer with sentinel secret -> persisted in SecretStore, NOT plaintext nzbrush.toml.
    let set_idx_text = api
        .post_form_resp(
            "mode=set_indexer",
            &[
                ("name", "sentinel-idx"),
                ("url", &srv.url("/api")),
                ("api_key", SENTINEL_SECRET),
                ("enabled", "1"),
            ],
        )
        .await
        .text()
        .await
        .unwrap();
    assert_no_sentinel_in_bytes("set_indexer", set_idx_text.as_bytes(), &all_sentinels);

    // 2. Save RSS feed with sentinel secret -> persisted in SecretStore, NOT plaintext nzbrush.toml.
    let enc_rss: String =
        url::form_urlencoded::byte_serialize(SENTINEL_RSS_SECRET.as_bytes()).collect();
    let rss_url = format!("{}/rss?apikey={enc_rss}", srv.base_url);
    let set_rss_text = api
        .post_form_resp(
            "mode=set_rss",
            &[
                ("name", "sentinel-rss"),
                ("uris", &rss_url),
                ("enabled", "1"),
            ],
        )
        .await
        .text()
        .await
        .unwrap();
    assert_no_sentinel_in_bytes("set_rss", set_rss_text.as_bytes(), &all_sentinels);

    // Verify live nzbrush.toml contains ZERO sentinel bytes (only sec: refs).
    assert_no_sentinel_in_file("live nzbrush.toml", &cfg_path, &all_sentinels);
    let disk_cfg = Config::load_toml(&cfg_path).unwrap();
    assert!(nzbrush_core::is_secret_ref(&disk_cfg.indexers[0].api_key));
    assert!(nzbrush_core::is_secret_ref(&disk_cfg.rss_feeds[0].uri));

    // 3. Search indexers, preview RSS, poll RSS, inspect rss_items.
    let search_text = api.get_text("mode=search_indexers&q=sample").await;
    assert_no_sentinel_in_bytes("search_indexers", search_text.as_bytes(), &all_sentinels);
    let search_json: serde_json::Value = serde_json::from_str(&search_text).unwrap();
    let download_token = search_json["search"]["items"][0]["download_token"]
        .as_str()
        .expect("expected download_token")
        .to_string();

    let rss_prev_text = api
        .post_form_resp("mode=rss_preview", &[("name", "sentinel-rss")])
        .await
        .text()
        .await
        .unwrap();
    assert_no_sentinel_in_bytes("rss_preview", rss_prev_text.as_bytes(), &all_sentinels);

    let rss_now_text = api
        .post_form_resp("mode=rss_now", &[("name", "sentinel-rss")])
        .await
        .text()
        .await
        .unwrap();
    assert_no_sentinel_in_bytes("rss_now", rss_now_text.as_bytes(), &all_sentinels);

    let rss_items_text = api.get_text("mode=rss_items&name=sentinel-rss").await;
    assert_no_sentinel_in_bytes("rss_items", rss_items_text.as_bytes(), &all_sentinels);

    // 4. Redeem download_token and let fetch complete (receives X-DNZB-Failure with SENTINEL_FAIL_SECRET).
    let add_tok = api
        .post_form_json("mode=addurl", &[("download_token", &download_token)])
        .await;
    let tok_nzo = add_tok["nzo_ids"][0].as_str().unwrap().to_string();
    assert!(
        wait_for_job_status(&api.engine, &tok_nzo, JobStatus::Queued).await,
        "managed indexer fetch should reach Queued"
    );

    // 5. Enqueue external signed URL with sentinel key + password + warning containing sentinel.
    let enc_ext: String =
        url::form_urlencoded::byte_serialize(SENTINEL_EXT_SECRET.as_bytes()).collect();
    let ext_url = format!("{}/get?id=ext1&apikey={enc_ext}", srv.base_url);
    let add_ext = api
        .post_form_json(
            "mode=addurl",
            &[("name", &ext_url), ("password", SENTINEL_PW_SECRET)],
        )
        .await;
    let ext_nzo = add_ext["nzo_ids"][0].as_str().unwrap().to_string();
    assert!(
        wait_for_job_status(&api.engine, &ext_nzo, JobStatus::Queued).await,
        "external signed URL fetch should reach Queued"
    );

    // Record a warning that echoes the sentinel secret and verify engine scrubs it before SQLite.
    api.engine
        .record_warning(
            "WARNING",
            &format!("Upstream echoed {SENTINEL_SECRET} and {SENTINEL_RSS_SECRET}"),
        )
        .unwrap();

    // 6. Inspect all JSON API surfaces: get_config, queue, history, warnings, fullstatus.
    for (label, query) in [
        ("get_config", "mode=get_config"),
        ("queue", "mode=queue"),
        ("history", "mode=history"),
        ("warnings", "mode=warnings"),
        ("fullstatus", "mode=fullstatus"),
    ] {
        let body = api.get_text(query).await;
        // Note: queue.slots[].password is the user-entered archive password on live queue,
        // so check all indexer/RSS/external/failure sentinels across every endpoint!
        assert_no_sentinel_in_bytes(
            label,
            body.as_bytes(),
            &[
                SENTINEL_SECRET,
                SENTINEL_RSS_SECRET,
                SENTINEL_EXT_SECRET,
                SENTINEL_FAIL_SECRET,
            ],
        );
    }

    // 7. Verify live SQLite .db + -wal contain ZERO indexer/RSS/external/failure/password sentinel bytes.
    assert_no_sentinel_in_db_and_wal("live sqlite", api.engine.state_db_path(), &all_sentinels);

    // 8. Export config backup and SQLite backup; assert redacted: true and ZERO sentinels (including password!).
    let admin_dir = api.engine.config_snapshot().admin_dir;
    let cfg_backup = admin_dir.join("export_cfg.toml");
    let cfg_bk_resp = api
        .post_form_json("mode=backup_config", &[("value", "export_cfg.toml")])
        .await;
    assert_eq!(cfg_bk_resp["status"], true);
    assert_eq!(cfg_bk_resp["redacted"], true);
    assert_no_sentinel_in_file("config backup", &cfg_backup, &all_sentinels);

    let db_backup = admin_dir.join("export_state.db");
    let db_bk_resp = api
        .post_form_json("mode=backup", &[("value", "export_state.db")])
        .await;
    assert_eq!(db_bk_resp["status"], true);
    assert_eq!(db_bk_resp["redacted"], true);
    assert_no_sentinel_in_file("sqlite backup", &db_backup, &all_sentinels);

    // 9. Verify backup and restore refuse targeting <admin_dir>/secrets or credentials.json.
    for bad_target in ["secrets", "secrets/credentials.json"] {
        let r_bk_cfg = api
            .post_form_resp("mode=backup_config", &[("value", bad_target)])
            .await;
        assert_eq!(r_bk_cfg.status(), reqwest::StatusCode::BAD_REQUEST);
        let r_bk_db = api
            .post_form_resp("mode=backup", &[("value", bad_target)])
            .await;
        assert_eq!(r_bk_db.status(), reqwest::StatusCode::BAD_REQUEST);
        let r_res_cfg = api
            .post_form_resp("mode=restore_config", &[("value", bad_target)])
            .await;
        assert_eq!(r_res_cfg.status(), reqwest::StatusCode::BAD_REQUEST);
        let r_res_db = api
            .post_form_resp("mode=restore", &[("value", bad_target)])
            .await;
        assert_eq!(r_res_db.status(), reqwest::StatusCode::BAD_REQUEST);
    }

    // 10. Verify reevaluate_rss_feed can still fetch a previously stored secret-bearing RSS item!
    api.engine
        .save_rss_feed_atomic(RssFeedConfig {
            name: "sentinel-rss".into(),
            uri: rss_url,
            uris: Vec::new(),
            enabled: true,
            category: None,
            pp: None,
            script: None,
            priority: None,
            filters: vec![RssFilterRule {
                action: RssFilterAction::Accept,
                pattern: "Show".into(),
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
    let added = api
        .engine
        .reevaluate_rss_feed("sentinel-rss")
        .await
        .unwrap();
    assert_eq!(
        added.len(),
        1,
        "reevaluate_rss_feed must fetch via url_secret_ref"
    );
    assert_no_sentinel_in_db_and_wal(
        "live sqlite after rss reevaluate",
        api.engine.state_db_path(),
        &[SENTINEL_RSS_SECRET, SENTINEL_FAIL_SECRET],
    );
}

#[tokio::test]
async fn test_managed_indexer_pending_fetch_restart_unchanged_vs_changed() {
    // Subcase A: unchanged indexer config across restart -> fetch succeeds with live key!
    {
        let srv = MockHardeningServer::spawn(true).await;
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("nzbrush.toml");
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.api_key = "test-api-key".into();
        cfg.save_toml(&cfg_path).unwrap();

        let nzo_id = {
            let engine = NzbEngine::with_config_path(cfg, cfg_path.clone()).unwrap();
            let api = TestApiHarness::from_state(
                TempDir::new().unwrap(),
                ApiState::new(Arc::clone(&engine)),
            )
            .await;
            api.post_form_json(
                "mode=set_indexer",
                &[
                    ("name", "idx-restart"),
                    ("url", &srv.url("/api")),
                    ("api_key", SENTINEL_SECRET),
                    ("enabled", "1"),
                ],
            )
            .await;
            let search = api.get_json("mode=search_indexers&q=sample").await;
            let tok = search["search"]["items"][0]["download_token"]
                .as_str()
                .unwrap()
                .to_string();
            let add = api
                .post_form_json("mode=addurl", &[("download_token", &tok)])
                .await;
            let id = add["nzo_ids"][0].as_str().unwrap().to_string();
            // Request shutdown while fetch is blocked on srv gate -> placeholder stays Fetching in SQLite.
            engine.request_shutdown();
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_no_sentinel_in_db_and_wal(
                "pending managed fetch db",
                engine.state_db_path(),
                &[SENTINEL_SECRET],
            );
            id
        };

        srv.clear_recorded();
        srv.unblock_nzb();

        // Restart fresh engine from persisted nzbrush.toml + SecretStore + SQLite.
        let reloaded = Config::load_toml(&cfg_path).unwrap();
        let engine2 = NzbEngine::with_config_path(reloaded, cfg_path.clone()).unwrap();
        engine2.recover_pending_fetches();

        assert!(
            wait_for_job_status(&engine2, &nzo_id, JobStatus::Queued).await,
            "unchanged managed indexer pending fetch must succeed after restart"
        );
        let enc_key: String =
            url::form_urlencoded::byte_serialize(SENTINEL_SECRET.as_bytes()).collect();
        assert!(
            srv.recorded()
                .iter()
                .any(|u| u.contains("t=get")
                    && (u.contains(SENTINEL_SECRET) || u.contains(&enc_key))),
            "restarted fetch should materialize live api_key in memory: {:?}",
            srv.recorded()
        );
    }

    // Subcase B: indexer key OR URL changes before restart -> fails cleanly with ZERO outbound HTTP requests!
    for change_kind in ["change_key", "change_url"] {
        let srv_old = MockHardeningServer::spawn(true).await;
        let srv_new = MockHardeningServer::spawn(false).await;
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("nzbrush.toml");
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.api_key = "test-api-key".into();
        cfg.save_toml(&cfg_path).unwrap();

        let nzo_id = {
            let engine = NzbEngine::with_config_path(cfg, cfg_path.clone()).unwrap();
            let api = TestApiHarness::from_state(
                TempDir::new().unwrap(),
                ApiState::new(Arc::clone(&engine)),
            )
            .await;
            api.post_form_json(
                "mode=set_indexer",
                &[
                    ("name", "idx-changed"),
                    ("url", &srv_old.url("/api")),
                    ("api_key", SENTINEL_SECRET),
                    ("enabled", "1"),
                ],
            )
            .await;
            let search = api.get_json("mode=search_indexers&q=sample").await;
            let tok = search["search"]["items"][0]["download_token"]
                .as_str()
                .unwrap()
                .to_string();
            let add = api
                .post_form_json("mode=addurl", &[("download_token", &tok)])
                .await;
            let id = add["nzo_ids"][0].as_str().unwrap().to_string();

            // Mutate indexer key or URL while fetch is still blocked on srv_old's gate,
            // then shut down so the placeholder stays Fetching in SQLite across restart.
            if change_kind == "change_key" {
                api.post_form_json(
                    "mode=set_indexer",
                    &[
                        ("name", "idx-changed"),
                        ("url", &srv_old.url("/api")),
                        ("api_key", "BrandNewKey_9999"),
                    ],
                )
                .await;
            } else {
                api.post_form_json(
                    "mode=set_indexer",
                    &[("name", "idx-changed"), ("url", &srv_new.url("/api"))],
                )
                .await;
            }
            engine.request_shutdown();
            tokio::time::sleep(Duration::from_millis(50)).await;
            id
        };

        srv_old.clear_recorded();
        srv_new.clear_recorded();
        srv_old.unblock_nzb();

        let reloaded = Config::load_toml(&cfg_path).unwrap();
        let engine2 = NzbEngine::with_config_path(reloaded, cfg_path.clone()).unwrap();
        engine2.recover_pending_fetches();

        assert!(
            wait_for_history_item(&engine2, &nzo_id).await,
            "[{change_kind}] invalidated managed indexer fetch should fail into history"
        );
        let hist = engine2.list_history(false, false, None, None).unwrap();
        let row = hist.iter().find(|h| h.nzo_id == nzo_id).unwrap();
        assert_eq!(row.status, "Failed");
        assert!(
            row.fail_message
                .contains("Indexer configuration changed; please re-run search and re-submit"),
            "[{change_kind}] unexpected fail_message: {}",
            row.fail_message
        );
        assert!(
            srv_old.recorded().is_empty(),
            "[{change_kind}] ZERO outbound requests allowed to old server, got {:?}",
            srv_old.recorded()
        );
        assert!(
            srv_new.recorded().is_empty(),
            "[{change_kind}] ZERO outbound requests allowed to new server, got {:?}",
            srv_new.recorded()
        );

        // Retrying the failed history item must also refuse cleanly with ZERO outbound requests.
        let retry_out = engine2.retry_job(&nzo_id, None, None).unwrap();
        assert!(matches!(
            retry_out,
            nzbrush_engine::engine::RetryOutcome::Refused(ref msg)
                if msg.contains("Indexer configuration changed")
        ));
        assert!(srv_old.recorded().is_empty());
        assert!(srv_new.recorded().is_empty());
    }
}

#[tokio::test]
async fn test_external_signed_addurl_restart_succeeds_from_secret_store_with_zero_db_leaks() {
    let srv = MockHardeningServer::spawn(true).await;
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("nzbrush.toml");
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    cfg.save_toml(&cfg_path).unwrap();

    let enc_ext: String =
        url::form_urlencoded::byte_serialize(SENTINEL_EXT_SECRET.as_bytes()).collect();
    let ext_url = format!("{}/get?id=signed99&apikey={enc_ext}", srv.base_url);

    let nzo_id = {
        let engine = NzbEngine::with_config_path(cfg, cfg_path.clone()).unwrap();
        let id = engine
            .enqueue_add_url_async(
                ext_url.clone(),
                AddJobOptions {
                    password: Some(SENTINEL_PW_SECRET.into()),
                    ..Default::default()
                },
            )
            .unwrap();
        engine.request_shutdown();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_no_sentinel_in_db_and_wal(
            "pending external signed db",
            engine.state_db_path(),
            &[SENTINEL_EXT_SECRET, SENTINEL_PW_SECRET],
        );
        id
    };

    srv.clear_recorded();
    srv.unblock_nzb();

    let reloaded = Config::load_toml(&cfg_path).unwrap();
    let engine2 = NzbEngine::with_config_path(reloaded, cfg_path.clone()).unwrap();
    engine2.recover_pending_fetches();

    assert!(
        wait_for_job_status(&engine2, &nzo_id, JobStatus::Queued).await,
        "external signed addurl must still succeed after restart from SecretStore"
    );
    assert!(
        srv.recorded().iter().any(|u| u.contains("id=signed99")
            && (u.contains(&enc_ext) || u.contains(SENTINEL_EXT_SECRET))),
        "restarted external fetch should send signed key from SecretStore: {:?}",
        srv.recorded()
    );
    assert_no_sentinel_in_db_and_wal(
        "post-restart external db",
        engine2.state_db_path(),
        &[
            SENTINEL_EXT_SECRET,
            SENTINEL_FAIL_SECRET,
            SENTINEL_PW_SECRET,
        ],
    );

    // Subcase: if SecretStore loses the ref (e.g. cross-instance DB restore without local secrets),
    // recover_pending_fetches fails cleanly asking to re-submit with ZERO outbound requests!
    let srv_missing = MockHardeningServer::spawn(true).await;
    let tmp_m = TempDir::new().unwrap();
    let cfg_path_m = tmp_m.path().join("nzbrush.toml");
    let mut cfg_m = Config::with_base_dir(tmp_m.path().join("data"));
    cfg_m.api_key = "test-api-key".into();
    cfg_m.save_toml(&cfg_path_m).unwrap();
    let ext_missing_url = format!("{}/get?id=orphaned&apikey={enc_ext}", srv_missing.base_url);
    let orphan_nzo = {
        let eng = NzbEngine::with_config_path(cfg_m, cfg_path_m.clone()).unwrap();
        let id = eng
            .enqueue_add_url_async(ext_missing_url, AddJobOptions::default())
            .unwrap();
        eng.request_shutdown();
        tokio::time::sleep(Duration::from_millis(50)).await;
        // Wipe local SecretStore credentials file to simulate cross-instance restore.
        let _ = std::fs::remove_file(eng.secret_store().file_path());
        id
    };
    srv_missing.clear_recorded();
    srv_missing.unblock_nzb();
    let reloaded_m = Config::load_toml(&cfg_path_m).unwrap();
    let eng_m2 = NzbEngine::with_config_path(reloaded_m, cfg_path_m).unwrap();
    eng_m2.recover_pending_fetches();
    assert!(wait_for_history_item(&eng_m2, &orphan_nzo).await);
    let hist_m = eng_m2.list_history(false, false, None, None).unwrap();
    let row_m = hist_m.iter().find(|h| h.nzo_id == orphan_nzo).unwrap();
    assert_eq!(row_m.status, "Failed");
    assert!(
        row_m.fail_message.contains("re-submit"),
        "expected re-submit message, got: {}",
        row_m.fail_message
    );
    assert!(
        srv_missing.recorded().is_empty(),
        "ZERO outbound requests allowed for orphaned secret_ref: {:?}",
        srv_missing.recorded()
    );
}

#[tokio::test]
async fn test_restore_redacted_config_lists_missing_credentials_and_never_reuses_old_keys() {
    let srv = MockHardeningServer::spawn(false).await;
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("nzbrush.toml");
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "live-admin-api-key".into();
    cfg.nzb_key = "live-admin-nzb-key".into();
    cfg.servers.push(ServerConfig {
        name: "usenet1".into(),
        host: "news.example".into(),
        username: "u1".into(),
        password: "LiveServerPass!".into(),
        ..Default::default()
    });
    cfg.notifications.push(NotificationChannel {
        name: "wh1".into(),
        enabled: true,
        kind: NotificationChannelKind::Webhook {
            url: format!("{}/hook?token=WebhookSecret!", srv.base_url),
            headers: HashMap::from([("Authorization".into(), "Bearer SuperSecret".into())]),
        },
        events: Vec::new(),
        categories: Vec::new(),
    });
    cfg.save_toml(&cfg_path).unwrap();

    let engine = NzbEngine::with_config_path(cfg, cfg_path.clone()).unwrap();
    let api = TestApiHarness::from_state(tmp, ApiState::new(engine)).await;

    // Configure an indexer & RSS feed on the live instance.
    let saved_idx = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "prod-idx"),
                ("url", &srv.url("/api")),
                ("api_key", SENTINEL_SECRET),
                ("enabled", "1"),
            ],
        )
        .await;
    let old_idx_id = saved_idx["indexer"]["id"].as_str().unwrap().to_string();
    let old_idx_ver = saved_idx["indexer"]["credential_version"].as_u64().unwrap();

    let rss_url = format!("{}/rss?apikey={SENTINEL_RSS_SECRET}", srv.base_url);
    api.post_form_json(
        "mode=set_rss",
        &[("name", "prod-rss"), ("uris", &rss_url), ("enabled", "1")],
    )
    .await;

    // Create redacted backup.
    let bk = api
        .post_form_json("mode=backup_config", &[("value", "redacted_bk.toml")])
        .await;
    assert_eq!(bk["status"], true);
    assert_eq!(bk["redacted"], true);

    let admin_dir = api.engine.config_snapshot().admin_dir;
    let bk_path = admin_dir.join("redacted_bk.toml");
    assert_no_sentinel_in_file(
        "redacted_bk.toml",
        &bk_path,
        &[
            SENTINEL_SECRET,
            SENTINEL_RSS_SECRET,
            "live-admin-api-key",
            "LiveServerPass!",
            "WebhookSecret!",
            "SuperSecret",
        ],
    );

    // Restore redacted backup onto the SAME instance (which still has prod-idx/prod-rss/usenet1).
    let restored = api
        .post_form_json(
            "mode=restore_config",
            &[("value", "redacted_bk.toml"), ("preserve_keys", "1")],
        )
        .await;
    assert_eq!(restored["status"], true);
    let missing = restored["missing_credentials"]
        .as_array()
        .expect("expected missing_credentials array");
    assert!(
        missing
            .iter()
            .any(|m| m["section"] == "indexers" && m["name"] == "prod-idx"),
        "expected prod-idx in missing_credentials: {missing:?}"
    );
    assert!(
        missing
            .iter()
            .any(|m| m["section"] == "rss_feeds" && m["name"] == "prod-rss"),
        "expected prod-rss in missing_credentials: {missing:?}"
    );
    assert!(
        missing
            .iter()
            .any(|m| m["section"] == "servers" && m["name"] == "usenet1"),
        "expected usenet1 in missing_credentials: {missing:?}"
    );

    let snap = api.engine.config_snapshot();
    // Instance admin keys preserved ONLY because preserve_keys=1.
    assert_eq!(snap.api_key, "live-admin-api-key");
    // Local old Indexer/RSS/server keys were NEVER auto-reused by name!
    assert_eq!(snap.indexers[0].api_key, "");
    assert_ne!(snap.indexers[0].id, old_idx_id);
    assert!(snap.indexers[0].credential_version > old_idx_ver);
    assert_eq!(snap.servers[0].password, "");
    assert!(!snap.rss_feeds[0].enabled);
    assert!(snap.rss_feeds[0].uri.is_empty());

    // Also verify a crafted backup with literal SECRET_MASK and sec:<uuid> is stripped and never accepted!
    let mut crafted = snap.clone();
    crafted.indexers = vec![IndexerConfig {
        id: "old".into(),
        credential_version: 1,
        revision: 1,
        name: "mask-idx".into(),
        url: srv.url("/api"),
        api_key: SECRET_MASK.into(),
        enabled: true,
        categories: Vec::new(),
        ..Default::default()
    }];
    crafted.indexers.push(IndexerConfig {
        id: "old2".into(),
        credential_version: 1,
        revision: 1,
        name: "secref-idx".into(),
        url: srv.url("/api"),
        api_key: "sec:deadbeef".into(),
        enabled: true,
        categories: Vec::new(),
        ..Default::default()
    });
    let crafted_path = admin_dir.join("crafted_placeholders.toml");
    crafted.save_toml(&crafted_path).unwrap();

    let res_crafted = api
        .post_form_json(
            "mode=restore_config",
            &[
                ("value", "crafted_placeholders.toml"),
                ("preserve_keys", "1"),
            ],
        )
        .await;
    assert_eq!(res_crafted["status"], true);
    let snap2 = api.engine.config_snapshot();
    assert_eq!(snap2.indexers[0].api_key, "");
    assert_eq!(snap2.indexers[1].api_key, "");
    let missing2 = res_crafted["missing_credentials"].as_array().unwrap();
    assert!(missing2
        .iter()
        .any(|m| m["section"] == "indexers" && m["name"] == "mask-idx"));
    assert!(missing2
        .iter()
        .any(|m| m["section"] == "indexers" && m["name"] == "secref-idx"));
}

#[tokio::test]
async fn test_rss_multi_url_strict_masking_save_and_preview() {
    let srv = MockHardeningServer::spawn(false).await;
    let api = TestApiHarness::new(false).await;

    let url_a = format!("{}/rss?apikey=KeyAlpha111&cat=1000", srv.base_url);
    let url_b = format!("{}/rss2?apikey=KeyBeta222&cat=2000", srv.base_url);
    let masked_a = format!("{}/rss?apikey={SECRET_MASK}&cat=1000", srv.base_url);
    let masked_b = format!("{}/rss2?apikey={SECRET_MASK}&cat=2000", srv.base_url);

    // Save two unambiguous secret-bearing URLs.
    let initial = api
        .post_form_json(
            "mode=set_rss",
            &[("name", "multi"), ("uris", &format!("{url_a}\n{url_b}"))],
        )
        .await;
    assert_eq!(initial["status"], true);

    // 1. Unambiguous reorder of masked URLs succeeds on BOTH save and preview!
    let reordered_masked = format!("{masked_b}\n{masked_a}");
    let prev_ok = api
        .post_form_resp(
            "mode=rss_preview",
            &[("name", "multi"), ("uris", &reordered_masked)],
        )
        .await;
    assert_eq!(prev_ok.status(), reqwest::StatusCode::OK);

    let save_ok = api
        .post_form_resp(
            "mode=set_rss",
            &[("name", "multi"), ("uris", &reordered_masked)],
        )
        .await;
    assert_eq!(save_ok.status(), reqwest::StatusCode::OK);
    assert_eq!(
        api.engine.config_snapshot().rss_feeds[0].effective_uris(),
        vec![url_b.clone(), url_a.clone()]
    );

    // 2. Positional / cross-target / similar-path masked rehydration MUST fail with 400 on BOTH save and preview!
    let bad_masked_cases = [
        // Cross-target host change
        format!("http://127.0.0.1:9/rss?apikey={SECRET_MASK}&cat=1000"),
        // Similar path change (trailing slash / different path)
        format!("{}/rss/?apikey={SECRET_MASK}&cat=1000", srv.base_url),
        // Extra query param on masked URL
        format!("{}/rss?apikey={SECRET_MASK}&cat=1000&extra=1", srv.base_url),
        // Internal sec: reference
        "sec:0123456789abcdef".to_string(),
    ];
    for bad in &bad_masked_cases {
        let r_save = api
            .post_form_resp("mode=set_rss", &[("name", "multi"), ("uris", bad)])
            .await;
        assert_eq!(
            r_save.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "set_rss must reject {bad}"
        );
        let r_prev = api
            .post_form_resp("mode=rss_preview", &[("name", "multi"), ("uris", bad)])
            .await;
        assert_eq!(
            r_prev.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "rss_preview must reject {bad}"
        );
    }

    // 3. Ambiguous duplicate masked URLs (two saved URLs with different keys that mask identically)
    //    MUST be rejected with 400 on BOTH save and preview!
    let amb_1 = format!("{}/rss?apikey=FirstKey111", srv.base_url);
    let amb_2 = format!("{}/rss?apikey=SecondKey222", srv.base_url);
    let amb_masked = format!("{}/rss?apikey={SECRET_MASK}", srv.base_url);
    let saved_amb = api
        .post_form_json(
            "mode=set_rss",
            &[("name", "ambig"), ("uris", &format!("{amb_1}\n{amb_2}"))],
        )
        .await;
    assert_eq!(saved_amb["status"], true);

    let r_amb_save = api
        .post_form_resp("mode=set_rss", &[("name", "ambig"), ("uris", &amb_masked)])
        .await;
    assert_eq!(r_amb_save.status(), reqwest::StatusCode::BAD_REQUEST);

    let r_amb_prev = api
        .post_form_resp(
            "mode=rss_preview",
            &[("name", "ambig"), ("uris", &amb_masked)],
        )
        .await;
    assert_eq!(r_amb_prev.status(), reqwest::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_manual_toml_indexer_url_edit_invalidates_bound_key_on_restart() {
    let srv_a = MockHardeningServer::spawn(false).await;
    let srv_b = MockHardeningServer::spawn(false).await;
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("nzbrush.toml");
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    cfg.save_toml(&cfg_path).unwrap();

    let fake_key_a = "FakeKeyA_9481!+Spec";
    let (old_sec_ref, old_version) = {
        let engine = NzbEngine::with_config_path(cfg, cfg_path.clone()).unwrap();
        let api =
            TestApiHarness::from_state(TempDir::new().unwrap(), ApiState::new(Arc::clone(&engine)))
                .await;
        let saved = api
            .post_form_json(
                "mode=set_indexer",
                &[
                    ("name", "manual-edit-idx"),
                    ("url", &srv_a.url("/api")),
                    ("api_key", fake_key_a),
                    ("enabled", "1"),
                ],
            )
            .await;
        assert_eq!(saved["status"], true);

        let on_disk = Config::load_toml(&cfg_path).unwrap();
        assert!(nzbrush_core::is_secret_ref(&on_disk.indexers[0].api_key));
        assert_no_sentinel_in_file("nzbrush.toml before manual edit", &cfg_path, &[fake_key_a]);
        let sec_ref = on_disk.indexers[0].api_key.clone();
        let ver = on_disk.indexers[0].credential_version;
        engine.request_shutdown();
        (sec_ref, ver)
    };

    // Manually edit nzbrush.toml on disk: point url at srv_b while leaving api_key = "sec:..." intact.
    let raw_toml = std::fs::read_to_string(&cfg_path).unwrap();
    let edited_toml = raw_toml.replace(&srv_a.url("/api"), &srv_b.url("/api"));
    assert_ne!(raw_toml, edited_toml);
    assert!(edited_toml.contains(&old_sec_ref));
    std::fs::write(&cfg_path, edited_toml).unwrap();

    srv_a.clear_recorded();
    srv_b.clear_recorded();

    // Restart fresh engine from the manually edited nzbrush.toml.
    let reloaded = Config::load_toml(&cfg_path).unwrap();
    let engine2 = NzbEngine::with_config_path(reloaded, cfg_path.clone()).unwrap();

    let snap = engine2.config_snapshot();
    assert_eq!(snap.indexers[0].url, srv_b.url("/api"));
    assert!(
        snap.indexers[0].api_key.is_empty(),
        "bound API key must be cleared after manual TOML URL edit"
    );
    assert!(
        snap.indexers[0].credential_version > old_version,
        "credential_version must bump when bound key is invalidated"
    );
    assert_eq!(
        engine2.secret_store().get_secret(&old_sec_ref).unwrap(),
        None,
        "invalidated secret ref must be removed from SecretStore"
    );

    // On-disk nzbrush.toml must also be re-persisted with cleared api_key and bumped version.
    let repersisted = Config::load_toml(&cfg_path).unwrap();
    assert!(repersisted.indexers[0].api_key.is_empty());
    assert_eq!(
        repersisted.indexers[0].credential_version,
        snap.indexers[0].credential_version
    );

    // Searching and testing must hit srv_b with ZERO FakeKeyA (and zero hits to srv_a).
    let api2 = TestApiHarness::from_state(tmp, ApiState::new(Arc::clone(&engine2))).await;
    let search = api2.get_json("mode=search_indexers&q=sample").await;
    assert_eq!(search["status"], true);
    let test_resp = api2
        .post_form_json("mode=test_indexer", &[("name", "manual-edit-idx")])
        .await;
    assert_eq!(test_resp["status"], true);

    assert!(
        srv_a.recorded().is_empty(),
        "old server srv_a must receive zero requests: {:?}",
        srv_a.recorded()
    );
    let b_hits = srv_b.recorded();
    assert!(
        !b_hits.is_empty(),
        "expected search/test requests to reach srv_b"
    );
    let enc_fake: String = url::form_urlencoded::byte_serialize(fake_key_a.as_bytes()).collect();
    for hit in &b_hits {
        assert!(
            !hit.contains(fake_key_a) && !hit.contains(&enc_fake) && !hit.contains("FakeKeyA"),
            "srv_b received leaked old key in request: {hit}"
        );
    }
}

#[tokio::test]
async fn test_cross_admin_dir_config_restore_preserves_live_admin_dir_and_keeps_new_key_across_restart(
) {
    let srv = MockHardeningServer::spawn(false).await;
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("nzbrush.toml");
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "live-admin-api-key".into();
    cfg.nzb_key = "live-admin-nzb-key".into();
    cfg.save_toml(&cfg_path).unwrap();

    let live_admin_dir = cfg.admin_dir.clone();
    let other_admin_dir = tmp.path().join("other_admin");
    let new_key = "RestoredKey_7741!+Spec";

    {
        let engine = NzbEngine::with_config_path(cfg, cfg_path.clone()).unwrap();
        let api =
            TestApiHarness::from_state(TempDir::new().unwrap(), ApiState::new(Arc::clone(&engine)))
                .await;

        // Build a backup whose admin_dir points to a completely different directory.
        let mut backup_cfg = Config::with_base_dir(tmp.path().join("other_data"));
        backup_cfg.admin_dir = other_admin_dir.clone();
        backup_cfg.indexers.push(IndexerConfig {
            id: "old-id".into(),
            credential_version: 1,
            revision: 1,
            name: "restored-idx".into(),
            url: srv.url("/api"),
            api_key: String::new(),
            enabled: true,
            categories: Vec::new(),
            ..Default::default()
        });
        let backup_path = live_admin_dir.join("cross_admin_backup.toml");
        backup_cfg.save_toml(&backup_path).unwrap();

        // Restore the cross-admin_dir backup.
        let restored = api
            .post_form_json(
                "mode=restore_config",
                &[("value", "cross_admin_backup.toml"), ("preserve_keys", "1")],
            )
            .await;
        assert_eq!(restored["status"], true);
        assert_eq!(restored["preserved_admin_dir"], true);
        let warning = restored["warning"]
            .as_str()
            .expect("expected warning notice when admin_dir is preserved");
        assert!(
            warning.contains("admin_dir"),
            "unexpected admin_dir notice: {warning}"
        );

        // Live config and persisted nzbrush.toml must stay pinned to live_admin_dir.
        assert_eq!(engine.config_snapshot().admin_dir, live_admin_dir);
        assert_eq!(
            Config::load_toml(&cfg_path).unwrap().admin_dir,
            live_admin_dir
        );

        // Re-enter the indexer API key on the restored config.
        let saved = api
            .post_form_json(
                "mode=set_indexer",
                &[
                    ("name", "restored-idx"),
                    ("url", &srv.url("/api")),
                    ("api_key", new_key),
                    ("enabled", "1"),
                ],
            )
            .await;
        assert_eq!(saved["status"], true);
        assert_eq!(engine.config_snapshot().indexers[0].api_key, new_key);
        engine.request_shutdown();
    }

    // Restart a fresh NzbEngine from the persisted nzbrush.toml and verify the key survives!
    srv.clear_recorded();
    let reloaded = Config::load_toml(&cfg_path).unwrap();
    assert_eq!(reloaded.admin_dir, live_admin_dir);
    let engine2 = NzbEngine::with_config_path(reloaded, cfg_path.clone()).unwrap();
    let snap2 = engine2.config_snapshot();
    assert_eq!(snap2.admin_dir, live_admin_dir);
    assert_eq!(
        snap2.indexers[0].api_key, new_key,
        "re-entered indexer API key must survive restart after cross-admin_dir config restore"
    );

    let api2 = TestApiHarness::from_state(tmp, ApiState::new(Arc::clone(&engine2))).await;
    let search = api2.get_json("mode=search_indexers&q=sample").await;
    assert_eq!(search["status"], true);
    let enc_new: String = url::form_urlencoded::byte_serialize(new_key.as_bytes()).collect();
    assert!(
        srv.recorded()
            .iter()
            .any(|u| u.contains(new_key) || u.contains(&enc_new)),
        "restarted engine should send re-entered API key to indexer: {:?}",
        srv.recorded()
    );
}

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
