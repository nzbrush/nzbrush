use super::super::TestApiHarness;
use crate::ApiState;
use axum::{extract::State, http::Uri, routing::any, Router};
use nzbrush_core::config::{Config, IndexerConfig, SECRET_MASK};
use nzbrush_engine::engine::NzbEngine;
use parking_lot::Mutex;
use std::sync::Arc;
use tempfile::TempDir;

const FAKE_KEY_A: &str = "SENTINEL-FAKE-KEY-ALPHA-991";
const FAKE_KEY_B: &str = "SENTINEL-FAKE-KEY-BETA-882";

#[derive(Clone, Default)]
struct MockIndexerState {
    requests: Arc<Mutex<Vec<String>>>,
}

struct MockIndexerServer {
    base_url: String,
    port: u16,
    state: MockIndexerState,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockIndexerServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockIndexerServer {
    async fn spawn(label: &'static str) -> Self {
        let state = MockIndexerState::default();
        let router = Router::new()
            .fallback(any(
                move |State(st): State<MockIndexerState>, uri: Uri| async move {
                    st.requests.lock().push(uri.to_string());
                    if uri.path() == "/denied" {
                        return axum::response::IntoResponse::into_response((
                            axum::http::StatusCode::FORBIDDEN,
                            [
                                ("content-type", "text/html; charset=utf-8"),
                                ("cf-ray", "1234567890abcdef-SIN"),
                                ("set-cookie", "session=private-cookie"),
                            ],
                            format!("<html><h1>Sorry, you have been blocked</h1><script>{FAKE_KEY_A}</script>private-body 192.0.2.2</html>"),
                        ));
                    }
                    let xml = format!(
                        r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:newznab="http://www.newznab.com/DTD/2010/feeds/attributes/">
  <channel>
    <title>Mock {label}</title>
    <item>
      <title>Sample.Release.{label}</title>
      <guid isPermaLink="false">guid-{label}-1</guid>
      <enclosure url="http://127.0.0.1:9/nzb/{label}.nzb" length="12345" type="application/x-nzb"/>
      <category>Movies</category>
    </item>
  </channel>
</rss>"#
                    );
                    axum::response::IntoResponse::into_response((
                        axum::http::StatusCode::OK,
                        [(axum::http::header::CONTENT_TYPE, "application/rss+xml")],
                        xml,
                    ))
                },
            ))
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        Self {
            base_url: format!("http://127.0.0.1:{port}"),
            port,
            state,
            handle,
        }
    }

    fn url(&self, path_and_query: &str) -> String {
        format!("{}{path_and_query}", self.base_url)
    }

    fn recorded(&self) -> Vec<String> {
        self.state.requests.lock().clone()
    }

    fn clear_recorded(&self) {
        self.state.requests.lock().clear();
    }
}

#[tokio::test]
async fn test_indexer_five_row_save_and_test_matrix_with_two_listeners() {
    let srv_a = MockIndexerServer::spawn("A").await;
    let srv_b = MockIndexerServer::spawn("B").await;
    let api = TestApiHarness::new(false).await;

    let url_a = srv_a.url("/api?z=1&a=2");
    let url_b = srv_b.url("/api?z=1&a=2");

    // Create indexer on listener A with fake sentinel key A.
    let created = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "idx-main"),
                ("url", &url_a),
                ("api_key", FAKE_KEY_A),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(created["status"], true);
    assert_eq!(created["key_cleared"], false);
    assert_eq!(created["indexer"]["api_key"], SECRET_MASK);
    assert_eq!(created["indexer"]["api_key_configured"], true);
    assert_eq!(created["indexer"]["url"], url_a);
    let id_initial = created["indexer"]["id"].as_str().unwrap().to_string();
    let v1 = created["indexer"]["credential_version"].as_u64().unwrap();
    assert!(!id_initial.is_empty());
    assert!(v1 >= 1);

    // Row 1: Same URL + omitted / empty / mask keeps key & version, and test uses bound key.
    for key_params in [
        vec![("name", "idx-main"), ("enabled", "0")],
        vec![
            ("name", "idx-main"),
            ("url", url_a.as_str()),
            ("api_key", ""),
        ],
        vec![
            ("name", "idx-main"),
            ("url", url_a.as_str()),
            ("api_key", SECRET_MASK),
            ("enabled", "1"),
        ],
    ] {
        srv_a.clear_recorded();
        let test_res = api.post_form_json("mode=test_indexer", &key_params).await;
        assert_eq!(test_res["status"], true);
        let reqs_a = srv_a.recorded();
        assert_eq!(reqs_a.len(), 2);
        assert!(
            reqs_a.iter().all(|r| r.contains(FAKE_KEY_A)),
            "same-URL test must send bound key A: {reqs_a:?}"
        );

        let save_res = api.post_form_json("mode=set_indexer", &key_params).await;
        assert_eq!(save_res["status"], true);
        assert_eq!(save_res["key_cleared"], false);
        assert_eq!(save_res["indexer"]["id"], id_initial);
        assert_eq!(save_res["indexer"]["credential_version"], v1);
        assert_eq!(save_res["indexer"]["api_key_configured"], true);
        assert_eq!(api.engine.config_snapshot().indexers[0].api_key, FAKE_KEY_A);
    }

    // Row 2: URL changed to B + omitted / empty:
    //   - Draft test hits B WITHOUT key A and leaves saved config untouched.
    //   - Save clears stored key, saves B, sets key_cleared=true, bumps version.
    for empty_variant in [
        vec![("name", "idx-main"), ("url", url_b.as_str())],
        vec![
            ("name", "idx-main"),
            ("url", url_b.as_str()),
            ("api_key", ""),
        ],
    ] {
        srv_b.clear_recorded();
        let draft_res = api
            .post_form_json("mode=test_indexer", &empty_variant)
            .await;
        assert_eq!(draft_res["status"], true);
        let reqs_b = srv_b.recorded();
        assert_eq!(reqs_b.len(), 2);
        assert!(
            reqs_b
                .iter()
                .all(|r| !r.contains(FAKE_KEY_A) && !r.contains("apikey=")),
            "Row 2 draft test leaked key to B: {reqs_b:?}"
        );
        // Saved config untouched after draft test
        assert_eq!(api.engine.config_snapshot().indexers[0].url, url_a);
        assert_eq!(api.engine.config_snapshot().indexers[0].api_key, FAKE_KEY_A);
    }

    // Row 3: URL changed to B + SECRET_MASK:
    //   - Draft test returns HTTP 400 with ZERO outbound requests to B!
    srv_b.clear_recorded();
    let masked_draft = api
        .post_form_resp(
            "mode=test_indexer",
            &[
                ("name", "idx-main"),
                ("url", &url_b),
                ("api_key", SECRET_MASK),
            ],
        )
        .await;
    assert_eq!(masked_draft.status(), reqwest::StatusCode::BAD_REQUEST);
    assert!(
        srv_b.recorded().is_empty(),
        "Row 3 masked draft test must make zero outbound requests"
    );

    //   - Save with changed URL + SECRET_MASK clears old key, saves B, bumps version.
    let save_r3 = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "idx-main"),
                ("url", &url_b),
                ("api_key", SECRET_MASK),
            ],
        )
        .await;
    assert_eq!(save_r3["status"], true);
    assert_eq!(save_r3["key_cleared"], true);
    assert!(save_r3["notice"].as_str().is_some());
    assert_eq!(save_r3["indexer"]["api_key"], "");
    assert_eq!(save_r3["indexer"]["api_key_configured"], false);
    assert_eq!(save_r3["indexer"]["url"], url_b);
    let v2 = save_r3["indexer"]["credential_version"].as_u64().unwrap();
    assert!(v2 > v1);
    assert_eq!(api.engine.config_snapshot().indexers[0].api_key, "");

    // Restore A + FAKE_KEY_A to test Row 2 save, Row 4, and Row 5 cleanly.
    let back_to_a = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "idx-main"),
                ("url", &url_a),
                ("api_key", FAKE_KEY_A),
            ],
        )
        .await;
    let v3 = back_to_a["indexer"]["credential_version"].as_u64().unwrap();
    assert!(v3 > v2);

    // Row 2 Save (URL changed + omitted key) clears key and bumps version.
    let save_r2 = api
        .post_form_json("mode=set_indexer", &[("name", "idx-main"), ("url", &url_b)])
        .await;
    assert_eq!(save_r2["status"], true);
    assert_eq!(save_r2["key_cleared"], true);
    assert_eq!(save_r2["indexer"]["api_key"], "");
    assert_eq!(save_r2["indexer"]["api_key_configured"], false);
    let v4 = save_r2["indexer"]["credential_version"].as_u64().unwrap();
    assert!(v4 > v3);

    // Rebind A + FAKE_KEY_A for Row 4.
    let back_to_a2 = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "idx-main"),
                ("url", &url_a),
                ("api_key", FAKE_KEY_A),
            ],
        )
        .await;
    let v5 = back_to_a2["indexer"]["credential_version"]
        .as_u64()
        .unwrap();

    // Row 4: URL changed to B + explicit FAKE_KEY_B:
    //   - Draft test sends ONLY FAKE_KEY_B to B without mutating saved config.
    srv_b.clear_recorded();
    let draft_r4 = api
        .post_form_json(
            "mode=test_indexer",
            &[
                ("name", "idx-main"),
                ("url", &url_b),
                ("api_key", FAKE_KEY_B),
            ],
        )
        .await;
    assert_eq!(draft_r4["status"], true);
    let reqs_b = srv_b.recorded();
    assert_eq!(reqs_b.len(), 2);
    assert!(reqs_b.iter().all(|r| r.contains(FAKE_KEY_B)));
    assert!(!reqs_b[0].contains(FAKE_KEY_A));
    assert_eq!(api.engine.config_snapshot().indexers[0].url, url_a);
    assert_eq!(api.engine.config_snapshot().indexers[0].api_key, FAKE_KEY_A);

    //   - Save binds ONLY FAKE_KEY_B and bumps version.
    let save_r4 = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "idx-main"),
                ("url", &url_b),
                ("api_key", FAKE_KEY_B),
            ],
        )
        .await;
    assert_eq!(save_r4["status"], true);
    assert_eq!(save_r4["key_cleared"], false);
    assert_eq!(save_r4["indexer"]["api_key"], SECRET_MASK);
    assert_eq!(save_r4["indexer"]["api_key_configured"], true);
    let v6 = save_r4["indexer"]["credential_version"].as_u64().unwrap();
    assert!(v6 > v5);
    assert_eq!(api.engine.config_snapshot().indexers[0].api_key, FAKE_KEY_B);

    // Row 5: Explicit clear_api_key=1 on same URL:
    //   - Draft test hits B with NO key and leaves FAKE_KEY_B stored.
    srv_b.clear_recorded();
    let draft_r5 = api
        .post_form_json(
            "mode=test_indexer",
            &[("name", "idx-main"), ("clear_api_key", "1")],
        )
        .await;
    assert_eq!(draft_r5["status"], true);
    let reqs_b = srv_b.recorded();
    assert_eq!(reqs_b.len(), 2);
    assert!(reqs_b
        .iter()
        .all(|r| !r.contains(FAKE_KEY_B) && !r.contains("apikey=")));
    assert_eq!(api.engine.config_snapshot().indexers[0].api_key, FAKE_KEY_B);

    //   - Save clears key on same URL and bumps version.
    let save_r5 = api
        .post_form_json(
            "mode=set_indexer",
            &[("name", "idx-main"), ("clear_api_key", "1")],
        )
        .await;
    assert_eq!(save_r5["status"], true);
    assert_eq!(save_r5["key_cleared"], true);
    assert_eq!(save_r5["indexer"]["api_key"], "");
    assert_eq!(save_r5["indexer"]["api_key_configured"], false);
    let v7 = save_r5["indexer"]["credential_version"].as_u64().unwrap();
    assert!(v7 > v6);
    assert_eq!(api.engine.config_snapshot().indexers[0].api_key, "");
}

#[tokio::test]
async fn test_indexer_same_domain_path_slash_query_scheme_port_rebind_and_validation() {
    let srv_a = MockIndexerServer::spawn("A").await;
    let srv_b = MockIndexerServer::spawn("B").await;
    let api = TestApiHarness::new(false).await;

    let base_url = srv_a.url("/api?z=1&a=2");
    let created = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "idx-var"),
                ("url", &base_url),
                ("api_key", FAKE_KEY_A),
            ],
        )
        .await;
    assert_eq!(created["status"], true);
    assert_eq!(created["indexer"]["url"], base_url);

    // Every single textual URL variation on the same host (path, trailing slash, query order,
    // scheme, port) must trigger re-binding: masked draft test -> 400 (zero outbound),
    // save with omitted key -> clears old key.
    let variants = [
        srv_a.url("/api/?z=1&a=2"),
        srv_a.url("/api?a=2&z=1"),
        srv_a.url("/api/v2?z=1&a=2"),
        format!("https://127.0.0.1:{}/api?z=1&a=2", srv_a.port),
        srv_b.url("/api?z=1&a=2"),
    ];
    for variant in &variants {
        // Re-bind to base_url + FAKE_KEY_A before each variant check.
        api.post_form_json(
            "mode=set_indexer",
            &[
                ("name", "idx-var"),
                ("url", &base_url),
                ("api_key", FAKE_KEY_A),
            ],
        )
        .await;
        srv_a.clear_recorded();
        srv_b.clear_recorded();

        // Masked draft test -> 400 + zero outbound
        let bad_draft = api
            .post_form_resp(
                "mode=test_indexer",
                &[
                    ("name", "idx-var"),
                    ("url", variant),
                    ("api_key", SECRET_MASK),
                ],
            )
            .await;
        assert_eq!(
            bad_draft.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "variant {variant} masked draft test must return 400"
        );
        assert!(srv_a.recorded().is_empty());
        assert!(srv_b.recorded().is_empty());

        // Save with omitted key clears old key and preserves exact variant URL text.
        let saved = api
            .post_form_json("mode=set_indexer", &[("name", "idx-var"), ("url", variant)])
            .await;
        assert_eq!(saved["status"], true);
        assert_eq!(saved["key_cleared"], true);
        assert_eq!(saved["indexer"]["url"], *variant);
        assert_eq!(saved["indexer"]["api_key_configured"], false);
        assert_eq!(api.engine.config_snapshot().indexers[0].api_key, "");
    }

    // Validation rejections: explicit empty URL, masked URL, userinfo, fragment, port 0,
    // embedded credential query params, conflicting key fields, mask on new record.
    let invalid_urls = [
        "",
        "   ",
        "ftp://127.0.0.1:9000/api",
        &format!("http://127.0.0.1:{}/api?foo={SECRET_MASK}", srv_a.port),
        &format!("http://user:pass@127.0.0.1:{}/api", srv_a.port),
        &format!("http://127.0.0.1:{}/api#section", srv_a.port),
        "http://127.0.0.1:0/api",
        &format!("http://127.0.0.1:{}/api?apikey=NOPE", srv_a.port),
        &format!("http://127.0.0.1:{}/api?token=NOPE", srv_a.port),
        &format!("http://127.0.0.1:{}/api?auth=NOPE", srv_a.port),
        &format!("http://127.0.0.1:{}/api?api=NOPE", srv_a.port),
        &format!("http://127.0.0.1:{}/api?secret=NOPE", srv_a.port),
        &format!("http://127.0.0.1:{}/api?password=NOPE", srv_a.port),
    ];
    for bad_url in invalid_urls {
        let resp = api
            .post_form_resp("mode=set_indexer", &[("name", "idx-var"), ("url", bad_url)])
            .await;
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "expected 400 for invalid URL {bad_url:?}"
        );
    }

    // Conflicting key fields
    for conflict in [
        vec![
            ("name", "idx-var"),
            ("clear_api_key", "1"),
            ("api_key", "k1"),
        ],
        vec![
            ("name", "idx-var"),
            ("clear_api_key", "1"),
            ("api_key", SECRET_MASK),
        ],
        vec![("name", "idx-var"), ("api_key", "k1"), ("key", "k2")],
    ] {
        let resp = api.post_form_resp("mode=set_indexer", &conflict).await;
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    }

    // Mask on brand-new record rejected (both save and test)
    let new_masked_save = api
        .post_form_resp(
            "mode=set_indexer",
            &[
                ("name", "brand-new"),
                ("url", &base_url),
                ("api_key", SECRET_MASK),
            ],
        )
        .await;
    assert_eq!(new_masked_save.status(), reqwest::StatusCode::BAD_REQUEST);

    let new_masked_test = api
        .post_form_resp(
            "mode=test_indexer",
            &[
                ("name", "brand-new"),
                ("url", &base_url),
                ("api_key", SECRET_MASK),
            ],
        )
        .await;
    assert_eq!(new_masked_test.status(), reqwest::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_indexer_concurrency_stale_version_delete_recreate_and_restore() {
    let srv_a = MockIndexerServer::spawn("A").await;
    let srv_b = MockIndexerServer::spawn("B").await;
    let api = TestApiHarness::new(false).await;

    let url_a = srv_a.url("/api");

    let created = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "race-idx"),
                ("url", &url_a),
                ("api_key", FAKE_KEY_A),
            ],
        )
        .await;
    let id1 = created["indexer"]["id"].as_str().unwrap().to_string();
    let v1 = created["indexer"]["credential_version"].as_u64().unwrap();

    // Launch 8 concurrent updates that all assert expected_version = v1 and change the URL/key.
    // Exactly ONE must win with 200 OK; every other must fail with 409 Conflict.
    let mut join_set = tokio::task::JoinSet::new();
    for i in 0..8usize {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let endpoint = format!(
            "http://{}/api?mode=set_indexer&apikey=test-api-key",
            api.addr
        );
        let target_url = srv_b.url(&format!("/api/{i}"));
        let new_key = format!("CONCURRENT-KEY-{i}");
        let v1_str = v1.to_string();
        join_set.spawn(async move {
            client
                .post(endpoint)
                .form(&[
                    ("name", "race-idx"),
                    ("url", target_url.as_str()),
                    ("api_key", new_key.as_str()),
                    ("expected_version", v1_str.as_str()),
                ])
                .send()
                .await
                .unwrap()
                .status()
        });
    }
    let mut ok_count = 0usize;
    let mut conflict_count = 0usize;
    while let Some(res) = join_set.join_next().await {
        match res.unwrap() {
            reqwest::StatusCode::OK => ok_count += 1,
            reqwest::StatusCode::CONFLICT => conflict_count += 1,
            other => panic!("unexpected status in concurrent update: {other}"),
        }
    }
    assert_eq!(ok_count, 1, "exactly one concurrent writer must win");
    assert_eq!(
        conflict_count, 7,
        "all other concurrent writers must get 409"
    );

    // Stale expected_version on del_indexer returns 409; current version succeeds.
    let cur_ver = api.engine.config_snapshot().indexers[0].credential_version;
    assert!(cur_ver > v1);
    let stale_del = api
        .post_form_resp(
            "mode=del_indexer",
            &[("name", "race-idx"), ("expected_version", &v1.to_string())],
        )
        .await;
    assert_eq!(stale_del.status(), reqwest::StatusCode::CONFLICT);
    assert_eq!(api.engine.config_snapshot().indexers.len(), 1);

    let ok_del = api
        .post_form_json(
            "mode=del_indexer",
            &[
                ("name", "race-idx"),
                ("expected_version", &cur_ver.to_string()),
            ],
        )
        .await;
    assert_eq!(ok_del["status"], true);
    assert!(api.engine.config_snapshot().indexers.is_empty());

    // Recreate with the exact same name -> fresh UUID id AND strictly higher version (never reused).
    let recreated = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "race-idx"),
                ("url", &url_a),
                ("api_key", FAKE_KEY_A),
            ],
        )
        .await;
    let id2 = recreated["indexer"]["id"].as_str().unwrap().to_string();
    let v_recreated = recreated["indexer"]["credential_version"].as_u64().unwrap();
    assert_ne!(id2, id1, "recreated indexer must have a fresh UUID id");
    assert!(
        v_recreated > cur_ver + 1,
        "delete bumped counter so recreated version {v_recreated} must exceed deleted+1 ({})",
        cur_ver + 1
    );

    // Config restore: write a backup TOML containing a legacy embedded-key URL and older version,
    // restore it via mode=restore_config, verify migration + fresh ID + strictly higher version.
    let admin_dir = api.engine.config_snapshot().admin_dir;
    let backup_path = admin_dir.join("legacy_restore_test.toml");
    let mut legacy_cfg = api.engine.config_snapshot();
    legacy_cfg.indexer_version_counter = 1;
    legacy_cfg.indexers = vec![IndexerConfig {
        id: id1.clone(),
        credential_version: 1,
        revision: 9,
        name: "race-idx".into(),
        url: format!(
            "{}?foo=1&apikey=RESTORED-LEGACY-KEY&bar=2",
            srv_a.url("/api")
        ),
        api_key: String::new(),
        enabled: true,
        categories: vec![],
        ..Default::default()
    }];
    legacy_cfg.save_toml(&backup_path).unwrap();

    let restore_resp = api
        .post_form_json(
            "mode=restore_config",
            &[
                ("value", "legacy_restore_test.toml"),
                ("preserve_keys", "1"),
            ],
        )
        .await;
    assert_eq!(restore_resp["status"], true);
    let restored_snap = api.engine.config_snapshot();
    let restored_idx = &restored_snap.indexers[0];
    assert_eq!(
        restored_idx.url,
        format!("{}?foo=1&bar=2", srv_a.url("/api"))
    );
    assert_eq!(restored_idx.api_key, "RESTORED-LEGACY-KEY");
    assert_ne!(restored_idx.id, id1);
    assert_ne!(restored_idx.id, id2);
    assert_eq!(
        restored_idx.revision, 1,
        "restored indexers must start with a clean revision = 1"
    );
    assert!(
        restored_idx.credential_version > v_recreated,
        "restored version {} must be strictly above pre-restore version {}",
        restored_idx.credential_version,
        v_recreated
    );
}

#[tokio::test]
async fn test_indexer_revision_optimistic_concurrency_covers_non_credential_fields_and_delete() {
    let srv_a = MockIndexerServer::spawn("A").await;
    let api = TestApiHarness::new(false).await;
    let url_a = srv_a.url("/api");

    // Create indexer -> starts at revision 1 and exposes revision in set_indexer & get_config.
    let created = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "rev-idx"),
                ("url", &url_a),
                ("api_key", FAKE_KEY_A),
                ("categories", "2000"),
            ],
        )
        .await;
    assert_eq!(created["status"], true);
    let initial_cred_ver = created["indexer"]["credential_version"].as_u64().unwrap();
    assert_eq!(created["indexer"]["revision"], 1);

    let cfg_json = api.get_json("mode=get_config&section=indexers").await;
    let cfg_idx = &cfg_json["config"]["indexers"][0];
    assert_eq!(cfg_idx["revision"], 1);
    assert_eq!(cfg_idx["credential_version"], initial_cred_ver);

    // Client 1 toggles enabled=false with expected_revision=1 -> 200 OK, revision=2,
    // while credential_version stays unchanged!
    let toggled = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "rev-idx"),
                ("enabled", "0"),
                ("expected_revision", "1"),
            ],
        )
        .await;
    assert_eq!(toggled["status"], true);
    assert_eq!(toggled["indexer"]["enabled"], false);
    assert_eq!(toggled["indexer"]["revision"], 2);
    assert_eq!(
        toggled["indexer"]["credential_version"], initial_cred_ver,
        "pure enable/disable toggle must NOT bump credential_version"
    );

    // Client 2 (still on stale revision=1, even with current credential_version) attempts:
    // 1) Toggle enabled=true -> HTTP 409 Conflict
    let stale_toggle = api
        .post_form_resp(
            "mode=set_indexer",
            &[
                ("name", "rev-idx"),
                ("enabled", "1"),
                ("expected_version", &initial_cred_ver.to_string()),
                ("expected_revision", "1"),
            ],
        )
        .await;
    assert_eq!(stale_toggle.status(), reqwest::StatusCode::CONFLICT);
    assert!(!api.engine.config_snapshot().indexers[0].enabled);

    // 2) Edit categories -> HTTP 409 Conflict
    let stale_cats = api
        .post_form_resp(
            "mode=set_indexer",
            &[
                ("name", "rev-idx"),
                ("categories", "5000,5040"),
                ("expected_revision", "1"),
            ],
        )
        .await;
    assert_eq!(stale_cats.status(), reqwest::StatusCode::CONFLICT);
    assert_eq!(
        api.engine.config_snapshot().indexers[0].categories,
        vec!["2000".to_string()]
    );

    // 3) Delete with stale expected_revision=1 -> HTTP 409 Conflict
    let stale_del = api
        .post_form_resp(
            "mode=del_indexer",
            &[
                ("name", "rev-idx"),
                ("expected_version", &initial_cred_ver.to_string()),
                ("expected_revision", "1"),
            ],
        )
        .await;
    assert_eq!(stale_del.status(), reqwest::StatusCode::CONFLICT);
    assert_eq!(api.engine.config_snapshot().indexers.len(), 1);
    assert!(!api.engine.config_snapshot().indexers[0].enabled);

    // Category edit with fresh expected_revision=2 succeeds -> revision=3, credential_version unchanged.
    let updated_cats = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "rev-idx"),
                ("categories", "5000,5040"),
                ("expected_revision", "2"),
            ],
        )
        .await;
    assert_eq!(updated_cats["status"], true);
    assert_eq!(updated_cats["indexer"]["revision"], 3);
    assert_eq!(
        updated_cats["indexer"]["credential_version"],
        initial_cred_ver
    );

    // Delete with stale expected_revision=2 fails -> 409, fresh expected_revision=3 succeeds -> 200.
    let stale_del_2 = api
        .post_form_resp(
            "mode=del_indexer",
            &[("name", "rev-idx"), ("expected_revision", "2")],
        )
        .await;
    assert_eq!(stale_del_2.status(), reqwest::StatusCode::CONFLICT);

    let ok_del = api
        .post_form_json(
            "mode=del_indexer",
            &[("name", "rev-idx"), ("expected_revision", "3")],
        )
        .await;
    assert_eq!(ok_del["status"], true);
    assert!(api.engine.config_snapshot().indexers.is_empty());
}

#[tokio::test]
async fn test_indexer_persistence_failure_returns_500_and_preserves_original_binding() {
    let srv_a = MockIndexerServer::spawn("A").await;
    let srv_b = MockIndexerServer::spawn("B").await;
    let url_a = srv_a.url("/api");
    let url_b = srv_b.url("/api");

    // Case 1: `config_path` points to a directory -> `save_toml` rename fails deterministically
    // across macOS/Linux (even under root) and must return 500 without mutating memory.
    let tmp = TempDir::new().unwrap();
    let dir_as_config_path = tmp.path().join("blocked_config_dir");
    std::fs::create_dir_all(&dir_as_config_path).unwrap();

    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    cfg.indexers.push(IndexerConfig {
        name: "persist-idx".into(),
        url: url_a.clone(),
        api_key: FAKE_KEY_A.into(),
        enabled: true,
        categories: vec![],
        ..Default::default()
    });
    let engine = NzbEngine::with_config_path(cfg, dir_as_config_path.clone()).unwrap();
    let api = TestApiHarness::from_state(tmp, ApiState::new(engine)).await;

    let before = api.engine.config_snapshot().indexers[0].clone();
    assert_eq!(before.url, url_a);
    assert_eq!(before.api_key, FAKE_KEY_A);

    // Attempt URL change A -> B: disk write fails -> HTTP 500, memory stays A + FAKE_KEY_A!
    let fail_resp = api
        .post_form_resp(
            "mode=set_indexer",
            &[("name", "persist-idx"), ("url", &url_b)],
        )
        .await;
    assert_eq!(
        fail_resp.status(),
        reqwest::StatusCode::INTERNAL_SERVER_ERROR
    );

    let after = api.engine.config_snapshot().indexers[0].clone();
    assert_eq!(after.url, before.url, "failed save must keep original URL");
    assert_eq!(
        after.api_key, before.api_key,
        "failed save must keep original API key"
    );
    assert_eq!(
        after.credential_version, before.credential_version,
        "failed save must keep original credential_version"
    );

    // Attempt delete when disk is unwritable -> HTTP 500, indexer still intact in memory.
    let fail_del = api
        .post_form_resp("mode=del_indexer", &[("name", "persist-idx")])
        .await;
    assert_eq!(
        fail_del.status(),
        reqwest::StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(api.engine.config_snapshot().indexers.len(), 1);

    // Attempt restore_config when disk is unwritable -> HTTP 500, memory untouched.
    let backup_path = api
        .engine
        .config_snapshot()
        .admin_dir
        .join("restore_fail_test.toml");
    let mut alt_cfg = api.engine.config_snapshot();
    alt_cfg.indexers.clear();
    alt_cfg.save_toml(&backup_path).unwrap();
    let fail_restore = api
        .post_form_resp(
            "mode=restore_config",
            &[("value", "restore_fail_test.toml")],
        )
        .await;
    assert_eq!(
        fail_restore.status(),
        reqwest::StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(api.engine.config_snapshot().indexers.len(), 1);
    assert_eq!(api.engine.config_snapshot().indexers[0].url, url_a);
    assert_eq!(api.engine.config_snapshot().indexers[0].api_key, FAKE_KEY_A);

    // Case 2: Valid TOML file in a directory that becomes read-only (non-root Unix) ->
    // verify BOTH live memory AND on-disk TOML stay A + FAKE_KEY_A.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let tmp2 = TempDir::new().unwrap();
        let cfg_dir = tmp2.path().join("cfg_dir");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let cfg_path = cfg_dir.join("nzbrush.toml");

        let mut cfg2 = Config::with_base_dir(tmp2.path().join("data"));
        cfg2.api_key = "test-api-key".into();
        cfg2.indexers.push(IndexerConfig {
            name: "ro-idx".into(),
            url: url_a.clone(),
            api_key: FAKE_KEY_A.into(),
            enabled: true,
            categories: vec![],
            ..Default::default()
        });
        cfg2.save_toml(&cfg_path).unwrap();
        let engine2 = NzbEngine::with_config_path(cfg2, cfg_path.clone()).unwrap();
        let api2 = TestApiHarness::from_state(tmp2, ApiState::new(engine2)).await;

        std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let ro_resp = api2
            .post_form_resp("mode=set_indexer", &[("name", "ro-idx"), ("url", &url_b)])
            .await;
        std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Only assert 500 when the OS actually enforced 0o500 (non-root user).
        if ro_resp.status() == reqwest::StatusCode::INTERNAL_SERVER_ERROR {
            assert_eq!(api2.engine.config_snapshot().indexers[0].url, url_a);
            assert_eq!(
                api2.engine.config_snapshot().indexers[0].api_key,
                FAKE_KEY_A
            );
            let on_disk = Config::load_toml(&cfg_path).unwrap();
            assert_eq!(on_disk.indexers[0].url, url_a);
            assert!(
                nzbrush_core::is_secret_ref(&on_disk.indexers[0].api_key),
                "migrated nzbrush.toml must store sec: ref instead of plaintext key"
            );
            assert_eq!(
                api2.engine
                    .secret_store()
                    .get_secret(&on_disk.indexers[0].api_key)
                    .unwrap()
                    .as_deref(),
                Some(FAKE_KEY_A)
            );
        }
    }
}

#[tokio::test]
async fn test_indexer_end_to_end_rebind_search_test_restart_never_leaks_a_key_to_b() {
    let srv_a = MockIndexerServer::spawn("A").await;
    let srv_b = MockIndexerServer::spawn("B").await;
    let url_a = srv_a.url("/api");
    let url_b = srv_b.url("/api");

    for (label, update_extra_params) in [
        ("omit-key", vec![]),
        ("empty-key", vec![("api_key", "")]),
        ("masked-key", vec![("api_key", SECRET_MASK)]),
    ] {
        srv_a.clear_recorded();
        srv_b.clear_recorded();

        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("nzbrush.toml");
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.api_key = "test-api-key".into();
        cfg.save_toml(&cfg_path).unwrap();
        let engine = NzbEngine::with_config_path(cfg, cfg_path.clone()).unwrap();
        let api = TestApiHarness::from_state(tmp, ApiState::new(engine)).await;

        // 1. Save indexer pointing to A with sentinel FAKE_KEY_A.
        let saved_a = api
            .post_form_json(
                "mode=set_indexer",
                &[
                    ("name", "e2e-idx"),
                    ("url", &url_a),
                    ("api_key", FAKE_KEY_A),
                ],
            )
            .await;
        assert_eq!(saved_a["status"], true);

        // 2. Search hits A with FAKE_KEY_A.
        let search_a = api.get_json("mode=search_indexers&q=sample").await;
        assert_eq!(search_a["status"], true);
        assert_eq!(search_a["search"]["items"].as_array().unwrap().len(), 1);
        assert!(
            srv_a.recorded().iter().any(|u| u.contains(FAKE_KEY_A)),
            "[{label}] listener A should have received FAKE_KEY_A"
        );

        // 3. Change URL to B using omit / empty / mask and save.
        let mut form = vec![("name", "e2e-idx"), ("url", url_b.as_str())];
        form.extend_from_slice(&update_extra_params);
        let saved_b = api.post_form_json("mode=set_indexer", &form).await;
        assert_eq!(saved_b["status"], true);
        assert_eq!(saved_b["key_cleared"], true);
        assert_eq!(saved_b["indexer"]["api_key_configured"], false);

        // 4. Search & Test on live engine hit B without FAKE_KEY_A.
        let search_b = api.get_json("mode=search_indexers&q=sample").await;
        assert_eq!(search_b["status"], true);
        assert_eq!(search_b["search"]["items"].as_array().unwrap().len(), 1);

        let test_b = api
            .post_form_json("mode=test_indexer", &[("name", "e2e-idx")])
            .await;
        assert_eq!(test_b["status"], true);

        // 5. Restart engine completely from persisted disk TOML and search again.
        let disk_cfg = Config::load_toml(&cfg_path).unwrap();
        assert_eq!(disk_cfg.indexers.len(), 1);
        assert_eq!(disk_cfg.indexers[0].url, url_b);
        assert_eq!(disk_cfg.indexers[0].api_key, "");
        let restarted_engine = NzbEngine::with_config_path(disk_cfg, cfg_path.clone()).unwrap();
        let search_after_restart = restarted_engine
            .search_indexers("sample", None, 0, 10)
            .await;
        assert_eq!(search_after_restart.items.len(), 1);

        // 6. Assert listener B received requests AND NEVER saw FAKE_KEY_A across the entire lifecycle.
        let reqs_b = srv_b.recorded();
        assert!(
            reqs_b.len() >= 3,
            "[{label}] expected search + test + post-restart search on B, got {reqs_b:?}"
        );
        for req in &reqs_b {
            assert!(
                !req.contains(FAKE_KEY_A) && !req.contains("apikey="),
                "[{label}] listener B received leaked key from A: {req}"
            );
        }
    }
}

#[tokio::test]
async fn test_indexer_api_quota_and_use_proxy_config_lifecycle_and_validation() {
    let srv = MockIndexerServer::spawn("Q").await;
    let api = TestApiHarness::new(false).await;
    let url = srv.url("/api");

    // 1. Create indexer with API quota (50 calls / 24h) and use_proxy=0.
    let created = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "quota-idx"),
                ("url", &url),
                ("api_key", FAKE_KEY_A),
                ("api_limit_enabled", "1"),
                ("api_limit_count", "50"),
                ("api_limit_window_hours", "24"),
                ("use_proxy", "0"),
            ],
        )
        .await;
    assert_eq!(created["status"], true);
    assert_eq!(created["indexer"]["api_limit_count"], 50);
    assert_eq!(created["indexer"]["api_limit_window_hours"], 24);
    assert_eq!(created["indexer"]["use_proxy"], false);
    assert_eq!(created["indexer"]["revision"], 1);
    let idx_id = created["indexer"]["id"].as_str().unwrap().to_string();
    let initial_cred_ver = created["indexer"]["credential_version"].as_u64().unwrap();

    // 2. Record 2 live API calls in StateStore and verify get_config exposes live quota telemetry + use_proxy.
    let now_secs = jiff::Timestamp::now().as_second();
    api.engine
        .state_store()
        .try_reserve_indexer_api_call(&idx_id, Some(50), 24, "search", now_secs - 10)
        .unwrap();
    api.engine
        .state_store()
        .try_reserve_indexer_api_call(&idx_id, Some(50), 24, "nzb_fetch", now_secs - 5)
        .unwrap();

    let cfg_json = api.get_json("mode=get_config&section=indexers").await;
    let cfg_idx = &cfg_json["config"]["indexers"][0];
    assert_eq!(cfg_idx["use_proxy"], false);
    assert_eq!(cfg_idx["api_limit_count"], 50);
    assert_eq!(cfg_idx["api_limit_window_hours"], 24);
    assert_eq!(cfg_idx["api_calls_used"], 2);
    assert_eq!(cfg_idx["api_limit_remaining"], 48);
    assert_eq!(cfg_idx["api_limit_exceeded"], false);
    assert!(cfg_idx["api_limit_retry_after_secs"].is_null());

    // 3. Editing quota and use_proxy bumps revision WITHOUT bumping credential_version.
    let edited = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "quota-idx"),
                ("api_limit_enabled", "1"),
                ("api_limit_count", "2"),
                ("api_limit_window_hours", "12"),
                ("use_proxy", "1"),
                ("expected_revision", "1"),
            ],
        )
        .await;
    assert_eq!(edited["status"], true);
    assert_eq!(edited["indexer"]["api_limit_count"], 2);
    assert_eq!(edited["indexer"]["api_limit_window_hours"], 12);
    assert_eq!(edited["indexer"]["use_proxy"], true);
    assert_eq!(edited["indexer"]["revision"], 2);
    assert_eq!(
        edited["indexer"]["credential_version"], initial_cred_ver,
        "editing quota and use_proxy must NOT bump credential_version"
    );

    // Since 2 calls were already recorded in the last 12h and limit is now 2, get_config shows exceeded.
    let cfg_exceeded = api.get_json("mode=get_config&section=indexers").await;
    let ex_idx = &cfg_exceeded["config"]["indexers"][0];
    assert_eq!(ex_idx["use_proxy"], true);
    assert_eq!(ex_idx["api_calls_used"], 2);
    assert_eq!(ex_idx["api_limit_remaining"], 0);
    assert_eq!(ex_idx["api_limit_exceeded"], true);
    assert!(ex_idx["api_limit_retry_after_secs"].as_u64().unwrap() > 0);

    // 4. Partial enable/disable toggle (omitting quota and use_proxy params) preserves all settings!
    let toggled = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "quota-idx"),
                ("enabled", "0"),
                ("expected_revision", "2"),
            ],
        )
        .await;
    assert_eq!(toggled["status"], true);
    assert_eq!(toggled["indexer"]["enabled"], false);
    assert_eq!(toggled["indexer"]["use_proxy"], true);
    assert_eq!(toggled["indexer"]["api_limit_count"], 2);
    assert_eq!(toggled["indexer"]["api_limit_window_hours"], 12);
    assert_eq!(toggled["indexer"]["revision"], 3);
    assert_eq!(toggled["indexer"]["credential_version"], initial_cred_ver);

    // Toggle use_proxy=0 on partial edit while still preserving quota settings.
    let proxy_off = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "quota-idx"),
                ("use_proxy", "0"),
                ("expected_revision", "3"),
            ],
        )
        .await;
    assert_eq!(proxy_off["status"], true);
    assert_eq!(proxy_off["indexer"]["use_proxy"], false);
    assert_eq!(proxy_off["indexer"]["api_limit_count"], 2);
    assert_eq!(proxy_off["indexer"]["api_limit_window_hours"], 12);
    assert_eq!(proxy_off["indexer"]["revision"], 4);
    assert_eq!(proxy_off["indexer"]["credential_version"], initial_cred_ver);

    // 5. Clearing quota via api_limit_enabled=0 resets limit/window to null while keeping use_proxy.
    let cleared = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "quota-idx"),
                ("api_limit_enabled", "0"),
                ("expected_revision", "4"),
            ],
        )
        .await;
    assert_eq!(cleared["status"], true);
    assert!(cleared["indexer"]["api_limit_count"].is_null());
    assert!(cleared["indexer"]["api_limit_window_hours"].is_null());
    assert_eq!(cleared["indexer"]["use_proxy"], false);
    assert_eq!(cleared["indexer"]["revision"], 5);
    assert_eq!(cleared["indexer"]["credential_version"], initial_cred_ver);

    let cfg_cleared = api.get_json("mode=get_config&section=indexers").await;
    let cl_idx = &cfg_cleared["config"]["indexers"][0];
    assert!(cl_idx["api_limit_count"].is_null());
    assert!(cl_idx["api_limit_window_hours"].is_null());
    assert_eq!(cl_idx["api_calls_used"], 2);
    assert!(cl_idx["api_limit_remaining"].is_null());
    assert_eq!(cl_idx["api_limit_exceeded"], false);
    assert!(cl_idx["api_limit_retry_after_secs"].is_null());

    // 6. Validation errors return HTTP 400.
    let bad_cases: &[(&str, &[(&str, &str)])] = &[
        (
            "zero count with enabled=1",
            &[
                ("name", "quota-idx"),
                ("api_limit_enabled", "1"),
                ("api_limit_count", "0"),
            ],
        ),
        (
            "missing count with enabled=1",
            &[("name", "quota-idx"), ("api_limit_enabled", "1")],
        ),
        (
            "non-numeric count",
            &[
                ("name", "quota-idx"),
                ("api_limit_enabled", "1"),
                ("api_limit_count", "abc"),
            ],
        ),
        (
            "window too large (999)",
            &[
                ("name", "quota-idx"),
                ("api_limit_enabled", "1"),
                ("api_limit_count", "50"),
                ("api_limit_window_hours", "999"),
            ],
        ),
        (
            "window zero",
            &[
                ("name", "quota-idx"),
                ("api_limit_enabled", "1"),
                ("api_limit_count", "50"),
                ("api_limit_window_hours", "0"),
            ],
        ),
        (
            "non-numeric window",
            &[
                ("name", "quota-idx"),
                ("api_limit_enabled", "1"),
                ("api_limit_count", "50"),
                ("api_limit_window_hours", "abc"),
            ],
        ),
        (
            "invalid use_proxy boolean",
            &[("name", "quota-idx"), ("use_proxy", "maybe")],
        ),
    ];
    for (label, form) in bad_cases {
        let resp = api.post_form_resp("mode=set_indexer", form).await;
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "expected HTTP 400 for case: {label}"
        );
    }

    // 7. Deleting the indexer removes its quota history rows from SQLite.
    let del = api
        .post_form_json("mode=del_indexer", &[("name", "quota-idx")])
        .await;
    assert_eq!(del["status"], true);
    let post_del_status = api
        .engine
        .state_store()
        .indexer_api_quota_status(&idx_id, None, 24, now_secs)
        .unwrap();
    assert_eq!(post_del_status.used, 0);
}

#[tokio::test]
async fn test_indexer_response_preview_is_opt_in_redacted_and_separate_from_logs() {
    let server = MockIndexerServer::spawn("preview").await;
    let api = TestApiHarness::new(false).await;
    let url = server.url("/denied");
    for preview in ["1", "0"] {
        let body = api
            .post_form_json(
                "mode=test_indexer",
                &[
                    ("name", "test-preview"),
                    ("url", &url),
                    ("api_key", FAKE_KEY_A),
                    ("response_preview", preview),
                ],
            )
            .await;
        assert_eq!(body["diagnostics"]["http_status"], 403);
        for sensitive in [
            FAKE_KEY_A,
            "private-cookie",
            "private-body",
            "192.0.2.2",
            "<script>",
        ] {
            assert!(!body.to_string().contains(sensitive));
        }
        assert!(!body["diagnostics"].to_string().contains("1234567890abcdef"));
        assert!(!body["diagnostics"]
            .to_string()
            .contains("you have been blocked"));
        if preview == "1" {
            assert_eq!(
                body["response_preview"]["excerpts"][0],
                "Sorry, you have been blocked"
            );
            assert!(body["response_preview"]["headers"]
                .to_string()
                .contains("1234567890abcdef-SIN"));
        } else {
            assert!(body.get("response_preview").is_none());
        }
    }
    assert_eq!(server.recorded().len(), 2);
}

#[tokio::test]
async fn test_indexer_rename_preserves_identity_and_rejects_conflicts() {
    let server = MockIndexerServer::spawn("A").await;
    let api = TestApiHarness::new(false).await;
    let url = server.url("/api");
    let created = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "original"),
                ("url", &url),
                ("api_key", FAKE_KEY_A),
                ("api_limit_count", "40"),
                ("categories", "TV,Movie"),
            ],
        )
        .await;
    let original = &created["indexer"];
    let id = original["id"].as_str().unwrap();
    let revision = original["revision"].to_string();
    let edit = |name| {
        [
            ("expected_indexer_id", id),
            ("expected_revision", revision.as_str()),
            ("name", name),
        ]
    };
    api.post_form_json(
        "mode=set_indexer",
        &[("name", "Other"), ("url", &url), ("api_key", FAKE_KEY_B)],
    )
    .await;
    for mode in ["mode=set_indexer", "mode=test_indexer"] {
        assert_eq!(
            api.post_form_resp(mode, &edit(" other ")).await.status(),
            400
        );
        let mut stale = edit("renamed");
        stale[0].1 = "deleted-id";
        assert_eq!(api.post_form_resp(mode, &stale).await.status(), 409);
    }
    assert!(server.recorded().is_empty());
    let draft = api
        .post_form_json("mode=test_indexer", &edit("renamed"))
        .await;
    assert_eq!(draft["status"], true);
    assert!(server.recorded()[0].contains(FAKE_KEY_A));
    let before = api.engine.config_snapshot().indexers[0].clone();
    assert_eq!(before.name, "original");
    let usage = api.engine.indexer_api_quota_status(&before).used;
    assert!(usage > 0);
    let saved = api
        .post_form_json("mode=set_indexer", &edit("renamed"))
        .await;
    assert_eq!(saved["indexer"]["id"], id);
    let cfg = api.engine.config_snapshot();
    let mut expected = before;
    expected.name = "renamed".into();
    expected.revision += 1;
    assert_eq!(cfg.indexers.len(), 2);
    assert_eq!(cfg.indexers[0], expected);
    assert_eq!(cfg.indexers[1].api_key, FAKE_KEY_B);
    assert_eq!(
        api.engine.indexer_api_quota_status(&cfg.indexers[0]).used,
        usage
    );
    assert_eq!(
        api.post_form_resp("mode=set_indexer", &edit("stale"))
            .await
            .status(),
        409
    );
}

#[tokio::test]
async fn indexer_probe_resolves_paths_and_enforces_quota_between_requests() {
    let srv = MockIndexerServer::spawn("probe").await;
    let api = TestApiHarness::new(false).await;
    for (suffix, path) in [
        ("", "/api"),
        ("/", "/api"),
        ("/api", "/api"),
        ("/custom/", "/custom/"),
    ] {
        srv.clear_recorded();
        let url = srv.url(suffix);
        let result = api
            .post_form_json(
                "mode=test_indexer",
                &[("name", "probe"), ("url", &url), ("api_key", FAKE_KEY_A)],
            )
            .await;
        assert_eq!(result["status"], true, "{result}");
        let requests = srv.recorded();
        assert_eq!(requests.len(), 2);
        assert!(requests[0].starts_with(&format!("{path}?t=caps&")));
        assert!(requests[1].starts_with(&format!("{path}?t=search&limit=1&o=xml&")));
        assert!(requests.iter().all(|r| r.contains(FAKE_KEY_A)));
    }
    srv.clear_recorded();
    let saved = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "probe"),
                ("url", &srv.base_url),
                ("api_limit_enabled", "1"),
                ("api_limit_count", "1"),
                ("api_limit_window_hours", "24"),
            ],
        )
        .await;
    assert_eq!(saved["status"], true);
    let result = api
        .post_form_json("mode=test_indexer", &[("name", "probe")])
        .await;
    assert_eq!(result["status"], false);
    assert_eq!(result["diagnostics"]["stage"], "quota");
    assert_eq!(result["diagnostics"]["search_probe"], true);
    assert_eq!(srv.recorded(), ["/api?t=caps"]);
}
