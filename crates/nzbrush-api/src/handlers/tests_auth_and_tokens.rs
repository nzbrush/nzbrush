use super::tests::{sample_nzb, TestApiHarness};
use crate::auth::{
    has_usable_credentials, resolve_client_access, validate_early_request_auth,
    NO_CREDENTIALS_CONFIGURED_MSG,
};
use crate::search_tokens::{SearchTokenEntry, TokenResourceRef, SEARCH_TOKEN_INVALID_MSG};
use crate::ApiState;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::routing::any;
use axum::Router;
use nzbrush_core::config::{Config, InetExposure, SECRET_MASK};
use nzbrush_engine::engine::NzbEngine;
use parking_lot::Mutex;
use serde_json::Value;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::sync::Notify;

const SENTINEL_SECRET: &str = "S3nt/nel+Key Alpha=99";
const SENTINEL_PCT_UPPER: &str = "S3nt%2Fnel%2BKey%20Alpha%3D99";
const SENTINEL_PCT_LOWER: &str = "S3nt%2fnel%2bKey%20Alpha%3d99";
const SENTINEL_FORM_UPPER: &str = "S3nt%2Fnel%2BKey+Alpha%3D99";

#[derive(Clone)]
struct EchoMockState {
    requests: Arc<Mutex<Vec<String>>>,
    nzb_requests: Arc<Mutex<Vec<String>>>,
    echo_secret_in_fields: bool,
    gate: Option<(Arc<Notify>, Arc<Notify>)>,
}

struct EchoMockServer {
    base_url: String,
    state: EchoMockState,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for EchoMockServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl EchoMockServer {
    async fn spawn(echo_secret_in_fields: bool, gate: Option<(Arc<Notify>, Arc<Notify>)>) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let base_url = format!("http://127.0.0.1:{port}");
        let state = EchoMockState {
            requests: Arc::new(Mutex::new(Vec::new())),
            nzb_requests: Arc::new(Mutex::new(Vec::new())),
            echo_secret_in_fields,
            gate,
        };
        let base_for_router = base_url.clone();
        let router = Router::new()
            .fallback(any(
                move |State(st): State<EchoMockState>, uri: Uri| {
                    let base = base_for_router.clone();
                    async move {
                        let full = uri.to_string();
                        if full.contains("t=get") || full.contains(".nzb") {
                            st.nzb_requests.lock().push(full);
                            return (
                                StatusCode::OK,
                                [(axum::http::header::CONTENT_TYPE, "application/x-nzb")],
                                sample_nzb(),
                            );
                        }
                        st.requests.lock().push(full);
                        if let Some((entered, release)) = &st.gate {
                            entered.notify_one();
                            release.notified().await;
                        }
                        let (title, guid, enclosure) = if st.echo_secret_in_fields {
                            (
                                format!(
                                    "Release raw={SENTINEL_SECRET} pct={SENTINEL_PCT_LOWER} form={SENTINEL_FORM_UPPER}"
                                ),
                                format!(
                                    "{base}/details?id=77&x={SENTINEL_PCT_UPPER}&apikey={SENTINEL_FORM_UPPER}"
                                ),
                                format!(
                                    "{base}/api?t=get&id=77&apikey={SENTINEL_FORM_UPPER}"
                                ),
                            )
                        } else {
                            (
                                "Clean.Release.2026".to_string(),
                                format!("{base}/details?id=42"),
                                format!(
                                    "{base}/api?t=get&id=42&apikey={SENTINEL_FORM_UPPER}"
                                ),
                            )
                        };
                        let xml = format!(
                            r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:newznab="http://www.newznab.com/DTD/2010/feeds/attributes/">
  <channel>
    <title>Mock Indexer</title>
    <item>
      <title>{title}</title>
      <guid isPermaLink="true">{guid}</guid>
      <enclosure url="{enclosure}" length="2048" type="application/x-nzb"/>
      <category>Movies</category>
    </item>
  </channel>
</rss>"#
                        );
                        (
                            StatusCode::OK,
                            [(axum::http::header::CONTENT_TYPE, "application/rss+xml")],
                            xml,
                        )
                    }
                },
            ))
            .with_state(state.clone());

        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        Self {
            base_url,
            state,
            handle,
        }
    }

    fn api_url(&self) -> String {
        format!("{}/api", self.base_url)
    }

    fn nzb_hits(&self) -> Vec<String> {
        self.state.nzb_requests.lock().clone()
    }
}

fn assert_no_sentinel_leak(haystack: &str, context: &str) {
    for needle in [
        SENTINEL_SECRET,
        SENTINEL_PCT_UPPER,
        SENTINEL_PCT_LOWER,
        SENTINEL_FORM_UPPER,
        "S3nt/nel",
        "S3nt%2Fnel",
        "S3nt%2fnel",
    ] {
        assert!(
            !haystack.contains(needle),
            "{context} leaked secret fragment {needle:?} in: {haystack}"
        );
    }
}

#[tokio::test]
async fn test_unconfigured_credentials_refused_even_on_loopback_and_proxy() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("nzbrush.toml");
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = String::new();
    cfg.nzb_key = String::new();
    cfg.web_username = String::new();
    cfg.web_password = String::new();
    cfg.xff_trusted_hosts = vec!["127.0.0.1".into()];
    cfg.save_toml(&cfg_path).unwrap();

    assert!(!has_usable_credentials(&cfg));

    // Direct unit check on validate_early_request_auth: must NOT auto-allow when unconfigured.
    let local_client = resolve_client_access(
        &cfg,
        Some(SocketAddr::from(([127, 0, 0, 1], 44444))),
        &HeaderMap::new(),
    );
    let early_res =
        validate_early_request_auth(&cfg, &HashMap::new(), &HeaderMap::new(), &local_client);
    assert_eq!(
        early_res,
        Err((StatusCode::UNAUTHORIZED, NO_CREDENTIALS_CONFIGURED_MSG))
    );

    let engine = NzbEngine::with_config_path(cfg, cfg_path).unwrap();
    let api = TestApiHarness::from_state(tmp, ApiState::new(engine)).await;

    // Protected routes refused with 401 + local init guidance on loopback and via trusted proxy XFF.
    for mode in [
        "queue",
        "history",
        "get_config",
        "search_indexers",
        "indexer_caps",
        "status",
        "get_logs",
        "get_rss",
        "notification_records",
    ] {
        let resp = api.raw_get(&format!("mode={mode}")).send().await.unwrap();
        assert_eq!(resp.status(), 401, "loopback mode={mode} must return 401");
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["status"], false);
        assert_eq!(body["error"], NO_CREDENTIALS_CONFIGURED_MSG);

        let proxied = api
            .raw_get(&format!("mode={mode}"))
            .header("x-forwarded-for", "127.0.0.1")
            .send()
            .await
            .unwrap();
        assert_eq!(proxied.status(), 401, "proxied mode={mode} must return 401");
    }

    // POST form must also be rejected early with 401.
    let post_resp = api
        .raw_post("mode=set_indexer")
        .form(&[("name", "idx"), ("url", "http://127.0.0.1:9/api")])
        .send()
        .await
        .unwrap();
    assert_eq!(post_resp.status(), 401);
    let post_body: Value = post_resp.json().await.unwrap();
    assert_eq!(post_body["error"], NO_CREDENTIALS_CONFIGURED_MSG);

    // Public mode=auth returns minimal bootstrap with credentials_configured=false + init_hint.
    let auth_resp = api.raw_get("mode=auth").send().await.unwrap();
    assert_eq!(auth_resp.status(), 200);
    let auth: Value = auth_resp.json().await.unwrap();
    assert_eq!(auth["credentials_configured"], false);
    assert_eq!(auth["auth_enabled"], false);
    assert_eq!(auth["scope"], "none");
    assert_eq!(auth["init_hint"], NO_CREDENTIALS_CONFIGURED_MSG);
    for forbidden_field in [
        "needs_setup",
        "config_lock",
        "inet_exposure",
        "search_enabled",
        "ui_refresh_secs",
        "can_add_nzb",
        "can_manage_queue",
        "can_write_config",
    ] {
        assert!(
            auth.get(forbidden_field).is_none(),
            "unconfigured mode=auth must omit {forbidden_field}: {auth}"
        );
    }
}

#[tokio::test]
async fn test_auth_matrix_scopes_session_csrf_and_minimal_bootstrap() {
    let api = TestApiHarness::with_custom_state(|st| {
        st.engine.update_config(|cfg| {
            cfg.web_username = "operator".into();
            cfg.web_password = "web-password-123".into();
            cfg.inet_exposure = InetExposure::FullWeb;
        });
    })
    .await;

    // 1. Unauthenticated & invalid-key mode=auth omit all business/config fields.
    for (q, expected_scope) in [("mode=auth", "none"), ("mode=auth&apikey=wrong", "invalid")] {
        let auth: Value = api.raw_get(q).send().await.unwrap().json().await.unwrap();
        assert_eq!(auth["scope"], expected_scope);
        assert_eq!(auth["credentials_configured"], true);
        assert_eq!(auth["auth_enabled"], true);
        assert_eq!(auth["has_web_login"], true);
        assert!(auth.get("init_hint").is_none());
        for forbidden_field in [
            "needs_setup",
            "config_lock",
            "inet_exposure",
            "search_enabled",
            "ui_refresh_secs",
            "can_add_nzb",
            "can_manage_queue",
            "can_write_config",
            "client_local",
            "via_trusted_proxy",
            "username",
            "csrf_token",
        ] {
            assert!(
                auth.get(forbidden_field).is_none(),
                "unauthenticated {q} must not leak {forbidden_field}: {auth}"
            );
        }
    }

    // 2. Authenticated mode=auth (full API key) returns full UI fields.
    let full_auth = api.get_json("mode=auth").await;
    assert_eq!(full_auth["scope"], "api");
    assert_eq!(full_auth["credentials_configured"], true);
    assert!(full_auth.get("needs_setup").is_some());
    assert!(full_auth.get("config_lock").is_some());
    assert!(full_auth.get("inet_exposure").is_some());
    assert!(full_auth.get("search_enabled").is_some());
    assert!(full_auth.get("ui_refresh_secs").is_some());
    assert_eq!(full_auth["can_write_config"], true);

    // 3. NZB key mode=auth omits admin config fields and cannot access search/config/queue.
    let nzb_auth: Value = api
        .raw_get("mode=auth&apikey=test-nzb-key")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(nzb_auth["scope"], "nzb");
    assert_eq!(nzb_auth["can_add_nzb"], true);
    assert_eq!(nzb_auth["can_manage_queue"], false);
    assert!(nzb_auth.get("needs_setup").is_none());
    assert!(nzb_auth.get("config_lock").is_none());
    assert!(nzb_auth.get("search_enabled").is_none());

    for mode in [
        "search_indexers",
        "indexer_caps",
        "get_config",
        "set_indexer",
        "del_indexer",
        "test_indexer",
        "queue",
        "history",
        "status",
        "get_logs",
        "get_rss",
        "backup_config",
    ] {
        // Anonymous -> 401
        assert_eq!(
            api.raw_get(&format!("mode={mode}"))
                .send()
                .await
                .unwrap()
                .status(),
            401,
            "anonymous mode={mode}"
        );
        // Wrong key -> 401
        assert_eq!(
            api.raw_get(&format!("mode={mode}&apikey=wrong"))
                .send()
                .await
                .unwrap()
                .status(),
            401,
            "wrong key mode={mode}"
        );
        // NZB key -> 403
        assert_eq!(
            api.raw_get(&format!("mode={mode}&apikey=test-nzb-key"))
                .send()
                .await
                .unwrap()
                .status(),
            403,
            "nzb key mode={mode}"
        );
    }

    // 4. Web session login + CSRF enforcement.
    let login_resp = api
        .raw_post("mode=login")
        .form(&[("username", "operator"), ("password", "web-password-123")])
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), 200);
    let cookie_hdr = login_resp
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
    assert!(!csrf.is_empty());

    // Session GET on readonly mode succeeds.
    let sess_get = api
        .raw_get("mode=get_config&section=indexers")
        .header(reqwest::header::COOKIE, &cookie_hdr)
        .send()
        .await
        .unwrap();
    assert_eq!(sess_get.status(), 200);

    // Session POST missing X-CSRF-Token is blocked (403).
    let no_csrf = api
        .raw_post("mode=pause")
        .header(reqwest::header::COOKIE, &cookie_hdr)
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), 403);

    // Session POST with cross-site Sec-Fetch-Site is blocked (403).
    let cross_site = api
        .raw_post("mode=pause")
        .header(reqwest::header::COOKIE, &cookie_hdr)
        .header("x-csrf-token", &csrf)
        .header("sec-fetch-site", "cross-site")
        .send()
        .await
        .unwrap();
    assert_eq!(cross_site.status(), 403);

    // Session POST with valid CSRF token + same-origin succeeds (200).
    let ok_sess = api
        .raw_post("mode=pause")
        .header(reqwest::header::COOKIE, &cookie_hdr)
        .header("x-csrf-token", &csrf)
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .unwrap();
    assert_eq!(ok_sess.status(), 200);
    assert!(api.engine.is_global_paused());

    // 5. SabConnect++ endpoint still works with full API key and rejects unauthorized calls.
    let ext = api.sabconnect();
    assert_eq!(ext.get_status("mode=queue").await, 200);
    assert_eq!(
        ext.raw_get("mode=queue").send().await.unwrap().status(),
        401
    );
    assert_eq!(
        ext.raw_get("mode=queue&apikey=test-nzb-key")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // 6. Web-only login (no api_key/nzb_key): validate_early_request_auth still rejects invalid apikey.
    let mut web_only_cfg = Config::with_base_dir(std::env::temp_dir());
    web_only_cfg.api_key.clear();
    web_only_cfg.nzb_key.clear();
    web_only_cfg.web_username = "operator".into();
    web_only_cfg.web_password = "web-password-123".into();
    assert!(has_usable_credentials(&web_only_cfg));
    let mut bad_key_params = HashMap::new();
    bad_key_params.insert("mode".into(), "pause".into());
    bad_key_params.insert("apikey".into(), "bogus-key".into());
    let local = resolve_client_access(&web_only_cfg, None, &HeaderMap::new());
    assert_eq!(
        validate_early_request_auth(&web_only_cfg, &bad_key_params, &HeaderMap::new(), &local),
        Err((StatusCode::UNAUTHORIZED, "API Key Incorrect"))
    );
}

#[tokio::test]
async fn test_sentinel_secret_absent_from_all_api_responses_and_public_ui() {
    let mock = EchoMockServer::spawn(true, None).await;
    let api = TestApiHarness::new(false).await;

    // 1. Save indexer with sentinel secret containing /, +, space, =
    let save_resp = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "echo-idx"),
                ("url", &mock.api_url()),
                ("api_key", SENTINEL_SECRET),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(save_resp["status"], true);
    assert_eq!(save_resp["indexer"]["api_key"], SECRET_MASK);
    assert_eq!(save_resp["indexer"]["api_key_configured"], true);
    assert_no_sentinel_leak(&save_resp.to_string(), "set_indexer response");

    // 2. get_config (both section=indexers and full config)
    let cfg_idx = api.get_json("mode=get_config&section=indexers").await;
    assert_eq!(cfg_idx["config"]["indexers"][0]["api_key"], SECRET_MASK);
    assert_eq!(cfg_idx["config"]["indexers"][0]["api_key_configured"], true);
    assert_no_sentinel_leak(&cfg_idx.to_string(), "get_config section=indexers");

    let cfg_full = api.get_json("mode=get_config").await;
    assert_no_sentinel_leak(&cfg_full.to_string(), "get_config full");

    // 3. search_indexers (upstream echoes raw + percent-encoded + form-encoded secrets in guid/title/enclosure)
    let search_resp = api.get_json("mode=search_indexers&q=test").await;
    assert_eq!(search_resp["status"], true);
    let items = search_resp["search"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    let disp_url = items[0]["download_url"].as_str().unwrap();
    assert!(
        !disp_url.contains('?'),
        "search display download_url must strip query string: {disp_url}"
    );
    assert_no_sentinel_leak(&search_resp.to_string(), "search_indexers response");

    // Verify the minted token in RAM uses KeylessIndexerResource and does NOT store plaintext secret!
    let tok = items[0]["download_token"].as_str().unwrap().to_string();
    {
        let store = api.state.search_tokens.lock();
        let entry = store.peek(&tok).expect("minted token must exist in store");
        match &entry.resource {
            TokenResourceRef::KeylessIndexerResource {
                base_url_without_key,
                key_param,
            } => {
                assert_eq!(key_param.as_deref(), Some("apikey"));
                assert_no_sentinel_leak(base_url_without_key, "in-RAM search token base_url");
            }
            other => panic!("expected KeylessIndexerResource in RAM, got {other:?}"),
        }
    }

    // 4. test_indexer (success + failing draft echoing secret)
    let test_ok = api
        .post_form_json("mode=test_indexer", &[("name", "echo-idx")])
        .await;
    assert_eq!(test_ok["status"], true);
    assert_no_sentinel_leak(&test_ok.to_string(), "test_indexer ok response");

    let test_err = api
        .post_form_json(
            "mode=test_indexer",
            &[
                ("name", "bad-draft"),
                ("url", "http://127.0.0.1:1/api"),
                ("api_key", SENTINEL_SECRET),
            ],
        )
        .await;
    assert_eq!(test_err["status"], false);
    assert_no_sentinel_leak(&test_err.to_string(), "test_indexer error response");

    // 5. Public UI shell (GET /) contains zero configured indexer secrets or URLs.
    let ui_html = api
        .client
        .get(format!("http://{}/", api.addr))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_no_sentinel_leak(&ui_html, "public GET / UI HTML");
    assert!(!ui_html.contains("echo-idx"));
}

#[tokio::test]
async fn test_search_tokens_invalidated_on_key_url_disable_delete_recreate_and_slow_race() {
    let srv_a = EchoMockServer::spawn(false, None).await;
    let srv_b = EchoMockServer::spawn(false, None).await;
    let api = TestApiHarness::new(false).await;

    let setup_a = |key: &str| {
        vec![
            ("name".to_string(), "idx-bound".to_string()),
            ("url".to_string(), srv_a.api_url()),
            ("api_key".to_string(), key.to_string()),
            ("enabled".to_string(), "1".to_string()),
        ]
    };

    fn save_pairs(pairs: &[(String, String)]) -> Vec<(&str, &str)> {
        pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect()
    }

    // Helper: create/reset idx-bound on srv_a and mint a fresh search token.
    let mint_token = || async {
        let s = api.get_json("mode=search_indexers&q=item").await;
        let items = s["search"]["items"].as_array().unwrap();
        assert_eq!(items.len(), 1, "expected 1 search item: {s}");
        items[0]["download_token"].as_str().unwrap().to_string()
    };

    // Initial creation on srv_a
    let p_init = setup_a(SENTINEL_SECRET);
    api.post_form_json("mode=set_indexer", &save_pairs(&p_init))
        .await;

    // 1. Key changed -> old token rejected with unified message
    let tok_before_key_change = mint_token().await;
    let p_new_key = setup_a("OTHER-KEY-222");
    api.post_form_json("mode=set_indexer", &save_pairs(&p_new_key))
        .await;
    let r = api
        .post_form_resp("mode=addurl", &[("download_token", &tok_before_key_change)])
        .await;
    assert_eq!(r.status(), 400);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"],
        SEARCH_TOKEN_INVALID_MSG
    );

    // 2. URL changed to srv_b -> old token rejected, zero hits to srv_b
    let tok_before_url_change = mint_token().await;
    api.post_form_json(
        "mode=set_indexer",
        &[("name", "idx-bound"), ("url", &srv_b.api_url())],
    )
    .await;
    let r = api
        .post_form_resp("mode=addurl", &[("download_token", &tok_before_url_change)])
        .await;
    assert_eq!(r.status(), 400);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"],
        SEARCH_TOKEN_INVALID_MSG
    );
    assert!(
        srv_b.nzb_hits().is_empty(),
        "srv_b must receive zero NZB fetches"
    );

    // Restore srv_a + SENTINEL_SECRET
    api.post_form_json("mode=set_indexer", &save_pairs(&p_init))
        .await;

    // 3. Disabled -> old token rejected
    let tok_before_disable = mint_token().await;
    api.post_form_json(
        "mode=set_indexer",
        &[("name", "idx-bound"), ("enabled", "0")],
    )
    .await;
    let r = api
        .post_form_resp("mode=addurl", &[("download_token", &tok_before_disable)])
        .await;
    assert_eq!(r.status(), 400);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"],
        SEARCH_TOKEN_INVALID_MSG
    );

    // Re-enable
    api.post_form_json(
        "mode=set_indexer",
        &[("name", "idx-bound"), ("enabled", "1")],
    )
    .await;

    // 4. Deleted -> old token rejected
    let tok_before_delete = mint_token().await;
    api.post_form_json("mode=del_indexer", &[("name", "idx-bound")])
        .await;
    let r = api
        .post_form_resp("mode=addurl", &[("download_token", &tok_before_delete)])
        .await;
    assert_eq!(r.status(), 400);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"],
        SEARCH_TOKEN_INVALID_MSG
    );

    // 5. Recreated with the EXACT same name/url/key -> old token minted prior to delete+recreate STILL rejected!
    api.post_form_json("mode=set_indexer", &save_pairs(&p_init))
        .await;
    let tok_before_recreate = mint_token().await;
    api.post_form_json("mode=del_indexer", &[("name", "idx-bound")])
        .await;
    api.post_form_json("mode=set_indexer", &save_pairs(&p_init))
        .await;
    let r = api
        .post_form_resp("mode=addurl", &[("download_token", &tok_before_recreate)])
        .await;
    assert_eq!(r.status(), 400);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"],
        SEARCH_TOKEN_INVALID_MSG
    );

    // 6. Expired token -> rejected with unified message
    let snap = api.engine.config_snapshot();
    let live = &snap.indexers[0];
    let now = jiff::Timestamp::now().as_second();
    api.state.search_tokens.lock().insert_entry(
        "st_expired_unit".into(),
        SearchTokenEntry {
            indexer_id: live.id.clone(),
            credential_version: live.credential_version,
            resource: TokenResourceRef::KeylessIndexerResource {
                base_url_without_key: format!("{}/api?t=get&id=42", srv_a.base_url),
                key_param: Some("apikey".into()),
            },
            created_at: now.saturating_sub(7200),
        },
        now,
    );
    let r = api
        .post_form_resp("mode=addurl", &[("download_token", "st_expired_unit")])
        .await;
    assert_eq!(r.status(), 400);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"],
        SEARCH_TOKEN_INVALID_MSG
    );

    // 7. Slow search in-flight across URL change: must NOT mint a usable token!
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let slow_srv = EchoMockServer::spawn(false, Some((entered.clone(), release.clone()))).await;

    api.post_form_json(
        "mode=set_indexer",
        &[
            ("name", "idx-bound"),
            ("url", &slow_srv.api_url()),
            ("api_key", SENTINEL_SECRET),
            ("enabled", "1"),
        ],
    )
    .await;

    let search_client = api.api_client();
    let search_task =
        tokio::spawn(async move { search_client.get_json("mode=search_indexers&q=slow").await });

    // Wait until the slow search request actually reaches slow_srv.
    tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified())
        .await
        .expect("slow search should hit mock server");

    // Mutate the indexer's URL to srv_b while the slow search is still in flight!
    let mutated = api
        .post_form_json(
            "mode=set_indexer",
            &[("name", "idx-bound"), ("url", &srv_b.api_url())],
        )
        .await;
    assert_eq!(mutated["status"], true);
    assert_eq!(mutated["key_cleared"], true);

    // Clear token store so we can verify the slow search mints ZERO tokens.
    let tokens_before = api.state.search_tokens.lock().len();
    release.notify_one();

    let slow_result = search_task.await.unwrap();
    assert_eq!(slow_result["status"], true);
    assert!(
        slow_result["search"]["items"]
            .as_array()
            .unwrap()
            .is_empty(),
        "slow search completing after URL change must drop stale items: {slow_result}"
    );
    assert_eq!(
        api.state.search_tokens.lock().len(),
        tokens_before,
        "slow search completing after URL change must mint zero tokens"
    );
}

#[test]
fn test_ui_indexer_and_auth_hardening_invariants() {
    let config_js = include_str!("../../ui/views-config.js");
    let core_js = include_str!("../../ui/core.js");
    let main_js = include_str!("../../ui/views-main.js");

    // core.js never authenticates when credentials_configured === false or scope === "none".
    assert!(core_js.contains("info.credentials_configured === false"));
    assert!(core_js.contains(r#"if (info.scope === "none")"#));
    assert!(!core_js.contains(r#"if (info.scope === "none" && info.auth_enabled)"#));

    // views-main.js renders lock/init guidance when credentials_configured === false.
    assert!(main_js.contains("info.credentials_configured === false"));
    assert!(main_js.contains("Local Initialization Required"));

    // views-config.js implements explicit Edit / Replace / Clear / Cancel + URL-change warning + optimistic concurrency.
    for required in [
        "let editingIndexer = null;",
        "api_key_configured",
        "expected_version",
        "expected_revision",
        "lastObservedUrl",
        "clear_api_key",
        "btn-idx-cancel-edit",
        "btn-idx-replace-key",
        "idx-clear-key",
        "idx-url-change-banner",
        "clearIndexerSecretInput",
        "editingIndexer.originalUrl",
    ] {
        assert!(
            config_js.contains(required),
            "views-config.js missing required indexer hardening symbol: {required}"
        );
    }

    // Indexer section must never persist indexer credentials to browser storage, URL, or console.
    let idx_section_start = config_js
        .find("function renderIndexers")
        .expect("renderIndexers must exist");
    let idx_section_end = config_js[idx_section_start..]
        .find("function renderSpecial")
        .map(|off| idx_section_start + off)
        .unwrap_or(config_js.len());
    let idx_section = &config_js[idx_section_start..idx_section_end];
    for forbidden in [
        "localStorage",
        "sessionStorage",
        "console.",
        "history.pushState",
        "history.replaceState",
        "window.location",
    ] {
        assert!(
            !idx_section.contains(forbidden),
            "renderIndexers must not use {forbidden}"
        );
    }
}

#[tokio::test]
async fn test_rss_rate_below_recommended_minimum_warns_without_breaking_legacy() {
    let api = TestApiHarness::new(false).await;

    // Default rss_rate is now 30 minutes.
    assert_eq!(api.engine.config_snapshot().rss_rate_mins, 30);

    // Setting below 15 minutes preserves compatibility while surfacing a recommendation warning.
    let low = api
        .post_form_json(
            "mode=set_config&section=misc&keyword=rss_rate",
            &[("value", "5")],
        )
        .await;
    assert_eq!(low["status"], true);
    assert_eq!(low["config"]["misc"]["rss_rate"], 5);
    assert!(
        low["warning"]
            .as_str()
            .is_some_and(|w| w.contains("recommended minimum of 15")),
        "expected recommendation warning for rss_rate=5, got {low}"
    );
    assert_eq!(api.engine.config_snapshot().rss_rate_mins, 5);

    // Setting >= 15 minutes returns cleanly without a warning.
    let ok = api
        .post_form_json(
            "mode=set_config&section=misc&keyword=rss_rate",
            &[("value", "30")],
        )
        .await;
    assert_eq!(ok["status"], true);
    assert_eq!(ok["config"]["misc"]["rss_rate"], 30);
    assert!(ok.get("warning").is_none());
}

#[tokio::test]
async fn test_p1_01_signed_search_download_links_stay_bound_to_indexer_version_while_queued() {
    use nzbrush_core::state::JobStatus;
    use nzbrush_engine::origin_rate_limit::OriginKey;
    use std::time::Duration;

    const SIGNED_SAME_SIG: &str = "SENTINEL_SIGNED_1";
    const SIGNED_OFF_SIG: &str = "SENTINEL_SIGNED_2";

    // Spawn off-origin CDN server first so the indexer mock can reference its URL.
    let cdn_hits = Arc::new(Mutex::new(Vec::<String>::new()));
    let cdn_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cdn_base = format!(
        "http://127.0.0.1:{}",
        cdn_listener.local_addr().unwrap().port()
    );
    let cdn_hits_bg = Arc::clone(&cdn_hits);
    let cdn_handle = tokio::spawn(async move {
        let app = Router::new().fallback(any(move |uri: Uri| {
            let hits = Arc::clone(&cdn_hits_bg);
            async move {
                hits.lock().push(uri.to_string());
                (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "application/x-nzb")],
                    sample_nzb(),
                )
            }
        }));
        let _ = axum::serve(cdn_listener, app).await;
    });

    // Spawn indexer server serving Newznab search (/api) and same-origin signed downloads (/get).
    let idx_dl_hits = Arc::new(Mutex::new(Vec::<String>::new()));
    let idx_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idx_base = format!(
        "http://127.0.0.1:{}",
        idx_listener.local_addr().unwrap().port()
    );
    let idx_base_bg = idx_base.clone();
    let cdn_base_bg = cdn_base.clone();
    let idx_dl_hits_bg = Arc::clone(&idx_dl_hits);
    let idx_handle = tokio::spawn(async move {
        let app = Router::new().fallback(any(move |uri: Uri| {
            let idx_b = idx_base_bg.clone();
            let cdn_b = cdn_base_bg.clone();
            let hits = Arc::clone(&idx_dl_hits_bg);
            async move {
                let path = uri.path();
                if path.starts_with("/get") {
                    hits.lock().push(uri.to_string());
                    return (
                        StatusCode::OK,
                        [(axum::http::header::CONTENT_TYPE, "application/x-nzb")],
                        sample_nzb(),
                    );
                }
                let q = uri.query().unwrap_or("");
                let (dl_url, guid_url) = if q.contains("off_origin") {
                    (
                        format!("{cdn_b}/dl?sig={SIGNED_OFF_SIG}"),
                        format!("{cdn_b}/details?sig={SIGNED_OFF_SIG}"),
                    )
                } else {
                    (
                        format!("{idx_b}/get?sig={SIGNED_SAME_SIG}"),
                        format!("{idx_b}/details?sig={SIGNED_SAME_SIG}"),
                    )
                };
                let xml = format!(
                    r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:newznab="http://www.newznab.com/DTD/2010/feeds/attributes/">
  <channel>
    <item>
      <title>Signed.Release.2026</title>
      <guid isPermaLink="true">{guid_url}</guid>
      <enclosure url="{dl_url}" length="4096" type="application/x-nzb" />
      <category>Movies</category>
    </item>
  </channel>
</rss>"#
                );
                (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "application/rss+xml")],
                    xml,
                )
            }
        }));
        let _ = axum::serve(idx_listener, app).await;
    });

    let tmp = TempDir::new().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    cfg.nzb_key = "test-nzb-key".into();
    cfg.search_enabled = true;
    cfg.proxy.no_proxy = vec!["*".into()];
    let engine = NzbEngine::new(cfg).unwrap();
    let scheduler = Arc::clone(engine.http_scheduler());
    let api = TestApiHarness::from_state(tmp, ApiState::new(Arc::clone(&engine))).await;

    api.post_form_json(
        "mode=set_indexer",
        &[
            ("name", "idx-signed"),
            ("url", &format!("{idx_base}/api")),
            ("api_key", "SIGNED_IDX_KEY_V1"),
            ("enabled", "1"),
        ],
    )
    .await;

    let wait_waiter = |origin: OriginKey| {
        let sched = Arc::clone(&scheduler);
        async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::Instant::now() < deadline {
                if sched.waiter_count_for(&origin) >= 1 {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            panic!("timed out waiting for queued waiter on {origin}");
        }
    };

    let wait_failed = |nzo_id: String| {
        let eng = Arc::clone(&engine);
        async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
            while tokio::time::Instant::now() < deadline {
                let hist = eng.list_history(false, false, None, None).unwrap();
                if let Some(row) = hist.into_iter().find(|h| h.nzo_id == nzo_id) {
                    if row.status == "Failed" {
                        return row;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("timed out waiting for {nzo_id} to fail into history");
        }
    };

    // Case 1: Same-origin signed download link (no apikey) queues behind rate limiter, then
    // originating indexer key rotates while queued -> 0 outbound requests, 0 leaked permits.
    let s1 = api.get_json("mode=search_indexers&q=same_origin").await;
    assert!(
        !s1.to_string().contains(SIGNED_SAME_SIG),
        "search response must not leak independent signature: {s1}"
    );
    let tok1 = s1["search"]["items"][0]["download_token"]
        .as_str()
        .unwrap()
        .to_string();
    let idx_origin = OriginKey::from_url_str(&idx_base).unwrap();
    let held1 = scheduler
        .acquire(&idx_origin, None, Duration::from_secs(5), None, false)
        .await
        .unwrap();
    let add1 = api
        .post_form_json("mode=addurl", &[("download_token", &tok1)])
        .await;
    assert_eq!(add1["status"], true);
    let nzo1 = add1["nzo_ids"][0].as_str().unwrap().to_string();
    wait_waiter(idx_origin.clone()).await;

    api.post_form_json(
        "mode=set_indexer",
        &[("name", "idx-signed"), ("api_key", "SIGNED_IDX_KEY_V2")],
    )
    .await;
    held1.finish_success();

    let failed1 = wait_failed(nzo1).await;
    assert!(
        failed1
            .fail_message
            .contains("Indexer configuration changed"),
        "unexpected fail_message 1: {}",
        failed1.fail_message
    );
    assert!(
        idx_dl_hits.lock().is_empty(),
        "same-origin signed download must receive 0 requests after indexer key rotation: {:?}",
        *idx_dl_hits.lock()
    );
    assert_eq!(scheduler.active_permits_for(&idx_origin), 0);
    assert_eq!(scheduler.waiter_count_for(&idx_origin), 0);

    // Case 2: Off-origin CDN signed download link queues behind CDN rate limiter, then
    // originating indexer is disabled while queued -> 0 outbound requests, 0 leaked permits.
    let s2 = api.get_json("mode=search_indexers&q=off_origin").await;
    assert!(
        !s2.to_string().contains(SIGNED_OFF_SIG),
        "search response must not leak off-origin signature: {s2}"
    );
    let tok2 = s2["search"]["items"][0]["download_token"]
        .as_str()
        .unwrap()
        .to_string();
    let cdn_origin = OriginKey::from_url_str(&cdn_base).unwrap();
    let held2 = scheduler
        .acquire(&cdn_origin, None, Duration::from_secs(5), None, false)
        .await
        .unwrap();
    let add2 = api
        .post_form_json("mode=addurl", &[("download_token", &tok2)])
        .await;
    assert_eq!(add2["status"], true);
    let nzo2 = add2["nzo_ids"][0].as_str().unwrap().to_string();
    wait_waiter(cdn_origin.clone()).await;

    api.post_form_json(
        "mode=set_indexer",
        &[("name", "idx-signed"), ("enabled", "0")],
    )
    .await;
    held2.finish_success();

    let failed2 = wait_failed(nzo2).await;
    assert!(
        failed2
            .fail_message
            .contains("Indexer configuration changed"),
        "unexpected fail_message 2: {}",
        failed2.fail_message
    );
    assert!(
        cdn_hits.lock().is_empty(),
        "off-origin signed download must receive 0 requests after indexer disable: {:?}",
        *cdn_hits.lock()
    );
    assert_eq!(scheduler.active_permits_for(&cdn_origin), 0);
    assert_eq!(scheduler.waiter_count_for(&cdn_origin), 0);

    // Positive control: when originating indexer remains unchanged, off-origin signed link downloads cleanly.
    api.post_form_json(
        "mode=set_indexer",
        &[("name", "idx-signed"), ("enabled", "1")],
    )
    .await;
    let s3 = api.get_json("mode=search_indexers&q=off_origin").await;
    let tok3 = s3["search"]["items"][0]["download_token"]
        .as_str()
        .unwrap()
        .to_string();
    let add3 = api
        .post_form_json("mode=addurl", &[("download_token", &tok3)])
        .await;
    assert_eq!(add3["status"], true);
    let nzo3 = add3["nzo_ids"][0].as_str().unwrap().to_string();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let mut queued = false;
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(job)) = engine.get_job(&nzo3) {
            if job.status == JobStatus::Queued {
                queued = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(queued, "unchanged off-origin signed download must succeed");
    assert!(
        cdn_hits
            .lock()
            .iter()
            .any(|u| u.contains(&format!("sig={SIGNED_OFF_SIG}"))),
        "expected CDN hit with original signature, got {:?}",
        *cdn_hits.lock()
    );

    idx_handle.abort();
    cdn_handle.abort();
}

#[tokio::test]
async fn test_search_indexer_quota_enforced_returns_quota_skipped_and_direct_thumbnails() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    const KEY_A: &str = "QUOTA_MOCK_KEY_ALPHA_991";
    const KEY_B: &str = "QUOTA_MOCK_KEY_BETA_992";

    let hits_a = Arc::new(Mutex::new(Vec::<String>::new()));
    let hits_b = Arc::new(Mutex::new(Vec::<String>::new()));
    let count_a = Arc::new(AtomicUsize::new(0));
    let count_b = Arc::new(AtomicUsize::new(0));

    let listener_a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_a = format!(
        "http://127.0.0.1:{}",
        listener_a.local_addr().unwrap().port()
    );
    let hits_a_srv = Arc::clone(&hits_a);
    let count_a_srv = Arc::clone(&count_a);
    let base_a_srv = base_a.clone();
    let handle_a = tokio::spawn(async move {
        let app = Router::new().fallback(any(move |uri: Uri| {
            let hits = Arc::clone(&hits_a_srv);
            let count = Arc::clone(&count_a_srv);
            let b = base_a_srv.clone();
            async move {
                hits.lock().push(uri.to_string());
                count.fetch_add(1, Ordering::SeqCst);
                let xml = format!(
                    r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:newznab="http://www.newznab.com/DTD/2010/feeds/attributes/">
  <channel>
    <item>
      <title>Alpha.Clean.Thumb.2026</title>
      <guid>alpha-clean-1</guid>
      <enclosure url="{b}/api?t=get&amp;id=a1&amp;apikey={KEY_A}" length="4096" type="application/x-nzb"/>
      <category>Movies</category>
      <newznab:attr name="coverurl" value="https://cdn.example/poster-1.jpg"/>
    </item>
    <item>
      <title>Alpha.Unsafe.Thumb.2026</title>
      <guid>alpha-unsafe-2</guid>
      <enclosure url="{b}/api?t=get&amp;id=a2&amp;apikey={KEY_A}" length="2048" type="application/x-nzb"/>
      <category>Movies</category>
      <newznab:attr name="coverurl" value="https://cdn.example/p.jpg?apikey={KEY_A}"/>
    </item>
  </channel>
</rss>"#
                );
                (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "application/rss+xml")],
                    xml,
                )
            }
        }));
        let _ = axum::serve(listener_a, app).await;
    });

    let listener_b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_b = format!(
        "http://127.0.0.1:{}",
        listener_b.local_addr().unwrap().port()
    );
    let hits_b_srv = Arc::clone(&hits_b);
    let count_b_srv = Arc::clone(&count_b);
    let base_b_srv = base_b.clone();
    let handle_b = tokio::spawn(async move {
        let app = Router::new().fallback(any(move |uri: Uri| {
            let hits = Arc::clone(&hits_b_srv);
            let count = Arc::clone(&count_b_srv);
            let b = base_b_srv.clone();
            async move {
                hits.lock().push(uri.to_string());
                count.fetch_add(1, Ordering::SeqCst);
                let xml = format!(
                    r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:media="http://search.yahoo.com/mrss/">
  <channel>
    <item>
      <title>Beta.Media.Thumb.2026</title>
      <guid>beta-media-1</guid>
      <enclosure url="{b}/api?t=get&amp;id=b1&amp;apikey={KEY_B}" length="8192" type="application/x-nzb"/>
      <category>TV</category>
      <media:thumbnail url="https://images.example/thumb-b.png"/>
    </item>
  </channel>
</rss>"#
                );
                (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "application/rss+xml")],
                    xml,
                )
            }
        }));
        let _ = axum::serve(listener_b, app).await;
    });

    let tmp = TempDir::new().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    cfg.nzb_key = "test-nzb-key".into();
    cfg.search_enabled = true;
    cfg.proxy.no_proxy = vec!["*".into()];
    let engine = NzbEngine::new(cfg).unwrap();
    let api = TestApiHarness::from_state(tmp, ApiState::new(Arc::clone(&engine))).await;

    let set_a = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "idx-quota-a"),
                ("url", &format!("{base_a}/api")),
                ("api_key", KEY_A),
                ("enabled", "1"),
                ("api_limit_enabled", "1"),
                ("api_limit_count", "1"),
                ("api_limit_window_hours", "24"),
            ],
        )
        .await;
    assert_eq!(set_a["status"], true, "set_a={set_a}");

    let set_b = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "idx-unlimited-b"),
                ("url", &format!("{base_b}/api")),
                ("api_key", KEY_B),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(set_b["status"], true, "set_b={set_b}");

    // Search #1: both A and B execute with extended=1; quota_skipped is empty; thumbnails sanitized.
    let s1 = api.get_json("mode=search_indexers&q=sample").await;
    assert_eq!(s1["status"], true, "s1={s1}");
    assert_eq!(count_a.load(Ordering::SeqCst), 1);
    assert_eq!(count_b.load(Ordering::SeqCst), 1);
    assert!(
        hits_a.lock()[0].contains("extended=1"),
        "expected extended=1 on indexer A: {:?}",
        *hits_a.lock()
    );
    assert!(
        hits_b.lock()[0].contains("extended=1"),
        "expected extended=1 on indexer B: {:?}",
        *hits_b.lock()
    );
    assert_eq!(s1["search"]["quota_skipped"].as_array().unwrap().len(), 0);
    assert!(
        !s1.to_string().contains(KEY_A) && !s1.to_string().contains(KEY_B),
        "search response must never leak API keys: {s1}"
    );

    let items1 = s1["search"]["items"].as_array().unwrap();
    assert_eq!(items1.len(), 3, "items1={items1:?}");
    let alpha_clean = items1
        .iter()
        .find(|i| i["title"] == "Alpha.Clean.Thumb.2026")
        .expect("alpha clean item");
    assert_eq!(
        alpha_clean["thumbnail_url"],
        "https://cdn.example/poster-1.jpg"
    );
    let alpha_unsafe = items1
        .iter()
        .find(|i| i["title"] == "Alpha.Unsafe.Thumb.2026")
        .expect("alpha unsafe item");
    assert!(
        alpha_unsafe["thumbnail_url"].is_null(),
        "credentialed thumbnail must be stripped: {alpha_unsafe}"
    );
    let beta_item = items1
        .iter()
        .find(|i| i["title"] == "Beta.Media.Thumb.2026")
        .expect("beta item");
    assert_eq!(
        beta_item["thumbnail_url"],
        "https://images.example/thumb-b.png"
    );

    // get_config reflects Indexer A quota exhaustion immediately.
    let cfg_json = api.get_json("mode=get_config&section=indexers").await;
    let idx_a_cfg = cfg_json["config"]["indexers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == "idx-quota-a")
        .expect("idx-quota-a in config");
    assert_eq!(idx_a_cfg["api_calls_used"], 1);
    assert_eq!(idx_a_cfg["api_limit_remaining"], 0);
    assert_eq!(idx_a_cfg["api_limit_exceeded"], true);
    assert!(idx_a_cfg["api_limit_retry_after_secs"].as_u64().unwrap() > 0);

    // Repeating the exact same query without nocache=1 hits the TTL search cache with 0 extra HTTP hits.
    let s1_cached = api.get_json("mode=search_indexers&q=sample").await;
    assert_eq!(s1_cached["status"], true, "s1_cached={s1_cached}");
    assert_eq!(s1_cached["search"]["cached"], true);
    assert_eq!(count_a.load(Ordering::SeqCst), 1);
    assert_eq!(count_b.load(Ordering::SeqCst), 1);

    // Search #2 (nocache=1): Indexer A receives 0 additional HTTP hits and appears in quota_skipped; B still runs.
    let s2 = api
        .get_json("mode=search_indexers&q=sample&nocache=1")
        .await;
    assert_eq!(s2["status"], true, "s2={s2}");
    assert_eq!(s2["search"]["cached"], false);
    assert_eq!(
        count_a.load(Ordering::SeqCst),
        1,
        "over-quota indexer A must receive 0 additional HTTP hits"
    );
    assert_eq!(count_b.load(Ordering::SeqCst), 2);
    let skipped = s2["search"]["quota_skipped"].as_array().unwrap();
    assert_eq!(skipped.len(), 1, "skipped={skipped:?}");
    assert_eq!(skipped[0]["indexer"], "idx-quota-a");
    assert_eq!(skipped[0]["used"], 1);
    assert_eq!(skipped[0]["limit"], 1);
    assert_eq!(skipped[0]["window_hours"], 24);
    assert!(skipped[0]["retry_after_secs"].as_u64().unwrap() > 0);
    let items2 = s2["search"]["items"].as_array().unwrap();
    assert_eq!(items2.len(), 1, "only indexer B should return items");
    assert_eq!(items2[0]["indexer"], "idx-unlimited-b");

    // Testing saved Indexer A while at quota is rejected locally with 0 outbound hits.
    let test_a = api
        .post_form_json("mode=test_indexer", &[("name", "idx-quota-a")])
        .await;
    assert_eq!(test_a["status"], false, "test_a={test_a}");
    assert!(
        test_a["error"]
            .as_str()
            .unwrap_or("")
            .contains("API call limit reached"),
        "expected quota rejection error: {test_a}"
    );
    assert_eq!(
        count_a.load(Ordering::SeqCst),
        1,
        "test_indexer while at quota must make 0 outbound HTTP hits"
    );

    // Polling an RSS feed matching Indexer A's origin while at quota also skips with 0 outbound hits.
    engine.update_config(|c| {
        c.rss_feeds.push(nzbrush_core::config::RssFeedConfig {
            name: "quota-rss-a".into(),
            uri: format!("{base_a}/rss?t=2000&apikey={KEY_A}"),
            uris: Vec::new(),
            enabled: true,
            category: None,
            pp: None,
            script: None,
            priority: None,
            filters: Vec::new(),
            is_cart: false,
            allow_duplicates: false,
        });
    });
    let rss_report = engine.poll_rss(false).await.unwrap();
    assert_eq!(
        count_a.load(Ordering::SeqCst),
        1,
        "RSS poll targeting over-quota indexer origin must make 0 outbound HTTP hits"
    );
    assert!(
        rss_report
            .feeds_failed
            .iter()
            .any(|(name, msg)| name == "quota-rss-a" && msg.contains("API limit reached")),
        "expected quota skip in rss_report: {rss_report:?}"
    );

    // Previewing the saved RSS feed while at quota must also make 0 outbound hits and report the quota error.
    let preview_saved = api
        .post_form_json("mode=rss_preview", &[("name", "quota-rss-a")])
        .await;
    assert_eq!(
        preview_saved["status"], true,
        "preview_saved={preview_saved}"
    );
    assert_eq!(
        count_a.load(Ordering::SeqCst),
        1,
        "rss_preview targeting over-quota indexer origin must make 0 outbound HTTP hits"
    );
    let preview_errs = preview_saved["preview"]["url_errors"].as_array().unwrap();
    assert!(
        preview_errs
            .iter()
            .any(|pair| pair[1].as_str().unwrap_or("").contains("API limit reached")),
        "expected quota error in rss_preview: {preview_saved}"
    );

    // Disabling Indexer A for Search must NOT disable its shared API quota for RSS poll or RSS preview!
    let disable_a = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "idx-quota-a"),
                ("url", &format!("{base_a}/api")),
                ("enabled", "0"),
                ("api_limit_enabled", "1"),
                ("api_limit_count", "1"),
                ("api_limit_window_hours", "24"),
            ],
        )
        .await;
    assert_eq!(disable_a["status"], true, "disable_a={disable_a}");

    let rss_report_disabled = engine.poll_rss(false).await.unwrap();
    assert_eq!(
        count_a.load(Ordering::SeqCst),
        1,
        "RSS poll must still enforce shared quota after indexer is disabled for search"
    );
    assert!(
        rss_report_disabled
            .feeds_failed
            .iter()
            .any(|(name, msg)| name == "quota-rss-a" && msg.contains("API limit reached")),
        "expected quota skip after disabling indexer: {rss_report_disabled:?}"
    );

    let preview_draft_disabled = api
        .post_form_json(
            "mode=rss_preview",
            &[
                ("name", "draft-quota-a"),
                ("uri", &format!("{base_a}/rss?t=2000&apikey={KEY_A}")),
            ],
        )
        .await;
    assert_eq!(
        preview_draft_disabled["status"], true,
        "preview_draft_disabled={preview_draft_disabled}"
    );
    assert_eq!(
        count_a.load(Ordering::SeqCst),
        1,
        "draft rss_preview must still enforce shared quota after indexer is disabled for search"
    );
    let draft_errs = preview_draft_disabled["preview"]["url_errors"]
        .as_array()
        .unwrap();
    assert!(
        draft_errs
            .iter()
            .any(|pair| pair[1].as_str().unwrap_or("").contains("API limit reached")),
        "expected quota error in draft rss_preview: {preview_draft_disabled}"
    );

    handle_a.abort();
    handle_b.abort();
}

#[tokio::test]
async fn test_indexer_use_proxy_false_bypasses_unreachable_global_proxy_for_search_and_download() {
    use nzbrush_core::state::JobStatus;
    use std::time::Duration;

    const DIRECT_KEY: &str = "DIRECT_PROXY_BYPASS_KEY_1";
    const PROXIED_KEY: &str = "PROXIED_GLOBAL_KEY_2";

    let search_hits = Arc::new(Mutex::new(Vec::<String>::new()));
    let nzb_hits = Arc::new(Mutex::new(Vec::<String>::new()));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let search_hits_srv = Arc::clone(&search_hits);
    let nzb_hits_srv = Arc::clone(&nzb_hits);
    let base_srv = base.clone();
    let srv_handle = tokio::spawn(async move {
        let app = Router::new().fallback(any(move |uri: Uri| {
            let s_hits = Arc::clone(&search_hits_srv);
            let n_hits = Arc::clone(&nzb_hits_srv);
            let b = base_srv.clone();
            async move {
                let full = uri.to_string();
                if full.contains("t=get") {
                    n_hits.lock().push(full);
                    return (
                        StatusCode::OK,
                        [(axum::http::header::CONTENT_TYPE, "application/x-nzb")],
                        sample_nzb(),
                    );
                }
                s_hits.lock().push(full.clone());
                let (title, id, key) = if full.contains(DIRECT_KEY) {
                    ("Direct.Bypass.NZB.2026", "direct-55", DIRECT_KEY)
                } else {
                    ("Proxied.Route.NZB.2026", "proxied-66", PROXIED_KEY)
                };
                let xml = format!(
                    r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <item>
      <title>{title}</title>
      <guid>{id}</guid>
      <enclosure url="{b}/api?t=get&amp;id={id}&amp;apikey={key}" length="4096" type="application/x-nzb"/>
      <category>Movies</category>
    </item>
  </channel>
</rss>"#
                );
                (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "application/rss+xml")],
                    xml,
                )
            }
        }));
        let _ = axum::serve(listener, app).await;
    });

    let tmp = TempDir::new().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    cfg.nzb_key = "test-nzb-key".into();
    cfg.search_enabled = true;
    // Unreachable global proxy with empty no_proxy so proxied requests attempt 127.0.0.1:1.
    cfg.proxy.http_proxy = Some("http://127.0.0.1:1".into());
    cfg.proxy.https_proxy = Some("http://127.0.0.1:1".into());
    cfg.proxy.no_proxy = Vec::new();
    let engine = NzbEngine::new(cfg).unwrap();
    let api = TestApiHarness::from_state(tmp, ApiState::new(Arc::clone(&engine))).await;

    let set_direct = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "idx-direct"),
                ("url", &format!("{base}/api")),
                ("api_key", DIRECT_KEY),
                ("enabled", "1"),
                ("use_proxy", "0"),
            ],
        )
        .await;
    assert_eq!(set_direct["status"], true, "set_direct={set_direct}");

    let set_proxied = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "idx-proxied"),
                ("url", &format!("{base}/api")),
                ("api_key", PROXIED_KEY),
                ("enabled", "1"),
                ("use_proxy", "1"),
            ],
        )
        .await;
    assert_eq!(set_proxied["status"], true, "set_proxied={set_proxied}");

    // 1. Search with unreachable global proxy: idx-direct succeeds directly; idx-proxied fails via proxy.
    let s1 = api.get_json("mode=search_indexers&q=proxy").await;
    assert_eq!(s1["status"], true, "s1={s1}");
    let items = s1["search"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "only idx-direct should succeed: {s1}");
    assert_eq!(items[0]["indexer"], "idx-direct");
    let errors = s1["search"]["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 1, "idx-proxied should fail via proxy: {s1}");
    assert_eq!(errors[0][0], "idx-proxied");
    assert_eq!(
        search_hits.lock().len(),
        1,
        "only idx-direct should reach mock server directly"
    );

    // 2. Redeem idx-direct download_token via addurl: NZB fetch bypasses unreachable proxy and queues!
    let direct_tok = items[0]["download_token"].as_str().unwrap().to_string();
    let add_direct = api
        .post_form_json("mode=addurl", &[("download_token", &direct_tok)])
        .await;
    assert_eq!(add_direct["status"], true, "add_direct={add_direct}");
    let direct_nzo = add_direct["nzo_ids"][0].as_str().unwrap().to_string();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let mut direct_queued = false;
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(job)) = engine.get_job(&direct_nzo) {
            if job.status == JobStatus::Queued {
                direct_queued = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        direct_queued,
        "use_proxy=0 managed NZB download must succeed despite unreachable global proxy"
    );
    assert!(
        nzb_hits.lock().iter().any(|u| u.contains("id=direct-55")),
        "expected direct NZB fetch hit, got {:?}",
        *nzb_hits.lock()
    );

    // 3. Mint a valid token for idx-proxied while proxy is temporarily disabled, then re-enable the
    //    unreachable global proxy and verify managed NZB download for use_proxy=1 fails via proxy.
    engine.update_config(|c| {
        c.proxy.no_proxy = vec!["*".into()];
    });
    let s2 = api.get_json("mode=search_indexers&q=proxy").await;
    let proxied_tok = s2["search"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["indexer"] == "idx-proxied")
        .expect("idx-proxied item when proxy bypassed")["download_token"]
        .as_str()
        .unwrap()
        .to_string();
    engine.update_config(|c| {
        c.proxy.http_proxy = Some("http://127.0.0.1:1".into());
        c.proxy.https_proxy = Some("http://127.0.0.1:1".into());
        c.proxy.no_proxy = Vec::new();
    });

    let add_proxied = api
        .post_form_json("mode=addurl", &[("download_token", &proxied_tok)])
        .await;
    assert_eq!(add_proxied["status"], true, "add_proxied={add_proxied}");
    let proxied_nzo = add_proxied["nzo_ids"][0].as_str().unwrap().to_string();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let mut proxied_failed = false;
    while tokio::time::Instant::now() < deadline {
        let hist = engine.list_history(false, false, None, None).unwrap();
        if hist
            .iter()
            .any(|h| h.nzo_id == proxied_nzo && h.status == "Failed")
        {
            proxied_failed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        proxied_failed,
        "use_proxy=1 managed NZB download must fail against unreachable global proxy"
    );
    assert!(
        !nzb_hits.lock().iter().any(|u| u.contains("id=proxied-66")),
        "use_proxy=1 NZB download must NOT bypass global proxy directly: {:?}",
        *nzb_hits.lock()
    );

    srv_handle.abort();
}

#[tokio::test]
async fn test_search_cache_pagination_nocache_invalidation_errors_and_caps_detection() {
    use nzbrush_core::state::JobStatus;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    const CACHE_KEY_1: &str = "CACHE_TEST_SECRET_KEY_V1_991";
    const CACHE_KEY_2: &str = "CACHE_TEST_SECRET_KEY_V2_992";

    let search_hits = Arc::new(AtomicUsize::new(0));
    let caps_hits = Arc::new(AtomicUsize::new(0));
    let nzb_hits = Arc::new(Mutex::new(Vec::<String>::new()));
    let generation = Arc::new(AtomicUsize::new(1));
    let fail_search = Arc::new(AtomicBool::new(false));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());

    let search_hits_srv = Arc::clone(&search_hits);
    let caps_hits_srv = Arc::clone(&caps_hits);
    let nzb_hits_srv = Arc::clone(&nzb_hits);
    let gen_srv = Arc::clone(&generation);
    let fail_srv = Arc::clone(&fail_search);
    let base_srv = base.clone();
    let srv_handle = tokio::spawn(async move {
        let app = Router::new().fallback(any(move |uri: Uri| {
            let search_hits = Arc::clone(&search_hits_srv);
            let caps_hits = Arc::clone(&caps_hits_srv);
            let nzb_hits = Arc::clone(&nzb_hits_srv);
            let gen_srv = Arc::clone(&gen_srv);
            let fail_srv = Arc::clone(&fail_srv);
            let b = base_srv.clone();
            async move {
                let raw = uri.to_string();
                let q_str = uri.query().unwrap_or("");
                if q_str.contains("t=get") {
                    nzb_hits.lock().push(raw);
                    let nzb = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="a@b.c" date="1700000000" subject="Ubuntu.Cached.ISO (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="128" number="1">seg1@cached.test</segment></segments>
  </file>
</nzb>"#;
                    return (
                        StatusCode::OK,
                        [(axum::http::header::CONTENT_TYPE, "application/x-nzb")],
                        nzb.to_string(),
                    );
                }
                if q_str.contains("t=caps") {
                    caps_hits.fetch_add(1, Ordering::SeqCst);
                    let xml = format!(
                        r#"<?xml version="1.0" encoding="UTF-8"?>
<caps>
  <limits default="50" max="100"/>
  <searching>
    <search available="yes" supportedParams="q"/>
    <tv-search available="yes" supportedParams="q,season,ep,tvdbid"/>
    <movie-search available="yes" supportedParams="q,imdbid"/>
  </searching>
  <categories>
    <category id="2000" name="Movies">
      <subcat id="2040" name="HD"/>
    </category>
    <category id="5000" name="TV {CACHE_KEY_2}">
      <subcat id="5040" name="HD"/>
    </category>
  </categories>
</caps>"#
                    );
                    return (
                        StatusCode::OK,
                        [(axum::http::header::CONTENT_TYPE, "application/xml")],
                        xml,
                    );
                }

                search_hits.fetch_add(1, Ordering::SeqCst);
                if fail_srv.load(Ordering::SeqCst) {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        [(axum::http::header::CONTENT_TYPE, "text/plain")],
                        format!("Upstream 500 leaking {CACHE_KEY_2}"),
                    );
                }
                let g = gen_srv.load(Ordering::SeqCst);
                let offset_tag = if q_str.contains("offset=25") {
                    "Page2"
                } else {
                    "Page1"
                };
                let active_key = if q_str.contains(CACHE_KEY_2) {
                    CACHE_KEY_2
                } else {
                    CACHE_KEY_1
                };
                let xml = format!(
                    r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <item>
      <title>Ubuntu.{offset_tag}.Gen{g}</title>
      <guid>guid-{offset_tag}-gen{g}</guid>
      <enclosure url="{b}/api?t=get&amp;id={offset_tag}-{g}&amp;apikey={active_key}" length="4096" type="application/x-nzb"/>
      <category>Apps</category>
    </item>
  </channel>
</rss>"#
                );
                (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "application/rss+xml")],
                    xml,
                )
            }
        }));
        let _ = axum::serve(listener, app).await;
    });

    let tmp = TempDir::new().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    cfg.nzb_key = "test-nzb-key".into();
    cfg.search_enabled = true;
    cfg.proxy.no_proxy = vec!["*".into()];
    let engine = NzbEngine::new(cfg).unwrap();
    let api = TestApiHarness::from_state(tmp, ApiState::new(Arc::clone(&engine))).await;

    let set_res = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "cache-idx"),
                ("url", &format!("{base}/api")),
                ("api_key", CACHE_KEY_1),
                ("enabled", "1"),
                ("api_limit_enabled", "1"),
                ("api_limit_count", "10"),
                ("api_limit_window_hours", "24"),
            ],
        )
        .await;
    assert_eq!(set_res["status"], true, "set_res={set_res}");

    let quota_used = || async {
        let cfg_j = api.get_json("mode=get_config&section=indexers").await;
        cfg_j["config"]["indexers"][0]["api_calls_used"]
            .as_u64()
            .unwrap()
    };

    // 1. Page 1 -> Page 2 -> Page 1: only 2 upstream HTTP calls & 2 quota calls!
    let p1 = api
        .get_json("mode=search_indexers&q=ubuntu&offset=0&limit=25")
        .await;
    assert_eq!(p1["status"], true);
    assert_eq!(p1["search"]["cached"], false);
    assert_eq!(p1["search"]["items"][0]["title"], "Ubuntu.Page1.Gen1");
    let tok_p1_first = p1["search"]["items"][0]["download_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(search_hits.load(Ordering::SeqCst), 1);
    assert_eq!(quota_used().await, 1);

    let p2 = api
        .get_json("mode=search_indexers&q=ubuntu&offset=25&limit=25")
        .await;
    assert_eq!(p2["status"], true);
    assert_eq!(p2["search"]["cached"], false);
    assert_eq!(p2["search"]["items"][0]["title"], "Ubuntu.Page2.Gen1");
    assert_eq!(search_hits.load(Ordering::SeqCst), 2);
    assert_eq!(quota_used().await, 2);

    // Return to Page 1 (normalized whitespace/case hits the exact same cache key!).
    let p1_again = api
        .get_json("mode=search_indexers&q=%20UBUNTU%20&offset=0&limit=25")
        .await;
    assert_eq!(p1_again["status"], true);
    assert_eq!(p1_again["search"]["cached"], true);
    assert!(p1_again["search"]["cache_age_secs"].as_u64().is_some());
    assert_eq!(p1_again["search"]["items"][0]["title"], "Ubuntu.Page1.Gen1");
    assert_eq!(
        search_hits.load(Ordering::SeqCst),
        2,
        "returning to Page 1 must hit cache with 0 extra upstream HTTP requests"
    );
    assert_eq!(
        quota_used().await,
        2,
        "cache hit must consume 0 rolling-window API quota calls"
    );
    assert!(
        !p1_again.to_string().contains(CACHE_KEY_1),
        "cached response must never leak API key: {p1_again}"
    );

    // Cached hit still mints a fresh single-use download_token that redeems cleanly via addurl!
    let tok_p1_cached = p1_again["search"]["items"][0]["download_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(
        tok_p1_first, tok_p1_cached,
        "cached search must mint a fresh download_token"
    );
    let add_cached = api
        .post_form_json("mode=addurl", &[("download_token", &tok_p1_cached)])
        .await;
    assert_eq!(add_cached["status"], true, "add_cached={add_cached}");
    let cached_nzo = add_cached["nzo_ids"][0].as_str().unwrap().to_string();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let mut queued = false;
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(job)) = engine.get_job(&cached_nzo) {
            if job.status == JobStatus::Queued {
                queued = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        queued,
        "fresh token minted from cache must fetch NZB cleanly"
    );
    assert!(
        nzb_hits
            .lock()
            .iter()
            .any(|u| u.contains("id=Page1-1") && u.contains(CACHE_KEY_1)),
        "expected NZB fetch re-attaching live API key, got {:?}",
        *nzb_hits.lock()
    );

    // Verify single-use: replaying tok_p1_cached is rejected with HTTP 400.
    let replay = api
        .post_form_resp("mode=addurl", &[("download_token", &tok_p1_cached)])
        .await;
    assert_eq!(replay.status(), reqwest::StatusCode::BAD_REQUEST);

    // 2. nocache=1 bypasses cache and refreshes the cached entry.
    generation.store(2, Ordering::SeqCst);
    let p1_fresh = api
        .get_json("mode=search_indexers&q=ubuntu&offset=0&limit=25&nocache=1")
        .await;
    assert_eq!(p1_fresh["status"], true);
    assert_eq!(p1_fresh["search"]["cached"], false);
    assert_eq!(p1_fresh["search"]["items"][0]["title"], "Ubuntu.Page1.Gen2");
    assert_eq!(search_hits.load(Ordering::SeqCst), 3);
    assert_eq!(quota_used().await, 3);

    // Subsequent cached request sees the refreshed Gen2 result with 0 extra upstream hits.
    let p1_refreshed_hit = api
        .get_json("mode=search_indexers&q=ubuntu&offset=0&limit=25")
        .await;
    assert_eq!(p1_refreshed_hit["search"]["cached"], true);
    assert_eq!(
        p1_refreshed_hit["search"]["items"][0]["title"],
        "Ubuntu.Page1.Gen2"
    );
    assert_eq!(search_hits.load(Ordering::SeqCst), 3);

    // 3. Mutating/re-keying/disabling an indexer invalidates cache immediately.
    let rekey = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "cache-idx"),
                ("url", &format!("{base}/api")),
                ("api_key", CACHE_KEY_2),
                ("enabled", "1"),
                ("api_limit_enabled", "1"),
                ("api_limit_count", "10"),
                ("api_limit_window_hours", "24"),
            ],
        )
        .await;
    assert_eq!(rekey["status"], true, "rekey={rekey}");
    generation.store(3, Ordering::SeqCst);
    let after_rekey = api
        .get_json("mode=search_indexers&q=ubuntu&offset=0&limit=25")
        .await;
    assert_eq!(
        after_rekey["search"]["cached"], false,
        "rotating API key must immediately miss cache"
    );
    assert_eq!(
        after_rekey["search"]["items"][0]["title"],
        "Ubuntu.Page1.Gen3"
    );
    assert_eq!(search_hits.load(Ordering::SeqCst), 4);
    assert!(!after_rekey.to_string().contains(CACHE_KEY_2));

    // Disabling then re-enabling bumps revision and misses cache.
    let _ = api
        .post_form_json(
            "mode=set_indexer",
            &[("name", "cache-idx"), ("enabled", "0")],
        )
        .await;
    let disabled_search = api
        .get_json("mode=search_indexers&q=ubuntu&offset=0&limit=25")
        .await;
    assert_eq!(disabled_search["search"]["cached"], false);
    assert_eq!(disabled_search["search"]["enabled_indexers"], 0);
    assert_eq!(search_hits.load(Ordering::SeqCst), 4);

    let _ = api
        .post_form_json(
            "mode=set_indexer",
            &[("name", "cache-idx"), ("enabled", "1")],
        )
        .await;
    let after_reenable = api
        .get_json("mode=search_indexers&q=ubuntu&offset=0&limit=25")
        .await;
    assert_eq!(
        after_reenable["search"]["cached"], false,
        "disable + re-enable bumps revision and must miss cache"
    );
    assert_eq!(search_hits.load(Ordering::SeqCst), 5);

    // 4. Upstream errors are NOT cached.
    fail_search.store(true, Ordering::SeqCst);
    let err_1 = api
        .get_json("mode=search_indexers&q=failing_query&offset=0&limit=25")
        .await;
    assert_eq!(err_1["status"], true);
    assert_eq!(err_1["search"]["cached"], false);
    assert_eq!(err_1["search"]["errors"].as_array().unwrap().len(), 1);
    assert!(!err_1.to_string().contains(CACHE_KEY_2));
    assert_eq!(search_hits.load(Ordering::SeqCst), 6);

    let err_2 = api
        .get_json("mode=search_indexers&q=failing_query&offset=0&limit=25")
        .await;
    assert_eq!(err_2["search"]["cached"], false);
    assert_eq!(
        search_hits.load(Ordering::SeqCst),
        7,
        "error responses must NEVER be cached"
    );
    fail_search.store(false, Ordering::SeqCst);

    // 5. mode=test_indexer returns parsed Newznab caps without extra outbound calls and scrubs secrets.
    let caps_before = caps_hits.load(Ordering::SeqCst);
    let search_before = search_hits.load(Ordering::SeqCst);
    let test_resp = api
        .post_form_json("mode=test_indexer", &[("name", "cache-idx")])
        .await;
    assert_eq!(test_resp["status"], true, "test_resp={test_resp}");
    assert_eq!(
        caps_hits.load(Ordering::SeqCst),
        caps_before + 1,
        "test_indexer must make exactly 1 outbound t=caps request"
    );
    assert_eq!(
        search_hits.load(Ordering::SeqCst),
        search_before,
        "test_indexer must make 0 extra search requests"
    );
    assert!(
        !test_resp.to_string().contains(CACHE_KEY_2),
        "test_indexer caps response must scrub secrets: {test_resp}"
    );
    assert_eq!(test_resp["caps"]["default_limit"], 50);
    assert_eq!(test_resp["caps"]["max_limit"], 100);
    assert_eq!(
        test_resp["caps"]["supported_params"],
        serde_json::json!(["q", "season", "ep", "tvdbid", "imdbid"])
    );
    let cats = test_resp["caps"]["categories"].as_array().unwrap();
    assert_eq!(cats.len(), 4, "cats={cats:?}");
    assert_eq!(cats[0]["id"], "2000");
    assert_eq!(cats[0]["name"], "Movies");
    assert_eq!(cats[1]["id"], "2040");
    assert_eq!(cats[1]["name"], "Movies > HD");

    // 6. Quota-skipped responses are NOT cached (exhaust quota to limit=10, then repeat query).
    let tighten = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "cache-idx"),
                ("api_limit_enabled", "1"),
                ("api_limit_count", "1"),
                ("api_limit_window_hours", "24"),
            ],
        )
        .await;
    assert_eq!(tighten["status"], true);
    let qs1 = api
        .get_json("mode=search_indexers&q=quota_skip_check&offset=0&limit=25")
        .await;
    assert_eq!(qs1["search"]["cached"], false);
    assert_eq!(qs1["search"]["quota_skipped"].as_array().unwrap().len(), 1);
    let qs2 = api
        .get_json("mode=search_indexers&q=quota_skip_check&offset=0&limit=25")
        .await;
    assert_eq!(
        qs2["search"]["cached"], false,
        "quota_skipped responses must NEVER be cached"
    );
    assert_eq!(qs2["search"]["quota_skipped"].as_array().unwrap().len(), 1);

    srv_handle.abort();
}

#[tokio::test]
async fn test_search_cache_skips_sensitive_resource_urls_and_caches_standard_urls() {
    use nzbrush_core::state::JobStatus;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    const SECRET_KEY: &str = "SENSITIVE_CACHE_GUARD_KEY_8842";
    const SAMPLE_NZB: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="a@b.c" date="1700000000" subject="Ubuntu.Guard.ISO (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="128" number="1">seg1@guard.test</segment></segments>
  </file>
</nzb>"#;

    let ext_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ext_base = format!(
        "http://127.0.0.1:{}",
        ext_listener.local_addr().unwrap().port()
    );
    let ext_nzb_hits = Arc::new(Mutex::new(Vec::<String>::new()));
    let ext_nzb_hits_srv = Arc::clone(&ext_nzb_hits);
    let ext_handle = tokio::spawn(async move {
        let app = Router::new().fallback(any(move |uri: Uri| {
            let ext_nzb_hits = Arc::clone(&ext_nzb_hits_srv);
            async move {
                ext_nzb_hits.lock().push(uri.to_string());
                (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "application/x-nzb")],
                    SAMPLE_NZB.to_string(),
                )
            }
        }));
        let _ = axum::serve(ext_listener, app).await;
    });

    let search_hits = Arc::new(AtomicUsize::new(0));
    let nzb_hits = Arc::new(Mutex::new(Vec::<String>::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());

    let search_hits_srv = Arc::clone(&search_hits);
    let nzb_hits_srv = Arc::clone(&nzb_hits);
    let base_srv = base.clone();
    let ext_base_srv = ext_base.clone();
    let srv_handle = tokio::spawn(async move {
        let app = Router::new().fallback(any(move |uri: Uri| {
            let search_hits = Arc::clone(&search_hits_srv);
            let nzb_hits = Arc::clone(&nzb_hits_srv);
            let b = base_srv.clone();
            let ext_b = ext_base_srv.clone();
            async move {
                let raw = uri.to_string();
                let path = uri.path();
                let q_str = uri.query().unwrap_or("");
                if path.starts_with("/dl/") || q_str.contains("t=get") {
                    nzb_hits.lock().push(raw);
                    return (
                        StatusCode::OK,
                        [(axum::http::header::CONTENT_TYPE, "application/x-nzb")],
                        SAMPLE_NZB.to_string(),
                    );
                }

                search_hits.fetch_add(1, Ordering::SeqCst);
                let enclosure_url = if q_str.contains("q=path_key_only") {
                    format!("{b}/dl/{SECRET_KEY}/path_only.nzb")
                } else if q_str.contains("q=path_key_plus_query") {
                    format!(
                        "{b}/dl/{SECRET_KEY}/path_and_query.nzb?t=get&amp;id=2&amp;apikey={SECRET_KEY}"
                    )
                } else if q_str.contains("q=signed_param") {
                    format!("{b}/api?t=get&amp;id=3&amp;apikey={SECRET_KEY}&amp;token=signed123")
                } else if q_str.contains("q=cross_origin") {
                    format!("{ext_b}/cdn/ext.nzb?t=get&amp;id=4&amp;apikey={SECRET_KEY}")
                } else {
                    let page = if q_str.contains("offset=25") {
                        "page2"
                    } else {
                        "page1"
                    };
                    format!("{b}/api?t=get&amp;id={page}&amp;apikey={SECRET_KEY}")
                };

                let xml = format!(
                    r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <item>
      <title>Release.{q_str}</title>
      <guid>guid-{q_str}</guid>
      <enclosure url="{enclosure_url}" length="4096" type="application/x-nzb"/>
      <category>Apps</category>
    </item>
  </channel>
</rss>"#
                );
                (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "application/rss+xml")],
                    xml,
                )
            }
        }));
        let _ = axum::serve(listener, app).await;
    });

    let tmp = TempDir::new().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    cfg.nzb_key = "test-nzb-key".into();
    cfg.search_enabled = true;
    cfg.proxy.no_proxy = vec!["*".into()];
    let engine = NzbEngine::new(cfg).unwrap();
    let state = ApiState::new(Arc::clone(&engine));
    let api = TestApiHarness::from_state(tmp, state.clone()).await;

    let set_res = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "guard-idx"),
                ("url", &format!("{base}/api")),
                ("api_key", SECRET_KEY),
                ("enabled", "1"),
                ("api_limit_enabled", "1"),
                ("api_limit_count", "50"),
                ("api_limit_window_hours", "24"),
            ],
        )
        .await;
    assert_eq!(set_res["status"], true, "set_res={set_res}");

    let quota_used = || async {
        let cfg_j = api.get_json("mode=get_config&section=indexers").await;
        cfg_j["config"]["indexers"][0]["api_calls_used"]
            .as_u64()
            .unwrap()
    };

    let redeem_and_wait = |token: String| {
        let api_ref = &api;
        let engine_ref = &engine;
        async move {
            let add = api_ref
                .post_form_json("mode=addurl", &[("download_token", token.as_str())])
                .await;
            assert_eq!(add["status"], true, "addurl failed: {add}");
            let nzo_id = add["nzo_ids"][0].as_str().unwrap().to_string();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
            while tokio::time::Instant::now() < deadline {
                if let Ok(Some(job)) = engine_ref.get_job(&nzo_id) {
                    if job.status == JobStatus::Queued {
                        return;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("job {nzo_id} did not reach Queued");
        }
    };

    // 1a. Path-embedded API key download URL (no query apikey -> ExternalUrl): works, NOT cached.
    let before = search_hits.load(Ordering::SeqCst);
    let r1 = api
        .get_json("mode=search_indexers&q=path_key_only&offset=0&limit=25")
        .await;
    assert_eq!(r1["status"], true);
    assert_eq!(r1["search"]["cached"], false);
    assert!(!r1.to_string().contains(SECRET_KEY));
    assert_eq!(search_hits.load(Ordering::SeqCst), before + 1);
    let tok = r1["search"]["items"][0]["download_token"]
        .as_str()
        .unwrap()
        .to_string();
    redeem_and_wait(tok).await;
    assert!(nzb_hits
        .lock()
        .iter()
        .any(|u| u.contains(&format!("/dl/{SECRET_KEY}/path_only.nzb"))));

    let r1_repeat = api
        .get_json("mode=search_indexers&q=path_key_only&offset=0&limit=25")
        .await;
    assert_eq!(
        r1_repeat["search"]["cached"], false,
        "path-embedded API key page must NOT be cached"
    );
    assert_eq!(search_hits.load(Ordering::SeqCst), before + 2);

    // 1b. Path-embedded API key WITH query apikey (KeylessIndexerResource rejected by is_cache_safe):
    // search succeeds and download token works, NOT cached.
    let before = search_hits.load(Ordering::SeqCst);
    let r2 = api
        .get_json("mode=search_indexers&q=path_key_plus_query&offset=0&limit=25")
        .await;
    assert_eq!(r2["status"], true);
    assert_eq!(r2["search"]["cached"], false);
    assert!(!r2.to_string().contains(SECRET_KEY));
    assert_eq!(search_hits.load(Ordering::SeqCst), before + 1);
    let tok = r2["search"]["items"][0]["download_token"]
        .as_str()
        .unwrap()
        .to_string();
    redeem_and_wait(tok).await;
    assert!(nzb_hits
        .lock()
        .iter()
        .any(|u| u.contains(&format!("/dl/{SECRET_KEY}/path_and_query.nzb"))));

    let r2_repeat = api
        .get_json("mode=search_indexers&q=path_key_plus_query&offset=0&limit=25")
        .await;
    assert_eq!(
        r2_repeat["search"]["cached"], false,
        "path-embedded API key (with query apikey) page must NOT be cached"
    );
    assert_eq!(search_hits.load(Ordering::SeqCst), before + 2);

    // 2. Signed query param download URL (&token=signed123): works, NOT cached.
    let before = search_hits.load(Ordering::SeqCst);
    let r3 = api
        .get_json("mode=search_indexers&q=signed_param&offset=0&limit=25")
        .await;
    assert_eq!(r3["status"], true);
    assert_eq!(r3["search"]["cached"], false);
    assert!(!r3.to_string().contains(SECRET_KEY));
    assert!(!r3.to_string().contains("signed123"));
    assert_eq!(search_hits.load(Ordering::SeqCst), before + 1);
    let tok = r3["search"]["items"][0]["download_token"]
        .as_str()
        .unwrap()
        .to_string();
    redeem_and_wait(tok).await;
    assert!(nzb_hits
        .lock()
        .iter()
        .any(|u| u.contains("token=signed123")));

    let r3_repeat = api
        .get_json("mode=search_indexers&q=signed_param&offset=0&limit=25")
        .await;
    assert_eq!(
        r3_repeat["search"]["cached"], false,
        "signed query param page must NOT be cached"
    );
    assert_eq!(search_hits.load(Ordering::SeqCst), before + 2);

    // 3. Cross-origin ExternalUrl: works, NOT cached.
    let before = search_hits.load(Ordering::SeqCst);
    let r4 = api
        .get_json("mode=search_indexers&q=cross_origin&offset=0&limit=25")
        .await;
    assert_eq!(r4["status"], true);
    assert_eq!(r4["search"]["cached"], false);
    assert!(!r4.to_string().contains(SECRET_KEY));
    assert_eq!(search_hits.load(Ordering::SeqCst), before + 1);
    let tok = r4["search"]["items"][0]["download_token"]
        .as_str()
        .unwrap()
        .to_string();
    redeem_and_wait(tok).await;
    assert!(ext_nzb_hits
        .lock()
        .iter()
        .any(|u| u.contains("/cdn/ext.nzb")));

    let r4_repeat = api
        .get_json("mode=search_indexers&q=cross_origin&offset=0&limit=25")
        .await;
    assert_eq!(
        r4_repeat["search"]["cached"], false,
        "cross-origin ExternalUrl page must NOT be cached"
    );
    assert_eq!(search_hits.load(Ordering::SeqCst), before + 2);
    assert_eq!(
        state.search_cache.lock().len(),
        0,
        "no sensitive/external pages may enter search_cache"
    );

    // 4. Standard same-origin `?t=get&id=...&apikey=...`: STILL cached (Page 1 -> Page 2 -> Page 1).
    let hits_before_std = search_hits.load(Ordering::SeqCst);
    let quota_before_std = quota_used().await;

    let std_p1 = api
        .get_json("mode=search_indexers&q=standard_safe&offset=0&limit=25")
        .await;
    assert_eq!(std_p1["status"], true);
    assert_eq!(std_p1["search"]["cached"], false);
    assert_eq!(search_hits.load(Ordering::SeqCst), hits_before_std + 1);
    assert_eq!(quota_used().await, quota_before_std + 1);

    let std_p2 = api
        .get_json("mode=search_indexers&q=standard_safe&offset=25&limit=25")
        .await;
    assert_eq!(std_p2["status"], true);
    assert_eq!(std_p2["search"]["cached"], false);
    assert_eq!(search_hits.load(Ordering::SeqCst), hits_before_std + 2);
    assert_eq!(quota_used().await, quota_before_std + 2);

    let std_p1_cached = api
        .get_json("mode=search_indexers&q=standard_safe&offset=0&limit=25")
        .await;
    assert_eq!(std_p1_cached["status"], true);
    assert_eq!(
        std_p1_cached["search"]["cached"], true,
        "standard same-origin page must still hit search_cache"
    );
    assert_eq!(
        search_hits.load(Ordering::SeqCst),
        hits_before_std + 2,
        "cached Page 1 hit must make 0 extra upstream requests"
    );
    assert_eq!(
        quota_used().await,
        quota_before_std + 2,
        "cached Page 1 hit must consume 0 extra quota"
    );
    assert_eq!(state.search_cache.lock().len(), 2);

    srv_handle.abort();
    ext_handle.abort();
}

#[tokio::test]
async fn test_indexer_caps_caching_refresh_test_warming_auth_and_structured_search() {
    use axum::extract::Query;
    use axum::routing::get;
    use axum::Router;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const CAPS_SECRET: &str = "CAPS_SECRET_KEY_884422";

    let caps_hits = Arc::new(AtomicUsize::new(0));
    let search_hits = Arc::new(AtomicUsize::new(0));
    let recorded_queries: Arc<parking_lot::Mutex<Vec<HashMap<String, String>>>> =
        Arc::new(parking_lot::Mutex::new(Vec::new()));
    let generation = Arc::new(AtomicUsize::new(1));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let base = format!("http://127.0.0.1:{port}");

    let caps_hits_srv = Arc::clone(&caps_hits);
    let search_hits_srv = Arc::clone(&search_hits);
    let recorded_srv = Arc::clone(&recorded_queries);
    let gen_srv = Arc::clone(&generation);
    let base_srv = base.clone();

    let srv_handle = tokio::spawn(async move {
        let app = Router::new().route(
            "/api",
            get(move |Query(params): Query<HashMap<String, String>>| {
                let caps_hits = Arc::clone(&caps_hits_srv);
                let search_hits = Arc::clone(&search_hits_srv);
                let recorded = Arc::clone(&recorded_srv);
                let gen = Arc::clone(&gen_srv);
                let base = base_srv.clone();
                async move {
                    let t = params.get("t").cloned().unwrap_or_default();
                    if t == "caps" {
                        caps_hits.fetch_add(1, Ordering::SeqCst);
                        let xml = format!(
                            r#"<?xml version="1.0" encoding="UTF-8"?>
<caps>
  <limits default="50" max="100"/>
  <searching>
    <search available="yes" supportedParams="q"/>
    <tv-search available="yes" supportedParams="q,season,ep,tvdbid,imdbid,{CAPS_SECRET}"/>
    <movie-search available="yes" supportedParams="q,imdbid,tmdbid"/>
  </searching>
  <categories>
    <category id="5000" name="TV">
      <subcat id="5040" name="HD {CAPS_SECRET}"/>
    </category>
    <category id="2000" name="Movies">
      <subcat id="2040" name="HD"/>
    </category>
  </categories>
</caps>"#
                        );
                        return (
                            [(axum::http::header::CONTENT_TYPE, "application/xml")],
                            xml,
                        );
                    }
                    search_hits.fetch_add(1, Ordering::SeqCst);
                    recorded.lock().push(params.clone());
                    let g = gen.load(Ordering::SeqCst);
                    let title = format!(
                        "Hit.{}.{}.Gen{g}",
                        t,
                        params
                            .get("imdbid")
                            .or_else(|| params.get("tvdbid"))
                            .or_else(|| params.get("q"))
                            .map(String::as_str)
                            .unwrap_or("none")
                    );
                    let xml = format!(
                        r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><item>
  <title>{title}</title>
  <guid>guid-{t}-{g}</guid>
  <enclosure url="{base}/api?t=get&amp;id={t}-{g}&amp;apikey={CAPS_SECRET}" length="4096" type="application/x-nzb"/>
</item></channel></rss>"#
                    );
                    (
                        [(axum::http::header::CONTENT_TYPE, "application/xml")],
                        xml,
                    )
                }
            }),
        );
        let _ = axum::serve(listener, app).await;
    });

    let tmp = TempDir::new().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    cfg.nzb_key = "test-nzb-key".into();
    cfg.search_enabled = true;
    cfg.proxy.no_proxy = vec!["*".into()];
    let engine = NzbEngine::new(cfg).unwrap();
    let api = TestApiHarness::from_state(tmp, ApiState::new(Arc::clone(&engine))).await;

    let set_res = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "caps-idx"),
                ("url", &format!("{base}/api")),
                ("api_key", CAPS_SECRET),
                ("enabled", "1"),
                ("api_limit_enabled", "1"),
                ("api_limit_count", "10"),
                ("api_limit_window_hours", "24"),
            ],
        )
        .await;
    assert_eq!(set_res["status"], true, "set_res={set_res}");

    let quota_used = || async {
        let cfg_j = api.get_json("mode=get_config&section=indexers").await;
        cfg_j["config"]["indexers"][0]["api_calls_used"]
            .as_u64()
            .unwrap()
    };

    // 1. Auth check: NZB key gets 403 on mode=indexer_caps.
    let nzb_resp = api
        .raw_get("mode=indexer_caps&apikey=test-nzb-key")
        .send()
        .await
        .unwrap();
    assert_eq!(nzb_resp.status(), 403);

    // 2. First mode=indexer_caps probes indexer, scrubs secret, and burns 0 search quota!
    let caps1 = api.get_json("mode=indexer_caps").await;
    assert_eq!(caps1["status"], true);
    assert_eq!(caps1["enabled"], true);
    assert_eq!(caps1["enabled_indexers"], 1);
    assert_eq!(caps1["detected"], true);
    assert_eq!(caps1["source"], "detected");
    assert_eq!(caps1["modes"]["search"], true);
    assert_eq!(caps1["modes"]["tvsearch"], true);
    assert_eq!(caps1["modes"]["movie"], true);
    assert_eq!(caps1["max_limit"], 100);
    assert_eq!(caps1["categories"][0]["id"], "2000");
    assert_eq!(caps1["categories"][1]["id"], "2040");
    assert_eq!(caps1["categories"][2]["id"], "5000");
    assert_eq!(caps1["categories"][3]["id"], "5040");
    assert!(
        !caps1.to_string().contains(CAPS_SECRET),
        "indexer_caps must never leak secret: {caps1}"
    );
    assert_eq!(caps_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        quota_used().await,
        0,
        "mode=indexer_caps must NOT burn search quota"
    );

    // 3. Second mode=indexer_caps hits 1h cache with 0 extra HTTP requests.
    let caps2 = api.get_json("mode=indexer_caps").await;
    assert_eq!(caps2["status"], true);
    assert_eq!(caps2["indexers"][0]["cached"], true);
    assert_eq!(caps_hits.load(Ordering::SeqCst), 1);

    // 4. refresh=1 bypasses cache and re-probes.
    let caps_refreshed = api.get_json("mode=indexer_caps&refresh=1").await;
    assert_eq!(caps_refreshed["status"], true);
    assert_eq!(caps_refreshed["indexers"][0]["cached"], false);
    assert_eq!(caps_hits.load(Ordering::SeqCst), 2);
    assert_eq!(quota_used().await, 0);

    // 5. test_indexer warms IndexerCapsCache after revision bump so next indexer_caps hits cache.
    let rev_bump = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "caps-idx"),
                ("url", &format!("{base}/api")),
                ("api_key", SECRET_MASK),
                ("enabled", "1"),
                ("api_limit_enabled", "1"),
                ("api_limit_count", "20"),
                ("api_limit_window_hours", "24"),
            ],
        )
        .await;
    assert_eq!(rev_bump["status"], true);
    let test_res = api
        .post_form_json("mode=test_indexer", &[("name", "caps-idx")])
        .await;
    assert_eq!(test_res["status"], true);
    assert_eq!(caps_hits.load(Ordering::SeqCst), 3);
    let caps_after_test = api.get_json("mode=indexer_caps").await;
    assert_eq!(caps_after_test["indexers"][0]["cached"], true);
    assert_eq!(
        caps_hits.load(Ordering::SeqCst),
        3,
        "test_indexer must warm IndexerCapsCache"
    );

    // 6. Structured tvsearch & movie queries + invalid ID 400 validation.
    for bad in [
        "mode=search_indexers&search_type=movie&imdbid=notanid",
        "mode=search_indexers&search_type=movie&imdbid=tt",
        "mode=search_indexers&search_type=movie&imdbid=%EF%BC%91%EF%BC%92%EF%BC%93%EF%BC%94%EF%BC%95%EF%BC%96%EF%BC%97",
        "mode=search_indexers&search_type=movie&imdbid=%E7%94%B5%E5%BD%B10133093",
        "mode=search_indexers&search_type=movie&imdbid=%F0%9F%8E%AC0133093",
        "mode=search_indexers&search_type=tvsearch&tvdbid=abc123",
        "mode=search_indexers&search_type=movie&tmdbid=12345678901234567",
        "mode=search_indexers&search_type=tvsearch&q=show&season=1%0a2",
        "mode=search_indexers&search_type=bogus&q=test",
        "mode=search_indexers&search_type=search&q=",
        "mode=search_indexers&search_type=movie&q=",
    ] {
        let resp = api
            .raw_get(&format!("{bad}&apikey=test-api-key"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400, "expected 400 for {bad}");
    }

    // Movie search with empty q and tt-prefixed IMDb ID succeeds and normalizes imdbid.
    let m1 = api
        .get_json("mode=search_indexers&search_type=movie&imdbid=tt0133093&tmdbid=603&cat=2040")
        .await;
    assert_eq!(m1["status"], true, "m1={m1}");
    assert_eq!(m1["search"]["cached"], false);
    assert_eq!(m1["search"]["cache_age_secs"], 0);
    assert_eq!(m1["search"]["cache_ttl_secs"], 300);
    assert_eq!(m1["search"]["items"][0]["title"], "Hit.movie.0133093.Gen1");
    assert_eq!(search_hits.load(Ordering::SeqCst), 1);

    // Same movie search hits cache (bare digits match tt-prefixed).
    let m1_cached = api
        .get_json("mode=search_indexers&search_type=movie&imdbid=0133093&tmdbid=603&cat=2040")
        .await;
    assert_eq!(m1_cached["search"]["cached"], true);
    assert_eq!(m1_cached["search"]["cache_ttl_secs"], 300);
    assert_eq!(search_hits.load(Ordering::SeqCst), 1);

    // Different search_type (tvsearch) or different structured IDs do NOT collide in cache.
    let tv1 = api
        .get_json("mode=search_indexers&search_type=tvsearch&tvdbid=121361&season=1&ep=01&cat=5040")
        .await;
    assert_eq!(tv1["status"], true, "tv1={tv1}");
    assert_eq!(tv1["search"]["cached"], false);
    assert_eq!(
        tv1["search"]["items"][0]["title"],
        "Hit.tvsearch.121361.Gen1"
    );
    assert_eq!(search_hits.load(Ordering::SeqCst), 2);

    let tv2 = api
        .get_json("mode=search_indexers&search_type=tvsearch&tvdbid=121361&season=2&ep=01&cat=5040")
        .await;
    assert_eq!(tv2["search"]["cached"], false);
    assert_eq!(search_hits.load(Ordering::SeqCst), 3);

    // bypass_cache=1 bypasses cache and refreshes cached result.
    generation.store(2, Ordering::SeqCst);
    let m1_bypass = api
        .get_json(
            "mode=search_indexers&search_type=movie&imdbid=tt0133093&tmdbid=603&cat=2040&bypass_cache=1",
        )
        .await;
    assert_eq!(m1_bypass["search"]["cached"], false);
    assert_eq!(m1_bypass["search"]["cache_age_secs"], 0);
    assert_eq!(m1_bypass["search"]["cache_ttl_secs"], 300);
    assert_eq!(
        m1_bypass["search"]["items"][0]["title"],
        "Hit.movie.0133093.Gen2"
    );
    assert_eq!(search_hits.load(Ordering::SeqCst), 4);

    let m1_after_bypass = api
        .get_json("mode=search_indexers&search_type=movie&imdbid=tt0133093&tmdbid=603&cat=2040")
        .await;
    assert_eq!(m1_after_bypass["search"]["cached"], true);
    assert_eq!(
        m1_after_bypass["search"]["items"][0]["title"],
        "Hit.movie.0133093.Gen2"
    );
    assert_eq!(search_hits.load(Ordering::SeqCst), 4);

    // Verify outbound Newznab parameters recorded on the mock server.
    let reqs = recorded_queries.lock().clone();
    assert_eq!(reqs[0].get("t").map(String::as_str), Some("movie"));
    assert_eq!(reqs[0].get("imdbid").map(String::as_str), Some("0133093"));
    assert_eq!(reqs[0].get("tmdbid").map(String::as_str), Some("603"));
    assert!(!reqs[0].contains_key("q"));
    assert_eq!(reqs[1].get("t").map(String::as_str), Some("tvsearch"));
    assert_eq!(reqs[1].get("tvdbid").map(String::as_str), Some("121361"));
    assert_eq!(reqs[1].get("season").map(String::as_str), Some("1"));
    assert_eq!(reqs[1].get("ep").map(String::as_str), Some("01"));

    srv_handle.abort();
}
