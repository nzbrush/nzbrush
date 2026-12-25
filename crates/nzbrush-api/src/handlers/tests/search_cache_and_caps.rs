use super::{sample_nzb, TestApiHarness};
use crate::ApiState;
use axum::http::{StatusCode, Uri};
use axum::routing::any;
use axum::Router;
use nzbrush_core::config::{Config, SECRET_MASK};
use nzbrush_engine::engine::NzbEngine;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;
use tempfile::TempDir;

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
    cfg.categories.push(nzbrush_core::config::CategoryConfig {
        name: "movie".into(),
        ..Default::default()
    });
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
        .post_form_json(
            "mode=addurl",
            &[
                ("download_token", &direct_tok),
                ("search_category", "MOVIE: HD"),
            ],
        )
        .await;
    assert_eq!(add_direct["status"], true, "add_direct={add_direct}");
    let direct_nzo = add_direct["nzo_ids"][0].as_str().unwrap().to_string();
    let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(8));
    let mut direct_queued = false;
    while !deadline.expired() {
        if let Ok(Some(job)) = engine.get_job(&direct_nzo) {
            if job.status == JobStatus::Queued {
                assert_eq!(job.category, "movie");
                direct_queued = true;
                break;
            }
        }
        deadline.retry().await;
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
    let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(8));
    let mut proxied_failed = false;
    while !deadline.expired() {
        let hist = engine.list_history(false, false, None, None).unwrap();
        if hist
            .iter()
            .any(|h| h.nzo_id == proxied_nzo && h.status == "Failed")
        {
            proxied_failed = true;
            break;
        }
        deadline.retry().await;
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

    use serde_json::Value;
    let cached = api
        .get_text("mode=search_indexers&output=ndjson&q=ubuntu&offset=0&limit=25")
        .await;
    assert_eq!(cached.lines().count(), 1);
    assert_eq!(
        serde_json::from_str::<Value>(&cached).unwrap()["search"]["cached"],
        true
    );
    let stream = api
        .get_text("mode=search_indexers&output=ndjson&q=ubuntu&offset=25&limit=25")
        .await;
    assert!(!stream.contains(CACHE_KEY_1));
    let frames: Vec<Value> = stream
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0]["sources"][0], "cache-idx");
    assert_eq!(frames[1]["state"], "success");
    assert_eq!(frames[1]["items"][0]["title"], "Ubuntu.Page2.Gen1");
    assert!(!frames[1].to_string().contains("download_"));
    let p2 = &frames[2];
    assert!(p2["search"]["items"][0]["download_token"].is_string());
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
    let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(8));
    let mut queued = false;
    while !deadline.expired() {
        if let Ok(Some(job)) = engine.get_job(&cached_nzo) {
            if job.status == JobStatus::Queued {
                queued = true;
                break;
            }
        }
        deadline.retry().await;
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

    // 5. mode=test_indexer returns parsed Newznab caps alongside one search probe and scrubs secrets.
    let caps_before = caps_hits.load(Ordering::SeqCst);
    let search_before = search_hits.load(Ordering::SeqCst);
    let test_resp = api
        .post_form_json("mode=test_indexer", &[("name", "cache-idx")])
        .await;
    assert_eq!(test_resp["status"], true, "test_resp={test_resp}");
    assert_eq!(test_resp["diagnostics"]["stage"], "feed");
    assert_eq!(test_resp["diagnostics"]["search_probe"], true);
    assert_eq!(test_resp["diagnostics"]["http_status"], 200);
    assert!(test_resp["diagnostics"]["decoded_bytes"].as_u64().unwrap() > 0);
    assert_eq!(
        caps_hits.load(Ordering::SeqCst),
        caps_before + 1,
        "test_indexer must make exactly 1 outbound t=caps request"
    );
    assert_eq!(
        search_hits.load(Ordering::SeqCst),
        search_before + 1,
        "test_indexer must make exactly one search probe"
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
            let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(8));
            while !deadline.expired() {
                if let Ok(Some(job)) = engine_ref.get_job(&nzo_id) {
                    if job.status == JobStatus::Queued {
                        return;
                    }
                }
                deadline.retry().await;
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

    assert_eq!(search_hits.swap(0, Ordering::SeqCst), 1);
    let probe = recorded_queries.lock().pop().unwrap();
    assert_eq!(probe["t"], "search");
    assert_eq!(probe["limit"], "1");
    assert_eq!(probe["o"], "xml");
    assert!(!probe.contains_key("q"));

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

    for key in ["rid", "traktid", "tvmazeid"] {
        let query = format!("mode=search_indexers&search_type=tvsearch&{key}=42");
        assert_eq!(api.get_status(&format!("{query}x")).await, 400);
        let response = api.get_json(&query).await;
        assert_eq!(response["search"]["cached"], false, "{response}");
        assert_eq!(recorded_queries.lock().last().unwrap()[key], "42");
        assert_eq!(api.get_json(&query).await["search"]["cached"], true);
    }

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

#[tokio::test]
async fn release_metadata_binds_origin_charges_quota_and_preserves_download_token() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let endpoint = base.clone();
    let hits = Arc::new(AtomicUsize::new(0));
    let requests = hits.clone();
    let server = tokio::spawn(async move {
        let app=Router::new().fallback(any(move |uri:Uri|{
            let origin=endpoint.clone();
            requests.fetch_add(1,Ordering::SeqCst);
            async move{
                let q=uri.query().unwrap();
                assert!(q.contains("apikey=MockSecret1234"));
                if q.contains("t=search"){
                    return format!(r#"<rss version="2.0"><channel><item><title>Demo</title><newznab:attr name="nfo" value="1"/><newznab:attr name="hasMediaInfo" value="true"/><newznab:attr name="resolution" value="1080p"/><newznab:attr name="language" value="MockSecret1234"/><guid>{origin}/details/9ca52909ba9b9e5e6758d815fef4ecda</guid><enclosure url="{origin}/api?t=get&amp;apikey=MockSecret1234" length="8192" type="application/x-nzb"/></item></channel></rss>"#);
                }
                assert!(q.contains("id=9ca52909ba9b9e5e6758d815fef4ecda"));
                if q.contains("t=info"){
                    assert!(q.contains("raw=1") && q.contains("o=file"));
                    return "  Demo <b>text</b>\nMockSecret1234 test-api-key".into()
                }
                if q.contains("t=details"){
                    return r#"<rss><channel><item><title>Release MockSecret1234</title><link>private-url</link><newznab:attr name="grabs" value="101"/></item></channel></rss>"#.into()
                }
                assert!(q.contains("t=mediainfo")&&q.contains("o=json"));
                r#"{"media":{"track":[{"@type":"Video","Format":"HEVC","Height":1080,"CompleteName":"private-path"}]}}"#.into()
            }
        }));
        let _ = axum::serve(listener, app).await;
    });
    let api = TestApiHarness::with_custom_state(|state| {
        state.engine.update_config(|cfg| {
            cfg.search_enabled = true;
            cfg.proxy.http_proxy = Some("http://127.0.0.1:1".into());
            cfg.proxy.no_proxy.clear();
        })
    })
    .await;
    let set = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "example"),
                ("url", &format!("{base}/api")),
                ("api_key", "MockSecret1234"),
                ("enabled", "1"),
                ("use_proxy", "0"),
                ("api_limit_enabled", "1"),
                ("api_limit_count", "4"),
            ],
        )
        .await;
    assert_eq!(set["status"], true, "{set}");
    let query = "mode=search_indexers&q=demo";
    let first = api.get_json(query).await;
    let cached = api.get_json(query).await;
    assert_eq!(cached["search"]["cached"], true, "{cached}");
    let token = |data: &serde_json::Value| {
        data["search"]["items"][0]["download_token"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let meta = &first["search"]["items"][0]["metadata"];
    assert_eq!(
        meta,
        &serde_json::json!({"fields":[["resolution","1080p"]],"nfo":true,"mediainfo":true})
    );
    assert_eq!(meta, &cached["search"]["items"][0]["metadata"]);
    let key = &first["search"]["items"][0]["metadata_key"];
    assert!(key.is_string());
    assert_eq!(key, &cached["search"]["items"][0]["metadata_key"]);
    let tok = token(&cached);
    let mode = "mode=release_metadata";
    let form = [
        ("kind", "details"),
        ("download_token", tok.as_str()),
        ("id", "attacker"),
    ];
    let details = api.post_form_json(mode, &form).await;
    assert_eq!(details["status"], true, "{details}");
    assert!(
        details.to_string().contains("101")
            && !details.to_string().contains("MockSecret1234")
            && !details.to_string().contains("private-url")
    );
    let nfo = api
        .post_form_json(mode, &[("kind", "nfo"), ("download_token", &tok)])
        .await;
    assert!(nfo["nfo"]
        .as_str()
        .unwrap()
        .starts_with("  Demo <b>text</b>\n"));
    assert!(!nfo.to_string().contains("MockSecret1234"));
    assert!(!nfo.to_string().contains("test-api-key"));
    let media = api
        .post_form_json(mode, &[("kind", "mediainfo"), ("download_token", &tok)])
        .await;
    assert!(
        media.to_string().contains("HEVC") && !media.to_string().contains("private-path"),
        "{media}"
    );
    assert_eq!(
        api.post_form_resp(mode, &form).await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        api.get_resp(mode).await.status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
    api.engine
        .update_config(|cfg| cfg.indexers[0].credential_version += 1);
    assert_eq!(
        api.post_form_resp(
            mode,
            &[("kind", "details"), ("download_token", &token(&first))]
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(hits.load(Ordering::SeqCst), 4);
    server.abort();
}
