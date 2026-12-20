use super::*;
use crate::origin_rate_limit::{OriginKey, OriginSchedulerConfig};
use nzbrush_core::config::ProxyConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_delayed_mock(delay: Duration, body: String) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let resp_body = body.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                if !delay.is_zero() {
                    nzbrush_test_support::Pacer::latency(delay).await;
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });
    (port, handle)
}

#[tokio::test]
async fn search_budget_returns_partial_fast_results_and_releases_slow_permits() {
    let fast_xml = r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><item><title>Fast.Indexer.Release</title><guid>fast-1</guid><enclosure url="http://127.0.0.1:9/fast.nzb" length="2048" type="application/x-nzb"/></item></channel></rss>"#.to_string();
    let slow_xml = r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><item><title>Slow.Indexer.Release</title><guid>slow-1</guid><enclosure url="http://127.0.0.1:9/slow.nzb" length="2048" type="application/x-nzb"/></item></channel></rss>"#.to_string();

    let (fast_port, fast_handle) = spawn_delayed_mock(Duration::from_millis(10), fast_xml).await;
    let (slow_port, slow_handle) = spawn_delayed_mock(Duration::from_secs(10), slow_xml).await;

    let scheduler = Arc::new(OriginHttpScheduler::new(OriginSchedulerConfig {
        min_start_interval: Duration::ZERO,
        ..Default::default()
    }));

    let slow_url = format!("http://127.0.0.1:{slow_port}/api");
    let origin_b = OriginKey::from_url_str(&slow_url).unwrap();

    let cfg = Config {
        search_enabled: true,
        proxy: ProxyConfig {
            no_proxy: vec!["127.0.0.1".into(), "localhost".into()],
            ..Default::default()
        },
        indexers: vec![
            IndexerConfig {
                id: "fast-id".into(),
                credential_version: 1,
                name: "fast_idx".into(),
                url: format!("http://127.0.0.1:{fast_port}/api"),
                api_key: "FastKey1".into(),
                enabled: true,
                ..Default::default()
            },
            IndexerConfig {
                id: "slow-id".into(),
                credential_version: 1,
                name: "slow_idx".into(),
                url: slow_url,
                api_key: "SlowKey1".into(),
                enabled: true,
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let started = nzbrush_test_support::Stopwatch::start();

    let mut steps = Vec::new();
    let resp = search_with_progress(
        &cfg,
        &IndexerSearchQuery::simple("sample", None),
        0,
        10,
        Some(&scheduler),
        None,
        Duration::from_millis(250),
        None,
        None,
        &mut |step| steps.push((step.state, step.items.len())),
    )
    .await;
    assert_eq!(steps, [("success", 1), ("timeout", 0)]);
    let elapsed = started.elapsed();

    fast_handle.abort();
    slow_handle.abort();

    assert!(
        elapsed < Duration::from_millis(600),
        "expected budgeted search to return < 600ms, took {elapsed:?}"
    );
    assert_eq!(resp.items.len(), 1, "items={:?}", resp.items);
    assert_eq!(resp.items[0].indexer, "fast_idx");
    assert_eq!(resp.items[0].title, "Fast.Indexer.Release");

    assert_eq!(resp.errors.len(), 1, "errors={:?}", resp.errors);
    assert_eq!(resp.errors[0].0, "slow_idx");
    assert!(
        resp.errors[0]
            .1
            .contains("Search timed out after 1s; partial results returned from faster indexers"),
        "unexpected timeout error: {}",
        resp.errors[0].1
    );

    // Aborted slow task MUST have dropped its OriginPermitGuard cleanly (ZERO leaked permits).
    assert_eq!(scheduler.active_permits_for(&origin_b), 0);
    assert_eq!(scheduler.waiter_count_for(&origin_b), 0);
    let permit_after = scheduler
        .acquire(&origin_b, None, Duration::from_secs(1), None, false)
        .await
        .expect("origin B must accept new permits immediately after aborted slow search");
    permit_after.finish_success();
    assert_eq!(scheduler.active_permits_for(&origin_b), 0);
}

async fn spawn_recording_mock(
    body: String,
) -> (
    u16,
    Arc<std::sync::Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let recorded: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let resp_body = body.clone();
            let rec = Arc::clone(&recorded_clone);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let first_line = req.lines().next().unwrap_or("").to_string();
                rec.lock().unwrap().push(first_line);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });
    (port, recorded, handle)
}

#[tokio::test]
async fn search_sends_extended_param_and_populates_thumbnail_url() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:newznab="http://www.newznab.com/DTD/2010/feeds/attributes/">
  <channel>
<item>
  <title>Extended.Cover.Release</title>
  <guid>ext-1</guid>
  <enclosure url="http://127.0.0.1:9/ext-1.nzb" length="4096" type="application/x-nzb"/>
  <newznab:attr name="coverurl" value="https://cdn.example/covers/ext-1.jpg"/>
</item>
  </channel>
</rss>"#
        .to_string();
    let (port, recorded, handle) = spawn_recording_mock(xml).await;

    let cfg = Config {
        search_enabled: true,
        proxy: ProxyConfig {
            no_proxy: vec!["127.0.0.1".into(), "localhost".into()],
            ..Default::default()
        },
        indexers: vec![IndexerConfig {
            id: "ext-id".into(),
            credential_version: 1,
            name: "ext_idx".into(),
            url: format!("http://127.0.0.1:{port}/api"),
            api_key: "ExtKey1".into(),
            enabled: true,
            ..Default::default()
        }],
        ..Default::default()
    };

    let resp = search_indexers(&cfg, "ubuntu", None, 0, 25).await;
    handle.abort();

    assert!(resp.errors.is_empty(), "errors={:?}", resp.errors);
    assert!(resp.quota_skipped.is_empty());
    assert_eq!(resp.items.len(), 1);
    assert_eq!(resp.items[0].title, "Extended.Cover.Release");
    assert_eq!(
        resp.items[0].thumbnail_url.as_deref(),
        Some("https://cdn.example/covers/ext-1.jpg")
    );

    let reqs = recorded.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert!(
        reqs[0].contains("extended=1"),
        "expected extended=1 in request line, got: {}",
        reqs[0]
    );
}

#[tokio::test]
async fn search_quota_hook_skips_over_limit_indexer_and_rolls_back_on_local_abort() {
    let xml_a = r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><item><title>IdxA.Item</title><guid>a-1</guid><enclosure url="http://127.0.0.1:9/a.nzb" length="1024" type="application/x-nzb"/></item></channel></rss>"#.to_string();
    let xml_b = r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><item><title>IdxB.Item</title><guid>b-1</guid><enclosure url="http://127.0.0.1:9/b.nzb" length="1024" type="application/x-nzb"/></item></channel></rss>"#.to_string();
    let xml_c = r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><item><title>IdxC.Item</title><guid>c-1</guid><enclosure url="http://127.0.0.1:9/c.nzb" length="1024" type="application/x-nzb"/></item></channel></rss>"#.to_string();

    let (port_a, rec_a, handle_a) = spawn_recording_mock(xml_a).await;
    let (port_b, rec_b, handle_b) = spawn_recording_mock(xml_b).await;
    let (port_c, rec_c, handle_c) = spawn_recording_mock(xml_c).await;

    let cfg = Config {
        search_enabled: true,
        proxy: ProxyConfig {
            no_proxy: vec!["127.0.0.1".into(), "localhost".into()],
            ..Default::default()
        },
        indexers: vec![
            IndexerConfig {
                id: "idx-a".into(),
                credential_version: 1,
                name: "idx_a".into(),
                url: format!("http://127.0.0.1:{port_a}/api"),
                api_key: "KeyA1".into(),
                enabled: true,
                ..Default::default()
            },
            IndexerConfig {
                id: "idx-b".into(),
                credential_version: 1,
                name: "idx_b".into(),
                url: format!("http://127.0.0.1:{port_b}/api"),
                api_key: "KeyB1".into(),
                enabled: true,
                ..Default::default()
            },
            IndexerConfig {
                id: "idx-c".into(),
                credential_version: 1,
                name: "idx_c".into(),
                url: format!("http://127.0.0.1:{port_c}/api"),
                api_key: "KeyC1".into(),
                enabled: true,
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let b_aborted = Arc::new(AtomicBool::new(false));
    let c_aborted = Arc::new(AtomicBool::new(false));
    let b_aborted_cb = Arc::clone(&b_aborted);
    let c_aborted_cb = Arc::clone(&c_aborted);

    let quota_factory: IndexerQuotaCheckFactory = Arc::new(move |idx: &IndexerConfig| {
        if idx.name == "idx_a" {
            IndexerSearchQuotaDecision::Skipped(IndexerQuotaSkipped {
                indexer: idx.name.clone(),
                used: 100,
                limit: 100,
                window_hours: 24,
                retry_after_secs: 600,
            })
        } else if idx.name == "idx_b" {
            let flag = Arc::clone(&b_aborted_cb);
            IndexerSearchQuotaDecision::Proceed {
                on_abort: Some(Box::new(move || {
                    flag.store(true, Ordering::SeqCst);
                })),
            }
        } else {
            let flag = Arc::clone(&c_aborted_cb);
            IndexerSearchQuotaDecision::Proceed {
                on_abort: Some(Box::new(move || {
                    flag.store(true, Ordering::SeqCst);
                })),
            }
        }
    });

    let pre_send_factory: IndexerPreSendCheckFactory = Arc::new(|idx: &IndexerConfig| {
        if idx.name == "idx_c" {
            Some(Arc::new(|| Err("Indexer changed before send".to_string())))
        } else {
            None
        }
    });

    let resp = search_indexers_scheduled_with_hooks(
        &cfg,
        "linux",
        None,
        0,
        10,
        None,
        None,
        DEFAULT_SEARCH_BUDGET,
        Some(pre_send_factory),
        Some(quota_factory),
    )
    .await;

    handle_a.abort();
    handle_b.abort();
    handle_c.abort();

    // Indexer A was skipped by quota with 0 outbound HTTP requests.
    assert_eq!(rec_a.lock().unwrap().len(), 0);
    assert_eq!(
        resp.quota_skipped,
        vec![IndexerQuotaSkipped {
            indexer: "idx_a".into(),
            used: 100,
            limit: 100,
            window_hours: 24,
            retry_after_secs: 600,
        }]
    );

    // Indexer B proceeded normally and did NOT trigger on_abort.
    assert_eq!(rec_b.lock().unwrap().len(), 1);
    assert!(!b_aborted.load(Ordering::SeqCst));
    assert_eq!(resp.items.len(), 1);
    assert_eq!(resp.items[0].indexer, "idx_b");
    assert_eq!(resp.items[0].title, "IdxB.Item");

    // Indexer C failed pre_send_check locally -> 0 outbound HTTP requests AND on_abort fired.
    assert_eq!(rec_c.lock().unwrap().len(), 0);
    assert!(c_aborted.load(Ordering::SeqCst));
    assert_eq!(resp.errors.len(), 1);
    assert_eq!(resp.errors[0].0, "idx_c");
    assert!(resp.errors[0].1.contains("Indexer changed before send"));
}

#[tokio::test]
async fn indexer_use_proxy_false_bypasses_unreachable_proxy_while_true_routes_through_it() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><item><title>Direct.Bypass.Release</title><guid>direct-1</guid><enclosure url="http://127.0.0.1:9/direct.nzb" length="1024" type="application/x-nzb"/></item></channel></rss>"#.to_string();
    let (mock_port, recorded, mock_handle) = spawn_recording_mock(xml).await;

    // Bind and immediately drop a local listener to obtain a guaranteed-closed proxy port.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_proxy_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);

    let cfg = Config {
        search_enabled: true,
        proxy: ProxyConfig {
            http_proxy: Some(format!("http://127.0.0.1:{dead_proxy_port}")),
            no_proxy: Vec::new(),
            ..Default::default()
        },
        indexers: vec![
            IndexerConfig {
                id: "direct-id".into(),
                credential_version: 1,
                name: "direct_idx".into(),
                url: format!("http://127.0.0.1:{mock_port}/api"),
                api_key: "DirectKey1".into(),
                enabled: true,
                use_proxy: false,
                ..Default::default()
            },
            IndexerConfig {
                id: "proxied-id".into(),
                credential_version: 1,
                name: "proxied_idx".into(),
                url: format!("http://127.0.0.1:{mock_port}/api"),
                api_key: "ProxiedKey1".into(),
                enabled: true,
                use_proxy: true,
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let resp = search_indexers(&cfg, "sample", None, 0, 10).await;

    // Direct indexer bypassed the unreachable proxy and succeeded.
    assert_eq!(resp.items.len(), 1, "items={:?}", resp.items);
    assert_eq!(resp.items[0].indexer, "direct_idx");
    assert_eq!(resp.items[0].title, "Direct.Bypass.Release");

    // Proxied indexer routed through the unreachable proxy and failed instead of bypassing.
    assert_eq!(resp.errors.len(), 1, "errors={:?}", resp.errors);
    assert_eq!(resp.errors[0].0, "proxied_idx");
    assert_eq!(
        recorded.lock().unwrap().len(),
        1,
        "only direct_idx should have reached the mock server directly"
    );

    // Also verify test_indexer honors use_proxy identically.
    let direct_test = test_indexer(&cfg, &cfg.indexers[0]).await;
    assert!(
        direct_test.is_ok(),
        "use_proxy=false test_indexer must bypass proxy: {direct_test:?}"
    );
    let proxied_test = test_indexer(&cfg, &cfg.indexers[1]).await;
    assert!(
        proxied_test.is_err(),
        "use_proxy=true test_indexer must fail against unreachable proxy"
    );

    mock_handle.abort();
}

#[test]
fn parse_newznab_caps_xml_extracts_limits_params_and_categories_with_cap() {
    let mut extra_cats = String::new();
    for i in 0..120 {
        extra_cats.push_str(&format!(r#"<subcat id="{}" name="Sub{i}"/>"#, 9000 + i));
    }
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<caps>
  <server version="0.1" title="TestIdx"/>
  <limits max="100" default="50"/>
  <searching>
<search available="yes" supportedParams="q"/>
<tv-search available="yes" supportedParams="q, season, ep, tvdbid"/>
<movie-search available="yes" supportedParams="q, imdbid, tmdbid"/>
<music-search available="no" supportedParams="artist,album"/>
  </searching>
  <categories>
<category id="2000" name="Movies">
  <subcat id="2040" name="HD"/>
  <subcat id="2045" name="UHD"/>
</category>
<category id="5000" name="TV">
  <subcat id="5040" name="HD"/>
  {extra_cats}
</category>
  </categories>
</caps>"#
    );

    let caps = parse_newznab_caps_xml(&xml)
        .expect("valid caps XML")
        .expect("caps detected");
    assert_eq!(caps.default_limit, Some(50));
    assert_eq!(caps.max_limit, Some(100));
    assert!(caps.search_available);
    assert!(caps.tv_search_available);
    assert!(caps.movie_search_available);
    assert!(!caps.music_search_available);
    assert_eq!(caps.search_supported_params, vec!["q"]);
    assert_eq!(
        caps.tv_supported_params,
        vec!["q", "season", "ep", "tvdbid"]
    );
    assert_eq!(caps.movie_supported_params, vec!["q", "imdbid", "tmdbid"]);
    assert!(caps.music_supported_params.is_empty());
    assert_eq!(
        caps.supported_params,
        vec!["q", "season", "ep", "tvdbid", "imdbid", "tmdbid"]
    );
    assert_eq!(caps.categories.len(), MAX_CAPS_CATEGORIES);
    assert_eq!(
        caps.categories[0],
        IndexerCategoryCap {
            id: "2000".into(),
            name: "Movies".into(),
            parent_id: None,
        }
    );
    assert_eq!(
        caps.categories[1],
        IndexerCategoryCap {
            id: "2040".into(),
            name: "Movies > HD".into(),
            parent_id: Some("2000".into()),
        }
    );
    assert_eq!(
        caps.categories[3],
        IndexerCategoryCap {
            id: "5000".into(),
            name: "TV".into(),
            parent_id: None,
        }
    );
    assert_eq!(
        caps.categories[4],
        IndexerCategoryCap {
            id: "5040".into(),
            name: "TV > HD".into(),
            parent_id: Some("5000".into()),
        }
    );

    // Non-caps RSS document returns Ok(None) for clean RSS fallback.
    let rss = r#"<?xml version="1.0"?><rss version="2.0"><channel></channel></rss>"#;
    assert!(parse_newznab_caps_xml(rss).unwrap().is_none());

    // Truncated <caps> XML returns Err.
    assert!(parse_newznab_caps_xml("<caps><limits max=\"100\"/>").is_err());
}

#[tokio::test]
async fn test_indexer_detailed_fetches_caps_in_single_request() {
    let caps_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<caps>
  <limits default="25" max="100"/>
  <searching>
<search available="yes" supportedParams="q"/>
<tv-search available="yes" supportedParams="q,season,ep"/>
<movie-search available="yes" supportedParams="q,imdbid"/>
  </searching>
  <categories>
<category id="2000" name="Movies">
  <subcat id="2040" name="HD"/>
</category>
  </categories>
</caps>"#;
    let (port, recorded, handle) = spawn_recording_mock(caps_xml.to_string()).await;
    let idx = IndexerConfig {
        id: "caps-idx".into(),
        credential_version: 1,
        name: "caps_idx".into(),
        url: format!("http://127.0.0.1:{port}/api"),
        api_key: "CapsKey123".into(),
        enabled: true,
        ..Default::default()
    };
    let cfg = Config {
        proxy: ProxyConfig {
            no_proxy: vec!["*".into()],
            ..Default::default()
        },
        indexers: vec![idx.clone()],
        ..Default::default()
    };

    let res = test_indexer_detailed_scheduled_with_check(&cfg, &idx, None, None, None)
        .await
        .expect("caps test should succeed");
    assert_eq!(res.items_found, 0);
    let caps = res.caps.expect("caps should be populated");
    assert_eq!(caps.default_limit, Some(25));
    assert_eq!(caps.max_limit, Some(100));
    assert_eq!(caps.supported_params, vec!["q", "season", "ep", "imdbid"]);
    assert_eq!(caps.categories.len(), 2);

    let reqs = recorded.lock().unwrap().clone();
    assert_eq!(
        reqs.len(),
        1,
        "expected exactly 1 outbound request: {reqs:?}"
    );
    assert!(reqs[0].contains("t=caps"), "expected t=caps: {reqs:?}");
    assert!(
        reqs[0].contains("apikey=CapsKey123"),
        "expected apikey: {reqs:?}"
    );

    handle.abort();
}

#[test]
fn parse_newznab_caps_xml_records_all_searching_modes_and_per_mode_params() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<caps>
  <limits default="50" max="200"/>
  <searching>
<search available="yes" supportedParams="q"/>
<tv-search available="yes" supportedParams="q,tvdbid,season,ep,imdbid"/>
<movie-search available="no" supportedParams="q,imdbid,tmdbid"/>
<music-search available="yes" supportedParams="q,artist,album"/>
<audio-search available="yes" supportedParams="q,track"/>
<book-search available="yes" supportedParams="q,author,title"/>
  </searching>
  <categories>
<category id="2000" name="Movies">
  <subcat id="2040" name="HD"/>
</category>
<category id="5000" name="TV">
  <subcat id="5040" name="TV > HD"/>
</category>
  </categories>
</caps>"#;
    let caps = parse_newznab_caps_xml(xml)
        .expect("valid caps")
        .expect("caps present");
    assert!(caps.search_available);
    assert!(caps.tv_search_available);
    assert!(!caps.movie_search_available);
    assert!(caps.music_search_available);
    assert!(caps.audio_search_available);
    assert!(caps.book_search_available);
    assert_eq!(caps.search_supported_params, vec!["q"]);
    assert_eq!(
        caps.tv_supported_params,
        vec!["q", "tvdbid", "season", "ep", "imdbid"]
    );
    assert!(caps.movie_supported_params.is_empty());
    assert_eq!(caps.music_supported_params, vec!["q", "artist", "album"]);
    assert_eq!(caps.audio_supported_params, vec!["q", "track"]);
    assert_eq!(caps.book_supported_params, vec!["q", "author", "title"]);
    assert_eq!(caps.categories[0].parent_id, None);
    assert_eq!(caps.categories[1].parent_id.as_deref(), Some("2000"));
    assert_eq!(caps.categories[1].name, "Movies > HD");
    assert_eq!(caps.categories[3].parent_id.as_deref(), Some("5000"));
    assert_eq!(caps.categories[3].name, "TV > HD");
}

#[test]
fn structured_search_query_validates_and_normalizes_fields() {
    let movie = IndexerSearchQuery::from_raw_params(
        Some("movie"),
        Some("  "),
        Some(" 2000 , 2040 "),
        Some("1"),
        Some("2"),
        Some(" TT0944947 "),
        Some("12345"),
        Some(" 603 "),
    )
    .expect("valid movie query");
    assert_eq!(movie.search_type, NewznabSearchType::Movie);
    assert_eq!(movie.query, "");
    assert_eq!(movie.category.as_deref(), Some("2000,2040"));
    assert_eq!(movie.imdbid.as_deref(), Some("0944947"));
    assert_eq!(movie.tmdbid.as_deref(), Some("603"));
    // Movie mode clears TV-only fields after validating them.
    assert_eq!(movie.season, None);
    assert_eq!(movie.ep, None);
    assert_eq!(movie.tvdbid, None);
    assert!(movie.validate_executable().is_ok());

    let tv = IndexerSearchQuery::from_raw_params(
        Some("tvsearch"),
        Some(""),
        None,
        Some("2025"),
        Some("E01-E02"),
        None,
        Some("121361"),
        None,
    )
    .expect("valid tv query");
    assert_eq!(tv.search_type, NewznabSearchType::TvSearch);
    assert_eq!(tv.season.as_deref(), Some("2025"));
    assert_eq!(tv.ep.as_deref(), Some("E01-E02"));
    assert_eq!(tv.tvdbid.as_deref(), Some("121361"));
    assert!(tv.validate_executable().is_ok());

    // Reject invalid IDs and control chars
    assert!(IndexerSearchQuery::from_raw_params(
        Some("movie"),
        Some("x"),
        None,
        None,
        None,
        Some("tt"),
        None,
        None
    )
    .is_err());
    assert!(IndexerSearchQuery::from_raw_params(
        Some("movie"),
        Some("x"),
        None,
        None,
        None,
        Some("tt123abc"),
        None,
        None
    )
    .is_err());
    // Non-ASCII multi-byte UTF-8 inputs (full-width digits, CJK, emoji) must return Err, never panic.
    for bad_imdb in [
        "１２３４５６７",
        "编号0133093",
        "映画0133093",
        "🎬0133093",
        "t１234567",
        "ｔｔ0133093",
    ] {
        assert!(
            IndexerSearchQuery::from_raw_params(
                Some("movie"),
                Some(""),
                None,
                None,
                None,
                Some(bad_imdb),
                None,
                None,
            )
            .is_err(),
            "expected Err for non-ASCII imdbid {bad_imdb:?}"
        );
    }
    // Mixed-case ASCII 'Tt' / 'tT' prefix is accepted and normalized cleanly.
    for good_imdb in ["tt0133093", "TT0133093", "Tt0133093", "tT0133093"] {
        let q = IndexerSearchQuery::from_raw_params(
            Some("movie"),
            Some(""),
            None,
            None,
            None,
            Some(good_imdb),
            None,
            None,
        )
        .expect("mixed-case tt prefix should parse");
        assert_eq!(q.imdbid.as_deref(), Some("0133093"));
    }
    assert!(IndexerSearchQuery::from_raw_params(
        Some("tvsearch"),
        Some("x"),
        None,
        None,
        None,
        None,
        Some("abc"),
        None
    )
    .is_err());
    assert!(IndexerSearchQuery::from_raw_params(
        Some("movie"),
        Some("x"),
        None,
        None,
        None,
        None,
        None,
        Some("12345678901234567")
    )
    .is_err());
    assert!(IndexerSearchQuery::from_raw_params(
        Some("tvsearch"),
        Some("x"),
        None,
        Some("1\r\n"),
        None,
        None,
        None,
        None
    )
    .is_err());
    assert!(IndexerSearchQuery::from_raw_params(
        Some("bogus"),
        Some("x"),
        None,
        None,
        None,
        None,
        None,
        None
    )
    .is_err());

    // Empty query without structured ID fails validate_executable
    let empty_search = IndexerSearchQuery::from_raw_params(
        Some("search"),
        Some("  "),
        None,
        None,
        None,
        Some("tt0944947"),
        None,
        None,
    )
    .unwrap();
    assert!(empty_search.validate_executable().is_err());
}

#[tokio::test]
async fn structured_tvsearch_and_movie_send_expected_newznab_urls() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><item><title>Structured.Hit</title><guid>s-1</guid><enclosure url="http://127.0.0.1:9/s.nzb" length="1024" type="application/x-nzb"/></item></channel></rss>"#.to_string();
    let (port, recorded, handle) = spawn_recording_mock(xml).await;

    let cfg = Config {
        search_enabled: true,
        proxy: ProxyConfig {
            no_proxy: vec!["127.0.0.1".into(), "localhost".into()],
            ..Default::default()
        },
        indexers: vec![IndexerConfig {
            id: "struct-id".into(),
            credential_version: 1,
            name: "struct_idx".into(),
            url: format!("http://127.0.0.1:{port}/api"),
            api_key: "StructKey1".into(),
            enabled: true,
            ..Default::default()
        }],
        ..Default::default()
    };

    let tv_q = IndexerSearchQuery::from_raw_params(
        Some("tvsearch"),
        Some("Game of Thrones"),
        Some("5040"),
        Some("1"),
        Some("02"),
        Some("tt0944947"),
        Some("121361"),
        Some("1399"),
    )
    .unwrap();
    let r_tv = search_indexers_query(&cfg, &tv_q, 0, 25).await;
    assert!(r_tv.errors.is_empty());
    assert_eq!(r_tv.items.len(), 1);

    let movie_q = IndexerSearchQuery::from_raw_params(
        Some("movie"),
        Some(""),
        Some("2040"),
        None,
        None,
        Some("TT0133093"),
        None,
        Some("603"),
    )
    .unwrap();
    let r_movie = search_indexers_query(&cfg, &movie_q, 0, 10).await;
    assert!(r_movie.errors.is_empty());
    assert_eq!(r_movie.items.len(), 1);

    handle.abort();

    let reqs = recorded.lock().unwrap().clone();
    assert_eq!(reqs.len(), 2, "reqs={reqs:?}");
    assert!(reqs[0].contains("t=tvsearch"), "req0={}", reqs[0]);
    assert!(reqs[0].contains("q=Game+of+Thrones"), "req0={}", reqs[0]);
    assert!(reqs[0].contains("cat=5040"), "req0={}", reqs[0]);
    assert!(reqs[0].contains("season=1"), "req0={}", reqs[0]);
    assert!(reqs[0].contains("ep=02"), "req0={}", reqs[0]);
    assert!(reqs[0].contains("tvdbid=121361"), "req0={}", reqs[0]);
    assert!(reqs[0].contains("imdbid=0944947"), "req0={}", reqs[0]);
    assert!(reqs[0].contains("tmdbid=1399"), "req0={}", reqs[0]);

    assert!(reqs[1].contains("t=movie"), "req1={}", reqs[1]);
    assert!(
        !reqs[1].contains("&q=") && !reqs[1].contains("?q="),
        "empty q must be omitted: {}",
        reqs[1]
    );
    assert!(reqs[1].contains("cat=2040"), "req1={}", reqs[1]);
    assert!(reqs[1].contains("imdbid=0133093"), "req1={}", reqs[1]);
    assert!(reqs[1].contains("tmdbid=603"), "req1={}", reqs[1]);
}

#[tokio::test]
async fn search_metadata_aggregates_paged_totals_and_filters_detail_links() {
    let first = r#"<rss><channel><newznab:response offset="10" total="123"/>
        <item><title>A</title><comments>https://example.test/details/1#comments</comments>
        <link>https://example.test/get/1?apikey=secret</link>
        <newznab:attr name="password" value="1"/></item>
        <item><title>B</title><comments>https://example.test/details/2?sign=secret</comments>
        <link>https://example.test/get/2</link></item>
        </channel></rss>"#;
    let second = r#"<rss><channel>
        <item><title>B</title><link>https://example.test/get/2</link></item>
        <item><title>C</title><guid>https://example.test/details/3</guid>
        <link>https://example.test/get/3</link><newznab:attr name="password" value="0"/></item>
        </channel></rss>"#;
    let mut cfg = Config {
        search_enabled: true,
        proxy: ProxyConfig {
            no_proxy: vec!["127.0.0.1".into()],
            ..Default::default()
        },
        ..Default::default()
    };
    let mut handles = vec![];
    for (i, body) in [first, second].into_iter().enumerate() {
        let (port, handle) = spawn_delayed_mock(Duration::ZERO, body.to_string()).await;
        handles.push(handle);
        cfg.indexers.push(IndexerConfig {
            id: format!("idx-{i}"),
            name: format!("idx-{i}"),
            url: format!("http://127.0.0.1:{port}/api"),
            enabled: true,
            ..Default::default()
        });
    }
    let response = search_indexers(&cfg, "sample", None, 10, 2).await;
    for handle in handles {
        handle.abort();
    }
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(response.items.len(), 3);
    assert_eq!(response.total_available, 124);
    assert_eq!(
        response.items[0].details_url,
        "https://example.test/details/1"
    );
    assert!(response.items[0].password);
    assert!(response.items[1].details_url.is_empty());
    assert!(!response.items[1].password);
    assert_eq!(
        response.items[2].details_url,
        "https://example.test/details/3"
    );
    assert!(!response.items[2].password);
    assert!(!format!("{response:?}").contains("secret"));
}

fn test_ca(expired: bool) -> (rcgen::Certificate, rcgen::KeyPair) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "Test CA");
    if expired {
        ca.not_after = rcgen::date_time_ymd(2000, 1, 1);
    }
    let key = KeyPair::generate().unwrap();
    (ca.self_signed(&key).unwrap(), key)
}

#[test]
fn ca_ignore_expired_anchors_without_preventing_config_load() {
    use nzbrush_core::config::{https_ca_roots, validate_https_ca_pem};
    let (ca, key) = test_ca(false);
    let (expired, _) = test_ca(true);
    let mut pem = ca.pem();
    assert!(validate_https_ca_pem(&pem).is_ok());
    for invalid in [
        key.serialize_pem(),
        "notes".into(),
        rcgen::generate_simple_self_signed(vec!["example.test".into()])
            .unwrap()
            .cert
            .pem(),
    ] {
        assert!(validate_https_ca_pem(&format!("{pem}{invalid}")).is_err());
    }
    pem.push_str(&expired.pem());
    assert!(validate_https_ca_pem(&pem).is_err());
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(dir.path());
    cfg.proxy.https_ca_pem = pem;
    assert!(!format!("{:?}", cfg.proxy).contains("BEGIN CERTIFICATE"));
    let path = dir.path().join("test.toml");
    cfg.save_toml(&path).unwrap();
    let loaded = Config::load_toml(&path).unwrap();
    assert_eq!(
        https_ca_roots(&loaded.proxy.https_ca_pem).unwrap(),
        [ca.der().to_vec()]
    );
}

#[tokio::test]
async fn ca_local_tls_indexer_and_nzb_keep_trust_on_direct_routes() {
    use crate::http_client::{ensure_rustls_crypto_provider, fetch_nzb_url};
    use rustls::pki_types::PrivatePkcs8KeyDer;
    ensure_rustls_crypto_provider();
    let (ca, key) = test_ca(false);
    let mut cfg = Config::default();
    cfg.proxy.https_proxy = Some("http://127.0.0.1:1".into());
    for host in ["127.0.0.1", "other.example"] {
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec![host.into()])
            .unwrap()
            .signed_by(&leaf_key, &ca, &key)
            .unwrap();
        let tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}/api", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    continue;
                };
                let mut buf = [0; 2048];
                let Ok(n) = stream.read(&mut buf).await else {
                    continue;
                };
                let body = if String::from_utf8_lossy(&buf[..n]).contains("t=caps") {
                    "<caps><server title=\"Local\"/></caps>"
                } else {
                    "<nzb></nzb>"
                };
                let response=format!("HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body);
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        let indexer = IndexerConfig {
            url: url.clone(),
            use_proxy: false,
            ..Default::default()
        };
        cfg.proxy.https_ca_pem.clear();
        assert!(test_indexer(&cfg, &indexer).await.is_err());
        cfg.proxy.https_ca_pem = ca.pem();
        if host == "127.0.0.1" {
            test_indexer(&cfg, &indexer).await.unwrap();
            let nzb = fetch_nzb_url(&url, &cfg.proxy.direct_http(), 1, 0)
                .await
                .unwrap();
            assert_eq!(nzb.bytes, b"<nzb></nzb>");
        } else {
            assert!(test_indexer(&cfg, &indexer).await.is_err());
        }
        server.abort();
    }
}
