use super::*;
use crate::engine::{AddJobOptions, NzbEngine};
use crate::http_client::{fetch_nzb_url_scheduled, send_http_get_scheduled};
use crate::http_redirect::RedirectRequestConfig;
use crate::indexer::{search_indexers_scheduled, test_indexer_scheduled};
use crate::rss::fetch_rss_feed_detailed_scheduled;
use nzbrush_core::config::{
    Config, IndexerConfig, ProxyConfig, RssFeedConfig, RssFilterAction, RssFilterRule,
    DEFAULT_RSS_RATE_MINS, MIN_RECOMMENDED_RSS_RATE_MINS,
};
use nzbrush_core::indexer_policy::{IndexerFormInput, IndexerKeyIntent};
use std::sync::atomic::AtomicUsize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn local_no_proxy() -> ProxyConfig {
    ProxyConfig {
        no_proxy: vec!["*".into()],
        ..Default::default()
    }
}

fn sample_rss_xml(title: &str, download_url: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>Mock Feed</title>
    <item>
      <title>{title}</title>
      <guid>{title}-guid</guid>
      <enclosure url="{download_url}" length="1024" type="application/x-nzb" />
    </item>
  </channel>
</rss>"#
    )
}

fn sample_nzb_xml() -> &'static str {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="test@example.invalid" date="1700000000" subject="sample.bin (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="128" number="1">seg1@example.invalid</segment></segments>
  </file>
</nzb>"#
}

struct MockOriginServer {
    port: u16,
    hits: Arc<AtomicUsize>,
    handle: tokio::task::JoinHandle<()>,
}

impl MockOriginServer {
    async fn spawn<F, Fut>(handler: F) -> Self
    where
        F: Fn(String, usize) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Vec<u8>> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let handler = Arc::new(handler);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let hits_c = Arc::clone(&hits_bg);
                let handler_c = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let hit_idx = hits_c.fetch_add(1, Ordering::SeqCst);
                    let resp = handler_c(req, hit_idx).await;
                    let _ = sock.write_all(&resp).await;
                    let _ = sock.flush().await;
                });
            }
        });
        Self { port, hits, handle }
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{}", self.port, path)
    }

    fn origin(&self) -> OriginKey {
        OriginKey::from_url_str(&self.base_url()).unwrap()
    }

    fn hit_count(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for MockOriginServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn http_response(status: &str, extra_headers: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{extra_headers}\r\n{body}",
        body.len()
    )
    .into_bytes()
}

async fn wait_for_pending_sleeps(clock: &ManualRateLimitClock, expected: usize) {
    let wait = nzbrush_test_support::Poll::within(std::time::Duration::from_millis(400));
    while !wait.expired() {
        if clock.pending_sleep_count() >= expected {
            return;
        }
        tokio::task::yield_now().await;
        wait.retry().await;
    }
    panic!(
        "timed out waiting for {expected} pending sleeps; got {}",
        clock.pending_sleep_count()
    );
}

#[test]
fn origin_key_normalizes_scheme_host_port_and_ignores_path_or_key() {
    let a = OriginKey::from_url_str("HTTPS://Example.COM./api?t=search&apikey=fakeA").unwrap();
    let b = OriginKey::from_url_str("https://example.com:443/rss?apikey=fakeB").unwrap();
    assert_eq!(a, b);
    assert_eq!(a.scheme, "https");
    assert_eq!(a.host, "example.com");
    assert_eq!(a.port, 443);

    let http_default = OriginKey::from_url_str("http://LOCALHOST/a").unwrap();
    let http_explicit = OriginKey::from_url_str("HTTP://localhost.:80/b?k=1").unwrap();
    assert_eq!(http_default, http_explicit);

    let diff_port = OriginKey::from_url_str("http://localhost:8080/a").unwrap();
    assert_ne!(http_default, diff_port);

    let v6 = OriginKey::from_url_str("http://[::1]:9090/api").unwrap();
    assert_eq!(v6.to_string(), "http://[::1]:9090");

    assert!(OriginKey::from_url_str("ftp://example.com/file").is_none());
    assert!(OriginKey::from_url_str("http://example.com:0/api").is_none());
}

#[test]
fn parse_retry_after_handles_delta_seconds_and_http_dates() {
    assert_eq!(
        parse_retry_after("120", 1_700_000_000),
        Some(Duration::from_secs(120))
    );
    assert_eq!(
        parse_retry_after("  0  ", 1_700_000_000),
        Some(Duration::ZERO)
    );
    assert_eq!(parse_retry_after("-5", 1_700_000_000), None);
    assert_eq!(parse_retry_after("", 1_700_000_000), None);
    assert_eq!(parse_retry_after("not-a-date", 1_700_000_000), None);

    // RFC 7231 IMF-fixdate: Wed, 21 Oct 2015 07:28:00 GMT == 1445412480
    let target_ts = 1_445_412_480i64;
    assert_eq!(
        parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT", target_ts - 45),
        Some(Duration::from_secs(45))
    );
    assert_eq!(
        parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT", target_ts + 10),
        Some(Duration::ZERO)
    );

    // RFC 850 and asctime legacy formats
    let rfc850 = parse_retry_after("Sunday, 06-Nov-94 08:49:37 GMT", 784_111_700);
    assert_eq!(rfc850, Some(Duration::from_secs(77)));
    let asctime = parse_retry_after("Sun Nov  6 08:49:37 1994", 784_111_700);
    assert_eq!(asctime, Some(Duration::from_secs(77)));
}

#[test]
fn newznab_xml_error_classification_and_rss_defaults() {
    assert_eq!(DEFAULT_RSS_RATE_MINS, 30);
    assert_eq!(MIN_RECOMMENDED_RSS_RATE_MINS, 15);
    assert_eq!(Config::default().rss_rate_mins, 30);

    let auth_xml =
        r#"<?xml version="1.0"?><error code="100" description="Incorrect user credentials"/>"#;
    let auth_err = detect_newznab_xml_error(auth_xml).unwrap();
    assert_eq!(auth_err.kind, NewznabErrorKind::Auth);
    assert_eq!(auth_err.code, Some(100));

    let quota_xml =
        r#"<?xml version="1.0"?><error code="500" description="Request limit reached"/>"#;
    let quota_err = detect_newznab_xml_error_bytes(quota_xml.as_bytes()).unwrap();
    assert_eq!(quota_err.kind, NewznabErrorKind::RateLimit);
    assert_eq!(quota_err.code, Some(500));

    let dl_limit_xml = r#"<error code="501" description="Download limit reached"/>"#;
    assert_eq!(
        detect_newznab_xml_error(dl_limit_xml).unwrap().kind,
        NewznabErrorKind::RateLimit
    );

    assert_eq!(
        classify_newznab_error(None, "Daily quota exceeded"),
        NewznabErrorKind::RateLimit
    );
    assert_eq!(
        classify_newznab_error(None, "Account suspended by admin"),
        NewznabErrorKind::Auth
    );
    assert_eq!(
        classify_newznab_error(Some(300), "No such item"),
        NewznabErrorKind::Other
    );
    assert!(detect_newznab_xml_error_bytes(sample_nzb_xml().as_bytes()).is_none());
    assert!(detect_newznab_xml_error_bytes(&[0x1f, 0x8b, 0x08, 0x00]).is_none());
}

#[tokio::test]
async fn same_origin_enforces_concurrency_one_and_two_second_spacing_while_distinct_origins_run_in_parallel(
) {
    let clock = Arc::new(ManualRateLimitClock::new(1_700_000_000));
    let scheduler = Arc::new(OriginHttpScheduler::with_clock(
        OriginSchedulerConfig::default(),
        clock.clone(),
    ));

    let active_a = Arc::new(AtomicUsize::new(0));
    let peak_a = Arc::new(AtomicUsize::new(0));
    let start_times_a = Arc::new(Mutex::new(Vec::<Instant>::new()));
    let first_req_entered = Arc::new(Notify::new());
    let release_first_req = Arc::new(Notify::new());

    let active_a_c = Arc::clone(&active_a);
    let peak_a_c = Arc::clone(&peak_a);
    let starts_a_c = Arc::clone(&start_times_a);
    let clock_a = Arc::clone(&clock);
    let entered_c = Arc::clone(&first_req_entered);
    let release_c = Arc::clone(&release_first_req);

    let srv_a = MockOriginServer::spawn(move |req, hit| {
        let active_a = Arc::clone(&active_a_c);
        let peak_a = Arc::clone(&peak_a_c);
        let starts_a = Arc::clone(&starts_a_c);
        let clock = Arc::clone(&clock_a);
        let entered = Arc::clone(&entered_c);
        let release = Arc::clone(&release_c);
        async move {
            let cur = active_a.fetch_add(1, Ordering::SeqCst) + 1;
            peak_a.fetch_max(cur, Ordering::SeqCst);
            starts_a.lock().push(clock.now());
            if hit == 0 {
                entered.notify_one();
                release.notified().await;
            }
            let resp = if req.contains("/nzb") {
                http_response(
                    "200 OK",
                    "Content-Type: application/x-nzb\r\n",
                    sample_nzb_xml(),
                )
            } else {
                http_response(
                    "200 OK",
                    "Content-Type: application/xml\r\n",
                    &sample_rss_xml("OriginA.Item", "http://127.0.0.1:9/a.nzb"),
                )
            };
            active_a.fetch_sub(1, Ordering::SeqCst);
            resp
        }
    })
    .await;

    let srv_b = MockOriginServer::spawn(|_, _| async {
        http_response(
            "200 OK",
            "Content-Type: application/xml\r\n",
            &sample_rss_xml("OriginB.Item", "http://127.0.0.1:9/b.nzb"),
        )
    })
    .await;

    let cfg = Config {
        proxy: local_no_proxy(),
        indexers: vec![
            IndexerConfig {
                name: "idx_a_1".into(),
                url: srv_a.url("/api/v1"),
                api_key: "fake-key-1".into(),
                enabled: true,
                ..Default::default()
            },
            IndexerConfig {
                name: "idx_a_2".into(),
                url: srv_a.url("/api/v2"),
                api_key: "fake-key-2".into(),
                enabled: true,
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    // Trigger concurrent operations on Origin A: search (2 different indexers/keys/paths),
    // RSS fetch, test_indexer, and NZB fetch.
    let sched_search = Arc::clone(&scheduler);
    let cfg_search = cfg.clone();
    let search_task = tokio::spawn(async move {
        search_indexers_scheduled(&cfg_search, "q", None, 0, 10, Some(&sched_search), None).await
    });

    let sched_rss = Arc::clone(&scheduler);
    let cfg_rss = cfg.clone();
    let feed_a = RssFeedConfig {
        name: "feed_a".into(),
        uri: srv_a.url("/rss/feed?apikey=fake-rss-key"),
        uris: Vec::new(),
        enabled: true,
        category: None,
        pp: None,
        script: None,
        priority: None,
        filters: vec![],
        dupe_by_media: false,
        dupe_score: 0,
        poll_minutes: 0,
        download_initial: false,
        category_source: Default::default(),
        is_cart: false,
        cert_verification: true,
        feed_script: None,
        allow_duplicates: false,
    };
    let rss_task = tokio::spawn(async move {
        fetch_rss_feed_detailed_scheduled(&cfg_rss, &feed_a, Some(&sched_rss), None, true, true)
            .await
    });

    let sched_test = Arc::clone(&scheduler);
    let cfg_test = cfg.clone();
    let idx_test = cfg.indexers[0].clone();
    let test_task = tokio::spawn(async move {
        test_indexer_scheduled(&cfg_test, &idx_test, Some(&sched_test), None).await
    });

    let sched_nzb = Arc::clone(&scheduler);
    let nzb_url_a = srv_a.url("/nzb/get?id=1");
    let nzb_task = tokio::spawn(async move {
        fetch_nzb_url_scheduled(&nzb_url_a, &local_no_proxy(), 1, 10, Some(&sched_nzb), None).await
    });

    // Wait until the first request enters Origin A and holds the permit.
    first_req_entered.notified().await;
    assert_eq!(scheduler.active_permits_for(&srv_a.origin()), 1);

    // While Origin A is blocked in-flight, Origin B MUST run in parallel immediately!
    let idx_b = IndexerConfig {
        name: "idx_b".into(),
        url: srv_b.url("/api"),
        api_key: "fake-key-b".into(),
        enabled: true,
        ..Default::default()
    };
    let b_res = test_indexer_scheduled(&cfg, &idx_b, Some(&scheduler), None)
        .await
        .expect("Origin B must complete immediately while Origin A is busy");
    assert_eq!(b_res.0, 1);
    assert_eq!(srv_b.hit_count(), 1);

    // Release first Origin A request; remaining 4 Origin A requests must serialize with >=1s spacing.
    release_first_req.notify_one();

    for completed_hits in 1..=4 {
        let wait = nzbrush_test_support::Poll::within(std::time::Duration::from_millis(1000));
        while !wait.expired() {
            if srv_a.hit_count() == completed_hits
                && scheduler.active_permits_for(&srv_a.origin()) == 0
                && clock.pending_sleep_count() >= 1
            {
                break;
            }
            wait.retry().await;
        }
        assert_eq!(
            srv_a.hit_count(),
            completed_hits,
            "next Origin A request must wait for 1s start interval before advancing clock"
        );
        clock.advance(Duration::from_secs(1));
    }

    let search_res = tokio::time::timeout(Duration::from_secs(10), search_task)
        .await
        .expect("search_task timed out")
        .unwrap();
    assert!(
        search_res.errors.is_empty(),
        "search errors: {:?}",
        search_res.errors
    );
    let (rss_entries, rss_errs) = tokio::time::timeout(Duration::from_secs(10), rss_task)
        .await
        .expect("rss_task timed out")
        .unwrap();
    assert!(rss_errs.is_empty(), "rss errors: {rss_errs:?}");
    assert_eq!(rss_entries.len(), 1);
    assert!(tokio::time::timeout(Duration::from_secs(10), test_task)
        .await
        .expect("test_task timed out")
        .unwrap()
        .is_ok());
    assert!(tokio::time::timeout(Duration::from_secs(10), nzb_task)
        .await
        .expect("nzb_task timed out")
        .unwrap()
        .is_ok());

    assert_eq!(srv_a.hit_count(), 5);
    assert_eq!(
        peak_a.load(Ordering::SeqCst),
        1,
        "same-origin peak concurrency must be 1"
    );
    let starts = start_times_a.lock().clone();
    assert_eq!(starts.len(), 5);
    for pair in starts.windows(2) {
        assert!(
            pair[1].saturating_duration_since(pair[0]) >= Duration::from_secs(1),
            "start interval must be >= 1s, got {:?}",
            pair[1].saturating_duration_since(pair[0])
        );
    }
    assert_eq!(scheduler.active_permits_for(&srv_a.origin()), 0);
    assert_eq!(scheduler.waiter_count_for(&srv_a.origin()), 0);
}

#[tokio::test]
async fn retry_after_429_and_exp_backoff_share_cooldown_without_stalling_other_origin() {
    let base_unix = 1_700_000_000i64;
    let clock = Arc::new(ManualRateLimitClock::new(base_unix));
    let scheduler = Arc::new(OriginHttpScheduler::with_clock(
        OriginSchedulerConfig::default(),
        clock.clone(),
    ));

    let mode_a = Arc::new(Mutex::new("429_delta"));
    let mode_a_c = Arc::clone(&mode_a);
    let srv_a = MockOriginServer::spawn(move |_, _| {
        let m = *mode_a_c.lock();
        async move {
            match m {
                "429_delta" => http_response("429 Too Many Requests", "Retry-After: 45\r\n", ""),
                // 2023-11-14T22:15:20Z == 1_700_000_120 (120s after base_unix; 75s after +45s)
                "429_date" => http_response(
                    "429 Too Many Requests",
                    "Retry-After: Tue, 14 Nov 2023 22:15:20 GMT\r\n",
                    "",
                ),
                "429_missing" => http_response("429 Too Many Requests", "", ""),
                _ => http_response(
                    "200 OK",
                    "Content-Type: application/xml\r\n",
                    &sample_rss_xml("Recovered.A", "http://127.0.0.1:9/a.nzb"),
                ),
            }
        }
    })
    .await;

    let srv_b = MockOriginServer::spawn(|_, _| async {
        http_response(
            "200 OK",
            "Content-Type: application/xml\r\n",
            &sample_rss_xml("Healthy.B", "http://127.0.0.1:9/b.nzb"),
        )
    })
    .await;

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(dir.path());
    cfg.proxy = local_no_proxy();
    cfg.indexers = vec![
        IndexerConfig {
            name: "origin_a".into(),
            url: srv_a.url("/api"),
            api_key: "fake-a".into(),
            enabled: true,
            ..Default::default()
        },
        IndexerConfig {
            name: "origin_b".into(),
            url: srv_b.url("/api"),
            api_key: "fake-b".into(),
            enabled: true,
            ..Default::default()
        },
    ];
    let engine = NzbEngine::new_with_http_scheduler(cfg.clone(), Arc::clone(&scheduler)).unwrap();

    // 1. First search triggers 429 Retry-After: 45 on Origin A; Origin B still succeeds!
    let r1 = engine.search_indexers("sample", None, 0, 10).await;
    assert_eq!(r1.items.len(), 1);
    assert_eq!(r1.items[0].title, "Healthy.B");
    assert_eq!(r1.errors.len(), 1);
    assert!(
        r1.errors[0].1.contains("45s"),
        "expected 45s error: {:?}",
        r1.errors
    );
    assert_eq!(srv_a.hit_count(), 1);

    // 2. While cooled down: search, test, RSS, and NZB fetch ALL share the cooldown
    // and make ZERO outbound requests to Origin A; Origin B completes immediately!
    clock.advance(Duration::from_secs(5)); // 40s remaining on A; clears B's 1s spacing
    let r2 = engine.search_indexers("sample", None, 0, 10).await;
    assert_eq!(r2.items.len(), 1);
    assert_eq!(r2.items[0].title, "Healthy.B");
    assert_eq!(r2.errors.len(), 1);
    assert!(
        r2.errors[0].1.contains("40s"),
        "expected 40s remaining: {:?}",
        r2.errors
    );
    assert_eq!(
        srv_a.hit_count(),
        1,
        "cooled-down origin must receive zero outbound search hits"
    );

    let test_err = engine
        .test_indexer_config(&cfg.indexers[0])
        .await
        .unwrap_err();
    assert!(test_err.contains("40s"), "test error: {test_err}");

    let feed_a = RssFeedConfig {
        name: "rss_a".into(),
        uri: srv_a.url("/rss"),
        uris: Vec::new(),
        enabled: true,
        category: None,
        pp: None,
        script: None,
        priority: None,
        filters: vec![],
        dupe_by_media: false,
        dupe_score: 0,
        poll_minutes: 0,
        download_initial: false,
        category_source: Default::default(),
        is_cart: false,
        cert_verification: true,
        feed_script: None,
        allow_duplicates: false,
    };
    let preview = engine.preview_rss_feed(&feed_a).await.unwrap();
    assert_eq!(preview.url_errors.len(), 1);
    assert!(
        preview.url_errors[0].1.contains("40s"),
        "rss error: {:?}",
        preview.url_errors
    );

    // NZB fetch also sees 40s > 30s default queue wait timeout -> fails immediately without outbound hit!
    let nzb_err = engine
        .add_nzb_url(&srv_a.url("/get.nzb"), AddJobOptions::default())
        .await
        .unwrap_err();
    assert!(nzb_err.to_string().contains("40s"), "nzb error: {nzb_err}");
    assert_eq!(
        srv_a.hit_count(),
        1,
        "cooled-down origin must receive zero hits across all paths"
    );

    // 3. Advance past 45s -> Origin A receives HTTP-date Retry-After (+75s to unix 1_700_000_120).
    *mode_a.lock() = "429_date";
    clock.advance(Duration::from_secs(40)); // now at base_unix + 45
    let err_date = engine
        .test_indexer_config(&cfg.indexers[0])
        .await
        .unwrap_err();
    assert!(
        err_date.contains("75s"),
        "HTTP-date Retry-After should yield 75s: {err_date}"
    );
    assert_eq!(srv_a.hit_count(), 2);

    // Stricter cooldown rule: recording a shorter 10s rate-limit does NOT shorten the 75s window!
    let effective = scheduler.record_rate_limit(&srv_a.origin(), Some(Duration::from_secs(10)));
    assert_eq!(effective, Duration::from_secs(75));

    // 4. Advance past HTTP-date cooldown, recover with 200 (resets streak), then test missing Retry-After exp backoff + jitter.
    *mode_a.lock() = "ok";
    clock.advance(Duration::from_secs(75));
    // The search probe must respect the same origin spacing after caps.
    let (ok, ()) = tokio::join!(engine.test_indexer_config(&cfg.indexers[0]), async {
        wait_for_pending_sleeps(&clock, 1).await;
        assert_eq!(srv_a.hit_count(), 3);
        clock.advance(Duration::from_secs(1));
    });
    assert_eq!(ok.unwrap().0, 1);
    assert_eq!(srv_a.hit_count(), 4);

    // Missing Retry-After: streak 1 -> [2s, 2.5s], streak 2 -> [4s, 5s], streak 9 -> capped 300s.
    *mode_a.lock() = "429_missing";
    clock.advance(Duration::from_secs(1));
    let _ = engine
        .test_indexer_config(&cfg.indexers[0])
        .await
        .unwrap_err();
    let d1 = scheduler.remaining_cooldown(&srv_a.origin()).unwrap();
    assert!(
        d1 >= Duration::from_secs(2) && d1 <= Duration::from_millis(2500),
        "d1={d1:?}"
    );

    clock.advance(Duration::from_secs(3));
    let _ = engine
        .test_indexer_config(&cfg.indexers[0])
        .await
        .unwrap_err();
    let d2 = scheduler.remaining_cooldown(&srv_a.origin()).unwrap();
    assert!(
        d2 >= Duration::from_secs(4) && d2 <= Duration::from_millis(5000),
        "d2={d2:?}"
    );

    // Push streak high enough to verify 300s cap.
    for _ in 0..10 {
        clock.advance(Duration::from_secs(301));
        let d = scheduler.record_rate_limit(&srv_a.origin(), None);
        assert!(
            d <= Duration::from_secs(300),
            "backoff exceeded 300s cap: {d:?}"
        );
    }
    let d_cap = scheduler.remaining_cooldown(&srv_a.origin()).unwrap();
    assert_eq!(d_cap, Duration::from_secs(300));
}

#[tokio::test]
async fn auth_errors_and_newznab_xml_quota_errors_behave_correctly_and_recover_on_credential_update(
) {
    let clock = Arc::new(ManualRateLimitClock::new(1_700_000_000));
    let scheduler = Arc::new(OriginHttpScheduler::with_clock(
        OriginSchedulerConfig::default(),
        clock.clone(),
    ));

    let mode = Arc::new(Mutex::new("401"));
    let mode_c = Arc::clone(&mode);
    let srv = MockOriginServer::spawn(move |req, _| {
        let m = *mode_c.lock();
        async move {
            match m {
                "401" => http_response("401 Unauthorized", "", "bad key"),
                "xml_auth" => http_response(
                    "200 OK",
                    "Content-Type: application/xml\r\n",
                    r#"<?xml version="1.0"?><error code="100" description="Incorrect user credentials"/>"#,
                ),
                "xml_quota" => http_response(
                    "200 OK",
                    "Content-Type: application/xml\r\n",
                    r#"<?xml version="1.0"?><error code="500" description="Request limit reached"/>"#,
                ),
                _ => {
                    if req.contains("/get.nzb") {
                        http_response(
                            "200 OK",
                            "Content-Type: application/x-nzb\r\n",
                            sample_nzb_xml(),
                        )
                    } else {
                        http_response(
                            "200 OK",
                            "Content-Type: application/xml\r\n",
                            &sample_rss_xml("AuthRecovered.Release", "http://127.0.0.1:9/ok.nzb"),
                        )
                    }
                }
            }
        }
    })
    .await;

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(dir.path());
    cfg.proxy = local_no_proxy();
    cfg.indexers = vec![IndexerConfig {
        name: "auth_idx".into(),
        url: srv.url("/api"),
        api_key: "bad-fake-key".into(),
        enabled: true,
        ..Default::default()
    }];
    let engine = NzbEngine::new_with_http_scheduler(cfg.clone(), Arc::clone(&scheduler)).unwrap();

    // 1. HTTP 401 on manual NZB fetch stops auto-retry (hit count == 1, NOT 3!).
    let err = engine
        .add_nzb_url(&srv.url("/get.nzb"), AddJobOptions::default())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("401"), "err={err}");
    assert_eq!(srv.hit_count(), 1, "401 must not trigger retries");

    // 2. HTTP 401 on saved indexer search records a scoped auth block for that credential_version,
    //    so subsequent searches are blocked immediately with ZERO outbound hits!
    clock.advance(Duration::from_secs(5));
    let first_401 = engine.search_indexers("q", None, 0, 10).await;
    assert_eq!(first_401.errors.len(), 1);
    assert!(first_401.errors[0].1.contains("401"));
    assert_eq!(srv.hit_count(), 2);

    let idx_v1 = engine.config_snapshot().indexers[0].clone();
    let scope_v1 = AuthScopeKey::for_indexer(&idx_v1.id, &idx_v1.name, idx_v1.credential_version);
    assert!(scheduler.auth_failure_reason(&scope_v1).is_some());

    clock.advance(Duration::from_secs(5));
    let blocked = engine.search_indexers("q", None, 0, 10).await;
    assert_eq!(blocked.errors.len(), 1);
    assert!(blocked.errors[0]
        .1
        .to_ascii_lowercase()
        .contains("authentication blocked"));
    assert_eq!(srv.hit_count(), 2);

    // 3. Updating indexer credentials clears auth block and increments credential_version!
    *mode.lock() = "xml_auth";
    engine
        .save_indexer_atomic(IndexerFormInput {
            name: "auth_idx".into(),
            url: None,
            key_intent: IndexerKeyIntent::Replace("still-bad-key".into()),
            enabled: Some(true),
            categories: None,
            expected_version: None,
            expected_revision: None,
            submitted_masked_key: false,
            use_proxy: None,
            api_limit_count: None,
            api_limit_window_hours: None,
        })
        .unwrap();
    assert!(scheduler.auth_failure_reason(&scope_v1).is_none());

    // HTTP 200 Newznab XML auth error (code="100") triggers scoped auth block and stops retries!
    let xml_auth_res = engine.search_indexers("q", None, 0, 10).await;
    assert_eq!(xml_auth_res.items.len(), 0);
    assert_eq!(xml_auth_res.errors.len(), 1);
    assert!(xml_auth_res.errors[0].1.contains("100"));
    assert_eq!(srv.hit_count(), 3);
    let idx_v2 = engine.config_snapshot().indexers[0].clone();
    let scope_v2 = AuthScopeKey::for_indexer(&idx_v2.id, &idx_v2.name, idx_v2.credential_version);
    assert!(scheduler.auth_failure_reason(&scope_v2).is_some());

    // Another saved search makes ZERO outbound requests while blocked.
    clock.advance(Duration::from_secs(5));
    let blocked2 = engine.search_indexers("q", None, 0, 10).await;
    assert_eq!(blocked2.errors.len(), 1);
    assert!(blocked2.errors[0]
        .1
        .to_ascii_lowercase()
        .contains("authentication blocked"));
    assert_eq!(srv.hit_count(), 3);

    // 4. Updating credentials again clears block and succeeds!
    *mode.lock() = "ok";
    engine
        .save_indexer_atomic(IndexerFormInput {
            name: "auth_idx".into(),
            url: None,
            key_intent: IndexerKeyIntent::Replace("valid-fake-key".into()),
            enabled: Some(true),
            categories: None,
            expected_version: None,
            expected_revision: None,
            submitted_masked_key: false,
            use_proxy: None,
            api_limit_count: None,
            api_limit_window_hours: None,
        })
        .unwrap();
    let ok = engine.search_indexers("q", None, 0, 10).await;
    assert!(ok.errors.is_empty(), "errors: {:?}", ok.errors);
    assert_eq!(ok.items.len(), 1);
    assert_eq!(srv.hit_count(), 4);

    // 5. HTTP 200 Newznab XML quota error (code="500") triggers cooldown and is NOT treated as empty!
    *mode.lock() = "xml_quota";
    clock.advance(Duration::from_secs(5));
    let quota_search = engine.search_indexers("q", None, 0, 10).await;
    assert!(quota_search.items.is_empty());
    assert_eq!(
        quota_search.errors.len(),
        1,
        "XML quota error must NOT be treated as empty results"
    );
    assert!(
        quota_search.errors[0].1.contains("Rate limited"),
        "err: {:?}",
        quota_search.errors
    );
    assert!(scheduler.remaining_cooldown(&srv.origin()).is_some());

    // RSS feed also clears auth block via upsert_rss_feed and restore_config_atomic.
    let rss_url = srv.url("/rss?apikey=new");
    let rss_scope = AuthScopeKey::for_rss_feed("f1", &rss_url);
    scheduler.record_auth_failure(&srv.origin(), &rss_scope, "HTTP 403");
    assert!(scheduler.auth_failure_reason(&rss_scope).is_some());
    engine.upsert_rss_feed(RssFeedConfig {
        name: "f1".into(),
        uri: rss_url,
        uris: Vec::new(),
        enabled: true,
        category: None,
        pp: None,
        script: None,
        priority: None,
        filters: vec![RssFilterRule {
            dupe_mode: None,
            dupe_score: None,
            enabled: true,
            action: RssFilterAction::Accept,
            pattern: "*".into(),
            category: None,
            pp: None,
            script: None,
            priority: None,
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
    });
    assert!(scheduler.auth_failure_reason(&rss_scope).is_none());

    scheduler.record_auth_failure(&srv.origin(), &rss_scope, "HTTP 403");
    engine
        .restore_config_atomic(engine.config_snapshot())
        .unwrap();
    assert!(scheduler.auth_failure_reason(&rss_scope).is_none());
}

#[tokio::test]
async fn cancellation_mid_flight_drop_and_cross_origin_redirect_never_leak_permits() {
    let clock = Arc::new(ManualRateLimitClock::new(1_700_000_000));
    let scheduler = Arc::new(OriginHttpScheduler::with_clock(
        OriginSchedulerConfig::default(),
        clock.clone(),
    ));
    let origin = OriginKey::from_url_str("http://127.0.0.1:4242").unwrap();

    // 1. Hold permit, queue 2 waiters, cancel waiter 1 via cancel_notify, drop waiter 2 future!
    let p1 = scheduler
        .acquire(&origin, None, Duration::from_secs(30), None, false)
        .await
        .unwrap();
    assert_eq!(scheduler.active_permits_for(&origin), 1);

    let cancel = Arc::new(Notify::new());
    let sched_w1 = Arc::clone(&scheduler);
    let origin_w1 = origin.clone();
    let cancel_w1 = Arc::clone(&cancel);
    let w1 = tokio::spawn(async move {
        sched_w1
            .acquire(
                &origin_w1,
                None,
                Duration::from_secs(30),
                Some(&cancel_w1),
                false,
            )
            .await
    });

    let sched_w2 = Arc::clone(&scheduler);
    let origin_w2 = origin.clone();
    let w2 = tokio::spawn(async move {
        sched_w2
            .acquire(&origin_w2, None, Duration::from_secs(30), None, false)
            .await
    });

    let wait = nzbrush_test_support::Poll::within(std::time::Duration::from_millis(200));
    while !wait.expired() {
        if scheduler.waiter_count_for(&origin) == 2 {
            break;
        }
        wait.retry().await;
    }
    assert_eq!(scheduler.waiter_count_for(&origin), 2);

    cancel.notify_waiters();
    let w1_res = w1.await.unwrap();
    assert!(matches!(w1_res, Err(OriginSchedulerError::Cancelled)));
    w2.abort();
    let _ = w2.await;

    assert_eq!(
        scheduler.waiter_count_for(&origin),
        0,
        "cancelled/aborted waiters must not leak"
    );

    // Drop p1 mid-flight -> active count returns to 0, next acquire succeeds after 1s!
    drop(p1);
    assert_eq!(scheduler.active_permits_for(&origin), 0);
    clock.advance(Duration::from_secs(1));
    let p2 = scheduler
        .acquire(&origin, None, Duration::from_secs(30), None, false)
        .await
        .unwrap();
    drop(p2);
    assert_eq!(scheduler.active_permits_for(&origin), 0);

    // 2. Cross-origin redirect: Origin A -> 302 -> Origin B releases A's permit before B!
    let srv_b = MockOriginServer::spawn(|_, _| async {
        http_response(
            "200 OK",
            "Content-Type: application/x-nzb\r\n",
            sample_nzb_xml(),
        )
    })
    .await;
    let target_b = srv_b.url("/final.nzb");
    let target_b_c = target_b.clone();
    let srv_a = MockOriginServer::spawn(move |_, _| {
        let loc = format!("Location: {target_b_c}\r\n");
        async move { http_response("302 Found", &loc, "") }
    })
    .await;

    let cfg = RedirectRequestConfig::cross_origin_guarded(10, false);
    let guarded = send_http_get_scheduled(
        &local_no_proxy(),
        &srv_a.url("/redirect"),
        &cfg,
        Some(&scheduler),
        None,
        false,
    )
    .await
    .unwrap();

    assert_eq!(
        scheduler.active_permits_for(&srv_a.origin()),
        0,
        "Origin A permit must be released before following cross-origin redirect"
    );
    assert_eq!(
        scheduler.active_permits_for(&srv_b.origin()),
        1,
        "Origin B permit must remain held until response body is read and dropped"
    );
    drop(guarded);
    assert_eq!(scheduler.active_permits_for(&srv_b.origin()), 0);
}

#[tokio::test]
async fn wait_queue_cap_and_bounded_origin_table_eviction() {
    let clock = Arc::new(ManualRateLimitClock::new(1_700_000_000));
    let scheduler = Arc::new(OriginHttpScheduler::with_clock(
        OriginSchedulerConfig {
            max_waiters_per_origin: 2,
            max_tracked_origins: 4,
            ..Default::default()
        },
        clock.clone(),
    ));

    let origin = OriginKey::from_url_str("http://127.0.0.1:5000").unwrap();
    let p = scheduler
        .acquire(&origin, None, Duration::from_secs(30), None, false)
        .await
        .unwrap();

    let s1 = Arc::clone(&scheduler);
    let o1 = origin.clone();
    let t1 = tokio::spawn(async move {
        s1.acquire(&o1, None, Duration::from_secs(30), None, false)
            .await
    });
    let s2 = Arc::clone(&scheduler);
    let o2 = origin.clone();
    let t2 = tokio::spawn(async move {
        s2.acquire(&o2, None, Duration::from_secs(30), None, false)
            .await
    });
    let wait = nzbrush_test_support::Poll::within(std::time::Duration::from_millis(200));
    while !wait.expired() {
        if scheduler.waiter_count_for(&origin) == 2 {
            break;
        }
        wait.retry().await;
    }

    let err = scheduler
        .acquire(&origin, None, Duration::from_secs(30), None, false)
        .await
        .err()
        .expect("expected WaitQueueFull");
    assert!(matches!(
        err,
        OriginSchedulerError::WaitQueueFull { limit: 2, .. }
    ));

    t1.abort();
    t2.abort();
    let _ = t1.await;
    let _ = t2.await;
    drop(p);

    for port in 6000u16..6010u16 {
        clock.advance(Duration::from_secs(3));
        let o = OriginKey::from_url_str(&format!("http://127.0.0.1:{port}")).unwrap();
        let guard = scheduler
            .acquire(&o, None, Duration::from_secs(10), None, false)
            .await
            .unwrap();
        drop(guard);
        assert!(
            scheduler.tracked_origin_count() <= 4,
            "tracked origins exceeded cap: {}",
            scheduler.tracked_origin_count()
        );
    }
}

#[tokio::test]
async fn nzb_fetch_handles_http_200_xml_quota_and_short_429_retry_and_same_origin_redirect() {
    let clock = Arc::new(ManualRateLimitClock::new(1_700_000_000));
    let scheduler = Arc::new(OriginHttpScheduler::with_clock(
        OriginSchedulerConfig::default(),
        clock.clone(),
    ));

    // 1. Short 429 Retry-After (3s <= 30s queue wait timeout) retries cleanly once clock advances.
    let srv_retry = MockOriginServer::spawn(|_, hit| async move {
        if hit == 0 {
            http_response("429 Too Many Requests", "Retry-After: 3\r\n", "")
        } else {
            http_response(
                "200 OK",
                "Content-Type: application/x-nzb\r\n",
                sample_nzb_xml(),
            )
        }
    })
    .await;

    let sched_c = Arc::clone(&scheduler);
    let url_retry = srv_retry.url("/item.nzb");
    let fetch_task = tokio::spawn(async move {
        fetch_nzb_url_scheduled(&url_retry, &local_no_proxy(), 3, 50, Some(&sched_c), None).await
    });
    wait_for_pending_sleeps(&clock, 1).await;
    assert_eq!(srv_retry.hit_count(), 1);
    clock.advance(Duration::from_secs(3));
    let fetched = fetch_task.await.unwrap().unwrap();
    assert_eq!(fetched.attempts, 2);
    assert_eq!(srv_retry.hit_count(), 2);

    // 2. HTTP 200 Newznab XML quota error (code="501") on NZB fetch triggers cooldown & never looks like NZB!
    let srv_xml = MockOriginServer::spawn(|_, _| async {
        http_response(
            "200 OK",
            "Content-Type: application/xml\r\n",
            r#"<?xml version="1.0"?><error code="501" description="Download limit reached"/>"#,
        )
    })
    .await;
    let err = fetch_nzb_url_scheduled(
        &srv_xml.url("/dl.nzb"),
        &local_no_proxy(),
        1,
        10,
        Some(&scheduler),
        None,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("Rate limited"), "err={err}");
    assert!(scheduler.remaining_cooldown(&srv_xml.origin()).is_some());

    // 3. Same-origin redirect (Origin C -> 302 -> Origin C) drops hop 1 permit before hop 2 (no deadlock!).
    let srv_same = MockOriginServer::spawn(|req, _| async move {
        if req.starts_with("GET /hop1 ") {
            http_response("302 Found", "Location: /hop2\r\n", "")
        } else {
            http_response(
                "200 OK",
                "Content-Type: application/x-nzb\r\n",
                sample_nzb_xml(),
            )
        }
    })
    .await;
    let sched_same = Arc::clone(&scheduler);
    let url_same = srv_same.url("/hop1");
    let redir_task = tokio::spawn(async move {
        let cfg = RedirectRequestConfig::same_origin_strict(10);
        send_http_get_scheduled(
            &local_no_proxy(),
            &url_same,
            &cfg,
            Some(&sched_same),
            None,
            false,
        )
        .await
    });
    wait_for_pending_sleeps(&clock, 1).await;
    assert_eq!(scheduler.active_permits_for(&srv_same.origin()), 0);
    clock.advance(Duration::from_secs(1));
    let guarded = redir_task.await.unwrap().unwrap();
    assert_eq!(guarded.redirect_count, 1);
    assert_eq!(scheduler.active_permits_for(&srv_same.origin()), 1);
    drop(guarded);
    assert_eq!(scheduler.active_permits_for(&srv_same.origin()), 0);

    // 4. Queue-wait timeout is measured independently of network timeout.
    let origin_to = OriginKey::from_url_str("http://127.0.0.1:7777").unwrap();
    let hold = scheduler
        .acquire(&origin_to, None, Duration::from_secs(10), None, false)
        .await
        .unwrap();
    let sched_to = Arc::clone(&scheduler);
    let origin_to_c = origin_to.clone();
    let to_task = tokio::spawn(async move {
        sched_to
            .acquire(&origin_to_c, None, Duration::from_secs(5), None, false)
            .await
    });
    wait_for_pending_sleeps(&clock, 1).await;
    clock.advance(Duration::from_secs(5));
    let to_err = to_task
        .await
        .unwrap()
        .err()
        .expect("expected QueueWaitTimeout");
    assert!(matches!(
        to_err,
        OriginSchedulerError::QueueWaitTimeout {
            timeout_secs: 5,
            ..
        }
    ));
    drop(hold);
    assert_eq!(scheduler.active_permits_for(&origin_to), 0);
    assert_eq!(scheduler.waiter_count_for(&origin_to), 0);
}

#[test]
fn legacy_low_rss_rate_mins_is_preserved_by_engine() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(dir.path());
    cfg.rss_rate_mins = 5;
    cfg.rss_rate_secs = None;
    let engine = NzbEngine::new(cfg).unwrap();
    assert_eq!(engine.config_snapshot().rss_rate_mins, 5);
}

#[tokio::test]
async fn draft_test_and_rss_preview_auth_failures_never_block_saved_indexer_or_feed() {
    let clock = Arc::new(ManualRateLimitClock::new(1_700_000_000));
    let scheduler = Arc::new(OriginHttpScheduler::with_clock(
        OriginSchedulerConfig::default(),
        clock.clone(),
    ));

    let srv = MockOriginServer::spawn(|req, _| async move {
        if req.contains("apikey=bad-draft-401") {
            http_response("401 Unauthorized", "", "bad draft key")
        } else if req.contains("apikey=bad-draft-xml") {
            http_response(
                "200 OK",
                "Content-Type: application/xml\r\n",
                r#"<?xml version="1.0"?><error code="100" description="Incorrect user credentials"/>"#,
            )
        } else if req.contains("apikey=draft-429") {
            http_response("429 Too Many Requests", "Retry-After: 8\r\n", "slow down")
        } else {
            http_response(
                "200 OK",
                "Content-Type: application/xml\r\n",
                &sample_rss_xml("Saved.Release", "http://127.0.0.1:9/saved.nzb"),
            )
        }
    })
    .await;

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(dir.path());
    cfg.proxy = local_no_proxy();
    cfg.indexers = vec![IndexerConfig {
        name: "saved_idx".into(),
        url: srv.url("/api"),
        api_key: "good-saved-key".into(),
        enabled: true,
        ..Default::default()
    }];
    cfg.rss_feeds = vec![RssFeedConfig {
        name: "saved_rss".into(),
        uri: srv.url("/rss?apikey=good-saved-rss"),
        uris: Vec::new(),
        enabled: true,
        category: None,
        pp: None,
        script: None,
        priority: None,
        filters: Vec::new(),
        dupe_by_media: false,
        dupe_score: 0,
        poll_minutes: 0,
        download_initial: false,
        category_source: Default::default(),
        is_cart: false,
        cert_verification: true,
        feed_script: None,
        allow_duplicates: false,
    }];
    let engine = NzbEngine::new_with_http_scheduler(cfg, Arc::clone(&scheduler)).unwrap();

    // 1. Draft indexer test fails with HTTP 401 -> MUST NOT write to auth_blocked or block saved search!
    let draft_401 = IndexerConfig {
        name: "saved_idx".into(),
        url: srv.url("/api"),
        api_key: "bad-draft-401".into(),
        enabled: true,
        ..Default::default()
    };
    let err1 = engine.test_indexer_config(&draft_401).await.unwrap_err();
    assert!(err1.contains("401"), "err1={err1}");
    assert_eq!(scheduler.tracked_auth_scope_count(), 0);

    clock.advance(Duration::from_secs(3));
    let search1 = engine.search_indexers("q", None, 0, 10).await;
    assert!(search1.errors.is_empty(), "errors: {:?}", search1.errors);
    assert_eq!(search1.items.len(), 1);
    assert_eq!(srv.hit_count(), 2);

    // 2. Draft indexer test fails with XML auth error (code=100) -> STILL MUST NOT block saved search!
    clock.advance(Duration::from_secs(3));
    let draft_xml = IndexerConfig {
        name: "saved_idx".into(),
        url: srv.url("/api"),
        api_key: "bad-draft-xml".into(),
        enabled: true,
        ..Default::default()
    };
    let err2 = engine.test_indexer_config(&draft_xml).await.unwrap_err();
    assert!(err2.contains("100"), "err2={err2}");
    assert_eq!(scheduler.tracked_auth_scope_count(), 0);

    clock.advance(Duration::from_secs(3));
    let search2 = engine.search_indexers("q", None, 0, 10).await;
    assert!(search2.errors.is_empty(), "errors: {:?}", search2.errors);
    assert_eq!(search2.items.len(), 1);
    assert_eq!(srv.hit_count(), 4);

    // 3. Draft RSS preview failing with HTTP 401 -> MUST NOT block saved RSS poll!
    clock.advance(Duration::from_secs(3));
    let draft_rss = RssFeedConfig {
        name: "saved_rss".into(),
        uri: srv.url("/rss?apikey=bad-draft-401"),
        uris: Vec::new(),
        enabled: true,
        category: None,
        pp: None,
        script: None,
        priority: None,
        filters: Vec::new(),
        dupe_by_media: false,
        dupe_score: 0,
        poll_minutes: 0,
        download_initial: false,
        category_source: Default::default(),
        is_cart: false,
        cert_verification: true,
        feed_script: None,
        allow_duplicates: false,
    };
    let preview = engine.preview_rss_feed(&draft_rss).await.unwrap();
    assert_eq!(preview.url_errors.len(), 1);
    assert!(preview.url_errors[0].1.contains("401"));
    assert_eq!(scheduler.tracked_auth_scope_count(), 0);

    clock.advance(Duration::from_secs(3));
    let poll = engine
        .poll_single_rss_feed("saved_rss", false)
        .await
        .unwrap();
    assert!(
        poll.feeds_failed.is_empty(),
        "failed: {:?}",
        poll.feeds_failed
    );
    assert_eq!(poll.items_seen, 1);

    // 4. Draft test still shares per-origin 429 cooldown!
    clock.advance(Duration::from_secs(3));
    let draft_429 = IndexerConfig {
        name: "saved_idx".into(),
        url: srv.url("/api"),
        api_key: "draft-429".into(),
        enabled: true,
        ..Default::default()
    };
    let err429 = engine.test_indexer_config(&draft_429).await.unwrap_err();
    assert!(err429.contains("Rate limited"), "err429={err429}");
    assert!(scheduler.remaining_cooldown(&srv.origin()).is_some());
}

#[tokio::test]
async fn saved_indexer_auth_block_is_scoped_by_credential_version() {
    let clock = Arc::new(ManualRateLimitClock::new(1_700_000_000));
    let scheduler = Arc::new(OriginHttpScheduler::with_clock(
        OriginSchedulerConfig::default(),
        clock.clone(),
    ));

    let srv = MockOriginServer::spawn(|req, _| async move {
        if req.contains("apikey=bad-v1") {
            http_response("401 Unauthorized", "", "bad v1")
        } else {
            http_response(
                "200 OK",
                "Content-Type: application/xml\r\n",
                &sample_rss_xml("Version2.Release", "http://127.0.0.1:9/v2.nzb"),
            )
        }
    })
    .await;

    let cfg_v1 = Config {
        proxy: local_no_proxy(),
        search_enabled: true,
        indexers: vec![IndexerConfig {
            id: "idx-stable-id".into(),
            credential_version: 1,
            name: "ver_idx".into(),
            url: srv.url("/api"),
            api_key: "bad-v1".into(),
            enabled: true,
            ..Default::default()
        }],
        ..Default::default()
    };

    // First search on version 1 hits upstream and records auth block for (idx-stable-id, v1).
    let r1 = search_indexers_scheduled(&cfg_v1, "q", None, 0, 10, Some(&scheduler), None).await;
    assert_eq!(r1.errors.len(), 1);
    assert!(r1.errors[0].1.contains("401"));
    assert_eq!(srv.hit_count(), 1);

    // Retry on version 1 is blocked locally with ZERO outbound hits!
    clock.advance(Duration::from_secs(5));
    let r1_retry =
        search_indexers_scheduled(&cfg_v1, "q", None, 0, 10, Some(&scheduler), None).await;
    assert_eq!(r1_retry.errors.len(), 1);
    assert!(r1_retry.errors[0]
        .1
        .to_ascii_lowercase()
        .contains("authentication blocked"));
    assert_eq!(srv.hit_count(), 1);

    // Version 2 (updated key) immediately succeeds WITHOUT needing manual clear!
    let mut cfg_v2 = cfg_v1.clone();
    cfg_v2.indexers[0].credential_version = 2;
    cfg_v2.indexers[0].api_key = "good-v2".into();
    let r2 = search_indexers_scheduled(&cfg_v2, "q", None, 0, 10, Some(&scheduler), None).await;
    assert!(r2.errors.is_empty(), "errors: {:?}", r2.errors);
    assert_eq!(r2.items.len(), 1);
    assert_eq!(srv.hit_count(), 2);

    // Helper clears all versions for an indexer ID.
    let scope_v1 = AuthScopeKey::ManagedIndexer {
        indexer_id: "idx-stable-id".into(),
        credential_version: 1,
    };
    assert!(scheduler.auth_failure_reason(&scope_v1).is_some());
    scheduler.clear_all_auth_failures_for_indexer("idx-stable-id");
    assert!(scheduler.auth_failure_reason(&scope_v1).is_none());
}

#[tokio::test]
async fn finish_rate_limited_publishes_cooldown_atomically_before_waking_waiters() {
    let clock = Arc::new(ManualRateLimitClock::new(1_700_000_000));
    let scheduler = Arc::new(OriginHttpScheduler::with_clock(
        OriginSchedulerConfig::default(),
        clock.clone(),
    ));
    let origin = OriginKey::from_url_str("http://127.0.0.1:4455").unwrap();

    // Acquire permit p1, then advance clock PAST min_start_interval (5s > 1s) so that if
    // permit release happened before cooldown publication, a woken waiter WOULD sneak through!
    let p1 = scheduler
        .acquire(&origin, None, Duration::from_secs(30), None, false)
        .await
        .unwrap();
    clock.advance(Duration::from_secs(5));

    // Queue waiter 1 (fail-fast) and waiter 2 (waits out cooldown).
    let s_ff = Arc::clone(&scheduler);
    let o_ff = origin.clone();
    let w_ff = tokio::spawn(async move {
        s_ff.acquire(&o_ff, None, Duration::from_secs(30), None, true)
            .await
    });

    let s_wait = Arc::clone(&scheduler);
    let o_wait = origin.clone();
    let w_wait = tokio::spawn(async move {
        s_wait
            .acquire(&o_wait, None, Duration::from_secs(30), None, false)
            .await
    });

    let wait = nzbrush_test_support::Poll::within(std::time::Duration::from_millis(200));
    while !wait.expired() {
        if scheduler.waiter_count_for(&origin) == 2 {
            break;
        }
        wait.retry().await;
    }
    assert_eq!(scheduler.waiter_count_for(&origin), 2);

    // Atomically publish 10s cooldown AND release p1 in one critical section.
    let effective = p1.finish_rate_limited(Some(Duration::from_secs(10)));
    assert_eq!(effective, Duration::from_secs(10));

    // Fail-fast waiter MUST immediately observe RateLimited instead of sneaking a permit!
    let ff_res = w_ff.await.unwrap();
    assert!(
        matches!(
            ff_res,
            Err(OriginSchedulerError::RateLimited {
                retry_after_secs: 10
            })
        ),
        "expected RateLimited(10), got: {:?}",
        ff_res.err()
    );

    // Waiting waiter MUST remain parked on cooldown (active_permits == 0), NOT sneak through!
    wait_for_pending_sleeps(&clock, 1).await;
    assert_eq!(
        scheduler.active_permits_for(&origin),
        0,
        "waiter must NOT acquire permit while cooldown is active"
    );

    // Advancing 9s is still inside cooldown; advancing 1 more second grants the permit!
    clock.advance(Duration::from_secs(9));
    tokio::task::yield_now().await;
    assert_eq!(scheduler.active_permits_for(&origin), 0);

    clock.advance(Duration::from_secs(1));
    let p2 = w_wait.await.unwrap().unwrap();
    assert_eq!(scheduler.active_permits_for(&origin), 1);

    // Also verify finish_auth_failed atomically blocks a same-scope waiter while letting None-scope proceed.
    let scope_a = AuthScopeKey::ManagedIndexer {
        indexer_id: "atomic-auth".into(),
        credential_version: 1,
    };
    clock.advance(Duration::from_secs(5));
    let s_scoped = Arc::clone(&scheduler);
    let o_scoped = origin.clone();
    let sc_clone = scope_a.clone();
    let w_scoped = tokio::spawn(async move {
        s_scoped
            .acquire(
                &o_scoped,
                Some(&sc_clone),
                Duration::from_secs(30),
                None,
                false,
            )
            .await
    });
    let s_draft = Arc::clone(&scheduler);
    let o_draft = origin.clone();
    let w_draft = tokio::spawn(async move {
        s_draft
            .acquire(&o_draft, None, Duration::from_secs(30), None, false)
            .await
    });
    let wait = nzbrush_test_support::Poll::within(std::time::Duration::from_millis(200));
    while !wait.expired() {
        if scheduler.waiter_count_for(&origin) == 2 {
            break;
        }
        wait.retry().await;
    }

    p2.finish_auth_failed(Some(&scope_a), "HTTP 401".into());
    let scoped_res = w_scoped.await.unwrap();
    assert!(matches!(
        scoped_res,
        Err(OriginSchedulerError::AuthBlocked(_))
    ));

    let draft_guard = w_draft.await.unwrap().unwrap();
    draft_guard.finish_success();
    assert_eq!(scheduler.active_permits_for(&origin), 0);
}

#[test]
fn faster_requests_keep_zero_retry_after_cooldown() {
    let scheduler = OriginHttpScheduler::with_clock(
        OriginSchedulerConfig::default(),
        Arc::new(ManualRateLimitClock::new(1_700_000_000)),
    );
    let origin = OriginKey::from_url_str("https://example.org").unwrap();
    assert_eq!(DEFAULT_MIN_START_INTERVAL, Duration::from_secs(1));
    assert_eq!(
        scheduler.record_rate_limit(&origin, Some(Duration::ZERO)),
        Duration::from_secs(2)
    );
}
