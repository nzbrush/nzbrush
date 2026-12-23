use super::*;
use nzbrush_core::config::{RssFilterAction, RssFilterRule};

async fn wait_for_history_item(engine: &NzbEngine, nzo_id: &str) -> HistoryRecord {
    let wait = nzbrush_test_support::Poll::within(std::time::Duration::from_millis(6000));
    while !wait.expired() {
        if let Some(h) = engine.store.get_history_item(nzo_id).unwrap() {
            return h;
        }
        wait.retry().await;
    }
    panic!("timed out waiting for history entry {nzo_id}");
}

async fn wait_for_job_where(
    engine: &NzbEngine,
    nzo_id: &str,
    pred: impl Fn(&JobRecord) -> bool,
) -> JobRecord {
    let wait = nzbrush_test_support::Poll::within(std::time::Duration::from_millis(6000));
    while !wait.expired() {
        if let Some(j) = engine.store.get_job(nzo_id).unwrap().filter(&pred) {
            return j;
        }
        wait.retry().await;
    }
    panic!("timed out waiting for job {nzo_id} to reach expected state");
}

fn make_category_nzb(meta_cats: &[&str], tag: &str) -> String {
    meta_cats
        .iter()
        .fold(NzbFixtureBuilder::new(tag), |b, &c| b.meta("category", c))
        .file("a.bin", &[0u8; 512], 512)
        .build()
        .into_xml_and_bodies()
        .0
}

fn make_accept_all_feed(name: &str, uri: String) -> RssFeedConfig {
    RssFeedConfig {
        name: name.into(),
        uri,
        uris: vec![],
        enabled: true,
        category: None,
        pp: None,
        script: None,
        priority: None,
        filters: vec![RssFilterRule {
            dupe_mode: None,
            dupe_score: None,
            action: RssFilterAction::Accept,
            pattern: "*".into(),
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
    }
}

fn build_corrupt_deflate_zip_bytes() -> Vec<u8> {
    let entry_name = b"corrupt.nzb";
    let corrupt_payload = [0xFFu8; 16];
    let comp_size = corrupt_payload.len() as u32;
    let uncomp_size = 64u32;
    let crc32 = 0x1234_5678u32;
    let name_len = entry_name.len() as u16;

    let mut zip_bytes = Vec::new();
    zip_bytes.extend_from_slice(b"PK\x03\x04");
    zip_bytes.extend_from_slice(&20u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&8u16.to_le_bytes()); // Deflate
    zip_bytes.extend_from_slice(&[0u8; 4]);
    zip_bytes.extend_from_slice(&crc32.to_le_bytes());
    zip_bytes.extend_from_slice(&comp_size.to_le_bytes());
    zip_bytes.extend_from_slice(&uncomp_size.to_le_bytes());
    zip_bytes.extend_from_slice(&name_len.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(entry_name);
    zip_bytes.extend_from_slice(&corrupt_payload);

    let cd_offset = zip_bytes.len() as u32;
    zip_bytes.extend_from_slice(b"PK\x01\x02");
    zip_bytes.extend_from_slice(&20u16.to_le_bytes());
    zip_bytes.extend_from_slice(&20u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&8u16.to_le_bytes());
    zip_bytes.extend_from_slice(&[0u8; 4]);
    zip_bytes.extend_from_slice(&crc32.to_le_bytes());
    zip_bytes.extend_from_slice(&comp_size.to_le_bytes());
    zip_bytes.extend_from_slice(&uncomp_size.to_le_bytes());
    zip_bytes.extend_from_slice(&name_len.to_le_bytes());
    zip_bytes.extend_from_slice(&[0u8; 16]);
    zip_bytes.extend_from_slice(entry_name);
    let cd_size = (zip_bytes.len() as u32) - cd_offset;

    zip_bytes.extend_from_slice(b"PK\x05\x06");
    zip_bytes.extend_from_slice(&[0u8; 4]);
    zip_bytes.extend_from_slice(&1u16.to_le_bytes());
    zip_bytes.extend_from_slice(&1u16.to_le_bytes());
    zip_bytes.extend_from_slice(&cd_size.to_le_bytes());
    zip_bytes.extend_from_slice(&cd_offset.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes
}

#[tokio::test]
async fn enqueue_add_url_async_returns_immediately_on_silent_server_with_fetching_placeholder() {
    let srv = MockHttpTestServer::silent().await;
    let engine = TestEngine::builder().no_proxy_loopback().build();

    let url = srv.url("/slow.nzb?apikey=SilentSecret999");
    let t0 = Instant::now();
    let nzo_id = engine
        .enqueue_add_url_async(url, AddJobOptions::default())
        .unwrap();
    let elapsed = t0.elapsed();

    assert!(
        // This includes durable credential and SQLite writes. Bound a hang, not
        // filesystem latency. The silent server and Fetching assertions below
        // verify that enqueue returns before the HTTP request finishes.
        elapsed < Duration::from_secs(2),
        "enqueue_add_url_async blocked on a silent endpoint; elapsed={elapsed:?}"
    );

    let job = engine
        .store
        .get_job(&nzo_id)
        .unwrap()
        .expect("placeholder job must exist in store");
    assert_eq!(job.status, JobStatus::Fetching);
    assert!(
        !job.name.contains("SilentSecret999"),
        "placeholder display name must redact API key: {}",
        job.name
    );
    assert!(
        !job.source.origin.contains("SilentSecret999"),
        "placeholder source origin must redact API key: {}",
        job.source.origin
    );
    assert!(
        engine
            .store
            .list_active_jobs()
            .unwrap()
            .iter()
            .any(|j| j.nzo_id == nzo_id && j.status == JobStatus::Fetching),
        "Fetching placeholder must be visible in active queue"
    );
    assert!(
        !engine.download_next_job().await.unwrap(),
        "download scheduler must never attempt to download a Fetching placeholder"
    );

    // User deleting a Fetching placeholder removes it cleanly without failing later.
    assert!(engine.delete_job(&nzo_id, true).unwrap());
    assert!(engine.store.get_job(&nzo_id).unwrap().is_none());

    engine.request_shutdown();
}

#[tokio::test]
async fn enqueue_add_url_async_404_and_malformed_nzb_record_redacted_failed_history() {
    let srv = MockHttpTestServer::spawn(|req| {
        if req.path().starts_with("/missing.nzb") {
            MockHttpResponse::status("404 Not Found", "text/plain", "not found")
        } else {
            MockHttpResponse::ok("application/x-nzb", "<html>not a valid nzb</html>")
        }
    })
    .await;

    let engine = TestEngine::builder().no_proxy_loopback().build();

    for (path_q, secret, expected_prefix, check_masked) in [
        (
            "/missing.nzb?apikey=SecretKey404",
            "SecretKey404",
            "URL Fetching failed;",
            true,
        ),
        (
            "/broken.nzb?apikey=SecretKeyBad",
            "SecretKeyBad",
            "URL Fetching failed; Empty NZB file broken.nzb",
            false,
        ),
    ] {
        let nzo_id = engine
            .enqueue_add_url_async(srv.url(path_q), AddJobOptions::default())
            .unwrap();
        let hist = wait_for_history_item(&engine, &nzo_id).await;
        assert_eq!(hist.nzo_id, nzo_id);
        assert_eq!(hist.status, "Failed");
        assert!(
            hist.fail_message.starts_with(expected_prefix),
            "unexpected fail_message for {path_q}: {}",
            hist.fail_message
        );
        assert!(
            !hist.fail_message.contains(secret),
            "API key must be redacted in fail_message: {}",
            hist.fail_message
        );
        if check_masked {
            assert!(
                hist.fail_message.contains("apikey=**********"),
                "API key should be masked in fail_message: {}",
                hist.fail_message
            );
            assert!(!hist.stage_log.is_empty());
        }
        assert!(
            engine.store.get_job(&nzo_id).unwrap().is_none(),
            "failed URL placeholder must be removed from jobs table"
        );
    }
    let warnings = engine.store.list_warnings().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w.text.contains("URL Fetching failed;") && !w.text.contains("SecretKey")),
        "URL fetch failures must record redacted warnings: {warnings:?}"
    );

    engine.request_shutdown();
}

#[tokio::test]
async fn enqueue_add_url_async_valid_nzb_replaces_placeholder_under_same_nzo_id() {
    let (valid_nzb, _) = NzbFixtureBuilder::new("asyncurl")
        .file("movie.mkv", &[0u8; 1024], 512)
        .build()
        .into_xml_and_bodies();
    let body_bytes = valid_nzb.into_bytes();

    let srv = MockHttpTestServer::spawn(move |_| {
        MockHttpResponse::with_headers(
            "200 OK",
            "Content-Disposition: attachment; filename=\"release.nzb\"\r\n\
             X-DNZB-Name: AsyncFetchedMovie\r\n\
             X-DNZB-Category: movies\r\n\
             X-DNZB-Password: HeaderPass123\r\n",
            "application/x-nzb",
            body_bytes.clone(),
        )
    })
    .await;

    let tmp = tempfile::tempdir().unwrap();
    let backup_dir = tmp.path().join("backup");
    let engine = TestEngine::at(tmp.path().join("data"))
        .no_proxy_loopback()
        .configure(|cfg| {
            cfg.nzb_backup_dir = Some(backup_dir.clone());
            cfg.categories.push(CategoryConfig {
                name: "movies".into(),
                ..Default::default()
            });
        })
        .build();

    let nzo_id = engine
        .enqueue_add_url_async(
            srv.url("/getnzb?id=42&apikey=ValidUrlSecret"),
            AddJobOptions::default(),
        )
        .unwrap();

    let populated = wait_for_job_where(&engine, &nzo_id, |j| j.status == JobStatus::Queued).await;
    assert_eq!(populated.nzo_id, nzo_id);
    assert_eq!(populated.status, JobStatus::Queued);
    assert_eq!(populated.name, "AsyncFetchedMovie");
    assert_eq!(populated.category, "movies");
    assert_eq!(populated.password.as_deref(), Some("HeaderPass123"));
    assert_eq!(populated.bytes_total, 1024);
    assert!(!populated.source.origin.contains("ValidUrlSecret"));

    let files = engine.store.get_job_files(&nzo_id).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].filename, "movie.mkv");
    let segs = engine.store.get_file_segments(&nzo_id, 0).unwrap();
    assert_eq!(segs.len(), 2);
    assert!(
        backup_dir.join(format!("{nzo_id}.nzb")).is_file(),
        "NZB backup file must be written under the placeholder's nzo_id"
    );

    engine.request_shutdown();
}

#[tokio::test]
async fn test_recover_pending_fetches_resumes_and_cleans_legacy_placeholders() {
    let nzb_body = make_watch_nzb("recovered", "rec-seg1");
    let seen_secret = Arc::new(AtomicBool::new(false));
    let seen_secret_srv = Arc::clone(&seen_secret);
    let srv = MockHttpTestServer::spawn(move |req| {
        if req.raw().contains("apikey=RestartSecret99") {
            seen_secret_srv.store(true, Ordering::SeqCst);
        }
        MockHttpResponse::with_headers(
            "200 OK",
            "Content-Disposition: attachment; filename=\"recovered.nzb\"\r\n",
            "application/x-nzb",
            nzb_body.clone(),
        )
    })
    .await;

    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");

    // Pre-populate SQLite with:
    // 1) A Fetching placeholder WITH pending_fetches raw URL (simulating restart/SIGKILL mid-fetch)
    // 2) A legacy Fetching placeholder WITHOUT pending_fetches row
    let raw_url = srv.url("/dl?id=7&apikey=RestartSecret99");
    let safe_url = redact_url_secrets(&raw_url);
    let nzo_recoverable = "NZBrush_nzo_recover_test_1".to_string();
    let nzo_legacy = "NZBrush_nzo_legacy_test_2".to_string();
    {
        let eng1 = TestEngine::at(&data_dir).no_proxy_loopback().build();
        let make_ph = |id: &str, name: &str, paused: bool| JobRecord {
            nzo_id: id.into(),
            name: name.into(),
            source: JobSource {
                kind: "url".into(),
                origin: safe_url.clone(),
                original_filename: None,
            },
            category: "*".into(),
            priority: Priority::High,
            pp_level: PostProcessLevel::default(),
            script: String::new(),
            password: None,
            status: JobStatus::Fetching,
            paused,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: String::new(),
            failure_url: None,
            work_dir: data_dir.join("incomplete").join(id),
            final_dir: None,
            queue_order: 1,
            created_at: Timestamp::now().as_second(),
            completed_at: None,
            bytes_total: 0,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        let ph1 = make_ph(&nzo_recoverable, "CustomRestartJob", true);
        let opts_json = serde_json::to_string(&AddJobOptions {
            name: Some("CustomRestartJob".into()),
            priority: Some(Priority::High),
            ..Default::default()
        })
        .unwrap();
        eng1.store
            .insert_placeholder_job_with_fetch(&ph1, &raw_url, &opts_json)
            .unwrap();

        let ph2 = make_ph(&nzo_legacy, "LegacyStuckFetch", false);
        eng1.store.insert_placeholder_job(&ph2).unwrap();
    }

    // Restart fresh engine and run startup recovery
    let eng2 = TestEngine::at(data_dir).no_proxy_loopback().build();
    eng2.recover_pending_fetches();

    let job =
        wait_for_job_where(&eng2, &nzo_recoverable, |j| j.status != JobStatus::Fetching).await;
    let legacy_hist = wait_for_history_item(&eng2, &nzo_legacy).await;

    assert!(
        seen_secret.load(Ordering::SeqCst),
        "indexer must receive unredacted raw URL"
    );
    assert_eq!(job.name, "CustomRestartJob");
    assert_eq!(job.priority, Priority::High);
    assert_eq!(job.status, JobStatus::Paused);
    assert!(job.paused);
    assert!(!job.source.origin.contains("RestartSecret99"));
    assert!(
        eng2.store
            .list_fetching_jobs_with_urls()
            .unwrap()
            .is_empty(),
        "no Fetching jobs or pending_fetches may remain after recovery"
    );
    assert_eq!(
        legacy_hist.status, "Failed",
        "legacy Fetching job without raw URL must transition to Failed history"
    );
    assert!(eng2
        .store
        .list_history(false, true, None, None)
        .unwrap()
        .iter()
        .any(|h| h.nzo_id == nzo_legacy && h.status == "Failed"));

    eng2.request_shutdown();
}

#[tokio::test]
async fn queue_timer_cancellation_and_expiry_preserve_automatic_holds() {
    let engine = TestEngine::new_default();
    // Exhaust a real quota. The hold remains independent of a user timer and
    // cannot be dismissed by Resume until the allowance is replenished.
    engine.update_config(|cfg| {
        cfg.quota_period = nzbrush_core::config::QuotaPeriod::Day;
        cfg.quota_size_bytes = 100;
        cfg.quota_resume = true;
    });
    assert!(engine.charge_quota(100));
    for expire in [false, true] {
        engine
            .pause_global_for(120, Some("Temporary pause".into()))
            .await;
        if expire {
            *engine.pause_until.lock() = Some(Timestamp::now());
            engine.check_timed_pause_expiry();
        } else {
            engine.clear_queue_pause().await;
        }
        assert!(engine.is_global_paused());
        assert!(engine.is_quota_paused());
        assert!(engine.pause_until.lock().is_none());
        assert_eq!(
            engine.diagnostics().last_pause_reason.as_deref(),
            Some("Global download quota reached")
        );
    }
    engine.resume_global().await;
    assert!(engine.is_quota_paused());
    engine.reset_quota();
    assert!(!engine.is_global_paused());

    engine.provider_auth_paused.store(true, Ordering::SeqCst);
    engine.pause_global(Some("Automatic hold".into())).await;
    for expire in [false, true] {
        engine.pause_global_for(120, None).await;
        if expire {
            *engine.pause_until.lock() = Some(Timestamp::now());
            engine.check_timed_pause_expiry();
        } else {
            engine.clear_queue_pause().await;
        }
        assert!(engine.is_global_paused());
        assert!(engine.provider_auth_paused.load(Ordering::SeqCst));
        assert!(engine.pause_until.lock().is_none());
        assert_eq!(
            engine.last_pause_reason.lock().as_deref(),
            Some("Automatic hold")
        );
    }
    engine.resume_global().await;
    assert!(!engine.provider_auth_paused.load(Ordering::SeqCst));

    // An earlier retry deadline can expire while credentials still require attention.
    engine.provider_auth_paused.store(true, Ordering::SeqCst);
    engine
        .pause_global(Some("Authentication failed".into()))
        .await;
    engine.pp_provider_paused_jobs.lock().insert("pp".into());
    *engine.provider_limit_backoff_until.lock() = Some(Timestamp::now());
    engine.check_timed_pause_expiry();
    assert!(engine.is_global_paused());
    assert!(engine.pp_provider_paused_jobs.lock().contains("pp"));
}

#[tokio::test]
async fn queue_timer_preserves_provider_retry_deadlines_and_deferred_jobs() {
    let engine = TestEngine::new_default();
    let later = Timestamp::now() + jiff::SignedDuration::from_secs(300);
    *engine.provider_limit_backoff_until.lock() = Some(later);
    engine.pp_provider_paused_jobs.lock().insert("pp".into());
    engine.deferred_jobs.lock().insert(
        "waiting".into(),
        DeferredJobWait {
            server_name: "provider".into(),
            until: Instant::now() + Duration::from_secs(300),
            server_success_epoch: 0,
        },
    );
    engine
        .deferred_job_rounds
        .lock()
        .insert("waiting".into(), (2, 0, 0));
    engine.pause_global_for(30, None).await;
    *engine.pause_until.lock() = Some(Timestamp::now());
    engine.check_timed_pause_expiry();
    assert_eq!(*engine.pause_until.lock(), Some(later));
    engine.clear_queue_pause().await;
    assert!(engine.is_global_paused());
    assert_eq!(*engine.provider_limit_backoff_until.lock(), Some(later));
    assert!(engine.pp_provider_paused_jobs.lock().contains("pp"));
    // The provider may recover before a later user timer finishes.
    engine.pause_global_for(600, None).await;
    *engine.provider_limit_backoff_until.lock() = Some(Timestamp::now());
    assert!(engine.check_timed_pause_expiry());
    assert!(engine.is_global_paused());
    assert!(engine.pp_provider_paused_jobs.lock().is_empty());
    engine.clear_queue_pause().await;
    assert!(!engine.is_global_paused());
    assert!(engine.is_job_provider_deferred("waiting"));
    assert_eq!(
        engine.deferred_job_rounds.lock().get("waiting"),
        Some(&(2, 0, 0))
    );
    engine.resume_global().await;
    assert!(!engine.is_job_provider_deferred("waiting"));
}

#[tokio::test]
async fn category_auto_matching_for_upload_and_url_headers_matches_sabnzbd() {
    let nzb_movie_hier = make_category_nzb(&["MOVIE > HD"], "hier");
    let nzb_multi_cat = make_category_nzb(&["Unmapped > Misc", "MOVIE > HD"], "multi");
    let nzb_unmapped = make_category_nzb(&["Unmapped > Misc"], "unmapped");

    let body_unmapped = nzb_unmapped.into_bytes();
    let body_movie = nzb_movie_hier.clone().into_bytes();
    let srv = MockHttpTestServer::spawn(move |req| {
        let (disp_filename, extra_hdr, body) = match req.path() {
            "/dnzb-movie" => (
                "item.nzb",
                "X-DNZB-Category: MOVIE > HD\r\n",
                &body_unmapped,
            ),
            "/catid-movie" => ("item.nzb", "Category_ID: MOVIEHD\r\n", &body_unmapped),
            "/unmapped-hdr-falls-through" => (
                "item.nzb",
                "X-DNZB-Category: Other > Unknown\r\n",
                &body_movie,
            ),
            "/unmapped-hdr-to-default" => (
                "item.nzb",
                "X-DNZB-Category: Other > Unknown\r\n",
                &body_unmapped,
            ),
            "/wire-catid-first" => (
                "item.nzb",
                "Category_ID: movies\r\nX-DNZB-Category: tv\r\n",
                &body_unmapped,
            ),
            "/wire-dnzb-first" => (
                "item.nzb",
                "X-DNZB-Category: tv\r\nCategory_ID: movies\r\n",
                &body_unmapped,
            ),
            "/dup-catid-unrecognized-dnzb-tv" => (
                "item.nzb",
                "Category_ID: unrecognized\r\nX-DNZB-Category: tv\r\nCategory_ID: movies\r\n",
                &body_unmapped,
            ),
            "/hdr-beats-filename-prefix" => (
                "{{tv}}clip.nzb",
                "X-DNZB-Category: movies\r\n",
                &body_unmapped,
            ),
            "/unmapped-hdr-falls-to-filename-prefix" => (
                "{{tv}}clip.nzb",
                "X-DNZB-Category: Unmapped\r\n",
                &body_unmapped,
            ),
            _ => ("item.nzb", "", &body_unmapped),
        };
        MockHttpResponse::with_headers(
            "200 OK",
            format!("Content-Disposition: attachment; filename=\"{disp_filename}\"\r\n{extra_hdr}"),
            "application/x-nzb",
            body.clone(),
        )
    })
    .await;

    let engine = TestEngine::builder()
        .no_proxy_loopback()
        .configure(|cfg| {
            cfg.categories = vec![
                CategoryConfig::default(),
                CategoryConfig {
                    name: "movies".into(),
                    order: 0,
                    dir: "movies".into(),
                    groups: vec![],
                    ..Default::default()
                },
                CategoryConfig {
                    name: "movie".into(),
                    order: 1,
                    dir: "MOVIE".into(),
                    groups: vec![], // No explicit aliases — relies on SABnzbd prefix matching!
                    ..Default::default()
                },
                CategoryConfig {
                    name: "tv".into(),
                    order: 2,
                    dir: "tv".into(),
                    groups: vec![],
                    ..Default::default()
                },
            ];
        })
        .build();

    // 1–3. Direct upload category resolution subcases:
    // - single hierarchical `<meta type="category">MOVIE > HD</meta>` with empty `movie.groups`
    // - multiple `<meta type="category">` tags take first matching tag
    // - explicit `cat=*` / `cat=Default` stay `*`, while literal `"None"` auto-categorizes
    for (fname, xml, cat_opt, expected) in [
        ("upload_hier.nzb", &nzb_movie_hier, None, "movie"),
        ("upload_multi.nzb", &nzb_multi_cat, None, "movie"),
        ("upload_star.nzb", &nzb_movie_hier, Some("*"), "*"),
        ("upload_default.nzb", &nzb_movie_hier, Some("Default"), "*"),
        (
            "upload_none_literal.nzb",
            &nzb_movie_hier,
            Some("None"),
            "movie",
        ),
    ] {
        let nzo_id = engine
            .add_nzb(
                fname,
                xml.as_bytes(),
                AddJobOptions {
                    category: cat_opt.map(Into::into),
                    ..Default::default()
                },
            )
            .await;
        assert_eq!(
            engine.job(&nzo_id).category,
            expected,
            "upload case {fname} (cat={cat_opt:?})"
        );
    }

    // 5. Async URL fetch with `Category_ID: MOVIEHD` resolves to `movie`
    let async_id = engine
        .enqueue_add_url_async(
            srv.url("/catid-movie"),
            AddJobOptions {
                name: Some("AsyncCatIdMovie".into()),
                ..Default::default()
            },
        )
        .unwrap();
    let async_job = wait_for_job_where(&engine, &async_id, |j| j.status == JobStatus::Queued).await;
    assert_eq!(async_job.category, "movie");

    // 4, 6–9. Synchronous URL fetch header precedence, wire order, duplicate header, and fallback subcases
    struct UrlCatCase {
        path: &'static str,
        name: &'static str,
        cat: Option<&'static str>,
        rss_cat: Option<&'static str>,
        expected: &'static str,
    }
    let url_cases = [
        // 4. `cat=*` + mapped `X-DNZB-Category` -> `movie`; unmapped stays `*`; `cat=Default` stays `*`
        UrlCatCase {
            path: "/dnzb-movie",
            name: "UrlDnzbMovie",
            cat: Some("*"),
            rss_cat: None,
            expected: "movie",
        },
        UrlCatCase {
            path: "/unmapped-hdr-falls-through",
            name: "UrlUnmappedStar",
            cat: Some("*"),
            rss_cat: None,
            expected: "*",
        },
        UrlCatCase {
            path: "/hdr-beats-filename-prefix",
            name: "UrlExplicitDefault",
            cat: Some("Default"),
            rss_cat: None,
            expected: "*",
        },
        // 6. Unmapped header with omitted `cat` falls through to NZB `<meta>` (`movie`) or default (`*`)
        UrlCatCase {
            path: "/unmapped-hdr-falls-through",
            name: "UrlFallthrough",
            cat: None,
            rss_cat: None,
            expected: "movie",
        },
        UrlCatCase {
            path: "/unmapped-hdr-to-default",
            name: "UrlDefault",
            cat: None,
            rss_cat: None,
            expected: "*",
        },
        // 7. RSS feed / rule category beats `X-DNZB-Category` header on URL fetch
        UrlCatCase {
            path: "/dnzb-movie",
            name: "UrlRssWins",
            cat: None,
            rss_cat: Some("movies"),
            expected: "movies",
        },
        // 8. Wire arrival order for `Category_ID` / `X-DNZB-Category` + first-value-per-header rule
        UrlCatCase {
            path: "/wire-catid-first",
            name: "UrlWireCatIdFirst",
            cat: None,
            rss_cat: None,
            expected: "movies",
        },
        UrlCatCase {
            path: "/wire-dnzb-first",
            name: "UrlWireDnzbFirst",
            cat: None,
            rss_cat: None,
            expected: "tv",
        },
        UrlCatCase {
            path: "/dup-catid-unrecognized-dnzb-tv",
            name: "UrlDupHeaders",
            cat: None,
            rss_cat: None,
            expected: "tv",
        },
        // 9. Matched header beats `{{cat}}` filename prefix; unmapped header falls through to `{{cat}}`
        UrlCatCase {
            path: "/hdr-beats-filename-prefix",
            name: "UrlHdrBeatsPrefix",
            cat: None,
            rss_cat: None,
            expected: "movies",
        },
        UrlCatCase {
            path: "/unmapped-hdr-falls-to-filename-prefix",
            name: "UrlUnmappedHdrPrefix",
            cat: None,
            rss_cat: None,
            expected: "tv",
        },
    ];

    for c in url_cases {
        let out = engine
            .add_nzb_url(
                &srv.url(c.path),
                AddJobOptions {
                    name: Some(c.name.into()),
                    category: c.cat.map(Into::into),
                    rss_feed_cat: c.rss_cat.map(Into::into),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            engine.job(&out.nzo_ids[0]).category,
            c.expected,
            "URL case {} ({})",
            c.name,
            c.path
        );
    }
}

#[tokio::test]
async fn rss_preview_matches_actual_enqueue_category_resolution() {
    let nzb1 = make_category_nzb(&["Unmapped > Misc"], "rss-item1").into_bytes();
    let nzb2 = make_category_nzb(&["Unmapped > Misc"], "rss-item2").into_bytes();
    let srv_port = Arc::new(AtomicUsize::new(0));
    let srv_port_cb = Arc::clone(&srv_port);

    let srv = MockHttpTestServer::spawn(move |req| match req.path() {
        "/feed.xml" => {
            let port = srv_port_cb.load(Ordering::SeqCst);
            let rss_xml = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                 <rss version=\"2.0\">\n\
                   <channel>\n\
                     <title>Test Feed</title>\n\
                     <item>\n\
                       <title>Clip One 1080p</title>\n\
                       <guid>guid-item-1</guid>\n\
                       <link>http://127.0.0.1:{port}/nzb-1.nzb</link>\n\
                       <category>MOVIE &gt; HD</category>\n\
                     </item>\n\
                     <item>\n\
                       <title>Clip Two Misc</title>\n\
                       <guid>guid-item-2</guid>\n\
                       <link>http://127.0.0.1:{port}/nzb-2.nzb</link>\n\
                       <category>Unmapped &gt; Misc</category>\n\
                     </item>\n\
                   </channel>\n\
                 </rss>"
            );
            MockHttpResponse::ok("application/rss+xml", rss_xml)
        }
        "/nzb-1.nzb" => MockHttpResponse::ok("application/x-nzb", nzb1.clone()),
        "/nzb-2.nzb" => MockHttpResponse::ok("application/x-nzb", nzb2.clone()),
        _ => MockHttpResponse::ok("text/plain", "not found"),
    })
    .await;
    srv_port.store(srv.port() as usize, Ordering::SeqCst);

    let feed = make_accept_all_feed("preview_parity", srv.url("/feed.xml"));
    let engine = TestEngine::builder()
        .no_proxy_loopback()
        .configure(|cfg| {
            cfg.categories = vec![
                CategoryConfig::default(),
                CategoryConfig {
                    aliases: Vec::new(),
                    name: "movie".into(),
                    order: 0,
                    dir: "MOVIE".into(),
                    pp: Some(PostProcessLevel::Repair),
                    priority: Some(Priority::High),
                    script: Some("notify-movie.sh".into()),
                    groups: vec![],
                },
            ];
            cfg.rss_feeds = vec![feed.clone()];
        })
        .build();

    let preview = engine.preview_rss_feed(&feed).await.unwrap();
    assert_eq!(preview.items.len(), 2);
    assert_eq!(preview.items[0].title, "Clip One 1080p");
    assert_eq!(
        preview.items[0].effective_category.as_deref(),
        Some("movie")
    );
    assert_eq!(
        preview.items[0].effective_pp,
        Some(PostProcessLevel::Repair.as_i32())
    );
    assert_eq!(preview.items[0].effective_priority.as_deref(), Some("High"));
    assert_eq!(
        preview.items[0].effective_script.as_deref(),
        Some("notify-movie.sh")
    );
    assert_eq!(preview.items[1].title, "Clip Two Misc");
    assert_eq!(preview.items[1].effective_category, None);
    assert_eq!(preview.items[1].effective_pp, None);
    assert_eq!(preview.items[1].effective_priority, None);
    assert_eq!(preview.items[1].effective_script, None);

    let mut nzb_first = feed.clone();
    nzb_first.category_source = nzbrush_core::config::RssCategorySource::NzbFirst;
    let fallback = engine.preview_rss_feed(&nzb_first).await.unwrap();
    assert_eq!(
        fallback.items[0].effective_category.as_deref(),
        Some("movie")
    );
    nzb_first.category_source = nzbrush_core::config::RssCategorySource::NzbOnly;
    nzb_first.category = Some("movie".into());
    let no_feed = engine.preview_rss_feed(&nzb_first).await.unwrap();
    assert_eq!(no_feed.items[0].effective_category, None);

    let poll = engine.poll_rss(true).await.unwrap();
    assert_eq!(poll.items_enqueued.len(), 2, "poll report: {poll:?}");
    let job1 = engine.job(&poll.items_enqueued[0].2);
    let job2 = engine.job(&poll.items_enqueued[1].2);
    assert_eq!(job1.name, "Clip One 1080p");
    assert_eq!(job1.category, "movie");
    assert_eq!(
        preview.items[0].effective_category.as_deref(),
        Some(job1.category.as_str())
    );
    assert_eq!(preview.items[0].effective_pp, Some(job1.pp_level.as_i32()));
    assert_eq!(
        preview.items[0].effective_priority.as_deref(),
        Some(job1.priority.label())
    );
    assert_eq!(
        preview.items[0].effective_script.as_deref(),
        Some(job1.script.as_str())
    );
    assert_eq!(job2.name, "Clip Two Misc");
    assert_eq!(job2.category, "*");
}

#[tokio::test]
async fn watch_scan_caches_corrupt_deflate_zip_and_pre_script_config_error_as_rejected() {
    async fn assert_watch_rejection_cached(
        engine: &NzbEngine,
        target: &Path,
        err_substr: Option<&str>,
    ) {
        let scan1 = engine.scan_watch_dir(true).await.unwrap();
        assert_eq!(scan1.skipped_in_progress, vec![target.to_path_buf()]);
        assert!(scan1.failed_files.is_empty());

        let scan2 = engine.scan_watch_dir(true).await.unwrap();
        assert_eq!(scan2.failed_files.len(), 1, "scan2 report: {scan2:?}");
        assert_eq!(scan2.failed_files[0].0, target);
        assert!(scan2.enqueued_jobs.is_empty());
        if let Some(sub) = err_substr {
            assert!(scan2.failed_files[0].1.contains(sub));
        }

        for scan_idx in 3..=4 {
            let scan = engine.scan_watch_dir(true).await.unwrap();
            assert!(
                scan.failed_files.is_empty() && scan.skipped_in_progress.is_empty(),
                "{} must stay cached as rejected on scan {scan_idx}: {scan:?}",
                target.display()
            );
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let watch_dir = tmp.path().join("watch");
    std::fs::create_dir_all(&watch_dir).unwrap();

    // 1. Corrupt-deflate `.zip` fails once on the ingest pass and is cached as rejected.
    let engine = TestEngine::at(tmp.path().join("data1"))
        .configure(|cfg| cfg.watch_dir = Some(watch_dir.clone()))
        .build();
    let corrupt_zip_path = watch_dir.join("corrupt_deflate.zip");
    std::fs::write(&corrupt_zip_path, build_corrupt_deflate_zip_bytes()).unwrap();
    assert_watch_rejection_cached(&engine, &corrupt_zip_path, None).await;

    // 2. Watch file failing `pre_script` with `NzbError::Config` is also cached until touched.
    let watch_dir2 = tmp.path().join("watch2");
    std::fs::create_dir_all(&watch_dir2).unwrap();
    let engine2 = TestEngine::at(tmp.path().join("data2"))
        .configure(|cfg| {
            cfg.watch_dir = Some(watch_dir2.clone());
            cfg.pre_script = Some("missing.sh".into());
            cfg.script_dir = None;
        })
        .build();
    let valid_nzb = make_watch_nzb("watch", "watch-pre-err");
    let pre_err_path = watch_dir2.join("pre_script_cfg_err.nzb");
    std::fs::write(&pre_err_path, &valid_nzb).unwrap();
    assert_watch_rejection_cached(&engine2, &pre_err_path, Some("script_dir")).await;

    // Touching/modifying the file on disk invalidates the rejection cache so it retries once.
    let mut touched = valid_nzb;
    touched.push(b'\n');
    std::fs::write(&pre_err_path, touched).unwrap();
    assert_watch_rejection_cached(&engine2, &pre_err_path, Some("script_dir")).await;
}

#[tokio::test]
async fn add_nzb_url_redacts_secrets_from_persisted_job_source_origin() {
    let body = make_watch_nzb("sync", "sync-origin-redact");
    let srv =
        MockHttpTestServer::spawn(move |_| MockHttpResponse::ok("application/x-nzb", body.clone()))
            .await;

    let engine = TestEngine::builder().no_proxy_loopback().build();
    let out = engine
        .add_nzb_url(
            &srv.url("/valid.nzb?apikey=SyncSecretKey777"),
            AddJobOptions {
                source_kind: "rss".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(out.accepted);
    let job = engine.job(&out.nzo_ids[0]);
    assert!(
        !job.source.origin.contains("SyncSecretKey777"),
        "sync add_nzb_url must redact API key in job.source.origin: {}",
        job.source.origin
    );
    assert!(
        job.source.origin.starts_with("http://127.0.0.1:"),
        "job.source.origin must preserve http:// URL prefix for script URL env var: {}",
        job.source.origin
    );
}

#[cfg(unix)]
#[tokio::test]
async fn watch_scan_readonly_dir_ingests_file_once_without_duplicates() {
    let tmp = tempfile::tempdir().unwrap();
    let watch_dir = tmp.path().join("watch_ro");
    std::fs::create_dir_all(&watch_dir).unwrap();
    let nzb_path = watch_dir.join("readonly.nzb");
    std::fs::write(&nzb_path, make_watch_nzb("ReadOnlyJob", "ro-seg-1")).unwrap();

    let engine = TestEngine::at(tmp.path().join("data"))
        .configure(|cfg| {
            cfg.watch_dir = Some(watch_dir.clone());
        })
        .build();

    let _guard = RestoreDirModeOnDrop::set_read_only(&watch_dir);

    let mut total_enqueued = 0usize;
    let mut scan_reports = Vec::new();
    for _ in 0..5 {
        let rep = engine.scan_watch_dir(true).await.unwrap();
        total_enqueued += rep.enqueued_jobs.len();
        scan_reports.push(rep);
    }

    assert_eq!(
        total_enqueued, 1,
        "read-only watch file must be enqueued exactly once across 5 scans: {scan_reports:?}"
    );
    assert_eq!(scan_reports[0].skipped_in_progress, vec![nzb_path]);
    assert_eq!(scan_reports[1].enqueued_jobs.len(), 1);
    assert!(scan_reports[1].removed_files.is_empty());
    for (idx, rep) in scan_reports.iter().enumerate().skip(2) {
        assert!(
            rep.enqueued_jobs.is_empty()
                && rep.skipped_in_progress.is_empty()
                && rep.failed_files.is_empty(),
            "scan {} must skip already-ingested unremovable file: {rep:?}",
            idx + 1
        );
    }
    assert_eq!(engine.store.list_active_jobs().unwrap().len(), 1);
}

#[cfg(unix)]
#[tokio::test]
async fn watch_scan_atomic_claim_preserves_same_name_replacement_during_pre_script() {
    let tmp = tempfile::tempdir().unwrap();
    let watch_dir = tmp.path().join("watch");
    let script_dir = tmp.path().join("scripts");
    std::fs::create_dir_all(&watch_dir).unwrap();

    let staged_b = tmp.path().join("staged_job_b.nzb");
    let flag_file = tmp.path().join("replaced_once.flag");
    std::fs::write(&staged_b, make_watch_nzb("JobB", "replace-seg-b")).unwrap();

    write_executable_script(
        &script_dir.join("replace_watch.sh"),
        &format!(
            "#!/bin/sh\n\
             if [ ! -f \"{flag}\" ]; then\n\
               touch \"{flag}\"\n\
               cp \"{staged}\" \"{watch}/.incoming_b.tmp\"\n\
               mv \"{watch}/.incoming_b.tmp\" \"{watch}/download.nzb\"\n\
             fi\n\
             echo 1\n",
            flag = flag_file.display(),
            staged = staged_b.display(),
            watch = watch_dir.display(),
        ),
    );

    let engine = TestEngine::at(tmp.path().join("data"))
        .configure(|cfg| {
            cfg.watch_dir = Some(watch_dir.clone());
            cfg.script_dir = Some(script_dir);
            cfg.pre_script = Some("replace_watch.sh".into());
        })
        .build();

    let nzb_path = watch_dir.join("download.nzb");
    std::fs::write(&nzb_path, make_watch_nzb("JobA", "replace-seg-a")).unwrap();

    let scan1 = engine.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan1.skipped_in_progress, vec![nzb_path.clone()]);

    let scan2 = engine.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan2.enqueued_jobs.len(), 1, "scan2 report: {scan2:?}");
    assert!(
        nzb_path.exists(),
        "concurrently replaced download.nzb (JobB) must NOT be deleted when JobA completes"
    );

    let scan3 = engine.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan3.skipped_in_progress, vec![nzb_path.clone()]);

    let scan4 = engine.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan4.enqueued_jobs.len(), 1, "scan4 report: {scan4:?}");
    assert!(
        !nzb_path.exists(),
        "JobB file should be removed after ingest"
    );

    assert_eq!(
        sorted_active_job_names(&engine),
        vec!["JobA".to_string(), "JobB".to_string()]
    );
}

#[cfg(unix)]
#[tokio::test]
async fn watch_scan_retains_multi_nzb_container_on_partial_transient_failure_and_retries_only_failed(
) {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let watch_dir = tmp.path().join("watch");
    let script_dir = tmp.path().join("scripts");
    std::fs::create_dir_all(&watch_dir).unwrap();

    let builder = TestEngine::at(tmp.path().join("data"));
    let download_dir = builder.config_ref().download_dir.clone();
    std::fs::create_dir_all(&download_dir).unwrap();
    let _dl_guard = RestoreDirModeOnDrop::guard(download_dir.clone());

    let seen_first = tmp.path().join("seen_first.flag");
    let locked_once = tmp.path().join("locked_once.flag");
    write_executable_script(
        &script_dir.join("flip_dl_ro.sh"),
        &format!(
            "#!/bin/sh\n\
             if [ ! -f \"{first}\" ]; then\n\
               touch \"{first}\"\n\
             elif [ ! -f \"{locked}\" ]; then\n\
               touch \"{locked}\"\n\
               chmod 0555 \"{dl}\"\n\
             fi\n\
             echo 1\n",
            first = seen_first.display(),
            locked = locked_once.display(),
            dl = download_dir.display(),
        ),
    );

    let engine = builder
        .configure(|cfg| {
            cfg.watch_dir = Some(watch_dir.clone());
            cfg.script_dir = Some(script_dir);
            cfg.pre_script = Some("flip_dl_ro.sh".into());
        })
        .build();

    let nzb_a = make_watch_nzb("BatchAlpha", "batch-seg-a");
    let nzb_b = make_watch_nzb("BatchBeta", "batch-seg-b");
    let batch_zip = watch_dir.join("batch.zip");
    std::fs::write(
        &batch_zip,
        build_stored_zip(&[("a.nzb", &nzb_a), ("b.nzb", &nzb_b)]),
    )
    .unwrap();

    let scan1 = engine.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan1.skipped_in_progress, vec![batch_zip.clone()]);

    let scan2 = engine.scan_watch_dir(true).await.unwrap();
    // Restore write permission immediately before asserting so subsequent scans and cleanup work.
    std::fs::set_permissions(download_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    assert_eq!(
        scan2.enqueued_jobs.len(),
        1,
        "a.nzb should enqueue before b.nzb fails transiently: {scan2:?}"
    );
    assert_eq!(scan2.failed_files.len(), 1, "scan2 report: {scan2:?}");
    assert!(
        scan2.removed_files.is_empty(),
        "batch.zip must NOT be removed when b.nzb hit a transient error: {scan2:?}"
    );
    assert!(
        batch_zip.exists(),
        "batch.zip must remain on disk for retry after partial transient failure"
    );

    // After transient condition clears, two-pass retry ingests only b.nzb and removes batch.zip.
    let scan3 = engine.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan3.skipped_in_progress, vec![batch_zip.clone()]);

    let scan4 = engine.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan4.enqueued_jobs.len(), 1, "scan4 report: {scan4:?}");
    assert!(scan4.failed_files.is_empty(), "scan4 report: {scan4:?}");
    assert_eq!(scan4.removed_files, vec![batch_zip.clone()]);
    assert!(
        !batch_zip.exists(),
        "batch.zip must be removed once complete"
    );

    assert_eq!(
        sorted_active_job_names(&engine),
        vec!["BatchAlpha".to_string(), "BatchBeta".to_string()],
        "a.nzb must not be duplicated when retrying b.nzb"
    );
}

#[tokio::test]
async fn rss_empty_first_poll_initializes_feed_while_failed_first_poll_still_seeds() {
    let empty_feed_state = Arc::new(Mutex::new((
        "200 OK",
        r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>Empty</title></channel></rss>"#.to_string(),
    )));
    let failed_feed_state = Arc::new(Mutex::new((
        "500 Internal Server Error",
        "Internal Server Error".to_string(),
    )));

    let empty_srv = Arc::clone(&empty_feed_state);
    let failed_srv = Arc::clone(&failed_feed_state);
    let srv = MockHttpTestServer::spawn(move |req| match req.path() {
        "/empty.xml" => {
            let (st, xml) = empty_srv.lock().clone();
            MockHttpResponse::status(st, "application/rss+xml", xml)
        }
        "/failed.xml" => {
            let (st, xml) = failed_srv.lock().clone();
            MockHttpResponse::status(st, "application/rss+xml", xml)
        }
        p if p.starts_with("/nzb/") => {
            let id = p.trim_start_matches("/nzb/").trim_end_matches(".nzb");
            MockHttpResponse::ok("application/x-nzb", make_watch_nzb(id, id))
        }
        _ => MockHttpResponse::status("404 Not Found", "text/plain", "not found"),
    })
    .await;

    let port = srv.port();
    let make_rss_xml = |items: &[(&str, &str)]| {
        let mut xml = String::from(
            r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>Feed</title>"#,
        );
        for (guid, title) in items {
            xml.push_str(&format!(
                "<item><title>{title}</title><guid>{guid}</guid><link>http://127.0.0.1:{port}/nzb/{guid}.nzb</link></item>"
            ));
        }
        xml.push_str("</channel></rss>");
        xml
    };

    // Case 1: valid empty first poll marks the feed initialized so Poll 2 enqueues E01 immediately.
    let tmp = tempfile::tempdir().unwrap();
    let engine1 = TestEngine::at(tmp.path().join("data1"))
        .no_proxy_loopback()
        .configure(|cfg| {
            cfg.rss_feeds = vec![make_accept_all_feed("empty_first", srv.url("/empty.xml"))];
        })
        .build();

    let p1 = engine1.poll_rss(false).await.unwrap();
    assert!(p1.items_enqueued.is_empty() && p1.feeds_failed.is_empty());

    *empty_feed_state.lock() = ("200 OK", make_rss_xml(&[("e01", "Episode E01")]));
    let feed_cfg = engine1.config_snapshot().rss_feeds[0].clone();
    let preview = engine1.preview_rss_feed(&feed_cfg).await.unwrap();
    assert_eq!(preview.items.len(), 1);
    assert_eq!(
        preview.items[0].decision, "matched",
        "preview after empty first poll must report matched, not initial_skip_matched: {preview:?}"
    );
    let p2 = engine1.poll_rss(false).await.unwrap();
    assert_eq!(
        p2.items_enqueued.len(),
        1,
        "E01 on poll 2 after empty first poll must be enqueued, not skipped as seen: {p2:?}"
    );
    assert_eq!(p2.items_enqueued[0].1, "Episode E01");

    let p3 = engine1.poll_rss(false).await.unwrap();
    assert!(
        p3.items_enqueued.is_empty(),
        "E01 must not re-enqueue on poll 3: {p3:?}"
    );

    *empty_feed_state.lock() = (
        "200 OK",
        make_rss_xml(&[("e01", "Episode E01"), ("e02", "Episode E02")]),
    );
    let p4 = engine1.poll_rss(false).await.unwrap();
    assert_eq!(
        p4.items_enqueued.len(),
        1,
        "E02 must enqueue on poll 4: {p4:?}"
    );
    assert_eq!(p4.items_enqueued[0].1, "Episode E02");

    // Case 2: HTTP 500 on first poll must NOT mark feed initialized; Poll 2 still safely seeds E00.
    let engine2 = TestEngine::at(tmp.path().join("data2"))
        .no_proxy_loopback()
        .configure(|cfg| {
            cfg.rss_feeds = vec![make_accept_all_feed("failed_first", srv.url("/failed.xml"))];
        })
        .build();

    let f1 = engine2.poll_rss(false).await.unwrap();
    assert_eq!(
        f1.feeds_failed.len(),
        1,
        "poll 1 should fail with HTTP 500: {f1:?}"
    );
    assert!(f1.items_enqueued.is_empty());

    *failed_feed_state.lock() = ("200 OK", make_rss_xml(&[("f00", "Backlog E00")]));
    let f2 = engine2.poll_rss(false).await.unwrap();
    assert!(
        f2.items_enqueued.is_empty() && f2.feeds_failed.is_empty(),
        "poll 2 after failed poll 1 must still seed E00 as seen without downloading: {f2:?}"
    );

    *failed_feed_state.lock() = (
        "200 OK",
        make_rss_xml(&[("f00", "Backlog E00"), ("f01", "New E01")]),
    );
    let f3 = engine2.poll_rss(false).await.unwrap();
    assert_eq!(
        f3.items_enqueued.len(),
        1,
        "poll 3 must enqueue New E01: {f3:?}"
    );
    assert_eq!(f3.items_enqueued[0].1, "New E01");
}

#[tokio::test]
async fn watch_scan_recovers_orphaned_claim_files_after_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let watch_dir = tmp.path().join("watch");
    std::fs::create_dir_all(&watch_dir).unwrap();

    // Orphaned claim whose original path is unoccupied + orphaned claim whose original path
    // is already occupied by a newer external file of the same name.
    let orphan_unoccupied =
        watch_dir.join(".nzbrush_claim_0123456789abcdef0123456789abcdef_orphan.nzb");
    let orphan_occupied =
        watch_dir.join(".nzbrush_claim_fedcba9876543210fedcba9876543210_occupied.nzb");
    let newer_occupied = watch_dir.join("occupied.nzb");

    std::fs::write(
        orphan_unoccupied,
        make_watch_nzb("OrphanUnoccupied", "seg-u"),
    )
    .unwrap();
    std::fs::write(orphan_occupied, make_watch_nzb("OrphanOccupied", "seg-o1")).unwrap();
    std::fs::write(newer_occupied, make_watch_nzb("NewerOccupied", "seg-o2")).unwrap();

    let engine = TestEngine::at(tmp.path().join("data"))
        .configure(|cfg| {
            cfg.watch_dir = Some(watch_dir.clone());
        })
        .build();

    let report = engine.scan_watch_dir(false).await.unwrap();
    assert!(report.failed_files.is_empty(), "report: {report:?}");
    assert_eq!(report.enqueued_jobs.len(), 3, "report: {report:?}");

    assert_eq!(
        sorted_active_job_names(&engine),
        vec![
            "NewerOccupied".to_string(),
            "OrphanOccupied".to_string(),
            "OrphanUnoccupied".to_string(),
        ]
    );

    let leftover_claims: Vec<_> = std::fs::read_dir(watch_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".nzbrush_claim_")
        })
        .collect();
    assert!(
        leftover_claims.is_empty(),
        "no .nzbrush_claim_* files should remain: {leftover_claims:?}"
    );
}

#[test]
fn rss_poll_defaults_and_overrides() {
    let mut f: RssFeedConfig =
        serde_json::from_str(r#"{"name":"old","uri":"https://example.test/rss"}"#).unwrap();
    assert!(f.skip_first_poll());
    assert_eq!(f.interval_secs(1800), 1800);
    f.download_initial = true;
    f.poll_minutes = 15;
    assert!(!f.skip_first_poll());
    assert_eq!(f.interval_secs(1800), 900);
    f.download_initial = false;
    f.is_cart = true;
    assert!(!f.skip_first_poll());
}

#[tokio::test]
async fn rss_source_override_prioritizes_feed_or_nzb() {
    use nzbrush_core::config::RssCategorySource::*;
    for (i, (source, expected)) in [
        (FeedFirst, "film"),
        (NzbFirst, "show"),
        (FeedOnly, "film"),
        (NzbOnly, "show"),
    ]
    .into_iter()
    .enumerate()
    {
        let engine = TestEngine::builder()
            .configure(|cfg| {
                cfg.categories = ["film", "show"]
                    .into_iter()
                    .map(|name| CategoryConfig {
                        name: name.into(),
                        ..Default::default()
                    })
                    .collect();
            })
            .build();
        let xml = make_category_nzb(&["show"], "rss-source");
        let id = engine
            .add_nzb(
                &format!("item{i}.nzb"),
                &xml,
                AddJobOptions {
                    rss_feed_cat: Some("film".into()),
                    rss_entry_cat: Some("film".into()),
                    rss_category_source: source,
                    ..Default::default()
                },
            )
            .await;
        assert_eq!(engine.job(&id).category, expected);
    }
}

#[test]
fn rss_media_candidate_scores_respect_zero_and_disabled_grouping() {
    let mut feed = make_accept_all_feed("tv", "https://example.org/rss".into());
    let title = "Show.S01E02.1080p";
    feed.dupe_score = -10;
    assert_eq!(
        crate::rss::media_candidate(&feed, title, Some(0)),
        (None, 0)
    );
    feed.dupe_by_media = true;
    let (key, score) = crate::rss::media_candidate(&feed, title, Some(0));
    assert!(key.is_some());
    assert_eq!(score, -10);
    feed.filters[0].dupe_score = Some(0);
    assert_eq!(
        crate::rss::media_candidate(&feed, "Show.S01E02.720p", Some(0)),
        (key, 0)
    );
    assert_eq!(crate::rss::media_candidate(&feed, "", Some(0)), (None, 0));
}

#[tokio::test]
async fn reshape_paused_queue_preserves_all_files_and_rejects_unsafe_edits() {
    let engine = TestEngine::new_default();
    let xml = NzbFixtureBuilder::new("Episodes")
        .file("a.mp4", &[1u8; 512], 512)
        .file("b.mp4", &[2u8; 512], 512)
        .build()
        .into_xml_and_bodies()
        .0;
    let id = engine
        .add_nzb("Episodes.nzb", xml.as_bytes(), AddJobOptions::default())
        .await;
    let input = std::slice::from_ref(&id);
    assert!(engine.reshape_queue(input, Some(&[1])).is_err());
    engine.pause_job(&id).unwrap();
    assert!(engine.reshape_queue(input, Some(&[0, 1])).is_err());
    assert_eq!(engine.get_job_files(&id).unwrap().len(), 2);
    let pair = engine.reshape_queue(input, Some(&[1])).unwrap();
    assert_eq!(pair.len(), 2);
    assert!(engine.store.get_job(&id).unwrap().is_none());
    assert_eq!(engine.get_job_files(&pair[1]).unwrap()[0].filename, "b.mp4");
    let merged = engine.reshape_queue(&pair, None).unwrap();
    assert_eq!(merged.len(), 1);
    assert_eq!(engine.job(&merged[0]).status, JobStatus::Paused);
    assert_eq!(engine.get_job_files(&merged[0]).unwrap().len(), 2);
    assert!(engine.queue_repair().unwrap().recovered_orphans.is_empty());
    let xml = NzbFixtureBuilder::new("Unsafe")
        .file("a.mkv", &[0u8; 512], 512)
        .file("a.par2", &[1u8; 512], 512)
        .build()
        .into_xml_and_bodies()
        .0;
    let id = engine
        .add_nzb("Unsafe.nzb", xml.as_bytes(), AddJobOptions::default())
        .await;
    engine.pause_job(&id).unwrap();
    assert!(engine
        .reshape_queue(std::slice::from_ref(&id), Some(&[0]))
        .is_err());
    assert!(engine.job(&id).work_dir.join("__nzbrush_job.nzb").exists());
}

#[tokio::test]
async fn rss_source_override_matches_tags_and_groups_before_feed_and_preserves_rule() {
    use nzbrush_core::config::RssCategorySource::*;
    for (source, tag, group, rule, expected) in [
        (NzbFirst, true, true, None, "show"),
        (NzbOnly, false, true, None, "news"),
        (NzbFirst, false, true, None, "news"),
        (NzbOnly, false, false, None, "*"),
        (NzbFirst, false, false, None, "film"),
        (NzbOnly, true, true, Some("chosen"), "chosen"),
        (NzbFirst, true, true, Some("chosen"), "chosen"),
        (FeedOnly, true, true, None, "film"),
    ] {
        let engine = TestEngine::builder()
            .configure(|cfg| {
                cfg.categories = ["film", "show", "news", "chosen"]
                    .into_iter()
                    .map(|name| CategoryConfig {
                        name: name.into(),
                        groups: if group && name == "news" {
                            vec!["alt.binaries.test".into()]
                        } else {
                            vec![]
                        },
                        ..Default::default()
                    })
                    .collect();
            })
            .build();
        let xml = NzbFixtureBuilder::new("rss")
            .meta("category", "unmatched")
            .meta("tag", if tag { "show" } else { "unmatched" })
            .file("sample.mp4", &[1u8; 512], 512)
            .build()
            .into_xml_and_bodies()
            .0;
        let id = engine
            .add_nzb(
                "item.nzb",
                xml.as_bytes(),
                AddJobOptions {
                    rss_rule_cat: rule.map(Into::into),
                    rss_feed_cat: Some("film".into()),
                    rss_entry_cat: Some("film".into()),
                    rss_category_source: source,
                    ..Default::default()
                },
            )
            .await;
        assert_eq!(
            engine.job(&id).category,
            expected,
            "{source:?} tag={tag} group={group} rule={rule:?}"
        );
    }
}
