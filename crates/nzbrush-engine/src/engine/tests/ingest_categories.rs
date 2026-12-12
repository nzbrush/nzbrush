use super::*;

#[tokio::test]
async fn enqueue_add_url_async_returns_immediately_on_silent_server_with_fetching_placeholder() {
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // Accept TCP connections and hold them silent without sending bytes.
    let srv = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            held.push(sock);
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.proxy.no_proxy = vec!["127.0.0.1".into()];
    let engine = NzbEngine::new(cfg).unwrap();

    let url = format!("http://127.0.0.1:{port}/slow.nzb?apikey=SilentSecret999");
    let t0 = Instant::now();
    let nzo_id = engine
        .enqueue_add_url_async(url, AddJobOptions::default())
        .unwrap();
    let elapsed = t0.elapsed();

    assert!(
        elapsed < Duration::from_millis(100),
        "enqueue_add_url_async must return immediately; elapsed={elapsed:?}"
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
    srv.abort();
}

#[tokio::test]
async fn enqueue_add_url_async_404_and_malformed_nzb_record_redacted_failed_history() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if req.starts_with("GET /missing.nzb") {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found".to_string()
                } else {
                    let body = "<html>not a valid nzb</html>";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/x-nzb\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    )
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.proxy.no_proxy = vec!["127.0.0.1".into()];
    let engine = NzbEngine::new(cfg).unwrap();

    // 1. HTTP 404 URL with secret query parameter
    let nzo_404 = engine
        .enqueue_add_url_async(
            format!("http://127.0.0.1:{port}/missing.nzb?apikey=SecretKey404"),
            AddJobOptions::default(),
        )
        .unwrap();

    let mut hist_404 = None;
    for _ in 0..100 {
        if let Some(h) = engine.store.get_history_item(&nzo_404).unwrap() {
            hist_404 = Some(h);
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let hist_404 = hist_404.expect("404 URL fetch must record Failed history entry");
    assert_eq!(hist_404.nzo_id, nzo_404);
    assert_eq!(hist_404.status, "Failed");
    assert!(
        hist_404.fail_message.starts_with("URL Fetching failed;"),
        "unexpected 404 fail_message: {}",
        hist_404.fail_message
    );
    assert!(
        !hist_404.fail_message.contains("SecretKey404"),
        "API key must be redacted in fail_message: {}",
        hist_404.fail_message
    );
    assert!(
        hist_404.fail_message.contains("apikey=**********"),
        "API key should be masked in fail_message: {}",
        hist_404.fail_message
    );
    assert!(
        engine.store.get_job(&nzo_404).unwrap().is_none(),
        "failed URL placeholder must be removed from jobs table"
    );
    assert!(!hist_404.stage_log.is_empty());

    // 2. HTTP 200 with malformed / empty NZB payload
    let nzo_bad = engine
        .enqueue_add_url_async(
            format!("http://127.0.0.1:{port}/broken.nzb?apikey=SecretKeyBad"),
            AddJobOptions::default(),
        )
        .unwrap();

    let mut hist_bad = None;
    for _ in 0..100 {
        if let Some(h) = engine.store.get_history_item(&nzo_bad).unwrap() {
            hist_bad = Some(h);
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let hist_bad = hist_bad.expect("malformed NZB fetch must record Failed history entry");
    assert_eq!(hist_bad.nzo_id, nzo_bad);
    assert_eq!(hist_bad.status, "Failed");
    assert!(
        hist_bad
            .fail_message
            .starts_with("URL Fetching failed; Empty NZB file broken.nzb"),
        "unexpected malformed NZB fail_message: {}",
        hist_bad.fail_message
    );
    assert!(
        !hist_bad.fail_message.contains("SecretKeyBad"),
        "API key must not leak in malformed NZB fail_message: {}",
        hist_bad.fail_message
    );
    assert!(
        engine.store.get_job(&nzo_bad).unwrap().is_none(),
        "malformed NZB placeholder must be removed from jobs table"
    );
    let warnings = engine.store.list_warnings().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w.text.contains("URL Fetching failed;") && !w.text.contains("SecretKey")),
        "URL fetch failures must record redacted warnings: {warnings:?}"
    );

    engine.request_shutdown();
    srv.abort();
}

#[tokio::test]
async fn enqueue_add_url_async_valid_nzb_replaces_placeholder_under_same_nzo_id() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let valid_nzb = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="poster@example.com" date="1700000000" subject="Release [1/1] - &quot;movie.mkv&quot; yEnc (1/2)">
<groups><group>alt.binaries.test</group></groups>
<segments>
  <segment bytes="512" number="1">seg1@asyncurl.test</segment>
  <segment bytes="512" number="2">seg2@asyncurl.test</segment>
</segments>
  </file>
</nzb>"#;
    let body_bytes = valid_nzb.as_bytes().to_vec();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let body = body_bytes.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/x-nzb\r\n\
                     Content-Disposition: attachment; filename=\"release.nzb\"\r\n\
                     X-DNZB-Name: AsyncFetchedMovie\r\n\
                     X-DNZB-Category: movies\r\n\
                     X-DNZB-Password: HeaderPass123\r\n\
                     Content-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.flush().await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.proxy.no_proxy = vec!["127.0.0.1".into()];
    cfg.nzb_backup_dir = Some(tmp.path().join("backup"));
    cfg.categories.push(CategoryConfig {
        name: "movies".into(),
        ..Default::default()
    });
    let engine = NzbEngine::new(cfg).unwrap();

    let nzo_id = engine
        .enqueue_add_url_async(
            format!("http://127.0.0.1:{port}/getnzb?id=42&apikey=ValidUrlSecret"),
            AddJobOptions::default(),
        )
        .unwrap();

    let mut populated = None;
    for _ in 0..100 {
        if let Some(j) = engine.store.get_job(&nzo_id).unwrap() {
            if j.status == JobStatus::Queued {
                populated = Some(j);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let populated = populated.expect("valid URL fetch must replace placeholder with Queued job");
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
        tmp.path()
            .join("backup")
            .join(format!("{nzo_id}.nzb"))
            .is_file(),
        "NZB backup file must be written under the placeholder's nzo_id"
    );

    engine.request_shutdown();
    srv.abort();
}

#[tokio::test]
async fn test_recover_pending_fetches_resumes_and_cleans_legacy_placeholders() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let nzb_body = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="a@b.c" date="1700000000" subject="recovered.bin (1/1)">
<groups><group>alt.binaries.test</group></groups>
<segments>
  <segment bytes="512" number="1">rec-seg1@test</segment>
</segments>
  </file>
</nzb>"#
        .to_vec();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen_secret = Arc::new(AtomicBool::new(false));
    let seen_secret_srv = Arc::clone(&seen_secret);
    let body_clone = nzb_body.clone();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let body = body_clone.clone();
            let flag = Arc::clone(&seen_secret_srv);
            tokio::spawn(async move {
                let mut req = [0u8; 4096];
                let n = sock.read(&mut req).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req[..n]);
                if req_str.contains("apikey=RestartSecret99") {
                    flag.store(true, Ordering::SeqCst);
                }
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/x-nzb\r\n\
                     Content-Disposition: attachment; filename=\"recovered.nzb\"\r\n\
                     Content-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.flush().await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let make_cfg = || {
        let mut cfg = Config::with_base_dir(data_dir.clone());
        cfg.proxy.no_proxy = vec!["127.0.0.1".into()];
        cfg
    };

    // Pre-populate SQLite with:
    // 1) A Fetching placeholder WITH pending_fetches raw URL (simulating restart/SIGKILL mid-fetch)
    // 2) A legacy Fetching placeholder WITHOUT pending_fetches row
    let raw_url = format!("http://127.0.0.1:{port}/dl?id=7&apikey=RestartSecret99");
    let safe_url = redact_url_secrets(&raw_url);
    let nzo_recoverable = "NZBrush_nzo_recover_test_1".to_string();
    let nzo_legacy = "NZBrush_nzo_legacy_test_2".to_string();
    {
        let eng1 = NzbEngine::new(make_cfg()).unwrap();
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
    let eng2 = NzbEngine::new(make_cfg()).unwrap();
    eng2.recover_pending_fetches();

    // Wait for recoverable job to become Paused (preserving paused=true) and legacy job to enter Failed history
    let mut recovered_job = None;
    let mut legacy_failed = false;
    for _ in 0..100 {
        if recovered_job.is_none() {
            if let Some(j) = eng2.store.get_job(&nzo_recoverable).unwrap() {
                if j.status != JobStatus::Fetching {
                    recovered_job = Some(j);
                }
            }
        }
        if !legacy_failed {
            let hist = eng2.store.list_history(false, true, None, None).unwrap();
            if hist
                .iter()
                .any(|h| h.nzo_id == nzo_legacy && h.status == "Failed")
            {
                legacy_failed = true;
            }
        }
        if recovered_job.is_some() && legacy_failed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let job = recovered_job.expect("Fetching placeholder with stored URL must resume on restart");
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
    assert!(
        legacy_failed,
        "legacy Fetching job without raw URL must transition to Failed history"
    );

    eng2.request_shutdown();
    srv.abort();
}

#[tokio::test]
async fn queue_timer_cancellation_and_expiry_preserve_automatic_holds() {
    let tmp = tempfile::tempdir().unwrap();
    let engine = NzbEngine::new(Config::with_base_dir(tmp.path())).unwrap();
    for hold in [&engine.quota_paused, &engine.provider_auth_paused] {
        hold.store(true, Ordering::SeqCst);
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
            assert!(hold.load(Ordering::SeqCst));
            assert!(engine.pause_until.lock().is_none());
            assert_eq!(
                engine.last_pause_reason.lock().as_deref(),
                Some("Automatic hold")
            );
        }
        engine.resume_global().await;
        assert!(!hold.load(Ordering::SeqCst));
    }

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
    let tmp = tempfile::tempdir().unwrap();
    let engine = NzbEngine::new(Config::with_base_dir(tmp.path())).unwrap();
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let make_nzb = |meta_cats: &[&str], mid_suffix: &str| {
        let mut head = String::new();
        for c in meta_cats {
            let escaped = c
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            head.push_str(&format!("    <meta type=\"category\">{escaped}</meta>\n"));
        }
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
               <head>\n{head}  </head>\n\
               <file poster=\"t@cat.test\" date=\"1700000000\" subject='Rel \"a.bin\" yEnc (1/1)'>\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments><segment bytes=\"512\" number=\"1\">m-{mid_suffix}@cat.test</segment></segments>\n\
               </file>\n\
             </nzb>"
        )
    };

    let nzb_movie_hier = make_nzb(&["MOVIE > HD"], "hier");
    let nzb_multi_cat = make_nzb(&["Unmapped > Misc", "MOVIE > HD"], "multi");
    let nzb_unmapped = make_nzb(&["Unmapped > Misc"], "unmapped");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let body_unmapped = nzb_unmapped.clone().into_bytes();
    let body_movie = nzb_movie_hier.clone().into_bytes();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let body_unmapped = body_unmapped.clone();
            let body_movie = body_movie.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (disp_filename, extra_hdr, body) = match path {
                    "/dnzb-movie" => (
                        "item.nzb",
                        "X-DNZB-Category: MOVIE > HD\r\n",
                        body_unmapped,
                    ),
                    "/catid-movie" => ("item.nzb", "Category_ID: MOVIEHD\r\n", body_unmapped),
                    "/unmapped-hdr-falls-through" => {
                        ("item.nzb", "X-DNZB-Category: Other > Unknown\r\n", body_movie)
                    }
                    "/unmapped-hdr-to-default" => (
                        "item.nzb",
                        "X-DNZB-Category: Other > Unknown\r\n",
                        body_unmapped,
                    ),
                    "/wire-catid-first" => (
                        "item.nzb",
                        "Category_ID: movies\r\nX-DNZB-Category: tv\r\n",
                        body_unmapped,
                    ),
                    "/wire-dnzb-first" => (
                        "item.nzb",
                        "X-DNZB-Category: tv\r\nCategory_ID: movies\r\n",
                        body_unmapped,
                    ),
                    "/dup-catid-unrecognized-dnzb-tv" => (
                        "item.nzb",
                        "Category_ID: unrecognized\r\nX-DNZB-Category: tv\r\nCategory_ID: movies\r\n",
                        body_unmapped,
                    ),
                    "/hdr-beats-filename-prefix" => (
                        "{{tv}}clip.nzb",
                        "X-DNZB-Category: movies\r\n",
                        body_unmapped,
                    ),
                    "/unmapped-hdr-falls-to-filename-prefix" => (
                        "{{tv}}clip.nzb",
                        "X-DNZB-Category: Unmapped\r\n",
                        body_unmapped,
                    ),
                    _ => ("item.nzb", "", body_unmapped),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/x-nzb\r\n\
                     Content-Disposition: attachment; filename=\"{disp_filename}\"\r\n\
                     {extra_hdr}\
                     Content-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.flush().await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.proxy.no_proxy = vec!["127.0.0.1".into()];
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
    let engine = NzbEngine::new(cfg).unwrap();

    // 1. Direct upload with `<meta type="category">MOVIE > HD</meta>` and empty `movie.groups`
    let up1 = engine
        .add_nzb_bytes(
            "upload_hier.nzb",
            nzb_movie_hier.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        engine.get_job(&up1.nzo_ids[0]).unwrap().unwrap().category,
        "movie"
    );

    // 2. Direct upload with multiple `<meta type="category">` tags takes first matching tag
    let up2 = engine
        .add_nzb_bytes(
            "upload_multi.nzb",
            nzb_multi_cat.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        engine.get_job(&up2.nzo_ids[0]).unwrap().unwrap().category,
        "movie"
    );

    // 3. Direct upload with explicit `cat=*` / `cat=Default` stays `*`, whereas
    //    `cat=None` (omitted or literal `"None"`) auto-categorizes from `<meta type="category">`.
    let up3_star = engine
        .add_nzb_bytes(
            "upload_star.nzb",
            nzb_movie_hier.as_bytes(),
            AddJobOptions {
                category: Some("*".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&up3_star.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "*"
    );

    let up3_default = engine
        .add_nzb_bytes(
            "upload_default.nzb",
            nzb_movie_hier.as_bytes(),
            AddJobOptions {
                category: Some("Default".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&up3_default.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "*"
    );

    let up3_none_literal = engine
        .add_nzb_bytes(
            "upload_none_literal.nzb",
            nzb_movie_hier.as_bytes(),
            AddJobOptions {
                category: Some("None".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&up3_none_literal.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "movie"
    );

    // 4. URL fetch with `cat=*` + `X-DNZB-Category: MOVIE > HD` resolves to `movie`,
    //    while `cat=*` + unmapped `X-DNZB-Category` stays `*` (does NOT fall through to NZB `<meta>`).
    let url1 = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/dnzb-movie"),
            AddJobOptions {
                name: Some("UrlDnzbMovie".into()),
                category: Some("*".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine.get_job(&url1.nzo_ids[0]).unwrap().unwrap().category,
        "movie"
    );

    let url1_unmapped_star = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/unmapped-hdr-falls-through"),
            AddJobOptions {
                name: Some("UrlUnmappedStar".into()),
                category: Some("*".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&url1_unmapped_star.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "*"
    );

    // Explicit `cat=Default` on URL fetch stays `*` even when the server returns a mapped
    // `X-DNZB-Category` header (SABnzbd RC3 only allows header override on omitted cat or `*`).
    let url1_explicit_default = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/hdr-beats-filename-prefix"),
            AddJobOptions {
                name: Some("UrlExplicitDefault".into()),
                category: Some("Default".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&url1_explicit_default.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "*"
    );

    // 5. Async URL fetch with `Category_ID: MOVIEHD` resolves to `movie`
    let async_id = engine
        .enqueue_add_url_async(
            format!("http://127.0.0.1:{port}/catid-movie"),
            AddJobOptions {
                name: Some("AsyncCatIdMovie".into()),
                ..Default::default()
            },
        )
        .unwrap();
    let mut async_job = None;
    for _ in 0..100 {
        if let Some(j) = engine.store.get_job(&async_id).unwrap() {
            if j.status == JobStatus::Queued {
                async_job = Some(j);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(async_job.unwrap().category, "movie");

    // 6. Unmapped `X-DNZB-Category` falls through to NZB `<meta type="category">` (`movie`),
    //    and when NZB is also unmapped, resolves to default `*` (never a phantom unknown cat!).
    let url_ft = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/unmapped-hdr-falls-through"),
            AddJobOptions {
                name: Some("UrlFallthrough".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&url_ft.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "movie"
    );

    let url_def = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/unmapped-hdr-to-default"),
            AddJobOptions {
                name: Some("UrlDefault".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&url_def.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "*"
    );

    // 7. RSS feed / rule category beats `X-DNZB-Category` header on URL fetch!
    let url_rss = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/dnzb-movie"),
            AddJobOptions {
                name: Some("UrlRssWins".into()),
                rss_feed_cat: Some("movies".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&url_rss.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "movies"
    );

    // 8. URL fetch preserves HTTP response header wire arrival order for `Category_ID` / `X-DNZB-Category`.
    let url_catid_first = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/wire-catid-first"),
            AddJobOptions {
                name: Some("UrlWireCatIdFirst".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&url_catid_first.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "movies"
    );

    let url_dnzb_first = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/wire-dnzb-first"),
            AddJobOptions {
                name: Some("UrlWireDnzbFirst".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&url_dnzb_first.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "tv"
    );

    // Duplicate response headers take only the first value per header name:
    // `Category_ID: unrecognized`, `X-DNZB-Category: tv`, `Category_ID: movies` -> `tv`.
    let url_dup_hdrs = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/dup-catid-unrecognized-dnzb-tv"),
            AddJobOptions {
                name: Some("UrlDupHeaders".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&url_dup_hdrs.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "tv"
    );

    // 9. Matched URL `X-DNZB-Category` takes precedence over `{{cat}}` filename prefix;
    //    unmapped `X-DNZB-Category` falls through to `{{cat}}` filename prefix.
    let url_hdr_beats_prefix = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/hdr-beats-filename-prefix"),
            AddJobOptions {
                name: Some("UrlHdrBeatsPrefix".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&url_hdr_beats_prefix.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "movies"
    );

    let url_unmapped_hdr_prefix = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/unmapped-hdr-falls-to-filename-prefix"),
            AddJobOptions {
                name: Some("UrlUnmappedHdrPrefix".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&url_unmapped_hdr_prefix.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "tv"
    );

    srv.abort();
}

#[tokio::test]
async fn rss_preview_matches_actual_enqueue_category_resolution() {
    use nzbrush_core::config::{RssFilterAction, RssFilterRule};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let make_nzb = |mid_suffix: &str| {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
               <head>\n    <meta type=\"category\">Unmapped &gt; Misc</meta>\n  </head>\n\
               <file poster=\"t@rss.test\" date=\"1700000000\" subject='Rel \"a.bin\" yEnc (1/1)'>\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments><segment bytes=\"512\" number=\"1\">rss-{mid_suffix}@rss.test</segment></segments>\n\
               </file>\n\
             </nzb>"
        )
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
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
    )
    .into_bytes();
    let nzb1 = make_nzb("item1").into_bytes();
    let nzb2 = make_nzb("item2").into_bytes();

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let rss_xml = rss_xml.clone();
            let nzb1 = nzb1.clone();
            let nzb2 = nzb2.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (content_type, body) = match path {
                    "/feed.xml" => ("application/rss+xml", rss_xml),
                    "/nzb-1.nzb" => ("application/x-nzb", nzb1),
                    "/nzb-2.nzb" => ("application/x-nzb", nzb2),
                    _ => ("text/plain", b"not found".to_vec()),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: {content_type}\r\n\
                     Content-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.flush().await;
            });
        }
    });

    let feed = RssFeedConfig {
        name: "preview_parity".into(),
        uri: format!("http://127.0.0.1:{port}/feed.xml"),
        uris: vec![],
        enabled: true,
        category: None,
        pp: None,
        script: None,
        priority: None,
        filters: vec![RssFilterRule {
            action: RssFilterAction::Accept,
            pattern: "*".into(),
            category: None,
            pp: None,
            script: None,
            priority: None,
            enabled: true,
        }],
        is_cart: false,
        allow_duplicates: false,
    };

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.proxy.no_proxy = vec!["127.0.0.1".into()];
    cfg.categories = vec![
        CategoryConfig::default(),
        CategoryConfig {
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
    let engine = NzbEngine::new(cfg).unwrap();

    let preview = engine.preview_rss_feed(&feed).await.unwrap();
    assert_eq!(preview.items.len(), 2);
    assert_eq!(preview.items[0].title, "Clip One 1080p");
    assert_eq!(preview.items[0].effective_category.as_deref(), Some("movie"));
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

    let poll = engine.poll_rss(true).await.unwrap();
    assert_eq!(poll.items_enqueued.len(), 2, "poll report: {poll:?}");
    let job1 = engine.get_job(&poll.items_enqueued[0].2).unwrap().unwrap();
    let job2 = engine.get_job(&poll.items_enqueued[1].2).unwrap().unwrap();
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

    srv.abort();
}

fn build_corrupt_deflate_zip_bytes() -> Vec<u8> {
    let entry_name = b"corrupt.nzb";
    let corrupt_payload = [0xFFu8; 16];
    let comp_size = corrupt_payload.len() as u32;
    let uncomp_size = 64u32;
    let crc32 = 0x1234_5678u32;
    let name_len = entry_name.len() as u16;

    let mut zip_bytes = Vec::new();
    zip_bytes.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
    zip_bytes.extend_from_slice(&20u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&8u16.to_le_bytes()); // Deflate
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&crc32.to_le_bytes());
    zip_bytes.extend_from_slice(&comp_size.to_le_bytes());
    zip_bytes.extend_from_slice(&uncomp_size.to_le_bytes());
    zip_bytes.extend_from_slice(&name_len.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(entry_name);
    zip_bytes.extend_from_slice(&corrupt_payload);

    let cd_offset = zip_bytes.len() as u32;
    zip_bytes.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
    zip_bytes.extend_from_slice(&20u16.to_le_bytes());
    zip_bytes.extend_from_slice(&20u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&8u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&crc32.to_le_bytes());
    zip_bytes.extend_from_slice(&comp_size.to_le_bytes());
    zip_bytes.extend_from_slice(&uncomp_size.to_le_bytes());
    zip_bytes.extend_from_slice(&name_len.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u32.to_le_bytes());
    zip_bytes.extend_from_slice(&0u32.to_le_bytes());
    zip_bytes.extend_from_slice(entry_name);
    let cd_size = (zip_bytes.len() as u32) - cd_offset;

    zip_bytes.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&1u16.to_le_bytes());
    zip_bytes.extend_from_slice(&1u16.to_le_bytes());
    zip_bytes.extend_from_slice(&cd_size.to_le_bytes());
    zip_bytes.extend_from_slice(&cd_offset.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes
}

#[tokio::test]
async fn watch_scan_caches_corrupt_deflate_zip_and_pre_script_config_error_as_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let watch_dir = tmp.path().join("watch");
    std::fs::create_dir_all(&watch_dir).unwrap();

    // 1. Corrupt-deflate `.zip` fails once on the ingest pass and is cached as rejected
    //    across subsequent two-pass stability scans (no infinite retry loop).
    let mut cfg = Config::with_base_dir(tmp.path().join("data1"));
    cfg.watch_dir = Some(watch_dir.clone());
    let engine = NzbEngine::new(cfg).unwrap();

    let corrupt_zip_path = watch_dir.join("corrupt_deflate.zip");
    std::fs::write(&corrupt_zip_path, build_corrupt_deflate_zip_bytes()).unwrap();

    let scan1 = engine.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan1.skipped_in_progress, vec![corrupt_zip_path.clone()]);
    assert!(scan1.failed_files.is_empty());

    let scan2 = engine.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan2.failed_files.len(), 1, "scan2 report: {scan2:?}");
    assert_eq!(scan2.failed_files[0].0, corrupt_zip_path);
    assert!(scan2.enqueued_jobs.is_empty());

    let scan3 = engine.scan_watch_dir(true).await.unwrap();
    assert!(
        scan3.failed_files.is_empty() && scan3.skipped_in_progress.is_empty(),
        "corrupt zip must stay cached as rejected on scan 3: {scan3:?}"
    );
    let scan4 = engine.scan_watch_dir(true).await.unwrap();
    assert!(
        scan4.failed_files.is_empty() && scan4.skipped_in_progress.is_empty(),
        "corrupt zip must NOT retry on scan 4: {scan4:?}"
    );

    // 2. Watch file failing `pre_script` with `NzbError::Config` (`pre_script = Some("missing.sh")`,
    //    unconfigured `script_dir`) is also cached as rejected and not retried forever until touched.
    let watch_dir2 = tmp.path().join("watch2");
    std::fs::create_dir_all(&watch_dir2).unwrap();
    let mut cfg2 = Config::with_base_dir(tmp.path().join("data2"));
    cfg2.watch_dir = Some(watch_dir2.clone());
    cfg2.pre_script = Some("missing.sh".into());
    cfg2.script_dir = None;
    let engine2 = NzbEngine::new(cfg2).unwrap();

    let valid_nzb = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p@test" date="1700000000" subject='"watch.bin" yEnc (1/1)'>
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="512" number="1">watch-pre-err@test</segment></segments>
  </file>
</nzb>"#;
    let pre_err_path = watch_dir2.join("pre_script_cfg_err.nzb");
    std::fs::write(&pre_err_path, valid_nzb).unwrap();

    let p_scan1 = engine2.scan_watch_dir(true).await.unwrap();
    assert_eq!(p_scan1.skipped_in_progress, vec![pre_err_path.clone()]);
    assert!(p_scan1.failed_files.is_empty());

    let p_scan2 = engine2.scan_watch_dir(true).await.unwrap();
    assert_eq!(p_scan2.failed_files.len(), 1, "p_scan2 report: {p_scan2:?}");
    assert_eq!(p_scan2.failed_files[0].0, pre_err_path);
    assert!(p_scan2.failed_files[0].1.contains("script_dir"));

    let p_scan3 = engine2.scan_watch_dir(true).await.unwrap();
    assert!(
        p_scan3.failed_files.is_empty() && p_scan3.skipped_in_progress.is_empty(),
        "pre_script Config error must stay cached on scan 3: {p_scan3:?}"
    );
    let p_scan4 = engine2.scan_watch_dir(true).await.unwrap();
    assert!(
        p_scan4.failed_files.is_empty() && p_scan4.skipped_in_progress.is_empty(),
        "pre_script Config error must NOT retry on scan 4: {p_scan4:?}"
    );

    // Touching/modifying the file on disk invalidates the rejection cache so it retries once.
    let mut touched = valid_nzb.to_vec();
    touched.push(b'\n');
    std::fs::write(&pre_err_path, &touched).unwrap();

    let p_scan5 = engine2.scan_watch_dir(true).await.unwrap();
    assert_eq!(p_scan5.skipped_in_progress, vec![pre_err_path.clone()]);
    assert!(p_scan5.failed_files.is_empty());

    let p_scan6 = engine2.scan_watch_dir(true).await.unwrap();
    assert_eq!(p_scan6.failed_files.len(), 1);
    let p_scan7 = engine2.scan_watch_dir(true).await.unwrap();
    assert!(p_scan7.failed_files.is_empty() && p_scan7.skipped_in_progress.is_empty());
}

#[tokio::test]
async fn add_nzb_url_redacts_secrets_from_persisted_job_source_origin() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let body = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p@test" date="1700000000" subject='"sync.bin" yEnc (1/1)'>
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="512" number="1">sync-origin-redact@test</segment></segments>
  </file>
</nzb>"#
        .to_vec();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let body = body.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-nzb\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.flush().await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.proxy.no_proxy = vec!["127.0.0.1".into()];
    let engine = NzbEngine::new(cfg).unwrap();

    let out = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/valid.nzb?apikey=SyncSecretKey777"),
            AddJobOptions {
                source_kind: "rss".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(out.accepted);
    let job = engine.get_job(&out.nzo_ids[0]).unwrap().unwrap();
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

    srv.abort();
}

fn make_watch_test_nzb(title: &str, seg_id: &str) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
           <head><meta type=\"title\">{title}</meta></head>\n\
           <file poster=\"p@test\" date=\"1700000000\" subject='\"{title}.bin\" yEnc (1/1)'>\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"512\" number=\"1\">{seg_id}@watch.test</segment></segments>\n\
           </file>\n\
         </nzb>"
    )
    .into_bytes()
}

fn build_stored_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip_bytes = Vec::new();
    let mut central_dir = Vec::new();

    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let crc = crc32fast::hash(data);
        let size = data.len() as u32;
        let name_len = name_bytes.len() as u16;
        let local_offset = zip_bytes.len() as u32;

        // Local file header (stored / method 0)
        zip_bytes.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        zip_bytes.extend_from_slice(&20u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&crc.to_le_bytes());
        zip_bytes.extend_from_slice(&size.to_le_bytes());
        zip_bytes.extend_from_slice(&size.to_le_bytes());
        zip_bytes.extend_from_slice(&name_len.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(name_bytes);
        zip_bytes.extend_from_slice(data);

        // Central directory header
        central_dir.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
        central_dir.extend_from_slice(&20u16.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&size.to_le_bytes());
        central_dir.extend_from_slice(&size.to_le_bytes());
        central_dir.extend_from_slice(&name_len.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u32.to_le_bytes());
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = zip_bytes.len() as u32;
    let cd_size = central_dir.len() as u32;
    let count = entries.len() as u16;
    zip_bytes.extend_from_slice(&central_dir);

    // End of central directory
    zip_bytes.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&count.to_le_bytes());
    zip_bytes.extend_from_slice(&count.to_le_bytes());
    zip_bytes.extend_from_slice(&cd_size.to_le_bytes());
    zip_bytes.extend_from_slice(&cd_offset.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes
}

#[cfg(unix)]
struct RestoreDirMode(std::path::PathBuf);

#[cfg(unix)]
impl Drop for RestoreDirMode {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn watch_scan_readonly_dir_ingests_file_once_without_duplicates() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let watch_dir = tmp.path().join("watch_ro");
    std::fs::create_dir_all(&watch_dir).unwrap();
    let nzb_path = watch_dir.join("readonly.nzb");
    std::fs::write(&nzb_path, make_watch_test_nzb("ReadOnlyJob", "ro-seg-1")).unwrap();

    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.watch_dir = Some(watch_dir.clone());
    let engine = NzbEngine::new(cfg).unwrap();

    std::fs::set_permissions(&watch_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    let _guard = RestoreDirMode(watch_dir.clone());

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
    assert_eq!(scan_reports[0].skipped_in_progress, vec![nzb_path.clone()]);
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
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let watch_dir = tmp.path().join("watch");
    let script_dir = tmp.path().join("scripts");
    std::fs::create_dir_all(&watch_dir).unwrap();
    std::fs::create_dir_all(&script_dir).unwrap();

    let staged_b = tmp.path().join("staged_job_b.nzb");
    let flag_file = tmp.path().join("replaced_once.flag");
    std::fs::write(&staged_b, make_watch_test_nzb("JobB", "replace-seg-b")).unwrap();

    let script_path = script_dir.join("replace_watch.sh");
    let script_body = format!(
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
    );
    std::fs::write(&script_path, script_body).unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.watch_dir = Some(watch_dir.clone());
    cfg.script_dir = Some(script_dir);
    cfg.pre_script = Some("replace_watch.sh".into());
    let engine = NzbEngine::new(cfg).unwrap();

    let nzb_path = watch_dir.join("download.nzb");
    std::fs::write(&nzb_path, make_watch_test_nzb("JobA", "replace-seg-a")).unwrap();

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
    assert!(!nzb_path.exists(), "JobB file should be removed after ingest");

    let mut names: Vec<String> = engine
        .store
        .list_active_jobs()
        .unwrap()
        .into_iter()
        .map(|j| j.name)
        .collect();
    names.sort();
    assert_eq!(names, vec!["JobA".to_string(), "JobB".to_string()]);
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
    std::fs::create_dir_all(&script_dir).unwrap();

    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    let download_dir = cfg.download_dir.clone();
    std::fs::create_dir_all(&download_dir).unwrap();
    let _dl_guard = RestoreDirMode(download_dir.clone());

    let seen_first = tmp.path().join("seen_first.flag");
    let locked_once = tmp.path().join("locked_once.flag");
    let script_path = script_dir.join("flip_dl_ro.sh");
    let script_body = format!(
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
    );
    std::fs::write(&script_path, script_body).unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    cfg.watch_dir = Some(watch_dir.clone());
    cfg.script_dir = Some(script_dir);
    cfg.pre_script = Some("flip_dl_ro.sh".into());
    let engine = NzbEngine::new(cfg).unwrap();

    let nzb_a = make_watch_test_nzb("BatchAlpha", "batch-seg-a");
    let nzb_b = make_watch_test_nzb("BatchBeta", "batch-seg-b");
    let zip_bytes = build_stored_zip_bytes(&[("a.nzb", &nzb_a), ("b.nzb", &nzb_b)]);
    let batch_zip = watch_dir.join("batch.zip");
    std::fs::write(&batch_zip, zip_bytes).unwrap();

    let scan1 = engine.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan1.skipped_in_progress, vec![batch_zip.clone()]);

    let scan2 = engine.scan_watch_dir(true).await.unwrap();
    // Restore write permission immediately before asserting so subsequent scans and cleanup work.
    std::fs::set_permissions(&download_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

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
    assert!(!batch_zip.exists(), "batch.zip must be removed once complete");

    let mut names: Vec<String> = engine
        .store
        .list_active_jobs()
        .unwrap()
        .into_iter()
        .map(|j| j.name)
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["BatchAlpha".to_string(), "BatchBeta".to_string()],
        "a.nzb must not be duplicated when retrying b.nzb"
    );
}

#[tokio::test]
async fn rss_empty_first_poll_initializes_feed_while_failed_first_poll_still_seeds() {
    use nzbrush_core::config::{RssFilterAction, RssFilterRule};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let empty_feed_state = Arc::new(parking_lot::Mutex::new((
        200u16,
        r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>Empty</title></channel></rss>"#.to_string(),
    )));
    let failed_feed_state = Arc::new(parking_lot::Mutex::new((
        500u16,
        "Internal Server Error".to_string(),
    )));

    let empty_srv = Arc::clone(&empty_feed_state);
    let failed_srv = Arc::clone(&failed_feed_state);
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let empty_srv = Arc::clone(&empty_srv);
            let failed_srv = Arc::clone(&failed_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (status, content_type, body) = match path {
                    "/empty.xml" => {
                        let (st, xml) = empty_srv.lock().clone();
                        (st, "application/rss+xml", xml.into_bytes())
                    }
                    "/failed.xml" => {
                        let (st, xml) = failed_srv.lock().clone();
                        (st, "application/rss+xml", xml.into_bytes())
                    }
                    p if p.starts_with("/nzb/") => {
                        let id = p.trim_start_matches("/nzb/").trim_end_matches(".nzb");
                        (200, "application/x-nzb", make_watch_test_nzb(id, id))
                    }
                    _ => (404, "text/plain", b"not found".to_vec()),
                };
                let status_text = match status {
                    200 => "200 OK",
                    500 => "500 Internal Server Error",
                    _ => "404 Not Found",
                };
                let hdr = format!(
                    "HTTP/1.1 {status_text}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.flush().await;
            });
        }
    });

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

    let accept_all = vec![RssFilterRule {
        action: RssFilterAction::Accept,
        pattern: "*".into(),
        category: None,
        pp: None,
        script: None,
        priority: None,
        enabled: true,
    }];

    // Case 1: valid empty first poll marks the feed initialized so Poll 2 enqueues E01 immediately.
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data1"));
    cfg.proxy.no_proxy = vec!["127.0.0.1".into()];
    cfg.rss_feeds = vec![RssFeedConfig {
        name: "empty_first".into(),
        uri: format!("http://127.0.0.1:{port}/empty.xml"),
        uris: vec![],
        enabled: true,
        category: None,
        pp: None,
        script: None,
        priority: None,
        filters: accept_all.clone(),
        is_cart: false,
        allow_duplicates: false,
    }];
    let engine1 = NzbEngine::new(cfg).unwrap();

    let p1 = engine1.poll_rss(false).await.unwrap();
    assert!(p1.items_enqueued.is_empty() && p1.feeds_failed.is_empty());

    *empty_feed_state.lock() = (200, make_rss_xml(&[("e01", "Episode E01")]));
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
    assert!(p3.items_enqueued.is_empty(), "E01 must not re-enqueue on poll 3: {p3:?}");

    *empty_feed_state.lock() = (
        200,
        make_rss_xml(&[("e01", "Episode E01"), ("e02", "Episode E02")]),
    );
    let p4 = engine1.poll_rss(false).await.unwrap();
    assert_eq!(p4.items_enqueued.len(), 1, "E02 must enqueue on poll 4: {p4:?}");
    assert_eq!(p4.items_enqueued[0].1, "Episode E02");

    // Case 2: HTTP 500 on first poll must NOT mark feed initialized; Poll 2 still safely seeds E00.
    let mut cfg2 = Config::with_base_dir(tmp.path().join("data2"));
    cfg2.proxy.no_proxy = vec!["127.0.0.1".into()];
    cfg2.rss_feeds = vec![RssFeedConfig {
        name: "failed_first".into(),
        uri: format!("http://127.0.0.1:{port}/failed.xml"),
        uris: vec![],
        enabled: true,
        category: None,
        pp: None,
        script: None,
        priority: None,
        filters: accept_all,
        is_cart: false,
        allow_duplicates: false,
    }];
    let engine2 = NzbEngine::new(cfg2).unwrap();

    let f1 = engine2.poll_rss(false).await.unwrap();
    assert_eq!(f1.feeds_failed.len(), 1, "poll 1 should fail with HTTP 500: {f1:?}");
    assert!(f1.items_enqueued.is_empty());

    *failed_feed_state.lock() = (200, make_rss_xml(&[("f00", "Backlog E00")]));
    let f2 = engine2.poll_rss(false).await.unwrap();
    assert!(
        f2.items_enqueued.is_empty() && f2.feeds_failed.is_empty(),
        "poll 2 after failed poll 1 must still seed E00 as seen without downloading: {f2:?}"
    );

    *failed_feed_state.lock() = (
        200,
        make_rss_xml(&[("f00", "Backlog E00"), ("f01", "New E01")]),
    );
    let f3 = engine2.poll_rss(false).await.unwrap();
    assert_eq!(f3.items_enqueued.len(), 1, "poll 3 must enqueue New E01: {f3:?}");
    assert_eq!(f3.items_enqueued[0].1, "New E01");

    srv.abort();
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

    std::fs::write(&orphan_unoccupied, make_watch_test_nzb("OrphanUnoccupied", "seg-u")).unwrap();
    std::fs::write(&orphan_occupied, make_watch_test_nzb("OrphanOccupied", "seg-o1")).unwrap();
    std::fs::write(&newer_occupied, make_watch_test_nzb("NewerOccupied", "seg-o2")).unwrap();

    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.watch_dir = Some(watch_dir.clone());
    let engine = NzbEngine::new(cfg).unwrap();

    let report = engine.scan_watch_dir(false).await.unwrap();
    assert!(report.failed_files.is_empty(), "report: {report:?}");
    assert_eq!(report.enqueued_jobs.len(), 3, "report: {report:?}");

    let mut names: Vec<String> = engine
        .store
        .list_active_jobs()
        .unwrap()
        .into_iter()
        .map(|j| j.name)
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            "NewerOccupied".to_string(),
            "OrphanOccupied".to_string(),
            "OrphanUnoccupied".to_string(),
        ]
    );

    let leftover_claims: Vec<_> = std::fs::read_dir(&watch_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with(".nzbrush_claim_"))
        .collect();
    assert!(
        leftover_claims.is_empty(),
        "no .nzbrush_claim_* files should remain: {leftover_claims:?}"
    );
}
