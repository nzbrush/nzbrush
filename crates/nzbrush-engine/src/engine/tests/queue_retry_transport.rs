use super::*;
use nzbrush_core::config::{RssFilterAction, RssFilterRule};
use nzbrush_core::par2::create_par2_set;
use nzbrush_core::state::{PostProcCheckpoint, PostProcCheckpointFile};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn stub_single_seg_nzb(filename: &str, mid: &str) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
           <file poster=\"t@test\" date=\"1700000000\" subject=\"&quot;{filename}&quot; yEnc (1/1)\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"128\" number=\"1\">{mid}</segment></segments>\n\
           </file>\n\
         </nzb>"
    )
    .into_bytes()
}

fn save_file_postproc_checkpoint(
    engine: &NzbEngine,
    nzo_id: &str,
    work_dir: &Path,
    rel_name: &str,
    data: &[u8],
    verified_ok: bool,
) {
    std::fs::create_dir_all(work_dir).unwrap();
    let path = work_dir.join(rel_name);
    std::fs::write(&path, data).unwrap();
    let (file_len, prefix_16k_md5) =
        nzbrush_core::par2::compute_file_prefix_16k_md5(&path).unwrap();
    engine
        .store
        .save_postproc_checkpoint(
            nzo_id,
            &PostProcCheckpoint {
                stage: "unpack".into(),
                verified_ok,
                files: vec![PostProcCheckpointFile {
                    relative_path: rel_name.into(),
                    file_len,
                    prefix_16k_md5,
                }],
            },
        )
        .unwrap();
}

async fn add_and_expect_failed(eng: &TestEngine, nzb_name: &str, orig_xml: &str) -> String {
    let nzo_id = eng
        .add_nzb(nzb_name, orig_xml.as_bytes(), AddJobOptions::default())
        .await;
    tokio::time::timeout(Duration::from_secs(10), eng.run_until_idle())
        .await
        .expect("initial failing attempt should finish")
        .unwrap();
    eng.assert_history_failed(&nzo_id);
    nzo_id
}

async fn run_idle_expect_completed(eng: &TestEngine, nzo_id: &str) -> HistoryRecord {
    tokio::time::timeout(Duration::from_secs(10), eng.run_until_idle())
        .await
        .expect("download attempt should finish")
        .unwrap();
    eng.assert_history_completed(nzo_id)
}

#[tokio::test]
async fn live_increase_max_open_file_handles_does_not_deadlock() {
    let entries: Vec<(String, Vec<u8>)> = (0..10usize)
        .map(|idx| {
            (
                format!("file_{idx:02}.txt"),
                format!("payload-{idx:02}-content").into_bytes(),
            )
        })
        .collect();
    let mut builder = NzbFixtureBuilder::new("handles");
    for (fname, payload) in &entries {
        builder = builder.file(fname, payload, payload.len());
    }
    let (xml, articles) = builder.build().into_xml_and_bodies();

    let srv = MockNntpTestServer::spawn(articles).await;
    let eng = TestEngine::builder()
        .server(&srv, 4)
        .configure(|c| c.max_open_file_handles = 4)
        .build();

    // Live-increase `max_open_file_handles` from 4 -> 12 (previously deadlocked waiting for permit #5)
    eng.update_config(|c| c.max_open_file_handles = 12);

    let nzo_id = eng
        .add_nzb("ten_files.nzb", xml.as_bytes(), AddJobOptions::default())
        .await;
    run_idle_expect_completed(&eng, &nzo_id).await;
}

#[tokio::test]
async fn terminal_transport_error_on_par2_multifile_job_fails_without_fake_pool_retries() {
    let eng = TestEngine::builder()
        .configure(|cfg| {
            cfg.proxy.nntp_over_http_connect = nzbrush_core::config::NntpHttpConnectMode::Enabled;
            cfg.proxy.https_proxy = Some("https://127.0.0.1:12345".into());
            cfg.proxy.no_proxy.clear();
            cfg.servers = vec![make_sim_server("local", 119, 0, 1)];
        })
        .build();

    let src_dir = eng.root_dir().join("par2_src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let d1 = src_dir.join("part1.txt");
    let d2 = src_dir.join("part2.txt");
    std::fs::write(&d1, vec![b'A'; 2048]).unwrap();
    std::fs::write(&d2, vec![b'B'; 2048]).unwrap();
    let par2_files = create_par2_set(&[d1, d2], &src_dir, "bundle", 512, &[(0, 2)]).unwrap();

    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n",
    );
    for (i, fname) in ["part1.txt", "part2.txt"].iter().enumerate() {
        for seg in 1..=3 {
            xml.push_str(&format!(
                "  <file poster=\"t@test\" date=\"1700000000\" subject=\"&quot;{fname}&quot; yEnc ({seg}/3)\">\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments><segment bytes=\"1024\" number=\"{seg}\">d_{i}_{seg}@transport.test</segment></segments>\n\
                 </file>\n"
            ));
        }
    }
    for (i, pf) in par2_files.iter().enumerate() {
        let pfname = pf.file_name().unwrap().to_str().unwrap();
        xml.push_str(&format!(
            "  <file poster=\"t@test\" date=\"1700000000\" subject=\"&quot;{pfname}&quot; yEnc (1/1)\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"2048\" number=\"1\">par_{i}@transport.test</segment></segments>\n\
             </file>\n"
        ));
    }
    xml.push_str("</nzb>");

    let nzo_id = eng
        .add_and_run_idle(
            "par2_transport.nzb",
            xml.as_bytes(),
            AddJobOptions::default(),
        )
        .await;

    assert_eq!(
        eng.deferred_job_count(),
        0,
        "terminal transport error must not defer job behind fake 'NNTP pool' retries"
    );
    let job = eng.assert_failed(&nzo_id);
    assert!(
        job.fail_message.contains("Unsupported proxy scheme"),
        "expected real transport error, got: {}",
        job.fail_message
    );
    assert!(
        !job.fail_message.contains("NNTP pool"),
        "must not mask behind fake NNTP pool message: {}",
        job.fail_message
    );
}

#[tokio::test]
async fn par2_finalize_io_flush_error_interrupts_without_zero_extending_corrupt_file() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let payload = vec![0x5Au8; 4096];
    let data_path = src_dir.join("movie.mp4");
    std::fs::write(&data_path, &payload).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&data_path),
        &src_dir,
        "movie",
        1024,
        &[(0, 2)],
    )
    .unwrap();

    let mut articles = HashMap::new();
    let mut frags = single_file_frag(
        "movie.mp4",
        1_700_000_000,
        &payload,
        "data_1@iofault.test",
        &mut articles,
    );
    let (par_frags, _) = par2_set_frags(
        &par2_paths,
        1_700_000_000,
        "par@iofault.test",
        &mut articles,
    );
    frags.push_str(&par_frags);
    let xml = wrap_nzb(None, &frags);

    let srv = MockNntpTestServer::spawn(articles).await;
    let eng = TestEngine::at(tmp.path().join("data"))
        .direct_write(false)
        .server(&srv, 2)
        .build();

    // Inject non-DiskFull storage write failure so `flush_all()` fails in `finalize_or_defer_active_file`
    eng.faults.fail_before_write.store(true, Ordering::SeqCst);

    let nzo_id = eng
        .add_nzb("iofault.nzb", xml.as_bytes(), AddJobOptions::default())
        .await;
    eng.download_next_job().await.unwrap();

    let paused_job = eng.job(&nzo_id);
    assert_eq!(paused_job.status, JobStatus::Paused);
    assert!(paused_job.paused);
    // Unflushed segments must NOT have been committed as Verified in SQLite
    for f in eng.store.get_job_files(&nzo_id).unwrap() {
        for seg in eng.store.get_file_segments(&nzo_id, f.file_index).unwrap() {
            assert_ne!(
                seg.state,
                SegmentState::Verified,
                "unflushed segment must not be committed Verified on flush I/O failure"
            );
        }
    }

    // Clear fault, resume, and verify intact payload is downloaded and published cleanly
    eng.faults.reset_all();
    eng.resume_job_async(&nzo_id).await.unwrap();
    eng.run_until_idle().await.unwrap();

    let hist = eng.assert_history_completed(&nzo_id);
    assert_eq!(read_published_file(&hist.storage, "movie.mp4"), payload);
}

#[tokio::test]
async fn par2_fetch_propagates_disk_full_and_counts_distinct_verified_exponents() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let payload: Vec<u8> = (0..4096usize).map(|i| (i % 251) as u8).collect();
    let data_path = src_dir.join("data.raw");
    std::fs::write(&data_path, &payload).unwrap();
    // PAR2 set with slice_size = 1024 and 3 recovery slices -> index `.par2` + `.vol00+01.par2` + `.vol01+02.par2`
    let par2_paths = create_par2_set(
        std::slice::from_ref(&data_path),
        &src_dir,
        "recset",
        1024,
        &[(0, 1), (1, 2)],
    )
    .unwrap();
    let find_par2 = |pred: &dyn Fn(&str) -> bool| {
        let path = par2_paths
            .iter()
            .find(|p| pred(p.file_name().unwrap().to_str().unwrap()))
            .unwrap();
        std::fs::read(path).unwrap()
    };
    let idx_bytes = find_par2(&|name| !nzbrush_core::par2::is_par2_recovery_filename(name));
    let vol1_bytes = find_par2(&|name| name.contains("vol00+01"));
    let vol2_bytes = find_par2(&|name| name.contains("vol01+02"));

    let mut articles = HashMap::new();
    // Split `data.raw` into 2 segments and omit segment 2 on server so 2 slices need repair!
    let mut frags = build_multipart_file_xml_fragment(
        "data.raw",
        1_700_000_000,
        &[
            ("data_s1@rec.test", &payload[..2048]),
            ("data_s2@rec.test", &payload[2048..]),
        ],
        &[1],
        &mut articles,
    );
    // Duplicate reposted `.vol00+01` under a second `.vol` name (same exponent 0!) so only 1 distinct
    // exponent exists across `vol1` + `vol1_dup`; `fetch_recovery_volumes` MUST keep going and fetch `vol2`!
    for (fname, mid, raw) in [
        ("recset.par2", "idx@rec.test", idx_bytes.as_slice()),
        (
            "recset.vol00+01.par2",
            "vol1@rec.test",
            vol1_bytes.as_slice(),
        ),
        (
            "recset_dup.vol00+01.par2",
            "vol1_dup@rec.test",
            vol1_bytes.as_slice(),
        ),
        (
            "recset.vol01+02.par2",
            "vol2@rec.test",
            vol2_bytes.as_slice(),
        ),
    ] {
        frags.push_str(&single_file_frag(
            fname,
            1_700_000_000,
            raw,
            mid,
            &mut articles,
        ));
    }
    let xml = wrap_nzb(None, &frags);

    let srv = MockNntpTestServer::spawn(articles).await;
    let eng = TestEngine::at(tmp.path().join("data"))
        .server(&srv, 2)
        .build();

    let nzo_id = eng
        .add_nzb("recset.nzb", xml.as_bytes(), AddJobOptions::default())
        .await;

    // Step 1: Download phase finishes with 1 missing segment and transitions to Verifying
    eng.download_next_job().await.unwrap();
    assert_eq!(eng.job(&nzo_id).status, JobStatus::Verifying);

    // Step 2: Inject DiskFull during on-demand PAR2 recovery fetch -> must PAUSE job, NOT fail!
    eng.faults.disk_full_temp.store(true, Ordering::SeqCst);
    eng.postproc_next_job().await.unwrap();
    let paused_pp = eng.job(&nzo_id);
    assert_eq!(
        paused_pp.status,
        JobStatus::Paused,
        "DiskFull during PAR2 recovery fetch must pause job, got {:?} ({})",
        paused_pp.status,
        paused_pp.fail_message
    );
    assert!(paused_pp.paused);

    // Step 3: Clear DiskFull, resume, and verify duplicate exponent in `vol1_dup` does NOT fool
    // `fetch_recovery_volumes` into stopping short of 2 distinct slices — `vol2` is fetched and repairs `data.raw`!
    eng.faults.reset_all();
    eng.resume_job_async(&nzo_id).await.unwrap();
    eng.run_until_idle().await.unwrap();

    let hist = eng.assert_history_completed(&nzo_id);
    assert_eq!(read_published_file(&hist.storage, "data.raw"), payload);
}

async fn wait_for_fetched_job(eng: &TestEngine, id: &str) -> JobRecord {
    // Recovery reuses the first URL's origin. Allow for its start interval before
    // bounding the time to receive the response and replace the placeholder.
    let budget = crate::origin_rate_limit::DEFAULT_MIN_START_INTERVAL + Duration::from_secs(4);
    tokio::time::timeout(budget, async {
        loop {
            // Subscribe before inspecting SQLite so a concurrent replacement can't be missed.
            let changed = eng.wait_queue_notify();
            let job = eng.job(id);
            if job.status != JobStatus::Fetching {
                assert_eq!(job.status, JobStatus::Queued);
                assert!(!eng.store.is_pending_fetch(id).unwrap());
                return job;
            }
            changed.await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for URL placeholder {id} to be replaced"))
}

#[tokio::test]
async fn retry_state_machine_live_edits_placeholder_recovery_and_rss_dup_ignore() {
    let eng = TestEngine::builder()
        .configure(|cfg| {
            cfg.no_dupes = DupAction::Ignore;
            cfg.categories = vec![
                CategoryConfig::default(),
                CategoryConfig {
                    name: "movies".into(),
                    priority: Some(Priority::High),
                    pp: Some(PostProcessLevel::Repair),
                    script: Some("movies_post.sh".into()),
                    ..Default::default()
                },
                CategoryConfig {
                    name: "holdcat".into(),
                    priority: Some(Priority::Paused),
                    ..Default::default()
                },
            ];
        })
        .build();
    eng.pause_global(None).await;

    let nzo_id = eng
        .add_nzb(
            "item.nzb",
            stub_single_seg_nzb("item.txt", "seg1@state.test"),
            AddJobOptions::default(),
        )
        .await;

    // 1. Category change to a Priority::Paused category sets paused=true & status=Paused and registers paused_jobs
    assert!(eng.change_job_category(&nzo_id, "holdcat").unwrap());
    let j_hold = eng.job(&nzo_id);
    assert_eq!(j_hold.status, JobStatus::Paused);
    assert!(j_hold.paused);
    assert!(eng.paused_jobs.lock().contains(&nzo_id));

    // 2. Unverified postproc checkpoint (`verified_ok == false`) with incomplete segments is cleared
    //    on `retry_job_async` so the job returns to `Queued` (not `Verifying`) AND clears `paused_jobs`/`deferred_jobs`!
    save_file_postproc_checkpoint(
        &eng,
        &nzo_id,
        &j_hold.work_dir,
        "item.txt",
        b"partial",
        false,
    );
    eng.deferred_jobs.lock().insert(
        nzo_id.clone(),
        DeferredJobWait {
            server_name: "srv".into(),
            until: Instant::now() + Duration::from_secs(300),
            server_success_epoch: 0,
        },
    );
    eng.deferred_job_rounds
        .lock()
        .insert(nzo_id.clone(), (2, 1, 1));

    let outcome = eng.retry_job_async(&nzo_id, None, None).await.unwrap();
    assert_eq!(outcome, RetryOutcome::Started(nzo_id.clone()));
    assert!(!eng.paused_jobs.lock().contains(&nzo_id));
    assert!(!eng.deferred_jobs.lock().contains_key(&nzo_id));
    assert!(!eng.deferred_job_rounds.lock().contains_key(&nzo_id));
    assert!(eng
        .store
        .get_postproc_checkpoint(&nzo_id)
        .unwrap()
        .is_none());
    assert_eq!(eng.job(&nzo_id).status, JobStatus::Queued);

    // 3. When `verified_ok == true` and job is Paused, `change_job_priority(..., Priority::Force)`
    //    resumes directly to `JobStatus::Verifying`!
    eng.pause_job(&nzo_id).unwrap();
    save_file_postproc_checkpoint(
        &eng,
        &nzo_id,
        &j_hold.work_dir,
        "item.txt",
        b"partial",
        true,
    );
    assert!(eng.change_job_priority(&nzo_id, Priority::Force).unwrap());
    let forced_pp = eng.job(&nzo_id);
    assert_eq!(forced_pp.status, JobStatus::Verifying);
    assert!(!forced_pp.paused);
    // And `Priority::Paused` is rejected while in post-processing!
    assert!(!eng.change_job_priority(&nzo_id, Priority::Paused).unwrap());
    assert_eq!(eng.job(&nzo_id).status, JobStatus::Verifying);

    // 4. `update_config` modifying `cfg.proxy` clears `provider_auth_paused`
    eng.provider_auth_paused.store(true, Ordering::SeqCst);
    eng.update_config(|c| c.proxy.socks5_url = Some("socks5://127.0.0.1:1080".into()));
    assert!(!eng.provider_auth_paused.load(Ordering::SeqCst));
    eng.update_config(|c| c.proxy.socks5_url = None);

    // 5. Live user edits on a stale worker `JobRecord` are reloaded before `finalize_failed_job` writes History
    let mut stale_snapshot = eng.job(&nzo_id);
    eng.change_job_options(
        &nzo_id,
        Some("EditedTitle".into()),
        Some(PostProcessLevel::Repair),
        Some("custom.sh".into()),
        Some("EditedPw".into()),
    )
    .unwrap();
    eng.finalize_failed_job(&mut stale_snapshot, "synthetic failure".into(), 1, 0)
        .await
        .unwrap();
    let hist = eng.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(hist.name, "EditedTitle");
    assert_eq!(hist.script, "custom.sh");
    assert_eq!(hist.password.as_deref(), Some("EditedPw"));

    // 6. Supplemental `.zip` container retry on failed job merges files and extracts `{{ZipPw}}`
    let zip_bytes = build_stored_zip_single(
        "extra.nzb",
        &stub_single_seg_nzb("extra.par2", "seg_extra@state.test"),
    );
    eng.change_job_options(&nzo_id, None, None, None, Some(String::new()))
        .unwrap();
    let sup_out = eng
        .retry_job_with_filename_async(&nzo_id, Some(("supp{{ZipPw}}.zip", &zip_bytes)), None)
        .await
        .unwrap();
    let new_retry_id = sup_out.started().unwrap().to_string();
    assert_eq!(eng.job(&new_retry_id).password.as_deref(), Some("ZipPw"));
    assert_eq!(eng.store.get_job_files(&new_retry_id).unwrap().len(), 2);

    // 7. Async `Fetching` placeholder recovery preserves `X-DNZB-Category` inherited `pp` & `priority`
    //    when untouched, AND preserves live user password edit made while `status == Fetching`!
    let nzb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nzb_port = nzb_listener.local_addr().unwrap().port();
    let (gate_tx, gate_rx) = tokio::sync::oneshot::channel::<()>();
    let http_hits = Arc::new(AtomicUsize::new(0));
    let http_hits_srv = Arc::clone(&http_hits);
    let nzb_srv = tokio::spawn(async move {
        let mut gate_rx = Some(gate_rx);
        let body = stub_single_seg_nzb("fetched.txt", "fetched_seg_unique@state.test");
        while let Ok((mut sock, _)) = nzb_listener.accept().await {
            let hit = http_hits_srv.fetch_add(1, Ordering::SeqCst) + 1;
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            if let Some(rx) = gate_rx.take() {
                let _ = rx.await;
            } else if hit == 2 {
                // The recovery response arrives after the scheduler's start interval.
                nzbrush_test_support::Pacer::latency(Duration::from_millis(80)).await;
            }
            let resp = format!(
                "HTTP/1.1 200 OK\r\nX-DNZB-Category: movies\r\nContent-Type: application/x-nzb\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.write_all(&body).await;
        }
    });

    let fetch_url = format!("http://127.0.0.1:{nzb_port}/get?id=100");
    let ph_id = eng
        .enqueue_add_url_async(fetch_url.clone(), AddJobOptions::default())
        .unwrap();
    // Edit ONLY password while `status == Fetching` (leaving category/pp/priority untouched!)
    eng.change_job_options(&ph_id, None, None, None, Some("LiveFetchPw".into()))
        .unwrap();
    let _ = gate_tx.send(());
    let resolved_ph = wait_for_fetched_job(&eng, &ph_id).await;
    assert_eq!(resolved_ph.category, "movies");
    assert_eq!(resolved_ph.priority, Priority::High);
    assert_eq!(resolved_ph.pp_level, PostProcessLevel::Repair);
    assert_eq!(resolved_ph.script, "movies_post.sh");
    assert_eq!(resolved_ph.password.as_deref(), Some("LiveFetchPw"));

    // Also test `recover_pending_fetches` directly from a persisted untouched `Fetching` row
    let ph_restart_id = "NZBrush_nzo_restart_fetch_test".to_string();
    let mut restart_ph = resolved_ph.clone();
    restart_ph.nzo_id = ph_restart_id.clone();
    restart_ph.name = format!("Trying to fetch NZB from {fetch_url}");
    restart_ph.category = "*".into();
    restart_ph.priority = Priority::Normal;
    restart_ph.pp_level = PostProcessLevel::Delete;
    restart_ph.script = String::new();
    restart_ph.password = None;
    restart_ph.status = JobStatus::Fetching;
    eng.update_config(|c| c.no_dupes = DupAction::Off);
    eng.store
        .insert_placeholder_job_with_fetch(
            &restart_ph,
            &fetch_url,
            &serde_json::to_string(&AddJobOptions::default()).unwrap(),
        )
        .unwrap();
    eng.recover_pending_fetches();
    let recovered_ph = wait_for_fetched_job(&eng, &ph_restart_id).await;
    assert_eq!(http_hits.load(Ordering::SeqCst), 2);
    assert_eq!(recovered_ph.category, "movies");
    assert_eq!(recovered_ph.priority, Priority::High);
    assert_eq!(recovered_ph.pp_level, PostProcessLevel::Repair);
    assert_eq!(recovered_ph.script, "movies_post.sh");

    // 8. RSS `DupAction::Ignore` records the item as `seen` in `rss_items` so the next poll does NOT re-fetch the NZB URL!
    eng.update_config(|c| c.no_dupes = DupAction::Ignore);
    let rss_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <rss version=\"2.0\"><channel><item>\n\
           <title>Duplicate.Release.2026</title>\n\
           <guid>dup-guid-1</guid>\n\
           <enclosure url=\"{fetch_url}\" length=\"128\" type=\"application/x-nzb\" />\n\
         </item></channel></rss>"
    );
    let rss_srv = MockHttpTestServer::spawn(move |_| {
        MockHttpResponse::ok("application/rss+xml", rss_xml.as_bytes().to_vec())
    })
    .await;
    let feed = RssFeedConfig {
        name: "dup_feed".into(),
        uri: rss_srv.url("/rss"),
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
    };
    let hits_before_rss = http_hits.load(Ordering::SeqCst);
    let rep1 = eng
        .poll_rss_feeds_list(&eng.config_snapshot(), std::slice::from_ref(&feed), true)
        .await
        .unwrap();
    assert_eq!(rep1.items_rejected, 1);
    let hits_after_poll1 = http_hits.load(Ordering::SeqCst);
    assert_eq!(hits_after_poll1, hits_before_rss + 1);

    let rep2 = eng
        .poll_rss_feeds_list(&eng.config_snapshot(), std::slice::from_ref(&feed), true)
        .await
        .unwrap();
    assert_eq!(rep2.items_rejected, 0);
    assert_eq!(
        http_hits.load(Ordering::SeqCst),
        hits_after_poll1,
        "second RSS poll must not re-fetch NZB URL already ignored as duplicate"
    );

    nzb_srv.abort();
}

#[tokio::test]
async fn run_pre_check_aborts_cleanly_on_cancel_without_creating_work_dir_or_failing() {
    let srv = MockNntpTestServer::builder(HashMap::new())
        .gate_stat_once()
        .spawn()
        .await;
    let eng = TestEngine::builder()
        .pre_check(true)
        .server(&srv, 1)
        .build();

    let nzo_id = eng
        .add_nzb(
            "precheck.nzb",
            stub_single_seg_nzb("precheck.txt", "missing_stat@pre.test"),
            AddJobOptions::default(),
        )
        .await;
    let work_dir = eng.job(&nzo_id).work_dir;
    // Remove work_dir created at ingest so we can verify `run_pre_check` does NOT recreate it after delete
    let _ = std::fs::remove_dir_all(&work_dir);

    let eng_dl = Arc::clone(&*eng);
    let dl_task = tokio::spawn(async move { eng_dl.download_next_job().await });

    srv.wait_for_stat_calls_at_least(1).await;
    eng.delete_job(&nzo_id, true).unwrap();
    srv.release_all();

    dl_task.await.unwrap().unwrap();
    assert!(eng.get_job(&nzo_id).unwrap().is_none());
    assert!(
        eng.get_history_item(&nzo_id).unwrap().is_none(),
        "deleted job during pre-check must not be recorded in History as Failed"
    );
    assert!(
        !work_dir.exists(),
        "deleted job during pre-check must not recreate work_dir"
    );
}

#[tokio::test]
async fn watch_scan_retries_transient_errors_and_caches_permanent_rejections() {
    let tmp = tempfile::tempdir().unwrap();
    let watch_dir = tmp.path().join("watch");
    std::fs::create_dir_all(&watch_dir).unwrap();

    let builder = TestEngine::at(tmp.path().join("data")).configure(|cfg| {
        cfg.watch_dir = Some(watch_dir.clone());
        cfg.no_dupes = DupAction::Ignore;
    });
    let dl_dir = builder.config_ref().download_dir.clone();
    let eng = builder.build();
    eng.pause_global(None).await;

    // Replace `download_dir` with a regular file so `create_dir_all(&work_dir)` fails with
    // transient `NzbError::Io` during watch-folder ingest.
    let _ = std::fs::remove_dir_all(&dl_dir);
    std::fs::write(&dl_dir, b"not-a-directory").unwrap();

    let valid_xml = stub_single_seg_nzb("watch_ok.bin", "watch_seg_1@watch.test");
    let valid_path = watch_dir.join("valid.nzb");
    let malformed_path = watch_dir.join("malformed.nzb");
    let corrupt_zip_path = watch_dir.join("corrupt.zip");
    std::fs::write(&valid_path, &valid_xml).unwrap();
    std::fs::write(&malformed_path, b"<nzb><unclosed").unwrap();
    std::fs::write(&corrupt_zip_path, b"PK\x03\x04not_a_valid_zip_archive").unwrap();

    // Scan 1: valid.nzb fails transiently (`NzbError::Io`); malformed.nzb (`Parse`) and
    // corrupt.zip (`Archive`) fail permanently and are cached in `watch_scanner`.
    let rep1 = eng.scan_watch_dir(false).await.unwrap();
    assert!(rep1.enqueued_jobs.is_empty());
    assert_eq!(rep1.failed_files.len(), 3);
    assert!(valid_path.exists());

    // Restore `download_dir` and re-scan: `valid.nzb` MUST be retried and ingested, while
    // `malformed.nzb` and `corrupt.zip` remain suppressed by the rejection cache!
    std::fs::remove_file(&dl_dir).unwrap();
    std::fs::create_dir_all(&dl_dir).unwrap();

    let rep2 = eng.scan_watch_dir(false).await.unwrap();
    assert_eq!(rep2.enqueued_jobs.len(), 1);
    assert_eq!(rep2.removed_files, vec![valid_path]);
    assert!(
        rep2.failed_files.is_empty(),
        "malformed/archive rejections must remain cached across scans, got: {:?}",
        rep2.failed_files
    );

    // Drop a duplicate NZB (`DupAction::Ignore` -> `Ok(out)` with `accepted == false`):
    // Scan 3 rejects & caches it; Scan 4 skips it without re-ingesting.
    let dup_path = watch_dir.join("dup.nzb");
    std::fs::write(&dup_path, &valid_xml).unwrap();
    let rep3 = eng.scan_watch_dir(false).await.unwrap();
    assert!(rep3.enqueued_jobs.is_empty());
    assert_eq!(rep3.failed_files.len(), 1);
    assert_eq!(rep3.failed_files[0].0, dup_path);

    let rep4 = eng.scan_watch_dir(false).await.unwrap();
    assert!(rep4.enqueued_jobs.is_empty());
    assert!(
        rep4.failed_files.is_empty(),
        "duplicate rejection must remain cached on subsequent scans"
    );
}

#[tokio::test]
async fn force_category_unpauses_sqlite_state_and_sync_retry_gate_does_not_block_other_jobs() {
    let eng = TestEngine::builder()
        .configure(|cfg| {
            cfg.categories = vec![
                CategoryConfig::default(),
                CategoryConfig {
                    name: "rush".into(),
                    priority: Some(Priority::Force),
                    pp: Some(PostProcessLevel::Repair),
                    script: Some("rush_post.sh".into()),
                    ..Default::default()
                },
                CategoryConfig {
                    name: "hold".into(),
                    priority: Some(Priority::Paused),
                    ..Default::default()
                },
            ];
        })
        .build();
    eng.pause_global(None).await;

    let id_a = eng
        .add_nzb(
            "alpha.nzb",
            stub_single_seg_nzb("alpha.bin", "alpha_1@force.test"),
            AddJobOptions::default(),
        )
        .await;
    let id_b = eng
        .add_nzb(
            "beta.nzb",
            stub_single_seg_nzb("beta.bin", "beta_1@force.test"),
            AddJobOptions::default(),
        )
        .await;

    // 1. Switch `id_a` to `hold` (Paused), then to `rush` (Force) -> SQLite must transition
    //    `paused = 0` and `status = Queued`!
    assert!(eng.change_job_category(&id_a, "hold").unwrap());
    let paused_a = eng.job(&id_a);
    assert!(paused_a.paused);
    assert_eq!(paused_a.status, JobStatus::Paused);
    assert!(eng.paused_jobs.lock().contains(&id_a));

    assert!(eng.change_job_category(&id_a, "rush").unwrap());
    let forced_a = eng.job(&id_a);
    assert_eq!(forced_a.category, "rush");
    assert_eq!(forced_a.priority, Priority::Force);
    assert_eq!(forced_a.pp_level, PostProcessLevel::Repair);
    assert_eq!(forced_a.script, "rush_post.sh");
    assert!(!forced_a.paused);
    assert_eq!(forced_a.status, JobStatus::Queued);
    assert!(!eng.paused_jobs.lock().contains(&id_a));

    // 2. When `id_a` is Paused with a verified postproc checkpoint on disk, switching to a
    //    `Priority::Force` category transitions SQLite directly to `JobStatus::Verifying`!
    eng.pause_job(&id_a).unwrap();
    save_file_postproc_checkpoint(
        &eng,
        &id_a,
        &forced_a.work_dir,
        "alpha.bin",
        b"verified-payload",
        true,
    );
    assert!(eng.change_job_category(&id_a, "rush").unwrap());
    let forced_pp_a = eng.job(&id_a);
    assert!(!forced_pp_a.paused);
    assert_eq!(forced_pp_a.status, JobStatus::Verifying);

    // 3. Synchronous `retry_job_with_filename` uses a short registration guard on `retry_gate`:
    //    while `id_a` is suspended mid-retry in `retry_job_with_filename_async`, a sync retry on
    //    `id_a` is refused immediately, while a sync retry on `id_b` succeeds without blocking and
    //    cleans up `id_b` from `retry_gate`.
    eng.store.clear_postproc_checkpoint(&id_a).unwrap();
    let mut reset_a = eng.job(&id_a);
    reset_a.status = JobStatus::Paused;
    reset_a.paused = true;
    eng.store.update_job_progress(&reset_a).unwrap();
    eng.pause_job(&id_b).unwrap();

    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    *eng.retry_pre_apply_hook.lock() = Some(Arc::clone(&barrier));
    let eng_async = Arc::clone(&*eng);
    let id_a_clone = id_a.clone();
    let async_retry_task = tokio::spawn(async move {
        eng_async
            .retry_job_with_filename_async(&id_a_clone, None, None)
            .await
    });

    // Wait until `id_a` has entered `retry_gate` and reached `retry_pre_apply_hook`
    let wait = nzbrush_test_support::Poll::within(std::time::Duration::from_millis(500));
    while !wait.expired() {
        if eng.retry_gate.lock().contains(&id_a) {
            break;
        }
        wait.retry().await;
    }
    assert!(eng.retry_gate.lock().contains(&id_a));

    // Sync retry on the SAME job (`id_a`) is refused immediately
    let same_out = eng.retry_job_with_filename(&id_a, None, None).unwrap();
    assert_eq!(
        same_out,
        RetryOutcome::Refused("A retry of this job is already starting".into())
    );

    // Sync retry on ANOTHER job (`id_b`) completes immediately without waiting for `id_a`
    let other_out = eng
        .retry_job_with_filename(&id_b, None, Some("SyncPw".into()))
        .unwrap();
    assert_eq!(other_out, RetryOutcome::Started(id_b.clone()));
    assert!(!eng.retry_gate.lock().contains(&id_b));
    let resumed_b = eng.job(&id_b);
    assert_eq!(resumed_b.status, JobStatus::Queued);
    assert_eq!(resumed_b.password.as_deref(), Some("SyncPw"));

    // Release `id_a`'s async retry and verify its gate entry is removed on completion
    barrier.wait().await;
    let async_out = async_retry_task.await.unwrap().unwrap();
    assert_eq!(async_out, RetryOutcome::Started(id_a.clone()));
    assert!(!eng.retry_gate.lock().contains(&id_a));
}

async fn run_supplemental_payload_replacement_case(
    nzb_name: &str,
    domain: &str,
    orig_byte: u8,
    sup_data: &[u8],
    sup_parts: usize,
) {
    let mut articles = HashMap::new();
    let now = Timestamp::now().as_second();
    let orig_xml = chunked_files_nzb(
        None,
        now - 600,
        &[(
            "payload.bin",
            &vec![orig_byte; 384],
            3,
            &format!("orig@{domain}"),
            &[1],
        )],
        &mut articles,
    );
    let sup_xml = chunked_files_nzb(
        None,
        now - 120,
        &[(
            "payload.bin",
            sup_data,
            sup_parts,
            &format!("sup@{domain}"),
            &[],
        )],
        &mut articles,
    );

    let srv = MockNntpTestServer::spawn(articles).await;
    let eng = TestEngine::builder().server(&srv, 2).build();

    let nzo_id = add_and_expect_failed(&eng, nzb_name, &orig_xml).await;
    assert!(eng.assert_history_failed(&nzo_id).perf_telemetry.is_none());
    let trace = eng.history_timeline(&nzo_id).unwrap().unwrap();
    assert!(!trace.timeline.is_empty());
    assert!(trace.timeline.iter().any(|bin| bin.bytes > 0));
    let new_id = eng
        .retry_job(&nzo_id, Some(sup_xml.as_bytes()), None)
        .unwrap()
        .started()
        .expect("retry must start")
        .to_string();
    let hist = run_idle_expect_completed(&eng, &new_id).await;
    assert_eq!(read_published_file(&hist.storage, "payload.bin"), sup_data);
}

#[tokio::test]
async fn supplemental_retry_replaces_incompatible_source_without_mixing_bytes() {
    run_supplemental_payload_replacement_case("p101a.nzb", "p101a.test", 0x44, &[0x33u8; 384], 3)
        .await;
}

#[tokio::test]
async fn supplemental_retry_replaces_resegmented_file_without_overlap_conflict() {
    let expected: Vec<u8> = (0u16..384).map(|b| b as u8).collect();
    run_supplemental_payload_replacement_case("p101b.nzb", "p101b.test", 0x55, &expected, 2).await;
}

#[tokio::test]
async fn supplemental_retry_refreshes_post_date_for_retention_filter() {
    // P2-04: primary provider has `retention_days = 180` and hosts the fresh supplemental
    // article; backup provider has `retention_days = 3000` and has neither article (so the
    // pool does NOT trigger the 0-matching-servers bogus-date fallback). Original NZB posted
    // 400 days ago fails; retry with supplemental NZB posted 2 minutes ago refreshes `post_date`.
    let mut short_ret_articles = HashMap::new();
    let now = Timestamp::now().as_second();
    let fresh_date = now - 120;

    let orig_xml = build_multipart_file_nzb(
        "payload.bin",
        now - 400 * 86_400,
        &[("old-1@p204.test", &[0x77u8; 128])],
        &[0],
        &mut short_ret_articles,
    );

    let fresh_data = vec![0x88u8; 256];
    let sup_xml = build_multipart_file_nzb(
        "payload.bin",
        fresh_date,
        &[("fresh-1@p204.test", &fresh_data)],
        &[],
        &mut short_ret_articles,
    );

    let short_srv = MockNntpTestServer::spawn(short_ret_articles).await;
    let long_srv = MockNntpTestServer::spawn(HashMap::new()).await;

    let mut short_cfg = short_srv.sim_server("short_ret", 0, 2);
    short_cfg.retention_days = 180;
    let mut long_cfg = long_srv.sim_server("long_ret", 1, 2);
    long_cfg.retention_days = 3000;

    let eng = TestEngine::builder()
        .add_server(short_cfg)
        .add_server(long_cfg)
        .build();

    let nzo_id = add_and_expect_failed(&eng, "p204.nzb", &orig_xml).await;
    let new_id = eng
        .retry_job(&nzo_id, Some(sup_xml.as_bytes()), None)
        .unwrap()
        .started()
        .expect("retry must start")
        .to_string();

    let updated_files = eng.store.get_job_files(&new_id).unwrap();
    assert_eq!(updated_files[0].post_date, fresh_date);

    let hist = run_idle_expect_completed(&eng, &new_id).await;
    assert_eq!(
        read_published_file(&hist.storage, "payload.bin"),
        fresh_data
    );
}

#[tokio::test]
async fn retry_in_place_incompatible_supplemental_deletes_stale_file_before_downloadable() {
    let mut articles = HashMap::new();
    let now = Timestamp::now().as_second();
    let orig_xml = chunked_files_nzb(
        None,
        now - 600,
        &[(
            "payload.bin",
            &[0x44u8; 384],
            3,
            "orig@inplacerace.test",
            &[1],
        )],
        &mut articles,
    );
    let sup_xml = chunked_files_nzb(
        None,
        now - 120,
        &[(
            "payload.bin",
            &[0x33u8; 384],
            3,
            "sup@inplacerace.test",
            &[],
        )],
        &mut articles,
    );

    let srv = MockNntpTestServer::spawn(articles).await;
    let eng = TestEngine::builder().server(&srv, 2).build();

    let nzo_id = eng
        .add_nzb(
            "inplacerace.nzb",
            orig_xml.as_bytes(),
            AddJobOptions::default(),
        )
        .await;

    // Pause the job in place and plant a stale on-disk partial file containing old 0x44 bytes.
    eng.pause_job(&nzo_id).unwrap();
    let work_dir = eng.job(&nzo_id).work_dir;
    std::fs::create_dir_all(&work_dir).unwrap();
    let stale_partial = work_dir.join("payload.bin");
    std::fs::write(&stale_partial, vec![0x44u8; 384]).unwrap();

    // An invalid supplemental NZB must error out cleanly without leaking `active_download_ids`.
    assert!(eng.retry_job(&nzo_id, Some(b"<nzb><broken"), None).is_err());
    assert!(
        !eng.active_download_ids.lock().contains(&nzo_id),
        "failed in-place retry must release active_download_ids"
    );

    // Pause `retry_in_place` right after SQLite commits `status = 'Queued'` and right BEFORE
    // `cleanup_replaced_retry_files` removes `payload.bin`, verifying the scheduler cannot claim
    // the job in that window.
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    NzbEngine::set_retry_pre_cleanup_hook(&nzo_id, move || {
        let _ = entered_tx.send(());
        let _ = release_rx.recv();
    });

    let eng_retry = Arc::clone(&*eng);
    let nzo_retry = nzo_id.clone();
    let sup_bytes = sup_xml.into_bytes();
    let retry_task = tokio::task::spawn_blocking(move || {
        eng_retry.retry_job(&nzo_retry, Some(&sup_bytes), None)
    });

    tokio::time::timeout(Duration::from_secs(5), entered_rx)
        .await
        .expect("retry_in_place must reach pre-cleanup hook")
        .unwrap();

    // Inside the post-commit, pre-cleanup window:
    let mid_job = eng.job(&nzo_id);
    assert_eq!(mid_job.status, JobStatus::Queued);
    assert!(!mid_job.paused);
    assert!(
        stale_partial.exists(),
        "stale partial file must still exist at pre-cleanup hook"
    );
    assert!(
        eng.active_download_ids.lock().contains(&nzo_id),
        "active_download_ids must guard nzo_id until stale files are deleted"
    );
    assert!(
        !eng.download_next_job().await.unwrap(),
        "download_next_job must NOT claim job before cleanup_replaced_retry_files finishes"
    );

    // Let cleanup complete and verify `active_download_ids` is released cleanly.
    release_tx.send(()).unwrap();
    let outcome = retry_task.await.unwrap().unwrap();
    assert_eq!(outcome, RetryOutcome::Started(nzo_id.clone()));
    assert!(
        !stale_partial.exists(),
        "stale partial file must be deleted before retry returns"
    );
    assert!(
        !eng.active_download_ids.lock().contains(&nzo_id),
        "active_download_ids must be released cleanly once retry completes"
    );

    // Now `download_next_job` must immediately pick up the job and finish with the new 0x33 bytes.
    assert!(
        eng.download_next_job().await.unwrap(),
        "download_next_job must immediately claim job after retry releases active_download_ids"
    );
    let hist = run_idle_expect_completed(&eng, &nzo_id).await;
    assert_eq!(
        read_published_file(&hist.storage, "payload.bin"),
        vec![0x33u8; 384]
    );
}

#[tokio::test]
async fn supplemental_retry_multifile_reuses_completed_file_without_redownloading_or_duplicating() {
    // Codex P3-01: original multi-file NZB has `ep1.mkv` (3 segs, succeeds) and `ep2.mkv`
    // (3 segs, seg 2 returns 430 -> job fails). Retrying with a full-pack supplemental NZB
    // where `ep1.mkv` shares its Message-IDs and `ep2.mkv` has replacement Message-IDs must
    // reuse completed `ep1.mkv`, fetch ONLY `ep2.mkv`, and publish ONLY `ep1.mkv` + `ep2.mkv`.
    let mut articles = HashMap::new();
    let now = Timestamp::now().as_second();

    let expected_ep1: Vec<u8> = [[0x11u8; 128], [0x12u8; 128], [0x13u8; 128]]
        .into_iter()
        .flatten()
        .collect();
    let expected_ep2: Vec<u8> = [[0x21u8; 128], [0x22u8; 128], [0x23u8; 128]]
        .into_iter()
        .flatten()
        .collect();

    let orig_xml = chunked_files_nzb(
        None,
        now - 600,
        &[
            ("ep1.mkv", &expected_ep1, 3, "orig-ep1@p301.test", &[]),
            ("ep2.mkv", &expected_ep2, 3, "orig-ep2@p301.test", &[1]),
        ],
        &mut articles,
    );
    let sup_xml = chunked_files_nzb(
        None,
        now - 120,
        &[
            ("ep1.mkv", &expected_ep1, 3, "orig-ep1@p301.test", &[]),
            ("ep2.mkv", &expected_ep2, 3, "sup-ep2@p301.test", &[]),
        ],
        &mut articles,
    );

    let srv = MockNntpTestServer::spawn(articles).await;
    let eng = TestEngine::builder()
        .server(&srv, 1)
        .configure(|c| c.fail_hopeless_jobs = false)
        .build();

    let nzo_id = add_and_expect_failed(&eng, "p301_pack.nzb", &orig_xml).await;
    srv.clear_requested_mids();

    let new_id = eng
        .retry_job(&nzo_id, Some(sup_xml.as_bytes()), None)
        .unwrap()
        .started()
        .expect("retry must start")
        .to_string();
    let hist = run_idle_expect_completed(&eng, &new_id).await;

    let mut retry_fetches = srv.requested_mids();
    retry_fetches.sort();
    assert_eq!(
        retry_fetches,
        vec![
            "<sup-ep2-1@p301.test>".to_string(),
            "<sup-ep2-2@p301.test>".to_string(),
            "<sup-ep2-3@p301.test>".to_string(),
        ],
        "retry must fetch ONLY ep2.mkv's 3 segments (not ep1.mkv)"
    );

    assert!(
        Path::new(&hist.storage).is_dir(),
        "expected published directory"
    );
    let published = read_published_files_map(&hist.storage);
    let mut published_names: Vec<&str> = published.keys().map(String::as_str).collect();
    published_names.sort_unstable();
    assert_eq!(
        published_names,
        vec!["ep1.mkv", "ep2.mkv"],
        "published directory must contain ONLY ep1.mkv and ep2.mkv (no ep1.1.mkv)"
    );
    assert_eq!(published["ep1.mkv"], expected_ep1);
    assert_eq!(published["ep2.mkv"], expected_ep2);
}

#[tokio::test]
async fn propagation_delay_caches_post_dates_refreshes_on_retry_and_prunes_removed_jobs() {
    let now = Timestamp::now().as_second();
    let make_nzb = |files: &[(&str, i64, &str, usize)]| {
        let body: String = files
            .iter()
            .map(|(fname, date, mid, bytes)| {
                format!(
                    "  <file poster=\"test@nzb\" date=\"{date}\" subject=\"test &quot;{fname}&quot; yEnc (1/1)\">\n\
                     \x20   <groups><group>alt.binaries.test</group></groups>\n\
                     \x20   <segments><segment bytes=\"{bytes}\" number=\"1\">{mid}</segment></segments>\n\
                     \x20 </file>\n"
                )
            })
            .collect();
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{body}</nzb>"
        )
    };

    let eng = TestEngine::builder()
        .configure(|cfg| {
            cfg.propagation_delay_mins = 60;
            cfg.top_only = false;
        })
        .build();

    let delayed_xml = make_nzb(&[
        ("part1.bin", now - 600, "p37-d1@test", 512),
        ("part2.bin", now - 120, "p37-d2@test", 512),
    ]);
    let ready_xml = make_nzb(&[
        ("ready.bin", now - 7200, "p37-r1@test", 256),
        ("bogus-future.bin", now + 86_400, "p37-r2@test", 256),
    ]);

    let delayed_id = eng
        .add_nzb(
            "delayed.nzb",
            delayed_xml.as_bytes(),
            AddJobOptions::default(),
        )
        .await;
    let ready_id = eng
        .add_nzb("ready.nzb", ready_xml.as_bytes(), AddJobOptions::default())
        .await;

    // 1. First tick populates the cache for both skipped and selected jobs, skipping delayed_id.
    let picked = eng
        .select_next_downloadable_job()
        .unwrap()
        .expect("ready job should be selected");
    assert_eq!(picked.nzo_id, ready_id);
    {
        let cache = eng.propagation_post_date_cache.lock();
        assert_eq!(cache.len(), 2);
        assert_eq!(cache[&delayed_id].0, 0);
        assert_eq!(cache[&delayed_id].2, vec![now - 600, now - 120]);
        assert_eq!(cache[&ready_id].2, vec![now - 7200, now + 86_400]);
    }

    // 2. Subsequent tick reuses cached dates without re-querying SQLite.
    eng.propagation_post_date_cache
        .lock()
        .get_mut(&delayed_id)
        .unwrap()
        .2 = vec![now - 7200];
    let picked_from_cache = eng
        .select_next_downloadable_job()
        .unwrap()
        .expect("cached old post_date should allow delayed_id to be selected");
    assert_eq!(picked_from_cache.nzo_id, delayed_id);

    // 3. Supplemental retry increments retry_count and adds a newer file -> automatic cache miss
    //    and refresh from SQLite, deferring delayed_id again.
    let sup_xml = make_nzb(&[("part3.bin", now - 30, "p37-d3@test", 512)]);
    assert_eq!(
        eng.retry_job(&delayed_id, Some(sup_xml.as_bytes()), None)
            .unwrap()
            .started(),
        Some(delayed_id.as_str())
    );
    let picked_after_retry = eng
        .select_next_downloadable_job()
        .unwrap()
        .expect("refreshed newer file date should defer delayed_id and select ready_id");
    assert_eq!(picked_after_retry.nzo_id, ready_id);
    {
        let cache = eng.propagation_post_date_cache.lock();
        assert_eq!(cache[&delayed_id].0, 1);
        assert_eq!(cache[&delayed_id].2, vec![now - 600, now - 120, now - 30]);
    }

    // 4. Removing a job prunes its stale key on the next scheduling tick.
    assert!(eng.delete_job(&delayed_id, false).unwrap());
    let picked_after_delete = eng
        .select_next_downloadable_job()
        .unwrap()
        .expect("ready_id should still be selected");
    assert_eq!(picked_after_delete.nzo_id, ready_id);
    {
        let cache = eng.propagation_post_date_cache.lock();
        assert!(!cache.contains_key(&delayed_id));
        assert!(cache.contains_key(&ready_id));
    }

    // 5. Disabling propagation delay clears the cache completely.
    eng.config.lock().propagation_delay_mins = 0;
    let _ = eng.select_next_downloadable_job().unwrap();
    assert!(eng.propagation_post_date_cache.lock().is_empty());

    // 6. Emptying the queue while propagation delay is enabled also clears the cache.
    eng.config.lock().propagation_delay_mins = 60;
    let _ = eng.select_next_downloadable_job().unwrap();
    assert!(eng
        .propagation_post_date_cache
        .lock()
        .contains_key(&ready_id));
    assert!(eng.delete_job(&ready_id, false).unwrap());
    assert!(eng.select_next_downloadable_job().unwrap().is_none());
    assert!(eng.propagation_post_date_cache.lock().is_empty());
}

#[tokio::test]
async fn test_retry_failed_job_postproc_only_preserves_files_and_skips_download() {
    let eng = TestEngine::new_default();
    eng.pause_global(None).await;
    eng.pause_pp();

    let nzb = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="t@test" date="1700000000" subject="&quot;archive.rar&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="1024" number="1">pp-only-1@test</segment></segments>
  </file>
</nzb>"#;
    let old_id = eng
        .add_nzb("pp_only.nzb", nzb.as_bytes(), AddJobOptions::default())
        .await;

    let mut job = eng.job(&old_id);
    std::fs::create_dir_all(&job.work_dir).unwrap();
    let payload_path = job.work_dir.join("archive.rar");
    std::fs::write(&payload_path, b"downloaded-archive-payload").unwrap();
    let stale_unpack = job.work_dir.join(format!("_UNPACK_{old_id}"));
    std::fs::create_dir_all(&stale_unpack).unwrap();
    std::fs::write(stale_unpack.join("corrupt.bin"), b"bad-extract").unwrap();

    job.status = JobStatus::Failed;
    job.fail_message = "Wrong password".into();
    eng.update_job_record(&job).unwrap();

    let hist = HistoryRecord {
        nzo_id: old_id.clone(),
        name: job.name.clone(),
        nzb_name: "pp_only.nzb".into(),
        category: job.category.clone(),
        pp: "U".into(),
        script: String::new(),
        status: "Failed".into(),
        fail_message: "Wrong password".into(),
        bytes: 1024,
        storage: String::new(),
        path: job.work_dir.to_string_lossy().into_owned(),
        completed: 1_700_000_100,
        download_time: 2,
        postproc_time: 1,
        archived: false,
        stage_log: Vec::new(),
        retry_count: 0,
        password: None,
        failure_url: None,
        content_hash: String::new(),
        perf_telemetry: None,
        stage_timings: None,
    };
    eng.upsert_history_record(&hist).unwrap();

    assert!(eng.can_repostprocess_failed_job(&old_id));

    let outcome = eng
        .retry_failed_job_postproc_only(&old_id, Some("CorrectPw".into()))
        .unwrap();
    let new_id = match outcome {
        RetryOutcome::Started(id) => id,
        RetryOutcome::Refused(r) => panic!("expected Started, got Refused({r})"),
    };
    assert_ne!(new_id, old_id);
    assert!(eng.get_history_item(&old_id).unwrap().is_none());

    let retried = eng.job(&new_id);
    assert_eq!(retried.status, JobStatus::Verifying);
    assert!(!retried.paused);
    assert_eq!(retried.retry_count, 1);
    assert_eq!(retried.password.as_deref(), Some("CorrectPw"));
    assert_eq!(
        std::fs::read(&payload_path).unwrap(),
        b"downloaded-archive-payload"
    );
    assert!(
        !stale_unpack.exists(),
        "stale _UNPACK_<old_id> staging must be cleared"
    );

    // Must skip download queue and be selectable directly by the post-processing lane.
    eng.resume_global().await;
    assert!(eng.select_next_downloadable_job().unwrap().is_none());
    eng.resume_pp();
    let (next_pp, _, _) = eng
        .claim_next_postproc_job(false)
        .unwrap()
        .expect("repostprocessed job must be queued for post-processing");
    assert_eq!(next_pp.nzo_id, new_id);
}

#[tokio::test]
async fn test_retry_failed_job_postproc_only_refuses_when_payload_missing_or_symlink_only() {
    let eng = TestEngine::new_default();
    eng.pause_global(None).await;

    let nzb = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="t@test" date="1700000000" subject="&quot;movie.rar&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="1024" number="1">pp-miss-1@test</segment></segments>
  </file>
</nzb>"#;
    let old_id = eng
        .add_nzb("pp_missing.nzb", nzb.as_bytes(), AddJobOptions::default())
        .await;

    let mut job = eng.job(&old_id);
    std::fs::create_dir_all(&job.work_dir).unwrap();
    // Only meta/hidden/zero-byte/stale-unpack files exist -> NOT valid payload.
    std::fs::write(job.work_dir.join("__nzbrush_job.nzb"), b"<nzb/>").unwrap();
    std::fs::write(job.work_dir.join(".hidden"), b"hidden").unwrap();
    std::fs::write(job.work_dir.join("empty.rar"), b"").unwrap();
    let stale_unpack = job.work_dir.join(format!("_UNPACK_{old_id}"));
    std::fs::create_dir_all(&stale_unpack).unwrap();
    std::fs::write(stale_unpack.join("leftover.mkv"), b"stale").unwrap();

    #[cfg(unix)]
    {
        let external = eng.base_dir.join("external_secret.bin");
        std::fs::write(&external, b"do-not-follow").unwrap();
        std::os::unix::fs::symlink(&external, job.work_dir.join("link.rar")).unwrap();
    }

    job.status = JobStatus::Failed;
    job.fail_message = "Unpack failed".into();
    eng.update_job_record(&job).unwrap();

    assert!(!eng.can_repostprocess_failed_job(&old_id));
    let refused = eng.retry_failed_job_postproc_only(&old_id, None).unwrap();
    assert_eq!(
        refused,
        RetryOutcome::Refused(
            "Downloaded files are no longer present; use full Retry instead".into()
        )
    );
    assert_eq!(eng.job(&old_id).status, JobStatus::Failed);

    // Removing work_dir completely also refuses cleanly.
    std::fs::remove_dir_all(&job.work_dir).unwrap();
    assert!(!eng.can_repostprocess_failed_job(&old_id));
    let refused_missing = eng.retry_failed_job_postproc_only(&old_id, None).unwrap();
    assert_eq!(
        refused_missing,
        RetryOutcome::Refused(
            "Downloaded files are no longer present; use full Retry instead".into()
        )
    );
}
