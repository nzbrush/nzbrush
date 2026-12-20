use super::*;

#[tokio::test]
async fn background_download_slots_overlap_and_drain_after_limit_reduction() {
    let mut jobs = Vec::new();
    let mut bodies = HashMap::new();
    for i in 0..3 {
        let name = format!("parallel{i}");
        let (xml, parts) = build_single_yenc_nzb(&name, &format!("{name}.bin"), &[i; 512]);
        bodies.extend(parts);
        jobs.push((name, xml));
    }
    let srv = MockNntpTestServer::builder(bodies)
        .delay(Duration::from_millis(400))
        .spawn()
        .await;
    let engine = TestEngine::builder()
        .server(&srv, 4)
        .pre_check(false)
        .build();
    let mut ids = Vec::new();
    for (name, xml) in jobs {
        ids.push(
            engine
                .add_nzb_simple(
                    &format!("{name}.nzb"),
                    &xml,
                    &name,
                    PostProcessLevel::Download,
                )
                .await,
        );
    }
    let (_, guard) = engine.claim_next_downloadable_job().unwrap().unwrap();
    assert!(engine.claim_next_downloadable_job().unwrap().is_none());
    drop(guard);
    engine.update_config(|cfg| cfg.max_concurrent_downloads = 2);
    let _loops = engine.engine.spawn_background_loops();
    tokio::time::timeout(Duration::from_secs(10), async {
        let polling = nzbrush_test_support::Poll::within(std::time::Duration::from_secs(30));
        while engine.active_download_ids.lock().len() < 2 {
            assert!(!polling.expired(), "condition did not settle");
            polling.retry().await;
        }
        assert_eq!(engine.active_download_ids.lock().len(), 2);
        engine.update_config(|cfg| cfg.max_concurrent_downloads = 1);
        assert!(engine.claim_next_downloadable_job().unwrap().is_none());
        for id in ids {
            let polling = nzbrush_test_support::Poll::within(std::time::Duration::from_secs(30));
            while engine.get_history_item(&id).unwrap().is_none() {
                assert!(!polling.expired(), "condition did not settle");
                polling.retry().await;
            }
            engine.assert_history_completed(&id);
        }
    })
    .await
    .expect("two active downloads followed by a drained queue");
    assert_eq!(srv.body_calls(), 3);
}

fn required_sim_server(srv: &MockNntpTestServer, name: &str, connections: usize) -> ServerConfig {
    let mut cfg = srv.sim_server(name, 0, connections);
    cfg.required = true;
    cfg
}

fn build_dated_two_file_nzb(
    tag: &str,
    (name1, date1, payload1): (&str, i64, &[u8]),
    (name2, date2, payload2): (&str, i64, &[u8]),
) -> (String, HashMap<String, Vec<u8>>) {
    NzbFixtureBuilder::new(tag)
        .add_file(
            NzbFileSpec::new(name1, payload1, payload1.len().max(1))
                .date(date1)
                .unframed_single_part(),
        )
        .add_file(
            NzbFileSpec::new(name2, payload2, payload2.len().max(1))
                .date(date2)
                .unframed_single_part(),
        )
        .build()
        .into_xml_and_bodies()
}

#[test]
fn direct_unpack_progress_formats_known_and_unknown_set_sizes() {
    assert_eq!(format_direct_unpack_progress(0, Some(12)), None);
    assert_eq!(
        format_direct_unpack_progress(3, Some(12)).as_deref(),
        Some("03/12")
    );
    assert_eq!(
        format_direct_unpack_progress(7, Some(120)).as_deref(),
        Some("007/120")
    );
    assert_eq!(
        format_direct_unpack_progress(5, None).as_deref(),
        Some("05")
    );
    // A count past the known total (rename or late volume) falls back to the current volume.
    assert_eq!(
        format_direct_unpack_progress(13, Some(12)).as_deref(),
        Some("13")
    );

    let one = [
        "a.part1.rar",
        "a.part2.rar",
        "a.par2",
        "A.part3.rar",
        "a.nfo",
    ];
    assert_eq!(single_rar_set_volume_count(one.into_iter()), Some(3));
    let legacy = ["b.rar", "b.r00", "b.r01"];
    assert_eq!(single_rar_set_volume_count(legacy.into_iter()), Some(3));
    let two = ["a.part1.rar", "b.part1.rar"];
    assert_eq!(single_rar_set_volume_count(two.into_iter()), None);
    assert_eq!(single_rar_set_volume_count(["x.mkv"].into_iter()), None);
}

#[test]
fn compute_download_pipeline_limits_scales_and_clamps_safely() {
    use download::{
        compute_download_pipeline_limits, compute_download_pipeline_limits_adaptive,
        DownloadPipelineLimits, INFLIGHT_BYTE_BUDGET, MAX_INFLIGHT_BYTE_BUDGET,
    };

    const MIB: usize = 1024 * 1024;
    const GIB: usize = 1024 * MIB;

    let check = |conns, depth, max_inf, cache, work_cap, result_cap, budget, ready_queue_cap| {
        assert_eq!(
            compute_download_pipeline_limits(conns, depth, max_inf, cache),
            DownloadPipelineLimits {
                work_cap,
                result_cap,
                inflight_byte_budget: budget,
                ready_queue_cap,
            }
        );
    };
    let check_adaptive =
        |conns, depth, adaptive_depth, max_inf, cache, work_cap, result_cap, budget, ready_cap| {
            assert_eq!(
                compute_download_pipeline_limits_adaptive(
                    conns,
                    depth,
                    adaptive_depth,
                    max_inf,
                    cache,
                ),
                DownloadPipelineLimits {
                    work_cap,
                    result_cap,
                    inflight_byte_budget: budget,
                    ready_queue_cap: ready_cap,
                }
            );
        };

    // Single in-flight article preserves 32 MiB byte budget and small channel caps (no deadlock risk).
    check(1, 2, 1, 64 * MIB, 4, 4, INFLIGHT_BYTE_BUDGET, 8);
    check(1, 1, 1, 256 * MIB, 4, 4, INFLIGHT_BYTE_BUDGET, 8);
    check_adaptive(1, 2, 12, 1, 64 * MIB, 4, 4, INFLIGHT_BYTE_BUDGET, 8);
    // High-connection production pool with fixed depth (60 conns, depth 2, 256 max inflight, 64 MiB cache).
    check(60, 2, 256, 64 * MIB, 120, 240, 64 * MIB, 240);
    // Adaptive production pools respect configured `max_inflight` while scaling up when raised.
    check_adaptive(50, 2, 12, 256, 128 * MIB, 256, 200, 128 * MIB, 512);
    check_adaptive(60, 2, 12, 256, 256 * MIB, 256, 240, 256 * MIB, 512);
    check_adaptive(50, 2, 12, 1024, 128 * MIB, 600, 200, 128 * MIB, 1200);
    check_adaptive(60, 2, 12, 1024, 256 * MIB, 720, 240, 256 * MIB, 1440);
    // Low configured `max_inflight` bounds channel capacities cleanly.
    check_adaptive(8, 2, 12, 6, 64 * MIB, 6, 6, 64 * MIB, 12);
    check(2, 4, 2, 64 * MIB, 4, 4, 64 * MIB, 8);
    // Extreme config clamps safely so channel depth and in-flight RAM stay bounded at 384 MiB.
    check(200, 8, 2048, GIB, 1024, 256, MAX_INFLIGHT_BYTE_BUDGET, 2048);
    // Tiny article cache retains backward-compatible 32 MiB minimum byte budget.
    check(60, 2, 256, 2 * MIB, 120, 240, 32 * MIB, 240);
    // Degenerate/overflowing inputs clamp cleanly without panicking.
    check(0, 0, 0, 0, 4, 4, 32 * MIB, 8);
    check(
        usize::MAX,
        8,
        usize::MAX,
        usize::MAX,
        1024,
        256,
        MAX_INFLIGHT_BYTE_BUDGET,
        2048,
    );
}

#[tokio::test]
async fn high_concurrency_download_and_single_inflight_complete_with_telemetry() {
    // Keep a second live `Dispatch` registered in `tracing-core`'s global `DISPATCHERS` list while
    // our scoped subscriber is active so `has_just_one` stays `false` and concurrent test threads
    // running with `NoSubscriber` cannot cache `Interest::never()` on newly registered callsites.
    let multi_dispatch_anchor = tracing::Dispatch::new(CapturingTracingSubscriber::new());
    let _anchor_guard = tracing::dispatcher::set_default(&multi_dispatch_anchor);

    async fn run_telemetry_case(
        prefix: &str,
        (num_files, parts_per_file): (usize, usize),
        delay_ms: u64,
        depth: usize,
        max_inflight: usize,
        timeout_secs: u64,
    ) -> (MockNntpTestServer, BTreeMap<String, String>) {
        let part_len = 4096usize;
        let expected_files: Vec<(String, Vec<u8>)> = (0..num_files)
            .map(|fidx| {
                let fname = format!("{prefix}_{fidx:02}.bin");
                let data = deterministic_payload((1000 + fidx) as u64, parts_per_file * part_len);
                (fname, data)
            })
            .collect();
        let file_refs: Vec<(&str, &[u8], usize)> = expected_files
            .iter()
            .map(|(n, d)| (n.as_str(), d.as_slice(), part_len))
            .collect();
        let (nzb_xml, bodies, _) = build_yenc_nzb(prefix, &file_refs);

        let srv = MockNntpTestServer::builder(bodies)
            .delay(Duration::from_millis(delay_ms))
            .spawn()
            .await;

        let engine = TestEngine::builder()
            .server(&srv, 16)
            .configure(|cfg| {
                cfg.articles_per_request = depth;
                cfg.max_inflight_articles = max_inflight;
                cfg.article_cache_limit_bytes = 64 * 1024 * 1024;
                cfg.servers[0].articles_per_request = Some(depth);
            })
            .build();

        let nzo_id = engine
            .add_nzb_simple(
                &format!("{prefix}.nzb"),
                &nzb_xml,
                &format!("Job_{prefix}"),
                PostProcessLevel::Download,
            )
            .await;

        let sub = CapturingTracingSubscriber::new();
        {
            let _sub_guard = sub.set_default();
            tracing::callsite::rebuild_interest_cache();
            tokio::time::timeout(Duration::from_secs(timeout_secs), engine.run_until_idle())
                .await
                .expect("download must complete without deadlock")
                .unwrap();
        }

        let hist = engine.assert_history_completed(&nzo_id);
        let out_dir = PathBuf::from(&hist.path);
        for (fname, expected) in &expected_files {
            assert_eq!(
                &std::fs::read(out_dir.join(fname)).unwrap(),
                expected,
                "byte mismatch for {fname}"
            );
        }

        let captured = sub.events();
        let completed = captured
            .iter()
            .find(|e| {
                e.get("component").map(String::as_str) == Some("download")
                    && e.get("message")
                        .is_some_and(|m| m.contains("Download phase completed"))
            })
            .cloned()
            .unwrap_or_else(|| {
                panic!(
                    "missing 'Download phase completed' telemetry event for {prefix}; captured {} events: {captured:?}",
                    captured.len()
                )
            });
        (srv, completed)
    }

    let assert_telemetry_eq = |ev: &BTreeMap<String, String>, pairs: &[(&str, &str)]| {
        for &(k, v) in pairs {
            assert_eq!(
                ev.get(k).map(String::as_str),
                Some(v),
                "field {k} in {ev:?}"
            );
        }
    };

    // ── Subcase 1: High-concurrency pool (16 conns, depth 2, 120 segments across 6 files) ──
    let (srv_hi, completed_hi) = run_telemetry_case("hi", (6, 20), 2, 2, 256, 30).await;
    assert!(
        srv_hi.connections_accepted() >= 4,
        "16-connection pool with 120 segments should fan out across multiple connections, got {}",
        srv_hi.connections_accepted()
    );
    let hi_budget = (64 * 1024 * 1024).to_string();
    assert_telemetry_eq(
        &completed_hi,
        &[
            ("effective_max_conns", "16"),
            ("effective_depth", "2"),
            ("work_cap", "192"),
            ("result_cap", "64"),
            ("inflight_byte_budget", &hi_budget),
            ("decoded_inline_segs", "120"),
            ("decoded_blocking_segs", "0"),
        ],
    );
    let peak_segs_hi: usize = completed_hi["peak_inflight_segs"].parse().unwrap();
    assert!(
        peak_segs_hi > 1 && peak_segs_hi <= 120,
        "expected peak_inflight_segs in 2..=120, got {peak_segs_hi}"
    );
    let peak_bytes_hi: usize = completed_hi["peak_inflight_bytes"].parse().unwrap();
    assert!(peak_bytes_hi > 0, "expected peak_inflight_bytes > 0");
    for key in [
        "select_wait_ms",
        "write_seg_ms",
        "db_flush_ms",
        "file_finalize_ms",
        "budget_throttle_hits",
        "budget_blocked_ms",
        "work_chan_full_hits",
        "nntp_max_depth",
        "nntp_starved_ms",
        "nntp_bp_ms",
        "nntp_first_byte_rtt_us",
        "buf_pool_hits",
        "buf_pool_misses",
    ] {
        assert!(
            completed_hi.contains_key(key),
            "missing telemetry field '{key}' in {completed_hi:?}"
        );
    }

    // ── Subcase 2: max_inflight_articles = 1 completes cleanly without deadlock ──
    let (_srv_one, completed_one) = run_telemetry_case("one", (2, 10), 0, 1, 1, 15).await;
    let one_budget = (32 * 1024 * 1024).to_string();
    assert_telemetry_eq(
        &completed_one,
        &[
            ("effective_max_conns", "1"),
            ("effective_depth", "1"),
            ("work_cap", "4"),
            ("result_cap", "4"),
            ("inflight_byte_budget", &one_budget),
            ("peak_inflight_segs", "1"),
            ("decoded_inline_segs", "0"),
            ("decoded_blocking_segs", "20"),
        ],
    );
}

#[tokio::test]
async fn queue_repair_target_fs_sweep_isolates_foreign_instances_and_busy_jobs() {
    let tmp = tempfile::tempdir().unwrap();
    let shared_complete = tmp.path().join("shared_nas_complete");
    std::fs::create_dir_all(&shared_complete).unwrap();

    let make_instance = || {
        let sc = shared_complete.clone();
        TestEngine::builder()
            .configure(move |cfg| {
                cfg.complete_dir = sc.clone();
                cfg.allowed_root_dirs.push(sc);
            })
            .build()
    };
    let eng_a = make_instance();
    let eng_b = make_instance();

    // Create a job in Instance A's StateStore and a staging dir on the shared NAS mount.
    let (nzb_xml, _) = build_single_yenc_nzb("shared_a", "sample.bin", &[b'x'; 100]);
    let nzo_a = eng_a
        .add_nzb("shared_job_a.nzb", &nzb_xml, AddJobOptions::default())
        .await;
    let safe_a = nzbrush_core::nzb::sanitize_filename(&nzo_a);
    let unpack_a = shared_complete.join(format!(".nzbrush_unpack_{safe_a}"));
    let publish_a = shared_complete.join(format!(".nzbrush_publish_{safe_a}"));
    std::fs::create_dir_all(&unpack_a).unwrap();
    std::fs::write(unpack_a.join("movie.mkv"), b"instance-a-live").unwrap();
    std::fs::create_dir_all(&publish_a).unwrap();
    std::fs::write(publish_a.join("movie.mkv"), b"instance-a-live").unwrap();

    // 1. Instance B sharing the same complete_dir runs queue_repair() -> MUST NOT touch Instance A's dirs!
    eng_b.queue_repair().unwrap();
    assert_eq!(
        std::fs::read(unpack_a.join("movie.mkv")).unwrap(),
        b"instance-a-live",
        "foreign instance B must never sweep instance A's unpack staging dir"
    );
    assert_eq!(
        std::fs::read(publish_a.join("movie.mkv")).unwrap(),
        b"instance-a-live",
        "foreign instance B must never sweep instance A's publish staging dir"
    );

    // 2. While Instance A's job is actively in PostProc, Instance A's queue_repair() MUST NOT touch it!
    eng_a.active_postproc_ids.lock().insert(nzo_a.clone());
    eng_a.queue_repair().unwrap();
    assert!(
        unpack_a.is_dir() && publish_a.is_dir(),
        "queue_repair must protect jobs in active_postproc_ids"
    );
    eng_a.active_postproc_ids.lock().remove(&nzo_a);

    // 3. Once Instance A's job is NOT busy (simulating restart after hard crash), Instance A's
    //    queue_repair() sweeps both orphaned staging dirs cleanly!
    eng_a.queue_repair().unwrap();
    assert!(!unpack_a.exists());
    assert!(!publish_a.exists());

    // 4. `sweep_target_fs_staging_for_job` (used by `delete_job` and `delete_history_item_detailed`)
    //    uses the same lock-guarded atomic trash-rename closure: protected when busy, cleaned when idle.
    std::fs::create_dir_all(&unpack_a).unwrap();
    std::fs::write(unpack_a.join("movie.mkv"), b"history-del").unwrap();
    let cfg_a_snap = eng_a.config_snapshot();
    eng_a.active_postproc_ids.lock().insert(nzo_a.clone());
    assert_eq!(
        eng_a.sweep_target_fs_staging_for_job(&cfg_a_snap, &nzo_a),
        0
    );
    assert!(unpack_a.is_dir());
    eng_a.active_postproc_ids.lock().remove(&nzo_a);
    assert_eq!(
        eng_a.sweep_target_fs_staging_for_job(&cfg_a_snap, &nzo_a),
        1
    );
    assert!(!unpack_a.exists());
}

#[tokio::test]
async fn download_storage_io_error_pauses_job_and_recovers_on_resume() {
    let payload = b"storage-io-error-recovery-payload-0123456789";
    let (nzb_xml, bodies) = build_single_yenc_nzb("ioerr", "sample.bin", payload);
    let srv = MockNntpTestServer::spawn(bodies).await;
    let engine = TestEngine::builder().server(&srv, 2).build();

    let nzo_id = engine
        .add_nzb_simple(
            "ioerr.nzb",
            &nzb_xml,
            "StorageIoErrJob",
            PostProcessLevel::Download,
        )
        .await;

    // Replace job.work_dir with a blocking regular file so `create_dir_all(&job.work_dir)`
    // inside `prepare_download_phase` fails deterministically (even if tests run as root).
    let work_dir = engine.job(&nzo_id).work_dir;
    std::fs::remove_dir_all(&work_dir).unwrap();
    std::fs::write(&work_dir, b"blocking-regular-file").unwrap();

    assert!(
        engine.download_next_job().await.unwrap(),
        "download_next_job must handle recoverable I/O errors cleanly and return Ok(true)"
    );

    let persisted = engine.job(&nzo_id);
    assert_eq!(
        persisted.status,
        JobStatus::Paused,
        "job must transition to Paused instead of remaining stuck in Downloading"
    );
    assert!(persisted.paused, "paused flag must be persisted as true");
    assert!(
        !persisted.fail_message.is_empty(),
        "fail_message must explain the recoverable I/O error"
    );
    assert!(
        !engine.active_download_ids.lock().contains(&nzo_id),
        "active_download_ids must release nzo_id on download error"
    );
    assert!(
        !engine.download_next_job().await.unwrap(),
        "paused job must not be re-selected until resumed"
    );

    // Clear the filesystem obstruction and resume the job; it must queue and complete cleanly.
    std::fs::remove_file(&work_dir).unwrap();
    assert!(
        engine.resume_job(&nzo_id).unwrap(),
        "resume_job must succeed for a Paused job"
    );
    let resumed = engine.job(&nzo_id);
    assert_eq!(resumed.status, JobStatus::Queued);
    assert!(!resumed.paused);

    engine.run_until_idle().await.unwrap();

    let hist = engine.assert_history_completed(&nzo_id);
    assert_eq!(
        std::fs::read(PathBuf::from(&hist.path).join("sample.bin")).unwrap(),
        payload
    );
}

#[tokio::test]
async fn pre_check_defers_on_stat_transport_error_and_still_fails_on_genuine_430() {
    let payload = b"pre-check-defer-vs-430-payload-9876543210";

    // 1) Transport disconnect and transient protocol error on STAT must defer to main download
    //    (without marking pre_check_done or failing a no-PAR2 job).
    for (label, mode) in [
        ("drop_on_stat", MockStatMode::DropConnection),
        (
            "503_on_stat",
            MockStatMode::ReplyAndClose("503 Server busy\r\n"),
        ),
    ] {
        let (nzb_xml, bodies) = build_single_yenc_nzb(label, "payload.bin", payload);
        let srv = MockNntpTestServer::builder(bodies)
            .stat_mode(mode)
            .spawn()
            .await;
        let engine = TestEngine::builder()
            .pre_check(true)
            .server(&srv, 2)
            .build();

        let nzo_id = engine
            .add_simple_and_run_idle(
                &format!("{label}.nzb"),
                &nzb_xml,
                &format!("PreCheck_{label}"),
                PostProcessLevel::Download,
            )
            .await;

        assert!(srv.stat_calls() >= 1, "{label}: pre-check must issue STAT");
        assert!(
            srv.body_calls() >= 1,
            "{label}: deferred pre-check must proceed to main BODY download"
        );
        let job = engine.assert_completed(&nzo_id);
        assert!(
            !job.pre_check_done,
            "{label}: deferred pre-check must not set pre_check_done=true"
        );
        let hist = engine.assert_history_completed(&nzo_id);
        assert_eq!(
            std::fs::read(PathBuf::from(&hist.path).join("payload.bin")).unwrap(),
            payload
        );
    }

    // 2) Genuine 430 on all sampled non-recovery files of a no-PAR2 job must still fail early.
    let (nzb_xml, bodies) = build_single_yenc_nzb("missing430", "missing.bin", payload);
    let srv = MockNntpTestServer::builder(bodies)
        .stat_mode(MockStatMode::Missing430)
        .spawn()
        .await;
    let engine = TestEngine::builder()
        .pre_check(true)
        .server(&srv, 2)
        .build();

    let nzo_id = engine
        .add_simple_and_run_idle(
            "missing430.nzb",
            &nzb_xml,
            "PreCheck_Missing430",
            PostProcessLevel::Download,
        )
        .await;

    assert_eq!(srv.stat_calls(), 1);
    assert_eq!(
        srv.body_calls(),
        0,
        "genuine 430 pre-check failure must abort before fetching BODY"
    );
    let job = engine.assert_failed(&nzo_id);
    assert!(job.pre_check_done);
    let hist = engine.assert_history_failed(&nzo_id);
    assert!(
        hist.fail_message.contains("Pre-check"),
        "expected Pre-check failure message, got {:?}",
        hist.fail_message
    );
}

#[tokio::test]
async fn pre_check_sampling_threshold_and_advisory_mode() {
    for (threshold, abort, expected) in [
        (0., true, 1),
        (0., false, 1),
        (100.2, true, 8),
        (100.2, false, 8),
    ] {
        let (xml, bodies) = NzbFixtureBuilder::new("threshold")
            .file("parts.bin", &[0u8; 4096], 512)
            .build()
            .into_xml_and_bodies();
        let srv = MockNntpTestServer::builder(bodies)
            .stat_mode(MockStatMode::Missing430)
            .spawn()
            .await;
        let engine = TestEngine::builder()
            .server(&srv, 2)
            .configure(|cfg| {
                cfg.pre_check = true;
                cfg.req_completion_rate = threshold;
                cfg.fail_hopeless_jobs = abort;
            })
            .build();
        let id = engine
            .add_simple_and_run_idle("parts.nzb", &xml, "parts", PostProcessLevel::Download)
            .await;
        assert_eq!(srv.stat_calls(), expected);
        if abort {
            engine.assert_failed(&id);
            assert_eq!(srv.body_calls(), 0);
        } else {
            let job = engine.assert_completed(&id);
            assert!(job
                .warnings
                .iter()
                .any(|s| s.contains("Pre-check advisory")));
            assert!(srv.body_calls() >= 8);
        }
    }
}

#[tokio::test]
async fn pre_check_required_server_quota_502_pauses_globally_without_touching_backup() {
    let payload = b"required-precheck-502-payload-0123456789";

    // Test both without a backup server and with a healthy backup server.
    for with_backup in [false, true] {
        let label = if with_backup {
            "req_502_with_backup"
        } else {
            "req_502_solo"
        };
        let (nzb_xml, bodies) = build_single_yenc_nzb(label, "req.bin", payload);
        let primary_srv = MockNntpTestServer::builder(bodies.clone())
            .stat_mode(MockStatMode::ReplyAndClose(
                "502 Download quota limit exceeded\r\n",
            ))
            .spawn()
            .await;

        let mut builder = TestEngine::builder()
            .pre_check(true)
            .add_server(required_sim_server(&primary_srv, "req_primary", 1));

        let backup_srv = if with_backup {
            let bsrv = MockNntpTestServer::spawn(bodies).await;
            builder = builder.add_server(bsrv.sim_server("backup_fill", 1, 1));
            Some(bsrv)
        } else {
            None
        };

        let engine = builder.build();
        let nzo_id = engine
            .add_simple_and_run_idle(
                &format!("{label}.nzb"),
                &nzb_xml,
                &format!("ReqPreCheck_{label}"),
                PostProcessLevel::Download,
            )
            .await;

        assert!(
            engine.is_global_paused(),
            "{label}: required server 502 during pre-check must pause global queue"
        );
        let job = engine.job(&nzo_id);
        assert_eq!(
            job.status,
            JobStatus::Queued,
            "{label}: job must remain Queued when required server fails pre-check"
        );
        assert!(
            !job.pre_check_done,
            "{label}: pre_check_done must stay false when required server fails pre-check"
        );
        assert_eq!(primary_srv.stat_calls(), 1);
        assert_eq!(
            primary_srv.body_calls(),
            0,
            "{label}: must not proceed to BODY download after required pre-check failure"
        );
        if let Some(bsrv) = backup_srv {
            assert_eq!(
                bsrv.stat_calls(),
                0,
                "{label}: backup server must receive 0 STAT requests"
            );
            assert_eq!(
                bsrv.body_calls(),
                0,
                "{label}: backup server must receive 0 BODY requests"
            );
        }
    }
}

#[tokio::test]
async fn pre_check_required_server_transient_stat_drop_defers_without_pause_or_backup() {
    let payload = b"required-precheck-transient-drop-payload-9876543210";
    let (nzb_xml, bodies) = build_single_yenc_nzb("req_stat_drop", "req_drop.bin", payload);

    let primary_srv = MockNntpTestServer::builder(bodies.clone())
        .stat_mode(MockStatMode::DropConnection)
        .spawn()
        .await;
    let backup_srv = MockNntpTestServer::spawn(bodies).await;

    let engine = TestEngine::builder()
        .pre_check(true)
        .add_server(required_sim_server(&primary_srv, "req_primary", 1))
        .add_server(backup_srv.sim_server("backup_fill", 1, 1))
        .build();

    let nzo_id = engine
        .add_simple_and_run_idle(
            "req_stat_drop.nzb",
            &nzb_xml,
            "ReqPreCheck_TransientDrop",
            PostProcessLevel::Download,
        )
        .await;

    assert!(
        !engine.is_global_paused(),
        "transient STAT connection drop on required primary must NOT trigger global pause"
    );
    assert_eq!(primary_srv.stat_calls(), 1);
    assert_eq!(
        primary_srv.body_calls(),
        1,
        "deferred pre-check must proceed to primary BODY download"
    );
    assert_eq!(
        backup_srv.stat_calls(),
        0,
        "backup server must receive 0 STAT requests"
    );
    assert_eq!(
        backup_srv.body_calls(),
        0,
        "backup server must receive 0 BODY requests"
    );
    let job = engine.assert_completed(&nzo_id);
    assert!(
        !job.pre_check_done,
        "deferred pre-check must not mark pre_check_done=true"
    );
    let hist = engine.assert_history_completed(&nzo_id);
    assert_eq!(
        std::fs::read(PathBuf::from(&hist.path).join("req_drop.bin")).unwrap(),
        payload
    );
}

#[tokio::test]
async fn provider_quota_reset_baseline_persists_and_manual_resume_recovers_remote_502() {
    // Part A: Single server with local quota_bytes = 1000.
    // Job 1 (~1100B) completes -> Job 2 fails with 0 NNTP requests -> engine.reset_quota() ->
    // Job 3 downloads and completes while lifetime bytes_total increases and quota_baseline_bytes persists.
    {
        let payload = vec![b'Q'; 1100];
        let (nzb1, bodies1) = build_single_yenc_nzb("qjob1", "file1.bin", &payload);
        let (nzb2, bodies2) = build_single_yenc_nzb("qjob2", "file2.bin", &payload);
        let (nzb3, bodies3) = build_single_yenc_nzb("qjob3", "file3.bin", &payload);
        let mut all_bodies = bodies1;
        all_bodies.extend(bodies2);
        all_bodies.extend(bodies3);

        let srv = MockNntpTestServer::spawn(all_bodies).await;
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let open_quota_engine = || {
            let mut srv_cfg = srv.sim_server("quota_srv", 0, 1);
            srv_cfg.quota_bytes = 1000;
            TestEngine::at(&data_dir)
                .pre_check(false)
                .add_server(srv_cfg)
                .build()
        };
        let engine = open_quota_engine();

        // Job 1 downloads and completes, exceeding quota_bytes (1000).
        let j1 = engine
            .add_simple_and_run_idle("q1.nzb", &nzb1, "QuotaJob1", PostProcessLevel::Download)
            .await;
        engine.assert_history_completed(&j1);
        assert_eq!(srv.body_calls(), 1);

        let quota_stat = |eng: &TestEngine| {
            eng.store
                .list_server_stats()
                .unwrap()
                .into_iter()
                .find(|s| s.server_name == "quota_srv")
                .unwrap()
        };
        let s1 = quota_stat(&engine);
        let total_after_j1 = s1.bytes_total;
        assert!(total_after_j1 >= 1000);
        assert_eq!(s1.quota_baseline_bytes, 0);

        // Job 2 must fail with 0 NNTP requests because local quota is exhausted.
        let j2 = engine
            .add_simple_and_run_idle("q2.nzb", &nzb2, "QuotaJob2", PostProcessLevel::Download)
            .await;
        engine.assert_history_failed(&j2);
        assert_eq!(
            srv.body_calls(),
            1,
            "second job must fail with 0 additional NNTP BODY requests when local quota is exceeded"
        );

        // Reset quota: persists quota_baseline_bytes = bytes_total without wiping lifetime bytes_total.
        engine.reset_quota();
        let s_reset = quota_stat(&engine);
        assert_eq!(s_reset.bytes_total, total_after_j1);
        assert_eq!(s_reset.quota_baseline_bytes, total_after_j1);

        // Re-instantiate engine from the same SQLite DB to verify quota_baseline_bytes survives restart!
        drop(engine);
        let engine2 = open_quota_engine();
        let j3 = engine2
            .add_simple_and_run_idle("q3.nzb", &nzb3, "QuotaJob3", PostProcessLevel::Download)
            .await;
        let h3 = engine2.assert_history_completed(&j3);
        assert_eq!(srv.body_calls(), 2);
        assert_eq!(
            std::fs::read(PathBuf::from(&h3.path).join("file3.bin")).unwrap(),
            payload
        );

        let s3 = quota_stat(&engine2);
        assert!(
            s3.bytes_total > total_after_j1,
            "lifetime bytes_total must increase rather than being wiped"
        );
        assert_eq!(s3.quota_baseline_bytes, total_after_j1);
    }

    // Part B: Remote 502 quota exhaustion pauses queue; after remote server recovers,
    //         manual `engine.resume_global().await` clears remote quota lock and job completes!
    {
        let payload = b"remote-502-recovery-payload-0123456789";
        let (nzb_xml, bodies) = build_single_yenc_nzb("rem502", "recovered.bin", payload);
        let fail_502 = Arc::new(AtomicBool::new(true));
        let fail_502_srv = Arc::clone(&fail_502);

        let srv = MockNntpTestServer::builder(bodies)
            .on_command(move |ctx| {
                if ctx.cmd_upper().starts_with("BODY ") && fail_502_srv.load(Ordering::SeqCst) {
                    MockNntpHookOutcome::ReplyAndClose(
                        b"502 Download quota limit exceeded\r\n".to_vec(),
                    )
                } else {
                    MockNntpHookOutcome::Continue
                }
            })
            .spawn()
            .await;

        let engine = TestEngine::builder()
            .pre_check(false)
            .add_server(required_sim_server(&srv, "remote_req", 1))
            .build();

        let nzo_id = engine
            .add_simple_and_run_idle(
                "rem502.nzb",
                &nzb_xml,
                "Remote502Job",
                PostProcessLevel::Download,
            )
            .await;

        assert!(engine.is_global_paused());
        assert_eq!(engine.job(&nzo_id).status, JobStatus::Queued);

        // Remote server recovers -> manual resume allows controlled probe -> job completes!
        fail_502.store(false, Ordering::SeqCst);
        engine.resume_global().await;
        engine.run_until_idle().await.unwrap();

        let hist = engine.assert_history_completed(&nzo_id);
        assert_eq!(
            std::fs::read(PathBuf::from(&hist.path).join("recovered.bin")).unwrap(),
            payload
        );
    }
}

#[tokio::test]
async fn propagation_delay_uses_newest_valid_non_future_file_date_and_respects_force() {
    let now = Timestamp::now().as_second();
    let two_hours_ago = now - 2 * 3600;
    let two_mins_ago = now - 120;
    let bogus_future = now + 86_400 * 30;
    let p1 = b"propagation-file-1-payload";
    let p2 = b"propagation-file-2-payload";

    let spawn_prop_case = |tag: &'static str, title: &'static str, f2_date: i64| async move {
        let (nzb_xml, bodies) =
            build_dated_two_file_nzb(tag, ("f1.bin", two_hours_ago, p1), ("f2.bin", f2_date, p2));
        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::builder()
            .server(&srv, 1)
            .configure(|cfg| cfg.propagation_delay_mins = 60)
            .build();
        let nzo_id = engine
            .add_nzb_simple(
                &format!("{tag}.nzb"),
                &nzb_xml,
                title,
                PostProcessLevel::Download,
            )
            .await;
        (srv, engine, nzo_id)
    };

    // 1. File 1 posted 2h ago, File 2 posted 2m ago with propagation_delay_mins = 60:
    //    job.post_date still shows oldest (2h ago), but download is deferred with 0 NNTP requests!
    {
        let (srv, engine, nzo_id) =
            spawn_prop_case("prop_recent", "PropRecent", two_mins_ago).await;
        assert_eq!(
            engine.job(&nzo_id).post_date,
            Some(two_hours_ago),
            "job.post_date must preserve oldest_post_date for UI display"
        );
        assert!(
            !engine.download_next_job().await.unwrap(),
            "job with newest file posted 2m ago must be deferred under 60m propagation delay"
        );
        assert_eq!(engine.job(&nzo_id).status, JobStatus::Queued);
        assert_eq!(srv.stat_calls(), 0);
        assert_eq!(srv.body_calls(), 0);

        // Priority::Force must bypass propagation delay and complete immediately!
        engine
            .change_job_priority(&nzo_id, Priority::Force)
            .unwrap();
        engine.run_until_idle().await.unwrap();
        engine.assert_history_completed(&nzo_id);
        assert_eq!(srv.body_calls(), 2);
    }

    // 2. File 1 posted 2h ago, File 2 has bogus future timestamp (+30d):
    //    must ignore the bogus future timestamp and download normally (not stalled forever)!
    {
        let (srv, engine, nzo_id) =
            spawn_prop_case("prop_future", "PropFuture", bogus_future).await;
        engine.run_until_idle().await.unwrap();
        engine.assert_history_completed(&nzo_id);
        assert_eq!(srv.body_calls(), 2);
    }
}

#[tokio::test]
async fn pre_check_required_server_connection_limit_502_defers_and_recovers_without_backup() {
    // Build a 3-segment single-file NZB so we can verify primary serves ALL 3 BODY requests.
    let fname = "req_limit_recover.bin";
    let payload = deterministic_payload(101, 64 * 3);
    let (nzb_xml, bodies, _) = build_yenc_nzb("req_p101", &[(fname, &payload, 64)]);

    // Required primary rejects the first connection's auth with `502 Too many connections`,
    // then serves STAT + all 3 BODY commands cleanly on subsequent connections.
    let primary_srv = MockNntpTestServer::builder(bodies.clone())
        .on_command(|ctx| {
            if ctx.conn_idx() == 0 && ctx.cmd_upper().starts_with("AUTHINFO PASS ") {
                MockNntpHookOutcome::ReplyAndClose(b"502 Too many connections\r\n".to_vec())
            } else {
                MockNntpHookOutcome::Continue
            }
        })
        .spawn()
        .await;
    let backup_srv = MockNntpTestServer::spawn(bodies).await;

    let mut primary_cfg = required_sim_server(&primary_srv, "req_primary", 2);
    primary_cfg.username = "u".into();
    primary_cfg.password = "p".into();

    let engine = TestEngine::builder()
        .pre_check(true)
        .add_server(primary_cfg)
        .add_server(backup_srv.sim_server("backup_block", 1, 2))
        .build();
    engine
        .pool
        .set_connection_limit_backoff_base(Duration::from_millis(100));

    let nzo_id = engine
        .add_nzb_simple(
            "req_p101.nzb",
            &nzb_xml,
            "ReqPreCheck_Limit502",
            PostProcessLevel::Download,
        )
        .await;

    // 1. First download_next_job(): required primary hits `502 Too many connections` during
    //    pre-check auth -> defers via timed auto-retry global pause (`Queued`, 0 backup requests).
    assert!(engine.download_next_job().await.unwrap());
    assert!(
        engine.is_global_paused(),
        "required primary 502 connection limit during pre-check must apply timed global pause"
    );
    assert!(
        !engine.provider_auth_paused.load(Ordering::SeqCst),
        "502 connection limit must NOT trigger permanent manual auth pause"
    );
    let job_mid = engine.job(&nzo_id);
    assert_eq!(job_mid.status, JobStatus::Queued);
    assert!(!job_mid.paused);
    assert!(
        !job_mid.pre_check_done,
        "deferred pre-check must not mark pre_check_done=true"
    );
    assert_eq!(primary_srv.body_calls(), 0);
    assert_eq!(backup_srv.stat_calls(), 0);
    assert_eq!(backup_srv.body_calls(), 0);

    // While timed pause is active, download_next_job() must not touch backup either.
    assert!(!engine.download_next_job().await.unwrap());
    assert_eq!(backup_srv.stat_calls(), 0);
    assert_eq!(backup_srv.body_calls(), 0);

    // 2. Wait for timed auto-retry expiry, auto-resume, and complete download + postproc.

    assert!(
        nzbrush_test_support::until(Duration::from_secs(4), || engine.check_timed_pause_expiry())
            .await,
        "timed provider limit pause must auto-resume after expiry"
    );
    assert!(!engine.is_global_paused());

    assert!(engine.download_next_job().await.unwrap());
    engine.postproc_next_job().await.unwrap();

    let job_done = engine.assert_completed(&nzo_id);
    assert!(job_done.pre_check_done);
    assert_eq!(
        primary_srv.body_calls(),
        3,
        "required primary must serve all 3 BODY requests"
    );
    assert!(
        primary_srv.stat_calls() >= 1,
        "required primary must pass pre-check STAT after recovery"
    );
    assert_eq!(
        backup_srv.stat_calls(),
        0,
        "backup server must receive 0 STAT requests"
    );
    assert_eq!(
        backup_srv.body_calls(),
        0,
        "backup server must receive 0 BODY requests"
    );
    let hist = engine.assert_history_completed(&nzo_id);
    assert_eq!(
        std::fs::read(PathBuf::from(&hist.path).join(fname)).unwrap(),
        payload
    );
}

#[tokio::test]
async fn propagation_delay_cache_invalidation_epoch_restore_and_error_fallback() {
    let now = Timestamp::now().as_second();
    let (two_hours_ago, two_mins_ago) = (now - 2 * 3600, now - 120);
    let (nzb_xml, _) = build_dated_two_file_nzb(
        "pc",
        ("old.bin", two_hours_ago, &[b'a'; 32]),
        ("new.bin", two_mins_ago, &[b'b'; 32]),
    );

    let engine = TestEngine::builder()
        .configure(|cfg| cfg.propagation_delay_mins = 60)
        .build();
    let nzo_id = engine
        .add_nzb_simple(
            "prop_cache.nzb",
            &nzb_xml,
            "PropCache",
            PostProcessLevel::Download,
        )
        .await;
    let has_cached = || {
        engine
            .propagation_post_date_cache
            .lock()
            .contains_key(&nzo_id)
    };
    let epoch = || engine.propagation_post_date_epoch.load(Ordering::Acquire);
    let pick_id = || {
        engine
            .select_next_downloadable_job()
            .unwrap()
            .map(|j| j.nzo_id)
    };
    let backup_path = engine.root_dir().join("before_delete.db");
    engine.backup_state_db(&backup_path).unwrap();

    // 1. Newest file (2m ago) defers the job and populates propagation_post_date_cache.
    assert!(pick_id().is_none() && has_cached());

    // 2. delete_job_file bumps epoch, invalidates cache, and immediately allows scheduling.
    let epoch0 = epoch();
    assert!(engine.delete_job_file(&nzo_id, 1).unwrap());
    assert!(epoch() > epoch0 && !has_cached());
    assert_eq!(pick_id().as_deref(), Some(nzo_id.as_str()));

    // 3. restore_state_db bumps epoch and clears both cache and warned set.
    engine
        .propagation_post_date_warned
        .lock()
        .insert("stale_warn".into());
    let epoch1 = epoch();
    engine.restore_state_db(&backup_path).unwrap();
    assert!(epoch() > epoch1);
    assert!(engine.propagation_post_date_cache.lock().is_empty());
    assert!(engine.propagation_post_date_warned.lock().is_empty());
    assert!(pick_id().is_none());

    // 4. Epoch prevents concurrent stale backfill when delete_job_file races after get_job_files.
    engine.propagation_post_date_cache.lock().clear();
    let (eng_hook, fired) = (
        Arc::<NzbEngine>::clone(&engine),
        Arc::new(AtomicBool::new(false)),
    );
    let fired_hook = Arc::clone(&fired);
    *engine.propagation_post_date_post_query_hook.lock() = Some(Arc::new(move |id: &str| {
        if !fired_hook.swap(true, Ordering::AcqRel) {
            assert!(eng_hook.delete_job_file(id, 1).unwrap());
        }
    }));
    assert!(pick_id().is_none() && fired.load(Ordering::Acquire) && !has_cached());
    *engine.propagation_post_date_post_query_hook.lock() = None;
    assert_eq!(pick_id().as_deref(), Some(nzo_id.as_str()));

    // 5. Persistent get_job_files error falls back to job.post_date and throttles warnings.
    engine.restore_state_db(&backup_path).unwrap();
    engine
        .propagation_post_date_fail_query
        .store(true, Ordering::Release);
    assert_eq!(pick_id().as_deref(), Some(nzo_id.as_str()));
    assert!(engine.propagation_post_date_warned.lock().contains(&nzo_id) && !has_cached());
    assert_eq!(pick_id().as_deref(), Some(nzo_id.as_str()));
    assert_eq!(engine.propagation_post_date_warned.lock().len(), 1);

    // Recovery clears warned entry so future failures warn once again and fresh dates apply.
    engine
        .propagation_post_date_fail_query
        .store(false, Ordering::Release);
    assert!(pick_id().is_none());
    assert!(!engine.propagation_post_date_warned.lock().contains(&nzo_id));
}
