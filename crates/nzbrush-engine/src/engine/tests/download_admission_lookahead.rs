use super::download_budget_db_and_finalize::strip_part_crc_from_yenc;
use super::*;
use nzbrush_core::config::StorageIoProfile;
use nzbrush_core::storage::{register_path_write_delay, sha256_hex};

#[tokio::test]
async fn handle_permit_exhaustion_with_async_finalization_and_fallback_crc_never_deadlocks() {
    let seg_size = 64 * 1024;
    let specs: Vec<(String, Vec<u8>)> = (0..8)
        .map(|idx| {
            (
                format!("hperm_{idx:02}.bin"),
                deterministic_payload((2100 + idx) as u64, 2 * seg_size),
            )
        })
        .collect();
    let refs: Vec<(&str, &[u8], usize)> = specs
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice(), seg_size))
        .collect();

    // Scenario 1: 3 iterations of `max_open_file_handles = 4`, 8 files (2 x 64 KiB segments),
    // 4 NNTP connections, `direct_write = true`, and 25 ms per-batch write delay on `work_dir`.
    for iter in 0..3 {
        let (xml, bodies, _) = build_yenc_nzb(&format!("hperm_std_{iter}"), &refs);
        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::builder()
            .direct_write(true)
            .direct_unpack(false)
            .default_pp(PostProcessLevel::Download)
            .server(&srv, 4)
            .configure(|cfg| {
                cfg.max_open_file_handles = 4;
            })
            .build();
        assert_eq!(engine.open_handles_sem.available_permits(), 4);

        let nzo_id = engine
            .add_nzb(
                &format!("hperm_std_{iter}.nzb"),
                &xml,
                AddJobOptions::default(),
            )
            .await;
        let work_dir = engine.job(&nzo_id).work_dir;
        let _delay_guard = register_path_write_delay(work_dir, Duration::from_millis(25));

        tokio::time::timeout(Duration::from_secs(5), engine.run_until_idle())
            .await
            .unwrap_or_else(|_| panic!("iteration {iter} deadlocked on open_handles_sem"))
            .unwrap();

        assert_eq!(
            srv.body_calls(),
            16,
            "iteration {iter} must serve all 16 BODY calls"
        );
        assert_eq!(
            engine.open_handles_sem.available_permits(),
            4,
            "iteration {iter} leaked open_handles_sem permits"
        );
        let hist = engine.assert_history_completed(&nzo_id);
        let out_dir = Path::new(&hist.storage);
        for (fname, expected) in &specs {
            assert_eq!(&std::fs::read(out_dir.join(fname)).unwrap(), expected);
        }
    }

    // Scenario 2: `max_open_file_handles = 4` + 8 files with fallback whole-file disk CRC32
    // (`need_disk_crc32 = true` via stripped `pcrc32=`) + 25 ms write delay on `work_dir`.
    {
        let (xml, mut bodies, mids) = build_yenc_nzb("hperm_disk_crc", &refs);
        for file_mids in &mids {
            let first_raw = bodies.remove(&file_mids[0]).unwrap();
            bodies.insert(file_mids[0].clone(), strip_part_crc_from_yenc(&first_raw));
        }
        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::builder()
            .direct_write(true)
            .direct_unpack(false)
            .default_pp(PostProcessLevel::Download)
            .server(&srv, 4)
            .configure(|cfg| {
                cfg.max_open_file_handles = 4;
            })
            .build();

        let nzo_id = engine
            .add_nzb("hperm_disk_crc.nzb", &xml, AddJobOptions::default())
            .await;
        let work_dir = engine.job(&nzo_id).work_dir;
        let _delay_guard = register_path_write_delay(work_dir, Duration::from_millis(25));

        tokio::time::timeout(Duration::from_secs(5), engine.run_until_idle())
            .await
            .expect("fallback disk CRC32 with 4 handles deadlocked")
            .unwrap();

        assert_eq!(srv.body_calls(), 16);
        assert_eq!(engine.open_handles_sem.available_permits(), 4);
        let crc_flags = engine.store.get_job_file_crc_flags(&nzo_id).unwrap();
        for fidx in 0..8 {
            assert_eq!(crc_flags.get(&fidx).copied(), Some((true, false)));
        }
        let hist = engine.assert_history_completed(&nzo_id);
        let out_dir = Path::new(&hist.storage);
        for (fname, expected) in &specs {
            assert_eq!(&std::fs::read(out_dir.join(fname)).unwrap(), expected);
        }
    }

    // Scenario 5: Two concurrent download jobs sharing a 4-permit `open_handles_sem` under slow
    // disk writes must never hit a TOCTOU permit-acquisition deadlock.
    {
        let (xml_a, mut bodies, _) = build_yenc_nzb("hperm_multi_a", &refs[..6]);
        let (xml_b, bodies_b, _) = build_yenc_nzb("hperm_multi_b", &refs[..6]);
        bodies.extend(bodies_b);
        let srv = MockNntpTestServer::spawn(bodies).await;
        let builder = TestEngine::builder()
            .direct_write(true)
            .direct_unpack(false)
            .default_pp(PostProcessLevel::Download)
            .server(&srv, 8)
            .configure(|cfg| {
                cfg.max_open_file_handles = 4;
            });
        let _delay_guard = register_path_write_delay(
            builder.config_ref().download_dir.clone(),
            Duration::from_millis(15),
        );
        let engine = builder.build();

        let nzo_a = engine
            .add_nzb("multi_a.nzb", &xml_a, AddJobOptions::default())
            .await;
        let nzo_b = engine
            .add_nzb("multi_b.nzb", &xml_b, AddJobOptions::default())
            .await;
        let mut job_a = engine.job(&nzo_a);
        let mut job_b = engine.job(&nzo_b);

        let (res_a, res_b) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                engine.download_job_files(&mut job_a),
                engine.download_job_files(&mut job_b),
            )
        })
        .await
        .expect("concurrent multi-job permit contention deadlocked");
        assert!(matches!(
            res_a.unwrap(),
            crate::engine::checkpoint::DownloadPhaseOutcome::ReadyForPostProc { .. }
        ));
        assert!(matches!(
            res_b.unwrap(),
            crate::engine::checkpoint::DownloadPhaseOutcome::ReadyForPostProc { .. }
        ));
        assert_eq!(engine.open_handles_sem.available_permits(), 4);
    }
}

#[tokio::test]
async fn pause_and_cancel_stay_responsive_when_all_handle_permits_are_held_during_finalization() {
    let seg_size = 64 * 1024;
    let specs: Vec<(String, Vec<u8>)> = (0..8)
        .map(|idx| {
            (
                format!("pc_perm_{idx:02}.bin"),
                deterministic_payload((2200 + idx) as u64, 2 * seg_size),
            )
        })
        .collect();
    let refs: Vec<(&str, &[u8], usize)> = specs
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice(), seg_size))
        .collect();

    // Scenario 3: Pause while all 4 `max_open_file_handles` permits are occupied across slow disk
    // writes + `pending_finalizations` (with `need_disk_crc32 = true`).
    {
        let (xml, mut bodies, mids) = build_yenc_nzb("hperm_pause", &refs);
        for file_mids in &mids {
            let first_raw = bodies.remove(&file_mids[0]).unwrap();
            bodies.insert(file_mids[0].clone(), strip_part_crc_from_yenc(&first_raw));
        }
        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::builder()
            .direct_write(true)
            .direct_unpack(false)
            .default_pp(PostProcessLevel::Download)
            .server(&srv, 4)
            .configure(|cfg| {
                cfg.max_open_file_handles = 4;
            })
            .build();

        let nzo_id = engine
            .add_nzb("hperm_pause.nzb", &xml, AddJobOptions::default())
            .await;
        let work_dir = engine.job(&nzo_id).work_dir;
        let delay_guard = register_path_write_delay(work_dir, Duration::from_millis(60));

        let eng_bg = Arc::<NzbEngine>::clone(&engine);
        let dl_task = tokio::spawn(async move { eng_bg.download_next_job().await });

        tokio::time::timeout(Duration::from_secs(3), srv.wait_for_body_calls_at_least(8))
            .await
            .expect("first 4 files did not dispatch");
        assert!(
            nzbrush_test_support::until(Duration::from_secs(3), || engine
                .open_handles_sem
                .available_permits()
                == 0)
            .await
        );

        assert!(engine.pause_job(&nzo_id).unwrap());
        tokio::time::timeout(Duration::from_secs(3), dl_task)
            .await
            .expect("pause deadlocked while handle permits were exhausted")
            .unwrap()
            .unwrap();

        assert_eq!(engine.job(&nzo_id).status, JobStatus::Paused);
        assert_eq!(engine.open_handles_sem.available_permits(), 4);

        drop(delay_guard);
        engine.resume_job_async(&nzo_id).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), engine.run_until_idle())
            .await
            .expect("resume after pause deadlocked")
            .unwrap();
        assert_eq!(engine.open_handles_sem.available_permits(), 4);
        let hist = engine.assert_history_completed(&nzo_id);
        let out_dir = Path::new(&hist.storage);
        for (fname, expected) in &specs {
            assert_eq!(&std::fs::read(out_dir.join(fname)).unwrap(), expected);
        }
    }

    // Scenario 4: Cancel while all 4 `max_open_file_handles` permits are occupied under slow disk
    // finalization, plus interruptible pause/cancel when 0 permits are available externally.
    {
        let (xml, mut bodies, mids) = build_yenc_nzb("hperm_cancel", &refs);
        for file_mids in &mids {
            let first_raw = bodies.remove(&file_mids[0]).unwrap();
            bodies.insert(file_mids[0].clone(), strip_part_crc_from_yenc(&first_raw));
        }
        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::builder()
            .direct_write(true)
            .direct_unpack(false)
            .default_pp(PostProcessLevel::Download)
            .server(&srv, 4)
            .configure(|cfg| {
                cfg.max_open_file_handles = 4;
            })
            .build();

        let nzo_id = engine
            .add_nzb("hperm_cancel.nzb", &xml, AddJobOptions::default())
            .await;
        let work_dir = engine.job(&nzo_id).work_dir;
        let _delay_guard = register_path_write_delay(work_dir, Duration::from_millis(120));

        let eng_bg = Arc::<NzbEngine>::clone(&engine);
        let dl_task = tokio::spawn(async move { eng_bg.download_next_job().await });

        tokio::time::timeout(Duration::from_secs(3), srv.wait_for_body_calls_at_least(8))
            .await
            .expect("first 4 files did not dispatch");
        assert!(
            nzbrush_test_support::until(Duration::from_secs(3), || engine
                .open_handles_sem
                .available_permits()
                == 0)
            .await
        );

        assert!(engine.delete_job(&nzo_id, true).unwrap());
        tokio::time::timeout(Duration::from_secs(3), dl_task)
            .await
            .expect("cancel deadlocked while handle permits were exhausted")
            .unwrap()
            .unwrap();
        assert_eq!(engine.open_handles_sem.available_permits(), 4);

        // Also verify instant pause & cancel wakeup when all 4 permits are held externally
        // (`active_files.is_empty() && pending_finalizations.is_empty()`).
        let held = engine
            .open_handles_sem
            .clone()
            .acquire_many_owned(4)
            .await
            .unwrap();
        let nzo_wait = engine
            .add_nzb("hperm_wait.nzb", &xml, AddJobOptions::default())
            .await;
        let eng_bg2 = Arc::<NzbEngine>::clone(&engine);
        let wait_task = tokio::spawn(async move { eng_bg2.download_next_job().await });
        assert!(
            nzbrush_test_support::until(Duration::from_secs(3), || engine
                .active_download_ids
                .lock()
                .contains(&nzo_wait))
            .await
        );

        assert!(engine.pause_job(&nzo_wait).unwrap());
        tokio::time::timeout(Duration::from_secs(1), wait_task)
            .await
            .expect("pause during zero-permit wait must wake promptly")
            .unwrap()
            .unwrap();
        assert_eq!(engine.job(&nzo_wait).status, JobStatus::Paused);

        engine.resume_job_async(&nzo_wait).await.unwrap();
        let eng_bg3 = Arc::<NzbEngine>::clone(&engine);
        let wait_task2 = tokio::spawn(async move { eng_bg3.download_next_job().await });
        assert!(
            nzbrush_test_support::until(Duration::from_secs(3), || engine
                .active_download_ids
                .lock()
                .contains(&nzo_wait))
            .await
        );

        assert!(engine.delete_job(&nzo_wait, true).unwrap());
        tokio::time::timeout(Duration::from_secs(1), wait_task2)
            .await
            .expect("cancel during zero-permit wait must wake promptly")
            .unwrap()
            .unwrap();

        drop(held);
        assert_eq!(engine.open_handles_sem.available_permits(), 4);
    }
}

#[tokio::test]
async fn configured_max_inflight_articles_strictly_caps_concurrent_nntp_requests() {
    let run_capped_case = |tag: &'static str,
                           max_inflight: usize,
                           connections: usize,
                           articles_per_req: usize,
                           adaptive: bool,
                           total_segs: usize| async move {
        let seg_size = 16 * 1024;
        let segs_per_file = 4usize;
        let num_files = total_segs / segs_per_file;
        let specs: Vec<(String, Vec<u8>)> = (0..num_files)
            .map(|idx| {
                (
                    format!("{tag}_{idx:02}.bin"),
                    deterministic_payload((3100 + idx) as u64, segs_per_file * seg_size),
                )
            })
            .collect();
        let refs: Vec<(&str, &[u8], usize)> = specs
            .iter()
            .map(|(n, d)| (n.as_str(), d.as_slice(), seg_size))
            .collect();
        let (xml, bodies, _) = build_yenc_nzb(tag, &refs);

        let srv = MockNntpTestServer::builder(bodies)
            .delay(Duration::from_millis(15))
            .spawn()
            .await;

        let engine = TestEngine::builder()
            .direct_write(true)
            .direct_unpack(false)
            .default_pp(PostProcessLevel::Download)
            .server(&srv, connections)
            .configure(|cfg| {
                cfg.max_inflight_articles = max_inflight;
                cfg.articles_per_request = articles_per_req;
                cfg.servers[0].articles_per_request = Some(articles_per_req);
                cfg.servers[0].adaptive_pipeline = adaptive;
            })
            .build();

        let nzo_id = engine
            .add_and_run_idle(&format!("{tag}.nzb"), &xml, AddJobOptions::default())
            .await;
        let hist = engine.assert_history_completed(&nzo_id);
        let out_dir = Path::new(&hist.storage);
        for (fname, expected) in &specs {
            assert_eq!(&std::fs::read(out_dir.join(fname)).unwrap(), expected);
        }

        assert_eq!(srv.body_calls(), total_segs);
        let peak = srv.peak_concurrent_bodies();
        assert!(
            peak >= 1 && peak <= max_inflight,
            "{tag}: expected peak_concurrent_bodies in 1..={max_inflight}, got {peak}"
        );
    };

    // Case 1: `max_inflight_articles = 2`, 2 connections, `articles_per_request = 4`,
    // `adaptive_pipeline = false`, 16 segments -> strictly `<= 2` concurrent BODY requests!
    run_capped_case("cap2_fixed4", 2, 2, 4, false, 16).await;

    // Case 2: `max_inflight_articles = 6`, 8 connections, `adaptive_pipeline = true`,
    // 32 segments -> strictly `<= 6` concurrent BODY requests!
    run_capped_case("cap6_adapt8", 6, 8, 4, true, 32).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hedged_tail_completes_without_waiting_for_stalled_original() {
    run_tail_policy(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disabled_hedging_and_timeline_skip_duplicate_requests_and_trace_storage() {
    run_tail_policy(false).await;
}

async fn run_tail_policy(enabled: bool) {
    let data = deterministic_payload(418, 128 * 16384);
    let (xml, bodies, mids) = build_yenc_nzb("hedge", &[("hedge.bin", &data, 16384)]);
    let last = mids[0].last().unwrap();
    let srv = MockNntpTestServer::builder(bodies)
        .gate_mid_once(last.clone())
        .delay(Duration::from_millis(4))
        .spawn()
        .await;
    let engine = TestEngine::builder()
        .direct_write(true)
        .direct_unpack(false)
        .default_pp(PostProcessLevel::Download)
        .server(&srv, 4)
        .configure(|cfg| {
            cfg.max_inflight_articles = 4;
            cfg.articles_per_request = 2;
            cfg.servers[0].articles_per_request = Some(2);
        })
        .build();
    engine.update_config(|cfg| {
        cfg.tail_hedging = enabled;
        cfg.tail_hedge_delay_ms = 500;
        cfg.download_timeline = enabled;
    });
    let attempt = engine.add_and_run_idle("hedge.nzb", &xml, AddJobOptions::default());
    let run=tokio::time::timeout(Duration::from_secs(8),async {
        tokio::pin!(attempt);
        if !enabled {
            tokio::select! {
                _=&mut attempt => panic!("unexpected duplicate bypassed stalled original"),
                _=async {
                    assert!(nzbrush_test_support::until(Duration::from_secs(3), || srv.request_count_for(last) > 0).await);
                    nzbrush_test_support::Pacer::latency(Duration::from_millis(2500)).await;

                } => srv.release_all(),
            }
        }
        attempt.await
    }).await;
    srv.release_all();
    let id = run.expect("losing socket blocked stream completion");
    let hist = engine.assert_history_completed(&id);
    assert_eq!(std::fs::read(&hist.storage).unwrap(), data);
    assert_eq!(srv.body_calls(), 128 + usize::from(enabled));
    assert_eq!(srv.request_count_for(last), 1 + usize::from(enabled));
    assert_eq!(
        !engine
            .history_timeline(&id)
            .unwrap()
            .unwrap()
            .timeline
            .is_empty(),
        enabled
    );
    assert!(srv.peak_concurrent_bodies() <= 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hedged_tail_pause_while_both_requests_are_stalled() {
    pause_and_resume_hedge(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hedged_tail_resume_after_original_430_and_interrupted_copy() {
    pause_and_resume_hedge(true).await;
}

async fn pause_and_resume_hedge(first_missing: bool) {
    let data = deterministic_payload(419, 128 * 16384);
    let (xml, bodies, mids) = build_yenc_nzb("pausehedge", &[("hedge.bin", &data, 16384)]);
    let last = mids[0].last().unwrap();
    let release = Arc::new(tokio::sync::Notify::new());
    let builder = MockNntpTestServer::builder(bodies);
    let builder = if first_missing {
        let release = release.clone();
        let seen = AtomicBool::new(false);
        let command = format!("BODY {last}").to_ascii_uppercase();
        builder.gate_mid_once(last.clone()).on_command(move |ctx| {
            if ctx.cmd_upper() == command && !seen.swap(true, Ordering::SeqCst) {
                return MockNntpHookOutcome::MissingAfter(release.clone());
            }
            MockNntpHookOutcome::Continue
        })
    } else {
        builder.gate_mid(last.clone())
    };
    let srv = builder.delay(Duration::from_millis(4)).spawn().await;
    let engine = TestEngine::builder()
        .direct_write(true)
        .direct_unpack(false)
        .default_pp(PostProcessLevel::Download)
        .server(&srv, 4)
        .configure(|cfg| {
            cfg.max_inflight_articles = 4;
            cfg.articles_per_request = 2;
            cfg.servers[0].articles_per_request = Some(2);
        })
        .build();
    engine.set_pause_drain_grace(Some(Duration::from_millis(120)));
    let id = engine
        .add_nzb_simple(
            "pausehedge.nzb",
            xml.as_bytes(),
            "PauseHedge",
            PostProcessLevel::Download,
        )
        .await;
    let eng = Arc::clone(&engine);
    let dl = tokio::spawn(async move { eng.download_next_job().await });
    // The hook handles the original before the server's BODY counter.
    let counted = if first_missing { 1 } else { 2 };
    tokio::time::timeout(
        Duration::from_secs(7),
        srv.wait_for_body_calls_at_least(127 + counted),
    )
    .await
    .unwrap();
    assert_eq!(srv.request_count_for(last), counted);
    if first_missing {
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            while engine.pool.all_stats()[0].articles_failed == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
    engine.pause_global(Some("slow tail".into())).await;
    assert!(tokio::time::timeout(Duration::from_secs(2), dl)
        .await
        .unwrap()
        .unwrap()
        .unwrap());
    assert_eq!(engine.diagnostics().active_connections, 0);
    srv.release_all();
    engine.resume_global().await;
    engine.run_until_idle().await.unwrap();
    let hist = engine.assert_history_completed(&id);
    assert_eq!(std::fs::read(&hist.storage).unwrap(), data);
    assert_eq!(srv.request_count_for(last), counted + 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hedged_tail_winner_during_pause_or_shutdown_stops_loser_promptly() {
    use tokio::sync::Notify;

    for shutdown in [false, true] {
        let data = deterministic_payload(420, 128 * 16384);
        let (xml, bodies, mids) = build_yenc_nzb("drainhedge", &[("drain.bin", &data, 16384)]);
        let last = mids[0].last().unwrap().clone();
        let second = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let srv = MockNntpTestServer::builder(bodies)
            .gate_mid_once(last.clone())
            .on_command({
                let seen = AtomicBool::new(false);
                let second = Arc::clone(&second);
                let release = Arc::clone(&release);
                let command = format!("BODY {last}").to_ascii_uppercase();
                move |ctx| {
                    if ctx.cmd_upper() == command && seen.swap(true, Ordering::SeqCst) {
                        second.notify_one();
                        return MockNntpHookOutcome::Hold {
                            arrived: Arc::new(Notify::new()),
                            release: Arc::clone(&release),
                        };
                    }
                    MockNntpHookOutcome::Continue
                }
            })
            .delay(Duration::from_millis(4))
            .spawn()
            .await;
        let engine = TestEngine::builder()
            .direct_write(true)
            .direct_unpack(false)
            .default_pp(PostProcessLevel::Download)
            .server(&srv, 4)
            .configure(|cfg| {
                cfg.max_inflight_articles = 4;
                cfg.articles_per_request = 2;
                cfg.servers[0].articles_per_request = Some(2);
            })
            .build();
        engine.set_pause_drain_grace(Some(Duration::from_secs(10)));
        let id = engine
            .add_nzb_simple(
                "drainhedge.nzb",
                xml.as_bytes(),
                "DrainHedge",
                PostProcessLevel::Download,
            )
            .await;
        let eng = Arc::clone(&engine);
        let mut dl = tokio::spawn(async move { eng.download_next_job().await });
        tokio::time::timeout(Duration::from_secs(8), second.notified())
            .await
            .unwrap();
        if shutdown {
            engine.request_shutdown();
        } else {
            engine.pause_global(Some("drain tail".into())).await;
        }
        assert!(tokio::time::timeout(Duration::from_millis(100), &mut dl)
            .await
            .is_err());
        release.notify_one();
        let outcome = tokio::time::timeout(Duration::from_secs(2), dl).await;
        srv.release_all();
        assert!(outcome
            .expect("redundant BODY delayed drain")
            .unwrap()
            .unwrap());
        assert_eq!(srv.request_count_for(&last), 2);
        assert_eq!(
            engine
                .store
                .get_verified_segments_for_file(&id, 0)
                .unwrap()
                .len(),
            128
        );
        if shutdown {
            // Close cached idle sockets to isolate any worker still holding a connection.
            engine.disconnect_idle_connections().await;
        }
        assert_eq!(engine.diagnostics().active_connections, 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssd_small_files_are_fetched_ahead_of_admission_within_handle_budget() {
    // 100 one-segment files; the first 8 are gated so every admitted slot stays busy. With the
    // handle budget at 8 only 8 files can be admitted, yet articles of later files must already
    // be requested (network look-ahead) and the whole job must still complete byte-exact.
    let datas: Vec<Vec<u8>> = (0..100)
        .map(|i| deterministic_payload(3000 + i as u64, 4096))
        .collect();
    let names: Vec<String> = (0..100).map(|i| format!("f{i:03}.bin")).collect();
    let refs: Vec<(&str, &[u8], usize)> = names
        .iter()
        .zip(&datas)
        .map(|(n, d)| (n.as_str(), d.as_slice(), 4096))
        .collect();
    let (xml, bodies, mids) = build_yenc_nzb("lookahead", &refs);
    let srv = MockNntpTestServer::builder(bodies)
        .gate_mids(mids[..8].iter().map(|m| m[0].clone()).collect::<Vec<_>>())
        .spawn()
        .await;
    let engine = TestEngine::builder()
        .direct_write(true)
        .direct_unpack(false)
        .default_pp(PostProcessLevel::Download)
        .server(&srv, 16)
        .configure(|cfg| {
            cfg.storage_io_profile = StorageIoProfile::Ssd;
            cfg.max_open_file_handles = 8;
        })
        .build();
    let handle_permits = engine.open_handles_sem.available_permits();

    let nzo_id = engine
        .add_nzb("lookahead.nzb", &xml, AddJobOptions::default())
        .await;
    let eng_bg = Arc::<NzbEngine>::clone(&engine);
    let dl_task = tokio::spawn(async move { eng_bg.run_until_idle().await });

    // Files 8.. are not admitted (the 8 gated files hold every handle permit), but their
    // articles are requested ahead of time.
    tokio::time::timeout(Duration::from_secs(10), srv.wait_for_hit(&mids[40][0]))
        .await
        .expect("articles of unadmitted small files must be fetched ahead");
    assert!(
        engine.open_handles_sem.available_permits() <= handle_permits,
        "look-ahead must never take handle permits"
    );
    let ahead = (8..100)
        .filter(|&i| srv.request_count_for(&mids[i][0]) > 0)
        .count();
    assert!(
        ahead > 8,
        "expected look-ahead beyond the handle budget, got {ahead}"
    );

    srv.release_all();
    tokio::time::timeout(Duration::from_secs(30), dl_task)
        .await
        .expect("download must finish")
        .unwrap()
        .unwrap();
    let hist = engine.assert_history_completed(&nzo_id);
    for (name, data) in names.iter().zip(&datas) {
        let got = std::fs::read(Path::new(&hist.storage).join(name)).unwrap();
        assert_eq!(
            &sha256_hex(&got),
            &sha256_hex(data),
            "SHA mismatch on {name}"
        );
    }
    for m in &mids {
        assert_eq!(
            srv.request_count_for(&m[0]),
            1,
            "each article is fetched exactly once"
        );
    }
    assert_eq!(engine.open_handles_sem.available_permits(), handle_permits);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookahead_with_understated_nzb_sizes_cannot_starve_failover_of_admitted_files() {
    // The NZB declares 1 byte per segment while every real article is ~900 KiB, so declared
    // sizes say nothing about resident memory. 160 files exceed the 32 MiB decode budget several
    // times over. The handle budget (8) is saturated by gated files, and file 0 needs a
    // failover retry (corrupt on the primary) while the look-ahead is full. The retry must still
    // get decode memory, otherwise the admitted file never finishes and nothing is admitted.
    let seg = 900 * 1024;
    let datas: Vec<Vec<u8>> = (0..160)
        .map(|i| deterministic_payload(5000 + i as u64, seg))
        .collect();
    let names: Vec<String> = (0..160).map(|i| format!("g{i:03}.bin")).collect();
    let refs: Vec<(&str, &[u8], usize)> = names
        .iter()
        .zip(&datas)
        .map(|(n, d)| (n.as_str(), d.as_slice(), seg))
        .collect();
    let (xml, clean_bodies, mids) = build_yenc_nzb("lookahead_lie", &refs);
    let re = regex::Regex::new(r#"(<segment[^>]*?)bytes="\d+""#).unwrap();
    let xml = re.replace_all(&xml, r#"${1}bytes="1""#).into_owned();
    assert!(xml.contains(r#"bytes="1""#));

    let mut primary_bodies = clean_bodies.clone();
    let target = mids[0][0].clone();
    let orig = primary_bodies.get_mut(&target).unwrap();
    if let Some(pos) = orig.windows(7).position(|w| w == b"pcrc32=") {
        orig[pos + 7] = if orig[pos + 7] == b'0' { b'1' } else { b'0' };
    }
    let primary = MockNntpTestServer::builder(primary_bodies)
        .gate_mids(mids[1..8].iter().map(|m| m[0].clone()).collect::<Vec<_>>())
        .spawn()
        .await;
    let backup = MockNntpTestServer::builder(clean_bodies)
        .gate_mids(vec![target.clone()])
        .spawn()
        .await;
    let engine = TestEngine::builder()
        .direct_write(true)
        .direct_unpack(false)
        .default_pp(PostProcessLevel::Download)
        .add_server(primary.sim_server("primary", 0, 16))
        .add_server(backup.sim_server("backup", 1, 4))
        .configure(|cfg| {
            cfg.storage_io_profile = StorageIoProfile::Ssd;
            cfg.max_open_file_handles = 8;
            cfg.max_inflight_articles = 128;
            cfg.articles_per_request = 1;
            cfg.article_cache_limit_bytes = 32 * 1024 * 1024;
        })
        .build();
    let nzo_id = engine
        .add_nzb("lookahead_lie.nzb", &xml, AddJobOptions::default())
        .await;
    let eng_bg = Arc::<NzbEngine>::clone(&engine);
    let dl_task = tokio::spawn(async move { eng_bg.run_until_idle().await });

    tokio::time::timeout(Duration::from_secs(10), backup.wait_for_hit(&target))
        .await
        .expect("corrupt article must fail over to the backup provider");
    // Let the look-ahead fill up while the retry is still outstanding.
    assert!(
        nzbrush_test_support::until(Duration::from_secs(3), || (8..160)
            .any(|i| primary.request_count_for(&mids[i][0]) > 0))
        .await
    );
    let ahead = (8..160)
        .filter(|&i| primary.request_count_for(&mids[i][0]) > 0)
        .count();
    assert!(ahead > 0, "look-ahead should have run");

    backup.release_all();
    primary.release_all();
    tokio::time::timeout(Duration::from_secs(60), dl_task)
        .await
        .expect("download must not hang with a full look-ahead")
        .unwrap()
        .unwrap();
    // Bandwidth: discarded look-ahead results must not be refetched wholesale. Beyond the one
    // legitimate failover fetch, only requests already in flight when pressure started may be
    // wasted (bounded by the look-ahead segment cap), and no article is fetched more than twice.
    let fetches: Vec<usize> = mids
        .iter()
        .map(|m| primary.request_count_for(&m[0]) + backup.request_count_for(&m[0]))
        .collect();
    let total: usize = fetches.iter().sum();
    assert!(fetches.iter().all(|&c| (1..=2).contains(&c)), "{fetches:?}");
    let lookahead_cap = 128 * 3 / 4;
    assert!(
        total <= mids.len() + 1 + lookahead_cap,
        "excess article fetches: {} over {} unique",
        total,
        mids.len()
    );
    let hist = engine.assert_history_completed(&nzo_id);
    for (name, data) in names.iter().zip(&datas) {
        let got = std::fs::read(Path::new(&hist.storage).join(name)).unwrap();
        assert_eq!(
            &sha256_hex(&got),
            &sha256_hex(data),
            "SHA mismatch on {name}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookahead_replay_stays_within_the_blocking_decode_limit() {
    // One article per request turns off inline yEnc decode, so every result, replayed look-ahead
    // results included, is decoded on a blocking task. Files of 8 segments are stashed whole and
    // replayed in bursts when admitted. The stream loop asserts (debug builds) that a burst never
    // pushes more blocking decodes than decode_limit.
    let seg = 4096;
    let datas: Vec<Vec<u8>> = (0..40)
        .map(|i| deterministic_payload(7000 + i as u64, seg * 8))
        .collect();
    let names: Vec<String> = (0..40).map(|i| format!("r{i:03}.bin")).collect();
    let refs: Vec<(&str, &[u8], usize)> = names
        .iter()
        .zip(&datas)
        .map(|(n, d)| (n.as_str(), d.as_slice(), seg))
        .collect();
    let (xml, bodies, mids) = build_yenc_nzb("lookahead_decode", &refs);
    let srv = MockNntpTestServer::builder(bodies)
        .gate_mids(mids[..8].iter().map(|m| m[0].clone()).collect::<Vec<_>>())
        .spawn()
        .await;
    let engine = TestEngine::builder()
        .direct_write(true)
        .direct_unpack(false)
        .default_pp(PostProcessLevel::Download)
        .server(&srv, 32)
        .configure(|cfg| {
            cfg.storage_io_profile = StorageIoProfile::Ssd;
            cfg.max_open_file_handles = 8;
            cfg.articles_per_request = 1;
        })
        .build();

    let nzo_id = engine
        .add_nzb("lookahead_decode.nzb", &xml, AddJobOptions::default())
        .await;
    let eng_bg = Arc::<NzbEngine>::clone(&engine);
    let dl_task = tokio::spawn(async move { eng_bg.run_until_idle().await });

    tokio::time::timeout(Duration::from_secs(10), srv.wait_for_hit(&mids[10][7]))
        .await
        .expect("articles of unadmitted files must be fetched ahead");
    srv.release_all();
    tokio::time::timeout(Duration::from_secs(30), dl_task)
        .await
        .expect("download must finish")
        .unwrap()
        .unwrap();
    let hist = engine.assert_history_completed(&nzo_id);
    for (name, data) in names.iter().zip(&datas) {
        let got = std::fs::read(Path::new(&hist.storage).join(name)).unwrap();
        assert_eq!(
            &sha256_hex(&got),
            &sha256_hex(data),
            "SHA mismatch on {name}"
        );
    }
    for m in mids.iter().flatten() {
        assert_eq!(
            srv.request_count_for(m),
            1,
            "each article is fetched exactly once"
        );
    }
}

#[tokio::test]
async fn live_file_hold_drains_only_the_target_and_releases_at_the_last_file() {
    let data = deterministic_payload(33, 8192);
    let (xml, bodies, mids) = build_yenc_nzb(
        "livehold",
        &[("one.bin", &data, 4096), ("two.bin", &data, 4096)],
    );
    let srv = MockNntpTestServer::builder(bodies)
        .gate_mids(vec![mids[0][0].clone()])
        .spawn()
        .await;
    let engine = TestEngine::builder()
        .serial_server(&srv)
        .direct_unpack(false)
        .default_pp(PostProcessLevel::Download)
        .configure(|cfg| cfg.max_inflight_articles = 1)
        .build();
    let id = engine
        .add_nzb("hold.nzb", &xml, AddJobOptions::default())
        .await;
    let bg = Arc::<NzbEngine>::clone(&engine);
    let task = tokio::spawn(async move { bg.download_next_job().await });
    tokio::time::timeout(Duration::from_secs(5), srv.wait_for_hit(&mids[0][0]))
        .await
        .unwrap();
    let bg = Arc::<NzbEngine>::clone(&engine);
    let key = id.clone();
    let edit =
        tokio::task::spawn_blocking(move || bg.edit_download_files(&key, "1", "pause_nzf", 1));
    tokio::time::timeout(Duration::from_secs(3), async {
        while !engine.rpc_draining.contains(&id) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    srv.release_all();
    assert!(edit.await.unwrap().unwrap());
    task.await.unwrap().unwrap();
    engine.run_until_idle().await.unwrap();
    assert_eq!(engine.job(&id).status, JobStatus::Paused);
    assert_eq!(srv.request_count_for(&mids[1][0]), 0);
    assert!(engine
        .edit_download_files(&id, "1", "resume_nzf", 1)
        .unwrap());
    assert_eq!(engine.job(&id).status, JobStatus::Queued);
    let before = srv.request_count_for(&mids[0][0]);
    engine.run_until_idle().await.unwrap();
    engine.assert_history_completed(&id);
    assert_eq!(before, srv.request_count_for(&mids[0][0]));
    assert_eq!(srv.request_count_for(&mids[1][0]), 1);
}
