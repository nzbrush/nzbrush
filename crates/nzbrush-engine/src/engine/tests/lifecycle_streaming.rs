use super::*;

#[test]
fn single_file_storage_path_distinguishes_single_vs_multi_and_subdirs() {
    let tmp = tempfile::tempdir().unwrap();
    for (dir_name, files, subdirs, expect_single) in [
        ("single", &["movie.mkv"][..], &[][..], Some("movie.mkv")),
        ("multi", &["a.bin", "b.bin"][..], &[][..], None),
        ("nested", &["a.bin"][..], &["sub"][..], None),
    ] {
        let dir = tmp.path().join(dir_name);
        std::fs::create_dir_all(&dir).unwrap();
        for sub in subdirs {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        for f in files {
            std::fs::write(dir.join(f), b"payload").unwrap();
        }
        assert_eq!(
            single_file_storage_path(&dir),
            expect_single.map(|f| dir.join(f))
        );
    }
}

#[tokio::test]
async fn startup_shutdown_and_queue_done_after_failed_job_notifications() {
    let engine = TestEngine::builder()
        .configure(|cfg| {
            cfg.notifications = vec![NotificationChannel {
                name: "audit_webhook".into(),
                enabled: true,
                kind: NotificationChannelKind::Webhook {
                    url: "http://127.0.0.1:1/unreachable".into(),
                    headers: HashMap::new(),
                },
                events: vec![
                    NotifyEvent::Startup,
                    NotifyEvent::Shutdown,
                    NotifyEvent::PostProcessStart,
                    NotifyEvent::Failed,
                    NotifyEvent::QueueDone,
                ],
                categories: vec![],
            }];
        })
        .build();
    engine.notify_startup().await;

    let nzo_id = engine
        .add_and_run_idle(
            "missing.nzb",
            make_watch_nzb("MissingJob", "missing_seg"),
            AddJobOptions {
                name: Some("MissingJob".into()),
                ..Default::default()
            },
        )
        .await;

    let hist = engine.assert_history_failed(&nzo_id);
    assert_eq!(
        hist.fail_message,
        "Download failed - No enabled/available NNTP servers"
    );
    assert_eq!(engine.finished_job_counts(), (0, 1));
    assert!(!hist.fail_message.contains("/tmp/"));
    assert!(!hist.fail_message.contains("/private/"));

    engine.request_shutdown();
    engine.wait_for_active_flush(Duration::from_secs(1)).await;
    engine.notify_shutdown().await;

    let events: Vec<NotifyEvent> = engine
        .notification_records()
        .into_iter()
        .map(|r| r.event)
        .collect();
    assert!(events.contains(&NotifyEvent::Startup));
    assert!(events.contains(&NotifyEvent::PostProcessStart));
    assert!(events.contains(&NotifyEvent::Failed));
    assert!(
        events.contains(&NotifyEvent::QueueDone),
        "QueueDone must fire even when all jobs failed; got {events:?}"
    );
    assert!(events.contains(&NotifyEvent::Shutdown));
}

#[tokio::test]
async fn speedlimit_is_runtime_only_while_bandwidth_max_persists() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("nzbrush.toml");
    let engine = TestEngine::at(tmp.path().join("data"))
        .config_path(cfg_path.clone())
        .build();

    engine.set_bandwidth_max(50 * 1024 * 1024);
    engine.set_speed_limit_spec(20 * 1024 * 1024, Some(40));

    // Live runtime state reflects the active 40% cap
    let live = engine.config_snapshot();
    assert_eq!(live.bandwidth_max_bps, 50 * 1024 * 1024);
    assert_eq!(live.speedlimit_percent, Some(40));
    assert_eq!(live.bandwidth_limit_bps, 20 * 1024 * 1024);
    assert_eq!(engine.diagnostics().bandwidth_limit_bps, 20 * 1024 * 1024);

    // Saving another config change (like adding a server) must NOT leak runtime speedlimit to TOML
    engine.upsert_server(ServerConfig {
        name: "s1".into(),
        host: "127.0.0.1".into(),
        port: 1190,
        ..Default::default()
    });

    let reloaded = Config::load_toml(&cfg_path).unwrap();
    assert_eq!(reloaded.bandwidth_max_bps, 50 * 1024 * 1024);
    assert_eq!(reloaded.speedlimit_percent, None);
    assert_eq!(reloaded.bandwidth_limit_bps, 0);
    assert!(reloaded.servers.iter().any(|s| s.name == "s1"));
}

#[cfg(unix)]
#[tokio::test]
async fn two_step_shutdown_notifications_use_startup_category_and_titles() {
    let tmp = tempfile::tempdir().unwrap();
    let script_dir = tmp.path().join("scripts");
    let log_path = tmp.path().join("events.log");
    write_executable_script(
        &script_dir.join("capture.sh"),
        &format!(
            "#!/bin/sh\nprintf '%s|%s|%s\\n' \"$NZBRUSH_NOTIFICATION_TYPE\" \"$NZBRUSH_NOTIFICATION_TITLE\" \"$NZBRUSH_NOTIFICATION_MSG\" >> \"{}\"\n",
            log_path.display()
        ),
    );

    let engine = TestEngine::at(tmp.path().join("data"))
        .configure(|cfg| {
            cfg.script_dir = Some(script_dir);
            // Channel subscribed ONLY to NotifyEvent::Startup must receive both shutdown events!
            cfg.notifications = vec![NotificationChannel {
                name: "nscript".into(),
                enabled: true,
                kind: NotificationChannelKind::Script {
                    script_name: "capture.sh".into(),
                },
                events: vec![NotifyEvent::Startup],
                categories: vec![],
            }];
        })
        .build();

    engine.notify_shutting_down().await;
    engine.request_shutdown();
    engine.wait_for_active_flush(Duration::from_secs(1)).await;
    engine.notify_shutdown().await;

    let lines: Vec<String> = std::fs::read_to_string(log_path)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(
        lines,
        vec![
            "startup|NZBrush: Startup/Shutdown|Shutting down",
            "startup|NZBrush: Startup/Shutdown|NZBrush shutdown finished",
        ]
    );
}

#[tokio::test]
async fn wait_for_active_flush_waits_for_postproc_workers() {
    let engine = TestEngine::new_default();

    // Keep the worker registered until the flush has actually been polled.
    let (started, ready) = tokio::sync::oneshot::channel();
    let (release, gate) = tokio::sync::oneshot::channel();
    let eng_bg = Arc::clone(&engine);
    let pp_task = tokio::spawn(async move {
        let _g =
            ActiveWorkerGuard::enter(&eng_bg.active_postproc_workers, &eng_bg.flush_done_notify);
        started.send(()).unwrap();
        gate.await.unwrap();
    });
    ready.await.unwrap();
    engine.request_shutdown();
    let flush = engine.wait_for_active_flush(Duration::from_secs(2));
    tokio::pin!(flush);
    assert!(tokio::time::timeout(Duration::from_millis(50), &mut flush)
        .await
        .is_err());
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), flush)
        .await
        .expect("flush must wake after worker exit");
    pp_task.await.unwrap();
}

#[tokio::test]
async fn pause_global_stops_new_body_commands_immediately_and_resumes_cleanly() {
    let full_data = deterministic_payload(0x5041_5553, 6 * 2048);
    let (nzb_xml, bodies, file_mids) = build_yenc_nzb("pause", &[("paused.bin", &full_data, 2048)]);
    let first_mid = file_mids[0][0].clone();

    let paused_flag = Arc::new(AtomicBool::new(false));
    let new_during_pause = Arc::new(AtomicUsize::new(0));
    let srv = MockNntpTestServer::builder(bodies)
        .gate_mid_once(first_mid.clone())
        .on_command({
            let paused_flag = Arc::clone(&paused_flag);
            let new_during_pause = Arc::clone(&new_during_pause);
            move |ctx| {
                if ctx.cmd_upper().starts_with("BODY ") && paused_flag.load(Ordering::SeqCst) {
                    new_during_pause.fetch_add(1, Ordering::SeqCst);
                }
                MockNntpHookOutcome::Continue
            }
        })
        .spawn()
        .await;

    let engine = TestEngine::builder()
        .configure(|cfg| {
            cfg.articles_per_request = 1;
            let mut sc = srv.sim_server("s_pause", 0, 1);
            sc.articles_per_request = Some(1);
            cfg.servers = vec![sc];
        })
        .build();

    let nzo_id = engine
        .add_nzb_simple(
            "pause.nzb",
            nzb_xml.as_bytes(),
            "PauseJob",
            PostProcessLevel::Download,
        )
        .await;

    let eng_dl = Arc::clone(&engine);
    let dl_task = tokio::spawn(async move { eng_dl.download_next_job().await });

    tokio::time::timeout(Duration::from_secs(2), srv.wait_for_hit(&first_mid))
        .await
        .expect("first BODY command must arrive");

    engine.pause_global(Some("test pause".into())).await;
    paused_flag.store(true, Ordering::SeqCst);

    // Release the held first reply AFTER global pause is active

    srv.release_all();

    assert!(tokio::time::timeout(Duration::from_secs(2), dl_task)
        .await
        .expect("download must pause cleanly")
        .unwrap()
        .unwrap());

    assert_eq!(
        new_during_pause.load(Ordering::SeqCst),
        0,
        "zero new BODY commands may be sent after pause_global()"
    );
    // Resume and finish the remaining segments; first segment must NOT be re-requested!
    paused_flag.store(false, Ordering::SeqCst);
    engine.resume_global().await;
    engine.run_until_idle().await.unwrap();

    for mid in &file_mids[0] {
        assert_eq!(
            srv.request_count_for(mid),
            1,
            "segment {mid} must be fetched exactly once across pause/resume"
        );
    }
    engine.assert_history_completed(&nzo_id);
}

#[tokio::test]
async fn multifile_job_streams_concurrently_across_connections_in_one_stream() {
    let num_files = 16usize;
    let payloads: Vec<(String, Vec<u8>)> = (0..num_files)
        .map(|i| {
            (
                format!("small_{i:02}.bin"),
                vec![(i as u8).wrapping_add(1); 1024],
            )
        })
        .collect();

    let mut builder = NzbFixtureBuilder::new("mf");
    for (fname, data) in &payloads {
        builder = builder.add_file(NzbFileSpec::new(fname, data, 1024).unframed_single_part());
    }
    let (nzb_xml, bodies) = builder.build().into_xml_and_bodies();
    let srv = MockNntpTestServer::builder(bodies)
        .delay(Duration::from_millis(20))
        .spawn()
        .await;

    let engine = TestEngine::builder()
        .configure(|cfg| {
            cfg.articles_per_request = 2;
            let mut sc = srv.sim_server("s_mf", 0, 4);
            sc.articles_per_request = Some(2);
            cfg.servers = vec![sc];
        })
        .build();

    let nzo_id = engine
        .add_simple_and_run_idle(
            "mf16.nzb",
            nzb_xml.as_bytes(),
            "MultiFile16",
            PostProcessLevel::Download,
        )
        .await;

    let hist = engine.assert_history_completed(&nzo_id);
    assert_eq!(engine.finished_job_counts(), (1, 0));
    let out_dir = PathBuf::from(&hist.path);
    for (fname, expected) in &payloads {
        assert_eq!(std::fs::read(out_dir.join(fname)).unwrap(), *expected);
    }
    assert!(
        srv.connections_accepted() >= 2,
        "16 single-segment files must stream concurrently across multiple connections, got {}",
        srv.connections_accepted()
    );
}

#[tokio::test]
async fn in_process_pause_resume_zero_reread_and_tamper_fallback() {
    let full_data = deterministic_payload(0x5A52_0001, 6 * 4096);
    let (nzb_xml, bodies, file_mids) =
        build_yenc_nzb("zr", &[("zero_reread.bin", &full_data, 4096)]);
    let seg0 = &file_mids[0][0];
    let seg1 = &file_mids[0][1];

    let srv = MockNntpTestServer::builder(bodies)
        .gate_mid_once(seg1.clone())
        .spawn()
        .await;

    let engine = TestEngine::builder()
        .configure(|cfg| {
            cfg.articles_per_request = 1;
            let mut sc = srv.sim_server("s_zr", 0, 1);
            sc.articles_per_request = Some(1);
            cfg.servers = vec![sc];
        })
        .build();

    let pause_at_seg2 = |nzb_name: &'static str,
                         title: &'static str,
                         min_body_calls: usize,
                         reason: &'static str| {
        let engine = &engine;
        let srv = &srv;
        let xml = nzb_xml.as_bytes();
        async move {
            let nzo = engine
                .add_nzb_simple(nzb_name, xml, title, PostProcessLevel::Download)
                .await;
            let eng_dl = Arc::clone(engine);
            let dl_task = tokio::spawn(async move { eng_dl.download_next_job().await });
            tokio::time::timeout(
                Duration::from_secs(2),
                srv.wait_for_body_calls_at_least(min_body_calls),
            )
            .await
            .expect("second BODY must arrive");
            engine.pause_global(Some(reason.into())).await;

            srv.release_all();
            assert!(dl_task.await.unwrap().unwrap());
            nzo
        }
    };

    // Part A: Clean in-process pause -> resume must do ZERO disk re-reads
    let nzo1 = pause_at_seg2("zr_clean.nzb", "ZeroRereadClean", 2, "clean pause").await;
    assert_eq!(
        engine.diagnostics().disk_bytes_read,
        0,
        "clean pause must not read disk"
    );

    engine.resume_global().await;
    engine.run_until_idle().await.unwrap();
    assert_eq!(
        engine.diagnostics().disk_bytes_read,
        0,
        "in-process pause->resume + finalize must incur 0 disk re-read bytes"
    );
    let hist1 = engine.assert_history_completed(&nzo1);
    assert_eq!(
        std::fs::read(PathBuf::from(&hist1.path).join("zero_reread.bin")).unwrap(),
        full_data
    );

    // Part B: External tamper on disk while paused must trigger off-thread reconcile_from_disk
    let calls_before_b = srv.body_calls();
    let seg0_before_b = srv.request_count_for(seg0);
    srv.gate_mid_once(seg1.clone());

    let nzo2 = pause_at_seg2(
        "zr_tamper.nzb",
        "ZeroRereadTamper",
        calls_before_b + 2,
        "tamper pause",
    )
    .await;

    // Corrupt segment 0 on disk and change file size so metadata validation rejects the cache
    let partial_path = engine.job(&nzo2).work_dir.join("zero_reread.bin");
    let mut tampered = std::fs::read(&partial_path).unwrap();
    tampered[0] ^= 0xFF;
    tampered.push(0xAA);
    std::fs::write(partial_path, tampered).unwrap();

    engine.resume_global().await;
    engine.run_until_idle().await.unwrap();
    assert!(
        engine.diagnostics().disk_bytes_read > 0,
        "tampered partial file must fall back to reconcile_from_disk"
    );
    assert_eq!(
        srv.request_count_for(seg0) - seg0_before_b,
        2,
        "corrupted segment 0 must be re-fetched after reconciliation"
    );
    let hist2 = engine.assert_history_completed(&nzo2);
    assert_eq!(
        std::fs::read(PathBuf::from(&hist2.path).join("zero_reread.bin")).unwrap(),
        full_data
    );
}

#[tokio::test]
async fn bandwidth_max_enforced_on_startup_restart_and_download() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("nzbrush.toml");

    // 1. Fresh NzbEngine::new with bandwidth_max_bps=50 MiB/s and bandwidth_limit_bps=0
    let engine = TestEngine::at(tmp.path().join("data"))
        .config_path(cfg_path.clone())
        .configure(|cfg| {
            cfg.bandwidth_max_bps = 50 * 1024 * 1024;
            cfg.bandwidth_limit_bps = 0;
        })
        .build();
    assert_eq!(
        engine.diagnostics().bandwidth_limit_bps,
        50 * 1024 * 1024,
        "NzbEngine::new must default effective speed limit to 100% of bandwidth_max_bps"
    );

    // 2. Apply temporary 40% cap, persist, and restart -> effective limit must return to 100% of bandwidth_max
    engine.set_speed_limit_spec(20 * 1024 * 1024, Some(40));
    assert_eq!(engine.diagnostics().bandwidth_limit_bps, 20 * 1024 * 1024);
    engine.persist_config().unwrap();
    let reloaded = Config::load_toml(&cfg_path).unwrap();
    assert_eq!(reloaded.bandwidth_max_bps, 50 * 1024 * 1024);
    assert_eq!(reloaded.bandwidth_limit_bps, 0);
    let restarted = NzbEngine::new(reloaded).unwrap();
    assert_eq!(
        restarted.diagnostics().bandwidth_limit_bps,
        50 * 1024 * 1024,
        "restarted engine must enforce 100% of persisted bandwidth_max_bps"
    );

    // 3. Updating bandwidth_max when no percentage override is active immediately updates limiter
    restarted.set_bandwidth_max(10 * 1024 * 1024);
    assert_eq!(
        restarted.diagnostics().bandwidth_limit_bps,
        10 * 1024 * 1024
    );

    // 4. Actual download throttling at bandwidth_max_bps = 64 KiB/s across 112 KiB payload
    // Initial 1s token bucket allows 64 KiB burst; remaining ~48 KiB+ takes >= ~0.65s.
    let full_data = deterministic_payload(0x4257_0001, 7 * 16 * 1024);
    let (nzb_xml, bodies, _) = build_yenc_nzb("bw", &[("throttled.bin", &full_data, 16 * 1024)]);
    let srv = MockNntpTestServer::spawn(bodies).await;

    let dl_engine = TestEngine::at(tmp.path().join("data_bw"))
        .configure(|cfg| {
            cfg.bandwidth_max_bps = 64 * 1024;
            cfg.bandwidth_limit_bps = 0;
            let mut sc = srv.sim_server("s_bw", 0, 2);
            sc.articles_per_request = Some(2);
            cfg.servers = vec![sc];
        })
        .build();
    assert_eq!(dl_engine.diagnostics().bandwidth_limit_bps, 64 * 1024);

    let nzo_id = dl_engine
        .add_nzb_simple(
            "bw.nzb",
            nzb_xml.as_bytes(),
            "ThrottledJob",
            PostProcessLevel::Download,
        )
        .await;
    let t0 = Instant::now();
    dl_engine.run_until_idle().await.unwrap();
    let elapsed = t0.elapsed();
    assert!(
        elapsed >= Duration::from_millis(450),
        "bandwidth_max_bps=64KiB/s must actively throttle 112KiB download; elapsed={elapsed:?}"
    );
    dl_engine.assert_history_completed(&nzo_id);
}

#[tokio::test]
async fn parallel_streaming_par2_verifies_slices_without_postproc_reread() {
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let slice_size = 4096usize;
    let num_parts = 4usize;
    let data_bytes = deterministic_payload(0x5041_5232, slice_size * num_parts);
    let data_path = src_dir.join("payload.bin");
    std::fs::write(&data_path, &data_bytes).unwrap();

    let par2_paths = create_par2_set(
        std::slice::from_ref(&data_path),
        &src_dir,
        "payload",
        slice_size as u64,
        &[],
    )
    .unwrap();
    let par2_bytes = std::fs::read(&par2_paths[0]).unwrap();

    let (nzb_xml, bodies) = NzbFixtureBuilder::new("Set")
        .add_file(
            NzbFileSpec::new("payload.par2", &par2_bytes, par2_bytes.len().max(1))
                .unframed_single_part(),
        )
        .file("payload.bin", &data_bytes, slice_size)
        .build()
        .into_xml_and_bodies();
    let srv = MockNntpTestServer::spawn(bodies).await;

    let engine = TestEngine::at(tmp.path().join("data"))
        .server(&srv, 2)
        .configure(|cfg| {
            cfg.par2_streaming_verify = true;
        })
        .build();

    let nzo_id = engine
        .add_nzb_simple(
            "par2_stream.nzb",
            nzb_xml.as_bytes(),
            "Par2StreamJob",
            PostProcessLevel::Repair,
        )
        .await;

    // Run download phase alone first so we can inspect streaming_par2 before postproc consumes it
    assert!(engine.download_next_job().await.unwrap());
    let verified_slices = engine
        .pending_postproc
        .lock()
        .get(&nzo_id)
        .map(|p| p.streaming_par2.streaming_verified_slices)
        .unwrap_or(0);
    assert_eq!(
        verified_slices, num_parts,
        "parallel worker threads must verify all {num_parts} PAR2 slices during download"
    );

    assert!(engine.postproc_next_job().await.unwrap());
    let hist = engine.assert_history_completed(&nzo_id);
    assert!(
        hist.stage_log
            .iter()
            .any(|s| s.actions.iter().any(|a| a.contains("reread=0B"))),
        "postproc should reuse streaming PAR2 verification results with reread=0B; stages={:?}",
        hist.stage_log
    );
}

#[tokio::test]
async fn idle_background_loops_wake_immediately_on_job_add() {
    let engine = TestEngine::new_default();
    let loops = engine.spawn_background_loops();

    // Let loops settle into their 1s idle wait
    tokio::task::yield_now().await;

    // Register on the same channel as the idle workers before enqueueing.
    let notified = engine.wait_queue_notify();
    tokio::pin!(notified);
    notified.as_mut().enable();
    let nzo_id = engine
        .add_nzb(
            "wake.nzb",
            make_watch_nzb("WakeJob", "wake_missing"),
            AddJobOptions {
                name: Some("WakeJob".into()),
                ..Default::default()
            },
        )
        .await;

    // The wake must already be ready. A timer or a subsequent task cannot
    // satisfy this check, even if durable writes took a long time on the runner.
    tokio::select! {
        biased;
        _ = &mut notified => {}
        _ = std::future::ready(()) => panic!("enqueue did not notify idle workers"),
    }

    // Processing the job includes unrelated disk and scheduler latency.
    let mut done = false;
    let wait = nzbrush_test_support::Poll::within(Duration::from_secs(5));
    while !wait.expired() {
        if engine.store.get_history_item(&nzo_id).unwrap().is_some() {
            done = true;
            break;
        }
        wait.retry().await;
    }
    engine.request_shutdown();
    loops.abort_all();
    assert!(done, "background loop must process newly added job");
}

#[tokio::test]
async fn queue_edits_cannot_replay_stale_worker_state() {
    let engine = TestEngine::new_default();
    let xml = br#"<nzb><file subject="test.bin"><segments><segment number="1" bytes="128">id@test</segment></segments></file></nzb>"#;
    let id = engine.add_nzb("test.nzb", xml, Default::default()).await;
    let mut stale = engine.job(&id);
    let mut worker = stale.clone();
    worker.status = JobStatus::Verifying;
    worker.bytes_downloaded = 128;
    engine.store.update_job_progress(&worker).unwrap();
    stale.category = "tv".into();
    engine.store.update_job_category(&stale).unwrap();
    engine.store.persist_queue_order(&[stale]).unwrap();
    engine.change_job_priority(&id, Priority::High).unwrap();
    let latest = engine.job(&id);
    assert_eq!(latest.category, "tv");
    assert_eq!(latest.priority, Priority::High);
    assert_eq!(latest.status, JobStatus::Verifying);
    assert_eq!(latest.bytes_downloaded, 128);
}

#[cfg(unix)]
#[tokio::test]
async fn watch_scan_readonly_dir_persists_ingested_and_rejected_state_across_restart() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let watch_dir = tmp.path().join("watch_ro_restart");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&watch_dir).unwrap();

    let valid_path = watch_dir.join("readonly.nzb");
    let corrupt_path = watch_dir.join("corrupt.nzb");
    std::fs::write(
        &valid_path,
        make_watch_nzb("ReadOnlyRestartJob", "ro-restart-1"),
    )
    .unwrap();
    std::fs::write(&corrupt_path, b"<nzb>not valid xml").unwrap();

    let _ro_guard = RestoreDirModeOnDrop::set_read_only(&watch_dir);

    // Engine 1: scan 4 times -> 1 job enqueued, corrupt file permanently rejected.
    let engine1 = TestEngine::at(&data_dir)
        .configure(|cfg| {
            cfg.watch_dir = Some(watch_dir.clone());
        })
        .build();
    let mut enqueued_e1 = Vec::new();
    for _ in 0..4 {
        let rep = engine1.scan_watch_dir(true).await.unwrap();
        enqueued_e1.extend(rep.enqueued_jobs);
    }
    assert_eq!(
        enqueued_e1.len(),
        1,
        "Engine 1 must enqueue readonly.nzb exactly once across 4 scans"
    );
    let first_nzo_id = enqueued_e1[0].clone();
    let persisted = engine1.store.list_watch_file_states().unwrap();
    assert_eq!(persisted.len(), 2, "persisted watch state: {persisted:?}");
    assert!(persisted
        .iter()
        .any(|r| r.path == valid_path.to_string_lossy() && r.status == "ingested"));
    assert!(persisted
        .iter()
        .any(|r| r.path == corrupt_path.to_string_lossy() && r.status == "rejected"));
    drop(engine1);

    // Engine 2 on the exact same SQLite DB & watch dir: scan 4 times -> 0 new jobs, 0 re-rejections.
    let engine2 = TestEngine::at(data_dir)
        .configure(|cfg| {
            cfg.watch_dir = Some(watch_dir.clone());
        })
        .build();
    for idx in 0..4 {
        let rep = engine2.scan_watch_dir(true).await.unwrap();
        assert!(
            rep.enqueued_jobs.is_empty()
                && rep.skipped_in_progress.is_empty()
                && rep.failed_files.is_empty(),
            "Engine 2 scan {} must skip persisted ingested/rejected watch files: {rep:?}",
            idx + 1
        );
    }
    let jobs_after_restart = engine2.store.list_active_jobs().unwrap();
    assert_eq!(jobs_after_restart.len(), 1);
    assert_eq!(jobs_after_restart[0].nzo_id, first_nzo_id);

    // Restore write permissions and overwrite both files with modified valid NZBs -> both enqueue.
    std::fs::set_permissions(&watch_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(
        &valid_path,
        make_watch_nzb("ReadOnlyRestartJobUpdatedLonger", "ro-restart-2"),
    )
    .unwrap();
    std::fs::write(
        &corrupt_path,
        make_watch_nzb("RepairedCorruptJob", "ro-restart-3"),
    )
    .unwrap();

    let scan_mod1 = engine2.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan_mod1.skipped_in_progress.len(), 2);
    let scan_mod2 = engine2.scan_watch_dir(true).await.unwrap();
    assert_eq!(
        scan_mod2.enqueued_jobs.len(),
        2,
        "modified watch files must be enqueued after overwrite: {scan_mod2:?}"
    );
    assert!(!valid_path.exists());
    assert!(!corrupt_path.exists());
    assert_eq!(engine2.store.list_active_jobs().unwrap().len(), 3);
    assert!(
        engine2.store.list_watch_file_states().unwrap().is_empty(),
        "watch_file_state rows must be deleted once modified files are removed"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn watch_scan_partial_multi_nzb_container_persists_across_restart() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let watch_dir = tmp.path().join("watch_partial_restart");
    let script_dir = tmp.path().join("scripts");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&watch_dir).unwrap();

    let mut cfg = Config::with_base_dir(&data_dir);
    let download_dir = cfg.download_dir.clone();
    std::fs::create_dir_all(&download_dir).unwrap();
    let _dl_guard = RestoreDirModeOnDrop::guard(download_dir.clone());

    let seen_first = tmp.path().join("seen_first.flag");
    let locked_once = tmp.path().join("locked_once.flag");
    write_executable_script(
        &script_dir.join("flip_dl_ro_restart.sh"),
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

    cfg.watch_dir = Some(watch_dir.clone());
    cfg.script_dir = Some(script_dir);
    cfg.pre_script = Some("flip_dl_ro_restart.sh".into());

    let nzb_a = make_watch_nzb("RestartBatchAlpha", "rbatch-seg-a");
    let nzb_b = make_watch_nzb("RestartBatchBeta", "rbatch-seg-b");
    let batch_zip = watch_dir.join("batch.zip");
    std::fs::write(
        &batch_zip,
        build_stored_zip(&[("a.nzb", &nzb_a), ("b.nzb", &nzb_b)]),
    )
    .unwrap();

    // Engine 1: a.nzb enqueues, b.nzb fails transiently -> batch.zip retained with partial state in SQLite.
    let engine1 = NzbEngine::new(cfg.clone()).unwrap();
    let scan1 = engine1.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan1.skipped_in_progress, vec![batch_zip.clone()]);

    let scan2 = engine1.scan_watch_dir(true).await.unwrap();
    std::fs::set_permissions(&download_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(scan2.enqueued_jobs.len(), 1, "scan2: {scan2:?}");
    assert_eq!(scan2.failed_files.len(), 1, "scan2: {scan2:?}");
    assert!(scan2.removed_files.is_empty(), "scan2: {scan2:?}");
    assert!(batch_zip.exists());

    let partial_rows = engine1.store.list_watch_file_states().unwrap();
    assert_eq!(partial_rows.len(), 1, "partial rows: {partial_rows:?}");
    assert_eq!(partial_rows[0].path, batch_zip.to_string_lossy());
    assert_eq!(partial_rows[0].status, "partial");
    assert_eq!(partial_rows[0].completed_indices, vec![0]);
    assert!(partial_rows[0].had_enqueued);
    drop(engine1);

    // Engine 2 on the same SQLite DB & watch dir: only b.nzb enqueues, batch.zip removed.
    let engine2 = NzbEngine::new(cfg).unwrap();
    let scan3 = engine2.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan3.skipped_in_progress, vec![batch_zip.clone()]);

    let scan4 = engine2.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan4.enqueued_jobs.len(), 1, "scan4: {scan4:?}");
    assert!(scan4.failed_files.is_empty(), "scan4: {scan4:?}");
    assert_eq!(scan4.removed_files, vec![batch_zip.clone()]);
    assert!(
        !batch_zip.exists(),
        "batch.zip must be removed once complete"
    );

    assert_eq!(
        sorted_active_job_names(&engine2),
        vec![
            "RestartBatchAlpha".to_string(),
            "RestartBatchBeta".to_string(),
        ],
        "a.nzb must NOT be duplicated across restart when retrying b.nzb"
    );
    assert!(
        engine2.store.list_watch_file_states().unwrap().is_empty(),
        "partial watch_file_state row must be deleted after container completes"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn watch_scan_persists_per_entry_container_progress_before_mid_container_crash() {
    let tmp = tempfile::tempdir().unwrap();
    let watch_dir = tmp.path().join("watch_mid_crash");
    let script_dir = tmp.path().join("scripts");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&watch_dir).unwrap();

    let first_seen = tmp.path().join("first_seen.flag");
    let second_started = tmp.path().join("second_started.flag");
    let release_second = tmp.path().join("release_second.flag");
    write_executable_script(
        &script_dir.join("pause_second_entry.sh"),
        &format!(
            "#!/bin/sh\n\
             if [ ! -f \"{first}\" ]; then\n\
               touch \"{first}\"\n\
               echo 1\n\
               exit 0\n\
             fi\n\
             touch \"{started}\"\n\
             i=0\n\
             while [ ! -f \"{release}\" ] && [ \"$i\" -lt 200 ]; do\n\
               sleep 0.05\n\
               i=$((i + 1))\n\
             done\n\
             echo 1\n",
            first = first_seen.display(),
            started = second_started.display(),
            release = release_second.display(),
        ),
    );

    let mut cfg = Config::with_base_dir(&data_dir);
    cfg.watch_dir = Some(watch_dir.clone());
    cfg.script_dir = Some(script_dir);
    cfg.pre_script = Some("pause_second_entry.sh".into());

    let nzb_first = make_watch_nzb("MidCrashAlpha", "mid-crash-seg-a");
    let nzb_second = make_watch_nzb("MidCrashBeta", "mid-crash-seg-b");
    let batch_zip = watch_dir.join("batch.zip");
    std::fs::write(
        &batch_zip,
        build_stored_zip(&[("first.nzb", &nzb_first), ("second.nzb", &nzb_second)]),
    )
    .unwrap();

    let engine1 = NzbEngine::new(cfg.clone()).unwrap();
    let scan1 = engine1.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan1.skipped_in_progress, vec![batch_zip.clone()]);

    // Pass 2 claims batch.zip, ingests first.nzb, and blocks in second.nzb's pre_script.
    let engine1_bg = Arc::clone(&engine1);
    let scan2_task = tokio::spawn(async move { engine1_bg.scan_watch_dir(true).await });

    let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(5));
    while !second_started.exists() {
        assert!(
            !deadline.expired(),
            "timed out waiting for second.nzb pre_script to start"
        );
        deadline.retry().await;
    }

    // While add_nzb_bytes_for_watch is still in flight on second.nzb, SQLite MUST already hold
    // partial progress for entry 0 on the active claim path.
    let mid_rows = engine1.store.list_watch_file_states().unwrap();
    assert_eq!(mid_rows.len(), 1, "mid-container rows: {mid_rows:?}");
    let claim_row = &mid_rows[0];
    assert!(
        claim_row.path.contains(".nzbrush_claim_") && claim_row.path.ends_with("_batch.zip"),
        "expected persisted partial state on active claim path, got {claim_row:?}"
    );
    assert_eq!(claim_row.status, "partial");
    assert_eq!(claim_row.completed_indices, vec![0]);
    assert!(claim_row.had_enqueued);
    assert_eq!(engine1.store.list_active_jobs().unwrap().len(), 1);

    // Simulate abrupt mid-container crash leaving the .nzbrush_claim_*_batch.zip file on disk.
    scan2_task.abort();
    let _ = scan2_task.await;
    std::fs::write(&release_second, b"ok").unwrap();
    drop(engine1);

    let claim_path = PathBuf::from(&claim_row.path);
    assert!(
        claim_path.exists(),
        "orphaned claim file must remain on disk after mid-container crash"
    );
    assert!(!batch_zip.exists());

    // Engine 2 on the same SQLite DB recovers the orphaned claim, skips entry 0, enqueues ONLY second.nzb.
    let engine2 = NzbEngine::new(cfg).unwrap();
    let scan_recover = engine2.scan_watch_dir(true).await.unwrap();
    assert_eq!(
        scan_recover.enqueued_jobs.len(),
        1,
        "Engine 2 must enqueue only second.nzb: {scan_recover:?}"
    );
    assert!(scan_recover.failed_files.is_empty(), "{scan_recover:?}");
    assert!(!claim_path.exists(), "claim file must be removed");
    assert!(!batch_zip.exists(), "restored batch.zip must be removed");

    assert_eq!(
        sorted_active_job_names(&engine2),
        vec!["MidCrashAlpha".to_string(), "MidCrashBeta".to_string()],
        "first.nzb must NOT be duplicated after mid-container crash"
    );
    assert!(
        engine2.store.list_watch_file_states().unwrap().is_empty(),
        "watch_file_state must be empty after container completes"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn watch_scan_ingested_claim_remove_failure_cleans_up_without_duplicating() {
    let tmp = tempfile::tempdir().unwrap();
    let watch_dir = tmp.path().join("watch_claim_rm_fail");
    let script_dir = tmp.path().join("scripts");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&watch_dir).unwrap();
    let _watch_guard = RestoreDirModeOnDrop::guard(watch_dir.clone());

    write_executable_script(
        &script_dir.join("lock_watch_dir_on_ingest.sh"),
        &format!(
            "#!/bin/sh\n\
             chmod 0555 \"{watch}\"\n\
             echo 1\n",
            watch = watch_dir.display(),
        ),
    );

    let mut cfg = Config::with_base_dir(&data_dir);
    cfg.watch_dir = Some(watch_dir.clone());
    cfg.script_dir = Some(script_dir);
    cfg.pre_script = Some("lock_watch_dir_on_ingest.sh".into());

    // Part 1: Same-engine cleanup after transient remove_file failure on a claimed NZB.
    let nzb1 = watch_dir.join("claim_cleanup_one.nzb");
    std::fs::write(&nzb1, make_watch_nzb("ClaimCleanupOne", "claim-rm-seg-1")).unwrap();

    let engine1 = NzbEngine::new(cfg.clone()).unwrap();
    let scan1 = engine1.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan1.skipped_in_progress, vec![nzb1.clone()]);

    // Scan 2 atomically claims nzb1, pre_script chmods watch_dir to 0o555, job enqueues,
    // and remove_file(&claim_path) fails with PermissionDenied.
    let scan2 = engine1.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan2.enqueued_jobs.len(), 1, "scan2: {scan2:?}");
    assert!(scan2.removed_files.is_empty(), "scan2: {scan2:?}");
    assert!(!nzb1.exists());

    let persisted1 = engine1.store.list_watch_file_states().unwrap();
    assert_eq!(persisted1.len(), 1, "persisted1: {persisted1:?}");
    assert!(
        persisted1[0].path.contains(".nzbrush_claim_")
            && persisted1[0].path.ends_with("_claim_cleanup_one.nzb"),
        "expected ingested marker on claim path: {persisted1:?}"
    );
    assert_eq!(persisted1[0].status, "ingested");
    let claim1 = PathBuf::from(&persisted1[0].path);
    assert!(claim1.exists());

    async fn verify_ro_then_writable_claim_cleanup(
        eng: &NzbEngine,
        watch_dir: &Path,
        claim: &Path,
        orig_nzb: &Path,
        expected_active_jobs: usize,
    ) {
        use std::os::unix::fs::PermissionsExt;
        let scan_ro = eng.scan_watch_dir(true).await.unwrap();
        assert!(
            scan_ro.enqueued_jobs.is_empty()
                && scan_ro.failed_files.is_empty()
                && scan_ro.skipped_in_progress.is_empty(),
            "scan while read-only: {scan_ro:?}"
        );
        assert!(claim.exists());
        assert_eq!(
            eng.store.list_active_jobs().unwrap().len(),
            expected_active_jobs
        );

        std::fs::set_permissions(watch_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let scan_rw = eng.scan_watch_dir(true).await.unwrap();
        assert!(
            scan_rw.enqueued_jobs.is_empty()
                && scan_rw.failed_files.is_empty()
                && scan_rw.skipped_in_progress.is_empty(),
            "cleanup scan after 0o755: {scan_rw:?}"
        );
        assert!(!claim.exists(), "ingested claim must be deleted");
        assert!(!orig_nzb.exists(), "original nzb must NOT be restored");
        assert_eq!(
            eng.store.list_active_jobs().unwrap().len(),
            expected_active_jobs
        );
        assert!(eng.store.list_watch_file_states().unwrap().is_empty());
    }

    // While watch_dir is 0o555, scan must NOT duplicate; after 0o755, claim1 deletes cleanly.
    verify_ro_then_writable_claim_cleanup(&engine1, &watch_dir, &claim1, &nzb1, 1).await;

    // Part 2: Cross-restart Engine 2 cleanup on the same SQLite DB.
    let nzb2 = watch_dir.join("claim_cleanup_two.nzb");
    std::fs::write(&nzb2, make_watch_nzb("ClaimCleanupTwo", "claim-rm-seg-2")).unwrap();
    let scan5 = engine1.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan5.skipped_in_progress, vec![nzb2.clone()]);
    let scan6 = engine1.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan6.enqueued_jobs.len(), 1, "scan6: {scan6:?}");
    let persisted2 = engine1.store.list_watch_file_states().unwrap();
    assert_eq!(persisted2.len(), 1);
    assert_eq!(persisted2[0].status, "ingested");
    let claim2 = PathBuf::from(&persisted2[0].path);
    assert!(claim2.exists());
    drop(engine1);

    // Engine 2 hydrates from SQLite: still 0o555 -> no duplicate; then 0o755 -> deletes claim2 with 0 duplicates.
    let engine2 = NzbEngine::new(cfg).unwrap();
    verify_ro_then_writable_claim_cleanup(&engine2, &watch_dir, &claim2, &nzb2, 2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_unpack_offloads_encrypted_compressed_rar_and_records_stage_summary() {
    use nzbrush_core::archive::create_rar4_volumes_real;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src_vols");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload: Vec<u8> = (0..256 * 1024usize)
        .map(|i| ((i * 31 + (i >> 7)) & 0xFF) as u8)
        .collect();
    let vol_names = vec![
        "show.part1.rar".to_string(),
        "show.part2.rar".to_string(),
        "show.part3.rar".to_string(),
        "show.part4.rar".to_string(),
    ];
    let vol_paths = create_rar4_volumes_real(
        &[("episode.bin", payload.as_slice())],
        &src_dir,
        &vol_names,
        true,
        Some("du-bg-pass"),
    )
    .unwrap();

    // Intentionally list volumes out of order in NZB to exercise volume sorting + background DU worker.
    let ordered_vols: Vec<(String, Vec<u8>)> = [2usize, 0, 3, 1]
        .into_iter()
        .map(|idx| {
            (
                vol_names[idx].clone(),
                std::fs::read(&vol_paths[idx]).unwrap(),
            )
        })
        .collect();
    let mut builder = NzbFixtureBuilder::new("bg-du");
    for (vname, vbytes) in &ordered_vols {
        builder = builder.add_file(
            NzbFileSpec::new(vname, vbytes, vbytes.len().max(1))
                .subject(format!("\"{vname}\" yEnc (1/1)")),
        );
    }
    let (nzb, bodies) = builder.build().into_xml_and_bodies();
    let srv = MockNntpTestServer::spawn(bodies).await;

    let eng = TestEngine::at(tmp.path().join("data"))
        .direct_unpack(true)
        .direct_write(true)
        .server(&srv, 3)
        .build();
    let nzo_id = eng
        .add_nzb(
            "show{{du-bg-pass}}.nzb",
            nzb.as_bytes(),
            AddJobOptions::default(),
        )
        .await;
    let loops = eng.spawn_background_loops();

    let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(15));
    let hist = loop {
        assert!(!deadline.expired(), "Direct Unpack job timed out");
        let list = eng.store.list_history(false, false, None, None).unwrap();
        if let Some(h) = list.into_iter().find(|h| h.nzo_id == nzo_id) {
            break h;
        }
        deadline.retry().await;
    };
    assert_eq!(hist.status, "Completed");
    assert!(
        hist.stage_log.iter().any(|s| {
            s.name == "Download"
                && s.actions
                    .iter()
                    .any(|a| a.contains("Direct Unpack: completed (1 file)"))
        }),
        "Download stage_log must record Direct Unpack completion: {:?}",
        hist.stage_log
    );
    let storage = PathBuf::from(&hist.storage);
    let delivered = if storage.is_file() {
        storage
    } else {
        storage.join("show.bin")
    };
    assert_eq!(std::fs::read(delivered).unwrap(), payload);

    loops.abort_all();
}

#[tokio::test]
async fn pause_global_aborts_slow_inflight_reads_after_grace_and_resumes_cleanly() {
    let full_data = deterministic_payload(0x5041_5554, 4 * 2048);
    let (nzb_xml, bodies, file_mids) =
        build_yenc_nzb("slowpause", &[("slow.bin", &full_data, 2048)]);
    let seg1_mid = file_mids[0][0].clone();
    let seg2_mid = file_mids[0][1].clone();

    // Hold segment 2 indefinitely to simulate a throttled proxy dripping a BODY reply for minutes.
    let srv = MockNntpTestServer::builder(bodies)
        .gate_mid_once(seg2_mid.clone())
        .spawn()
        .await;

    let engine = TestEngine::builder()
        .configure(|cfg| {
            cfg.articles_per_request = 1;
            let mut sc = srv.sim_server("s_slow_pause", 0, 1);
            sc.articles_per_request = Some(1);
            sc.adaptive_pipeline = false;
            cfg.servers = vec![sc];
        })
        .build();
    engine.set_pause_drain_grace(Some(Duration::from_millis(120)));

    let nzo_id = engine
        .add_nzb_simple(
            "slowpause.nzb",
            nzb_xml.as_bytes(),
            "SlowPauseJob",
            PostProcessLevel::Download,
        )
        .await;

    let eng_dl = Arc::clone(&engine);
    let dl_task = tokio::spawn(async move { eng_dl.download_next_job().await });

    tokio::time::timeout(Duration::from_secs(2), srv.wait_for_hit(&seg2_mid))
        .await
        .expect("second BODY command must arrive after first completes");

    // Pause while segment 2 is stalled mid-read; do NOT release segment 2's gate!
    engine.pause_global(Some("slow link pause".into())).await;

    let pause_started = Instant::now();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), dl_task)
            .await
            .expect("pause must abort stalled in-flight read after grace period")
            .unwrap()
            .unwrap(),
        "download_next_job must return Ok(true) after pause"
    );
    assert!(
        pause_started.elapsed() >= Duration::from_millis(100),
        "must honor grace period before aborting stalled read"
    );

    let diag = engine.diagnostics();
    assert_eq!(
        diag.active_connections, 0,
        "all NNTP connections must be closed after pause completes"
    );
    assert_eq!(
        diag.current_bytes_per_sec, 0.0,
        "speed meter must reset to 0 after global pause completes with no active transfers"
    );
    let srv_metrics = engine.server_runtime_metrics();
    assert_eq!(
        srv_metrics.get("s_slow_pause").map(|m| m.2).unwrap_or(0),
        0,
        "per-provider live speed window must also reset to 0 after pause completes"
    );
    let srv_stats = engine.server_stats();
    assert!(
        srv_stats
            .iter()
            .find(|s| s.server_name == "s_slow_pause")
            .is_some_and(|s| s.bytes_total > 0),
        "clearing live speed windows must preserve cumulative server traffic stats"
    );
    let paused_job = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(paused_job.status, JobStatus::Queued);

    // Release the held gate and resume; segment 1 must be preserved without re-download while
    // the aborted segment 2 is cleanly re-fetched to completion.
    srv.release_all();
    engine.resume_global().await;
    engine.run_until_idle().await.unwrap();

    assert_eq!(
        srv.request_count_for(&seg1_mid),
        1,
        "already-verified segment 1 must not be re-requested after pause abort"
    );
    assert_eq!(
        srv.request_count_for(&seg2_mid),
        2,
        "aborted in-flight segment 2 must be cleanly re-fetched on resume"
    );
    let hist = engine.assert_history_completed(&nzo_id);
    let out_path = PathBuf::from(&hist.storage);
    let delivered = if out_path.is_file() {
        out_path
    } else {
        out_path.join("slow.bin")
    };
    assert_eq!(std::fs::read(delivered).unwrap(), full_data);
}

#[tokio::test]
async fn pause_global_aborts_slow_group_command_after_grace_and_resumes_cleanly() {
    let full_data = deterministic_payload(0x4752_5031, 2 * 2048);
    let (nzb_xml, bodies, _file_mids) =
        build_yenc_nzb("slowgroup", &[("grouped.bin", &full_data, 2048)]);

    let group_arrived = Arc::new(tokio::sync::Notify::new());
    let group_release = Arc::new(tokio::sync::Notify::new());
    let group_held = Arc::new(AtomicBool::new(true));
    let srv = MockNntpTestServer::builder(bodies)
        .on_command({
            let group_arrived = Arc::clone(&group_arrived);
            let group_release = Arc::clone(&group_release);
            let group_held = Arc::clone(&group_held);
            move |ctx| {
                if ctx.cmd_upper().starts_with("GROUP ") && group_held.swap(false, Ordering::SeqCst)
                {
                    return MockNntpHookOutcome::Hold {
                        arrived: Arc::clone(&group_arrived),
                        release: Arc::clone(&group_release),
                    };
                }
                MockNntpHookOutcome::Continue
            }
        })
        .spawn()
        .await;

    let engine = TestEngine::builder()
        .configure(|cfg| {
            cfg.articles_per_request = 1;
            let mut sc = srv.sim_server("s_slow_group", 0, 1);
            sc.articles_per_request = Some(1);
            sc.adaptive_pipeline = false;
            sc.send_group = true;
            cfg.servers = vec![sc];
        })
        .build();
    engine.set_pause_drain_grace(Some(Duration::from_millis(120)));

    let nzo_id = engine
        .add_nzb_simple(
            "slowgroup.nzb",
            nzb_xml.as_bytes(),
            "SlowGroupJob",
            PostProcessLevel::Download,
        )
        .await;

    let eng_dl = Arc::clone(&engine);
    let dl_task = tokio::spawn(async move { eng_dl.download_next_job().await });

    tokio::time::timeout(Duration::from_secs(2), group_arrived.notified())
        .await
        .expect("GROUP command must arrive");

    engine.pause_global(Some("slow group pause".into())).await;

    assert!(
        tokio::time::timeout(Duration::from_secs(2), dl_task)
            .await
            .expect("pause must abort stalled GROUP command after grace period")
            .unwrap()
            .unwrap(),
        "download_next_job must return Ok(true) after aborting stalled GROUP"
    );
    assert_eq!(engine.diagnostics().active_connections, 0);
    assert_eq!(engine.diagnostics().current_bytes_per_sec, 0.0);

    group_release.notify_waiters();
    engine.resume_global().await;
    engine.run_until_idle().await.unwrap();

    let hist = engine.assert_history_completed(&nzo_id);
    let out_path = PathBuf::from(&hist.storage);
    let delivered = if out_path.is_file() {
        out_path
    } else {
        out_path.join("grouped.bin")
    };
    assert_eq!(std::fs::read(delivered).unwrap(), full_data);
}

#[tokio::test]
async fn pause_followed_by_shutdown_disarms_pause_timer_and_hands_off_to_shutdown_flush() {
    let full_data = deterministic_payload(0x5053_4855, 4 * 2048);
    let (nzb_xml, bodies, file_mids) =
        build_yenc_nzb("pauseshut", &[("pauseshut.bin", &full_data, 2048)]);
    let seg2_mid = file_mids[0][1].clone();

    let srv = MockNntpTestServer::builder(bodies)
        .gate_mid_once(seg2_mid.clone())
        .spawn()
        .await;

    let engine = TestEngine::builder()
        .configure(|cfg| {
            cfg.articles_per_request = 1;
            let mut sc = srv.sim_server("s_pause_shut", 0, 1);
            sc.articles_per_request = Some(1);
            sc.adaptive_pipeline = false;
            cfg.servers = vec![sc];
        })
        .build();
    engine.set_pause_drain_grace(Some(Duration::from_millis(60)));

    let nzo_id = engine
        .add_nzb_simple(
            "pauseshut.nzb",
            nzb_xml.as_bytes(),
            "PauseShutdownJob",
            PostProcessLevel::Download,
        )
        .await;

    struct PollCounterFuture<F> {
        inner: std::pin::Pin<Box<F>>,
        polls: Arc<AtomicUsize>,
    }
    impl<F: std::future::Future> std::future::Future for PollCounterFuture<F> {
        type Output = F::Output;
        fn poll(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Self::Output> {
            self.polls.fetch_add(1, Ordering::Relaxed);
            self.inner.as_mut().poll(cx)
        }
    }

    let poll_count = Arc::new(AtomicUsize::new(0));
    let eng_dl = Arc::clone(&engine);
    let dl_task = tokio::spawn(PollCounterFuture {
        inner: Box::pin(async move { eng_dl.download_next_job().await }),
        polls: Arc::clone(&poll_count),
    });

    tokio::time::timeout(Duration::from_secs(2), srv.wait_for_hit(&seg2_mid))
        .await
        .expect("second BODY command must arrive");

    engine
        .pause_global(Some("pause before shutdown".into()))
        .await;

    engine.request_shutdown();

    // Wait past the 60ms pause grace: shutdown owns drain escalation now, so the pause timer
    // must be disarmed (neither aborting prematurely nor busy-spinning on an expired deadline).
    let polls_at_shutdown = poll_count.load(Ordering::Relaxed);
    assert!(
        !nzbrush_test_support::until(Duration::from_millis(120), || dl_task.is_finished()).await
    );
    let polls_during_wait = poll_count
        .load(Ordering::Relaxed)
        .saturating_sub(polls_at_shutdown);
    assert!(
        !dl_task.is_finished(),
        "shutdown must own drain deadline once requested during pause grace"
    );
    assert!(
        polls_during_wait <= 5,
        "disarmed pause timer must not busy-spin after shutdown (observed {polls_during_wait} polls in 120ms)"
    );

    engine
        .wait_for_active_flush(Duration::from_millis(600))
        .await;
    assert!(tokio::time::timeout(Duration::from_secs(2), dl_task)
        .await
        .expect("shutdown flush must abort and exit cleanly")
        .unwrap()
        .unwrap());
    srv.release_all();
    assert_eq!(engine.diagnostics().active_connections, 0);
    assert_eq!(
        engine.store.get_job(&nzo_id).unwrap().unwrap().status,
        JobStatus::Queued
    );
}

#[tokio::test]
async fn history_retention_runs_without_user_schedules() {
    let engine = TestEngine::new_default();
    engine.update_config(|cfg| {
        cfg.history_retention = "days:30".into();
        cfg.schedules.clear();
    });
    let id = engine
        .add_nzb(
            "expiry.nzb",
            make_watch_nzb("Expiry", "expiry_missing"),
            AddJobOptions::default(),
        )
        .await;
    let mut job = engine.job(&id);
    job.status = JobStatus::Completed;
    job.completed_at = Some(1);
    engine.store.update_job_progress(&job).unwrap();
    engine.record_history_entry(&job, 0, 0).unwrap();
    assert!(engine.store.get_history_item(&id).unwrap().is_some());
    let loops = engine.spawn_background_loops();
    let expired = tokio::time::timeout(Duration::from_secs(3), async {
        let polling = nzbrush_test_support::Poll::within(std::time::Duration::from_secs(30));
        while engine.store.get_history_item(&id).unwrap().is_some() {
            assert!(!polling.expired(), "condition did not settle");
            polling.retry().await;
        }
    })
    .await;
    engine.request_shutdown();
    loops.abort_all();
    expired.expect("startup must expire old history without configured schedules");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hedged_tail_steady_progress_does_not_duplicate_articles() {
    // More than two seconds in the tail, but every response gap is much
    // shorter. The last BODY runs after the other connections become idle.
    let data = deterministic_payload(0x5450, 12 * 16384);
    let (xml, bodies, mids) = build_yenc_nzb("steady", &[("steady.bin", &data, 16384)]);
    let last = mids[0].last().unwrap();
    let srv = MockNntpTestServer::builder(bodies)
        .delay(Duration::from_millis(600))
        .mid_delays(HashMap::from([(last.clone(), Duration::from_millis(1200))]))
        .spawn()
        .await;
    let engine = TestEngine::builder()
        .direct_unpack(false)
        .default_pp(PostProcessLevel::Download)
        .server(&srv, 3)
        .configure(|cfg| {
            cfg.max_inflight_articles = 6;
            cfg.articles_per_request = 2;
            cfg.servers[0].articles_per_request = Some(2);
            cfg.servers[0].adaptive_pipeline = false;
        })
        .build();
    let id = engine
        .add_and_run_idle("steady.nzb", &xml, AddJobOptions::default())
        .await;
    let hist = engine.assert_history_completed(&id);
    assert_eq!(std::fs::read(hist.storage).unwrap(), data);
    assert_eq!(srv.body_calls(), 12);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_pressure_reports_gated_tail_then_clears_on_exit() {
    check_gated_response(1).await;
    check_gated_response(2).await;
}

async fn check_gated_response(articles: usize) {
    let data = deterministic_payload(409, articles * 16384);
    let (xml, bodies, mids) = build_yenc_nzb("pressure", &[("pressure.bin", &data, 16384)]);
    let srv = MockNntpTestServer::builder(bodies)
        .gate_mid(mids[0].last().unwrap().clone())
        .spawn()
        .await;
    let engine = TestEngine::builder()
        .server(&srv, 1)
        .default_pp(PostProcessLevel::Download)
        .configure(|cfg| {
            cfg.articles_per_request = 1;
            cfg.max_inflight_articles = 1;
        })
        .build();
    let id = engine
        .add_nzb_simple(
            "pressure.nzb",
            xml.as_bytes(),
            "Pressure",
            PostProcessLevel::Download,
        )
        .await;
    let eng = Arc::clone(&engine);
    let task = tokio::spawn(async move { eng.download_next_job().await });
    tokio::time::timeout(Duration::from_secs(10), async {
        srv.wait_for_body_calls_at_least(articles).await;
        let polling = nzbrush_test_support::Poll::within(std::time::Duration::from_secs(30));
        loop {
            if let Some(row) = engine.download_pressure().first() {
                let row = serde_json::to_value(row).unwrap();
                if row["signal"] == "tail" {
                    assert_eq!(row["nzo_id"], id);
                    assert_eq!(row["remaining"], 1);
                    assert_eq!(row["inflight"], 1);
                    assert!(row["response_gap_ms"].as_u64().unwrap() >= 3000);
                    break;
                }
            }
            assert!(!polling.expired(), "condition did not settle");
            polling.retry().await;
        }
        srv.release_all();
        assert!(task.await.unwrap().unwrap());
        assert!(engine.download_pressure().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn supervisor_signals_recovery_on_panic_or_early_exit_but_not_abort() {
    for mode in ["panic", "return", "abort", "shutdown"] {
        let dir = tempfile::tempdir().unwrap();
        let engine = NzbEngine::new(Config::with_base_dir(dir.path())).unwrap();
        let mut loops = BackgroundLoops {
            handles: Vec::new(),
            failed: Arc::new(AtomicBool::new(false)),
        };
        if mode == "shutdown" {
            engine.request_shutdown();
        }
        engine.supervise(&mut loops, "test", async move {
            match mode {
                "panic" => panic!("synthetic failure"),
                "abort" => std::future::pending().await,
                _ => (),
            }
        });
        if mode == "abort" {
            loops.abort_all();
        }
        let joined = tokio::time::timeout(Duration::from_secs(3), &mut loops.handles[0])
            .await
            .unwrap();
        assert_eq!(joined.is_err(), mode == "abort");
        assert_eq!(loops.has_failed(), matches!(mode, "panic" | "return"));
        assert_eq!(engine.is_shutdown_requested(), mode != "abort");
    }
}

#[tokio::test]
async fn watch_cancel_after_enqueue_does_not_replay_a_claim() {
    let dir = tempfile::tempdir().unwrap();
    let watch = dir.path().join("watch");
    std::fs::create_dir_all(&watch).unwrap();
    let mut cfg = Config::with_base_dir(dir.path().join("data"));
    cfg.watch_dir = Some(watch.clone());
    std::fs::write(
        watch.join("single.nzb"),
        make_watch_nzb("WatchCancel", "cancel-one"),
    )
    .unwrap();
    let engine = NzbEngine::new(cfg).unwrap();
    // Drop the HTTP handler at the first suspension after the job becomes visible.
    {
        let mut scan = Box::pin(engine.scan_watch_dir(false));
        std::future::poll_fn(|cx| {
            let polled = std::future::Future::poll(scan.as_mut(), cx);
            if let std::task::Poll::Ready(result) = polled {
                result.unwrap();
                return std::task::Poll::Ready(());
            }
            if engine.store.list_active_jobs().unwrap().is_empty() {
                std::task::Poll::Pending
            } else {
                std::task::Poll::Ready(())
            }
        })
        .await;
    }
    let _guard = engine.watch_scan_lock.lock().await;
    assert_eq!(engine.store.list_active_jobs().unwrap().len(), 1);
    assert_eq!(
        std::fs::read_dir(&watch).unwrap().count(),
        0,
        "claim left behind after successful enqueue"
    );
}

#[tokio::test]
async fn cancelling_a_stalled_watch_webhook_cannot_replay_enqueued_nzb() {
    let dir = tempfile::tempdir().unwrap();
    let watch = dir.path().join("watch");
    std::fs::create_dir_all(&watch).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = Config::with_base_dir(dir.path().join("data"));
    cfg.watch_dir = Some(watch.clone());
    cfg.notifications = vec![NotificationChannel {
        name: "slow".into(),
        enabled: true,
        kind: NotificationChannelKind::Webhook {
            url: format!("http://{}/notify", listener.local_addr().unwrap()),
            headers: HashMap::new(),
        },
        events: vec![NotifyEvent::NzbAdded],
        categories: vec![],
    }];
    std::fs::write(
        watch.join("single.nzb"),
        make_watch_nzb("SlowWatch", "slow-one"),
    )
    .unwrap();
    let engine = NzbEngine::new(cfg).unwrap();
    let worker = engine.clone();
    let scan = tokio::spawn(async move { worker.scan_watch_dir(false).await });
    let (_socket, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(engine.store.list_active_jobs().unwrap().len(), 1);
    scan.abort();
    let _ = scan.await;
    assert_eq!(std::fs::read_dir(&watch).unwrap().count(), 0);
    assert!(engine
        .scan_watch_dir(false)
        .await
        .unwrap()
        .enqueued_jobs
        .is_empty());
}
