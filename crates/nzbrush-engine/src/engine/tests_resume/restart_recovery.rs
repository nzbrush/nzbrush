use super::*;
use nzbrush_core::par2::{
    create_par2_set, load_par2_files, repair_par2_set_cancellable, verify_par2_set_cancellable,
};

fn build_par2_and_data_nzb(
    tag: &str,
    par2_paths: &[PathBuf],
    data_name: &str,
    data: &[u8],
    seg_size: usize,
    drop_articles: &[usize],
) -> BuiltYencNzb {
    let par2_files: Vec<(String, Vec<u8>)> = par2_paths
        .iter()
        .map(|p| {
            (
                p.file_name().unwrap().to_str().unwrap().to_string(),
                std::fs::read(p).unwrap(),
            )
        })
        .collect();
    let mut builder = NzbFixtureBuilder::new(tag);
    for (pname, pdata) in &par2_files {
        builder = builder.file(pname, pdata, pdata.len().max(1));
    }
    builder
        .add_file(NzbFileSpec::new(data_name, data, seg_size).drop_articles(drop_articles))
        .build()
        .into_parts()
}

#[test]
fn test_engine_startup_cleans_stale_upload_tmp() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config::with_base_dir(dir.path());
    cfg.ensure_dirs().unwrap();
    let stale_dir = cfg.admin_dir.join("upload_tmp");
    std::fs::create_dir_all(&stale_dir).unwrap();
    let stale_file = stale_dir.join("stale_upload.nzb.tmp");
    std::fs::write(&stale_file, b"leftover").unwrap();
    assert!(stale_file.exists());

    let _eng = NzbEngine::new(cfg).unwrap();
    assert!(
        !stale_dir.exists(),
        "stale admin_dir/upload_tmp should be removed on startup"
    );
}

#[tokio::test]
async fn par2_restart_graceful_zero_reread_and_crash_single_pass_reconcile() {
    // Helper that builds an unaligned PAR2 job (data 36 KiB, 6 segments x 6 KiB, slice 10 KiB)
    // and runs either:
    // - `graceful = true`: clean shutdown at segment 3 -> restart -> 0 data disk reads & reread=0B
    // - `graceful = false, tamper_seg2 = false`: simulated crash -> 1-pass reconcile & reread=0B
    // - `graceful = false, tamper_seg2 = true`: crash with tampered seg2 (matching yEnc CRC) ->
    //   detects bad slice, fetches recovery volume on demand, repairs to exact original bytes
    async fn run_case(graceful: bool, tamper_seg2: bool) {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();

        let seg_len = 6144usize;
        let num_segs = 6usize;
        let full_data: Vec<u8> = (0..(seg_len * num_segs))
            .map(|i| ((i * 73 + 29) & 0xFF) as u8)
            .collect();
        let orig_path = src_dir.join("unaligned.bin");
        std::fs::write(&orig_path, &full_data).unwrap();

        // Unaligned slice size (10 KiB vs 6 KiB segments -> every slice spans multiple segments)
        let par2_paths = create_par2_set(
            std::slice::from_ref(&orig_path),
            &src_dir,
            "unaligned",
            10_240,
            &[(0, 2)],
        )
        .unwrap();

        let mut wire_data = full_data.clone();
        if tamper_seg2 {
            for b in &mut wire_data[seg_len..seg_len + 64] {
                *b ^= 0x5A;
            }
        }
        let (nzb_xml, bodies, file_mids) =
            build_par2_and_data_nzb("u5", &par2_paths, "unaligned.bin", &wire_data, seg_len, &[]);
        let gate_mid = file_mids.last().unwrap()[3].clone();

        let srv = MockNntpTestServer::builder(bodies)
            .gate_mid(gate_mid.clone())
            .spawn()
            .await;

        let data_dir = tmp.path().join("data");
        let open_eng = || {
            TestEngine::at(&data_dir)
                .serial_server(&srv)
                .direct_write(true)
                .configure(|c| {
                    c.par2_streaming_verify = true;
                    c.par2_full_md5_verify = false;
                })
                .build()
        };

        // Phase 1: start engine 1, download segments 0..=2, hold at segment 3, then shut down.
        let nzo_id = {
            let eng1 = open_eng();
            let nzo_id = eng1
                .add_nzb("u5.nzb", &nzb_xml, AddJobOptions::default())
                .await;
            let dl_task = tokio::spawn({
                let eng1 = Arc::clone(&*eng1);
                async move {
                    let _ = eng1.process_next_job().await;
                }
            });

            tokio::time::timeout(Duration::from_secs(5), srv.wait_for_hit(&gate_mid))
                .await
                .expect("engine 1 must reach segment 3");

            eng1.request_shutdown();
            srv.release_all();
            dl_task.await.unwrap();
            if !graceful {
                // Simulate SIGKILL by removing clean-shutdown checkpoint records while leaving
                // the persisted partial file and SQLite verified segment rows intact.
                eng1.store.clear_clean_restart_state(&nzo_id).unwrap();
            }
            nzo_id
        };

        // Phase 2: fresh engine restarts on the same state directory and finishes the job.
        let eng2 = open_eng();
        let processed = eng2.run_until_idle().await.unwrap();
        assert!(
            processed > 0,
            "restarted engine must complete the queued job"
        );

        let rec = eng2.assert_history_completed(&nzo_id);
        let delivered = std::fs::read(&rec.storage).unwrap();
        assert_eq!(
            delivered, full_data,
            "delivered file must match original bytes"
        );

        let par2_actions: Vec<&str> = rec
            .stage_log
            .iter()
            .flat_map(|s| s.actions.iter().map(String::as_str))
            .collect();
        assert!(
            par2_actions.iter().any(|a| a.contains("reread=0B")),
            "PAR2 verification after restart must have reread=0B; stage_log={par2_actions:?}"
        );

        let bytes_read = eng2
            .limiter
            .metrics
            .total_bytes_read
            .load(Ordering::Relaxed);
        if graceful {
            assert_eq!(
                bytes_read, 0,
                "graceful restart must perform zero FileAssembler/reconcile disk reads"
            );
        } else if !tamper_seg2 {
            // Single reconcile pass over segments 0..=3 (at most 4 * seg_len), zero second pass.
            assert!(
                bytes_read > 0 && bytes_read <= (4 * seg_len) as u64,
                "crash restart should read persisted segments once during reconcile; got {bytes_read}"
            );
        } else {
            assert!(
                par2_actions.iter().any(|a| a.contains("Repaired")),
                "tampered segment after crash restart must trigger PAR2 repair; stage_log={par2_actions:?}"
            );
        }

        eng2.request_shutdown();
    }

    run_case(true, false).await;
    run_case(false, false).await;
    run_case(false, true).await;
}

#[tokio::test]
async fn pending_postproc_graceful_shutdown_zero_reread_and_tamper_detection() {
    async fn run_pp_case(tamper_while_stopped: bool) {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();

        let seg_len = 6144usize;
        let num_segs = 6usize;
        let full_data: Vec<u8> = (0..(seg_len * num_segs))
            .map(|i| ((i * 41 + 19) & 0xFF) as u8)
            .collect();
        let orig_path = src_dir.join("ppwait.bin");
        std::fs::write(&orig_path, &full_data).unwrap();

        let par2_paths = create_par2_set(
            std::slice::from_ref(&orig_path),
            &src_dir,
            "ppwait",
            10_240,
            &[(0, 2)],
        )
        .unwrap();

        let (nzb_xml, bodies, _) =
            build_par2_and_data_nzb("u6", &par2_paths, "ppwait.bin", &full_data, seg_len, &[]);
        let srv = MockNntpTestServer::spawn(bodies).await;

        let data_dir = tmp.path().join("data");
        let open_eng = || {
            TestEngine::at(&data_dir)
                .server(&srv, 2)
                .direct_write(true)
                .configure(|c| {
                    c.par2_streaming_verify = true;
                    c.par2_full_md5_verify = false;
                })
                .build()
        };

        // Phase 1: pause post-processing, download entire job into `pending_postproc`, then shut down cleanly.
        let (nzo_id, work_dir) = {
            let eng1 = open_eng();
            eng1.pause_pp();
            let nzo_id = eng1
                .add_nzb("u6.nzb", &nzb_xml, AddJobOptions::default())
                .await;
            assert!(eng1.download_next_job().await.unwrap());
            let job = eng1.job(&nzo_id);
            assert_eq!(job.status, JobStatus::Verifying);
            let work_dir = job.work_dir;

            eng1.request_shutdown();
            eng1.wait_for_active_flush(Duration::from_secs(2)).await;
            (nzo_id, work_dir)
        };

        if tamper_while_stopped {
            // Corrupt bytes in the completed file while stopped; restart must detect mismatch and repair.
            let target = work_dir.join("ppwait.bin");
            let mut bytes = std::fs::read(&target).unwrap();
            for b in &mut bytes[1200..1232] {
                *b ^= 0xFF;
            }
            std::fs::write(&target, &bytes).unwrap();
        }

        // Phase 2: restart fresh engine; startup repair leaves the job waiting for
        // post-processing, whose worker restores the saved PAR2 state, and finish.
        let eng2 = open_eng();
        let rep = eng2.queue_repair().unwrap();
        assert_eq!(rep.resumed_postproc_ids, vec![nzo_id.clone()]);
        assert_eq!(eng2.job(&nzo_id).status, JobStatus::Verifying);
        assert!(eng2.run_until_idle().await.unwrap() > 0);

        let rec = eng2.assert_history_completed(&nzo_id);
        assert_eq!(std::fs::read(&rec.storage).unwrap(), full_data);

        let par2_actions: Vec<&str> = rec
            .stage_log
            .iter()
            .flat_map(|s| s.actions.iter().map(String::as_str))
            .collect();
        if !tamper_while_stopped {
            assert!(
                par2_actions.iter().any(|a| a.contains("reread=0B")),
                "clean pending_postproc restart must verify with reread=0B; stage_log={par2_actions:?}"
            );
        } else {
            assert!(
                par2_actions.iter().any(|a| a.contains("Repaired")),
                "tampered file while stopped must trigger PAR2 repair; stage_log={par2_actions:?}"
            );
        }

        eng2.request_shutdown();
    }

    run_pp_case(false).await;
    run_pp_case(true).await;
}

#[cfg(unix)]
#[tokio::test]
async fn shutdown_during_postproc_script_does_not_redownload_or_duplicate_publish() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    let scripts_dir = tmp.path().join("scripts");
    std::fs::create_dir_all(&src_dir).unwrap();

    let marker = tmp.path().join("busy.marker");
    write_executable_script(
        &scripts_dir.join("busy.sh"),
        &format!("#!/bin/sh\ntouch '{}'\nsleep 15\n", marker.display()),
    );

    let full_data: Vec<u8> = (0..24_576).map(|i| ((i * 37 + 11) & 0xFF) as u8).collect();
    let orig_path = src_dir.join("ppbusy.bin");
    std::fs::write(&orig_path, &full_data).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&orig_path),
        &src_dir,
        "ppbusy",
        8192,
        &[(0, 1)],
    )
    .unwrap();

    let (nzb_xml, bodies, _) = build_par2_and_data_nzb(
        "u7",
        &par2_paths,
        "ppbusy.bin",
        &full_data,
        full_data.len(),
        &[],
    );
    let srv = MockNntpTestServer::spawn(bodies).await;

    let data_dir = tmp.path().join("data");
    let open_eng = || {
        TestEngine::at(&data_dir)
            .server(&srv, 2)
            .direct_write(true)
            .configure(|c| {
                c.script_dir = Some(scripts_dir.clone());
                c.par2_streaming_verify = true;
            })
            .build()
    };

    // Phase 1: run job with slow script; interrupt & abort worker while script is running.
    let nzo_id = {
        let eng1 = open_eng();
        let nzo_id = eng1
            .add_nzb(
                "ppbusy_job.nzb",
                &nzb_xml,
                AddJobOptions {
                    script: Some("busy.sh".into()),
                    ..Default::default()
                },
            )
            .await;
        let worker = tokio::spawn({
            let eng1 = Arc::clone(&*eng1);
            async move {
                let _ = eng1.process_next_job().await;
            }
        });

        // Wait until post-processing script has started (file already published + DB persisted).
        let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(5));
        while !marker.exists() && !deadline.expired() {
            deadline.retry().await;
        }
        assert!(marker.exists(), "post-processing script must start");

        let mid_job = eng1.job(&nzo_id);
        assert!(
            mid_job.published,
            "published flag must be persisted before script runs"
        );
        assert_eq!(mid_job.status, JobStatus::RunningScript);

        eng1.request_shutdown();
        worker.abort();
        let _ = worker.await;
        nzo_id
    };

    let requests_before_restart = srv.body_calls();
    assert!(requests_before_restart > 0);

    // Phase 2: fresh engine restarts, runs queue_repair, and must finalize without re-downloading.
    let eng2 = open_eng();
    let rep = eng2.queue_repair().unwrap();
    assert_eq!(rep.finalized_published_jobs, 1);
    assert_eq!(eng2.run_until_idle().await.unwrap(), 0);
    assert_eq!(
        srv.body_calls(),
        requests_before_restart,
        "restart after publish must issue zero NNTP re-download requests"
    );

    let hist = eng2.store.list_history(false, false, None, None).unwrap();
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].nzo_id, nzo_id);
    assert_eq!(hist[0].status, "Completed");
    assert_eq!(std::fs::read(&hist[0].storage).unwrap(), full_data);

    let entries: Vec<String> = std::fs::read_dir(eng2.complete_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        entries.len(),
        1,
        "complete directory must contain exactly one published copy, got: {entries:?}"
    );

    eng2.request_shutdown();
}

#[test]
fn test_parse_and_select_recovery_volume_batch() {
    assert_eq!(parse_par2_volume_slice_count("set.vol00+01.par2"), Some(1));
    assert_eq!(
        parse_par2_volume_slice_count("set.VOL031+064.PAR2"),
        Some(64)
    );
    assert_eq!(parse_par2_volume_slice_count("set.vol31-63.par2"), Some(32));
    assert_eq!(
        parse_par2_volume_slice_count("set.VOL0000-0001.PAR2"),
        Some(1)
    );
    assert_eq!(parse_par2_volume_slice_count("set.vol31-31.par2"), None);
    assert_eq!(parse_par2_volume_slice_count("set.vol63-31.par2"), None);
    assert_eq!(parse_par2_volume_slice_count("set.par2"), None);
    assert_eq!(parse_par2_volume_slice_count("obfuscated_01.par2"), None);

    let make_vol = |idx: usize, name: &str, bytes: u64| JobFileRecord {
        nzo_id: "j1".into(),
        file_index: idx,
        subject: name.into(),
        filename: name.into(),
        poster: String::new(),
        post_date: 0,
        groups: vec![],
        declared_bytes: bytes,
        actual_total_size: None,
        declared_crc32: None,
        is_par2: true,
        is_par2_recovery: true,
        completed: false,
        deleted: false,
    };

    // Power-of-2 set (+ syntax): 100 slices -> exact 64 + 32 + 4 = 100 in 3 files.
    let mut vols = vec![
        make_vol(0, "a.vol00+01.par2", 1_000),
        make_vol(1, "a.vol01+02.par2", 2_000),
        make_vol(2, "a.vol03+04.par2", 4_000),
        make_vol(3, "a.vol07+08.par2", 8_000),
        make_vol(4, "a.vol15+16.par2", 16_000),
        make_vol(5, "a.vol31+32.par2", 32_000),
        make_vol(6, "a.vol63+64.par2", 64_000),
        make_vol(7, "a.vol127+128.par2", 128_000),
    ];
    let picked = select_recovery_volume_batch(&mut vols, 100);
    let picked_names: Vec<&str> = picked.iter().map(|v| v.filename.as_str()).collect();
    assert_eq!(
        picked_names,
        vec!["a.vol03+04.par2", "a.vol31+32.par2", "a.vol63+64.par2"]
    );

    // Equivalent half-open range set (- syntax): 100 slices -> exact 64 + 32 + 4 = 100 in 3 files.
    let mut range_vols = vec![
        make_vol(0, "a.vol00-01.par2", 1_000),
        make_vol(1, "a.vol01-03.par2", 2_000),
        make_vol(2, "a.vol03-07.par2", 4_000),
        make_vol(3, "a.vol07-15.par2", 8_000),
        make_vol(4, "a.vol15-31.par2", 16_000),
        make_vol(5, "a.vol31-63.par2", 32_000),
        make_vol(6, "a.vol63-127.par2", 64_000),
        make_vol(7, "a.vol127-255.par2", 128_000),
    ];
    let picked_range = select_recovery_volume_batch(&mut range_vols, 100);
    let picked_range_names: Vec<&str> = picked_range.iter().map(|v| v.filename.as_str()).collect();
    assert_eq!(
        picked_range_names,
        vec!["a.vol03-07.par2", "a.vol31-63.par2", "a.vol63-127.par2"]
    );
    assert_eq!(vols.len(), 5);

    // Unknown filenames fall back to 1 smallest volume at a time.
    let mut unknown = vec![
        make_vol(0, "obf_big.par2", 50_000),
        make_vol(1, "obf_small.par2", 10_000),
    ];
    let picked_u = select_recovery_volume_batch(&mut unknown, 5);
    assert_eq!(picked_u.len(), 1);
    assert_eq!(picked_u[0].filename, "obf_small.par2");
    assert_eq!(unknown.len(), 1);
}

#[tokio::test]
async fn test_recovery_job_completes_before_large_concurrent_download() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // Job A: 64 KiB file split across 8 x 8 KiB segments (segment 3 returns 430 -> needs PAR2 recovery).
    let data_a: Vec<u8> = (0..65_536).map(|i| ((i * 31 + 17) & 0xFF) as u8).collect();
    let path_a = src_dir.join("payload_a.bin");
    std::fs::write(&path_a, &data_a).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&path_a),
        &src_dir,
        "payload_a",
        8192,
        &[(0, 1), (1, 2)],
    )
    .unwrap();

    let (nzb_a_xml, mut bodies, _) =
        build_par2_and_data_nzb("joba", &par2_paths, "payload_a.bin", &data_a, 8192, &[3]);

    // Job B: 80 segments (no PAR2) so downloading B takes noticeably longer than A's repair.
    let seg_size_b = 4096usize;
    let total_segs_b = 80usize;
    let data_b: Vec<u8> = (0..seg_size_b * total_segs_b)
        .map(|i| ((i * 19 + 5) & 0xFF) as u8)
        .collect();
    let (nzb_b_xml, bodies_b) = NzbFixtureBuilder::new("jobb")
        .file("payload_b.bin", &data_b, seg_size_b)
        .build()
        .into_xml_and_bodies();
    bodies.extend(bodies_b);

    let srv = MockNntpTestServer::builder(bodies)
        .delay(Duration::from_millis(20))
        .spawn()
        .await;

    let eng = TestEngine::at(tmp.path().join("data"))
        .server(&srv, 2)
        .direct_write(true)
        .configure(|c| {
            c.par2_streaming_verify = true;
            c.articles_per_request = 1;
        })
        .build();
    let nzo_a = eng
        .add_nzb("repair_a.nzb", &nzb_a_xml, AddJobOptions::default())
        .await;
    let nzo_b = eng
        .add_nzb("big_b.nzb", &nzb_b_xml, AddJobOptions::default())
        .await;

    let loops = eng.spawn_background_loops();
    let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(20));
    let mut done_a: Option<Instant> = None;
    let mut done_b: Option<Instant> = None;
    while (done_a.is_none() || done_b.is_none()) && !deadline.expired() {
        let hist = eng.store.list_history(false, false, None, None).unwrap();
        for h in &hist {
            if h.nzo_id == nzo_a && done_a.is_none() {
                done_a = Some(Instant::now());
            }
            if h.nzo_id == nzo_b && done_b.is_none() {
                done_b = Some(Instant::now());
            }
        }
        if done_a.is_none() || done_b.is_none() {
            deadline.retry().await;
        }
    }

    eng.request_shutdown();
    eng.wait_for_active_flush(Duration::from_secs(5)).await;
    loops.abort_all();
    srv.abort();

    let ta = done_a.expect("repair job A must complete");
    let tb = done_b.expect("large job B must complete");
    assert!(
        ta < tb,
        "repair job A must preempt B for recovery volumes and complete BEFORE B finishes"
    );

    let ha = eng.assert_history_completed(&nzo_a);
    let hb = eng.assert_history_completed(&nzo_b);
    assert_eq!(std::fs::read(&ha.storage).unwrap(), data_a);
    assert_eq!(std::fs::read(&hb.storage).unwrap(), data_b);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_tokio_runtime_stays_responsive_during_par2_repair() {
    let tmp = tempfile::tempdir().unwrap();
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let slice_size = 65_536usize;
    let data: Vec<u8> = (0..slice_size * 32)
        .map(|i| ((i * 53 + 7) & 0xFF) as u8)
        .collect();
    let fpath = work.join("resp.bin");
    std::fs::write(&fpath, &data).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&fpath),
        &work,
        "resp",
        slice_size as u64,
        &[(0, 8)],
    )
    .unwrap();

    // Corrupt 4 slices so repair must run full GF(2^16) reconstruction.
    let mut damaged = data.clone();
    for s in [1usize, 5, 11, 20] {
        damaged[s * slice_size] ^= 0xFF;
    }
    std::fs::write(&fpath, &damaged).unwrap();

    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.into_values().next().unwrap();
    let vrep = verify_par2_set_cancellable(&set, &work, None, false, None).unwrap();
    assert!(vrep.needs_repair && vrep.repairable);

    let done = Arc::new(AtomicBool::new(false));
    let done_probe = Arc::clone(&done);
    let probe = tokio::spawn(async move {
        let mut max_gap = Duration::ZERO;
        let mut ticker = nzbrush_test_support::sampler(Duration::from_millis(5));
        ticker.tick().await;
        while !done_probe.load(Ordering::Acquire) {
            let t0 = Instant::now();
            ticker.tick().await;
            let elapsed = t0.elapsed();
            if elapsed > max_gap {
                max_gap = elapsed;
            }
        }
        max_gap
    });

    let work_rep = work.clone();
    let rrep = tokio::task::spawn_blocking(move || {
        repair_par2_set_cancellable(&set, &work_rep, &vrep, true, 0, 64, None)
    })
    .await
    .unwrap()
    .unwrap();
    done.store(true, Ordering::Release);
    let max_gap = probe.await.unwrap();

    assert_eq!(rrep.repaired_slices, 4);
    assert_eq!(std::fs::read(&fpath).unwrap(), data);
    assert!(
        max_gap < Duration::from_millis(200),
        "Tokio async runtime stalled for {:?} during spawn_blocking PAR2 repair",
        max_gap
    );
}
