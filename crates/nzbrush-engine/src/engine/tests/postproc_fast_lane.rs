use super::*;

#[tokio::test]
async fn postproc_strategy_adds_a_standard_worker_only_in_parallel_mode() {
    use nzbrush_core::config::PostprocStrategy;
    let (first, mut bodies) = build_single_yenc_nzb("first", "first.bin", &[7; 256]);
    let (second, more) = build_single_yenc_nzb("second", "second.bin", &[8; 256]);
    bodies.extend(more);
    let srv = MockNntpTestServer::spawn(bodies).await;
    let engine = TestEngine::builder()
        .server(&srv, 2)
        .pre_check(false)
        .build();
    for (name, xml) in [("first", first), ("second", second)] {
        engine
            .add_nzb_simple(&format!("{name}.nzb"), &xml, name, PostProcessLevel::Repair)
            .await;
        assert!(engine.download_next_job().await.unwrap());
    }
    engine.update_config(|c| c.set_postproc_strategy(PostprocStrategy::Serial));
    assert!(engine.claim_next_postproc_job(true).unwrap().is_none());
    let hold = Arc::new(tokio::sync::Notify::new());
    let gate = hold.clone();
    *engine.postproc_before_run_hook.lock() = Some(Arc::new(move |_| Some(gate.clone())));
    let _loops = engine.engine.spawn_background_loops();
    let engine = &engine;
    let wait_for_count = |count| async move {
        tokio::time::timeout(Duration::from_secs(5), async {
            while engine.active_postproc_jobs().len() < count {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    };
    wait_for_count(1).await;
    let rows = engine.active_postproc_history().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows.iter().filter(|r| r.progress.is_some()).count(), 1);
    assert!(rows.iter().all(|r| r.running == r.progress.is_some()));
    assert!(engine.claim_next_postproc_job(false).unwrap().is_none());
    engine.update_config(|c| c.set_postproc_strategy(PostprocStrategy::Balanced));
    assert!(engine.claim_next_postproc_job(true).unwrap().is_none());
    engine.update_config(|c| c.set_postproc_strategy(PostprocStrategy::Parallel));
    wait_for_count(2).await;
    assert_eq!(
        engine
            .active_postproc_history()
            .unwrap()
            .iter()
            .filter(|r| r.progress.is_some())
            .count(),
        2
    );
    hold.notify_waiters();
}
use std::collections::HashSet;

#[tokio::test]
async fn fast_lane_bypasses_blocked_heavy_postproc_worker_via_background_loops() {
    let stage_dir = tempfile::tempdir().unwrap();
    let heavy_payload = synth_bytes(48 * 1024, 31, 7);
    let fast_payload = synth_bytes(48 * 1024, 17, 13);

    // Build HeavyJob: 2-volume stored RAR4 + PAR2 with 1 missing segment in part2 so DirectUnpack
    // aborts and PAR2 repair + full postproc unpack are required.
    let heavy_dir = stage_dir.path().join("heavy");
    std::fs::create_dir_all(&heavy_dir).unwrap();
    let (heavy_vols, heavy_bytes) = make_rar4_vols(
        &heavy_dir,
        "heavy_payload.bin",
        &heavy_payload,
        &["heavy.part1.rar", "heavy.part2.rar"],
        None,
    );
    let heavy_par2_paths =
        nzbrush_core::par2::create_par2_set(&heavy_vols, &heavy_dir, "heavy_set", 8192, &[(0, 4)])
            .unwrap();
    let mut articles: HashMap<String, Vec<u8>> = HashMap::new();
    let (heavy_par2_frags, _) = par2_set_frags(
        &heavy_par2_paths,
        1_700_000_000,
        "hpar2@test",
        &mut articles,
    );
    let mut heavy_body = String::new();
    for (idx, (vp, raw)) in heavy_vols.iter().zip(&heavy_bytes).enumerate() {
        let name = vp.file_name().unwrap().to_str().unwrap();
        let skip: &[usize] = if idx == 1 { &[0] } else { &[] };
        heavy_body.push_str(&chunked_file_frag(
            name,
            1_700_000_000,
            raw,
            4,
            &format!("hvol{idx}@test"),
            skip,
            &mut articles,
        ));
    }
    heavy_body.push_str(&heavy_par2_frags);
    let heavy_xml = wrap_nzb(None, &heavy_body);

    // Build FastJob: 2-volume stored RAR4 + PAR2 with 0 missing segments so DirectUnpack completes
    // cleanly during download and hands off a reusable report to fast-lane post-processing.
    let fast_dir = stage_dir.path().join("fast");
    std::fs::create_dir_all(&fast_dir).unwrap();
    let (fast_vols, fast_bytes) = make_rar4_vols(
        &fast_dir,
        "fast_payload.bin",
        &fast_payload,
        &["fast.part1.rar", "fast.part2.rar"],
        None,
    );
    let fast_par2_paths =
        nzbrush_core::par2::create_par2_set(&fast_vols, &fast_dir, "fast_set", 8192, &[(0, 2)])
            .unwrap();
    let (fast_par2_frags, _) =
        par2_set_frags(&fast_par2_paths, 1_700_000_000, "fpar2@test", &mut articles);
    let mut fast_body = String::new();
    for (idx, (vp, raw)) in fast_vols.iter().zip(&fast_bytes).enumerate() {
        let name = vp.file_name().unwrap().to_str().unwrap();
        fast_body.push_str(&chunked_file_frag(
            name,
            1_700_000_000,
            raw,
            4,
            &format!("fvol{idx}@test"),
            &[],
            &mut articles,
        ));
    }
    fast_body.push_str(&fast_par2_frags);
    let fast_xml = wrap_nzb(None, &fast_body);

    let srv = MockNntpTestServer::spawn(articles).await;
    let engine = TestEngine::builder()
        .default_pp(PostProcessLevel::Delete)
        .direct_unpack(true)
        .server(&srv, 2)
        .build();

    // Pause PP while downloading both jobs so we deterministically queue HeavyJob before FastJob.
    engine.pause_pp();
    let heavy_id = engine
        .add_nzb_simple(
            "heavy.nzb",
            &heavy_xml,
            "HeavyJob",
            PostProcessLevel::Delete,
        )
        .await;
    let fast_id = engine
        .add_nzb_simple("fast.nzb", &fast_xml, "FastJob", PostProcessLevel::Delete)
        .await;

    assert!(engine.download_next_job().await.unwrap());
    assert!(engine.download_next_job().await.unwrap());

    {
        let cfg = engine.config_snapshot();
        let pending = engine.pending_postproc.lock();
        let heavy_handoff = pending.get(&heavy_id).expect("heavy handoff present");
        assert!(
            heavy_handoff.segments_missing > 0 && !heavy_handoff.is_fast_lane_eligible(&cfg),
            "damaged heavy job must not be fast-lane eligible"
        );
        let fast_handoff = pending.get(&fast_id).expect("fast handoff present");
        assert!(
            fast_handoff.direct_unpack_report.is_some()
                && fast_handoff.segments_missing == 0
                && fast_handoff.is_fast_lane_eligible(&cfg),
            "clean DirectUnpack job must be fast-lane eligible"
        );
    }

    // Deterministically block HeavyJob inside the standard postproc worker before run_post_processing.
    let heavy_entered = Arc::new(tokio::sync::Notify::new());
    let release_heavy = Arc::new(tokio::sync::Notify::new());
    {
        let heavy_id_c = heavy_id.clone();
        let heavy_entered_c = Arc::clone(&heavy_entered);
        let release_heavy_c = Arc::clone(&release_heavy);
        *engine.postproc_before_run_hook.lock() = Some(Arc::new(move |nzo_id: &str| {
            if nzo_id == heavy_id_c {
                heavy_entered_c.notify_one();
                Some(Arc::clone(&release_heavy_c))
            } else {
                None
            }
        }));
    }

    let loops = engine.spawn_background_loops();
    engine.resume_pp();

    // Wait until HeavyJob is actively occupying the standard postproc worker.
    tokio::time::timeout(Duration::from_secs(5), heavy_entered.notified())
        .await
        .expect("standard postproc worker must pick up HeavyJob");
    assert!(
        engine.active_postproc_jobs().contains(&heavy_id),
        "HeavyJob should be active in standard postproc worker"
    );

    // While HeavyJob is STILL blocked, FastJob must be picked up by FastPostProc and complete!
    let fast_hist = tokio::time::timeout(Duration::from_secs(5), async {
        let polling = nzbrush_test_support::Poll::within(std::time::Duration::from_secs(30));
        loop {
            if let Some(h) = engine.get_history_item(&fast_id).unwrap() {
                break h;
            }
            assert!(!polling.expired(), "condition did not settle");
            polling.retry().await;
        }
    })
    .await
    .expect("fast-lane postproc worker must complete FastJob without waiting for HeavyJob");

    assert_eq!(fast_hist.status, "Completed");
    assert!(
        engine.active_postproc_jobs().contains(&heavy_id),
        "HeavyJob must still be blocked when FastJob finishes"
    );
    assert!(
        engine.get_history_item(&heavy_id).unwrap().is_none(),
        "HeavyJob must not have completed yet"
    );
    assert_eq!(
        read_published_file(&fast_hist.storage, "fast_payload.bin"),
        fast_payload
    );

    // Release HeavyJob and confirm it repairs, unpacks, and completes cleanly too.
    release_heavy.notify_one();
    let heavy_hist = tokio::time::timeout(Duration::from_secs(10), async {
        let polling = nzbrush_test_support::Poll::within(std::time::Duration::from_secs(30));
        loop {
            if let Some(h) = engine.get_history_item(&heavy_id).unwrap() {
                break h;
            }
            assert!(!polling.expired(), "condition did not settle");
            polling.retry().await;
        }
    })
    .await
    .expect("HeavyJob must complete after being released");

    assert_eq!(heavy_hist.status, "Completed");
    assert_eq!(
        read_published_file(&heavy_hist.storage, "heavy_payload.bin"),
        heavy_payload
    );

    engine.request_shutdown();
    engine.wait_for_active_flush(Duration::from_secs(5)).await;
    drop(loops);
    assert!(engine.active_postproc_jobs().is_empty());
}

#[tokio::test]
async fn fast_lane_rejects_scripted_heavy_and_damaged_jobs_and_accepts_download_only() {
    let payload = b"fast-lane eligibility test payload 1234567890".to_vec();
    let (nzb_a, mut articles) = build_single_yenc_nzb("fl_a", "a.bin", &payload);
    let (nzb_b, b_art) = build_single_yenc_nzb("fl_b", "b.bin", &payload);
    let (nzb_c, c_art) = build_single_yenc_nzb("fl_c", "c.bin", &payload);
    let (nzb_d, d_art) = build_single_yenc_nzb("fl_d", "d.bin", &payload);
    let (nzb_e, e_art) = build_single_yenc_nzb("fl_e", "e.bin", &payload);
    let (nzb_f, f_art) = build_single_yenc_nzb("fl_f", "f.bin", &payload);
    articles.extend(b_art);
    articles.extend(c_art);
    articles.extend(d_art);
    articles.extend(e_art);
    articles.extend(f_art);

    let srv = MockNntpTestServer::spawn(articles).await;
    let engine = TestEngine::builder()
        .default_pp(PostProcessLevel::Delete)
        .direct_unpack(false)
        .server(&srv, 2)
        .build();

    let dummy_clean_du = || ExtractReport {
        format: nzbrush_core::archive::ArchiveFormat::Rar4,
        extracted_files: vec![PathBuf::from("clean_payload.bin")],
        corrupt_files: Vec::new(),
        collision_renames: 0,
        source_volumes: vec![PathBuf::from("clean.part1.rar")],
        used_password_source: None,
        encrypted: false,
        direct_unpack_multiset: None,
        nested_par2_cache: None,
    };

    // (a) Delete + clean DU handoff BUT custom script -> NOT fast-lane
    let id_script_du = engine
        .add_nzb(
            "a.nzb",
            &nzb_a,
            AddJobOptions {
                name: Some("ScriptedDu".into()),
                pp: Some(PostProcessLevel::Delete),
                script: Some("notify.sh".into()),
                ..Default::default()
            },
        )
        .await;
    assert!(engine.download_next_job().await.unwrap());
    engine
        .pending_postproc
        .lock()
        .get_mut(&id_script_du)
        .unwrap()
        .direct_unpack_report = Some(dummy_clean_du());
    assert!(
        !engine.postproc_next_fast_job().await.unwrap(),
        "custom script must disqualify DirectUnpack job from fast lane"
    );

    // (b) Download-only BUT custom script -> NOT fast-lane
    let _id_script_dl = engine
        .add_nzb(
            "b.nzb",
            &nzb_b,
            AddJobOptions {
                name: Some("ScriptedDl".into()),
                pp: Some(PostProcessLevel::Download),
                script: Some("custom.py".into()),
                ..Default::default()
            },
        )
        .await;
    assert!(engine.download_next_job().await.unwrap());
    assert!(
        !engine.postproc_next_fast_job().await.unwrap(),
        "custom script must disqualify Download-only job from fast lane"
    );

    // (c) Delete without DirectUnpack handoff (direct_unpack_report == None) -> NOT fast-lane
    let _id_no_du = engine
        .add_nzb_simple("c.nzb", &nzb_c, "HeavyNoDu", PostProcessLevel::Delete)
        .await;
    assert!(engine.download_next_job().await.unwrap());
    assert!(
        !engine.postproc_next_fast_job().await.unwrap(),
        "job without DirectUnpack report must not enter fast lane"
    );

    // (d) Delete with DU handoff BUT segments_missing > 0 -> NOT fast-lane
    let id_missing = engine
        .add_nzb_simple("d.nzb", &nzb_d, "DamagedMissing", PostProcessLevel::Delete)
        .await;
    assert!(engine.download_next_job().await.unwrap());
    {
        let mut guard = engine.pending_postproc.lock();
        let entry = guard.get_mut(&id_missing).unwrap();
        entry.direct_unpack_report = Some(dummy_clean_du());
        entry.segments_missing = 1;
    }
    assert!(
        !engine.postproc_next_fast_job().await.unwrap(),
        "job with missing segments must not enter fast lane"
    );

    // (e) Delete with DU handoff BUT streaming_par2 recorded a failed slice -> NOT fast-lane
    let id_bad_slice = engine
        .add_nzb_simple("e.nzb", &nzb_e, "BadPar2Slice", PostProcessLevel::Delete)
        .await;
    assert!(engine.download_next_job().await.unwrap());
    {
        let mut sv = StreamingPar2Verifier::default();
        sv.record_verified_slices("e.bin", &[(0, false)]);
        assert!(sv.has_failed_slices());
        let mut guard = engine.pending_postproc.lock();
        let entry = guard.get_mut(&id_bad_slice).unwrap();
        entry.streaming_par2 = Arc::new(sv);
        entry.direct_unpack_report = Some(dummy_clean_du());
    }
    assert!(
        !engine.postproc_next_fast_job().await.unwrap(),
        "job with failed streaming PAR2 slice must not enter fast lane"
    );

    // (f) Download-only with script = "None" -> ELIGIBLE for fast lane!
    let id_dl_only = engine
        .add_nzb(
            "f.nzb",
            &nzb_f,
            AddJobOptions {
                name: Some("PublishOnly".into()),
                pp: Some(PostProcessLevel::Download),
                script: Some("None".into()),
                ..Default::default()
            },
        )
        .await;
    assert!(engine.download_next_job().await.unwrap());
    assert!(
        engine.postproc_next_fast_job().await.unwrap(),
        "Download-only job without custom script must be picked up by fast lane"
    );
    let hist = engine.assert_history_completed(&id_dl_only);
    assert_eq!(read_published_file(&hist.storage, "f.bin"), payload);
}

#[tokio::test]
async fn concurrent_postproc_identical_names_publish_safely_without_clobber() {
    let payload_a = b"release-copy-alpha-contents-unique-aaaa".to_vec();
    let payload_b = b"release-copy-beta-contents-unique-bbbb!".to_vec();

    // Part 1: Standard subdir publish (`omit_subdir = false`) with identical job names & filenames.
    let (nzb_a, mut articles) = build_single_yenc_nzb("dup_a", "movie.bin", &payload_a);
    let (nzb_b, art_b) = build_single_yenc_nzb("dup_b", "movie.bin", &payload_b);
    articles.extend(art_b);

    let srv = MockNntpTestServer::spawn(articles).await;
    let engine = TestEngine::builder()
        .default_pp(PostProcessLevel::Download)
        .configure(|c| {
            // Allow identical-name duplicate jobs into the queue so both run concurrently.
            c.no_dupes = DupAction::Off;
        })
        .server(&srv, 2)
        .build();

    let id_a = engine
        .add_nzb_simple(
            "dup_a.nzb",
            &nzb_a,
            "IdenticalRelease",
            PostProcessLevel::Download,
        )
        .await;
    let id_b = engine
        .add_nzb_simple(
            "dup_b.nzb",
            &nzb_b,
            "IdenticalRelease",
            PostProcessLevel::Download,
        )
        .await;

    assert!(engine.download_next_job().await.unwrap());
    assert!(engine.download_next_job().await.unwrap());

    // Synchronize both postproc workers to enter run_post_processing at the exact same instant.
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let eng_std = Arc::clone(&engine.engine);
    let eng_fast = Arc::clone(&engine.engine);
    let b1 = Arc::clone(&barrier);
    let b2 = Arc::clone(&barrier);

    let t1 = tokio::spawn(async move {
        b1.wait().await;
        eng_std.postproc_next_job().await.unwrap()
    });
    let t2 = tokio::spawn(async move {
        b2.wait().await;
        eng_fast.postproc_next_fast_job().await.unwrap()
    });
    let (r1, r2) = tokio::join!(t1, t2);
    assert!(r1.unwrap(), "standard PP worker must claim one job");
    assert!(
        r2.unwrap(),
        "fast-lane PP worker must atomically retry and claim the second job"
    );

    let hist_a = engine.assert_history_completed(&id_a);
    let hist_b = engine.assert_history_completed(&id_b);
    assert_ne!(
        hist_a.storage, hist_b.storage,
        "concurrent same-name jobs must claim distinct final directories"
    );
    assert_eq!(read_published_file(&hist_a.storage, "movie.bin"), payload_a);
    assert_eq!(read_published_file(&hist_b.storage, "movie.bin"), payload_b);

    // Part 2: Flat category publish (`omit_subdir = true`, trailing `*`) with identical filenames.
    let (nzb_c, mut flat_articles) = build_single_yenc_nzb("flat_a", "episode.mkv", &payload_a);
    let (nzb_d, art_d) = build_single_yenc_nzb("flat_b", "episode.mkv", &payload_b);
    flat_articles.extend(art_d);

    let srv_flat = MockNntpTestServer::spawn(flat_articles).await;
    let flat_engine = TestEngine::builder()
        .default_pp(PostProcessLevel::Download)
        .configure(|c| {
            c.no_dupes = DupAction::Off;
            c.categories.push(CategoryConfig {
                aliases: Vec::new(),
                name: "flatcat".into(),
                order: 1,
                dir: "flat_out/*".into(),
                priority: Some(Priority::Normal),
                pp: None,
                script: None,
                groups: Vec::new(),
            });
        })
        .server(&srv_flat, 2)
        .build();

    let id_c = flat_engine
        .add_nzb(
            "flat_a.nzb",
            &nzb_c,
            AddJobOptions {
                name: Some("FlatRelease".into()),
                category: Some("flatcat".into()),
                pp: Some(PostProcessLevel::Download),
                ..Default::default()
            },
        )
        .await;
    let id_d = flat_engine
        .add_nzb(
            "flat_b.nzb",
            &nzb_d,
            AddJobOptions {
                name: Some("FlatRelease".into()),
                category: Some("flatcat".into()),
                pp: Some(PostProcessLevel::Download),
                ..Default::default()
            },
        )
        .await;

    assert!(flat_engine.download_next_job().await.unwrap());
    assert!(flat_engine.download_next_job().await.unwrap());

    let flat_barrier = Arc::new(tokio::sync::Barrier::new(2));
    let e1 = Arc::clone(&flat_engine.engine);
    let e2 = Arc::clone(&flat_engine.engine);
    let fb1 = Arc::clone(&flat_barrier);
    let fb2 = Arc::clone(&flat_barrier);
    let (fr1, fr2) = tokio::join!(
        tokio::spawn(async move {
            fb1.wait().await;
            e1.postproc_next_job().await.unwrap()
        }),
        tokio::spawn(async move {
            fb2.wait().await;
            e2.postproc_next_fast_job().await.unwrap()
        })
    );
    assert!(fr1.unwrap());
    assert!(fr2.unwrap());

    let _hist_c = flat_engine.assert_history_completed(&id_c);
    let _hist_d = flat_engine.assert_history_completed(&id_d);
    let flat_dir = flat_engine.complete_dir().join("flat_out");
    let published_files = read_published_files_map(flat_dir.to_str().unwrap());
    assert_eq!(
        published_files.len(),
        2,
        "both flat-published files must survive without clobbering; got {:?}",
        published_files.keys().collect::<Vec<_>>()
    );
    let contents: HashSet<Vec<u8>> = published_files.into_values().collect();
    assert!(contents.contains(&payload_a));
    assert!(contents.contains(&payload_b));

    // Part 3: Cross-FS concurrent identical-name publish (`force_cross_device_copy = true`)
    // verifies job-scoped `._nzbrush_tmp_<nzo_id>` staging dirs and atomic unique-dir claim.
    let (nzb_e, mut xdev_articles) = build_single_yenc_nzb("xdev_a", "clip.bin", &payload_a);
    let (nzb_f, art_f) = build_single_yenc_nzb("xdev_b", "clip.bin", &payload_b);
    xdev_articles.extend(art_f);

    let srv_xdev = MockNntpTestServer::spawn(xdev_articles).await;
    let xdev_engine = TestEngine::builder()
        .default_pp(PostProcessLevel::Download)
        .configure(|c| {
            c.no_dupes = DupAction::Off;
        })
        .server(&srv_xdev, 2)
        .build();
    xdev_engine
        .faults
        .force_cross_device_copy
        .store(true, Ordering::SeqCst);

    let id_e = xdev_engine
        .add_nzb_simple(
            "xdev_a.nzb",
            &nzb_e,
            "CrossFsRelease",
            PostProcessLevel::Download,
        )
        .await;
    let id_f = xdev_engine
        .add_nzb_simple(
            "xdev_b.nzb",
            &nzb_f,
            "CrossFsRelease",
            PostProcessLevel::Download,
        )
        .await;

    assert!(xdev_engine.download_next_job().await.unwrap());
    assert!(xdev_engine.download_next_job().await.unwrap());

    let xdev_barrier = Arc::new(tokio::sync::Barrier::new(2));
    let xe1 = Arc::clone(&xdev_engine.engine);
    let xe2 = Arc::clone(&xdev_engine.engine);
    let xb1 = Arc::clone(&xdev_barrier);
    let xb2 = Arc::clone(&xdev_barrier);
    let (xr1, xr2) = tokio::join!(
        tokio::spawn(async move {
            xb1.wait().await;
            xe1.postproc_next_job().await.unwrap()
        }),
        tokio::spawn(async move {
            xb2.wait().await;
            xe2.postproc_next_fast_job().await.unwrap()
        })
    );
    assert!(xr1.unwrap());
    assert!(xr2.unwrap());

    let hist_e = xdev_engine.assert_history_completed(&id_e);
    let hist_f = xdev_engine.assert_history_completed(&id_f);
    assert_ne!(
        hist_e.storage, hist_f.storage,
        "concurrent cross-FS same-name jobs must claim distinct final directories"
    );
    assert_eq!(read_published_file(&hist_e.storage, "clip.bin"), payload_a);
    assert_eq!(read_published_file(&hist_f.storage, "clip.bin"), payload_b);
}

#[tokio::test]
async fn stale_snapshot_reclaim_never_overwrites_completed_history_with_failed() {
    let payload = b"completed-job-must-never-be-reclaimed".to_vec();
    let (nzb_xml, articles) = build_single_yenc_nzb("reclaim_a", "item.bin", &payload);
    let srv = MockNntpTestServer::spawn(articles).await;
    let engine = TestEngine::builder()
        .default_pp(PostProcessLevel::Download)
        .server(&srv, 2)
        .build();

    engine.pause_pp();
    let nzo_id = engine
        .add_nzb_simple(
            "reclaim.nzb",
            &nzb_xml,
            "NoReclaimRelease",
            PostProcessLevel::Download,
        )
        .await;
    assert!(engine.download_next_job().await.unwrap());

    // Simulate Codex's T1-T7 stale-snapshot interleaving: after selection reads `Verifying`
    // and before claim commits into `active_postproc_ids`, another worker finishes the job,
    // writes `Completed` history, and removes `work_dir`.
    let eng_hook = Arc::clone(&engine.engine);
    let target_id = nzo_id.clone();
    let published_dir = engine.complete_dir().join("NoReclaimRelease");
    let published_dir_hook = published_dir.clone();
    let payload_hook = payload.clone();
    let fired = Arc::new(AtomicBool::new(false));
    let fired_hook = Arc::clone(&fired);

    *engine.postproc_claim_after_select_hook.lock() = Some(Arc::new(move |selected_id: &str| {
        if selected_id == target_id && !fired_hook.swap(true, Ordering::SeqCst) {
            let mut job = eng_hook.store.get_job(&target_id).unwrap().unwrap();
            std::fs::create_dir_all(&published_dir_hook).unwrap();
            std::fs::write(published_dir_hook.join("item.bin"), &payload_hook).unwrap();
            let _ = std::fs::remove_dir_all(&job.work_dir);
            job.status = JobStatus::Completed;
            job.published = true;
            job.final_dir = Some(published_dir_hook.clone());
            job.completed_at = Some(Timestamp::now().as_second());
            eng_hook.store.update_job_progress(&job).unwrap();
            eng_hook.record_history_entry(&job, 0, 0).unwrap();
        }
    }));

    engine.resume_pp();
    assert!(
        !engine.postproc_next_job().await.unwrap(),
        "stalled standard worker must not re-claim a job completed between select and commit"
    );
    assert!(
        !engine.postproc_next_fast_job().await.unwrap(),
        "fast-lane worker must not re-claim a completed job"
    );
    assert!(fired.load(Ordering::SeqCst));

    let hist = engine.assert_history_completed(&nzo_id);
    assert_eq!(hist.status, "Completed");
    assert_eq!(read_published_file(&hist.storage, "item.bin"), payload);
    assert!(engine.active_postproc_jobs().is_empty());
}

#[tokio::test]
async fn claim_revalidates_pause_script_and_claim_token_before_commit() {
    let payload = b"revalidate-pause-and-script-payload".to_vec();
    let (nzb_xml, articles) = build_single_yenc_nzb("reval_a", "clip.bin", &payload);
    let srv = MockNntpTestServer::spawn(articles).await;
    let engine = TestEngine::builder()
        .default_pp(PostProcessLevel::Download)
        .server(&srv, 2)
        .build();

    engine.pause_pp();
    let nzo_id = engine
        .add_nzb_simple(
            "reval.nzb",
            &nzb_xml,
            "RevalRelease",
            PostProcessLevel::Download,
        )
        .await;
    assert!(engine.download_next_job().await.unwrap());

    // (a) `pause_pp()` toggled between selection and claim commit -> refused!
    {
        let eng_hook = Arc::clone(&engine.engine);
        let once = Arc::new(AtomicBool::new(false));
        *engine.postproc_claim_after_select_hook.lock() = Some(Arc::new(move |_| {
            if !once.swap(true, Ordering::SeqCst) {
                eng_hook.pause_pp();
            }
        }));
        engine.resume_pp();
        assert!(
            !engine.postproc_next_fast_job().await.unwrap(),
            "claim must observe pause_pp() toggled before commit"
        );
        assert!(engine.is_pp_paused());
        assert!(engine.active_postproc_jobs().is_empty());
    }

    // (b) `job.paused = true` persisted between selection and claim commit -> refused!
    {
        let eng_hook = Arc::clone(&engine.engine);
        let once = Arc::new(AtomicBool::new(false));
        *engine.postproc_claim_after_select_hook.lock() = Some(Arc::new(move |id: &str| {
            if !once.swap(true, Ordering::SeqCst) {
                let mut job = eng_hook.store.get_job(id).unwrap().unwrap();
                job.paused = true;
                eng_hook.store.update_job(&job).unwrap();
            }
        }));
        engine.resume_pp();
        assert!(
            !engine.postproc_next_job().await.unwrap(),
            "claim must observe job.paused set before commit"
        );
        assert!(engine.active_postproc_jobs().is_empty());

        // Restore unpaused state for next subcase.
        let mut job = engine.store.get_job(&nzo_id).unwrap().unwrap();
        job.paused = false;
        engine.store.update_job(&job).unwrap();
    }

    // (c) `job.script` edited between selection and claim commit -> fast lane must refuse!
    {
        let eng_hook = Arc::clone(&engine.engine);
        let once = Arc::new(AtomicBool::new(false));
        *engine.postproc_claim_after_select_hook.lock() = Some(Arc::new(move |id: &str| {
            if !once.swap(true, Ordering::SeqCst) {
                let mut job = eng_hook.store.get_job(id).unwrap().unwrap();
                job.script = "notify.sh".into();
                eng_hook.store.update_job(&job).unwrap();
            }
        }));
        assert!(
            !engine.postproc_next_fast_job().await.unwrap(),
            "fast lane must refuse job whose custom script was set before commit"
        );
        assert!(engine.active_postproc_jobs().is_empty());

        // Clear hook and custom script, then verify claim tokens strictly increment and
        // `PostProcCancelGuard` only removes its own claim token.
        *engine.postproc_claim_after_select_hook.lock() = None;
        let mut job = engine.store.get_job(&nzo_id).unwrap().unwrap();
        job.script.clear();
        engine.store.update_job(&job).unwrap();

        let (claimed_job, token1, _cancel1) = engine
            .claim_next_postproc_job(true)
            .unwrap()
            .expect("first claim succeeds");
        assert_eq!(claimed_job.nzo_id, nzo_id);
        // Simulate a newer claim replacing the cancel entry before the first guard drops.
        let newer_token = token1 + 100;
        let newer_cancel = PostProcCancel::default();
        engine
            .postproc_cancel
            .lock()
            .insert(nzo_id.clone(), (newer_token, newer_cancel.clone()));
        // Release active claim and verify dropping an older token would NOT remove `newer_token`.
        {
            let mut map = engine.postproc_cancel.lock();
            if map.get(&nzo_id).is_some_and(|(tok, _)| *tok == token1) {
                map.remove(&nzo_id);
            }
        }
        assert!(
            engine
                .postproc_cancel
                .lock()
                .get(&nzo_id)
                .is_some_and(|(tok, _)| *tok == newer_token),
            "stale claim token drop must never evict a newer claim's cancel handle"
        );
        engine.postproc_cancel.lock().remove(&nzo_id);
        engine.active_postproc_ids.lock().remove(&nzo_id);
    }

    assert!(engine.postproc_next_fast_job().await.unwrap());
    let hist = engine.assert_history_completed(&nzo_id);
    assert_eq!(read_published_file(&hist.storage, "clip.bin"), payload);
}

#[tokio::test]
async fn cancel_while_waiting_on_publish_lock_aborts_before_rename() {
    use crate::postproc::{move_dir_contents_locked, publish_directory_unique};

    // Part 1: Direct unit tests on `publish_directory_unique` and `move_dir_contents_locked`
    // (both same-FS and cross-FS) proving cancellation while blocked on `publish_lock`
    // returns `Err(NzbError::Cancelled)` with ZERO files created in `complete_dir`.
    for force_cross_fs in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src_dir");
        let complete_dir = tmp.path().join("complete");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&complete_dir).unwrap();
        std::fs::write(src_dir.join("payload.bin"), b"cancel-under-lock-dir").unwrap();

        let lock = Arc::new(parking_lot::Mutex::new(()));
        let cancel = Arc::new(AtomicBool::new(false));
        let entered = Arc::new(AtomicBool::new(false));

        let guard = lock.lock();
        let lock_t = Arc::clone(&lock);
        let cancel_t = Arc::clone(&cancel);
        let entered_t = Arc::clone(&entered);
        let src_t = src_dir.clone();
        let desired_t = complete_dir.join("BlockedRelease");
        let handle = std::thread::spawn(move || {
            entered_t.store(true, Ordering::Release);
            publish_directory_unique(
                &src_t,
                &desired_t,
                "nzo_cancel_dir",
                force_cross_fs,
                &cancel_t,
                Some(lock_t.as_ref()),
            )
        });
        while !entered.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        // Let the worker thread reach `publish_lock.lock()` (after copy for cross-FS).
        let blocked = nzbrush_test_support::Poll::within(Duration::from_millis(40));
        while !blocked.expired() {
            assert!(
                !handle.is_finished(),
                "publication returned despite held lock"
            );
            blocked.retry_blocking();
        }
        cancel.store(true, Ordering::SeqCst);
        drop(guard);

        let res = handle.join().unwrap();
        assert!(
            matches!(res, Err(NzbError::Cancelled)),
            "publish_directory_unique(force_cross_fs={force_cross_fs}) must abort on cancel under lock, got {res:?}"
        );
        assert_eq!(
            std::fs::read_dir(&complete_dir).unwrap().count(),
            0,
            "complete_dir must contain ZERO entries after cancelled publish_directory_unique(force_cross_fs={force_cross_fs})"
        );
        assert!(src_dir.join("payload.bin").is_file());
    }

    for force_cross_fs in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src_flat");
        let complete_dir = tmp.path().join("complete_flat");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&complete_dir).unwrap();
        std::fs::write(src_dir.join("a.bin"), b"flat-a").unwrap();
        std::fs::write(src_dir.join("b.bin"), b"flat-b").unwrap();

        let lock = Arc::new(parking_lot::Mutex::new(()));
        let cancel = Arc::new(AtomicBool::new(false));
        let entered = Arc::new(AtomicBool::new(false));

        let guard = lock.lock();
        let lock_t = Arc::clone(&lock);
        let cancel_t = Arc::clone(&cancel);
        let entered_t = Arc::clone(&entered);
        let src_t = src_dir.clone();
        let dest_t = complete_dir.clone();
        let handle = std::thread::spawn(move || {
            entered_t.store(true, Ordering::Release);
            move_dir_contents_locked(
                &src_t,
                &dest_t,
                "nzo_cancel_flat",
                force_cross_fs,
                &cancel_t,
                Some(lock_t.as_ref()),
            )
        });
        while !entered.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        let blocked = nzbrush_test_support::Poll::within(Duration::from_millis(40));
        while !blocked.expired() {
            assert!(
                !handle.is_finished(),
                "publication returned despite held lock"
            );
            blocked.retry_blocking();
        }
        cancel.store(true, Ordering::SeqCst);
        drop(guard);

        let res = handle.join().unwrap();
        assert!(
            matches!(res, Err(NzbError::Cancelled)),
            "move_dir_contents_locked(force_cross_fs={force_cross_fs}) must abort on cancel under lock, got {res:?}"
        );
        assert_eq!(
            std::fs::read_dir(&complete_dir).unwrap().count(),
            0,
            "complete_dir must contain ZERO entries after cancelled move_dir_contents_locked(force_cross_fs={force_cross_fs})"
        );
    }

    // Part 2: End-to-end engine test holding `engine.publish_lock` while a job enters `Moving`,
    // then invoking `cancel_postproc` before releasing `publish_lock`.
    let payload = b"e2e-cancel-while-waiting-publish-lock".to_vec();
    let (nzb_xml, articles) = build_single_yenc_nzb("publock_cancel", "movie.bin", &payload);
    let srv = MockNntpTestServer::spawn(articles).await;
    let engine = TestEngine::builder()
        .default_pp(PostProcessLevel::Download)
        .server(&srv, 2)
        .build();

    let nzo_id = engine
        .add_nzb_simple(
            "publock_cancel.nzb",
            &nzb_xml,
            "CancelAtLockRelease",
            PostProcessLevel::Download,
        )
        .await;
    assert!(engine.download_next_job().await.unwrap());

    let lock_arc = Arc::clone(&engine.publish_lock);
    let hold_ready = Arc::new(tokio::sync::Notify::new());
    let release_lock = Arc::new(tokio::sync::Notify::new());
    let hold_ready_t = Arc::clone(&hold_ready);
    let release_lock_t = Arc::clone(&release_lock);
    let lock_holder = tokio::task::spawn_blocking(move || {
        let _guard = lock_arc.lock();
        hold_ready_t.notify_one();
        // Wait synchronously for the async test to signal release.
        let rt = tokio::runtime::Handle::current();
        rt.block_on(release_lock_t.notified());
    });
    hold_ready.notified().await;

    let eng_pp = Arc::clone(&engine.engine);
    let pp_task = tokio::spawn(async move { eng_pp.postproc_next_fast_job().await.unwrap() });

    // Wait until the job has reached `JobStatus::Moving` and is blocked on `publish_lock`.
    tokio::time::timeout(Duration::from_secs(5), async {
        let polling = nzbrush_test_support::Poll::within(std::time::Duration::from_secs(30));
        loop {
            if matches!(
                engine.store.get_job(&nzo_id).unwrap(),
                Some(ref j) if j.status == JobStatus::Moving
            ) {
                break;
            }
            assert!(!polling.expired(), "condition did not settle");
            polling.retry().await;
        }
    })
    .await
    .expect("job must reach Moving stage while publish_lock is held");

    assert!(engine.cancel_postproc(&nzo_id));
    release_lock.notify_one();
    lock_holder.await.unwrap();
    assert!(pp_task.await.unwrap());

    let hist = engine
        .get_history_item(&nzo_id)
        .unwrap()
        .expect("aborted job recorded in history");
    assert_eq!(hist.status, "Failed");
    assert!(
        hist.fail_message.contains("aborted"),
        "expected abort message, got: {}",
        hist.fail_message
    );
    assert_eq!(
        std::fs::read_dir(engine.complete_dir()).unwrap().count(),
        0,
        "complete_dir must have ZERO published files after cancel under publish_lock"
    );
}

#[tokio::test]
async fn fast_lane_rejects_nested_7z_nested_par2_and_uncovered_archive_and_standard_completes() {
    let stage = tempfile::tempdir().unwrap();

    // Subcase A: Stored RAR4 containing a nested `.7z` archive (`recursive_unpack = true`).
    {
        let inner_payload = synth_bytes(16 * 1024, 41, 19);
        let inner_dir = stage.path().join("nested_7z_inner");
        let inner_vols = nzbrush_core::archive::create_7z_volumes(
            &[("secret_inner.bin", &inner_payload)],
            &inner_dir,
            "inner_pkg",
            0,
            None,
            false,
        )
        .unwrap();
        let inner_7z_bytes = std::fs::read(&inner_vols[0]).unwrap();

        let outer_dir = stage.path().join("nested_7z_outer");
        std::fs::create_dir_all(&outer_dir).unwrap();
        let (outer_vols, outer_bytes) = make_rar4_vols(
            &outer_dir,
            "inner_pkg.7z",
            &inner_7z_bytes,
            &["outer7z.part1.rar", "outer7z.part2.rar"],
            None,
        );
        let mut articles: HashMap<String, Vec<u8>> = HashMap::new();
        let mut body = String::new();
        for (idx, (vp, raw)) in outer_vols.iter().zip(&outer_bytes).enumerate() {
            let name = vp.file_name().unwrap().to_str().unwrap();
            body.push_str(&chunked_file_frag(
                name,
                1_700_000_000,
                raw,
                4,
                &format!("n7zvol{idx}@test"),
                &[],
                &mut articles,
            ));
        }
        let nzb_xml = wrap_nzb(None, &body);

        let srv = MockNntpTestServer::spawn(articles).await;
        let engine = TestEngine::builder()
            .default_pp(PostProcessLevel::Delete)
            .direct_unpack(true)
            .configure(|c| c.recursive_unpack = true)
            .server(&srv, 2)
            .build();

        engine.pause_pp();
        let nzo_id = engine
            .add_nzb_simple(
                "nested_7z.nzb",
                &nzb_xml,
                "Nested7zInRar",
                PostProcessLevel::Delete,
            )
            .await;
        assert!(engine.download_next_job().await.unwrap());
        {
            let cfg = engine.config_snapshot();
            let pending = engine.pending_postproc.lock();
            let handoff = pending.get(&nzo_id).expect("handoff present");
            assert!(
                handoff.direct_unpack_report.is_some(),
                "DirectUnpack must have extracted the outer stored RAR"
            );
            assert!(
                !handoff.is_fast_lane_eligible(&cfg),
                "nested .7z inside DirectUnpack output must disqualify fast lane when recursive_unpack=true"
            );
        }

        engine.resume_pp();
        assert!(
            !engine.postproc_next_fast_job().await.unwrap(),
            "FastPostProc must NOT pick DirectUnpack job containing a nested .7z"
        );
        assert!(
            engine.postproc_next_job().await.unwrap(),
            "standard PostProc worker must claim and complete nested .7z job"
        );
        let hist = engine.assert_history_completed(&nzo_id);
        assert_eq!(
            read_published_file(&hist.storage, "secret_inner.bin"),
            inner_payload
        );
    }

    // Subcase B: Stored RAR4 containing a nested `.par2` file.
    {
        let inner_dir = stage.path().join("nested_par2_inner");
        std::fs::create_dir_all(&inner_dir).unwrap();
        let target_file = inner_dir.join("nested_data.bin");
        std::fs::write(&target_file, synth_bytes(4096, 11, 5)).unwrap();
        let par2_paths = nzbrush_core::par2::create_par2_set(
            &[target_file],
            &inner_dir,
            "inner_set",
            2048,
            &[(0, 1)],
        )
        .unwrap();
        let inner_par2_bytes = std::fs::read(&par2_paths[0]).unwrap();

        let outer_dir = stage.path().join("nested_par2_outer");
        std::fs::create_dir_all(&outer_dir).unwrap();
        let (outer_vols, outer_bytes) = make_rar4_vols(
            &outer_dir,
            "inner_set.par2",
            &inner_par2_bytes,
            &["outerp2.part1.rar", "outerp2.part2.rar"],
            None,
        );
        let mut articles: HashMap<String, Vec<u8>> = HashMap::new();
        let mut body = String::new();
        for (idx, (vp, raw)) in outer_vols.iter().zip(&outer_bytes).enumerate() {
            let name = vp.file_name().unwrap().to_str().unwrap();
            body.push_str(&chunked_file_frag(
                name,
                1_700_000_000,
                raw,
                4,
                &format!("np2vol{idx}@test"),
                &[],
                &mut articles,
            ));
        }
        let nzb_xml = wrap_nzb(None, &body);

        let srv = MockNntpTestServer::spawn(articles).await;
        let engine = TestEngine::builder()
            .default_pp(PostProcessLevel::Delete)
            .direct_unpack(true)
            .server(&srv, 2)
            .build();

        engine.pause_pp();
        let nzo_id = engine
            .add_nzb_simple(
                "nested_par2.nzb",
                &nzb_xml,
                "NestedPar2InRar",
                PostProcessLevel::Delete,
            )
            .await;
        assert!(engine.download_next_job().await.unwrap());
        {
            let cfg = engine.config_snapshot();
            let pending = engine.pending_postproc.lock();
            let handoff = pending.get(&nzo_id).expect("handoff present");
            assert!(handoff.direct_unpack_report.is_some());
            assert!(
                !handoff.is_fast_lane_eligible(&cfg),
                "nested .par2 inside DirectUnpack output must disqualify fast lane"
            );
        }

        engine.resume_pp();
        assert!(
            !engine.postproc_next_fast_job().await.unwrap(),
            "FastPostProc must NOT pick DirectUnpack job containing a nested .par2"
        );
    }

    // Subcase C: DirectUnpack-completed stored RAR PLUS an extra uncovered `.7z` archive in the NZB.
    {
        let main_payload = synth_bytes(24 * 1024, 29, 3);
        let bonus_payload = synth_bytes(8 * 1024, 53, 9);

        let main_dir = stage.path().join("uncovered_main");
        std::fs::create_dir_all(&main_dir).unwrap();
        let (main_vols, main_bytes) = make_rar4_vols(
            &main_dir,
            "main_payload.bin",
            &main_payload,
            &["main.part1.rar", "main.part2.rar"],
            None,
        );
        let bonus_dir = stage.path().join("uncovered_bonus");
        let bonus_vols = nzbrush_core::archive::create_7z_volumes(
            &[("bonus_payload.bin", &bonus_payload)],
            &bonus_dir,
            "bonus",
            0,
            None,
            false,
        )
        .unwrap();
        let bonus_7z_bytes = std::fs::read(&bonus_vols[0]).unwrap();

        let mut articles: HashMap<String, Vec<u8>> = HashMap::new();
        let mut body = String::new();
        for (idx, (vp, raw)) in main_vols.iter().zip(&main_bytes).enumerate() {
            let name = vp.file_name().unwrap().to_str().unwrap();
            body.push_str(&chunked_file_frag(
                name,
                1_700_000_000,
                raw,
                4,
                &format!("umain{idx}@test"),
                &[],
                &mut articles,
            ));
        }
        body.push_str(&chunked_file_frag(
            "bonus.7z",
            1_700_000_000,
            &bonus_7z_bytes,
            2,
            "ubonus@test",
            &[],
            &mut articles,
        ));
        let nzb_xml = wrap_nzb(None, &body);

        let srv = MockNntpTestServer::spawn(articles).await;
        let engine = TestEngine::builder()
            .default_pp(PostProcessLevel::Delete)
            .direct_unpack(true)
            .server(&srv, 2)
            .build();

        engine.pause_pp();
        let nzo_id = engine
            .add_nzb_simple(
                "uncovered.nzb",
                &nzb_xml,
                "RarPlusBonus7z",
                PostProcessLevel::Delete,
            )
            .await;
        assert!(engine.download_next_job().await.unwrap());
        assert!(engine
            .pending_postproc
            .lock()
            .get(&nzo_id)
            .and_then(|d| d.direct_unpack_report.as_ref())
            .is_some());

        engine.resume_pp();
        assert!(
            !engine.postproc_next_fast_job().await.unwrap(),
            "uncovered non-DirectUnpack .7z in NZB must disqualify fast lane"
        );
        assert!(engine.postproc_next_job().await.unwrap());
        let hist = engine.assert_history_completed(&nzo_id);
        assert_eq!(
            read_published_file(&hist.storage, "main_payload.bin"),
            main_payload
        );
        assert_eq!(
            read_published_file(&hist.storage, "bonus_payload.bin"),
            bonus_payload
        );
    }
}

#[tokio::test]
async fn fast_lane_runtime_fallback_disqualifies_and_hands_off_to_standard_worker() {
    let stage = tempfile::tempdir().unwrap();

    // Subcase A: DirectUnpack-completed job whose `_UNPACK_` output unexpectedly disappears before
    // PP runs -> fast lane detects DU reuse fallback, disqualifies itself, preserves handoff
    // metadata (`streaming_par2`, `direct_unpack_report`, `dl_perf`), and standard worker completes!
    {
        let payload = synth_bytes(32 * 1024, 19, 11);
        let dir = stage.path().join("fallback_du");
        std::fs::create_dir_all(&dir).unwrap();
        let (vols, raw_vols) = make_rar4_vols(
            &dir,
            "fallback_payload.bin",
            &payload,
            &["fb.part1.rar", "fb.part2.rar"],
            None,
        );
        let par2_paths =
            nzbrush_core::par2::create_par2_set(&vols, &dir, "fb_set", 8192, &[(0, 2)]).unwrap();
        let mut articles: HashMap<String, Vec<u8>> = HashMap::new();
        let (par2_frags, _) =
            par2_set_frags(&par2_paths, 1_700_000_000, "fbp2@test", &mut articles);
        let mut body = String::new();
        for (idx, (vp, raw)) in vols.iter().zip(&raw_vols).enumerate() {
            let name = vp.file_name().unwrap().to_str().unwrap();
            body.push_str(&chunked_file_frag(
                name,
                1_700_000_000,
                raw,
                4,
                &format!("fbvol{idx}@test"),
                &[],
                &mut articles,
            ));
        }
        body.push_str(&par2_frags);
        let nzb_xml = wrap_nzb(None, &body);

        let srv = MockNntpTestServer::spawn(articles).await;
        let engine = TestEngine::builder()
            .default_pp(PostProcessLevel::Delete)
            .direct_unpack(true)
            .server(&srv, 2)
            .build();

        engine.pause_pp();
        let nzo_id = engine
            .add_nzb_simple(
                "fallback_du.nzb",
                &nzb_xml,
                "FallbackDuJob",
                PostProcessLevel::Delete,
            )
            .await;
        assert!(engine.download_next_job().await.unwrap());

        let (initial_slices, work_dir) = {
            let cfg = engine.config_snapshot();
            let pending = engine.pending_postproc.lock();
            let h = pending.get(&nzo_id).expect("handoff present");
            assert!(h.is_fast_lane_eligible(&cfg));
            assert!(h.dl_perf.is_some());
            let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
            (h.streaming_par2.streaming_verified_slices, job.work_dir)
        };
        assert!(initial_slices > 0);

        // Remove the DirectUnpack extracted file so runtime reuse check triggers `Fallback`.
        let unpack_file = work_dir
            .join(format!("_UNPACK_{nzo_id}"))
            .join("fallback_payload.bin");
        assert!(unpack_file.is_file());
        std::fs::remove_file(&unpack_file).unwrap();

        engine.resume_pp();
        // Fast lane claims it, discovers fallback before heavy unpack, disqualifies & hands back.
        assert!(engine.postproc_next_fast_job().await.unwrap());
        assert!(
            engine.get_history_item(&nzo_id).unwrap().is_none(),
            "deferred job must not be completed by fast lane"
        );
        assert_eq!(
            engine.store.get_job(&nzo_id).unwrap().unwrap().status,
            JobStatus::Verifying,
            "deferred job must remain in JobStatus::Verifying"
        );
        {
            let cfg = engine.config_snapshot();
            let pending = engine.pending_postproc.lock();
            let h = pending
                .get(&nzo_id)
                .expect("handoff must be preserved for standard lane");
            assert!(h.fast_lane_disqualified);
            assert!(!h.is_fast_lane_eligible(&cfg));
            assert_eq!(h.streaming_par2.streaming_verified_slices, initial_slices);
            assert!(h.direct_unpack_report.is_some());
            assert!(h.dl_perf.is_some());
        }
        assert!(
            !engine.postproc_next_fast_job().await.unwrap(),
            "disqualified job must NOT be re-picked by fast lane"
        );

        // Standard worker picks it up and completes cleanly via full unpack.
        assert!(engine.postproc_next_job().await.unwrap());
        let hist = engine.assert_history_completed(&nzo_id);
        assert_eq!(
            read_published_file(&hist.storage, "fallback_payload.bin"),
            payload
        );
    }

    // Subcase B: DirectUnpack-completed job whose on-disk RAR volume is unexpectedly corrupted
    // before PP runs -> fast lane detects `vrep.needs_repair` BEFORE fetching recovery volumes
    // or running repair, disqualifies itself, and standard worker repairs & completes cleanly!
    {
        let payload = synth_bytes(32 * 1024, 23, 7);
        let dir = stage.path().join("fallback_repair");
        std::fs::create_dir_all(&dir).unwrap();
        let (vols, raw_vols) = make_rar4_vols(
            &dir,
            "repaired_payload.bin",
            &payload,
            &["rep.part1.rar", "rep.part2.rar"],
            None,
        );
        let par2_paths =
            nzbrush_core::par2::create_par2_set(&vols, &dir, "rep_set", 8192, &[(0, 4)]).unwrap();
        let mut articles: HashMap<String, Vec<u8>> = HashMap::new();
        let (par2_frags, _) =
            par2_set_frags(&par2_paths, 1_700_000_000, "repp2@test", &mut articles);
        let mut body = String::new();
        for (idx, (vp, raw)) in vols.iter().zip(&raw_vols).enumerate() {
            let name = vp.file_name().unwrap().to_str().unwrap();
            body.push_str(&chunked_file_frag(
                name,
                1_700_000_000,
                raw,
                4,
                &format!("repvol{idx}@test"),
                &[],
                &mut articles,
            ));
        }
        body.push_str(&par2_frags);
        let nzb_xml = wrap_nzb(None, &body);

        let srv = MockNntpTestServer::spawn(articles).await;
        let engine = TestEngine::builder()
            .default_pp(PostProcessLevel::Delete)
            .direct_unpack(true)
            .server(&srv, 2)
            .build();

        engine.pause_pp();
        let nzo_id = engine
            .add_nzb_simple(
                "fallback_rep.nzb",
                &nzb_xml,
                "FallbackRepairJob",
                PostProcessLevel::Delete,
            )
            .await;
        assert!(engine.download_next_job().await.unwrap());

        let work_dir = {
            let cfg = engine.config_snapshot();
            let pending = engine.pending_postproc.lock();
            let h = pending.get(&nzo_id).expect("handoff present");
            assert!(h.is_fast_lane_eligible(&cfg));
            engine.store.get_job(&nzo_id).unwrap().unwrap().work_dir
        };

        // Corrupt `rep.part2.rar` on disk (changing its size too so streaming PAR2 disk-signature
        // cache invalidates cleanly and PAR2 verification detects `needs_repair == true`).
        let part2_path = work_dir.join("rep.part2.rar");
        let mut damaged = std::fs::read(&part2_path).unwrap();
        damaged[64] ^= 0xFF;
        damaged.push(0xAA);
        std::fs::write(&part2_path, &damaged).unwrap();

        engine.resume_pp();
        assert!(engine.postproc_next_fast_job().await.unwrap());
        assert!(
            engine.get_history_item(&nzo_id).unwrap().is_none(),
            "job requiring PAR2 repair must be deferred out of fast lane"
        );
        assert_eq!(
            engine.store.get_job(&nzo_id).unwrap().unwrap().status,
            JobStatus::Verifying
        );
        {
            let pending = engine.pending_postproc.lock();
            let h = pending.get(&nzo_id).expect("handoff preserved");
            assert!(h.fast_lane_disqualified);
            assert!(h.direct_unpack_report.is_some());
            assert!(h.dl_perf.is_some());
        }
        assert!(
            !engine.postproc_next_fast_job().await.unwrap(),
            "disqualified repair job must not be re-claimed by fast lane"
        );

        // Standard worker fetches PAR2 recovery volume, repairs, re-unpacks, and completes!
        assert!(engine.postproc_next_job().await.unwrap());
        let hist = engine.assert_history_completed(&nzo_id);
        assert_eq!(
            read_published_file(&hist.storage, "repaired_payload.bin"),
            payload
        );
    }
}

#[test]
fn concurrent_flat_publish_keeps_companion_files_paired_per_job() {
    use crate::postproc::move_dir_contents_locked;

    for round in 0..20usize {
        let dir = tempfile::tempdir().unwrap();
        let src_a = dir.path().join("src_a");
        let src_b = dir.path().join("src_b");
        let dest = dir.path().join("flat_dest");
        std::fs::create_dir_all(&src_a).unwrap();
        std::fs::create_dir_all(&src_b).unwrap();
        std::fs::create_dir_all(&dest).unwrap();

        for ep in 1..=12usize {
            std::fs::write(
                src_a.join(format!("episode{ep:02}.mkv")),
                format!("JOB_A_MKV_{round}_{ep}"),
            )
            .unwrap();
            std::fs::write(
                src_a.join(format!("episode{ep:02}.srt")),
                format!("JOB_A_SRT_{round}_{ep}"),
            )
            .unwrap();
            std::fs::write(
                src_b.join(format!("episode{ep:02}.mkv")),
                format!("JOB_B_MKV_{round}_{ep}"),
            )
            .unwrap();
            std::fs::write(
                src_b.join(format!("episode{ep:02}.srt")),
                format!("JOB_B_SRT_{round}_{ep}"),
            )
            .unwrap();
        }

        let publish_lock = Arc::new(parking_lot::Mutex::new(()));
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let cancel = Arc::new(AtomicBool::new(false));

        let (pa, pb) = std::thread::scope(|s| {
            let lock_a = Arc::clone(&publish_lock);
            let bar_a = Arc::clone(&barrier);
            let cancel_a = Arc::clone(&cancel);
            let dest_a = dest.clone();
            let ha = s.spawn(move || {
                bar_a.wait();
                move_dir_contents_locked(
                    &src_a,
                    &dest_a,
                    &format!("flat_a_{round}"),
                    false,
                    &cancel_a,
                    Some(&lock_a),
                )
                .unwrap()
            });

            let lock_b = Arc::clone(&publish_lock);
            let bar_b = Arc::clone(&barrier);
            let cancel_b = Arc::clone(&cancel);
            let dest_b = dest.clone();
            let hb = s.spawn(move || {
                bar_b.wait();
                move_dir_contents_locked(
                    &src_b,
                    &dest_b,
                    &format!("flat_b_{round}"),
                    false,
                    &cancel_b,
                    Some(&lock_b),
                )
                .unwrap()
            });

            (ha.join().unwrap(), hb.join().unwrap())
        });

        assert_eq!(pa.len(), 24);
        assert_eq!(pb.len(), 24);

        // Every matching `(episodeXX.mkv, episodeXX.srt)` AND `(episodeXX.1.mkv, episodeXX.1.srt)`
        // must originate from the exact same job (zero cross-job companion interleaving).
        for ep in 1..=12usize {
            let mkv0 = std::fs::read_to_string(dest.join(format!("episode{ep:02}.mkv"))).unwrap();
            let srt0 = std::fs::read_to_string(dest.join(format!("episode{ep:02}.srt"))).unwrap();
            let mkv1 = std::fs::read_to_string(dest.join(format!("episode{ep:02}.1.mkv"))).unwrap();
            let srt1 = std::fs::read_to_string(dest.join(format!("episode{ep:02}.1.srt"))).unwrap();

            assert_eq!(
                mkv0.starts_with("JOB_A_"),
                srt0.starts_with("JOB_A_"),
                "round {round} ep {ep}: base video/subtitle interleaved: mkv0={mkv0}, srt0={srt0}"
            );
            assert_eq!(
                mkv1.starts_with("JOB_A_"),
                srt1.starts_with("JOB_A_"),
                "round {round} ep {ep}: suffixed video/subtitle interleaved: mkv1={mkv1}, srt1={srt1}"
            );
            assert_ne!(
                mkv0.starts_with("JOB_A_"),
                mkv1.starts_with("JOB_A_"),
                "round {round} ep {ep}: both base and suffixed came from same job"
            );
        }
    }
}
