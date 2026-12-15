use super::*;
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
    let heavy_par2_paths = nzbrush_core::par2::create_par2_set(
        &heavy_vols,
        &heavy_dir,
        "heavy_set",
        8192,
        &[(0, 4)],
    )
    .unwrap();
    let mut articles: HashMap<String, Vec<u8>> = HashMap::new();
    let (heavy_par2_frags, _) =
        par2_set_frags(&heavy_par2_paths, 1_700_000_000, "hpar2@test", &mut articles);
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
    let fast_par2_paths = nzbrush_core::par2::create_par2_set(
        &fast_vols,
        &fast_dir,
        "fast_set",
        8192,
        &[(0, 2)],
    )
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
        .add_nzb_simple("heavy.nzb", &heavy_xml, "HeavyJob", PostProcessLevel::Delete)
        .await;
    let fast_id = engine
        .add_nzb_simple("fast.nzb", &fast_xml, "FastJob", PostProcessLevel::Delete)
        .await;

    assert!(engine.download_next_job().await.unwrap());
    assert!(engine.download_next_job().await.unwrap());

    {
        let pending = engine.pending_postproc.lock();
        let heavy_handoff = pending.get(&heavy_id).expect("heavy handoff present");
        assert!(
            heavy_handoff.segments_missing > 0 && !heavy_handoff.is_fast_lane_eligible(),
            "damaged heavy job must not be fast-lane eligible"
        );
        let fast_handoff = pending.get(&fast_id).expect("fast handoff present");
        assert!(
            fast_handoff.direct_unpack_report.is_some()
                && fast_handoff.segments_missing == 0
                && fast_handoff.is_fast_lane_eligible(),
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
        loop {
            if let Some(h) = engine.get_history_item(&fast_id).unwrap() {
                break h;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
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
        loop {
            if let Some(h) = engine.get_history_item(&heavy_id).unwrap() {
                break h;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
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
        extracted_files: Vec::new(),
        corrupt_files: Vec::new(),
        collision_renames: 0,
        source_volumes: Vec::new(),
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
