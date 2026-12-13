use super::*;
use nzbrush_core::archive::{create_7z_volumes, create_rar4_volumes_real};
use nzbrush_core::config::EncryptedArchivePolicy;
use nzbrush_core::par2::create_par2_set;

fn read_named_files(paths: &[PathBuf]) -> Vec<(String, Vec<u8>)> {
    paths
        .iter()
        .map(|p| {
            (
                p.file_name().unwrap().to_str().unwrap().to_string(),
                std::fs::read(p).unwrap(),
            )
        })
        .collect()
}

fn build_named_files_nzb(
    tag: &str,
    entries: &[(String, Vec<u8>)],
) -> (String, HashMap<String, Vec<u8>>) {
    let mut builder = NzbFixtureBuilder::new(tag);
    for (name, raw) in entries {
        builder = builder.file(name, raw, raw.len().max(1));
    }
    builder.build().into_xml_and_bodies()
}

fn engine_for_7z(
    data_dir: impl Into<PathBuf>,
    srv: &MockNntpTestServer,
    policy: EncryptedArchivePolicy,
) -> TestEngine {
    TestEngine::at(data_dir)
        .default_pp(PostProcessLevel::Delete)
        .server(srv, 2)
        .configure(|c| c.pause_on_pwrar = policy)
        .build()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_direct_unpack_preserves_progress_across_pause_resume_and_cleans_on_shutdown() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src_vols");
    std::fs::create_dir_all(&src_dir).unwrap();

    let movie_data: Vec<u8> = (0..180 * 1024usize)
        .map(|i| ((i * 73 + 19) & 0xFF) as u8)
        .collect();
    let vol_names = vec![
        "rel.part1.rar".to_string(),
        "rel.part2.rar".to_string(),
        "rel.part3.rar".to_string(),
    ];
    let vol_paths = create_rar4_volumes_real(
        &[("movie.bin", movie_data.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();

    let vol_raws: Vec<Vec<u8>> = vol_paths
        .iter()
        .map(|p| std::fs::read(p).unwrap())
        .collect();
    let mut builder = NzbFixtureBuilder::new("du");
    for (vname, vbytes) in vol_names.iter().zip(&vol_raws) {
        builder = builder.add_file(
            NzbFileSpec::new(vname, vbytes, vbytes.len().max(1))
                .subject(format!("\"{vname}\" yEnc (1/1)")),
        );
    }
    let (nzb, bodies, file_mids) = builder.build().into_parts();
    let vol0_mid = file_mids[0][0].clone();
    let vol1_mid = file_mids[1][0].clone();

    // Gate release of volume 2 so we deterministically pause AFTER volume 1 is unpacked by DU.
    let srv = MockNntpTestServer::builder(bodies)
        .gate_mid(vol1_mid.clone())
        .spawn()
        .await;

    let eng = TestEngine::at(tmp.path().join("data"))
        .direct_unpack(true)
        .direct_write(true)
        .server(&srv, 1)
        .configure(|c| c.articles_per_request = 1)
        .build();

    let nzo_id = eng
        .add_nzb("du_pause.nzb", &nzb, AddJobOptions::default())
        .await;
    let unpack_dir = eng.job(&nzo_id).work_dir.join(format!("_UNPACK_{nzo_id}"));
    let staged_movie = unpack_dir.join("movie.bin");

    let loops = eng.spawn_background_loops();

    tokio::time::timeout(Duration::from_secs(10), srv.wait_until_served(&vol0_mid, 1))
        .await
        .expect("volume 1 must be served");
    assert_eq!(srv.served_count_for(&vol0_mid), 1);

    // Wait until Direct Unpack has extracted volume 1 into `_UNPACK_<nzo_id>/movie.bin`.
    let wait_du = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_du {
        if staged_movie.is_file()
            && std::fs::metadata(&staged_movie)
                .map(|m| m.len())
                .unwrap_or(0)
                > 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        staged_movie.is_file(),
        "DirectUnpacker must create staged movie.bin after volume 1"
    );

    // Pause the job while volume 2 is gated; then release the gate so the single in-flight
    // volume 2 completes immediately while volume 3 is not fetched, settling into Paused.
    assert!(eng.pause_job(&nzo_id).unwrap());
    srv.release_all();
    let wait_pause = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_pause {
        if let Ok(Some(j)) = eng.store.get_job(&nzo_id) {
            if j.status == JobStatus::Paused && !eng.active_download_ids.lock().contains(&nzo_id) {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Verify `_UNPACK_` progress is RETAINED while paused AND cached in engine!
    assert!(
        eng.paused_direct_unpack_cache.lock().contains_key(&nzo_id),
        "paused DirectUnpacker state must be retained across pause"
    );
    assert!(
        staged_movie.is_file(),
        "_UNPACK_/movie.bin must remain on disk while paused"
    );
    #[cfg(unix)]
    let paused_ino = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&staged_movie).unwrap().ino()
    };
    let paused_len = std::fs::metadata(&staged_movie).unwrap().len();
    assert!(paused_len > 0 && paused_len < movie_data.len() as u64);

    // Resume job in the SAME process -> must continue from volume 3 without
    // recreating `_UNPACK_/movie.bin`, and deliver ONLY complete `du_pause.bin`.
    assert!(eng.resume_job(&nzo_id).unwrap());

    let wait_done = Instant::now() + Duration::from_secs(15);
    let mut completed_storage: Option<PathBuf> = None;
    while Instant::now() < wait_done {
        let hist = eng.store.list_history(false, false, None, None).unwrap();
        if let Some(h) = hist.iter().find(|h| h.nzo_id == nzo_id) {
            assert_eq!(h.status, "Completed");
            completed_storage = Some(PathBuf::from(&h.storage));
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let storage = completed_storage.expect("resumed DU job must complete");
    let (delivered_dir, delivered_file) = if storage.is_file() {
        (storage.parent().unwrap().to_path_buf(), storage.clone())
    } else {
        (storage.clone(), storage.join("du_pause.bin"))
    };
    assert_eq!(
        delivered_file.file_name().and_then(|s| s.to_str()),
        Some("du_pause.bin")
    );
    assert_eq!(std::fs::read(&delivered_file).unwrap(), movie_data);
    assert!(
        !delivered_dir.join("movie(1).bin").exists() && !delivered_dir.join("movie_1.bin").exists(),
        "resumed DU must not leave duplicate/colliding outputs"
    );
    // Hardlink publishing preserves the original staged inode when the file wasn't rewritten!
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let final_ino = std::fs::metadata(&delivered_file).unwrap().ino();
        assert_eq!(
            final_ino, paused_ino,
            "resumed DirectUnpacker must continue writing the same file inode without rewriting prior volumes"
        );
    }

    // Second check: pausing and then gracefully shutting down MUST clean up `_UNPACK_`!
    srv.gate_mid(vol1_mid);
    let nzo2 = eng
        .add_nzb("du_pause_shut.nzb", &nzb, AddJobOptions::default())
        .await;
    let unpack_dir2 = eng.job(&nzo2).work_dir.join(format!("_UNPACK_{nzo2}"));
    let staged2 = unpack_dir2.join("movie.bin");

    tokio::time::timeout(Duration::from_secs(10), srv.wait_until_served(&vol0_mid, 2))
        .await
        .expect("second job volume 1 must be served");
    let wait_du2 = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_du2 {
        if staged2.is_file() && std::fs::metadata(&staged2).map(|m| m.len()).unwrap_or(0) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(staged2.is_file());
    assert!(eng.pause_job(&nzo2).unwrap());
    srv.release_all();
    let wait_pause2 = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_pause2 {
        if eng.paused_direct_unpack_cache.lock().contains_key(&nzo2) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(unpack_dir2.exists());

    // Graceful shutdown must clear paused DirectUnpacker and remove `_UNPACK_` cleanly!
    eng.request_shutdown();
    eng.wait_for_active_flush(Duration::from_secs(5)).await;
    assert!(
        !unpack_dir2.exists(),
        "graceful shutdown must clean up paused DirectUnpacker _UNPACK_ staging dir"
    );
    loops.abort_all();
    srv.abort();
}

#[tokio::test]
async fn sevenz_multivolume_pp2_pp3_and_error_classification() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    let payload_a = deterministic_payload(0xCAFE_0001, 16_384);
    let payload_b = deterministic_payload(0xCAFE_0002, 8_192);

    let vols = create_7z_volumes(
        &[("movie.bin", &payload_a), ("subs.srt", &payload_b)],
        &src_dir,
        "film",
        4096,
        Some("Correct7zSecret#99"),
        true,
    )
    .unwrap();
    assert!(vols.len() >= 4, "need >= 4 volumes, got {}", vols.len());

    let vol_entries = read_named_files(&vols);
    let (nzb_pp3, mut all_bodies) = build_named_files_nzb("pp3", &vol_entries);
    let (nzb_pp2, b2) = build_named_files_nzb("pp2", &vol_entries);
    let (nzb_trunc, b3) = build_named_files_nzb("trunc", &vol_entries[..vol_entries.len() - 1]);
    all_bodies.extend(b2);
    all_bodies.extend(b3);

    let srv = MockNntpTestServer::spawn(all_bodies).await;
    let eng = engine_for_7z(tmp.path().join("data"), &srv, EncryptedArchivePolicy::Pause);

    // 1. PP=3 (Delete): publishes extracted files only; NO `.7z.001..N` volumes published.
    let id_pp3 = eng
        .add_and_run_idle(
            "film_pp3.nzb",
            &nzb_pp3,
            AddJobOptions {
                name: Some("Film_PP3".into()),
                password: Some("Correct7zSecret#99".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await;
    let (_, dir_pp3) = eng.assert_published(&id_pp3);
    assert_eq!(std::fs::read(dir_pp3.join("movie.bin")).unwrap(), payload_a);
    assert_eq!(std::fs::read(dir_pp3.join("subs.srt")).unwrap(), payload_b);
    for vp in &vols {
        let name = vp.file_name().unwrap();
        assert!(
            !dir_pp3.join(name).exists(),
            "PP=3 must not publish source 7z volume {}",
            name.to_string_lossy()
        );
    }

    // 2. PP=2 (Unpack): publishes extracted files AND keeps all `.7z.001..N` volumes.
    let id_pp2 = eng
        .add_and_run_idle(
            "film_pp2.nzb",
            &nzb_pp2,
            AddJobOptions {
                name: Some("Film_PP2".into()),
                password: Some("Correct7zSecret#99".into()),
                pp: Some(PostProcessLevel::Unpack),
                ..Default::default()
            },
        )
        .await;
    let (_, dir_pp2) = eng.assert_published(&id_pp2);
    assert_eq!(std::fs::read(dir_pp2.join("movie.bin")).unwrap(), payload_a);
    assert_eq!(std::fs::read(dir_pp2.join("subs.srt")).unwrap(), payload_b);
    for vp in &vols {
        let name = vp.file_name().unwrap();
        assert!(
            dir_pp2.join(name).is_file(),
            "PP=2 must preserve source 7z volume {}",
            name.to_string_lossy()
        );
    }

    // 3. Truncated tail (missing last volume) WITH password and pause_on_pwrar=Pause:
    //    must FAIL as truncated/corrupt, NEVER pause waiting for a password!
    let id_trunc = eng
        .add_and_run_idle(
            "film_trunc.nzb",
            &nzb_trunc,
            AddJobOptions {
                name: Some("Film_Trunc".into()),
                password: Some("Correct7zSecret#99".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await;
    let j_trunc = eng.assert_failed(&id_trunc);
    assert!(
        j_trunc.fail_message.contains("truncated") || j_trunc.fail_message.contains("incomplete"),
        "expected truncation reason, got {:?}",
        j_trunc.fail_message
    );
}

#[tokio::test]
async fn par2_rename_unpack_pause_restart_resumes_in_place_without_nntp() {
    enum ResumeMode {
        WithCheckpoint,
        RetryInPlaceWithCheckpoint,
        LegacyWithoutCheckpoint,
        MissingLocalVolumeFallback,
        LegacyMissingLocalVolumeFallback,
    }

    async fn run_case(mode: ResumeMode) {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        let payload_a = deterministic_payload(0xDEAD_0001, 16_384);
        let payload_b = deterministic_payload(0xDEAD_0002, 8_192);

        let real_pw = "RealArchivePass#2026";
        let wrong_pw = "WrongArchivePass#0000";
        let vols = create_7z_volumes(
            &[("video.mkv", &payload_a), ("audio.flac", &payload_b)],
            &src_dir,
            "release",
            4096,
            Some(real_pw),
            true,
        )
        .unwrap();
        assert!(vols.len() >= 4);

        let par2_paths = create_par2_set(&vols, &src_dir, "release", 2048, &[(0, 2)]).unwrap();

        // Include PAR2 files with canonical names, plus `.7z.001..N` volumes under obfuscated
        // names so PAR2 renames them on disk during post-processing.
        let mut entries = read_named_files(&par2_paths);
        for (idx, vp) in vols.iter().enumerate() {
            entries.push((
                format!("obf_{:04}.dat", idx + 1),
                std::fs::read(vp).unwrap(),
            ));
        }
        let (nzb_xml, bodies) = build_named_files_nzb("rel", &entries);
        let srv = MockNntpTestServer::spawn(bodies).await;
        let data_dir = tmp.path().join("data");

        // Phase 1: Download obfuscated volumes -> PAR2 renames to `release.7z.001..N` ->
        // unpack hits wrong password and pauses!
        let (nzo_id, work_dir) = {
            let eng1 = engine_for_7z(&data_dir, &srv, EncryptedArchivePolicy::Pause);
            let nzo_id = eng1
                .add_and_run_idle(
                    "obf_release.nzb",
                    &nzb_xml,
                    AddJobOptions {
                        name: Some("ObfRelease".into()),
                        password: Some(wrong_pw.into()),
                        pp: Some(PostProcessLevel::Delete),
                        ..Default::default()
                    },
                )
                .await;

            let paused = eng1.job(&nzo_id);
            assert_eq!(paused.status, JobStatus::Paused);
            assert!(
                !paused.fail_message.contains(wrong_pw),
                "fail_message must never leak password values: {:?}",
                paused.fail_message
            );
            assert!(
                paused.fail_message.contains("manual"),
                "fail_message should record password source: {:?}",
                paused.fail_message
            );
            assert!(paused.work_dir.join("release.7z.001").is_file());
            assert!(!paused.work_dir.join("obf_0001.dat").exists());
            assert!(
                eng1.store
                    .get_postproc_checkpoint(&nzo_id)
                    .unwrap()
                    .is_some(),
                "new jobs must persist a post-processing checkpoint before unpack"
            );
            let synced_names: Vec<String> = eng1
                .store
                .get_job_files(&nzo_id)
                .unwrap()
                .into_iter()
                .map(|f| f.filename)
                .collect();
            assert!(
                synced_names.iter().any(|n| n == "release.7z.001"),
                "PAR2 rename should sync job_files to canonical names: {synced_names:?}"
            );

            match mode {
                ResumeMode::WithCheckpoint | ResumeMode::RetryInPlaceWithCheckpoint => {}
                ResumeMode::LegacyWithoutCheckpoint => {
                    eng1.store.clear_postproc_checkpoint(&nzo_id).unwrap();
                    for idx in 0..vols.len() {
                        let canon = format!("release.7z.{:03}", idx + 1);
                        let obf = format!("obf_{:04}.dat", idx + 1);
                        eng1.store.rename_job_file(&nzo_id, &canon, &obf).unwrap();
                    }
                    assert!(eng1
                        .store
                        .get_postproc_checkpoint(&nzo_id)
                        .unwrap()
                        .is_none());
                }
                ResumeMode::MissingLocalVolumeFallback => {
                    std::fs::remove_file(paused.work_dir.join("release.7z.002")).unwrap();
                }
                ResumeMode::LegacyMissingLocalVolumeFallback => {
                    eng1.store.clear_postproc_checkpoint(&nzo_id).unwrap();
                    for idx in 0..vols.len() {
                        let canon = format!("release.7z.{:03}", idx + 1);
                        let obf = format!("obf_{:04}.dat", idx + 1);
                        eng1.store.rename_job_file(&nzo_id, &canon, &obf).unwrap();
                    }
                    std::fs::remove_file(paused.work_dir.join("release.7z.002")).unwrap();
                }
            }
            (nzo_id, paused.work_dir)
        };

        let fetches_before_restart = srv.body_calls();
        assert!(fetches_before_restart > 0);

        // Phase 2: Fresh engine instance (service restart) -> supply correct password & resume!
        let eng2 = engine_for_7z(&data_dir, &srv, EncryptedArchivePolicy::Pause);
        let _ = eng2.queue_repair();
        match mode {
            ResumeMode::RetryInPlaceWithCheckpoint => match eng2
                .retry_job_async(&nzo_id, None, Some(real_pw.into()))
                .await
                .unwrap()
            {
                RetryOutcome::Started(retry_id) => assert_eq!(
                    retry_id, nzo_id,
                    "in-place retry of paused job must keep the same nzo_id"
                ),
                other => panic!("expected RetryOutcome::Started, got {other:?}"),
            },
            ResumeMode::WithCheckpoint | ResumeMode::LegacyMissingLocalVolumeFallback => {
                eng2.change_job_options(&nzo_id, None, None, None, Some(real_pw.into()))
                    .unwrap();
                assert!(eng2.resume_job_async(&nzo_id).await.unwrap());
            }
            _ => {
                eng2.change_job_options(&nzo_id, None, None, None, Some(real_pw.into()))
                    .unwrap();
                assert!(eng2.resume_job(&nzo_id).unwrap());
            }
        }

        let after_resume = eng2.job(&nzo_id);
        match mode {
            ResumeMode::WithCheckpoint
            | ResumeMode::RetryInPlaceWithCheckpoint
            | ResumeMode::LegacyWithoutCheckpoint => assert_eq!(
                after_resume.status,
                JobStatus::Verifying,
                "intact postproc job must resume directly to Verifying"
            ),
            ResumeMode::MissingLocalVolumeFallback
            | ResumeMode::LegacyMissingLocalVolumeFallback => assert_eq!(
                after_resume.status,
                JobStatus::Queued,
                "missing local volume must fall back to Queued download recovery"
            ),
        }

        eng2.run_until_idle().await.unwrap();

        let (done, final_dir) = eng2.assert_published(&nzo_id);
        assert_eq!(done.nzo_id, nzo_id, "job ID must stay unchanged on resume");
        assert!(
            eng2.store
                .get_postproc_checkpoint(&nzo_id)
                .unwrap()
                .is_none(),
            "postproc checkpoint must be cleared once job completes"
        );

        let fetches_after_resume = srv.body_calls();
        match mode {
            ResumeMode::WithCheckpoint
            | ResumeMode::RetryInPlaceWithCheckpoint
            | ResumeMode::LegacyWithoutCheckpoint => assert_eq!(
                fetches_after_resume, fetches_before_restart,
                "in-place postproc resume must issue ZERO NNTP data requests"
            ),
            ResumeMode::MissingLocalVolumeFallback
            | ResumeMode::LegacyMissingLocalVolumeFallback => assert_eq!(
                fetches_after_resume,
                fetches_before_restart + 1,
                "synced/reconciled job_files must re-fetch ONLY the 1 missing local volume"
            ),
        }

        // Published exactly once, with exact payloads and no leftover `.7z.001..N` volumes.
        assert_eq!(
            std::fs::read(final_dir.join("video.mkv")).unwrap(),
            payload_a
        );
        assert_eq!(
            std::fs::read(final_dir.join("audio.flac")).unwrap(),
            payload_b
        );
        for vp in &vols {
            assert!(!final_dir.join(vp.file_name().unwrap()).exists());
        }
        let complete_entries: Vec<PathBuf> = std::fs::read_dir(eng2.complete_dir())
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        assert_eq!(
            complete_entries.len(),
            1,
            "release must be published exactly once, found {complete_entries:?}"
        );
        let history = eng2.list_history(false, false, None, None).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].nzo_id, nzo_id);
        assert!(!work_dir.exists() || std::fs::read_dir(&work_dir).unwrap().next().is_none());

        srv.abort();
    }

    run_case(ResumeMode::WithCheckpoint).await;
    run_case(ResumeMode::RetryInPlaceWithCheckpoint).await;
    run_case(ResumeMode::LegacyWithoutCheckpoint).await;
    run_case(ResumeMode::MissingLocalVolumeFallback).await;
    run_case(ResumeMode::LegacyMissingLocalVolumeFallback).await;
}

#[tokio::test]
async fn sevenz_recursive_nested_multivolume_unpack() {
    let tmp = tempfile::tempdir().unwrap();
    let inner_dir = tmp.path().join("inner_src");
    let inner_payload = deterministic_payload(0xCAFE_1234_5678_9ABC, 18_000);
    let pw = "Nested7zPass#2026";
    let inner_vols = create_7z_volumes(
        &[("nested_movie.mkv", &inner_payload)],
        &inner_dir,
        "inner",
        4096,
        Some(pw),
        true,
    )
    .unwrap();
    assert!(inner_vols.len() >= 4);

    let inner_entries_owned = read_named_files(&inner_vols);
    let inner_entries: Vec<(&str, &[u8])> = inner_entries_owned
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();

    // Pack the nested `.7z.001..N` volumes inside an outer single-volume `.7z` archive.
    let outer_dir = tmp.path().join("outer_src");
    let outer_vols =
        create_7z_volumes(&inner_entries, &outer_dir, "outer", 0, None, false).unwrap();
    let outer_raw = std::fs::read(&outer_vols[0]).unwrap();
    let (nzb_xml, bodies) = NzbFixtureBuilder::new("nested")
        .file("outer.7z", &outer_raw, outer_raw.len().max(1))
        .build()
        .into_xml_and_bodies();

    let srv = MockNntpTestServer::spawn(bodies).await;
    let eng = TestEngine::at(tmp.path().join("data"))
        .server(&srv, 2)
        .configure(|c| c.recursive_unpack = true)
        .build();

    let nzo_id = eng
        .add_and_run_idle(
            "nested_7z.nzb",
            &nzb_xml,
            AddJobOptions {
                name: Some("Nested7z".into()),
                password: Some(pw.into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await;
    let (_, final_dir) = eng.assert_published(&nzo_id);
    assert_eq!(
        std::fs::read(final_dir.join("nested_movie.mkv")).unwrap(),
        inner_payload
    );
    assert!(!final_dir.join("outer.7z").exists());
    for (name, _) in &inner_entries_owned {
        assert!(
            !final_dir.join(name).exists(),
            "nested 7z source volume {name} must be deleted after recursive unpack"
        );
    }
}

#[tokio::test]
async fn test_password_fallback_to_nzb_meta_when_filename_password_is_wrong() {
    let tmp = tempfile::tempdir().unwrap();
    let payload = deterministic_payload(0x7001_0001, 10_240);
    let real_pw = "RealMetaPass#7";
    let (_, nzb_xml, srv) = spawn_7z_password_fixture(
        &tmp.path().join("src"),
        "metafb",
        &[("movie.mkv", &payload)],
        4096,
        Some(real_pw),
        true,
        Some(real_pw),
    )
    .await;

    let eng = engine_for_7z(tmp.path().join("data"), &srv, EncryptedArchivePolicy::Pause);
    let nzo_id = eng
        .add_nzb(
            "Release{{WrongFilenamePass}}.nzb",
            &nzb_xml,
            AddJobOptions {
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(
        eng.job(&nzo_id).password.as_deref(),
        Some("WrongFilenamePass"),
        "higher-precedence filename password should populate job.password initially"
    );

    eng.run_until_idle().await.unwrap();
    let (_, final_dir) = eng.assert_published(&nzo_id);
    assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);
}

#[tokio::test]
async fn test_indexer_header_password_persists_across_restart_and_falls_back() {
    let tmp = tempfile::tempdir().unwrap();
    let payload = deterministic_payload(0x7002_0002, 10_240);
    let header_pw = "HeaderSurvivesRestart#9";
    let (_, nzb_xml, srv) = spawn_7z_password_fixture(
        &tmp.path().join("src"),
        "hdrpw",
        &[("movie.mkv", &payload)],
        4096,
        Some(header_pw),
        true,
        None,
    )
    .await;

    let data_dir = tmp.path().join("data");
    let nzo_id = {
        let eng1 = engine_for_7z(&data_dir, &srv, EncryptedArchivePolicy::Pause);
        let nzo_id = eng1
            .add_nzb(
                "Release{{WrongFilenamePass}}.nzb",
                &nzb_xml,
                AddJobOptions {
                    indexer_header_pw: Some(header_pw.into()),
                    priority: Some(Priority::Paused),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await;
        let initial = eng1.job(&nzo_id);
        assert_eq!(initial.status, JobStatus::Paused);
        assert_eq!(initial.password.as_deref(), Some("WrongFilenamePass"));
        assert_eq!(
            eng1.store
                .get_job_indexer_password(&nzo_id)
                .unwrap()
                .as_deref(),
            Some(header_pw)
        );
        nzo_id
    };

    // Brand-new engine instance backed by the same StateStore (empty in-memory HashMap).
    let eng2 = engine_for_7z(&data_dir, &srv, EncryptedArchivePolicy::Pause);
    let _ = eng2.queue_repair();
    assert!(
        eng2.indexer_passwords.lock().is_empty(),
        "restarted engine must start with an empty in-memory indexer_passwords map"
    );
    eng2.change_job_priority(&nzo_id, Priority::Normal).unwrap();
    assert!(eng2.resume_job_async(&nzo_id).await.unwrap());
    eng2.run_until_idle().await.unwrap();

    let (_, final_dir) = eng2.assert_published(&nzo_id);
    assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);
}

#[tokio::test]
async fn test_whitespace_padded_password_extracts_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let padded_pw = " pad secret ";

    for (seed, stem, nzb_name, meta_pw, manual_pw) in [
        (
            0x7003_0001,
            "padmeta",
            "PaddedMeta.nzb",
            Some(padded_pw),
            None,
        ),
        (
            0x7003_0002,
            "padmanual",
            "PaddedManual.nzb",
            None,
            Some(padded_pw),
        ),
    ] {
        let payload = deterministic_payload(seed, 10_240);
        let (_, nzb_xml, srv) = spawn_7z_password_fixture(
            &tmp.path().join(format!("src_{stem}")),
            stem,
            &[("movie.mkv", &payload)],
            4096,
            Some(padded_pw),
            true,
            meta_pw,
        )
        .await;
        let eng = engine_for_7z(
            tmp.path().join(format!("data_{stem}")),
            &srv,
            EncryptedArchivePolicy::Pause,
        );
        let nzo_id = eng
            .add_and_run_idle(
                nzb_name,
                &nzb_xml,
                AddJobOptions {
                    password: manual_pw.map(str::to_string),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await;
        let (_, final_dir) = eng.assert_published(&nzo_id);
        assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);
    }
}

#[tokio::test]
async fn test_7z_wrong_password_delete_mode_does_not_publish_or_delete_archives() {
    let real_pw = "DeleteSafeReal#42";
    let wrong_pw = "DeleteSafeWrong#00";

    for encrypt_header in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let payload = deterministic_payload(
            if encrypt_header {
                0x7004_0002
            } else {
                0x7004_0001
            },
            10_240,
        );
        let stem = if encrypt_header {
            "delsafe_enc_hdr"
        } else {
            "delsafe_plain_hdr"
        };
        let (vols, nzb_xml, srv) = spawn_7z_password_fixture(
            &tmp.path().join("src"),
            stem,
            &[("movie.mkv", &payload)],
            4096,
            Some(real_pw),
            encrypt_header,
            None,
        )
        .await;
        let orig_vols: Vec<(std::ffi::OsString, Vec<u8>)> = vols
            .iter()
            .map(|p| {
                (
                    p.file_name().unwrap().to_os_string(),
                    std::fs::read(p).unwrap(),
                )
            })
            .collect();

        // 1. Delete mode + Ignore policy + keep_broken_archives=true with wrong password:
        //    must FAIL without publishing anything or deleting source `.7z.*` archives.
        let eng_ignore = TestEngine::at(tmp.path().join("data_ignore"))
            .default_pp(PostProcessLevel::Delete)
            .server(&srv, 2)
            .configure(|c| {
                c.pause_on_pwrar = EncryptedArchivePolicy::Ignore;
                c.keep_broken_archives = true;
            })
            .build();
        let id_ignore = eng_ignore
            .add_and_run_idle(
                &format!("{stem}_ignore.nzb"),
                &nzb_xml,
                AddJobOptions {
                    password: Some(wrong_pw.into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await;
        let failed = eng_ignore.assert_failed(&id_ignore);
        assert!(!failed.published);
        assert!(failed.final_dir.is_none());
        assert!(
            std::fs::read_dir(eng_ignore.complete_dir())
                .unwrap()
                .next()
                .is_none(),
            "complete_dir must stay empty on wrong-password failure"
        );
        assert!(
            !failed
                .work_dir
                .join(format!("_UNPACK_{id_ignore}"))
                .exists(),
            "_UNPACK_ staging dir must be removed on wrong-password failure"
        );
        for (name, bytes) in &orig_vols {
            let work_vol = failed.work_dir.join(name);
            assert!(
                work_vol.is_file(),
                "Delete mode must not delete source volume {} on wrong password",
                name.to_string_lossy()
            );
            assert_eq!(std::fs::read(&work_vol).unwrap(), *bytes);
        }

        // 2. Delete mode + Pause policy with wrong password:
        //    must PAUSE with all source volumes intact, then recover cleanly once given real_pw.
        let eng_pause = engine_for_7z(
            tmp.path().join("data_pause"),
            &srv,
            EncryptedArchivePolicy::Pause,
        );
        let id_pause = eng_pause
            .add_and_run_idle(
                &format!("{stem}_pause.nzb"),
                &nzb_xml,
                AddJobOptions {
                    password: Some(wrong_pw.into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await;
        let paused = eng_pause.job(&id_pause);
        assert_eq!(
            paused.status,
            JobStatus::Paused,
            "encrypt_header={encrypt_header}: wrong password must pause under Pause policy"
        );
        assert!(!paused.published);
        assert!(paused.final_dir.is_none());
        assert!(
            std::fs::read_dir(eng_pause.complete_dir())
                .unwrap()
                .next()
                .is_none(),
            "complete_dir must stay empty while paused on wrong password"
        );
        for (name, bytes) in &orig_vols {
            let work_vol = paused.work_dir.join(name);
            assert!(
                work_vol.is_file(),
                "Delete mode must keep source volume {} intact while paused",
                name.to_string_lossy()
            );
            assert_eq!(std::fs::read(&work_vol).unwrap(), *bytes);
        }

        eng_pause
            .change_job_options(&id_pause, None, None, None, Some(real_pw.into()))
            .unwrap();
        assert!(eng_pause.resume_job_async(&id_pause).await.unwrap());
        eng_pause.run_until_idle().await.unwrap();
        let (_, final_dir) = eng_pause.assert_published(&id_pause);
        assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);
        for (name, _) in &orig_vols {
            assert!(
                !final_dir.join(name).exists(),
                "Delete mode must omit source volume {} after successful unpack",
                name.to_string_lossy()
            );
        }
    }
}
