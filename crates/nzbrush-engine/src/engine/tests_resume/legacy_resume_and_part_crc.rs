use super::*;
use nzbrush_core::archive::create_7z_volumes;
use nzbrush_core::config::EncryptedArchivePolicy;
use nzbrush_core::par2::{compute_file_prefix_16k_md5, create_par2_set};
use nzbrush_core::state::{PostProcCheckpoint, PostProcCheckpointFile};
use nzbrush_core::yenc::encode_yenc;

fn open_paused_pw_engine(data_dir: &Path, srv: &MockNntpTestServer) -> TestEngine {
    TestEngine::at(data_dir)
        .default_pp(PostProcessLevel::Delete)
        .server(srv, 2)
        .configure(|c| c.pause_on_pwrar = EncryptedArchivePolicy::Pause)
        .build()
}

#[tokio::test]
async fn legacy_resume_does_not_skip_missing_unprotected_nzb_file() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    let payload_a = deterministic_payload(0xBEEF_0001, 16_384);
    let payload_b = deterministic_payload(0xBEEF_0002, 8_192);

    let real_pw = "RealExtrasPass#2026";
    let wrong_pw = "WrongExtrasPass#0000";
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
    let base_par2 = par2_paths
        .iter()
        .find(|p| p.file_name().and_then(|n| n.to_str()) == Some("release.par2"))
        .expect("base release.par2 must exist")
        .clone();
    let base_par2_len = std::fs::metadata(&base_par2).unwrap().len() as usize;

    let meta_par2_paths = create_par2_set(
        std::slice::from_ref(&base_par2),
        &src_dir,
        "meta",
        1024,
        &[],
    )
    .unwrap();

    let mut extras_bytes = b"Release notes and metadata for legacy resume test\n".to_vec();
    extras_bytes.resize(base_par2_len.max(extras_bytes.len()), b'X');
    assert_eq!(extras_bytes.len(), base_par2_len);

    let mut entries = read_named_files(&par2_paths);
    entries.extend(read_named_files(&meta_par2_paths));
    for (idx, vp) in vols.iter().enumerate() {
        entries.push((
            format!("obf_{:04}.dat", idx + 1),
            std::fs::read(vp).unwrap(),
        ));
    }
    entries.push(("extras.txt".into(), extras_bytes.clone()));

    let (nzb_xml, bodies) = build_named_files_nzb("rel", &entries);
    let srv = MockNntpTestServer::spawn(bodies).await;
    let data_dir = tmp.path().join("data");

    let nzo_id = {
        let eng1 = open_paused_pw_engine(&data_dir, &srv);
        let nzo_id = eng1
            .add_and_run_idle(
                "obf_with_extras.nzb",
                &nzb_xml,
                AddJobOptions {
                    name: Some("ObfWithExtras".into()),
                    password: Some(wrong_pw.into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await;

        let paused = eng1.job(&nzo_id);
        assert_eq!(paused.status, JobStatus::Paused);
        assert!(paused.work_dir.join("release.7z.001").is_file());
        assert!(paused.work_dir.join("extras.txt").is_file());

        revert_to_legacy_obf_state(&eng1, &nzo_id, vols.len());
        std::fs::remove_file(paused.work_dir.join("extras.txt")).unwrap();
        nzo_id
    };

    let fetches_before = srv.body_calls();
    assert!(fetches_before > 0);

    let eng2 = open_paused_pw_engine(&data_dir, &srv);
    let _ = eng2.queue_repair();
    eng2.change_job_options(&nzo_id, None, None, None, Some(real_pw.into()))
        .unwrap();
    assert!(eng2.resume_job_async(&nzo_id).await.unwrap());
    assert_eq!(
        eng2.job(&nzo_id).status,
        JobStatus::Queued,
        "missing unprotected extras.txt must NOT jump directly to Verifying"
    );

    eng2.run_until_idle().await.unwrap();
    let (_, final_dir) = eng2.assert_published(&nzo_id);

    assert_eq!(
        srv.body_calls(),
        fetches_before + 1,
        "must re-fetch ONLY the 1 missing unprotected file (extras.txt), not the intact PAR2-renamed 7z volumes"
    );
    let perf = eng2
        .assert_history_completed(&nzo_id)
        .perf_telemetry
        .unwrap();
    assert_eq!(
        perf.tail.unwrap().session_bytes,
        Some(extras_bytes.len() as u64),
        "replacing a missing file is a real transfer even when net progress is zero"
    );
    for (fname, expected) in [
        ("video.mkv", payload_a.as_slice()),
        ("audio.flac", payload_b.as_slice()),
        ("extras.txt", extras_bytes.as_slice()),
    ] {
        assert_eq!(std::fs::read(final_dir.join(fname)).unwrap(), expected);
    }
}

#[test]
fn postproc_checkpoint_validates_known_stages() {
    let tmp = tempfile::tempdir().unwrap();
    let fpath = tmp.path().join("sample.7z.001");
    std::fs::write(&fpath, b"checkpoint payload bytes").unwrap();
    let (file_len, prefix_16k_md5) = compute_file_prefix_16k_md5(&fpath).unwrap();
    let make_cp = |stage: &str| PostProcCheckpoint {
        stage: stage.into(),
        verified_ok: true,
        files: vec![PostProcCheckpointFile {
            relative_path: "sample.7z.001".into(),
            file_len,
            prefix_16k_md5,
        }],
    };

    for (stage, expected) in [
        ("unpack", true),
        ("cleanup", true),
        ("unwanted_ext", true),
        ("unknown_stage", false),
        ("", false),
    ] {
        assert_eq!(
            checkpoint::verify_postproc_checkpoint(tmp.path(), &make_cp(stage)),
            expected
        );
    }
}

#[tokio::test]
async fn concurrent_retry_while_resume_completes_does_not_requeue_or_delete_history() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    let payload = deterministic_payload(0x1122_3344_5566_7788, 12_288);
    let real_pw = "ConcurrentRacePass#1";
    let wrong_pw = "ConcurrentRaceWrong#0";
    let vols = create_7z_volumes(
        &[("movie.mkv", &payload)],
        &src_dir,
        "race",
        4096,
        Some(real_pw),
        true,
    )
    .unwrap();
    let par2_paths = create_par2_set(&vols, &src_dir, "race", 2048, &[]).unwrap();

    let mut entries = read_named_files(&par2_paths);
    entries.extend(read_named_files(&vols));
    let (nzb_xml, bodies) = build_named_files_nzb("race", &entries);
    let srv = MockNntpTestServer::spawn(bodies).await;

    let eng = open_paused_pw_engine(&tmp.path().join("data"), &srv);
    let nzo_id = eng
        .add_and_run_idle(
            "race.nzb",
            &nzb_xml,
            AddJobOptions {
                name: Some("RaceRelease".into()),
                password: Some(wrong_pw.into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(eng.job(&nzo_id).status, JobStatus::Paused);

    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    *eng.retry_pre_apply_hook.lock() = Some(Arc::clone(&barrier));
    let retry_task = tokio::spawn({
        let eng = Arc::clone(&*eng);
        let nzo_id = nzo_id.clone();
        async move {
            eng.retry_job_async(&nzo_id, None, Some(real_pw.into()))
                .await
        }
    });

    let wait = nzbrush_test_support::Poll::within(std::time::Duration::from_millis(1000));
    while !wait.expired() {
        if eng.retry_pre_apply_hook.lock().is_none() {
            break;
        }
        wait.retry().await;
    }
    assert!(
        eng.retry_pre_apply_hook.lock().is_none(),
        "retry task must reach pre-apply barrier"
    );

    eng.change_job_options(&nzo_id, None, None, None, Some(real_pw.into()))
        .unwrap();
    assert!(eng.resume_job_async(&nzo_id).await.unwrap());
    eng.run_until_idle().await.unwrap();

    let (_, final_dir) = eng.assert_published(&nzo_id);
    assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);
    assert_eq!(eng.list_history(false, false, None, None).unwrap().len(), 1);

    barrier.wait().await;
    let retry_outcome = retry_task.await.unwrap().unwrap();
    assert!(
        matches!(retry_outcome, RetryOutcome::Refused(_)),
        "concurrent Retry after completion must be Refused, got {retry_outcome:?}"
    );

    eng.assert_published(&nzo_id);
    let history = eng.list_history(false, false, None, None).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].nzo_id, nzo_id);
    assert_eq!(history[0].status, "Completed");
    assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);

    assert!(eng
        .store
        .reset_missing_segments_for_retry(&nzo_id, None)
        .is_err());
    let parsed = parse_nzb(nzb_xml.as_bytes(), false).unwrap().document;
    assert!(eng.store.merge_retry_nzb(&nzo_id, &parsed).is_err());
    eng.assert_published(&nzo_id);
    assert_eq!(eng.list_history(false, false, None, None).unwrap().len(), 1);
}

#[tokio::test]
async fn legacy_resume_re_fetches_missing_par2_index_and_allows_same_set_substitute() {
    #[derive(Clone, Copy)]
    enum MissingPar2Case {
        MissingIndexWithCorruptFile,
        SubstitutedBySameSetRecoveryVolume,
    }

    for case in [
        MissingPar2Case::MissingIndexWithCorruptFile,
        MissingPar2Case::SubstitutedBySameSetRecoveryVolume,
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();

        let archive_payload = deterministic_payload(0xAAAA_0001, 10_000);
        let file_b_orig = deterministic_payload(0xBBBB_0002, 24_576);
        let real_pw = "TwoPar2Pass#2026";
        let wrong_pw = "TwoPar2Wrong#0000";

        let vols_a = create_7z_volumes(
            &[("video.mkv", &archive_payload)],
            &src_dir,
            "set_a",
            4096,
            Some(real_pw),
            true,
        )
        .unwrap();
        let file_b_path = src_dir.join("companion_b.bin");
        std::fs::write(&file_b_path, &file_b_orig).unwrap();

        let par2_a = create_par2_set(&vols_a, &src_dir, "set_a", 2048, &[]).unwrap();
        let par2_b = create_par2_set(
            std::slice::from_ref(&file_b_path),
            &src_dir,
            "set_b",
            2048,
            &[(0, 4)],
        )
        .unwrap();

        let mut all_paths: Vec<PathBuf> = Vec::new();
        all_paths.extend(par2_a);
        all_paths.extend(par2_b.iter().cloned());
        all_paths.extend(vols_a);
        all_paths.push(file_b_path);

        let entries = read_named_files(&all_paths);
        let (nzb_xml, bodies) = build_named_files_nzb("twopar", &entries);
        let srv = MockNntpTestServer::spawn(bodies).await;
        let data_dir = tmp.path().join("data");

        let nzo_id = {
            let eng1 = open_paused_pw_engine(&data_dir, &srv);
            let nzo_id = eng1
                .add_and_run_idle(
                    "two_par2.nzb",
                    &nzb_xml,
                    AddJobOptions {
                        name: Some("TwoPar2Release".into()),
                        password: Some(wrong_pw.into()),
                        pp: Some(PostProcessLevel::Delete),
                        ..Default::default()
                    },
                )
                .await;
            let paused = eng1.job(&nzo_id);
            assert_eq!(paused.status, JobStatus::Paused);

            eng1.store.clear_postproc_checkpoint(&nzo_id).unwrap();
            std::fs::remove_file(paused.work_dir.join("set_b.par2")).unwrap();
            let mut corrupt_b = file_b_orig.clone();
            match case {
                MissingPar2Case::MissingIndexWithCorruptFile => {
                    for b in &mut corrupt_b[..64] {
                        *b ^= 0xFF;
                    }
                }
                MissingPar2Case::SubstitutedBySameSetRecoveryVolume => {
                    let rec_src = par2_b
                        .iter()
                        .find(|p| p.file_name().unwrap().to_str().unwrap().contains(".vol"))
                        .unwrap();
                    std::fs::copy(rec_src, paused.work_dir.join(rec_src.file_name().unwrap()))
                        .unwrap();
                    for b in &mut corrupt_b[18_000..18_064] {
                        *b ^= 0xAA;
                    }
                }
            }
            std::fs::write(paused.work_dir.join("companion_b.bin"), &corrupt_b).unwrap();
            nzo_id
        };

        let fetches_before = srv.body_calls();
        let eng2 = open_paused_pw_engine(&data_dir, &srv);
        let _ = eng2.queue_repair();
        eng2.change_job_options(&nzo_id, None, None, None, Some(real_pw.into()))
            .unwrap();
        assert!(eng2.resume_job_async(&nzo_id).await.unwrap());

        let expected_status = match case {
            MissingPar2Case::MissingIndexWithCorruptFile => JobStatus::Queued,
            MissingPar2Case::SubstitutedBySameSetRecoveryVolume => JobStatus::Verifying,
        };
        assert_eq!(eng2.job(&nzo_id).status, expected_status);

        eng2.run_until_idle().await.unwrap();
        let (_, final_dir) = eng2.assert_published(&nzo_id);
        assert_eq!(
            std::fs::read(final_dir.join("video.mkv")).unwrap(),
            archive_payload
        );
        assert_eq!(
            std::fs::read(final_dir.join("companion_b.bin")).unwrap(),
            file_b_orig,
            "corrupted companion_b.bin must NEVER be published unverified/unrepaired"
        );

        let fetches_after = srv.body_calls();
        match case {
            MissingPar2Case::MissingIndexWithCorruptFile => {
                assert!(fetches_after > fetches_before);
            }
            MissingPar2Case::SubstitutedBySameSetRecoveryVolume => {
                assert_eq!(fetches_after, fetches_before);
            }
        }
    }
}

#[tokio::test]
async fn test_restart_and_config_change_preserve_unverified_part_crc_enforcement() {
    const SEG_LEN: usize = 4096;
    const NUM_SEGS: usize = 6;

    #[derive(Clone, Copy, Debug)]
    enum ResumePath {
        NoRestart,
        GracefulRestart,
        CrashReconcile,
        ConfigChangeDirectWrite,
        ConfigChangeCacheLimit,
    }

    let make_custom_file_crc_yenc = |chunk: &[u8],
                                     total_len: usize,
                                     fname: &str,
                                     sidx: usize,
                                     num_segs: usize,
                                     file_crc: Option<u32>|
     -> Vec<u8> {
        let start = sidx * SEG_LEN;
        let end = start + chunk.len();
        encode_yenc(
            chunk,
            fname,
            128,
            Some((
                (sidx + 1) as u32,
                num_segs as u32,
                (start + 1) as u64,
                end as u64,
                total_len as u64,
                file_crc,
            )),
        )
    };

    let strip_yend_pcrc32 = |yenc: &[u8]| -> Vec<u8> {
        let needle = b"=yend ";
        let pos = yenc
            .windows(needle.len())
            .rposition(|w| w == needle)
            .expect("encoded yEnc article must contain =yend trailer");
        let trailer = std::str::from_utf8(&yenc[pos..]).expect("=yend trailer must be ASCII");
        let has_crlf = trailer.ends_with("\r\n");
        let trimmed = trailer.trim_end_matches(['\r', '\n']);
        let mut removed = false;
        let kept: Vec<&str> = trimmed
            .split(' ')
            .filter(|tok| {
                if tok.starts_with("pcrc32=") {
                    removed = true;
                    false
                } else {
                    true
                }
            })
            .collect();
        assert!(
            removed,
            "expected pcrc32= token in =yend trailer: {trailer:?}"
        );
        let mut out = yenc[..pos].to_vec();
        out.extend_from_slice(kept.join(" ").as_bytes());
        out.extend_from_slice(if has_crlf { b"\r\n" } else { b"\n" });
        out
    };

    fn assert_persisted_mid_download(tag: &str, eng: &TestEngine, nzo_id: &str) {
        let verified = eng.store.get_verified_segments_for_file(nzo_id, 0).unwrap();
        assert!(
            verified.len() >= 3 && verified.len() < NUM_SEGS,
            "{tag}: expected 3..{NUM_SEGS} persisted segments before resume, got {}",
            verified.len()
        );
        assert!(
            verified.iter().any(|s| s.seg_number == 1),
            "{tag}: seg 0 (part 1) must be persisted before interruption"
        );
        assert!(
            !verified.iter().any(|s| s.seg_number == NUM_SEGS as u32),
            "{tag}: final seg (part {NUM_SEGS}) must not finish before resume"
        );
    }

    async fn run_case(
        tag: &str,
        nzb_xml: &str,
        bodies: HashMap<String, Vec<u8>>,
        gate_mid: &str,
        path: ResumePath,
        expect_complete: bool,
        expected_bytes: &[u8],
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let srv = if matches!(path, ResumePath::NoRestart) {
            MockNntpTestServer::spawn(bodies).await
        } else {
            MockNntpTestServer::builder(bodies)
                .gate_mid(gate_mid)
                .spawn()
                .await
        };
        let open_eng = || {
            TestEngine::at(&data_dir)
                .default_pp(PostProcessLevel::Delete)
                .serial_server(&srv)
                .direct_write(true)
                .direct_unpack(false)
                .build()
        };

        let (done, complete_dir) = match path {
            ResumePath::NoRestart => {
                let eng = open_eng();
                let nzo_id = eng
                    .add_simple_and_run_idle(
                        &format!("{tag}.nzb"),
                        nzb_xml,
                        &format!("Case_{tag}"),
                        PostProcessLevel::Delete,
                    )
                    .await;
                let done = eng.job(&nzo_id);
                let complete_dir = eng.complete_dir().to_path_buf();
                eng.request_shutdown();
                (done, complete_dir)
            }
            ResumePath::GracefulRestart | ResumePath::CrashReconcile => {
                let is_graceful = matches!(path, ResumePath::GracefulRestart);
                let nzo_id = {
                    let eng1 = open_eng();
                    let nzo_id = eng1
                        .add_nzb_simple(
                            &format!("{tag}.nzb"),
                            nzb_xml,
                            &format!("Case_{tag}"),
                            PostProcessLevel::Delete,
                        )
                        .await;
                    let dl_task = tokio::spawn({
                        let eng1 = Arc::clone(&*eng1);
                        async move {
                            let _ = eng1.process_next_job().await;
                        }
                    });

                    tokio::time::timeout(Duration::from_secs(5), srv.wait_for_hit(gate_mid))
                        .await
                        .unwrap_or_else(|_| panic!("{tag}: engine 1 must reach gated seg 3"));

                    eng1.request_shutdown();
                    srv.release_all();
                    dl_task.await.unwrap();

                    let mid_job = eng1.job(&nzo_id);
                    assert!(
                        !matches!(mid_job.status, JobStatus::Completed | JobStatus::Failed),
                        "{tag}: job must remain incomplete after mid-download shutdown, got {:?}",
                        mid_job.status
                    );
                    assert_persisted_mid_download(tag, &eng1, &nzo_id);

                    let (clean_files, par2_snap) =
                        eng1.store.take_clean_restart_state(&nzo_id).unwrap();
                    assert!(
                        clean_files.values().any(|r| {
                            r.filename == "x.bin"
                                && !r.completed
                                && r.verified_segment_count >= 3
                                && r.verified_segment_count < NUM_SEGS
                        }),
                        "{tag}: expected persisted clean_restart_files checkpoint row for x.bin, got {clean_files:?}"
                    );
                    if is_graceful {
                        let recs: Vec<_> = clean_files.into_values().collect();
                        eng1.store
                            .save_clean_restart_state(&nzo_id, &recs, par2_snap.as_deref())
                            .unwrap();
                    } else {
                        eng1.store.clear_clean_restart_state(&nzo_id).unwrap();
                    }
                    nzo_id
                };

                let eng2 = open_eng();
                assert!(eng2.run_until_idle().await.unwrap() > 0);
                let done = eng2.job(&nzo_id);
                let reads = eng2
                    .limiter
                    .metrics
                    .total_bytes_read
                    .load(Ordering::Relaxed);
                if is_graceful {
                    assert_eq!(reads, 0, "{tag}: graceful restart must have 0 disk reads");
                } else {
                    assert!(
                        reads >= (3 * SEG_LEN) as u64,
                        "{tag}: crash recovery must read persisted segments; got {reads}"
                    );
                }
                let complete_dir = eng2.complete_dir().to_path_buf();
                eng2.request_shutdown();
                (done, complete_dir)
            }
            ResumePath::ConfigChangeDirectWrite | ResumePath::ConfigChangeCacheLimit => {
                let eng = open_eng();
                let nzo_id = eng
                    .add_nzb_simple(
                        &format!("{tag}.nzb"),
                        nzb_xml,
                        &format!("Case_{tag}"),
                        PostProcessLevel::Delete,
                    )
                    .await;
                let dl_task = tokio::spawn({
                    let eng = Arc::clone(&*eng);
                    async move {
                        let _ = eng.process_next_job().await;
                    }
                });

                tokio::time::timeout(Duration::from_secs(5), srv.wait_for_hit(gate_mid))
                    .await
                    .unwrap_or_else(|_| panic!("{tag}: engine must reach gated seg 3"));

                assert!(eng.pause_job(&nzo_id).unwrap());
                srv.release_all();
                dl_task.await.unwrap();

                assert_eq!(eng.job(&nzo_id).status, JobStatus::Paused);
                assert_persisted_mid_download(tag, &eng, &nzo_id);

                match path {
                    ResumePath::ConfigChangeDirectWrite => {
                        eng.update_config(|c| c.direct_write = !c.direct_write);
                    }
                    ResumePath::ConfigChangeCacheLimit => {
                        eng.update_config(|c| {
                            c.article_cache_limit_bytes =
                                c.article_cache_limit_bytes.saturating_add(64 * 1024);
                        });
                    }
                    _ => unreachable!(),
                }

                assert!(eng.resume_job(&nzo_id).unwrap());
                assert!(eng.run_until_idle().await.unwrap() > 0);
                let done = eng.job(&nzo_id);
                assert_eq!(
                    eng.limiter.metrics.total_bytes_read.load(Ordering::Relaxed),
                    0,
                    "{tag}: config-change resume must use clean_memory_cache with 0 disk reads"
                );
                let complete_dir = eng.complete_dir().to_path_buf();
                eng.request_shutdown();
                (done, complete_dir)
            }
        };

        if expect_complete {
            assert_eq!(
                done.status,
                JobStatus::Completed,
                "{tag} ({path:?}): expected Completed: fail={:?}, stage_log={:?}",
                done.fail_message,
                done.stage_log
            );
            assert!(done.fail_message.is_empty());
            assert!(done.published);
            let final_dir = done.final_dir.expect("completed job must have final_dir");
            assert_eq!(
                std::fs::read(final_dir.join("x.bin")).unwrap(),
                expected_bytes
            );
        } else {
            assert_eq!(
                done.status,
                JobStatus::Failed,
                "{tag} ({path:?}): corrupt seg 0 without pcrc32= must FAIL: published={}, fail={:?}",
                done.published,
                done.fail_message
            );
            assert!(!done.published);
            assert!(done.final_dir.is_none());
            assert!(!done.fail_message.is_empty());
            assert!(
                !complete_dir.exists()
                    || std::fs::read_dir(&complete_dir).unwrap().next().is_none()
            );
        }
    }

    let x_data = deterministic_payload(0x5232_0020, NUM_SEGS * SEG_LEN);
    let x_crc = crc32fast::hash(&x_data);
    let part0_crc = crc32fast::hash(&x_data[..SEG_LEN]);
    let part1_crc = crc32fast::hash(&x_data[SEG_LEN..2 * SEG_LEN]);
    assert_ne!(part0_crc, part1_crc);
    assert_ne!(part1_crc, x_crc);

    #[derive(Clone, Copy)]
    enum FixtureVariant {
        CorruptSeg0NoPcrc,
        IntactSeg0NoPcrc,
        PerPartConflictingFileCrc,
        BadLastPartFileCrc,
        PrePauseConflictedFileCrc,
    }

    let build_variant = |tag: &str, variant: FixtureVariant| {
        let last_crc_override = match variant {
            FixtureVariant::BadLastPartFileCrc => Some(Some(x_crc ^ 0xA5A5_5A5A)),
            FixtureVariant::PrePauseConflictedFileCrc => Some(None),
            _ => None,
        };
        let mut spec = NzbFileSpec::new("x.bin", &x_data, SEG_LEN);
        if let Some(ov) = last_crc_override {
            spec = spec.last_part_file_crc(ov);
        }
        let (nzb_xml, mut bodies, file_mids) = NzbFixtureBuilder::new(tag)
            .add_file(spec)
            .build()
            .into_parts();
        assert_eq!(file_mids[0].len(), NUM_SEGS);

        match variant {
            FixtureVariant::CorruptSeg0NoPcrc => {
                let mut corrupt_seg0 = x_data[..SEG_LEN].to_vec();
                corrupt_seg0[17] ^= 0x01;
                let seg0_yenc = make_custom_file_crc_yenc(
                    &corrupt_seg0,
                    x_data.len(),
                    "x.bin",
                    0,
                    NUM_SEGS,
                    None,
                );
                bodies.insert(file_mids[0][0].clone(), strip_yend_pcrc32(&seg0_yenc));
            }
            FixtureVariant::IntactSeg0NoPcrc => {
                let seg0_yenc = make_custom_file_crc_yenc(
                    &x_data[..SEG_LEN],
                    x_data.len(),
                    "x.bin",
                    0,
                    NUM_SEGS,
                    None,
                );
                bodies.insert(file_mids[0][0].clone(), strip_yend_pcrc32(&seg0_yenc));
            }
            FixtureVariant::PerPartConflictingFileCrc => {
                for (sidx, mid) in file_mids[0].iter().enumerate() {
                    let chunk = &x_data[sidx * SEG_LEN..(sidx + 1) * SEG_LEN];
                    bodies.insert(
                        mid.clone(),
                        make_custom_file_crc_yenc(
                            chunk,
                            x_data.len(),
                            "x.bin",
                            sidx,
                            NUM_SEGS,
                            Some(crc32fast::hash(chunk)),
                        ),
                    );
                }
            }
            FixtureVariant::BadLastPartFileCrc => {}
            FixtureVariant::PrePauseConflictedFileCrc => {
                let seg0_yenc = make_custom_file_crc_yenc(
                    &x_data[..SEG_LEN],
                    x_data.len(),
                    "x.bin",
                    0,
                    NUM_SEGS,
                    Some(part0_crc),
                );
                bodies.insert(file_mids[0][0].clone(), strip_yend_pcrc32(&seg0_yenc));
                bodies.insert(
                    file_mids[0][1].clone(),
                    make_custom_file_crc_yenc(
                        &x_data[SEG_LEN..2 * SEG_LEN],
                        x_data.len(),
                        "x.bin",
                        1,
                        NUM_SEGS,
                        Some(part1_crc),
                    ),
                );
            }
        }
        (nzb_xml, bodies, file_mids[0][3].clone())
    };

    let all_cases = [
        // Subcases 1..=4: corrupt seg 0 without `pcrc32=` -> MUST FAIL across all resume paths.
        (
            "r20p3_sub1_baseline",
            FixtureVariant::CorruptSeg0NoPcrc,
            ResumePath::NoRestart,
            false,
        ),
        (
            "r20p3_sub2_graceful",
            FixtureVariant::CorruptSeg0NoPcrc,
            ResumePath::GracefulRestart,
            false,
        ),
        (
            "r20p3_sub3_crash",
            FixtureVariant::CorruptSeg0NoPcrc,
            ResumePath::CrashReconcile,
            false,
        ),
        (
            "r20p3_sub4_cfg_dw",
            FixtureVariant::CorruptSeg0NoPcrc,
            ResumePath::ConfigChangeDirectWrite,
            false,
        ),
        (
            "r20p3_sub4_cfg_cache",
            FixtureVariant::CorruptSeg0NoPcrc,
            ResumePath::ConfigChangeCacheLimit,
            false,
        ),
        // Subcase 5: positive control with intact seg 0 without `pcrc32=` -> MUST Complete.
        (
            "r20p3_sub5_intact_graceful",
            FixtureVariant::IntactSeg0NoPcrc,
            ResumePath::GracefulRestart,
            true,
        ),
        (
            "r20p3_sub5_intact_crash",
            FixtureVariant::IntactSeg0NoPcrc,
            ResumePath::CrashReconcile,
            true,
        ),
        (
            "r20p3_sub5_intact_cfg_dw",
            FixtureVariant::IntactSeg0NoPcrc,
            ResumePath::ConfigChangeDirectWrite,
            true,
        ),
        // Subcase 6a (`z_pc1`): all segments have valid `pcrc32=` + conflicting per-part `crc32=`.
        (
            "r20p3_sub6_zpc1_graceful",
            FixtureVariant::PerPartConflictingFileCrc,
            ResumePath::GracefulRestart,
            true,
        ),
        (
            "r20p3_sub6_zpc1_crash",
            FixtureVariant::PerPartConflictingFileCrc,
            ResumePath::CrashReconcile,
            true,
        ),
        (
            "r20p3_sub6_zpc1_cfg_dw",
            FixtureVariant::PerPartConflictingFileCrc,
            ResumePath::ConfigChangeDirectWrite,
            true,
        ),
        // Subcase 6b (`y_bcrc`): all segments have valid `pcrc32=`, final seg has wrong `crc32=`.
        (
            "r20p3_sub6_ybcrc_graceful",
            FixtureVariant::BadLastPartFileCrc,
            ResumePath::GracefulRestart,
            true,
        ),
        (
            "r20p3_sub6_ybcrc_crash",
            FixtureVariant::BadLastPartFileCrc,
            ResumePath::CrashReconcile,
            true,
        ),
        (
            "r20p3_sub6_ybcrc_cfg_dw",
            FixtureVariant::BadLastPartFileCrc,
            ResumePath::ConfigChangeDirectWrite,
            true,
        ),
        // Subcase 6c (`declared_file_crc_conflicted` preservation across restart/config-change).
        (
            "r20p3_sub6_conflict_base",
            FixtureVariant::PrePauseConflictedFileCrc,
            ResumePath::NoRestart,
            true,
        ),
        (
            "r20p3_sub6_conflict_graceful",
            FixtureVariant::PrePauseConflictedFileCrc,
            ResumePath::GracefulRestart,
            true,
        ),
        (
            "r20p3_sub6_conflict_crash",
            FixtureVariant::PrePauseConflictedFileCrc,
            ResumePath::CrashReconcile,
            true,
        ),
        (
            "r20p3_sub6_conflict_cfg_dw",
            FixtureVariant::PrePauseConflictedFileCrc,
            ResumePath::ConfigChangeDirectWrite,
            true,
        ),
    ];

    for (tag, variant, path, expect_complete) in all_cases {
        let (nzb_xml, bodies, gate_mid) = build_variant(tag, variant);
        run_case(
            tag,
            &nzb_xml,
            bodies,
            &gate_mid,
            path,
            expect_complete,
            &x_data,
        )
        .await;
    }
}
