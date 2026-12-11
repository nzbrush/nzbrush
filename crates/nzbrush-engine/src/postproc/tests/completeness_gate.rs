use super::*;

#[tokio::test]
async fn completeness_gate_fails_uncovered_incomplete_file_and_respects_quick_check_ext_ignore() {
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::state::SegmentState;

    let tmp = tempfile::tempdir().unwrap();
    let x_bytes = vec![0x5Au8; 8192];
    let y_bytes = vec![0xA5u8; 8192];

    // (a) Uncovered `y.bin` with a missing segment fails post-processing even when `x.par2` passes.
    {
        let (cfg, store, mut job) = make_postproc_test_env(
            &tmp.path().join("uncovered_bin"),
            "uncovered_bin",
            &["x.bin", "y.bin", "x.par2"],
        );
        let x_path = job.work_dir.join("x.bin");
        let y_path = job.work_dir.join("y.bin");
        std::fs::write(&x_path, &x_bytes).unwrap();
        std::fs::write(&y_path, &y_bytes).unwrap();
        create_par2_set(std::slice::from_ref(&x_path), &job.work_dir, "x", 2048, &[]).unwrap();
        // Mark `x.bin` verified and `y.bin` missing its segment.
        store
            .mark_segments_verified_batch(&job.nzo_id, 0, &[(1, 0, 8192, 0)], 8192)
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(8192), None, true)
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            16_384,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("y.bin") && reason.contains("not covered by PAR2"),
                    "unexpected failure reason: {reason}"
                );
            }
            other => panic!("expected Failed for uncovered incomplete y.bin, got {other:?}"),
        }
    }

    // (b) Missing `.nfo` (ignored by default `quick_check_ext_ignore`) alongside intact `x.bin`
    //     completes when `quick_check_ext_ignore` includes `nfo`, and fails when cleared.
    for (tag, clear_ignore, expect_completed) in [
        ("nfo_ignored", false, true),
        ("nfo_not_ignored", true, false),
    ] {
        let (mut cfg, store, mut job) = make_postproc_test_env(
            &tmp.path().join(tag),
            tag,
            &["x.bin", "notes.nfo", "x.par2"],
        );
        if clear_ignore {
            cfg.quick_check_ext_ignore.clear();
        }
        let x_path = job.work_dir.join("x.bin");
        std::fs::write(&x_path, &x_bytes).unwrap();
        create_par2_set(std::slice::from_ref(&x_path), &job.work_dir, "x", 2048, &[]).unwrap();
        store
            .mark_segments_verified_batch(&job.nzo_id, 0, &[(1, 0, 8192, 0)], 8192)
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(8192), None, true)
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            8192,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        if expect_completed {
            match res {
                PostProcResult::Completed { final_dir, .. } => {
                    assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_bytes);
                }
                other => panic!("{tag}: expected Completed, got {other:?}"),
            }
        } else {
            match res {
                PostProcResult::Failed { reason, .. } => {
                    assert!(reason.contains("notes.nfo"), "{tag}: {reason}");
                }
                other => panic!("{tag}: expected Failed when ignore cleared, got {other:?}"),
            }
        }
    }
}

#[tokio::test]
async fn file_has_incomplete_assembly_and_step1b_rar5_rr_unit_coverage() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::rar_recovery::append_rar5_recovery_record;
    use nzbrush_core::state::{JobFileRecord, JobSegmentRecord, SegmentState};

    let make_file = |completed: bool| JobFileRecord {
        nzo_id: "nzo_inc_asm".into(),
        file_index: 0,
        filename: "y.bin".into(),
        subject: "\"y.bin\" yEnc (1/2)".into(),
        poster: "test@example.com".into(),
        post_date: 1_700_000_000,
        declared_bytes: 8192,
        actual_total_size: Some(12_288),
        declared_crc32: None,
        groups: vec!["alt.binaries.test".into()],
        is_par2: false,
        is_par2_recovery: false,
        deleted: false,
        completed,
    };
    let make_seg = |num: u32, state: SegmentState| JobSegmentRecord {
        nzo_id: "nzo_inc_asm".into(),
        file_index: 0,
        seg_number: num,
        message_id: format!("<inc_{num}@test>"),
        declared_bytes: 4096,
        state,
        offset: (state == SegmentState::Verified).then_some((num as u64 - 1) * 4096),
        decoded_len: (state == SegmentState::Verified).then_some(4096),
        crc32: None,
        attempts: 1,
    };

    // Truth table for `file_has_incomplete_assembly`.
    assert!(file_has_incomplete_assembly(
        &make_file(false),
        &[
            make_seg(1, SegmentState::Verified),
            make_seg(3, SegmentState::Verified),
        ]
    ));
    assert!(!file_has_incomplete_assembly(
        &make_file(true),
        &[
            make_seg(1, SegmentState::Verified),
            make_seg(2, SegmentState::Verified),
        ]
    ));
    assert!(!file_has_incomplete_assembly(&make_file(false), &[]));
    assert!(!file_has_incomplete_assembly(
        &make_file(false),
        &[
            make_seg(1, SegmentState::Pending),
            make_seg(2, SegmentState::Pending),
        ]
    ));
    assert!(!file_has_incomplete_assembly(
        &make_file(false),
        &[
            make_seg(1, SegmentState::Verified),
            make_seg(2, SegmentState::Missing),
        ]
    ));

    // Step 1b RAR5 RR triggers at `pp=Repair` when every listed segment is `Verified`
    // (`count_incomplete_segments == 0`) yet `completed == false` (omitted NZB segment hole).
    let tmp = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..(48 * 1024))
        .map(|i| ((i * 67 + 13) & 0xFF) as u8)
        .collect();
    let (cfg, store, mut job) = make_postproc_test_env(
        &tmp.path().join("rr5_step1b"),
        "rr5_step1b",
        &["rr.part1.rar", "rr.part2.rar"],
    );
    job.pp_level = PostProcessLevel::Repair;
    store.update_job(&job).unwrap();

    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        &job.work_dir,
        &["rr.part1.rar".to_string(), "rr.part2.rar".to_string()],
        false,
        None,
    )
    .unwrap();
    for v in &vols {
        append_rar5_recovery_record(v, 6).unwrap();
    }
    let intact_v2 = std::fs::read(&vols[1]).unwrap();
    let mut damaged_v2 = intact_v2.clone();
    damaged_v2[4096..8192].fill(0);
    std::fs::write(&vols[1], &damaged_v2).unwrap();

    let v1_len = std::fs::metadata(&vols[0]).unwrap().len();
    let v2_len = intact_v2.len() as u64;
    store
        .mark_segments_verified_batch(&job.nzo_id, 0, &[(1, 0, v1_len, 0)], v1_len)
        .unwrap();
    store
        .update_job_file_meta(&job.nzo_id, 0, Some(v1_len), None, true)
        .unwrap();
    // `rr.part2.rar` has all listed segments Verified, but `completed == false` (omitted NZB seg).
    store
        .mark_segments_verified_batch(&job.nzo_id, 1, &[(1, 0, 4096, 0)], 4096)
        .unwrap();
    store
        .update_job_file_meta(&job.nzo_id, 1, Some(v2_len), None, false)
        .unwrap();

    let res = run_post_processing(
        &cfg,
        &store,
        &mut job,
        "alt.binaries.test",
        1,
        10,
        v1_len + v2_len,
        None,
        None,
        None,
        &NoopPar2Fetcher,
        &FaultInjector::new(),
        Arc::new(AtomicBool::new(false)),
    )
    .await
    .unwrap();

    match res {
        PostProcResult::Completed { final_dir, .. } => {
            assert_eq!(
                std::fs::read(final_dir.join("rr.part2.rar")).unwrap(),
                intact_v2,
                "Step 1b must repair RAR5 RR volume with incomplete assembly at pp=Repair"
            );
        }
        other => panic!("expected Completed after Step 1b RAR5 RR repair, got {other:?}"),
    }
}

#[tokio::test]
async fn completeness_gate_blocks_incomplete_files_at_pp_download() {
    use nzbrush_core::config::Priority;
    use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::state::{JobSource, SegmentState};

    let tmp = tempfile::tempdir().unwrap();
    let orig: Vec<u8> = (0..12_288).map(|i| ((i * 59 + 19) & 0xFF) as u8).collect();

    let make_env = |tag: &str, file_specs: &[(&str, &[u32])]| {
        let base = tmp.path().join(tag);
        let cfg = Config::with_base_dir(&base);
        let work_dir = cfg.download_dir.join(tag);
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&cfg.complete_dir).unwrap();
        std::fs::create_dir_all(&cfg.admin_dir).unwrap();
        let store = Arc::new(StateStore::open(cfg.admin_dir.join("state.sqlite")).unwrap());
        let job = JobRecord {
            nzo_id: format!("nzo_{tag}"),
            name: tag.to_string(),
            source: JobSource {
                kind: "local".into(),
                origin: "test".into(),
                original_filename: Some(format!("{tag}.nzb")),
            },
            category: "Default".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Download,
            script: "None".into(),
            password: None,
            status: JobStatus::Verifying,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: format!("hash_{tag}"),
            failure_url: None,
            work_dir,
            final_dir: None,
            queue_order: 0,
            created_at: 1_700_000_000,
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
        let files: Vec<NzbFile> = file_specs
            .iter()
            .enumerate()
            .map(|(fidx, (fname, seg_nums))| NzbFile {
                poster: "t@e".into(),
                date: 1_700_000_000,
                subject: format!("\"{fname}\" yEnc (1/{})", seg_nums.len()),
                filename: (*fname).to_string(),
                groups: vec!["alt.binaries.test".into()],
                segments: seg_nums
                    .iter()
                    .map(|&snum| NzbSegment {
                        number: snum,
                        bytes: 4096,
                        message_id: format!("{tag}_f{fidx}_s{snum}@test"),
                    })
                    .collect(),
            })
            .collect();
        let nzb = NzbDocument {
            meta: NzbMeta::default(),
            files,
            content_hash: format!("hash_{tag}"),
        };
        store.insert_job(&job, &nzb).unwrap();
        (cfg, store, job)
    };

    // 1. Missing NNTP segment at `pp=Download` MUST fail even when PAR2 index + recovery exist,
    //    and MUST NOT repair, delete, or mutate files in `work_dir`.
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_missing_seg",
            &[
                ("x.bin", &[1, 2, 3]),
                ("x.par2", &[1]),
                ("x.vol0+4.par2", &[1]),
            ],
        );
        let x_path = job.work_dir.join("x.bin");
        std::fs::write(&x_path, &orig).unwrap();
        create_par2_set(
            std::slice::from_ref(&x_path),
            &job.work_dir,
            "x",
            2048,
            &[(0, 4)],
        )
        .unwrap();
        let mut damaged = orig.clone();
        damaged[4096..8192].fill(0);
        std::fs::write(&x_path, &damaged).unwrap();
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                0,
                &[(1, 0, 4096, 0), (3, 8192, 4096, 0)],
                8192,
            )
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 0, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(orig.len() as u64), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            orig.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("x.bin") && reason.contains("1/3 segments missing"),
                    "unexpected failure reason: {reason}"
                );
                assert_eq!(
                    std::fs::read(&x_path).unwrap(),
                    damaged,
                    "pp=Download must not mutate or repair x.bin"
                );
                assert!(job.work_dir.join("x.par2").is_file());
            }
            other => panic!("expected Failed at pp=Download for missing segment, got {other:?}"),
        }
    }

    // 2. Incomplete assembly (`!completed && all_listed_segs_verified`) at `pp=Download` MUST fail
    //    even when PAR2 files exist in `work_dir`, and preserve files untouched.
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_incomplete_asm",
            &[
                ("x.bin", &[1, 3]),
                ("x.par2", &[1]),
                ("x.vol0+4.par2", &[1]),
            ],
        );
        let x_path = job.work_dir.join("x.bin");
        std::fs::write(&x_path, &orig).unwrap();
        create_par2_set(
            std::slice::from_ref(&x_path),
            &job.work_dir,
            "x",
            2048,
            &[(0, 4)],
        )
        .unwrap();
        let mut damaged = orig.clone();
        damaged[4096..8192].fill(0);
        std::fs::write(&x_path, &damaged).unwrap();
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                0,
                &[(1, 0, 4096, 0), (3, 8192, 4096, 0)],
                8192,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(orig.len() as u64), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            orig.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("x.bin") && reason.contains("incomplete assembly"),
                    "unexpected failure reason: {reason}"
                );
                assert_eq!(
                    std::fs::read(&x_path).unwrap(),
                    damaged,
                    "pp=Download must not mutate x.bin on incomplete assembly"
                );
            }
            other => {
                panic!("expected Failed at pp=Download for incomplete assembly, got {other:?}")
            }
        }
    }

    // 3. At `pp=Download`, damaged duplicate `x.1.bin` alongside intact `x.bin` MUST FAIL without
    //    deleting or renaming either file (no repair/dup-cleanup mutations at `pp=Download`).
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_no_dup_mutation",
            &[("x.bin", &[1, 2, 3]), ("x.bin", &[1, 2, 3])],
        );
        let base_path = job.work_dir.join("x.bin");
        let dup_path = job.work_dir.join("x.1.bin");
        let mut damaged = orig.clone();
        damaged[4096..8192].fill(0);
        std::fs::write(&base_path, &orig).unwrap();
        std::fs::write(&dup_path, &damaged).unwrap();

        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                0,
                &[(1, 0, 4096, 0), (2, 4096, 4096, 0), (3, 8192, 4096, 0)],
                orig.len() as u64,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(orig.len() as u64), None, true)
            .unwrap();
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(1, 0, 4096, 0), (3, 8192, 4096, 0)],
                8192,
            )
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(orig.len() as u64), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            (orig.len() * 2) as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(reason.contains("x.1.bin"), "unexpected reason: {reason}");
                assert_eq!(std::fs::read(&base_path).unwrap(), orig);
                assert_eq!(
                    std::fs::read(&dup_path).unwrap(),
                    damaged,
                    "pp=Download must never delete or mutate duplicate files"
                );
            }
            other => panic!("expected Failed at pp=Download for damaged duplicate, got {other:?}"),
        }
    }

    // 4. Intact completed data file alongside missing ignored `.nfo` and missing `.par2`
    //    succeeds cleanly at `pp=Download`.
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_intact_ok",
            &[("x.bin", &[1, 2, 3]), ("notes.nfo", &[1]), ("x.par2", &[1])],
        );
        std::fs::write(job.work_dir.join("x.bin"), &orig).unwrap();
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                0,
                &[(1, 0, 4096, 0), (2, 4096, 4096, 0), (3, 8192, 4096, 0)],
                orig.len() as u64,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(orig.len() as u64), None, true)
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 2, &[(1, SegmentState::Missing, 1)])
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            orig.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), orig);
            }
            other => panic!("expected Completed at pp=Download for intact x.bin, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn completeness_gate_pp_download_obfuscated_par2_and_guards() {
    use nzbrush_core::config::Priority;
    use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::state::{JobSource, SegmentState};

    let tmp = tempfile::tempdir().unwrap();
    let orig: Vec<u8> = (0..(24 * 1024))
        .map(|i| ((i * 53 + 17) & 0xFF) as u8)
        .collect();

    // Generate a real multi-packet PAR2 recovery volume (> 20 KiB) in a scratch directory.
    let par2_src_dir = tmp.path().join("par2_src");
    std::fs::create_dir_all(&par2_src_dir).unwrap();
    let par2_target = par2_src_dir.join("x.bin");
    std::fs::write(&par2_target, &orig).unwrap();
    let generated_par2 = create_par2_set(
        std::slice::from_ref(&par2_target),
        &par2_src_dir,
        "x",
        4096,
        &[(0, 6)],
    )
    .unwrap();
    let rec_bytes = std::fs::read(&generated_par2[1]).unwrap();
    assert!(
        rec_bytes.len() > 12_288 && &rec_bytes[..8] == b"PAR2\0PKT",
        "expected multi-segment recovery volume >= 12 KiB starting with PAR2 magic, got {} bytes",
        rec_bytes.len()
    );
    let rec_len = rec_bytes.len() as u64;
    let rec_tail_len = rec_len - 8192;

    let mut rec_mid_hole = rec_bytes.clone();
    rec_mid_hole[4096..8192].fill(0);

    let mut rec_zero_prefix = rec_bytes.clone();
    rec_zero_prefix[..4096].fill(0);

    let make_env = |tag: &str, file_specs: &[(&str, &[u32])]| {
        let base = tmp.path().join(tag);
        let cfg = Config::with_base_dir(&base);
        let work_dir = cfg.download_dir.join(tag);
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&cfg.complete_dir).unwrap();
        std::fs::create_dir_all(&cfg.admin_dir).unwrap();
        let store = Arc::new(StateStore::open(cfg.admin_dir.join("state.sqlite")).unwrap());
        let job = JobRecord {
            nzo_id: format!("nzo_{tag}"),
            name: tag.to_string(),
            source: JobSource {
                kind: "local".into(),
                origin: "test".into(),
                original_filename: Some(format!("{tag}.nzb")),
            },
            category: "Default".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Download,
            script: "None".into(),
            password: None,
            status: JobStatus::Verifying,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: format!("hash_{tag}"),
            failure_url: None,
            work_dir,
            final_dir: None,
            queue_order: 0,
            created_at: 1_700_000_000,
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
        let files: Vec<NzbFile> = file_specs
            .iter()
            .enumerate()
            .map(|(fidx, (fname, seg_nums))| NzbFile {
                poster: "t@e".into(),
                date: 1_700_000_000,
                subject: format!("\"{fname}\" yEnc (1/{})", seg_nums.len()),
                filename: (*fname).to_string(),
                groups: vec!["alt.binaries.test".into()],
                segments: seg_nums
                    .iter()
                    .map(|&snum| NzbSegment {
                        number: snum,
                        bytes: 4096,
                        message_id: format!("{tag}_f{fidx}_s{snum}@test"),
                    })
                    .collect(),
            })
            .collect();
        let nzb = NzbDocument {
            meta: NzbMeta::default(),
            files,
            content_hash: format!("hash_{tag}"),
        };
        store.insert_job(&job, &nzb).unwrap();
        (cfg, store, job)
    };

    let mark_intact_x_bin = |store: &StateStore, nzo_id: &str, file_index: usize| {
        store
            .mark_segments_verified_batch(
                nzo_id,
                file_index,
                &[(1, 0, 8192, 0), (2, 8192, 8192, 0), (3, 16_384, 8192, 0)],
                orig.len() as u64,
            )
            .unwrap();
        store
            .update_job_file_meta(nzo_id, file_index, Some(orig.len() as u64), None, true)
            .unwrap();
    };

    // 1a. p6/p8/p13 (missing middle segment): intact `x.bin` + obfuscated extensionless PAR2
    //     `rec_blob` starting with `PAR2\0PKT` missing segment 2 -> Completed, `x.bin` intact.
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_obf_par2_mid_seg_missing",
            &[("x.bin", &[1, 2, 3]), ("rec_blob", &[1, 2, 3])],
        );
        std::fs::write(job.work_dir.join("x.bin"), &orig).unwrap();
        std::fs::write(job.work_dir.join("rec_blob"), &rec_mid_hole).unwrap();
        mark_intact_x_bin(&store, &job.nzo_id, 0);
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(1, 0, 4096, 0), (3, 8192, rec_tail_len, 0)],
                4096 + rec_tail_len,
            )
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(rec_len), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            orig.len() as u64 + rec_len,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), orig);
            }
            other => {
                panic!("p6/p8/p13 missing middle seg: expected Completed at pp=Download, got {other:?}")
            }
        }
    }

    // 1b. p6/p8/p13 (omitted NZB segment / incomplete_assembly): intact `x.bin` + obfuscated
    //     extensionless PAR2 `rec_blob` starting with `PAR2\0PKT` whose NZB omits segment 2
    //     (all listed segs Verified, `completed=false`) -> Completed, `x.bin` intact.
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_obf_par2_mid_seg_omitted",
            &[("x.bin", &[1, 2, 3]), ("rec_blob", &[1, 3])],
        );
        std::fs::write(job.work_dir.join("x.bin"), &orig).unwrap();
        std::fs::write(job.work_dir.join("rec_blob"), &rec_mid_hole).unwrap();
        mark_intact_x_bin(&store, &job.nzo_id, 0);
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(1, 0, 4096, 0), (3, 8192, rec_tail_len, 0)],
                4096 + rec_tail_len,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(rec_len), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            orig.len() as u64 + rec_len,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), orig);
            }
            other => {
                panic!("p6/p8/p13 omitted seg: expected Completed at pp=Download, got {other:?}")
            }
        }
    }

    // 2a. p7 (missing segment 0, zero-prefixed PAR2): intact `x.bin` + obfuscated extensionless
    //     PAR2 `rec_blob` missing seg 1 (zero-prefixed on disk with genuine PAR2 packets after
    //     the zero hole, no verified seg at offset 0) -> Completed, `x.bin` intact.
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_obf_par2_p7_zero_prefix",
            &[("x.bin", &[1, 2, 3]), ("rec_blob", &[1, 2, 3])],
        );
        std::fs::write(job.work_dir.join("x.bin"), &orig).unwrap();
        std::fs::write(job.work_dir.join("rec_blob"), &rec_zero_prefix).unwrap();
        mark_intact_x_bin(&store, &job.nzo_id, 0);
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(2, 4096, 4096, 0), (3, 8192, rec_tail_len, 0)],
                4096 + rec_tail_len,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(rec_len), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            orig.len() as u64 + rec_len,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), orig);
            }
            other => {
                panic!("p7 zero-prefixed PAR2: expected Completed at pp=Download, got {other:?}")
            }
        }
    }

    // 2b. p7o (omitted segment 0 / incomplete_assembly, zero-prefixed PAR2): intact `x.bin` +
    //     obfuscated extensionless PAR2 `rec_blob` whose NZB omits seg 1 (segs 2 & 3 Verified,
    //     zero-prefixed on disk) -> Completed, `x.bin` intact.
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_obf_par2_p7o_zero_prefix_omitted",
            &[("x.bin", &[1, 2, 3]), ("rec_blob", &[2, 3])],
        );
        std::fs::write(job.work_dir.join("x.bin"), &orig).unwrap();
        std::fs::write(job.work_dir.join("rec_blob"), &rec_zero_prefix).unwrap();
        mark_intact_x_bin(&store, &job.nzo_id, 0);
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(2, 4096, 4096, 0), (3, 8192, rec_tail_len, 0)],
                4096 + rec_tail_len,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(rec_len), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            orig.len() as u64 + rec_len,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), orig);
            }
            other => {
                panic!("p7o zero-prefixed PAR2 omitted seg: expected Completed at pp=Download, got {other:?}")
            }
        }
    }

    // 3. Negative control (p9): intact `x.bin` + absent obfuscated 1-seg file (`!fpath.is_file()`)
    //    at `pp=Download` -> MUST FAIL.
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_p9_absent_obf",
            &[("x.bin", &[1, 2, 3]), ("c6f3e5b0a1d2", &[1])],
        );
        let x_path = job.work_dir.join("x.bin");
        std::fs::write(&x_path, &orig).unwrap();
        mark_intact_x_bin(&store, &job.nzo_id, 0);
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            orig.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("c6f3e5b0a1d2") && reason.contains("1/1 segments missing"),
                    "p9 unexpected failure reason: {reason}"
                );
                assert_eq!(std::fs::read(&x_path).unwrap(), orig);
            }
            other => {
                panic!("p9 absent obfuscated file: expected Failed at pp=Download, got {other:?}")
            }
        }
    }

    // 4a. Negative control (k5obf): damaged obfuscated non-PAR2 data file (zero-prefixed on disk
    //     because seg 1 is missing, non-PAR2 bytes afterward) at `pp=Download` -> MUST FAIL.
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_k5obf_non_par2_data",
            &[("x.bin", &[1, 2, 3]), ("k5obf_blob", &[1, 2, 3])],
        );
        let mut damaged_non_par2 = orig[..12_288].to_vec();
        damaged_non_par2[..4096].fill(0);
        std::fs::write(job.work_dir.join("x.bin"), &orig).unwrap();
        let blob_path = job.work_dir.join("k5obf_blob");
        std::fs::write(&blob_path, &damaged_non_par2).unwrap();
        mark_intact_x_bin(&store, &job.nzo_id, 0);
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(2, 4096, 4096, 0), (3, 8192, 4096, 0)],
                8192,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(12_288), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            orig.len() as u64 + 12_288,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("k5obf_blob"),
                    "k5obf unexpected failure reason: {reason}"
                );
                assert_eq!(std::fs::read(&blob_path).unwrap(), damaged_non_par2);
            }
            other => {
                panic!("k5obf non-PAR2 data file: expected Failed at pp=Download, got {other:?}")
            }
        }
    }

    // 4b. Negative control (intact-prefix zero-padded trap): damaged obfuscated file whose seg 1
    //     at offset 0 IS Verified (authentic leading zeros) and embeds genuine PAR2 packets later
    //     -> intact-prefix guard restricts detection to `is_primary_par2_file_path` so it MUST FAIL.
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_intact_prefix_zero_trap",
            &[("x.bin", &[1, 2, 3]), ("zero_trap", &[1, 2, 3])],
        );
        std::fs::write(job.work_dir.join("x.bin"), &orig).unwrap();
        let trap_path = job.work_dir.join("zero_trap");
        std::fs::write(&trap_path, &rec_zero_prefix).unwrap();
        assert!(
            is_par2_file_path(&trap_path) && !is_primary_par2_file_path(&trap_path),
            "test fixture must trigger zero-prefix heuristic unless intact-prefix guard applies"
        );
        mark_intact_x_bin(&store, &job.nzo_id, 0);
        // Seg 1 at offset 0 is Verified (authentic zero prefix), seg 2 is Missing!
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(1, 0, 4096, 0), (3, 8192, rec_tail_len, 0)],
                4096 + rec_tail_len,
            )
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(rec_len), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            orig.len() as u64 + rec_len,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("zero_trap") && reason.contains("1/3 segments missing"),
                    "intact-prefix trap unexpected failure reason: {reason}"
                );
                assert_eq!(std::fs::read(&trap_path).unwrap(), rec_zero_prefix);
            }
            other => {
                panic!(
                    "intact-prefix zero-padded trap: expected Failed at pp=Download, got {other:?}"
                )
            }
        }
    }

    // 5. Negative control: job containing ONLY intact obfuscated PAR2 (`rec_blob`) + damaged
    //    `only.nfo` (no real data files) at `pp=Download` -> `non_par2_data_count == 0`, MUST FAIL.
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_only_obf_par2_and_damaged_nfo",
            &[("rec_blob", &[1, 2, 3]), ("only.nfo", &[1, 2])],
        );
        assert!(
            is_quick_check_ignored_file("only.nfo", &cfg.quick_check_ext_ignore),
            "only.nfo must be in quick_check_ext_ignore so test exercises non_par2_data_count == 0"
        );
        std::fs::write(job.work_dir.join("rec_blob"), &rec_bytes).unwrap();
        let nfo_path = job.work_dir.join("only.nfo");
        std::fs::write(&nfo_path, vec![b'A'; 4096]).unwrap();
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                0,
                &[
                    (1, 0, 4096, 0),
                    (2, 4096, 4096, 0),
                    (3, 8192, rec_tail_len, 0),
                ],
                rec_len,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(rec_len), None, true)
            .unwrap();
        store
            .mark_segments_verified_batch(&job.nzo_id, 1, &[(1, 0, 4096, 0)], 4096)
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(8192), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            rec_len + 4096,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("only.nfo") && reason.contains("1/2 segments missing"),
                    "only-par2+damaged-nfo unexpected failure reason: {reason}"
                );
                assert!(nfo_path.is_file());
            }
            other => {
                panic!("only obfuscated PAR2 + damaged only.nfo: expected Failed at pp=Download, got {other:?}")
            }
        }
    }
}
