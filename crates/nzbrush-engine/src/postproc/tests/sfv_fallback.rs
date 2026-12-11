use super::*;

#[tokio::test]
async fn sfv_fallback_exempts_ignored_aux_skips_incomplete_sfv_and_keeps_strict_data_checks() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::config::Priority;
    use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
    use nzbrush_core::rar_recovery::append_rar5_recovery_record;
    use nzbrush_core::state::{JobSource, SegmentState};

    let tmp = tempfile::tempdir().unwrap();
    let x_bin: Vec<u8> = (0..(12 * 1024))
        .map(|i| ((i * 73 + 19) & 0xFF) as u8)
        .collect();
    let x_bin_crc = crc32fast::hash(&x_bin);
    let x_nfo_intact = b"Release info line 1\r\nRelease info line 2\r\n".to_vec();
    let x_nfo_crc = crc32fast::hash(&x_nfo_intact);

    let make_env = |tag: &str, pp_level: PostProcessLevel, file_specs: &[(&str, &[u32])]| {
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
            pp_level,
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

    let mark_complete_1seg = |store: &StateStore, nzo_id: &str, fidx: usize, len: u64| {
        store
            .mark_segments_verified_batch(nzo_id, fidx, &[(1, 0, len, 0)], len)
            .unwrap();
        store
            .update_job_file_meta(nzo_id, fidx, Some(len), None, true)
            .unwrap();
    };

    // 1. s1: intact x.bin + damaged x.nfo + complete x.sfv listing both x.bin and x.nfo at pp=Repair -> Completed.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_s1_damaged_nfo",
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("x.nfo", &[1, 2]), ("x.sfv", &[1])],
        );
        let sfv_bytes = format!("x.bin {x_bin_crc:08x}\r\nx.nfo {x_nfo_crc:08x}\r\n").into_bytes();
        let mut damaged_nfo = x_nfo_intact.clone();
        damaged_nfo[0..10].fill(0);
        std::fs::write(job.work_dir.join("x.bin"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("x.nfo"), &damaged_nfo).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_complete_1seg(&store, &job.nzo_id, 0, x_bin.len() as u64);
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(2, 10, (damaged_nfo.len() - 10) as u64, 0)],
                damaged_nfo.len() as u64,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(damaged_nfo.len() as u64), None, false)
            .unwrap();
        mark_complete_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            x_bin.len() as u64,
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
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_bin);
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 1 file(s)")),
                    "expected SFV verified 1 file(s) in Verify stage, got {:?}",
                    job.stage_log
                );
            }
            other => panic!("s1 damaged nfo: expected Completed, got {other:?}"),
        }
    }

    // 1b. s1 (missing x.nfo): intact x.bin + missing x.nfo + complete x.sfv at pp=Repair -> Completed.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_s1_missing_nfo",
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("x.nfo", &[1]), ("x.sfv", &[1])],
        );
        let sfv_bytes = format!("x.bin {x_bin_crc:08x}\nx.nfo {x_nfo_crc:08x}\n").into_bytes();
        std::fs::write(job.work_dir.join("x.bin"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_complete_1seg(&store, &job.nzo_id, 0, x_bin.len() as u64);
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        mark_complete_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            x_bin.len() as u64,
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
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_bin);
            }
            other => panic!("s1 missing nfo: expected Completed, got {other:?}"),
        }
    }

    // 2. s3a: intact x.bin + incomplete x.sfv (missing seg 1 -> leading NUL hole) at pp=Repair -> Completed.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_s3a_nul_hole",
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("x.sfv", &[1, 2])],
        );
        let mut sfv_hole = vec![0u8; 64];
        sfv_hole.extend_from_slice(b"corrupt_tail_no_hex_here\n");
        std::fs::write(job.work_dir.join("x.bin"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_hole).unwrap();

        mark_complete_1seg(&store, &job.nzo_id, 0, x_bin.len() as u64);
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(2, 64, (sfv_hole.len() - 64) as u64, 0)],
                sfv_hole.len() as u64,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(sfv_hole.len() as u64), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            x_bin.len() as u64,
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
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_bin);
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions
                            .iter()
                            .any(|a| a == "Skipped 1 incomplete SFV file(s)")),
                    "expected Skipped 1 incomplete SFV file(s), got {:?}",
                    job.stage_log
                );
            }
            other => {
                panic!("s3a incomplete sfv (missing seg 0): expected Completed, got {other:?}")
            }
        }
    }

    // 3. s6a: intact x.bin + incomplete x.sfv (omitted tail seg -> all listed segs Verified,
    //    `completed == false` / `incomplete_assembly`, truncated CRC line) at pp=Repair -> Completed.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_s6a_omitted_tail",
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("x.sfv", &[1])],
        );
        let sfv_trunc = b"x.bin deadbeef_trunc_badhex".to_vec();
        std::fs::write(job.work_dir.join("x.bin"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_trunc).unwrap();

        mark_complete_1seg(&store, &job.nzo_id, 0, x_bin.len() as u64);
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(1, 0, sfv_trunc.len() as u64, 0)],
                sfv_trunc.len() as u64,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(128), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            x_bin.len() as u64,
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
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_bin);
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions
                            .iter()
                            .any(|a| a == "Skipped 1 incomplete SFV file(s)")),
                    "expected Skipped 1 incomplete SFV file(s), got {:?}",
                    job.stage_log
                );
            }
            other => {
                panic!("s6a incomplete sfv (omitted tail seg): expected Completed, got {other:?}")
            }
        }
    }

    // 4. Complete x.sfv with UTF-8 BOM + non-UTF8 CP437/Latin-1 `;` comment line + exempted `.rev`
    //    + valid x.bin entry at pp=Repair -> Completed.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_cp437_bom",
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("x.sfv", &[1])],
        );
        let mut sfv_bytes = Vec::new();
        sfv_bytes.extend_from_slice(b"\xEF\xBB\xBF; Scene \xB0\xB1\xB2\xDB caf\xE9\r\n");
        sfv_bytes.extend_from_slice(b"missing.rev BADHEX_EXEMPTED\r\n");
        sfv_bytes.extend_from_slice(format!("x.bin {x_bin_crc:08X}\r\n").as_bytes());
        std::fs::write(job.work_dir.join("x.bin"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_complete_1seg(&store, &job.nzo_id, 0, x_bin.len() as u64);
        mark_complete_1seg(&store, &job.nzo_id, 1, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            x_bin.len() as u64,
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
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_bin);
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 1 file(s)")),
                    "expected SFV verified 1 file(s), got {:?}",
                    job.stage_log
                );
            }
            other => panic!("CP437/BOM sfv: expected Completed, got {other:?}"),
        }
    }

    // 5. Step 1b RAR5 RR runs BEFORE SFV fallback when no PAR2 exists:
    //    damaged rr.part2.rar + complete rr.sfv -> Step 1b repairs rr.part2.rar, then SFV passes.
    {
        let payload: Vec<u8> = (0..(48 * 1024))
            .map(|i| ((i * 61 + 23) & 0xFF) as u8)
            .collect();
        let (cfg, store, mut job) = make_env(
            "sfv_after_step1b_rar5_rr",
            PostProcessLevel::Repair,
            &[
                ("rr.part1.rar", &[1]),
                ("rr.part2.rar", &[1, 2]),
                ("rr.sfv", &[1]),
            ],
        );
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
        let intact_v1 = std::fs::read(&vols[0]).unwrap();
        let intact_v2 = std::fs::read(&vols[1]).unwrap();
        let sfv_bytes = format!(
            "rr.part1.rar {:08x}\r\nrr.part2.rar {:08x}\r\n",
            crc32fast::hash(&intact_v1),
            crc32fast::hash(&intact_v2)
        )
        .into_bytes();
        std::fs::write(job.work_dir.join("rr.sfv"), &sfv_bytes).unwrap();

        let mut damaged_v2 = intact_v2.clone();
        damaged_v2[4096..8192].fill(0);
        std::fs::write(&vols[1], &damaged_v2).unwrap();

        mark_complete_1seg(&store, &job.nzo_id, 0, intact_v1.len() as u64);
        store
            .mark_segments_verified_batch(&job.nzo_id, 1, &[(1, 0, 4096, 0)], 4096)
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(intact_v2.len() as u64), None, false)
            .unwrap();
        mark_complete_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            (intact_v1.len() + intact_v2.len()) as u64,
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
                    "Step 1b must repair rr.part2.rar before SFV verification"
                );
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 2 file(s)")),
                    "expected SFV verified 2 file(s) after Step 1b repair, got {:?}",
                    job.stage_log
                );
            }
            other => panic!("Step 1b before SFV: expected Completed, got {other:?}"),
        }
    }

    // 6. Negative control 1: solo damaged only.nfo + complete only.sfv (NO non-aux data file) -> Failed.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_neg1_solo_nfo",
            PostProcessLevel::Repair,
            &[("only.nfo", &[1]), ("only.sfv", &[1])],
        );
        let sfv_bytes = format!("only.nfo {x_nfo_crc:08x}\n").into_bytes();
        let mut damaged_nfo = x_nfo_intact.clone();
        damaged_nfo[0] ^= 0xFF;
        std::fs::write(job.work_dir.join("only.nfo"), &damaged_nfo).unwrap();
        std::fs::write(job.work_dir.join("only.sfv"), &sfv_bytes).unwrap();

        mark_complete_1seg(&store, &job.nzo_id, 0, damaged_nfo.len() as u64);
        mark_complete_1seg(&store, &job.nzo_id, 1, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            damaged_nfo.len() as u64,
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
                    reason.contains("SFV CRC mismatch for 'only.nfo'"),
                    "solo nfo negative control unexpected reason: {reason}"
                );
            }
            other => panic!("solo damaged only.nfo: expected Failed, got {other:?}"),
        }
    }

    // 7. Negative control 2: corrupt x.bin + complete x.sfv listing x.bin and x.nfo -> Failed.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_neg2_corrupt_bin",
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("x.nfo", &[1]), ("x.sfv", &[1])],
        );
        let sfv_bytes = format!("x.bin {x_bin_crc:08x}\nx.nfo {x_nfo_crc:08x}\n").into_bytes();
        let mut corrupt_bin = x_bin.clone();
        corrupt_bin[1024] ^= 0xAA;
        std::fs::write(job.work_dir.join("x.bin"), &corrupt_bin).unwrap();
        std::fs::write(job.work_dir.join("x.nfo"), &x_nfo_intact).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_complete_1seg(&store, &job.nzo_id, 0, corrupt_bin.len() as u64);
        mark_complete_1seg(&store, &job.nzo_id, 1, x_nfo_intact.len() as u64);
        mark_complete_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            corrupt_bin.len() as u64,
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
                    reason.contains("SFV CRC mismatch for 'x.bin'"),
                    "corrupt x.bin negative control unexpected reason: {reason}"
                );
            }
            other => panic!("corrupt x.bin: expected Failed, got {other:?}"),
        }
    }

    // 8. Negative control 3: path traversal `../escape.bin` in x.sfv -> Failed.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_neg3_traversal",
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("x.sfv", &[1])],
        );
        let escape_path = job.work_dir.parent().unwrap().join("escape.bin");
        std::fs::write(&escape_path, &x_bin).unwrap();
        let sfv_bytes = format!("../escape.bin {x_bin_crc:08x}\n").into_bytes();
        std::fs::write(job.work_dir.join("x.bin"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_complete_1seg(&store, &job.nzo_id, 0, x_bin.len() as u64);
        mark_complete_1seg(&store, &job.nzo_id, 1, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            x_bin.len() as u64,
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
                    reason.contains("Invalid SFV target path"),
                    "path traversal negative control unexpected reason: {reason}"
                );
            }
            other => panic!("path traversal in sfv: expected Failed, got {other:?}"),
        }
    }

    // 9. Direct `verify_sfv_files` unit assertions + `only_process_verified` guard when count == 0.
    {
        let d = tmp.path().join("sfv_direct");
        std::fs::create_dir_all(d.join("subdir")).unwrap();
        // Payload whose CRC32 has a leading zero or verify unpadded hex formatting works.
        let sample = b"hello sfv";
        let sample_crc = crc32fast::hash(sample);
        std::fs::write(d.join("sample.bin"), sample).unwrap();

        // Defense-in-depth NUL-byte line skipped + unpadded lowercase hex accepted.
        let sfv_ok = d.join("ok.sfv");
        let mut raw = Vec::new();
        raw.extend_from_slice(b"\0\0\0broken line\n");
        raw.extend_from_slice(format!("sample.bin {:x}\n", sample_crc).as_bytes());
        std::fs::write(&sfv_ok, &raw).unwrap();
        let ok_rep = verify_sfv_files(
            &d,
            std::slice::from_ref(&sfv_ok),
            &["nfo".into()],
            true,
            &HashSet::new(),
        )
        .unwrap();
        assert_eq!(ok_rep.verified_count, 1);
        assert!(ok_rep.verified_sibling_matches.is_empty());

        // Absolute path rejected.
        let sfv_abs = d.join("abs.sfv");
        std::fs::write(&sfv_abs, format!("/etc/passwd {:08x}\n", sample_crc)).unwrap();
        let err = verify_sfv_files(
            &d,
            std::slice::from_ref(&sfv_abs),
            &[],
            true,
            &HashSet::new(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("Invalid SFV target path"),
            "unexpected abs err: {err}"
        );

        // Directory target rejected as missing.
        let sfv_dir = d.join("dir.sfv");
        std::fs::write(&sfv_dir, format!("subdir {:08x}\n", sample_crc)).unwrap();
        let err = verify_sfv_files(
            &d,
            std::slice::from_ref(&sfv_dir),
            &[],
            true,
            &HashSet::new(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("SFV target missing"),
            "unexpected dir target err: {err}"
        );

        // `only_process_verified = true` must NOT unpack when SFV verified 0 non-ignored files.
        let (mut cfg, store, mut job) = make_env(
            "sfv_zero_verified_only_process_verified",
            PostProcessLevel::Unpack,
            &[("pack.zip", &[1]), ("pack.nfo", &[1]), ("pack.sfv", &[1])],
        );
        cfg.only_process_verified = true;
        let zip_bytes = build_test_stored_zip_archive(&[("inner.txt", b"secret")]);
        let sfv_only_nfo = format!("pack.nfo {x_nfo_crc:08x}\n").into_bytes();
        std::fs::write(job.work_dir.join("pack.zip"), &zip_bytes).unwrap();
        std::fs::write(job.work_dir.join("pack.nfo"), &x_nfo_intact).unwrap();
        std::fs::write(job.work_dir.join("pack.sfv"), &sfv_only_nfo).unwrap();
        mark_complete_1seg(&store, &job.nzo_id, 0, zip_bytes.len() as u64);
        mark_complete_1seg(&store, &job.nzo_id, 1, x_nfo_intact.len() as u64);
        mark_complete_1seg(&store, &job.nzo_id, 2, sfv_only_nfo.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            zip_bytes.len() as u64,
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
                assert!(
                    !final_dir.join("inner.txt").exists(),
                    "0 verified SFV entries must not satisfy only_process_verified"
                );
                assert!(final_dir.join("pack.zip").is_file());
            }
            other => panic!("only_process_verified count==0: expected Completed, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn sfv_fallback_p3_dedup_siblings_encodings_resolution_and_cr_lines() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::config::Priority;
    use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
    use nzbrush_core::state::{JobSource, SegmentState};

    let tmp = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..(64 * 1024))
        .map(|i| ((i * 53 + 17) & 0xFF) as u8)
        .collect();
    let x_bin: Vec<u8> = (0..(16 * 1024))
        .map(|i| ((i * 41 + 11) & 0xFF) as u8)
        .collect();
    let y_bin: Vec<u8> = (0..(12 * 1024))
        .map(|i| ((i * 89 + 5) & 0xFF) as u8)
        .collect();
    let x_bin_crc = crc32fast::hash(&x_bin);
    let y_bin_crc = crc32fast::hash(&y_bin);

    // Build a 4-volume RAR5 archive so each volume is > 8 KiB.
    let rar_src = tmp.path().join("rar_src");
    std::fs::create_dir_all(&rar_src).unwrap();
    let vol_names = vec![
        "nr.part1.rar".to_string(),
        "nr.part2.rar".to_string(),
        "nr.part3.rar".to_string(),
        "nr.part4.rar".to_string(),
    ];
    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        &rar_src,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let v_bytes: Vec<Vec<u8>> = vols.iter().map(|p| std::fs::read(p).unwrap()).collect();
    assert!(v_bytes[1].len() > 8192);
    let mut damaged_v2_head = v_bytes[1].clone();
    damaged_v2_head[..4096].fill(0);
    let mut damaged_v2_mid = v_bytes[1].clone();
    damaged_v2_mid[4096..8192].fill(0);
    let nr_sfv_bytes = format!(
        "nr.part1.rar {:08x}\r\nnr.part2.rar {:08x}\r\nnr.part3.rar {:08x}\r\nnr.part4.rar {:08x}\r\n",
        crc32fast::hash(&v_bytes[0]),
        crc32fast::hash(&v_bytes[1]),
        crc32fast::hash(&v_bytes[2]),
        crc32fast::hash(&v_bytes[3]),
    )
    .into_bytes();

    let make_env = |tag: &str, pp_level: PostProcessLevel, file_specs: &[(&str, &[u32])]| {
        let base = tmp.path().join(tag);
        let mut cfg = Config::with_base_dir(&base);
        cfg.deobfuscate_final_filenames = false;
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
            pp_level,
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

    let mark_intact_1seg = |store: &StateStore, nzo_id: &str, fidx: usize, len: u64| {
        store
            .mark_segments_verified_batch(nzo_id, fidx, &[(1, 0, len, 0)], len)
            .unwrap();
        store
            .update_job_file_meta(nzo_id, fidx, Some(len), None, true)
            .unwrap();
    };
    let mark_damaged_head = |store: &StateStore, nzo_id: &str, fidx: usize, total_len: u64| {
        store
            .mark_segments_state_batch(nzo_id, fidx, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        store
            .mark_segments_verified_batch(
                nzo_id,
                fidx,
                &[(2, 4096, total_len - 4096, 0)],
                total_len - 4096,
            )
            .unwrap();
        store
            .update_job_file_meta(nzo_id, fidx, Some(total_len), None, false)
            .unwrap();
    };
    let mark_damaged_mid = |store: &StateStore, nzo_id: &str, fidx: usize, total_len: u64| {
        store
            .mark_segments_verified_batch(
                nzo_id,
                fidx,
                &[(1, 0, 4096, 0), (3, 8192, total_len - 8192, 0)],
                total_len - 4096,
            )
            .unwrap();
        store
            .mark_segments_state_batch(nzo_id, fidx, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(nzo_id, fidx, Some(total_len), None, false)
            .unwrap();
    };

    // 1. P3-1 (`o_d2s`): damaged primary `nr.part2.rar` + intact dedup sibling `nr.part2.1.rar`
    //    + complete `nr.sfv` (no PAR2) at `pp=Unpack` -> passes SFV, extracts payload, replaces
    //    `nr.part2.rar` cleanly in Completeness Gate.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_o_d2s",
            PostProcessLevel::Unpack,
            &[
                ("nr.part1.rar", &[1]),
                ("nr.part2.rar", &[1, 2]),
                ("nr.part2.rar", &[1]),
                ("nr.part3.rar", &[1]),
                ("nr.part4.rar", &[1]),
                ("nr.sfv", &[1]),
            ],
        );
        std::fs::write(job.work_dir.join("nr.part1.rar"), &v_bytes[0]).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.rar"), &damaged_v2_head).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.1.rar"), &v_bytes[1]).unwrap();
        std::fs::write(job.work_dir.join("nr.part3.rar"), &v_bytes[2]).unwrap();
        std::fs::write(job.work_dir.join("nr.part4.rar"), &v_bytes[3]).unwrap();
        std::fs::write(job.work_dir.join("nr.sfv"), &nr_sfv_bytes).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, v_bytes[0].len() as u64);
        mark_damaged_head(&store, &job.nzo_id, 1, v_bytes[1].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 2, v_bytes[1].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 3, v_bytes[2].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 4, v_bytes[3].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 5, nr_sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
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
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part2.rar")).unwrap(),
                    v_bytes[1]
                );
                assert!(!final_dir.join("nr.part2.1.rar").exists());
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 4 file(s)")),
                    "o_d2s expected SFV verified 4 file(s), got {:?}",
                    job.stage_log
                );
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Repair"
                        && s.actions
                            .iter()
                            .any(|a| a.contains("Replaced damaged 'nr.part2.rar'"))),
                    "o_d2s expected Repair replacement action, got {:?}",
                    job.stage_log
                );
            }
            other => panic!("o_d2s: expected Completed, got {other:?}"),
        }
    }

    // 1b. P3-1 (`o_d2s_absent_primary`): absent `nr.part2.rar` (0% downloaded) + intact
    //     `nr.part2.1.rar` + complete `nr.sfv` -> Pass 2 dedup sibling fallback passes SFV,
    //     unpacks `payload.bin`, Completeness Gate exempts absent multivolume dedup sibling.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_o_d2s_absent",
            PostProcessLevel::Unpack,
            &[
                ("nr.part1.rar", &[1]),
                ("nr.part2.rar", &[1]),
                ("nr.part2.rar", &[1]),
                ("nr.part3.rar", &[1]),
                ("nr.part4.rar", &[1]),
                ("nr.sfv", &[1]),
            ],
        );
        std::fs::write(job.work_dir.join("nr.part1.rar"), &v_bytes[0]).unwrap();
        // `nr.part2.rar` intentionally absent on disk
        std::fs::write(job.work_dir.join("nr.part2.1.rar"), &v_bytes[1]).unwrap();
        std::fs::write(job.work_dir.join("nr.part3.rar"), &v_bytes[2]).unwrap();
        std::fs::write(job.work_dir.join("nr.part4.rar"), &v_bytes[3]).unwrap();
        std::fs::write(job.work_dir.join("nr.sfv"), &nr_sfv_bytes).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, v_bytes[0].len() as u64);
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        mark_intact_1seg(&store, &job.nzo_id, 2, v_bytes[1].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 3, v_bytes[2].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 4, v_bytes[3].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 5, nr_sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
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
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part2.rar")).unwrap(),
                    v_bytes[1]
                );
                assert!(!final_dir.join("nr.part2.1.rar").exists());
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 4 file(s)")),
                    "o_d2s_absent expected SFV verified 4 file(s), got {:?}",
                    job.stage_log
                );
            }
            other => panic!("o_d2s_absent: expected Completed, got {other:?}"),
        }
    }

    // 2. P3-1 (`o_dm12s`): non-archive damaged primary `x.bin` + intact `x.1.bin` + complete
    //    `x.sfv` (no PAR2) at `pp=Repair` -> passes SFV and Completeness Gate replaces `x.bin`.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_o_dm12s",
            PostProcessLevel::Repair,
            &[("x.bin", &[1, 2, 3]), ("x.bin", &[1]), ("x.sfv", &[1])],
        );
        let mut damaged_x = x_bin.clone();
        damaged_x[4096..8192].fill(0);
        let sfv_bytes = format!("x.bin {x_bin_crc:08x}\r\n").into_bytes();
        std::fs::write(job.work_dir.join("x.bin"), &damaged_x).unwrap();
        std::fs::write(job.work_dir.join("x.1.bin"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_damaged_mid(&store, &job.nzo_id, 0, x_bin.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 1, x_bin.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            x_bin.len() as u64,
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
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_bin);
                assert!(!final_dir.join("x.1.bin").exists());
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 1 file(s)")),
                    "o_dm12s expected SFV verified 1 file(s), got {:?}",
                    job.stage_log
                );
            }
            other => panic!("o_dm12s: expected Completed, got {other:?}"),
        }
    }

    // 3. P3-1 (`o_d2s_3copy`): 3 copies — damaged `nr.part2.rar`, damaged `nr.part2.1.rar`,
    //    intact `nr.part2.2.rar` + complete `nr.sfv` -> skips incomplete `.1`, matches `.2`,
    //    unpacks `payload.bin`, removes `.1`, replaces primary with `.2`.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_o_d2s_3copy",
            PostProcessLevel::Unpack,
            &[
                ("nr.part1.rar", &[1]),
                ("nr.part2.rar", &[1, 2]),
                ("nr.part2.rar", &[1, 2, 3]),
                ("nr.part2.rar", &[1]),
                ("nr.part3.rar", &[1]),
                ("nr.part4.rar", &[1]),
                ("nr.sfv", &[1]),
            ],
        );
        std::fs::write(job.work_dir.join("nr.part1.rar"), &v_bytes[0]).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.rar"), &damaged_v2_head).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.1.rar"), &damaged_v2_mid).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.2.rar"), &v_bytes[1]).unwrap();
        std::fs::write(job.work_dir.join("nr.part3.rar"), &v_bytes[2]).unwrap();
        std::fs::write(job.work_dir.join("nr.part4.rar"), &v_bytes[3]).unwrap();
        std::fs::write(job.work_dir.join("nr.sfv"), &nr_sfv_bytes).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, v_bytes[0].len() as u64);
        mark_damaged_head(&store, &job.nzo_id, 1, v_bytes[1].len() as u64);
        mark_damaged_mid(&store, &job.nzo_id, 2, v_bytes[1].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 3, v_bytes[1].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 4, v_bytes[2].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 5, v_bytes[3].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 6, nr_sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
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
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part2.rar")).unwrap(),
                    v_bytes[1]
                );
                assert!(!final_dir.join("nr.part2.1.rar").exists());
                assert!(!final_dir.join("nr.part2.2.rar").exists());
            }
            other => panic!("o_d2s_3copy: expected Completed, got {other:?}"),
        }
    }

    // 4. P3-1 Negative control: COMPLETE primary with wrong bytes + intact dedup sibling with
    //    right CRC -> strictly FAILS SFV (`SFV CRC mismatch`).
    {
        let (cfg, store, mut job) = make_env(
            "sfv_neg_complete_primary_bad_bytes",
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("x.bin", &[1]), ("x.sfv", &[1])],
        );
        let mut corrupt_x = x_bin.clone();
        corrupt_x[128] ^= 0xFF;
        let sfv_bytes = format!("x.bin {x_bin_crc:08x}\r\n").into_bytes();
        std::fs::write(job.work_dir.join("x.bin"), &corrupt_x).unwrap();
        std::fs::write(job.work_dir.join("x.1.bin"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        // Both primary and sibling are marked COMPLETE in DB.
        mark_intact_1seg(&store, &job.nzo_id, 0, corrupt_x.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 1, x_bin.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            x_bin.len() as u64,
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
                    reason.contains("SFV CRC mismatch for 'x.bin'"),
                    "complete primary wrong bytes unexpected reason: {reason}"
                );
            }
            other => panic!("complete primary bad bytes: expected Failed, got {other:?}"),
        }
    }

    // 5. P3-1 Negative control: damaged primary + damaged sibling -> FAILS SFV.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_neg_both_damaged",
            PostProcessLevel::Repair,
            &[("x.bin", &[1, 2]), ("x.bin", &[1, 2, 3]), ("x.sfv", &[1])],
        );
        let mut damaged_1 = x_bin.clone();
        damaged_1[..4096].fill(0);
        let mut damaged_2 = x_bin.clone();
        damaged_2[4096..8192].fill(0);
        let sfv_bytes = format!("x.bin {x_bin_crc:08x}\r\n").into_bytes();
        std::fs::write(job.work_dir.join("x.bin"), &damaged_1).unwrap();
        std::fs::write(job.work_dir.join("x.1.bin"), &damaged_2).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_damaged_head(&store, &job.nzo_id, 0, x_bin.len() as u64);
        mark_damaged_mid(&store, &job.nzo_id, 1, x_bin.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            x_bin.len() as u64,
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
                    reason.contains("SFV CRC mismatch for 'x.bin'"),
                    "both damaged unexpected reason: {reason}"
                );
            }
            other => panic!("both damaged: expected Failed, got {other:?}"),
        }
    }

    // 6. P3-2 (`o_lat1`): Latin-1 (`caf\xe9.bin`) and Windows-1252 (`price_\x80.bin`) entries
    //    matching UTF-8 filenames (`café.bin`, `price_€.bin`) on disk -> Completed.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_o_lat1",
            PostProcessLevel::Repair,
            &[
                ("caf\u{00e9}.bin", &[1]),
                ("price_\u{20ac}.bin", &[1]),
                ("x.sfv", &[1]),
            ],
        );
        let mut sfv_bytes = Vec::new();
        sfv_bytes.extend_from_slice(b"caf\xe9.bin ");
        sfv_bytes.extend_from_slice(format!("{x_bin_crc:08x}\r\n").as_bytes());
        sfv_bytes.extend_from_slice(b"price_\x80.bin ");
        sfv_bytes.extend_from_slice(format!("{y_bin_crc:08x}\r\n").as_bytes());
        std::fs::write(job.work_dir.join("caf\u{00e9}.bin"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("price_\u{20ac}.bin"), &y_bin).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, x_bin.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 1, y_bin.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            (x_bin.len() + y_bin.len()) as u64,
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
                    std::fs::read(final_dir.join("caf\u{00e9}.bin")).unwrap(),
                    x_bin
                );
                assert_eq!(
                    std::fs::read(final_dir.join("price_\u{20ac}.bin")).unwrap(),
                    y_bin
                );
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 2 file(s)")),
                    "o_lat1 expected SFV verified 2 file(s), got {:?}",
                    job.stage_log
                );
            }
            other => panic!("o_lat1: expected Completed, got {other:?}"),
        }
    }

    // 7. P3-2 (`o_sub`): SFV lists `sub\x.bin`, flattened `x.bin` lives directly in work_dir -> Completed.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_o_sub",
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("x.sfv", &[1])],
        );
        let sfv_bytes = format!("sub\\x.bin {x_bin_crc:08x}\r\n").into_bytes();
        std::fs::write(job.work_dir.join("x.bin"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, x_bin.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 1, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            x_bin.len() as u64,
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
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_bin);
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 1 file(s)")),
                    "o_sub expected SFV verified 1 file(s), got {:?}",
                    job.stage_log
                );
            }
            other => panic!("o_sub: expected Completed, got {other:?}"),
        }
    }

    // 8. P3-2 (obfuscated filename CRC fallback): obfuscated file on disk matches SFV entry by CRC.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_obfuscated_crc_fallback",
            PostProcessLevel::Repair,
            &[("a8f3c910d4e2", &[1]), ("x.sfv", &[1])],
        );
        let sfv_bytes = format!("release.part01.bin {x_bin_crc:08x}\r\n").into_bytes();
        std::fs::write(job.work_dir.join("a8f3c910d4e2"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, x_bin.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 1, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            x_bin.len() as u64,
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
                    std::fs::read(final_dir.join("a8f3c910d4e2")).unwrap(),
                    x_bin
                );
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 1 file(s)")),
                    "obfuscated CRC fallback expected SFV verified 1 file(s), got {:?}",
                    job.stage_log
                );
            }
            other => panic!("obfuscated CRC fallback: expected Completed, got {other:?}"),
        }
    }

    // 9. P3-3 (`o_cr`): CR-only (`\r`) line endings in `.sfv` -> Completed.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_o_cr",
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("y.bin", &[1]), ("x.sfv", &[1])],
        );
        let sfv_bytes =
            format!("; CR-only SFV\rx.bin {x_bin_crc:08x}\ry.bin {y_bin_crc:08x}\r").into_bytes();
        std::fs::write(job.work_dir.join("x.bin"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("y.bin"), &y_bin).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, x_bin.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 1, y_bin.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            (x_bin.len() + y_bin.len()) as u64,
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
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_bin);
                assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), y_bin);
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 2 file(s)")),
                    "o_cr expected SFV verified 2 file(s), got {:?}",
                    job.stage_log
                );
            }
            other => panic!("o_cr: expected Completed, got {other:?}"),
        }
    }

    // 10. Direct `verify_sfv_files` + helper assertions (`o_case`, `o_extra`,
    //     `o_extra_before_real_same_crc`, unsafe Windows/Unix paths, incomplete Pass-2 guard,
    //     `split_sfv_lines`, `decode_cp1252`, `has_unsafe_sfv_path`, case-insensitive tie-break).
    {
        // `split_sfv_lines` unit checks
        assert_eq!(
            fs_ops::split_sfv_lines(b"a\r\nb\rc\nd\r"),
            vec![&b"a"[..], &b"b"[..], &b"c"[..], &b"d"[..]]
        );
        assert_eq!(
            fs_ops::split_sfv_lines(b"a\r\r\nb"),
            vec![&b"a"[..], &b""[..], &b"b"[..]]
        );
        // `decode_cp1252` unit checks (0x80..=0x9F + Latin-1 + undefined slots)
        assert_eq!(
            fs_ops::decode_cp1252(b"caf\xe9 \x80 \x96 \x81"),
            "caf\u{00e9} \u{20ac} \u{2013} \u{fffd}"
        );
        // `has_unsafe_sfv_path` unit checks
        assert!(fs_ops::has_unsafe_sfv_path("C:/x.bin"));
        assert!(fs_ops::has_unsafe_sfv_path("c:x.bin"));
        assert!(fs_ops::has_unsafe_sfv_path("../x.bin"));
        assert!(fs_ops::has_unsafe_sfv_path("/x.bin"));
        assert!(!fs_ops::has_unsafe_sfv_path("sub/x.bin"));
        assert!(!fs_ops::has_unsafe_sfv_path("x.bin"));

        // `o_case`: direct `verify_sfv_files` case-insensitive resolution + multi-match tie-break
        let case_dir = tmp.path().join("sfv_o_case");
        std::fs::create_dir_all(&case_dir).unwrap();
        std::fs::write(case_dir.join("X.BIN"), &x_bin).unwrap();
        let sfv_case = case_dir.join("case.sfv");
        std::fs::write(&sfv_case, format!("x.bin {x_bin_crc:08x}\n")).unwrap();
        let case_rep = verify_sfv_files(
            &case_dir,
            std::slice::from_ref(&sfv_case),
            &[],
            true,
            &HashSet::new(),
        )
        .unwrap();
        assert_eq!(case_rep.verified_count, 1);
        assert!(case_rep.verified_sibling_matches.is_empty());

        // Multi-match case-insensitive tie-break helper (exercises Linux case-sensitive branch
        // deterministically even on case-insensitive macOS APFS).
        let bad_cand = case_dir.join("cand_bad.bin");
        let good_cand = case_dir.join("cand_good.bin");
        std::fs::write(&bad_cand, &y_bin).unwrap();
        std::fs::write(&good_cand, &x_bin).unwrap();
        let mut cache = HashMap::new();
        let mut buf = vec![0u8; 64 * 1024];
        let picked = fs_ops::select_best_case_insensitive_match(
            &[bad_cand.clone(), good_cand.clone()],
            x_bin_crc,
            &HashSet::new(),
            &mut cache,
            &mut buf,
        )
        .unwrap();
        assert_eq!(picked.as_deref(), Some(good_cand.as_path()));

        // `o_extra`: missing `x.jpg` fails strictly.
        let extra_dir = tmp.path().join("sfv_o_extra");
        std::fs::create_dir_all(&extra_dir).unwrap();
        std::fs::write(extra_dir.join("x.bin"), &x_bin).unwrap();
        let sfv_extra = extra_dir.join("extra.sfv");
        std::fs::write(
            &sfv_extra,
            format!("x.bin {x_bin_crc:08x}\nx.jpg {y_bin_crc:08x}\n"),
        )
        .unwrap();
        let err = verify_sfv_files(
            &extra_dir,
            std::slice::from_ref(&sfv_extra),
            &["nfo".into(), "sfv".into()],
            true,
            &HashSet::new(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("SFV target missing: x.jpg"),
            "o_extra unexpected err: {err}"
        );

        // `o_extra_before_real_same_crc`: `ghost.bin <crc_x>` BEFORE `x.bin <crc_x>` MUST fail
        // `SFV target missing: ghost.bin` because Pass 1 claims `x.bin` before Pass 2 runs.
        let sfv_ghost = extra_dir.join("ghost_before_real.sfv");
        std::fs::write(
            &sfv_ghost,
            format!("ghost.bin {x_bin_crc:08x}\nx.bin {x_bin_crc:08x}\n"),
        )
        .unwrap();
        let err = verify_sfv_files(
            &extra_dir,
            std::slice::from_ref(&sfv_ghost),
            &[],
            true,
            &HashSet::new(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("SFV target missing: ghost.bin"),
            "o_extra_before_real_same_crc unexpected err: {err}"
        );

        // Pass 2 CRC fallback must NEVER accept an incomplete file.
        let obf_bad_dir = tmp.path().join("sfv_obf_incomplete");
        std::fs::create_dir_all(&obf_bad_dir).unwrap();
        let obf_path = obf_bad_dir.join("deadbeef0001");
        std::fs::write(&obf_path, &x_bin).unwrap();
        let sfv_obf_bad = obf_bad_dir.join("check.sfv");
        std::fs::write(&sfv_obf_bad, format!("real.bin {x_bin_crc:08x}\n")).unwrap();
        let mut incomplete_set = HashSet::new();
        insert_normalized_path(&mut incomplete_set, obf_path);
        let err = verify_sfv_files(
            &obf_bad_dir,
            std::slice::from_ref(&sfv_obf_bad),
            &[],
            true,
            &incomplete_set,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("SFV target missing: real.bin"),
            "Pass 2 incomplete guard unexpected err: {err}"
        );

        // Unsafe target paths (`C:\x.bin`, `../x.bin`, `/x.bin`) all fail with `Invalid SFV target path`.
        for (idx, bad_target) in ["C:\\x.bin", "../x.bin", "/x.bin"].iter().enumerate() {
            let sfv_bad = extra_dir.join(format!("bad_path_{idx}.sfv"));
            std::fs::write(&sfv_bad, format!("{bad_target} {x_bin_crc:08x}\n")).unwrap();
            let err = verify_sfv_files(
                &extra_dir,
                std::slice::from_ref(&sfv_bad),
                &[],
                true,
                &HashSet::new(),
            )
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("Invalid SFV target path"),
                "unsafe path {bad_target} unexpected err: {err}"
            );
        }
    }
}
