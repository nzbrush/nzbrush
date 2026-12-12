use super::*;

#[test]
fn direct_unpack_reuse_guard_unit_invariants() {
    let tmp = tempfile::tempdir().unwrap();
    let work_dir = tmp.path().join("work");
    std::fs::create_dir_all(&work_dir).unwrap();

    // 1. `logical_path_eq`: works for missing pre-rename paths, `.`/`..` normalization, symlinks,
    //    and platform-appropriate case sensitivity.
    let missing_a = work_dir.join("./sub/../obf_vol1.bin");
    let missing_b = work_dir.join("obf_vol1.bin");
    assert!(logical_path_eq(&work_dir, &missing_a, &missing_b));
    assert!(!logical_path_eq(
        &work_dir,
        &work_dir.join("obf_vol1.bin"),
        &work_dir.join("obf_vol2.bin")
    ));
    let upper = work_dir.join("OBF_VOL1.BIN");
    assert_eq!(
        logical_path_eq(&work_dir, &missing_b, &upper),
        dir_is_case_insensitive(&work_dir)
    );

    #[cfg(unix)]
    {
        let link_work = tmp.path().join("work_symlink");
        std::os::unix::fs::symlink(&work_dir, &link_work).unwrap();
        assert!(logical_path_eq(
            &work_dir,
            &link_work.join("deleted_pre_rename.bin"),
            &work_dir.join("deleted_pre_rename.bin")
        ));
    }

    // 2. `is_archive_or_volume_path`: detects archive/split extensions and magic bytes while
    //    allowing non-archive companions.
    let arch_names = [
        "a.rar",
        "a.part01.rar",
        "a.part2.1.rar",
        "a.r00",
        "a.r99",
        "a.s00",
        "a.s99",
        "a.z01",
        "a.z99",
        "a.zip",
        "a.1.zip",
        "a.7z",
        "a.7z.001",
        "a.7z.002",
        "a.tar",
        "a.gz",
        "a.tgz",
        "a.bz2",
        "a.tbz2",
        "a.xz",
        "a.txz",
        "a.001",
        "a.999",
    ];
    for name in arch_names {
        assert!(
            is_archive_or_volume_path(&work_dir.join(name)),
            "expected archive/volume match for {name}"
        );
    }
    let companion_names = [
        "release.nfo",
        "release.sfv",
        "readme.txt",
        "cover.jpg",
        "sample.mkv",
        "movie.mp4",
        "subs.srt",
        "release.par2",
        "Movie.2025",
    ];
    for name in companion_names {
        assert!(
            !is_archive_or_volume_path(&work_dir.join(name)),
            "unexpected archive/volume match for companion {name}"
        );
    }
    let obf_zip = work_dir.join("obf_no_ext_zip");
    std::fs::write(&obf_zip, build_stored_zip_bytes(&[("x.txt", b"hi")])).unwrap();
    assert!(is_archive_or_volume_path(&obf_zip));
    std::fs::remove_file(&obf_zip).unwrap();

    // 3. `evaluate_direct_unpack_reuse`: verify every safety fallback reason.
    let unpack_staging = work_dir.join("_UNPACK_unit");
    std::fs::create_dir_all(&unpack_staging).unwrap();
    let extracted = unpack_staging.join("payload.bin");
    std::fs::write(&extracted, b"ok-payload").unwrap();

    let src1 = work_dir.join("vol1.rar");
    let src2 = work_dir.join("vol2.rar");
    std::fs::write(&src1, b"dummy1").unwrap();
    std::fs::write(&src2, b"dummy2").unwrap();

    let base_du = ExtractReport {
        format: ArchiveFormat::Rar5,
        extracted_files: vec![extracted.clone()],
        corrupt_files: Vec::new(),
        collision_renames: 0,
        source_volumes: vec![src1.clone()],
        used_password_source: None,
        encrypted: false,
        direct_unpack_multiset: None,
        nested_par2_cache: None,
    };
    let make_zc_report = |renames: Vec<(PathBuf, PathBuf)>| Par2RepairReport {
        set_id: "0123456789abcdef0123456789abcdef".into(),
        repaired_slices: 0,
        repaired_files: renames
            .iter()
            .filter_map(|(_, d)| d.file_name().map(|s| s.to_string_lossy().into_owned()))
            .collect(),
        in_place: true,
        verified_after_repair: true,
        disk_read_bytes: 0,
        zero_copy_renames: renames,
        removed_extra_sources: Vec::new(),
        all_zero_copy_renames: true,
        stripes: 0,
        stripe_size: 0,
        read_ms: 0,
        gf_ms: 0,
        write_ms: 0,
        sync_ms: 0,
    };

    assert_eq!(
        evaluate_direct_unpack_reuse(&work_dir, &unpack_staging, &base_du, &[], true, 0, &[])
            .unwrap(),
        DirectUnpackReuseDecision::Fallback {
            reason: "rar_repair_occurred"
        }
    );
    assert_eq!(
        evaluate_direct_unpack_reuse(&work_dir, &unpack_staging, &base_du, &[], false, 1, &[])
            .unwrap(),
        DirectUnpackReuseDecision::Fallback {
            reason: "par2_or_partial_failure"
        }
    );
    let mut bad_rrep = make_zc_report(vec![]);
    bad_rrep.verified_after_repair = false;
    assert_eq!(
        evaluate_direct_unpack_reuse(
            &work_dir,
            &unpack_staging,
            &base_du,
            &[bad_rrep],
            false,
            0,
            &[]
        )
        .unwrap(),
        DirectUnpackReuseDecision::Fallback {
            reason: "par2_byte_repair_occurred"
        }
    );
    let mut empty_src_du = base_du.clone();
    empty_src_du.source_volumes.clear();
    assert_eq!(
        evaluate_direct_unpack_reuse(
            &work_dir,
            &unpack_staging,
            &empty_src_du,
            &[],
            false,
            0,
            &[]
        )
        .unwrap(),
        DirectUnpackReuseDecision::Fallback {
            reason: "direct_unpack_sources_empty"
        }
    );
    let staging_touch = make_zc_report(vec![(
        work_dir.join("obf_x"),
        unpack_staging.join("touched.bin"),
    )]);
    assert_eq!(
        evaluate_direct_unpack_reuse(
            &work_dir,
            &unpack_staging,
            &base_du,
            &[staging_touch],
            false,
            0,
            &[]
        )
        .unwrap(),
        DirectUnpackReuseDecision::Fallback {
            reason: "rename_touched_unpack_staging"
        }
    );
    let overwrite_rrep = make_zc_report(vec![(work_dir.join("other_obf"), src1.clone())]);
    assert_eq!(
        evaluate_direct_unpack_reuse(
            &work_dir,
            &unpack_staging,
            &base_du,
            &[overwrite_rrep],
            false,
            0,
            &[]
        )
        .unwrap(),
        DirectUnpackReuseDecision::Fallback {
            reason: "direct_unpack_source_overwritten"
        }
    );
    let missing_dst_rrep = make_zc_report(vec![(src1.clone(), work_dir.join("nonexistent.rar"))]);
    assert_eq!(
        evaluate_direct_unpack_reuse(
            &work_dir,
            &unpack_staging,
            &base_du,
            &[missing_dst_rrep],
            false,
            0,
            &[]
        )
        .unwrap(),
        DirectUnpackReuseDecision::Fallback {
            reason: "direct_unpack_source_missing"
        }
    );
    let mut two_src_du = base_du.clone();
    two_src_du.source_volumes = vec![work_dir.join("obf_a"), work_dir.join("obf_b")];
    let collide_overwrite_rrep = make_zc_report(vec![
        (work_dir.join("obf_a"), src1.clone()),
        (work_dir.join("obf_b"), src1.clone()),
    ]);
    assert_eq!(
        evaluate_direct_unpack_reuse(
            &work_dir,
            &unpack_staging,
            &two_src_du,
            &[collide_overwrite_rrep],
            false,
            0,
            &[]
        )
        .unwrap(),
        DirectUnpackReuseDecision::Fallback {
            reason: "direct_unpack_source_overwritten"
        }
    );
    let src1_hardlink = work_dir.join("vol1_hardlink.rar");
    std::fs::hard_link(&src1, &src1_hardlink).unwrap();
    let mut hardlink_du = base_du.clone();
    hardlink_du.source_volumes = vec![src1.clone(), src1_hardlink];
    assert_eq!(
        evaluate_direct_unpack_reuse(&work_dir, &unpack_staging, &hardlink_du, &[], false, 0, &[])
            .unwrap(),
        DirectUnpackReuseDecision::Fallback {
            reason: "direct_unpack_source_collision"
        }
    );
    let split_target = work_dir.join("extra.001");
    std::fs::write(&split_target, b"split-part").unwrap();
    let non_du_arch_rrep = make_zc_report(vec![(work_dir.join("obf_split"), split_target)]);
    assert_eq!(
        evaluate_direct_unpack_reuse(
            &work_dir,
            &unpack_staging,
            &base_du,
            &[non_du_arch_rrep],
            false,
            0,
            &[]
        )
        .unwrap(),
        DirectUnpackReuseDecision::Fallback {
            reason: "renamed_archive_not_in_direct_unpack"
        }
    );
}

#[tokio::test]
async fn direct_unpack_reuse_after_zero_copy_par2_rename_positive_and_negative_e2e() {
    use nzbrush_core::archive::{create_rar5_volumes, DirectUnpacker};
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let mut seed: u64 = 0xD1B5_4A32_D192_ED03;
    let payload: Vec<u8> = (0..(48 * 1024usize))
        .map(|_| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as u8
        })
        .collect();
    let vol_names = [
        "movie.part1.rar".to_string(),
        "movie.part2.rar".to_string(),
        "movie.part3.rar".to_string(),
    ];
    let obf_names = ["obf_alpha", "obf_beta", "obf_gamma"];

    // Positive 1 (pp=Delete) & Positive 2 (pp=Unpack):
    // Obfuscated multi-volume RAR + PAR2 + Direct Unpack -> PAR2 pure zero-copy renames ->
    // Direct Unpack reused (sentinel survives!), renamed archives deleted on Delete and kept on Unpack.
    for (tag, pp_level) in [
        ("pos1_delete", PostProcessLevel::Delete),
        ("pos2_unpack", PostProcessLevel::Unpack),
    ] {
        let nzb_files = ["obf_alpha", "obf_beta", "obf_gamma", "release.par2"];
        let (cfg, store, mut job) = make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        job.pp_level = pp_level;
        store.update_job(&job).unwrap();

        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &vol_names,
            false,
            None,
        )
        .unwrap();
        let orig_vol_bytes: Vec<Vec<u8>> = vols.iter().map(|p| std::fs::read(p).unwrap()).collect();
        create_par2_set(&vols, &job.work_dir, "release", 4096, &[]).unwrap();

        let obf_paths: Vec<PathBuf> = obf_names
            .iter()
            .zip(&vols)
            .map(|(obf, canon)| {
                let dst = job.work_dir.join(obf);
                std::fs::rename(canon, &dst).unwrap();
                dst
            })
            .collect();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let unpack_staging = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        let mut du = DirectUnpacker::new(unpack_staging.clone(), false);
        for p in &obf_paths {
            assert!(du.feed_volume(p).unwrap());
        }
        let du_rep = du.finish().expect("DirectUnpacker must finish cleanly");
        std::fs::write(unpack_staging.join("du_sentinel.txt"), b"reused-ok").unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            Some(du_rep),
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                par2_repair,
                used_direct_unpack,
                ..
            } => {
                assert!(used_direct_unpack, "{tag}: expected Direct Unpack reuse");
                assert_eq!(par2_repair.len(), 1);
                assert_eq!(par2_repair[0].repaired_slices, 0);
                assert!(par2_repair[0].all_zero_copy_renames);
                assert_eq!(par2_repair[0].disk_read_bytes, 0);
                assert_eq!(par2_repair[0].zero_copy_renames.len(), 3);
                assert!(
                    final_dir.join("du_sentinel.txt").is_file(),
                    "{tag}: sentinel must survive when _UNPACK_ is reused without re-extracting"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                let slog = serde_json::to_string(&job.stage_log).unwrap();
                assert!(
                    slog.contains("zero-copy PAR2 rename"),
                    "{tag}: stage log should mention zero-copy PAR2 rename: {slog}"
                );
                for (i, name) in vol_names.iter().enumerate() {
                    if pp_level == PostProcessLevel::Delete {
                        assert!(
                            !final_dir.join(name).exists(),
                            "{tag}: renamed archive {name} must be deleted at pp=Delete"
                        );
                    } else {
                        assert_eq!(
                            std::fs::read(final_dir.join(name)).unwrap(),
                            orig_vol_bytes[i],
                            "{tag}: renamed archive {name} must be preserved at pp=Unpack"
                        );
                    }
                }
                for obf in obf_names {
                    assert!(!final_dir.join(obf).exists());
                }
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // Positive 3: Obfuscated multi-volume RAR + obfuscated companion `.nfo` both renamed by PAR2
    // -> Direct Unpack reused, extracted payload AND renamed `.nfo` published cleanly!
    {
        let tag = "pos3_companion_nfo";
        let nzb_files = ["obf_v1", "obf_v2", "obf_nfo", "release.par2"];
        let (cfg, store, mut job) = make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);

        let two_names = ["movie.part1.rar".to_string(), "movie.part2.rar".to_string()];
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &two_names,
            false,
            None,
        )
        .unwrap();
        let nfo_bytes = b"Movie.2026.1080p - Release NFO\r\n";
        let nfo_canon = job.work_dir.join("movie.nfo");
        std::fs::write(&nfo_canon, nfo_bytes).unwrap();

        let mut protected = vols.clone();
        protected.push(nfo_canon.clone());
        create_par2_set(&protected, &job.work_dir, "release", 4096, &[]).unwrap();

        let obf_v1 = job.work_dir.join("obf_v1");
        let obf_v2 = job.work_dir.join("obf_v2");
        let obf_nfo = job.work_dir.join("obf_nfo");
        std::fs::rename(&vols[0], &obf_v1).unwrap();
        std::fs::rename(&vols[1], &obf_v2).unwrap();
        std::fs::rename(&nfo_canon, &obf_nfo).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let unpack_staging = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        let mut du = DirectUnpacker::new(unpack_staging.clone(), false);
        assert!(du.feed_volume(&obf_v1).unwrap());
        assert!(du.feed_volume(&obf_v2).unwrap());
        let du_rep = du.finish().expect("DirectUnpacker must finish cleanly");
        std::fs::write(unpack_staging.join("du_sentinel.txt"), b"reused-nfo").unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            Some(du_rep),
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                used_direct_unpack,
                ..
            } => {
                assert!(
                    used_direct_unpack,
                    "companion .nfo rename must still reuse Direct Unpack"
                );
                assert!(final_dir.join("du_sentinel.txt").is_file());
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                assert_eq!(
                    std::fs::read(final_dir.join("movie.nfo")).unwrap(),
                    nfo_bytes
                );
                assert!(!final_dir.join("movie.part1.rar").exists());
                assert!(!final_dir.join("movie.part2.rar").exists());
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // Negative 1: Damaged obfuscated RAR volume requiring PAR2 RS slice repair (`repaired_slices > 0`)
    // + stale pre-repair Direct Unpack report -> MUST fall back, delete stale `_UNPACK_`, re-extract!
    {
        let tag = "neg1_rs_repair";
        let nzb_files = ["obf_v1", "obf_v2", "release.par2", "release.vol00+04.par2"];
        let (cfg, store, mut job) = make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);

        let two_names = ["movie.part1.rar".to_string(), "movie.part2.rar".to_string()];
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &two_names,
            false,
            None,
        )
        .unwrap();
        create_par2_set(&vols, &job.work_dir, "release", 4096, &[(0, 4)]).unwrap();

        let obf_v1 = job.work_dir.join("obf_v1");
        let obf_v2 = job.work_dir.join("obf_v2");
        std::fs::rename(&vols[0], &obf_v1).unwrap();
        std::fs::rename(&vols[1], &obf_v2).unwrap();

        let unpack_staging = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        let mut du = DirectUnpacker::new(unpack_staging.clone(), false);
        assert!(du.feed_volume(&obf_v1).unwrap());
        assert!(du.feed_volume(&obf_v2).unwrap());
        let du_rep = du.finish().expect("DirectUnpacker must finish cleanly");
        // Overwrite staged payload with stale bytes + sentinel to prove fallback deletes `_UNPACK_`.
        std::fs::write(unpack_staging.join("payload.bin"), b"stale-pre-repair").unwrap();
        std::fs::write(unpack_staging.join("du_sentinel.txt"), b"stale").unwrap();

        // Corrupt 1 slice in `obf_v2` so PAR2 RS repair is required.
        let mut dmg = std::fs::read(&obf_v2).unwrap();
        let dmg_end = 8192.min(dmg.len());
        for b in &mut dmg[4096..dmg_end] {
            *b ^= 0xFF;
        }
        std::fs::write(&obf_v2, &dmg).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            Some(du_rep),
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                par2_repair,
                used_direct_unpack,
                ..
            } => {
                assert!(
                    !used_direct_unpack,
                    "RS slice repair must force fallback from Direct Unpack"
                );
                assert_eq!(par2_repair.len(), 1);
                assert!(par2_repair[0].repaired_slices > 0);
                assert!(!par2_repair[0].all_zero_copy_renames);
                assert!(
                    !final_dir.join("du_sentinel.txt").exists(),
                    "stale _UNPACK_ must be deleted on fallback"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // Negative 2: Byte-shifted obfuscated RAR volume (`m == 0`, temp-copy reconstruction,
    // `all_zero_copy_renames == false`) + Direct Unpack report -> MUST fall back and re-extract!
    {
        let tag = "neg2_byte_shift";
        let nzb_files = ["obf_v1", "obf_v2", "release.par2"];
        let (cfg, store, mut job) = make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);

        let two_names = ["movie.part1.rar".to_string(), "movie.part2.rar".to_string()];
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &two_names,
            false,
            None,
        )
        .unwrap();
        create_par2_set(&vols, &job.work_dir, "release", 4096, &[]).unwrap();

        let obf_v1 = job.work_dir.join("obf_v1");
        let obf_v2 = job.work_dir.join("obf_v2");
        std::fs::rename(&vols[0], &obf_v1).unwrap();
        std::fs::rename(&vols[1], &obf_v2).unwrap();

        let unpack_staging = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        let mut du = DirectUnpacker::new(unpack_staging.clone(), false);
        assert!(du.feed_volume(&obf_v1).unwrap());
        assert!(du.feed_volume(&obf_v2).unwrap());
        let du_rep = du.finish().expect("DirectUnpacker must finish cleanly");
        std::fs::write(unpack_staging.join("payload.bin"), b"stale-shifted").unwrap();
        std::fs::write(unpack_staging.join("du_sentinel.txt"), b"stale").unwrap();

        // Prepend extra garbage bytes to `obf_v2` so m==0 reconstruction must byte-copy.
        let mut shifted = vec![0x5Au8; 53];
        shifted.extend_from_slice(&std::fs::read(&obf_v2).unwrap());
        std::fs::write(&obf_v2, &shifted).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            Some(du_rep),
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                par2_repair,
                used_direct_unpack,
                ..
            } => {
                assert!(
                    !used_direct_unpack,
                    "byte-shift copy reconstruction must force fallback from Direct Unpack"
                );
                assert_eq!(par2_repair.len(), 1);
                assert_eq!(par2_repair[0].repaired_slices, 0);
                assert!(!par2_repair[0].all_zero_copy_renames);
                assert!(par2_repair[0].disk_read_bytes > 0);
                assert!(!final_dir.join("du_sentinel.txt").exists());
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // Negative 3: Obfuscated RAR extracted by Direct Unpack + second obfuscated `.zip` revealed
    // by PAR2 zero-copy rename -> MUST fall back and extract BOTH archives!
    {
        let tag = "neg3_second_zip_revealed";
        let nzb_files = ["obf_v1", "obf_v2", "obf_zip", "release.par2"];
        let (cfg, store, mut job) = make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);

        let two_names = ["movie.part1.rar".to_string(), "movie.part2.rar".to_string()];
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &two_names,
            false,
            None,
        )
        .unwrap();
        let bonus_payload = b"bonus-zip-extracted-content-exact";
        let zip_canon = job.work_dir.join("bonus.zip");
        std::fs::write(
            &zip_canon,
            build_stored_zip_bytes(&[("bonus.txt", bonus_payload)]),
        )
        .unwrap();

        let mut protected = vols.clone();
        protected.push(zip_canon.clone());
        create_par2_set(&protected, &job.work_dir, "release", 4096, &[]).unwrap();

        let obf_v1 = job.work_dir.join("obf_v1");
        let obf_v2 = job.work_dir.join("obf_v2");
        let obf_zip = job.work_dir.join("obf_zip");
        std::fs::rename(&vols[0], &obf_v1).unwrap();
        std::fs::rename(&vols[1], &obf_v2).unwrap();
        std::fs::rename(&zip_canon, &obf_zip).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let unpack_staging = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        let mut du = DirectUnpacker::new(unpack_staging.clone(), false);
        assert!(du.feed_volume(&obf_v1).unwrap());
        assert!(du.feed_volume(&obf_v2).unwrap());
        let du_rep = du.finish().expect("DirectUnpacker must finish cleanly");
        std::fs::write(unpack_staging.join("du_sentinel.txt"), b"stale").unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            Some(du_rep),
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                par2_repair,
                used_direct_unpack,
                ..
            } => {
                assert!(
                    !used_direct_unpack,
                    "revealed second archive (.zip) must force fallback from Direct Unpack"
                );
                assert_eq!(par2_repair.len(), 1);
                assert!(par2_repair[0].all_zero_copy_renames);
                assert!(!final_dir.join("du_sentinel.txt").exists());
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                assert_eq!(
                    std::fs::read(final_dir.join("bonus.txt")).unwrap(),
                    bonus_payload
                );
                assert!(!final_dir.join("bonus.zip").exists());
                assert!(!final_dir.join("movie.part1.rar").exists());
                assert!(!final_dir.join("movie.part2.rar").exists());
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // Negative 4: Direct Unpack report whose extracted file in `_UNPACK_` was deleted/missing
    // on disk -> MUST fall back and re-extract cleanly!
    {
        let tag = "neg4_missing_extracted_file";
        let nzb_files = ["obf_v1", "obf_v2", "release.par2"];
        let (cfg, store, mut job) = make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);

        let two_names = ["movie.part1.rar".to_string(), "movie.part2.rar".to_string()];
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &two_names,
            false,
            None,
        )
        .unwrap();
        create_par2_set(&vols, &job.work_dir, "release", 4096, &[]).unwrap();

        let obf_v1 = job.work_dir.join("obf_v1");
        let obf_v2 = job.work_dir.join("obf_v2");
        std::fs::rename(&vols[0], &obf_v1).unwrap();
        std::fs::rename(&vols[1], &obf_v2).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let unpack_staging = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        let mut du = DirectUnpacker::new(unpack_staging.clone(), false);
        assert!(du.feed_volume(&obf_v1).unwrap());
        assert!(du.feed_volume(&obf_v2).unwrap());
        let du_rep = du.finish().expect("DirectUnpacker must finish cleanly");
        std::fs::remove_file(unpack_staging.join("payload.bin")).unwrap();
        std::fs::write(unpack_staging.join("du_sentinel.txt"), b"stale").unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            Some(du_rep),
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                used_direct_unpack,
                ..
            } => {
                assert!(
                    !used_direct_unpack,
                    "missing extracted file in _UNPACK_ must force fallback from Direct Unpack"
                );
                assert!(!final_dir.join("du_sentinel.txt").exists());
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn phase2_streaming_cache_reuse_single_and_multi_set_e2e() {
    use nzbrush_core::archive::{create_rar5_volumes, DirectUnpacker};
    use nzbrush_core::par2::{create_par2_set, load_par2_files, StreamingPar2Verifier};

    let tmp = tempfile::tempdir().unwrap();

    // 1. Combined Opt 1 + Opt 2: single-set obfuscated 2-volume RAR (> 16 KiB per volume)
    //    with StreamingPar2Verifier + DirectUnpacker -> prefix-only Phase 2 reread AND
    //    Direct Unpack reused after zero-copy PAR2 rename.
    {
        let tag = "combined_opt1_opt2_single_set";
        let payload: Vec<u8> = (0..(96 * 1024))
            .map(|i| ((i * 73 + 19) & 0xff) as u8)
            .collect();
        let nzb_files = ["obf_vol_a", "obf_vol_b", "release.par2"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;

        let two_names = ["movie.part1.rar".to_string(), "movie.part2.rar".to_string()];
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &two_names,
            false,
            None,
        )
        .unwrap();
        let v0_bytes = std::fs::read(&vols[0]).unwrap();
        let v1_bytes = std::fs::read(&vols[1]).unwrap();
        assert!(v0_bytes.len() > 24 * 1024 && v1_bytes.len() > 24 * 1024);

        let par2_paths = create_par2_set(&vols, &job.work_dir, "release", 8192, &[]).unwrap();
        let loaded_sets = load_par2_files(&par2_paths).unwrap();
        let mut sv = StreamingPar2Verifier::default();
        for set in loaded_sets.values() {
            sv.register_set(set);
        }

        let obf_a = job.work_dir.join("obf_vol_a");
        let obf_b = job.work_dir.join("obf_vol_b");
        std::fs::rename(&vols[0], &obf_a).unwrap();
        std::fs::rename(&vols[1], &obf_b).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        // Bind obfuscated aliases and streaming-verify every slice just like download.rs does.
        assert!(sv
            .try_bind_by_prefix("obf_vol_a", &v0_bytes, None)
            .is_some());
        assert!(sv
            .try_bind_by_prefix("obf_vol_b", &v1_bytes, None)
            .is_some());
        sv.feed_contiguous_range("obf_vol_a", 0, &v0_bytes, v0_bytes.len() as u64);
        sv.feed_contiguous_range("obf_vol_b", 0, &v1_bytes, v1_bytes.len() as u64);

        let unpack_staging = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        let mut du = DirectUnpacker::new(unpack_staging.clone(), false);
        assert!(du.feed_volume(&obf_a).unwrap());
        assert!(du.feed_volume(&obf_b).unwrap());
        let du_rep = du.finish().expect("DirectUnpacker must finish cleanly");
        std::fs::write(unpack_staging.join("du_sentinel.txt"), b"reused_ok").unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            (v0_bytes.len() + v1_bytes.len()) as u64,
            Some(Arc::new(sv)),
            Some(du_rep),
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                par2_verify,
                par2_repair,
                used_direct_unpack,
                ..
            } => {
                assert_eq!(par2_verify.len(), 1);
                assert_eq!(
                    par2_verify[0].disk_reread_bytes,
                    16_384 * 2,
                    "Phase 2 must only read 16 KiB prefixes when streaming cache covers all slices"
                );
                assert!(par2_verify[0]
                    .files
                    .iter()
                    .all(|f| f.verified_without_reread));
                assert_eq!(par2_repair.len(), 1);
                assert!(par2_repair[0].all_zero_copy_renames);
                assert_eq!(par2_repair[0].disk_read_bytes, 0);
                assert!(used_direct_unpack);
                assert_eq!(
                    std::fs::read(final_dir.join("du_sentinel.txt")).unwrap(),
                    b"reused_ok"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                assert!(!final_dir.join("movie.part1.rar").exists());
                assert!(!final_dir.join("movie.part2.rar").exists());
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // 2. Multi-set obfuscated PostProc: two independent PAR2 sets go through
    //    `multi_set && vrep.needs_repair` -> `verify_par2_set_phase2_with_streaming_cancellable`.
    {
        let tag = "multi_set_phase2_streaming_reuse";
        let data_a: Vec<u8> = (0..(64 * 1024))
            .map(|i| ((i * 29 + 3) & 0xff) as u8)
            .collect();
        let data_b: Vec<u8> = (0..(64 * 1024))
            .map(|i| ((i * 53 + 11) & 0xff) as u8)
            .collect();
        let nzb_files = ["obf_alpha", "obf_beta", "set_a.par2", "set_b.par2"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.par2_full_md5_verify = false;
        cfg.deobfuscate_final_filenames = false;
        job.pp_level = PostProcessLevel::Repair;

        let alpha_canon = job.work_dir.join("alpha.bin");
        let beta_canon = job.work_dir.join("beta.bin");
        std::fs::write(&alpha_canon, &data_a).unwrap();
        std::fs::write(&beta_canon, &data_b).unwrap();
        let par2_a = create_par2_set(
            std::slice::from_ref(&alpha_canon),
            &job.work_dir,
            "set_a",
            8192,
            &[],
        )
        .unwrap();
        let par2_b = create_par2_set(
            std::slice::from_ref(&beta_canon),
            &job.work_dir,
            "set_b",
            8192,
            &[],
        )
        .unwrap();

        let mut sv = StreamingPar2Verifier::default();
        for p in [&par2_a, &par2_b] {
            for set in load_par2_files(p).unwrap().values() {
                sv.register_set(set);
            }
        }

        std::fs::rename(&alpha_canon, job.work_dir.join("obf_alpha")).unwrap();
        std::fs::rename(&beta_canon, job.work_dir.join("obf_beta")).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        assert!(sv.try_bind_by_prefix("obf_alpha", &data_a, None).is_some());
        assert!(sv.try_bind_by_prefix("obf_beta", &data_b, None).is_some());
        sv.feed_contiguous_range("obf_alpha", 0, &data_a, data_a.len() as u64);
        sv.feed_contiguous_range("obf_beta", 0, &data_b, data_b.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            (data_a.len() + data_b.len()) as u64,
            Some(Arc::new(sv)),
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                par2_verify,
                par2_repair,
                ..
            } => {
                assert_eq!(par2_verify.len(), 2);
                for vrep in &par2_verify {
                    assert!(
                        vrep.disk_reread_bytes <= 16_384 * 2,
                        "multi-set Phase 2 should read only 16 KiB prefixes (got {})",
                        vrep.disk_reread_bytes
                    );
                    assert!(vrep.files.iter().all(|f| f.verified_without_reread));
                }
                assert_eq!(par2_repair.len(), 2);
                assert!(par2_repair.iter().all(|r| r.all_zero_copy_renames));
                assert_eq!(std::fs::read(final_dir.join("alpha.bin")).unwrap(), data_a);
                assert_eq!(std::fs::read(final_dir.join("beta.bin")).unwrap(), data_b);
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // 3. Multi-set negative control: `par2_full_md5_verify = true` MUST NOT trust streaming cache
    //    when on-disk bytes past 16 KiB were tampered.
    {
        let tag = "multi_set_full_md5_detects_tamper";
        let gen_non_repeating = |mut seed: u64, len: usize| -> Vec<u8> {
            (0..len)
                .map(|_| {
                    seed = seed
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    (seed >> 33) as u8
                })
                .collect()
        };
        let data_a = gen_non_repeating(0x1111_2222_3333_4444, 64 * 1024);
        let data_b = gen_non_repeating(0x5555_6666_7777_8888, 64 * 1024);
        let nzb_files = ["obf_alpha", "obf_beta", "set_a.par2", "set_b.par2"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.par2_full_md5_verify = true;
        cfg.deobfuscate_final_filenames = false;
        job.pp_level = PostProcessLevel::Repair;

        let alpha_canon = job.work_dir.join("alpha.bin");
        let beta_canon = job.work_dir.join("beta.bin");
        std::fs::write(&alpha_canon, &data_a).unwrap();
        std::fs::write(&beta_canon, &data_b).unwrap();
        let par2_a = create_par2_set(
            std::slice::from_ref(&alpha_canon),
            &job.work_dir,
            "set_a",
            8192,
            &[],
        )
        .unwrap();
        let par2_b = create_par2_set(
            std::slice::from_ref(&beta_canon),
            &job.work_dir,
            "set_b",
            8192,
            &[],
        )
        .unwrap();

        let mut sv = StreamingPar2Verifier::default();
        for p in [&par2_a, &par2_b] {
            for set in load_par2_files(p).unwrap().values() {
                sv.register_set(set);
            }
        }

        // Feed intact bytes into streaming cache, then corrupt disk bytes past 16 KiB in obf_beta.
        assert!(sv.try_bind_by_prefix("obf_alpha", &data_a, None).is_some());
        assert!(sv.try_bind_by_prefix("obf_beta", &data_b, None).is_some());
        sv.feed_contiguous_range("obf_alpha", 0, &data_a, data_a.len() as u64);
        sv.feed_contiguous_range("obf_beta", 0, &data_b, data_b.len() as u64);

        let mut tampered_b = data_b.clone();
        tampered_b[32 * 1024] ^= 0xff;
        std::fs::rename(&alpha_canon, job.work_dir.join("obf_alpha")).unwrap();
        std::fs::remove_file(&beta_canon).unwrap();
        std::fs::write(job.work_dir.join("obf_beta"), &tampered_b).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            (data_a.len() + data_b.len()) as u64,
            Some(Arc::new(sv)),
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        assert!(
            matches!(res, PostProcResult::Failed { .. }),
            "full_md5_verify=true must detect tampered bytes past 16 KiB in multi-set Phase 2, got {res:?}"
        );
    }
}
