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
    std::fs::write(&obf_zip, build_test_stored_zip_archive(&[("x.txt", b"hi")])).unwrap();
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

    let mut bad_rrep = make_zc_report(vec![]);
    bad_rrep.verified_after_repair = false;
    let mut empty_src_du = base_du.clone();
    empty_src_du.source_volumes.clear();
    let mut two_src_du = base_du.clone();
    two_src_du.source_volumes = vec![work_dir.join("obf_a"), work_dir.join("obf_b")];
    let src1_hardlink = work_dir.join("vol1_hardlink.rar");
    std::fs::hard_link(&src1, &src1_hardlink).unwrap();
    let mut hardlink_du = base_du.clone();
    hardlink_du.source_volumes = vec![src1.clone(), src1_hardlink];
    let split_target = work_dir.join("extra.001");
    std::fs::write(&split_target, b"split-part").unwrap();

    for (du, rreps, rar_repaired, broken_cnt, expected_reason) in [
        (&base_du, vec![], true, 0i32, "rar_repair_occurred"),
        (&base_du, vec![], false, 1, "par2_or_partial_failure"),
        (
            &base_du,
            vec![bad_rrep],
            false,
            0,
            "par2_byte_repair_occurred",
        ),
        (
            &empty_src_du,
            vec![],
            false,
            0,
            "direct_unpack_sources_empty",
        ),
        (
            &base_du,
            vec![make_zc_report(vec![(
                work_dir.join("obf_x"),
                unpack_staging.join("touched.bin"),
            )])],
            false,
            0,
            "rename_touched_unpack_staging",
        ),
        (
            &base_du,
            vec![make_zc_report(vec![(
                work_dir.join("other_obf"),
                src1.clone(),
            )])],
            false,
            0,
            "direct_unpack_source_overwritten",
        ),
        (
            &base_du,
            vec![make_zc_report(vec![(
                src1.clone(),
                work_dir.join("nonexistent.rar"),
            )])],
            false,
            0,
            "direct_unpack_source_missing",
        ),
        (
            &two_src_du,
            vec![make_zc_report(vec![
                (work_dir.join("obf_a"), src1.clone()),
                (work_dir.join("obf_b"), src1.clone()),
            ])],
            false,
            0,
            "direct_unpack_source_overwritten",
        ),
        (
            &hardlink_du,
            vec![],
            false,
            0,
            "direct_unpack_source_collision",
        ),
        (
            &base_du,
            vec![make_zc_report(vec![(
                work_dir.join("obf_split"),
                split_target,
            )])],
            false,
            0,
            "renamed_archive_not_in_direct_unpack",
        ),
    ] {
        assert_eq!(
            evaluate_direct_unpack_reuse(
                &work_dir,
                &unpack_staging,
                du,
                &rreps,
                rar_repaired,
                broken_cnt,
                &[]
            )
            .unwrap(),
            DirectUnpackReuseDecision::Fallback {
                reason: expected_reason
            }
        );
    }
}

#[tokio::test]
async fn direct_unpack_reuse_after_zero_copy_par2_rename_positive_and_negative_e2e() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let payload = deterministic_payload(48 * 1024, 0xD1B5_4A32_D192_ED03);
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
        let mut h = PostProcTestHarness::new(&tmp.path().join(tag), tag, &nzb_files);
        h.set_pp(pp_level);

        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            h.work_dir(),
            &vol_names,
            false,
            None,
        )
        .unwrap();
        let orig_vol_bytes: Vec<Vec<u8>> = vols.iter().map(|p| std::fs::read(p).unwrap()).collect();
        create_par2_set(&vols, h.work_dir(), "release", 4096, &[]).unwrap();

        let obf_paths: Vec<PathBuf> = obf_names
            .iter()
            .zip(&vols)
            .map(|(obf, canon)| {
                let dst = h.work_dir().join(obf);
                std::fs::rename(canon, &dst).unwrap();
                dst
            })
            .collect();
        h.mark_all_completed(&nzb_files);

        let (_unpack_staging, du_rep) =
            h.seed_direct_unpack(&obf_paths, Some(("du_sentinel.txt", b"reused-ok")));

        let res = h
            .bytes_tried(payload.len() as u64)
            .direct_unpack_report(du_rep)
            .run_ok()
            .await;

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
                assert!(final_dir.join("du_sentinel.txt").is_file(), "{tag}");
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                let slog = serde_json::to_string(&h.job.stage_log).unwrap();
                assert!(slog.contains("zero-copy PAR2 rename"), "{tag}: {slog}");
                for (i, name) in vol_names.iter().enumerate() {
                    if pp_level == PostProcessLevel::Delete {
                        assert!(!final_dir.join(name).exists(), "{tag}: {name}");
                    } else {
                        assert_eq!(
                            std::fs::read(final_dir.join(name)).unwrap(),
                            orig_vol_bytes[i]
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

    // Shared 2-volume obfuscated RAR + PAR2 + Direct Unpack builder for Positive 3 & Negative 1..4.
    let two_names = ["movie.part1.rar".to_string(), "movie.part2.rar".to_string()];
    let setup_2vol_case = |tag: &str,
                           nzb_files: &[&str],
                           rec_blocks: &[(u32, u32)],
                           extra_canon: Option<(&str, &[u8], &str)>|
     -> (PostProcTestHarness, PathBuf, PathBuf, ExtractReport) {
        let h = PostProcTestHarness::new(&tmp.path().join(tag), tag, nzb_files);
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            h.work_dir(),
            &two_names,
            false,
            None,
        )
        .unwrap();
        let mut protected = vols.clone();
        let extra_pair = extra_canon.map(|(canon_name, bytes, obf_name)| {
            let p = h.write_work_file(canon_name, bytes);
            protected.push(p.clone());
            (p, h.work_dir().join(obf_name))
        });
        create_par2_set(&protected, h.work_dir(), "release", 4096, rec_blocks).unwrap();

        let obf_v1 = h.work_dir().join("obf_v1");
        let obf_v2 = h.work_dir().join("obf_v2");
        std::fs::rename(&vols[0], &obf_v1).unwrap();
        std::fs::rename(&vols[1], &obf_v2).unwrap();
        if let Some((canon_p, obf_p)) = extra_pair {
            std::fs::rename(&canon_p, &obf_p).unwrap();
        }
        let (unpack_staging, du_rep) = h.seed_direct_unpack(
            &[obf_v1, obf_v2.clone()],
            Some(("du_sentinel.txt", b"stale")),
        );
        (h, obf_v2, unpack_staging, du_rep)
    };

    // Positive 3: Obfuscated RAR + obfuscated companion `.nfo` both renamed by PAR2 -> reused!
    {
        let nfo_bytes = b"Movie.2026.1080p - Release NFO\r\n";
        let nzb = ["obf_v1", "obf_v2", "obf_nfo", "release.par2"];
        let (mut h, _, _, du_rep) = setup_2vol_case(
            "pos3_companion_nfo",
            &nzb,
            &[],
            Some(("movie.nfo", nfo_bytes, "obf_nfo")),
        );
        h.mark_all_completed(&nzb);
        match h
            .bytes_tried(payload.len() as u64)
            .direct_unpack_report(du_rep)
            .run_ok()
            .await
        {
            PostProcResult::Completed {
                final_dir,
                used_direct_unpack,
                ..
            } => {
                assert!(used_direct_unpack);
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
            other => panic!("pos3_companion_nfo: expected Completed, got {other:?}"),
        }
    }

    // Negative 1..4: RS slice repair, byte-shift m==0 copy, revealed 2nd `.zip`, and missing extracted file
    // all MUST fall back (`!used_direct_unpack`), wipe stale `_UNPACK_` sentinel, and extract clean output!
    let bonus_payload = b"bonus-zip-extracted-content-exact";
    let bonus_zip = build_test_stored_zip_archive(&[("bonus.txt", bonus_payload)]);
    for (tag, mode) in [
        ("neg1_rs_repair", "rs_repair"),
        ("neg2_byte_shift", "byte_shift"),
        ("neg3_second_zip_revealed", "second_zip"),
        ("neg4_missing_extracted_file", "missing_extracted"),
    ] {
        let (nzb_vec, rec_blocks, extra_canon) = match mode {
            "rs_repair" => (
                vec!["obf_v1", "obf_v2", "release.par2", "release.vol00+04.par2"],
                &[(0u32, 4u32)][..],
                None,
            ),
            "second_zip" => (
                vec!["obf_v1", "obf_v2", "obf_zip", "release.par2"],
                &[][..],
                Some(("bonus.zip", bonus_zip.as_slice(), "obf_zip")),
            ),
            _ => (vec!["obf_v1", "obf_v2", "release.par2"], &[][..], None),
        };
        let (mut h, obf_v2, unpack_staging, du_rep) =
            setup_2vol_case(tag, &nzb_vec, rec_blocks, extra_canon);

        match mode {
            "rs_repair" => {
                std::fs::write(unpack_staging.join("payload.bin"), b"stale-pre-repair").unwrap();
                let mut dmg = std::fs::read(&obf_v2).unwrap();
                let dmg_end = 8192.min(dmg.len());
                for b in &mut dmg[4096..dmg_end] {
                    *b ^= 0xFF;
                }
                std::fs::write(&obf_v2, &dmg).unwrap();
            }
            "byte_shift" => {
                std::fs::write(unpack_staging.join("payload.bin"), b"stale-shifted").unwrap();
                let mut shifted = vec![0x5Au8; 53];
                shifted.extend_from_slice(&std::fs::read(&obf_v2).unwrap());
                std::fs::write(&obf_v2, &shifted).unwrap();
            }
            "missing_extracted" => {
                std::fs::remove_file(unpack_staging.join("payload.bin")).unwrap();
            }
            _ => {}
        }
        h.mark_all_completed(&nzb_vec);

        match h
            .bytes_tried(payload.len() as u64)
            .direct_unpack_report(du_rep)
            .run_ok()
            .await
        {
            PostProcResult::Completed {
                final_dir,
                par2_repair,
                used_direct_unpack,
                ..
            } => {
                assert!(
                    !used_direct_unpack,
                    "{tag}: must fall back from Direct Unpack"
                );
                assert!(!final_dir.join("du_sentinel.txt").exists(), "{tag}");
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                match mode {
                    "rs_repair" => {
                        assert_eq!(par2_repair.len(), 1);
                        assert!(par2_repair[0].repaired_slices > 0);
                        assert!(!par2_repair[0].all_zero_copy_renames);
                    }
                    "byte_shift" => {
                        assert_eq!(par2_repair.len(), 1);
                        assert_eq!(par2_repair[0].repaired_slices, 0);
                        assert!(!par2_repair[0].all_zero_copy_renames);
                        assert!(par2_repair[0].disk_read_bytes > 0);
                    }
                    "second_zip" => {
                        assert_eq!(par2_repair.len(), 1);
                        assert!(par2_repair[0].all_zero_copy_renames);
                        assert_eq!(
                            std::fs::read(final_dir.join("bonus.txt")).unwrap(),
                            bonus_payload
                        );
                        assert!(!final_dir.join("bonus.zip").exists());
                        assert!(!final_dir.join("movie.part1.rar").exists());
                        assert!(!final_dir.join("movie.part2.rar").exists());
                    }
                    _ => {}
                }
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn phase2_streaming_cache_reuse_single_and_multi_set_e2e() {
    use nzbrush_core::archive::create_rar5_volumes;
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
        let mut h = PostProcTestHarness::new(&tmp.path().join(tag), tag, &nzb_files);
        h.no_deobfuscate();

        let two_names = ["movie.part1.rar".to_string(), "movie.part2.rar".to_string()];
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            h.work_dir(),
            &two_names,
            false,
            None,
        )
        .unwrap();
        let v0_bytes = std::fs::read(&vols[0]).unwrap();
        let v1_bytes = std::fs::read(&vols[1]).unwrap();
        assert!(v0_bytes.len() > 24 * 1024 && v1_bytes.len() > 24 * 1024);

        let par2_paths = create_par2_set(&vols, h.work_dir(), "release", 8192, &[]).unwrap();
        let loaded_sets = load_par2_files(&par2_paths).unwrap();
        let mut sv = StreamingPar2Verifier::default();
        for set in loaded_sets.values() {
            sv.register_set(set);
        }

        let obf_a = h.work_dir().join("obf_vol_a");
        let obf_b = h.work_dir().join("obf_vol_b");
        std::fs::rename(&vols[0], &obf_a).unwrap();
        std::fs::rename(&vols[1], &obf_b).unwrap();
        h.mark_all_completed(&nzb_files);

        // Bind obfuscated aliases and streaming-verify every slice just like download.rs does.
        assert!(sv
            .try_bind_by_prefix("obf_vol_a", &v0_bytes, None)
            .is_some());
        assert!(sv
            .try_bind_by_prefix("obf_vol_b", &v1_bytes, None)
            .is_some());
        sv.feed_contiguous_range("obf_vol_a", 0, &v0_bytes, v0_bytes.len() as u64);
        sv.feed_contiguous_range("obf_vol_b", 0, &v1_bytes, v1_bytes.len() as u64);

        let (_unpack_staging, du_rep) =
            h.seed_direct_unpack(&[obf_a, obf_b], Some(("du_sentinel.txt", b"reused_ok")));

        let res = h
            .bytes_tried((v0_bytes.len() + v1_bytes.len()) as u64)
            .streaming_par2(Arc::new(sv))
            .direct_unpack_report(du_rep)
            .run_ok()
            .await;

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

    // 2 & 3: Multi-set obfuscated PostProc Phase 2 streaming reuse (`full_md5_verify = false`) vs
    //        negative tamper detection (`full_md5_verify = true` with disk bytes tampered past 16 KiB).
    let data_a = deterministic_payload(64 * 1024, 0x1111_2222_3333_4444);
    let data_b = deterministic_payload(64 * 1024, 0x5555_6666_7777_8888);
    for (tag, full_md5, tamper_beta) in [
        ("multi_set_phase2_streaming_reuse", false, false),
        ("multi_set_full_md5_detects_tamper", true, true),
    ] {
        let nzb_files = ["obf_alpha", "obf_beta", "set_a.par2", "set_b.par2"];
        let mut h = PostProcTestHarness::new(&tmp.path().join(tag), tag, &nzb_files);
        h.cfg.par2_full_md5_verify = full_md5;
        h.no_deobfuscate();
        h.job.pp_level = PostProcessLevel::Repair;

        let alpha_canon = h.write_work_file("alpha.bin", &data_a);
        let beta_canon = h.write_work_file("beta.bin", &data_b);
        let par2_a = create_par2_set(
            std::slice::from_ref(&alpha_canon),
            h.work_dir(),
            "set_a",
            8192,
            &[],
        )
        .unwrap();
        let par2_b = create_par2_set(
            std::slice::from_ref(&beta_canon),
            h.work_dir(),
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
        assert!(sv.try_bind_by_prefix("obf_alpha", &data_a, None).is_some());
        assert!(sv.try_bind_by_prefix("obf_beta", &data_b, None).is_some());
        sv.feed_contiguous_range("obf_alpha", 0, &data_a, data_a.len() as u64);
        sv.feed_contiguous_range("obf_beta", 0, &data_b, data_b.len() as u64);

        std::fs::rename(&alpha_canon, h.work_dir().join("obf_alpha")).unwrap();
        if tamper_beta {
            let mut tampered_b = data_b.clone();
            tampered_b[32 * 1024] ^= 0xff;
            std::fs::remove_file(&beta_canon).unwrap();
            h.write_work_file("obf_beta", &tampered_b);
        } else {
            std::fs::rename(&beta_canon, h.work_dir().join("obf_beta")).unwrap();
        }
        h.mark_all_completed(&nzb_files);

        let res = h
            .bytes_tried((data_a.len() + data_b.len()) as u64)
            .streaming_par2(Arc::new(sv))
            .run_ok()
            .await;

        if tamper_beta {
            assert!(
                matches!(res, PostProcResult::Failed { .. }),
                "{tag}: full_md5_verify=true must detect tampered bytes past 16 KiB, got {res:?}"
            );
        } else {
            match res {
                PostProcResult::Completed {
                    final_dir,
                    par2_verify,
                    par2_repair,
                    ..
                } => {
                    assert_eq!(par2_verify.len(), 2);
                    for vrep in &par2_verify {
                        assert!(vrep.disk_reread_bytes <= 16_384 * 2);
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
    }
}

#[tokio::test]
async fn disabled_quick_verify_discards_completed_download_cache_before_postprocessing() {
    use nzbrush_core::par2::{create_par2_set, load_par2_files, StreamingPar2Verifier};
    let tmp = tempfile::tempdir().unwrap();
    let payload = vec![0x41; 128 * 1024];
    for quick in [true, false] {
        let tag = format!("quick-{quick}");
        let files = ["content.bin", "release.par2"];
        let mut h = PostProcTestHarness::new(&tmp.path().join(&tag), &tag, &files);
        h.no_deobfuscate();
        let data = h.write_work_file(files[0], &payload);
        let par2 = create_par2_set(&[data], h.work_dir(), "release", 8192, &[]).unwrap();
        h.mark_all_completed(&files);
        let mut sv = StreamingPar2Verifier::default();
        for set in load_par2_files(&par2).unwrap().values() {
            sv.register_set(set);
        }
        sv.feed_contiguous_range(files[0], 0, &payload, payload.len() as u64);
        h.cfg.par2_streaming_verify = quick;
        let result = h.streaming_par2(Arc::new(sv)).run_ok().await;
        let PostProcResult::Completed { par2_verify, .. } = result else {
            panic!("{result:?}")
        };
        assert_eq!(par2_verify[0].files[0].verified_without_reread, quick);
        if !quick {
            assert!(par2_verify[0].disk_reread_bytes >= payload.len() as u64);
        }
    }
}

#[test]
fn reuse_entrypoint_inputs_keep_siblings_and_fall_back_on_ambiguous_sets() {
    use super::super::du_reuse::reuse_entrypoint_inputs;
    let tmp = tempfile::tempdir().unwrap();
    let path = |s: &str| tmp.path().join(s);
    let mut vols = vec![path("video.rar")];
    for i in 0..609 {
        vols.push(path(&format!(
            "video.{}{:02}",
            (b'r' + (i / 100) as u8) as char,
            i % 100
        )));
    }
    let mut files = vols.clone();
    files.reverse();
    files.push(path("later.zip"));
    assert_eq!(
        reuse_entrypoint_inputs(&files, &vols).unwrap(),
        vec![path("video.rar"), path("later.zip")]
    );
    assert!(reuse_entrypoint_inputs(&files[1..], &vols).is_none());
    files.push(path("video.x09"));
    assert!(reuse_entrypoint_inputs(&files, &vols).is_none());
    files.pop();
    let hidden = path("random.bin");
    std::fs::write(&hidden, b"Rar!\x1a\x07\x00\x00").unwrap();
    files.push(hidden);
    assert!(reuse_entrypoint_inputs(&files, &vols).is_none());
    let parts = [path("a.part01.rar"), path("a.part02.rar")];
    assert_eq!(reuse_entrypoint_inputs(&parts, &parts).unwrap(), parts[..1]);
    let mut sidecars = parts.to_vec();
    sidecars.push(path("info.nfo"));
    assert!(reuse_entrypoint_inputs(&sidecars, &parts).is_some());
    sidecars.push(path("poster.jpg"));
    assert!(reuse_entrypoint_inputs(&sidecars, &parts).is_none());
    let gap = [parts[0].clone(), path("a.part03.rar")];
    assert!(reuse_entrypoint_inputs(&gap, &gap).is_none());
}
