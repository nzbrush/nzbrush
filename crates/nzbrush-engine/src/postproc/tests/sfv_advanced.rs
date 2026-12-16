use super::*;

#[tokio::test]
async fn sfv_round18_f1_f2_f2b_f3_dedup_absent_zero_and_flattened_cd() {
    use nzbrush_core::archive::create_rar5_volumes;

    let tmp = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..(64 * 1024))
        .map(|i| ((i * 61 + 23) & 0xFF) as u8)
        .collect();
    let t1: Vec<u8> = (0..(12 * 1024))
        .map(|i| ((i * 37 + 9) & 0xFF) as u8)
        .collect();
    let t2: Vec<u8> = (0..(12 * 1024))
        .map(|i| ((i * 73 + 19) & 0xFF) as u8)
        .collect();
    let t1_crc = crc32fast::hash(&t1);
    let t2_crc = crc32fast::hash(&t2);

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
    let nr_sfv_bytes = format!(
        "nr.part1.rar {:08x}\r\nnr.part2.rar {:08x}\r\nnr.part3.rar {:08x}\r\nnr.part4.rar {:08x}\r\n",
        crc32fast::hash(&v_bytes[0]),
        crc32fast::hash(&v_bytes[1]),
        crc32fast::hash(&v_bytes[2]),
        crc32fast::hash(&v_bytes[3]),
    )
    .into_bytes();

    let make_env = |tag: &str, pp_level: PostProcessLevel, file_specs: &[(&str, &[u32])]| {
        let mut h = PostProcTestHarness::with_file_segments(
            &tmp.path().join(tag),
            tag,
            pp_level,
            file_specs,
        );
        h.no_deobfuscate();
        h
    };

    // ==================== F1: Duplicate SFV entries ====================
    {
        let d = tmp.path().join("f1_dups");
        std::fs::create_dir_all(&d).unwrap();
        let obf = d.join("f00dbabe1234");
        std::fs::write(&obf, &t1).unwrap();

        // `v_obf2sfv` / `v_obf2name`: two SFVs with same entry (different case + repeated line)
        let sfv1 = d.join("a.sfv");
        let sfv2 = d.join("a.1.sfv");
        std::fs::write(
            &sfv1,
            format!("release.bin {t1_crc:08x}\r\nrelease.bin {t1_crc:08x}\r\n"),
        )
        .unwrap();
        std::fs::write(&sfv2, format!("RELEASE.BIN {t1_crc:08X}\r\n")).unwrap();
        let rep = verify_sfv_files(&d, &[sfv1.clone(), sfv2], &[], true, &HashSet::new()).unwrap();
        assert_eq!(rep.verified_count, 1);
        assert!(rep.verified_sibling_matches.is_empty());

        // Conflicting CRCs across 2 SFVs for the same filename MUST still fail.
        let sfv_conflict = d.join("conflict.sfv");
        std::fs::write(&sfv_conflict, format!("release.bin {t2_crc:08x}\r\n")).unwrap();
        let err = verify_sfv_files(
            &d,
            &[sfv1.clone(), sfv_conflict],
            &[],
            true,
            &HashSet::new(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("SFV target missing: release.bin"),
            "conflicting CRC across 2 SFVs (obf) unexpected err: {err}"
        );

        // Conflicting CRCs for a named file on disk MUST fail with CRC mismatch.
        let d_named = tmp.path().join("f1_named_conflict");
        std::fs::create_dir_all(&d_named).unwrap();
        std::fs::write(d_named.join("x.bin"), &t1).unwrap();
        let s1 = d_named.join("x.sfv");
        let s2 = d_named.join("x.1.sfv");
        std::fs::write(&s1, format!("x.bin {t1_crc:08x}\n")).unwrap();
        std::fs::write(&s2, format!("x.bin {t2_crc:08x}\n")).unwrap();
        let err = verify_sfv_files(&d_named, &[s1.clone(), s2], &[], true, &HashSet::new())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("SFV CRC mismatch for 'x.bin'"),
            "conflicting CRC named file unexpected err: {err}"
        );

        // Invalid path in second SFV is still validated and rejected.
        let s_unsafe = d_named.join("bad.sfv");
        std::fs::write(&s_unsafe, format!("../escape.bin {t1_crc:08x}\n")).unwrap();
        let err = verify_sfv_files(&d_named, &[s1, s_unsafe], &[], true, &HashSet::new())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("Invalid SFV target path"),
            "unsafe path in 2nd SFV unexpected err: {err}"
        );
    }

    // ==================== F2: Absent primary + intact dedup sibling ====================
    // 2a. `v_dm_miss` at Repair and Delete (plus 2 SFVs `v_dm_miss2sfv`): non-archive absent
    //     `x.bin` + intact `x.1.bin` + `x.sfv` (+ `x.1.sfv`) -> Completed, canonical `x.bin`.
    for (tag, pp_level, two_sfvs) in [
        ("f2_v_dm_miss_repair", PostProcessLevel::Repair, false),
        ("f2_v_dm_miss_delete", PostProcessLevel::Delete, true),
    ] {
        let mut specs: Vec<(&str, &[u32])> =
            vec![("x.bin", &[1]), ("x.bin", &[1]), ("x.sfv", &[1])];
        if two_sfvs {
            specs.push(("x.sfv", &[1]));
        }
        let mut h = make_env(tag, pp_level, &specs);
        let sfv_bytes = format!("x.bin {t1_crc:08x}\r\n").into_bytes();
        // `x.bin` absent on disk; `x.1.bin` intact.
        h.write_work_file("x.1.bin", &t1);
        h.write_work_file("x.sfv", &sfv_bytes);
        if two_sfvs {
            h.write_work_file("x.1.sfv", &sfv_bytes);
        }
        h.mark_segment_missing(0, 1);
        h.mark_file_completed(1, t1.len() as u64);
        h.mark_file_completed(2, sfv_bytes.len() as u64);
        if two_sfvs {
            h.mark_file_completed(3, sfv_bytes.len() as u64);
        }

        let res = h.bytes_tried(t1.len() as u64).run_ok().await;

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), t1);
                assert!(!final_dir.join("x.1.bin").exists());
                assert!(
                    h.job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 1 file(s)")),
                    "{tag}: expected SFV verified 1 file(s), got {:?}",
                    h.job.stage_log
                );
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // 2b (`v_miss@R/U/X` with SFV) & 2d (`d2b@Unpack` without SFV): absent `nr.part2.rar` +
    // intact `nr.part2.1.rar`.
    for (tag, pp_level, with_sfv) in [
        ("f2_v_miss_repair", PostProcessLevel::Repair, true),
        ("f2_v_miss_unpack", PostProcessLevel::Unpack, true),
        ("f2_v_miss_delete", PostProcessLevel::Delete, true),
        ("f2_d2b_unpack_nosfv", PostProcessLevel::Unpack, false),
    ] {
        let mut specs: Vec<(&str, &[u32])> = vec![
            ("nr.part1.rar", &[1]),
            ("nr.part2.rar", &[1]),
            ("nr.part2.rar", &[1]),
            ("nr.part3.rar", &[1]),
            ("nr.part4.rar", &[1]),
        ];
        if with_sfv {
            specs.push(("nr.sfv", &[1]));
        }
        let mut h = make_env(tag, pp_level, &specs);
        h.write_work_file("nr.part1.rar", &v_bytes[0]);
        h.write_work_file("nr.part2.1.rar", &v_bytes[1]);
        h.write_work_file("nr.part3.rar", &v_bytes[2]);
        h.write_work_file("nr.part4.rar", &v_bytes[3]);
        h.mark_file_completed(0, v_bytes[0].len() as u64);
        h.mark_segment_missing(1, 1);
        h.mark_file_completed(2, v_bytes[1].len() as u64);
        h.mark_file_completed(3, v_bytes[2].len() as u64);
        h.mark_file_completed(4, v_bytes[3].len() as u64);
        if with_sfv {
            h.write_work_file("nr.sfv", &nr_sfv_bytes);
            h.mark_file_completed(5, nr_sfv_bytes.len() as u64);
        }

        match h.bytes_tried(payload.len() as u64).run_ok().await {
            PostProcResult::Completed { final_dir, .. } => {
                assert!(!final_dir.join("nr.part2.1.rar").exists());
                if pp_level != PostProcessLevel::Repair {
                    assert_eq!(
                        std::fs::read(final_dir.join("payload.bin")).unwrap(),
                        payload
                    );
                }
                for (i, name) in vol_names.iter().enumerate() {
                    if pp_level == PostProcessLevel::Delete {
                        assert!(!final_dir.join(name).exists());
                    } else {
                        assert_eq!(std::fs::read(final_dir.join(name)).unwrap(), v_bytes[i]);
                    }
                }
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // 2c (`v_case_miss` & `v_sub_miss`) & 2e (negative `o_dm_miss_nosfv`).
    for (tag, primary_name, with_sfv, expect_ok) in [
        ("f2_v_sub_case_miss", "X.BIN", true, true),
        ("f2_neg_o_dm_miss_nosfv", "x.bin", false, false),
    ] {
        let mut specs: Vec<(&str, &[u32])> = vec![(primary_name, &[1]), ("x.bin", &[1])];
        if with_sfv {
            specs.push(("x.sfv", &[1]));
        }
        let mut h = make_env(tag, PostProcessLevel::Repair, &specs);
        h.write_work_file("x.1.bin", &t1);
        h.mark_segment_missing(0, 1);
        h.mark_file_completed(1, t1.len() as u64);
        if with_sfv {
            let sfv_bytes = format!("sub\\x.bin {t1_crc:08x}\r\n").into_bytes();
            h.write_work_file("x.sfv", &sfv_bytes);
            h.mark_file_completed(2, sfv_bytes.len() as u64);
        }
        let res = h.bytes_tried(t1.len() as u64).run_ok().await;
        if expect_ok {
            match res {
                PostProcResult::Completed { final_dir, .. } => {
                    assert_eq!(std::fs::read(final_dir.join(primary_name)).unwrap(), t1);
                    assert!(!final_dir.join("x.1.bin").exists());
                }
                other => panic!("{tag}: expected Completed, got {other:?}"),
            }
        } else {
            assert!(
                matches!(res, PostProcResult::Failed { .. }),
                "{tag}: expected Failed, got {res:?}"
            );
        }
    }

    // ==================== F2b: All-zero verified segments + SFV proof ====================
    let all_zero = vec![0u8; 8192];
    let mut half_zero = vec![0u8; 8192];
    half_zero[4096..].copy_from_slice(&t1[..4096]);
    let mut wrong_seg1 = vec![0u8; 4096];
    wrong_seg1[100] = 0x55;

    // 3a (`x_zz0`), 3b (`x_zz1`), 3c (`neg o_zab0` without SFV), 3d (`neg w_zab` wrong byte).
    for (tag, primary_disk, sibling_disk, verified_seg, missing_seg, with_sfv, expect_ok) in [
        (
            "f2b_x_zz0",
            all_zero.as_slice(),
            all_zero.as_slice(),
            (2u32, 4096u64),
            1u32,
            true,
            true,
        ),
        (
            "f2b_x_zz1",
            &[0u8; 4096][..],
            half_zero.as_slice(),
            (1, 0),
            2,
            true,
            true,
        ),
        (
            "f2b_neg_o_zab0",
            &[0u8; 4096][..],
            half_zero.as_slice(),
            (1, 0),
            2,
            false,
            false,
        ),
        (
            "f2b_neg_w_zab",
            wrong_seg1.as_slice(),
            half_zero.as_slice(),
            (1, 0),
            2,
            true,
            false,
        ),
    ] {
        let mut specs: Vec<(&str, &[u32])> = vec![("x.bin", &[1, 2]), ("x.bin", &[1])];
        if with_sfv {
            specs.push(("x.sfv", &[1]));
        }
        let mut h = make_env(tag, PostProcessLevel::Repair, &specs);
        h.write_work_file("x.bin", primary_disk);
        h.write_work_file("x.1.bin", sibling_disk);
        h.mark_partial_file(
            0,
            &[(verified_seg.0, verified_seg.1, 4096, 0)],
            &[missing_seg],
            8192,
        );
        h.mark_file_completed(1, 8192);
        if with_sfv {
            let sfv_bytes = format!("x.bin {:08x}\r\n", crc32fast::hash(sibling_disk)).into_bytes();
            h.write_work_file("x.sfv", &sfv_bytes);
            h.mark_file_completed(2, sfv_bytes.len() as u64);
        }
        let res = h.bytes_tried(8192).run_ok().await;
        if expect_ok {
            match res {
                PostProcResult::Completed { final_dir, .. } => {
                    assert_eq!(
                        std::fs::read(final_dir.join("x.bin")).unwrap(),
                        sibling_disk
                    );
                    assert!(!final_dir.join("x.1.bin").exists());
                }
                other => panic!("{tag}: expected Completed, got {other:?}"),
            }
        } else {
            assert!(
                matches!(res, PostProcResult::Failed { .. }),
                "{tag}: expected Failed, got {res:?}"
            );
        }
    }

    // 3e. Negative all-zero incomplete file with SFV and NO intact sibling MUST FAIL at the
    //     Completeness Gate (even though SFV passes on `actual == expected` so RAR5-RR volumes
    //     whose missing zero-padding segment leaves intact bytes can reach Unpack).
    {
        let all_zero = vec![0u8; 8192];
        let all_zero_crc = crc32fast::hash(&all_zero);
        let mut h = make_env(
            "f2b_neg_all_zero_no_sibling",
            PostProcessLevel::Repair,
            &[("x.bin", &[1, 2]), ("x.sfv", &[1])],
        );
        let sfv_bytes = format!("x.bin {all_zero_crc:08x}\r\n").into_bytes();
        h.write_work_file("x.bin", &all_zero);
        h.write_work_file("x.sfv", &sfv_bytes);

        h.mark_segment_missing(0, 1);
        h.store
            .mark_segments_verified_batch(h.nzo_id(), 0, &[(2, 4096, 4096, 0)], 4096)
            .unwrap();
        h.store
            .update_job_file_meta(h.nzo_id(), 0, Some(8192), None, false)
            .unwrap();
        h.mark_file_completed(1, sfv_bytes.len() as u64);

        let res = h.bytes_tried(8192).run_ok().await;

        match res {
            PostProcResult::Failed { reason, stages, .. } => {
                assert!(
                    !reason.contains("SFV verification failed"),
                    "incomplete all-zero non-archive without sibling should pass SFV and fail at Completeness Gate, got: {reason}"
                );
                assert!(
                    reason.contains("incomplete file(s)") && reason.contains("x.bin"),
                    "expected Completeness Gate failure for x.bin, got: {reason}"
                );
                assert!(
                    stages.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 1 file(s)")),
                    "expected SFV to verify 1 file before Completeness Gate failed: {stages:?}"
                );
            }
            other => panic!("incomplete all-zero file without sibling must fail, got {other:?}"),
        }
    }

    // ==================== F3: Flattened basename CRC selection (`o_cd`, `o_cdr`) ====================
    // 4a. `o_cd` (normal order) and `o_cdr` (reversed order) both pass SFV and complete.
    for (tag, first_bytes, second_bytes) in [("f3_o_cd", &t1, &t2), ("f3_o_cdr", &t2, &t1)] {
        let mut h = make_env(
            tag,
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("x.bin", &[1]), ("x.sfv", &[1])],
        );
        let sfv_bytes =
            format!("CD1\\x.bin {t1_crc:08x}\r\nCD2\\x.bin {t2_crc:08x}\r\n").into_bytes();
        h.write_work_file("x.bin", first_bytes);
        h.write_work_file("x.1.bin", second_bytes);
        h.write_work_file("x.sfv", &sfv_bytes);

        h.mark_file_completed(0, first_bytes.len() as u64);
        h.mark_file_completed(1, second_bytes.len() as u64);
        h.mark_file_completed(2, sfv_bytes.len() as u64);

        let res = h
            .bytes_tried((first_bytes.len() + second_bytes.len()) as u64)
            .run_ok()
            .await;

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(
                    std::fs::read(final_dir.join("x.bin")).unwrap(),
                    *first_bytes
                );
                assert_eq!(
                    std::fs::read(final_dir.join("x.1.bin")).unwrap(),
                    *second_bytes
                );
                assert!(
                    h.job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 2 file(s)")),
                    "{tag}: expected SFV verified 2 file(s), got {:?}",
                    h.job.stage_log
                );
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // 4b. Negative F3: missing `CD2\x.bin` with IDENTICAL CRC to `CD1\x.bin` (only `x.bin` on
    //     disk) MUST fail with `SFV target missing: CD2\x.bin`.
    {
        let d = tmp.path().join("f3_neg_missing_cd2_same_crc");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("x.bin"), &t1).unwrap();
        let sfv = d.join("cd.sfv");
        std::fs::write(
            &sfv,
            format!("CD1\\x.bin {t1_crc:08x}\r\nCD2\\x.bin {t1_crc:08x}\r\n"),
        )
        .unwrap();
        let err = verify_sfv_files(&d, &[sfv], &[], true, &HashSet::new())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("SFV target missing: CD2\\x.bin"),
            "missing CD2 with same CRC unexpected err: {err}"
        );
    }

    // 4c. Negative F3: corrupt flattened sibling `x.1.bin` fails with `SFV CRC mismatch`.
    {
        let d = tmp.path().join("f3_neg_corrupt_cd2");
        std::fs::create_dir_all(&d).unwrap();
        let mut corrupt_t2 = t2.clone();
        corrupt_t2[64] ^= 0xFF;
        std::fs::write(d.join("x.bin"), &t1).unwrap();
        std::fs::write(d.join("x.1.bin"), &corrupt_t2).unwrap();
        let sfv = d.join("cd.sfv");
        std::fs::write(
            &sfv,
            format!("CD1\\x.bin {t1_crc:08x}\r\nCD2\\x.bin {t2_crc:08x}\r\n"),
        )
        .unwrap();
        let err = verify_sfv_files(&d, &[sfv], &[], true, &HashSet::new())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("SFV CRC mismatch for 'CD2\\x.bin'"),
            "corrupt CD2 sibling unexpected err: {err}"
        );
    }
}

#[tokio::test]
async fn sfv_round19_p2_1_rar5_rr_zero_hole_and_p2_2_flat_subpath_multi_sfv() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::rar_recovery::append_rar5_recovery_record;

    for (input, expected) in [
        ("x.bin", None),
        ("./x.bin", None),
        ("././x.bin", None),
        ("CD1/x.bin", Some("cd1")),
        ("./CD1/x.bin", Some("cd1")),
        ("Sub/CD1/x.bin", Some("sub/cd1")),
        ("CD1//x.bin", Some("cd1")),
    ] {
        assert_eq!(fs_ops::sfv_entry_subdir_lower(input).as_deref(), expected);
    }

    let tmp = tempfile::tempdir().unwrap();
    let make_env = |tag: &str, pp_level: PostProcessLevel, file_specs: &[(&str, &[u32])]| {
        let mut h = PostProcTestHarness::with_file_segments(
            &tmp.path().join(tag),
            tag,
            pp_level,
            file_specs,
        );
        h.no_deobfuscate();
        h
    };

    // ==================== P2-1: RAR5-RR + SFV with missing/omitted zero-padding segment ====================
    {
        let rr_src = tmp.path().join("p2_1_rr_src");
        std::fs::create_dir_all(&rr_src).unwrap();
        let mut zpayload = vec![0u8; 64 * 1024];
        for (i, b) in zpayload[..16 * 1024].iter_mut().enumerate() {
            *b = ((i * 53 + 17) & 0xFF) as u8;
        }
        // Bytes [16 KiB .. 48 KiB) remain all zeros so multiple 4096-byte segments are pure zero.
        for (i, b) in zpayload[48 * 1024..].iter_mut().enumerate() {
            *b = ((i * 71 + 29) & 0xFF) as u8;
        }
        let rr_vols = create_rar5_volumes(
            &[("zpayload.bin", zpayload.as_slice())],
            &rr_src,
            &["rr.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        append_rar5_recovery_record(&rr_vols[0], 6).unwrap();
        let rr_bytes = std::fs::read(&rr_vols[0]).unwrap();
        let rr_crc = crc32fast::hash(&rr_bytes);
        let rr_sfv = format!("rr.rar {rr_crc:08x}\r\n").into_bytes();

        let seg_sz = 4096usize;
        let num_segs = rr_bytes.len().div_ceil(seg_sz);
        let zero_seg_idx = (1..(num_segs - 1))
            .find(|&sidx| {
                let start = sidx * seg_sz;
                let end = ((sidx + 1) * seg_sz).min(rr_bytes.len());
                rr_bytes[start..end].iter().all(|&b| b == 0)
            })
            .expect("expected an interior all-zero segment in stored RAR5-RR volume");

        let all_seg_nums: Vec<u32> = (1..=(num_segs as u32)).collect();
        let omitted_seg_nums: Vec<u32> = (1..=(num_segs as u32))
            .filter(|&n| n != (zero_seg_idx as u32 + 1))
            .collect();

        for (mode_tag, omit_mode) in [("drop", false), ("omit", true)] {
            for pp_level in [PostProcessLevel::Unpack, PostProcessLevel::Delete] {
                let pp_tag = match pp_level {
                    PostProcessLevel::Unpack => "unpack",
                    PostProcessLevel::Delete => "delete",
                    _ => unreachable!(),
                };
                let tag = format!("p2_1_zrr_{mode_tag}_{pp_tag}");
                let rar_segs: &[u32] = if omit_mode {
                    &omitted_seg_nums
                } else {
                    &all_seg_nums
                };
                let mut h = make_env(&tag, pp_level, &[("rr.rar", rar_segs), ("rr.sfv", &[1])]);
                h.write_work_file("rr.rar", &rr_bytes);
                h.write_work_file("rr.sfv", &rr_sfv);

                let mut verified_batch = Vec::new();
                let mut verified_bytes = 0u64;
                for sidx in 0..num_segs {
                    if sidx == zero_seg_idx {
                        if !omit_mode {
                            h.mark_segment_missing(0, sidx as u32 + 1);
                        }
                        continue;
                    }
                    let start = (sidx * seg_sz) as u64;
                    let len = (((sidx + 1) * seg_sz).min(rr_bytes.len()) - sidx * seg_sz) as u64;
                    let scrc = crc32fast::hash(&rr_bytes[start as usize..(start + len) as usize]);
                    verified_batch.push((sidx as u32 + 1, start, len, scrc));
                    verified_bytes += len;
                }
                h.store
                    .mark_segments_verified_batch(h.nzo_id(), 0, &verified_batch, verified_bytes)
                    .unwrap();
                h.store
                    .update_job_file_meta(h.nzo_id(), 0, Some(rr_bytes.len() as u64), None, false)
                    .unwrap();
                h.mark_file_completed(1, rr_sfv.len() as u64);

                let res = h.bytes_tried(rr_bytes.len() as u64).run_ok().await;

                match res {
                    PostProcResult::Completed { final_dir, .. } => {
                        assert_eq!(
                            std::fs::read(final_dir.join("zpayload.bin")).unwrap(),
                            zpayload,
                            "{tag}: extracted payload mismatch"
                        );
                        if pp_level == PostProcessLevel::Delete {
                            assert!(
                                !final_dir.join("rr.rar").exists(),
                                "{tag}: pp=Delete should remove rr.rar"
                            );
                        } else {
                            assert_eq!(
                                std::fs::read(final_dir.join("rr.rar")).unwrap(),
                                rr_bytes,
                                "{tag}: pp=Unpack should keep intact rr.rar"
                            );
                        }
                        assert!(
                            h.job.stage_log.iter().any(|s| s.name == "Verify"
                                && s.actions.iter().any(|a| a == "SFV verified 1 file(s)")),
                            "{tag}: expected SFV verified 1 file(s), got {:?}",
                            h.job.stage_log
                        );
                    }
                    other => panic!("{tag}: expected Completed, got {other:?}"),
                }
            }
        }
    }

    // ==================== P2-2: Flat + subpath SFV for same file in ANY order ====================
    let t1: Vec<u8> = (0..(12 * 1024))
        .map(|i| ((i * 37 + 9) & 0xFF) as u8)
        .collect();
    let t2: Vec<u8> = (0..(12 * 1024))
        .map(|i| ((i * 73 + 19) & 0xFF) as u8)
        .collect();
    let t1_crc = crc32fast::hash(&t1);
    let t2_crc = crc32fast::hash(&t2);

    // 2a. `z_mcd`: `cd1.sfv` (`x.bin`), `cd2.sfv` (`y.bin`), `release.sfv` (`CD1\x.bin`, `CD2\y.bin`)
    //     in both SFV orderings.
    {
        let d = tmp.path().join("p2_2_z_mcd");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("x.bin"), &t1).unwrap();
        std::fs::write(d.join("y.bin"), &t2).unwrap();
        let cd1 = d.join("cd1.sfv");
        let cd2 = d.join("cd2.sfv");
        let rel = d.join("release.sfv");
        std::fs::write(&cd1, format!("x.bin {t1_crc:08x}\r\n")).unwrap();
        std::fs::write(&cd2, format!("y.bin {t2_crc:08x}\r\n")).unwrap();
        std::fs::write(
            &rel,
            format!("CD1\\x.bin {t1_crc:08x}\r\nCD2\\y.bin {t2_crc:08x}\r\n"),
        )
        .unwrap();

        for (label, order) in [
            ("flat_first", vec![cd1.clone(), cd2.clone(), rel.clone()]),
            ("sub_first", vec![rel.clone(), cd1.clone(), cd2.clone()]),
        ] {
            let rep = verify_sfv_files(&d, &order, &[], true, &HashSet::new()).unwrap();
            assert_eq!(rep.verified_count, 4, "z_mcd {label}");
            assert!(rep.verified_sibling_matches.is_empty(), "z_mcd {label}");
        }
    }

    // 2b. `y_2form_x` / `y_2formr_x` (flat + subpath for `x.bin` in both orders) + full postproc.
    for (tag, first_sfv_name, first_sfv_body, second_sfv_name, second_sfv_body) in [
        (
            "p2_2_y_2form_x",
            "a_flat.sfv",
            format!("x.bin {t1_crc:08x}\r\n"),
            "z_sub.sfv",
            format!("CD1\\x.bin {t1_crc:08x}\r\n"),
        ),
        (
            "p2_2_y_2formr_x",
            "a_sub.sfv",
            format!("CD1\\x.bin {t1_crc:08x}\r\n"),
            "z_flat.sfv",
            format!("x.bin {t1_crc:08x}\r\n"),
        ),
    ] {
        let mut h = make_env(
            tag,
            PostProcessLevel::Repair,
            &[
                ("x.bin", &[1]),
                (first_sfv_name, &[1]),
                (second_sfv_name, &[1]),
            ],
        );
        h.write_work_file("x.bin", &t1);
        h.write_work_file(first_sfv_name, first_sfv_body.as_bytes());
        h.write_work_file(second_sfv_name, second_sfv_body.as_bytes());
        h.mark_file_completed(0, t1.len() as u64);
        h.mark_file_completed(1, first_sfv_body.len() as u64);
        h.mark_file_completed(2, second_sfv_body.len() as u64);

        let res = h.bytes_tried(t1.len() as u64).run_ok().await;

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), t1);
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // 2c. `y_2form_d2` & `z_2formr_d2`: 4-volume RAR5 with damaged primary `nr.part2.rar` +
    //     intact sibling `nr.part2.1.rar`, and flat + subpath SFVs in BOTH orders across
    //     Repair, Unpack, and Delete.
    {
        let rar_src = tmp.path().join("p2_2_rar_src");
        std::fs::create_dir_all(&rar_src).unwrap();
        let payload: Vec<u8> = (0..(64 * 1024))
            .map(|i| ((i * 61 + 23) & 0xFF) as u8)
            .collect();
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
        let flat_sfv = format!(
            "nr.part1.rar {:08x}\r\nnr.part2.rar {:08x}\r\nnr.part3.rar {:08x}\r\nnr.part4.rar {:08x}\r\n",
            crc32fast::hash(&v_bytes[0]),
            crc32fast::hash(&v_bytes[1]),
            crc32fast::hash(&v_bytes[2]),
            crc32fast::hash(&v_bytes[3]),
        )
        .into_bytes();
        let sub_sfv = format!(
            "sub\\nr.part1.rar {:08x}\r\nsub\\nr.part2.rar {:08x}\r\nsub\\nr.part3.rar {:08x}\r\nsub\\nr.part4.rar {:08x}\r\n",
            crc32fast::hash(&v_bytes[0]),
            crc32fast::hash(&v_bytes[1]),
            crc32fast::hash(&v_bytes[2]),
            crc32fast::hash(&v_bytes[3]),
        )
        .into_bytes();

        let mut damaged_v2 = v_bytes[1].clone();
        // Zero out second 4096-byte segment to simulate a missing segment on disk.
        let hole_end = 8192.min(damaged_v2.len());
        for b in &mut damaged_v2[4096..hole_end] {
            *b = 0;
        }
        assert_ne!(crc32fast::hash(&damaged_v2), crc32fast::hash(&v_bytes[1]));

        for (order_tag, s1_name, s1_bytes, s2_name, s2_bytes) in [
            (
                "y_2form_d2",
                "a_flat.sfv",
                flat_sfv.as_slice(),
                "z_sub.sfv",
                sub_sfv.as_slice(),
            ),
            (
                "z_2formr_d2",
                "a_sub.sfv",
                sub_sfv.as_slice(),
                "z_flat.sfv",
                flat_sfv.as_slice(),
            ),
        ] {
            for pp_level in [
                PostProcessLevel::Repair,
                PostProcessLevel::Unpack,
                PostProcessLevel::Delete,
            ] {
                let pp_tag = match pp_level {
                    PostProcessLevel::Repair => "repair",
                    PostProcessLevel::Unpack => "unpack",
                    PostProcessLevel::Delete => "delete",
                    _ => unreachable!(),
                };
                let tag = format!("p2_2_{order_tag}_{pp_tag}");
                let mut h = make_env(
                    &tag,
                    pp_level,
                    &[
                        ("nr.part1.rar", &[1]),
                        ("nr.part2.rar", &[1, 2, 3]),
                        ("nr.part2.rar", &[1]),
                        ("nr.part3.rar", &[1]),
                        ("nr.part4.rar", &[1]),
                        (s1_name, &[1]),
                        (s2_name, &[1]),
                    ],
                );
                h.write_work_file("nr.part1.rar", &v_bytes[0]);
                h.write_work_file("nr.part2.rar", &damaged_v2);
                h.write_work_file("nr.part2.1.rar", &v_bytes[1]);
                h.write_work_file("nr.part3.rar", &v_bytes[2]);
                h.write_work_file("nr.part4.rar", &v_bytes[3]);
                h.write_work_file(s1_name, s1_bytes);
                h.write_work_file(s2_name, s2_bytes);

                h.mark_file_completed(0, v_bytes[0].len() as u64);
                let tail_len = (v_bytes[1].len() - hole_end) as u64;
                h.mark_partial_file(
                    1,
                    &[
                        (1, 0, 4096, crc32fast::hash(&v_bytes[1][..4096])),
                        (
                            3,
                            hole_end as u64,
                            tail_len,
                            crc32fast::hash(&v_bytes[1][hole_end..]),
                        ),
                    ],
                    &[2],
                    v_bytes[1].len() as u64,
                );
                h.mark_file_completed(2, v_bytes[1].len() as u64);
                h.mark_file_completed(3, v_bytes[2].len() as u64);
                h.mark_file_completed(4, v_bytes[3].len() as u64);
                h.mark_file_completed(5, s1_bytes.len() as u64);
                h.mark_file_completed(6, s2_bytes.len() as u64);

                match h.bytes_tried(payload.len() as u64).run_ok().await {
                    PostProcResult::Completed { final_dir, .. } => {
                        assert!(!final_dir.join("nr.part2.1.rar").exists(), "{tag}");
                        if pp_level != PostProcessLevel::Repair {
                            assert_eq!(
                                std::fs::read(final_dir.join("payload.bin")).unwrap(),
                                payload
                            );
                        }
                        for (i, name) in vol_names.iter().enumerate() {
                            if pp_level == PostProcessLevel::Delete {
                                assert!(!final_dir.join(name).exists());
                            } else {
                                assert_eq!(
                                    std::fs::read(final_dir.join(name)).unwrap(),
                                    v_bytes[i]
                                );
                            }
                        }
                    }
                    other => panic!("{tag}: expected Completed, got {other:?}"),
                }
            }
        }
    }

    // 2d. Obfuscated `y_2form` in BOTH orders (Pass 2 CRC fallback + flat/subpath reuse).
    {
        let d = tmp.path().join("p2_2_obf_2form");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("deadbeef0001.bin"), &t1).unwrap();
        let sfv_flat = d.join("flat.sfv");
        let sfv_sub = d.join("sub.sfv");
        std::fs::write(&sfv_flat, format!("x.bin {t1_crc:08x}\r\n")).unwrap();
        std::fs::write(&sfv_sub, format!("CD1\\x.bin {t1_crc:08x}\r\n")).unwrap();

        for (label, order) in [
            ("flat_first", vec![sfv_flat.clone(), sfv_sub.clone()]),
            ("sub_first", vec![sfv_sub.clone(), sfv_flat.clone()]),
        ] {
            let rep = verify_sfv_files(&d, &order, &[], true, &HashSet::new()).unwrap();
            assert_eq!(rep.verified_count, 2, "obf_2form {label}");
            assert!(rep.verified_sibling_matches.is_empty(), "obf_2form {label}");
        }
    }

    // 2e. Negative `z_mcd` with missing `CD2\x.bin` having SAME CRC as `CD1\x.bin` MUST FAIL in
    //     both SFV orderings (plus `y_cdsame1`, `w_extra1`, and existing-subdir non-flattening).
    {
        let d = tmp.path().join("p2_2_neg_z_mcd_same_crc");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("x.bin"), &t1).unwrap();
        let cd1 = d.join("cd1.sfv");
        let rel = d.join("release.sfv");
        std::fs::write(&cd1, format!("x.bin {t1_crc:08x}\r\n")).unwrap();
        std::fs::write(
            &rel,
            format!("CD1\\x.bin {t1_crc:08x}\r\nCD2\\x.bin {t1_crc:08x}\r\n"),
        )
        .unwrap();

        for (label, order) in [
            ("flat_first", vec![cd1.clone(), rel.clone()]),
            ("sub_first", vec![rel.clone(), cd1.clone()]),
        ] {
            let err = verify_sfv_files(&d, &order, &[], true, &HashSet::new())
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("SFV target missing: CD2\\x.bin"),
                "z_mcd_neg {label} unexpected err: {err}"
            );
        }

        // `w_extra1`: different leaf (`ghost.bin` + `x.bin`, same CRC) still fails strictly.
        let sfv_w = d.join("w_extra1.sfv");
        std::fs::write(
            &sfv_w,
            format!("ghost.bin {t1_crc:08x}\r\nx.bin {t1_crc:08x}\r\n"),
        )
        .unwrap();
        let err = verify_sfv_files(&d, &[sfv_w], &[], true, &HashSet::new())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("SFV target missing: ghost.bin"),
            "w_extra1 unexpected err: {err}"
        );

        // When `dir/CD1` actually exists on disk without `CD1/x.bin`, `CD1\x.bin` must NOT
        // silently reuse flat `dir/x.bin`.
        let d_real_sub = tmp.path().join("p2_2_neg_real_subdir_missing");
        std::fs::create_dir_all(d_real_sub.join("CD1")).unwrap();
        std::fs::write(d_real_sub.join("x.bin"), &t1).unwrap();
        let sfv_flat = d_real_sub.join("a_flat.sfv");
        let sfv_sub = d_real_sub.join("z_sub.sfv");
        std::fs::write(&sfv_flat, format!("x.bin {t1_crc:08x}\r\n")).unwrap();
        std::fs::write(&sfv_sub, format!("CD1\\x.bin {t1_crc:08x}\r\n")).unwrap();
        let err = verify_sfv_files(
            &d_real_sub,
            &[sfv_flat, sfv_sub],
            &[],
            true,
            &HashSet::new(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("SFV target missing: CD1\\x.bin"),
            "real existing subdir missing target unexpected err: {err}"
        );
    }
}
