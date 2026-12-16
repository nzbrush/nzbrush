use super::*;

#[tokio::test]
async fn sfv_fallback_exempts_ignored_aux_skips_incomplete_sfv_and_keeps_strict_data_checks() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::rar_recovery::append_rar5_recovery_record;

    let tmp = tempfile::tempdir().unwrap();
    let x_bin: Vec<u8> = (0..(12 * 1024))
        .map(|i| ((i * 73 + 19) & 0xFF) as u8)
        .collect();
    let x_bin_crc = crc32fast::hash(&x_bin);
    let x_nfo_intact = b"Release info line 1\r\nRelease info line 2\r\n".to_vec();
    let x_nfo_crc = crc32fast::hash(&x_nfo_intact);

    let make_env = |tag: &str, pp_level: PostProcessLevel, file_specs: &[(&str, &[u32])]| {
        PostProcTestHarness::with_file_segments(&tmp.path().join(tag), tag, pp_level, file_specs)
    };

    // 1..4: Positive `x.bin` + `x.sfv` subcases at pp=Repair (s1 damaged/missing nfo, s3a nul hole,
    //       s6a omitted tail seg, and UTF-8 BOM + CP437 comment + exempted .rev).
    let mut damaged_nfo = x_nfo_intact.clone();
    damaged_nfo[..10].fill(0);
    let mut sfv_hole = vec![0u8; 64];
    sfv_hole.extend_from_slice(b"corrupt_tail_no_hex_here\n");
    let sfv_trunc = b"x.bin deadbeef_trunc_badhex".to_vec();
    let mut sfv_cp437 =
        b"\xEF\xBB\xBF; Scene \xB0\xB1\xB2\xDB caf\xE9\r\nmissing.rev BADHEX_EXEMPTED\r\n".to_vec();
    sfv_cp437.extend_from_slice(format!("x.bin {x_bin_crc:08X}\r\n").as_bytes());
    let sfv_both_crlf = format!("x.bin {x_bin_crc:08x}\r\nx.nfo {x_nfo_crc:08x}\r\n").into_bytes();
    let sfv_both_lf = format!("x.bin {x_bin_crc:08x}\nx.nfo {x_nfo_crc:08x}\n").into_bytes();

    enum PosCase<'a> {
        DamagedNfo,
        MissingNfo,
        IncompleteSfvNulHole(&'a [u8]),
        IncompleteSfvOmittedTail(&'a [u8]),
        CompleteSfv(&'a [u8]),
    }

    for (tag, kind, expected_verify_action) in [
        (
            "sfv_s1_damaged_nfo",
            PosCase::DamagedNfo,
            Some("SFV verified 1 file(s)"),
        ),
        ("sfv_s1_missing_nfo", PosCase::MissingNfo, None),
        (
            "sfv_s3a_nul_hole",
            PosCase::IncompleteSfvNulHole(&sfv_hole),
            Some("Skipped 1 incomplete SFV file(s)"),
        ),
        (
            "sfv_s6a_omitted_tail",
            PosCase::IncompleteSfvOmittedTail(&sfv_trunc),
            Some("Skipped 1 incomplete SFV file(s)"),
        ),
        (
            "sfv_cp437_bom",
            PosCase::CompleteSfv(&sfv_cp437),
            Some("SFV verified 1 file(s)"),
        ),
    ] {
        let specs: &[(&str, &[u32])] = match kind {
            PosCase::DamagedNfo => &[("x.bin", &[1]), ("x.nfo", &[1, 2]), ("x.sfv", &[1])],
            PosCase::MissingNfo => &[("x.bin", &[1]), ("x.nfo", &[1]), ("x.sfv", &[1])],
            PosCase::IncompleteSfvNulHole(_) => &[("x.bin", &[1]), ("x.sfv", &[1, 2])],
            PosCase::IncompleteSfvOmittedTail(_) | PosCase::CompleteSfv(_) => {
                &[("x.bin", &[1]), ("x.sfv", &[1])]
            }
        };
        let mut h = make_env(tag, PostProcessLevel::Repair, specs);
        h.write_work_file("x.bin", &x_bin);
        h.mark_file_completed(0, x_bin.len() as u64);
        match kind {
            PosCase::DamagedNfo => {
                h.write_work_file("x.nfo", &damaged_nfo);
                h.write_work_file("x.sfv", &sfv_both_crlf);
                h.mark_partial_file(
                    1,
                    &[(2, 10, (damaged_nfo.len() - 10) as u64, 0)],
                    &[1],
                    damaged_nfo.len() as u64,
                );
                h.mark_file_completed(2, sfv_both_crlf.len() as u64);
            }
            PosCase::MissingNfo => {
                h.write_work_file("x.sfv", &sfv_both_lf);
                h.mark_segment_missing(1, 1);
                h.mark_file_completed(2, sfv_both_lf.len() as u64);
            }
            PosCase::IncompleteSfvNulHole(sfv) => {
                h.write_work_file("x.sfv", sfv);
                h.mark_partial_file(
                    1,
                    &[(2, 64, (sfv.len() - 64) as u64, 0)],
                    &[1],
                    sfv.len() as u64,
                );
            }
            PosCase::IncompleteSfvOmittedTail(sfv) => {
                h.write_work_file("x.sfv", sfv);
                h.mark_partial_file(1, &[(1, 0, sfv.len() as u64, 0)], &[], 128);
            }
            PosCase::CompleteSfv(sfv) => {
                h.write_work_file("x.sfv", sfv);
                h.mark_file_completed(1, sfv.len() as u64);
            }
        }
        let res = h.bytes_tried(x_bin.len() as u64).run_ok().await;
        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_bin);
                if let Some(expected_act) = expected_verify_action {
                    h.assert_stage_action("Verify", expected_act, tag);
                }
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // 5. Step 1b RAR5 RR runs BEFORE SFV fallback when no PAR2 exists:
    //    damaged rr.part2.rar + complete rr.sfv -> Step 1b repairs rr.part2.rar, then SFV passes.
    {
        let payload: Vec<u8> = (0..(48 * 1024))
            .map(|i| ((i * 61 + 23) & 0xFF) as u8)
            .collect();
        let mut h = make_env(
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
            h.work_dir(),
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
        h.write_work_file("rr.sfv", &sfv_bytes);

        let mut damaged_v2 = intact_v2.clone();
        damaged_v2[4096..8192].fill(0);
        std::fs::write(&vols[1], &damaged_v2).unwrap();

        h.mark_file_completed(0, intact_v1.len() as u64);
        h.mark_partial_file(1, &[(1, 0, 4096, 0)], &[2], intact_v2.len() as u64);
        h.mark_file_completed(2, sfv_bytes.len() as u64);

        let res = h
            .bytes_tried((intact_v1.len() + intact_v2.len()) as u64)
            .run_ok()
            .await;

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(
                    std::fs::read(final_dir.join("rr.part2.rar")).unwrap(),
                    intact_v2,
                    "Step 1b must repair rr.part2.rar before SFV verification"
                );
                h.assert_stage_action("Verify", "SFV verified 2 file(s)", "Step 1b before SFV");
            }
            other => panic!("Step 1b before SFV: expected Completed, got {other:?}"),
        }
    }

    // 6..8: Negative controls (solo damaged only.nfo, corrupt x.bin, and `../escape.bin` traversal).
    let mut bad_solo_nfo = x_nfo_intact.clone();
    bad_solo_nfo[0] ^= 0xFF;
    let mut corrupt_bin = x_bin.clone();
    corrupt_bin[1024] ^= 0xAA;
    let sfv_solo = format!("only.nfo {x_nfo_crc:08x}\n").into_bytes();
    let sfv_escape = format!("../escape.bin {x_bin_crc:08x}\n").into_bytes();

    for (tag, files, write_escape, expected_err) in [
        (
            "sfv_neg1_solo_nfo",
            vec![
                ("only.nfo", bad_solo_nfo.as_slice()),
                ("only.sfv", sfv_solo.as_slice()),
            ],
            false,
            "SFV CRC mismatch for 'only.nfo'",
        ),
        (
            "sfv_neg2_corrupt_bin",
            vec![
                ("x.bin", corrupt_bin.as_slice()),
                ("x.nfo", x_nfo_intact.as_slice()),
                ("x.sfv", sfv_both_lf.as_slice()),
            ],
            false,
            "SFV CRC mismatch for 'x.bin'",
        ),
        (
            "sfv_neg3_traversal",
            vec![
                ("x.bin", x_bin.as_slice()),
                ("x.sfv", sfv_escape.as_slice()),
            ],
            true,
            "Invalid SFV target path",
        ),
    ] {
        let specs: Vec<(&str, &[u32])> = files.iter().map(|&(n, _)| (n, &[1u32][..])).collect();
        let mut h = make_env(tag, PostProcessLevel::Repair, &specs);
        if write_escape {
            std::fs::write(h.work_dir().parent().unwrap().join("escape.bin"), &x_bin).unwrap();
        }
        for (idx, &(fname, data)) in files.iter().enumerate() {
            h.write_work_file(fname, data);
            h.mark_file_completed(idx, data.len() as u64);
        }
        match h.bytes_tried(files[0].1.len() as u64).run_ok().await {
            PostProcResult::Failed { reason, .. } => {
                assert!(reason.contains(expected_err), "{tag}: {reason}");
            }
            other => panic!("{tag}: expected Failed, got {other:?}"),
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
        let mut h = make_env(
            "sfv_zero_verified_only_process_verified",
            PostProcessLevel::Unpack,
            &[("pack.zip", &[1]), ("pack.nfo", &[1]), ("pack.sfv", &[1])],
        );
        h.cfg.only_process_verified = true;
        let zip_bytes = build_test_stored_zip_archive(&[("inner.txt", b"secret")]);
        let sfv_only_nfo = format!("pack.nfo {x_nfo_crc:08x}\n").into_bytes();
        h.write_work_file("pack.zip", &zip_bytes);
        h.write_work_file("pack.nfo", &x_nfo_intact);
        h.write_work_file("pack.sfv", &sfv_only_nfo);
        h.mark_file_completed(0, zip_bytes.len() as u64);
        h.mark_file_completed(1, x_nfo_intact.len() as u64);
        h.mark_file_completed(2, sfv_only_nfo.len() as u64);

        let res = h.bytes_tried(zip_bytes.len() as u64).run_ok().await;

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
        let mut h = PostProcTestHarness::with_file_segments(
            &tmp.path().join(tag),
            tag,
            pp_level,
            file_specs,
        );
        h.no_deobfuscate();
        h
    };
    let mark_damaged_head = |h: &PostProcTestHarness, fidx: usize, total_len: u64| {
        h.mark_partial_file(fidx, &[(2, 4096, total_len - 4096, 0)], &[1], total_len);
    };
    let mark_damaged_mid = |h: &PostProcTestHarness, fidx: usize, total_len: u64| {
        h.mark_partial_file(
            fidx,
            &[(1, 0, 4096, 0), (3, 8192, total_len - 8192, 0)],
            &[2],
            total_len,
        );
    };

    // 1, 1b, 3: Multi-volume RAR dedup recovery subcases (`o_d2s`, `o_d2s_absent`, `o_d2s_3copy`).
    for (tag, mode) in [
        ("sfv_o_d2s", "damaged_primary"),
        ("sfv_o_d2s_absent", "absent_primary"),
        ("sfv_o_d2s_3copy", "three_copy"),
    ] {
        let specs: &[(&str, &[u32])] = match mode {
            "damaged_primary" => &[
                ("nr.part1.rar", &[1]),
                ("nr.part2.rar", &[1, 2]),
                ("nr.part2.rar", &[1]),
                ("nr.part3.rar", &[1]),
                ("nr.part4.rar", &[1]),
                ("nr.sfv", &[1]),
            ],
            "absent_primary" => &[
                ("nr.part1.rar", &[1]),
                ("nr.part2.rar", &[1]),
                ("nr.part2.rar", &[1]),
                ("nr.part3.rar", &[1]),
                ("nr.part4.rar", &[1]),
                ("nr.sfv", &[1]),
            ],
            _ => &[
                ("nr.part1.rar", &[1]),
                ("nr.part2.rar", &[1, 2]),
                ("nr.part2.rar", &[1, 2, 3]),
                ("nr.part2.rar", &[1]),
                ("nr.part3.rar", &[1]),
                ("nr.part4.rar", &[1]),
                ("nr.sfv", &[1]),
            ],
        };
        let mut h = make_env(tag, PostProcessLevel::Unpack, specs);
        h.write_work_file("nr.part1.rar", &v_bytes[0]);
        h.write_work_file("nr.part3.rar", &v_bytes[2]);
        h.write_work_file("nr.part4.rar", &v_bytes[3]);
        h.write_work_file("nr.sfv", &nr_sfv_bytes);
        h.mark_file_completed(0, v_bytes[0].len() as u64);

        let v2_len = v_bytes[1].len() as u64;
        let tail_base = if mode == "three_copy" {
            h.write_work_file("nr.part2.rar", &damaged_v2_head);
            h.write_work_file("nr.part2.1.rar", &damaged_v2_mid);
            h.write_work_file("nr.part2.2.rar", &v_bytes[1]);
            mark_damaged_head(&h, 1, v2_len);
            mark_damaged_mid(&h, 2, v2_len);
            h.mark_file_completed(3, v2_len);
            4usize
        } else {
            if mode == "damaged_primary" {
                h.write_work_file("nr.part2.rar", &damaged_v2_head);
                mark_damaged_head(&h, 1, v2_len);
            } else {
                h.mark_segment_missing(1, 1);
            }
            h.write_work_file("nr.part2.1.rar", &v_bytes[1]);
            h.mark_file_completed(2, v2_len);
            3usize
        };
        h.mark_file_completed(tail_base, v_bytes[2].len() as u64);
        h.mark_file_completed(tail_base + 1, v_bytes[3].len() as u64);
        h.mark_file_completed(tail_base + 2, nr_sfv_bytes.len() as u64);

        match h.bytes_tried(payload.len() as u64).run_ok().await {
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
                h.assert_stage_action("Verify", "SFV verified 4 file(s)", tag);
                if mode == "damaged_primary" {
                    h.assert_stage_action("Repair", "Replaced damaged 'nr.part2.rar'", tag);
                }
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // 2. P3-1 (`o_dm12s`): non-archive damaged primary `x.bin` + intact `x.1.bin` + complete `x.sfv`.
    {
        let mut h = make_env(
            "sfv_o_dm12s",
            PostProcessLevel::Repair,
            &[("x.bin", &[1, 2, 3]), ("x.bin", &[1]), ("x.sfv", &[1])],
        );
        let mut damaged_x = x_bin.clone();
        damaged_x[4096..8192].fill(0);
        let sfv_bytes = format!("x.bin {x_bin_crc:08x}\r\n").into_bytes();
        h.write_work_file("x.bin", &damaged_x);
        h.write_work_file("x.1.bin", &x_bin);
        h.write_work_file("x.sfv", &sfv_bytes);
        mark_damaged_mid(&h, 0, x_bin.len() as u64);
        h.mark_file_completed(1, x_bin.len() as u64);
        h.mark_file_completed(2, sfv_bytes.len() as u64);

        match h.bytes_tried(x_bin.len() as u64).run_ok().await {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_bin);
                assert!(!final_dir.join("x.1.bin").exists());
                h.assert_stage_action("Verify", "SFV verified 1 file(s)", "o_dm12s");
            }
            other => panic!("o_dm12s: expected Completed, got {other:?}"),
        }
    }

    // 4..5: P3-1 Negative controls (complete primary bad bytes vs both primary & sibling damaged).
    for (tag, both_damaged) in [
        ("sfv_neg_complete_primary_bad_bytes", false),
        ("sfv_neg_both_damaged", true),
    ] {
        let specs: &[(&str, &[u32])] = if both_damaged {
            &[("x.bin", &[1, 2]), ("x.bin", &[1, 2, 3]), ("x.sfv", &[1])]
        } else {
            &[("x.bin", &[1]), ("x.bin", &[1]), ("x.sfv", &[1])]
        };
        let mut h = make_env(tag, PostProcessLevel::Repair, specs);
        let sfv_bytes = format!("x.bin {x_bin_crc:08x}\r\n").into_bytes();
        if both_damaged {
            let mut d1 = x_bin.clone();
            d1[..4096].fill(0);
            let mut d2 = x_bin.clone();
            d2[4096..8192].fill(0);
            h.write_work_file("x.bin", &d1);
            h.write_work_file("x.1.bin", &d2);
            mark_damaged_head(&h, 0, x_bin.len() as u64);
            mark_damaged_mid(&h, 1, x_bin.len() as u64);
        } else {
            let mut corrupt_x = x_bin.clone();
            corrupt_x[128] ^= 0xFF;
            h.write_work_file("x.bin", &corrupt_x);
            h.write_work_file("x.1.bin", &x_bin);
            h.mark_file_completed(0, corrupt_x.len() as u64);
            h.mark_file_completed(1, x_bin.len() as u64);
        }
        h.write_work_file("x.sfv", &sfv_bytes);
        h.mark_file_completed(2, sfv_bytes.len() as u64);

        match h.bytes_tried(x_bin.len() as u64).run_ok().await {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("SFV CRC mismatch for 'x.bin'"),
                    "{tag}: {reason}"
                );
            }
            other => panic!("{tag}: expected Failed, got {other:?}"),
        }
    }

    // 6..9: P3-2 & P3-3 encoding, subpath flattening, obfuscated CRC fallback, and CR-only lines.
    let mut lat1_sfv = b"caf\xe9.bin ".to_vec();
    lat1_sfv.extend_from_slice(format!("{x_bin_crc:08x}\r\n").as_bytes());
    lat1_sfv.extend_from_slice(b"price_\x80.bin ");
    lat1_sfv.extend_from_slice(format!("{y_bin_crc:08x}\r\n").as_bytes());
    let sub_sfv = format!("sub\\x.bin {x_bin_crc:08x}\r\n").into_bytes();
    let obf_sfv = format!("release.part01.bin {x_bin_crc:08x}\r\n").into_bytes();
    let cr_sfv =
        format!("; CR-only SFV\rx.bin {x_bin_crc:08x}\ry.bin {y_bin_crc:08x}\r").into_bytes();

    for (tag, data_files, sfv_bytes) in [
        (
            "sfv_o_lat1",
            vec![
                ("caf\u{00e9}.bin", x_bin.as_slice()),
                ("price_\u{20ac}.bin", y_bin.as_slice()),
            ],
            lat1_sfv.as_slice(),
        ),
        (
            "sfv_o_sub",
            vec![("x.bin", x_bin.as_slice())],
            sub_sfv.as_slice(),
        ),
        (
            "sfv_obfuscated_crc_fallback",
            vec![("a8f3c910d4e2", x_bin.as_slice())],
            obf_sfv.as_slice(),
        ),
        (
            "sfv_o_cr",
            vec![("x.bin", x_bin.as_slice()), ("y.bin", y_bin.as_slice())],
            cr_sfv.as_slice(),
        ),
    ] {
        let mut specs: Vec<(&str, &[u32])> =
            data_files.iter().map(|&(n, _)| (n, &[1u32][..])).collect();
        specs.push(("x.sfv", &[1u32][..]));
        let mut h = make_env(tag, PostProcessLevel::Repair, &specs);
        let mut total_len = 0u64;
        for (idx, &(fname, data)) in data_files.iter().enumerate() {
            h.write_work_file(fname, data);
            h.mark_file_completed(idx, data.len() as u64);
            total_len += data.len() as u64;
        }
        h.write_work_file("x.sfv", sfv_bytes);
        h.mark_file_completed(data_files.len(), sfv_bytes.len() as u64);

        match h.bytes_tried(total_len).run_ok().await {
            PostProcResult::Completed { final_dir, .. } => {
                for &(fname, data) in &data_files {
                    assert_eq!(std::fs::read(final_dir.join(fname)).unwrap(), data);
                }
                let expected = format!("SFV verified {} file(s)", data_files.len());
                h.assert_stage_action("Verify", &expected, tag);
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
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
