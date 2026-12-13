use super::*;

type FileEntry<'a> = (&'a str, &'a [u8]);

fn assert_verify_stage_contains(done: &JobRecord, expected_msg: &str, tag: &str) {
    assert!(
        done.stage_log
            .iter()
            .any(|s| s.name == "Verify" && s.actions.iter().any(|a| a.contains(expected_msg))),
        "{tag}: expected Verify stage containing {expected_msg:?}, got {:?}",
        done.stage_log
    );
}

fn assert_single_obf_or_named_bin(
    final_dir: &Path,
    allowed_names: &[&str],
    expected_data: &[u8],
    tag: &str,
) {
    let bin_files: Vec<PathBuf> = std::fs::read_dir(final_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
        .collect();
    assert_eq!(
        bin_files.len(),
        1,
        "{tag}: expected 1 published .bin file in {final_dir:?}, got {bin_files:?}"
    );
    let published_name = bin_files[0]
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert!(
        allowed_names.contains(&published_name.as_str()),
        "{tag}: unexpected published filename {published_name:?}, expected one of {allowed_names:?}"
    );
    assert_eq!(
        std::fs::read(&bin_files[0]).unwrap(),
        expected_data,
        "{tag}: published file must match byte-for-byte"
    );
}

#[tokio::test]
async fn test_sfv_fallback_aux_exemption_incomplete_sfv_and_strict_data_s1_s3a_s6a() {
    let x_data = deterministic_payload(0x5346_0001, 8 * 1024);
    let nfo_data = deterministic_payload(0x5346_0002, 8 * 1024);
    let x_crc = crc32fast::hash(&x_data);
    let nfo_crc = crc32fast::hash(&nfo_data);
    let wrong_x_crc = x_crc ^ 0xffff_ffff;
    let wrong_nfo_crc = nfo_crc ^ 0xffff_ffff;

    // s1: complete 1-segment SFV listing both `x.bin` and `x.nfo`.
    let sfv_s1 =
        format!("; Release SFV\r\nx.bin {x_crc:08x}\r\nx.nfo {nfo_crc:08x}\r\n").into_bytes();

    // s3a (seg 1 / seg_idx=0 dropped): 3-segment SFV where 31-byte `;` comments cause byte 4096
    // to land mid-comment (`ene comment padding_nonhex`), so a leading 4 KiB NUL hole wipes `;`
    // and leaves a non-comment NUL-prefixed line while `x.bin <crc32>` sits intact in seg 3.
    let mut sfv_s3a_seg1 = b"; scene comment padding_nonhex\n".repeat(270);
    sfv_s3a_seg1.extend_from_slice(format!("x.bin {x_crc:08x}\n").as_bytes());
    assert!(sfv_s3a_seg1.len() > 8192 && sfv_s3a_seg1.len() < 12288);

    // s3a (middle seg / seg_idx=1 dropped): 3-segment SFV where 32-byte `;` comments end cleanly
    // at byte 4096 and byte 8192, so a middle 4 KiB NUL hole starts a fresh NUL-prefixed line
    // while `x.bin <crc32>` sits intact in seg 3.
    let mut sfv_s3a_mid = b"; scene comment padding_nonhex\r\n".repeat(257);
    sfv_s3a_mid.extend_from_slice(format!("x.bin {x_crc:08x}\r\n").as_bytes());
    assert!(sfv_s3a_mid.len() > 8192 && sfv_s3a_mid.len() < 12288);

    // s6a: 3-segment SFV with repeated 15-byte `x.bin <crc32>\n` lines so byte 4096 and byte 8192
    // slice right through `x.bin`, leaving a NUL-corrupted line with a valid 8-hex CRC at the hole
    // boundary whether seg 1 (seg_idx=0) or seg 2 (seg_idx=1) returns 430.
    let sfv_s6a_line = format!("x.bin {x_crc:08x}\n");
    assert_eq!(sfv_s6a_line.len(), 15);
    let sfv_s6a = sfv_s6a_line.as_bytes().repeat(600);
    assert!(sfv_s6a.len() > 8192 && sfv_s6a.len() < 12288);

    // s_cp437: complete 1-segment SFV with a non-UTF8 CP437/Latin-1 `;` comment line + `x.bin`.
    let mut sfv_cp437 = b"; \xc4\xc4\xc4 scene \xc4\xc4\xc4\r\n".to_vec();
    sfv_cp437.extend_from_slice(format!("x.bin {x_crc:08x}\r\n").as_bytes());
    assert!(std::str::from_utf8(&sfv_cp437).is_err());

    let sfv_corrupt_data =
        format!("; Release SFV\r\nx.bin {wrong_x_crc:08x}\r\nx.nfo {nfo_crc:08x}\r\n").into_bytes();
    let sfv_solo_nfo_wrong =
        format!("; Solo NFO SFV\r\nonly.nfo {wrong_nfo_crc:08x}\r\n").into_bytes();
    let sfv_solo_nfo_good = format!("; Solo NFO SFV\r\nonly.nfo {nfo_crc:08x}\r\n").into_bytes();

    #[allow(clippy::type_complexity)]
    let pass_cases: &[(
        &str,
        PostProcessLevel,
        &[(&str, &[u8])],
        Option<(usize, usize)>,
        &[usize],
    )] = &[
        (
            "s1_nfo_damaged_in_sfv_pp_repair",
            PostProcessLevel::Repair,
            &[("x.bin", &x_data), ("x.nfo", &nfo_data), ("x.sfv", &sfv_s1)],
            Some((1, 1)),
            &[2, 2, 1],
        ),
        (
            "s1_nfo_damaged_in_sfv_pp_delete",
            PostProcessLevel::Delete,
            &[("x.bin", &x_data), ("x.nfo", &nfo_data), ("x.sfv", &sfv_s1)],
            Some((1, 1)),
            &[2, 2, 1],
        ),
        (
            "s3a_incomplete_sfv_seg1_hole_pp_repair",
            PostProcessLevel::Repair,
            &[("x.bin", &x_data), ("x.sfv", &sfv_s3a_seg1)],
            Some((1, 0)),
            &[2, 3],
        ),
        (
            "s3a_incomplete_sfv_mid_hole_pp_repair",
            PostProcessLevel::Repair,
            &[("x.bin", &x_data), ("x.sfv", &sfv_s3a_mid)],
            Some((1, 1)),
            &[2, 3],
        ),
        (
            "s6a_incomplete_sfv_repeated_seg1_hole_pp_repair",
            PostProcessLevel::Repair,
            &[("x.bin", &x_data), ("x.sfv", &sfv_s6a)],
            Some((1, 0)),
            &[2, 3],
        ),
        (
            "s6a_incomplete_sfv_repeated_mid_hole_pp_repair",
            PostProcessLevel::Repair,
            &[("x.bin", &x_data), ("x.sfv", &sfv_s6a)],
            Some((1, 1)),
            &[2, 3],
        ),
        (
            "s_cp437_non_utf8_comment_sfv_pp_repair",
            PostProcessLevel::Repair,
            &[("x.bin", &x_data), ("x.sfv", &sfv_cp437)],
            None,
            &[2, 1],
        ),
    ];

    for &(tag, pp_level, files, drop_seg, expected_seg_counts) in pass_cases {
        let drop = drop_seg.map_or(SfvDrop::None, |(f, s)| SfvDrop::One(f, s));
        let (engine, nzo_id, file_mids) =
            run_4k_sfv_files_case(tag, files, drop, pp_level, false, None).await;
        for (fidx, &expected_cnt) in expected_seg_counts.iter().enumerate() {
            assert_eq!(
                file_mids[fidx].len(),
                expected_cnt,
                "{tag}: unexpected segment count for file index {fidx}"
            );
        }
        let (_done, final_dir) = engine.assert_published(&nzo_id);
        assert_eq!(
            std::fs::read(final_dir.join("x.bin")).unwrap(),
            x_data,
            "{tag}: published x.bin must match byte-for-byte"
        );
    }

    // Negative controls: corrupt data CRC in SFV (with 0 missing segments) AND solo damaged or
    // wrong-CRC `.nfo` with no non-aux data file MUST FAIL cleanly and publish nothing.
    #[allow(clippy::type_complexity)]
    let fail_cases: &[(&str, &[(&str, &[u8])], Option<(usize, usize)>, bool)] = &[
        (
            "s_corrupt_data_wrong_crc_pp_repair",
            &[
                ("x.bin", &x_data),
                ("x.nfo", &nfo_data),
                ("x.sfv", &sfv_corrupt_data),
            ],
            None,
            true,
        ),
        (
            "s_solo_nfo_wrong_crc_pp_repair",
            &[("only.nfo", &nfo_data), ("only.sfv", &sfv_solo_nfo_wrong)],
            None,
            true,
        ),
        (
            "s_solo_nfo_damaged_pp_repair",
            &[("only.nfo", &nfo_data), ("only.sfv", &sfv_solo_nfo_good)],
            Some((0, 1)),
            false,
        ),
    ];

    for &(tag, files, drop_seg, expect_sfv_reason) in fail_cases {
        let drop = drop_seg.map_or(SfvDrop::None, |(f, s)| SfvDrop::One(f, s));
        let (engine, nzo_id, _) =
            run_4k_sfv_files_case(tag, files, drop, PostProcessLevel::Repair, false, None).await;
        assert_sfv_failed(&engine, &nzo_id, tag, expect_sfv_reason);
    }
}

#[tokio::test]
async fn test_sfv_fallback_dedup_sibling_recovery_o_d2s_and_o_dm12s() {
    // Part 1 (`o_d2s`): 4-volume RAR5 set + duplicate `nr.part2.rar` + `nr.sfv` listing all 4 RAR
    // CRCs, NO PAR2, `sfv_check = true`. Primary `nr.part2.rar` drops 1 segment (430).
    let (payload, vols) = make_rar5_4vol_set(0x5346_1801);
    let nr_sfv = format_rar5_4vol_sfv(Some("; RAR5 set SFV"), "", false, &vols);
    let [v1, v2, v3, v4] = &vols;

    for pp_level in [
        PostProcessLevel::Repair,
        PostProcessLevel::Unpack,
        PostProcessLevel::Delete,
    ] {
        for direct_unpack in [false, true] {
            let du_tag = if direct_unpack { "du_on" } else { "du_off" };
            let tag = format!("o_d2s_{}_{du_tag}", pp_tag(pp_level));
            let (engine, nzo_id, file_mids) = run_4k_sfv_files_case(
                &tag,
                &[
                    ("nr.part1.rar", v1),
                    ("nr.part2.rar", v2),
                    ("nr.part2.rar", v2),
                    ("nr.part3.rar", v3),
                    ("nr.part4.rar", v4),
                    ("nr.sfv", &nr_sfv),
                ],
                SfvDrop::One(1, 1),
                pp_level,
                true,
                Some(direct_unpack),
            )
            .await;
            assert!(
                file_mids[1].len() >= 3,
                "{tag}: expected >= 3 segments in primary nr.part2.rar"
            );
            let (_done, final_dir) = engine.assert_published(&nzo_id);
            assert_rar5_4vol_published_for_pp(
                &tag,
                &final_dir,
                pp_level,
                &[v1, v2, v3, v4],
                &payload,
            );
        }
    }

    // Part 2 (`o_dm12s`): single file `x.bin` duplicated in NZB (primary drops 1 seg, `x.1.bin` intact).
    let x_data = deterministic_payload(0x5346_1802, 16 * 1024);
    let x_crc = crc32fast::hash(&x_data);
    let x_sfv = format!("; Single file SFV\r\nx.bin {x_crc:08x}\r\n").into_bytes();

    for (tag, pp_level) in [
        ("o_dm12s_repair", PostProcessLevel::Repair),
        ("o_dm12s_delete", PostProcessLevel::Delete),
    ] {
        let (engine, nzo_id, file_mids) = run_4k_sfv_files_case(
            tag,
            &[("x.bin", &x_data), ("x.bin", &x_data), ("x.sfv", &x_sfv)],
            SfvDrop::One(0, 1),
            pp_level,
            false,
            None,
        )
        .await;
        assert_eq!(file_mids[0].len(), 4);
        let (_done, final_dir) = engine.assert_published(&nzo_id);
        assert_eq!(
            std::fs::read(final_dir.join("x.bin")).unwrap(),
            x_data,
            "{tag}: published x.bin must match byte-for-byte"
        );
        assert!(
            !final_dir.join("x.1.bin").exists(),
            "{tag}: published dir must NOT contain stray x.1.bin"
        );
    }

    // Part 3 (negative control `o_dm12s_complete_corrupt_primary_fails`): primary `x.bin` has ALL
    // segments delivered cleanly (0 missing segs) with corrupted bytes alongside intact `x.1.bin`.
    {
        let tag = "o_dm12s_complete_corrupt_primary_fails";
        let mut x_corrupt = x_data.clone();
        x_corrupt[1024] ^= 0x5a;
        assert_ne!(crc32fast::hash(&x_corrupt), x_crc);

        let (engine, nzo_id, file_mids) = run_4k_sfv_files_case(
            tag,
            &[("x.bin", &x_corrupt), ("x.bin", &x_data), ("x.sfv", &x_sfv)],
            SfvDrop::None,
            PostProcessLevel::Repair,
            false,
            None,
        )
        .await;
        assert_eq!(file_mids[0].len(), 4);
        assert_eq!(file_mids[1].len(), 4);
        assert_sfv_failed(&engine, &nzo_id, tag, true);
    }
}

#[tokio::test]
async fn test_sfv_fallback_filename_encoding_subpath_cr_and_crc_fallback_o_lat1_o_sub_o_cr() {
    let x_data = deterministic_payload(0x5346_1811, 8 * 1024);
    let a_data = deterministic_payload(0x5346_1812, 8 * 1024);
    let b_data = deterministic_payload(0x5346_1813, 8 * 1024);
    let x_crc = crc32fast::hash(&x_data);
    let a_crc = crc32fast::hash(&a_data);
    let b_crc = crc32fast::hash(&b_data);
    assert_ne!(x_crc, 0x1234_5678);
    assert_ne!(a_crc, b_crc);
    let wrong_b_crc = b_crc ^ 0xffff_ffff;

    let mut sfv_lat1 = b"caf\xe9.bin ".to_vec();
    sfv_lat1.extend_from_slice(format!("{x_crc:08x}\r\n").as_bytes());
    assert!(std::str::from_utf8(&sfv_lat1).is_err());

    let sfv_sub = format!("sub\\x.bin {x_crc:08x}\r\n").into_bytes();
    let sfv_case = format!("X.BIN {x_crc:08x}\r\n").into_bytes();
    let sfv_cr = format!("; mac sfv\ra.bin {a_crc:08x}\rb.bin {b_crc:08x}\r").into_bytes();
    let sfv_obf_crc = format!("original_release.bin {x_crc:08x}\r\n").into_bytes();

    let sfv_extra = format!("x.bin {x_crc:08x}\r\nx.jpg 12345678\r\n").into_bytes();
    let sfv_extra_same_crc_first =
        format!("ghost.bin {x_crc:08x}\r\nx.bin {x_crc:08x}\r\n").into_bytes();
    let sfv_cr_wrong_crc =
        format!("; mac sfv\ra.bin {a_crc:08x}\rb.bin {wrong_b_crc:08x}\r").into_bytes();

    #[allow(clippy::type_complexity)]
    let pass_cases: &[(&str, &[(&str, &[u8])], usize, &[(&str, &[u8])])] = &[
        (
            "o_lat1",
            &[("caf\u{00e9}.bin", &x_data), ("release.sfv", &sfv_lat1)],
            1,
            &[("caf\u{00e9}.bin", &x_data)],
        ),
        (
            "o_sub",
            &[("x.bin", &x_data), ("release.sfv", &sfv_sub)],
            1,
            &[("x.bin", &x_data)],
        ),
        (
            "o_case",
            &[("x.bin", &x_data), ("release.sfv", &sfv_case)],
            1,
            &[("x.bin", &x_data)],
        ),
        (
            "o_cr",
            &[
                ("a.bin", &a_data),
                ("b.bin", &b_data),
                ("release.sfv", &sfv_cr),
            ],
            2,
            &[("a.bin", &a_data), ("b.bin", &b_data)],
        ),
    ];

    for &(tag, files, expected_verified, expected_outputs) in pass_cases {
        let (engine, nzo_id, _) = run_4k_sfv_files_case(
            tag,
            files,
            SfvDrop::None,
            PostProcessLevel::Repair,
            false,
            None,
        )
        .await;
        let (done, final_dir) = engine.assert_published(&nzo_id);
        assert_verify_stage_contains(
            &done,
            &format!("SFV verified {expected_verified} file(s)"),
            tag,
        );
        for &(out_name, expected_bytes) in expected_outputs {
            assert_eq!(
                std::fs::read(final_dir.join(out_name)).unwrap(),
                expected_bytes,
                "{tag}: published {out_name} must match byte-for-byte"
            );
        }
    }

    // `o_obf_crc`: NZB delivers `9f8e7d6c5b4a.bin` + `release.sfv` listing `original_release.bin`.
    {
        let tag = "o_obf_crc";
        let (engine, nzo_id, _) = run_4k_sfv_files_case(
            tag,
            &[("9f8e7d6c5b4a.bin", &x_data), ("release.sfv", &sfv_obf_crc)],
            SfvDrop::None,
            PostProcessLevel::Repair,
            false,
            None,
        )
        .await;
        let (done, final_dir) = engine.assert_published(&nzo_id);
        assert_verify_stage_contains(&done, "SFV verified 1 file(s)", tag);
        assert_single_obf_or_named_bin(
            &final_dir,
            &["9f8e7d6c5b4a.bin", "original_release.bin"],
            &x_data,
            tag,
        );
    }

    // Negative controls: `o_extra`, `o_extra_same_crc_first`, and `o_cr_wrong_crc`.
    let fail_cases: &[(&str, &[FileEntry<'_>])] = &[
        (
            "o_extra",
            &[("x.bin", &x_data), ("release.sfv", &sfv_extra)],
        ),
        (
            "o_extra_same_crc_first",
            &[
                ("x.bin", &x_data),
                ("release.sfv", &sfv_extra_same_crc_first),
            ],
        ),
        (
            "o_cr_wrong_crc",
            &[
                ("a.bin", &a_data),
                ("b.bin", &b_data),
                ("release.sfv", &sfv_cr_wrong_crc),
            ],
        ),
    ];

    for &(tag, files) in fail_cases {
        let (engine, nzo_id, _) = run_4k_sfv_files_case(
            tag,
            files,
            SfvDrop::None,
            PostProcessLevel::Repair,
            false,
            None,
        )
        .await;
        assert_sfv_failed(&engine, &nzo_id, tag, true);
    }
}

#[tokio::test]
async fn test_sfv_duplicate_entries_and_flattened_cd_subpaths_f1_f3() {
    let x_data = deterministic_payload(0x5346_1901, 8 * 1024);
    let x_crc = crc32fast::hash(&x_data);
    let wrong_x_crc = x_crc ^ 0xffff_ffff;
    assert_ne!(x_crc, wrong_x_crc);

    let sfv_x = format!("; Release SFV\r\nx.bin {x_crc:08x}\r\n").into_bytes();
    let sfv_x_dupl =
        format!("; Duplicate entry SFV\r\nx.bin {x_crc:08x}\r\nx.bin {x_crc:08x}\r\n").into_bytes();
    let sfv_x_wrong = format!("; Conflicting SFV\r\nx.bin {wrong_x_crc:08x}\r\n").into_bytes();

    // F1 (`v_obf2sfv`, `v_obf2name`, `v_obfdupl`): obfuscated `9f8e7d6c5b4a.bin` with duplicate SFV entries.
    let f1_obf_cases: &[(&str, &[FileEntry<'_>])] = &[
        (
            "v_obf2sfv",
            &[
                ("9f8e7d6c5b4a.bin", &x_data),
                ("x.sfv", &sfv_x),
                ("x.sfv", &sfv_x),
            ],
        ),
        (
            "v_obf2name",
            &[
                ("9f8e7d6c5b4a.bin", &x_data),
                ("x.sfv", &sfv_x),
                ("release.sfv", &sfv_x),
            ],
        ),
        (
            "v_obfdupl",
            &[("9f8e7d6c5b4a.bin", &x_data), ("x.sfv", &sfv_x_dupl)],
        ),
    ];

    for &(tag, files) in f1_obf_cases {
        let (engine, nzo_id, _) = run_4k_sfv_files_case(
            tag,
            files,
            SfvDrop::None,
            PostProcessLevel::Repair,
            false,
            None,
        )
        .await;
        let (done, final_dir) = engine.assert_published(&nzo_id);
        assert_verify_stage_contains(&done, "SFV verified", tag);
        assert_single_obf_or_named_bin(&final_dir, &["9f8e7d6c5b4a.bin", "x.bin"], &x_data, tag);
    }

    // F1 (`v_miss2sfv`): 4-volume RAR5 + duplicate `nr.part2.rar` + TWO `nr.sfv` files;
    // ALL segments of primary `nr.part2.rar` return 430 while `nr.part2.1.rar` is intact.
    {
        let (payload, vols) = make_rar5_4vol_set(0x5346_1902);
        let nr_sfv = format_rar5_4vol_sfv(Some("; RAR5 set SFV"), "", false, &vols);
        let [v1, v2, v3, v4] = &vols;

        for pp_level in [
            PostProcessLevel::Repair,
            PostProcessLevel::Unpack,
            PostProcessLevel::Delete,
        ] {
            let tag = format!("v_miss2sfv_{}", pp_tag(pp_level));
            let (engine, nzo_id, file_mids) = run_4k_sfv_files_case(
                &tag,
                &[
                    ("nr.part1.rar", v1),
                    ("nr.part2.rar", v2),
                    ("nr.part2.rar", v2),
                    ("nr.part3.rar", v3),
                    ("nr.part4.rar", v4),
                    ("nr.sfv", &nr_sfv),
                    ("nr.sfv", &nr_sfv),
                ],
                SfvDrop::All(1),
                pp_level,
                true,
                Some(false),
            )
            .await;
            assert!(
                file_mids[1].len() >= 3,
                "{tag}: expected >= 3 segments in primary nr.part2.rar"
            );
            let (_done, final_dir) = engine.assert_published(&nzo_id);
            assert_rar5_4vol_published_for_pp(
                &tag,
                &final_dir,
                pp_level,
                &[v1, v2, v3, v4],
                &payload,
            );
        }
    }

    // F1 negative control: conflicting CRCs for `x.bin` across `a.sfv` and `b.sfv`.
    {
        let tag = "f1_conflicting_sfv_crcs_fails";
        let (engine, nzo_id, _) = run_4k_sfv_files_case(
            tag,
            &[
                ("x.bin", &x_data),
                ("a.sfv", &sfv_x),
                ("b.sfv", &sfv_x_wrong),
            ],
            SfvDrop::None,
            PostProcessLevel::Repair,
            false,
            None,
        )
        .await;
        assert_sfv_failed(&engine, &nzo_id, tag, true);
    }

    // F3 (`o_cd` & `o_cdr`): two distinct files named `x.bin` (`t1` and `t2`) + `CD1\x.bin` & `CD2\x.bin`.
    let t1 = deterministic_payload(0x5346_1903, 8 * 1024);
    let t2 = deterministic_payload(0x5346_1904, 8 * 1024);
    let t1_crc = crc32fast::hash(&t1);
    let t2_crc = crc32fast::hash(&t2);
    assert_ne!(t1, t2);
    assert_ne!(t1_crc, t2_crc);

    let sfv_cd =
        format!("; Multi-CD SFV\r\nCD1\\x.bin {t1_crc:08x}\r\nCD2\\x.bin {t2_crc:08x}\r\n")
            .into_bytes();

    for (tag, first_bytes, second_bytes) in [
        ("o_cd", t1.as_slice(), t2.as_slice()),
        ("o_cdr", t2.as_slice(), t1.as_slice()),
    ] {
        let (engine, nzo_id, _) = run_4k_sfv_files_case(
            tag,
            &[
                ("x.bin", first_bytes),
                ("x.bin", second_bytes),
                ("release.sfv", &sfv_cd),
            ],
            SfvDrop::None,
            PostProcessLevel::Repair,
            false,
            None,
        )
        .await;
        let (done, final_dir) = engine.assert_published(&nzo_id);
        assert_verify_stage_contains(&done, "SFV verified", tag);
        assert_eq!(
            std::fs::read(final_dir.join("x.bin")).unwrap(),
            first_bytes,
            "{tag}: published x.bin must match byte-for-byte"
        );
        assert_eq!(
            std::fs::read(final_dir.join("x.1.bin")).unwrap(),
            second_bytes,
            "{tag}: published x.1.bin must match byte-for-byte"
        );
    }

    // F3 negative control: ONLY ONE `x.bin` (`t1`) + `CD1\x.bin <crc(t1)>` and `CD2\x.bin <crc(t1)>`.
    {
        let tag = "f3_cd_missing_second_copy_same_crc_fails";
        let sfv_cd_same_crc = format!(
            "; Multi-CD same CRC\r\nCD1\\x.bin {t1_crc:08x}\r\nCD2\\x.bin {t1_crc:08x}\r\n"
        )
        .into_bytes();
        let (engine, nzo_id, _) = run_4k_sfv_files_case(
            tag,
            &[("x.bin", &t1), ("release.sfv", &sfv_cd_same_crc)],
            SfvDrop::None,
            PostProcessLevel::Repair,
            false,
            None,
        )
        .await;
        assert_sfv_failed(&engine, &nzo_id, tag, true);
    }
}
