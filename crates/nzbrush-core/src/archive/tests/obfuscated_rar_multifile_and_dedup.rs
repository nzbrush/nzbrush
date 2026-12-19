use super::*;

#[test]
fn test_obfuscated_rar4_legacy_multifile_continuation_before_closing() {
    use super::super::rar::{
        encode_rar4_raw_volume, parse_rar_volume_headers_from_file, Rar4Endarc, Rar4RawEntry,
    };

    type LegacyChunkSpec<'a> = (&'a str, &'a [u8], u32, u32, bool, bool);

    fn build_legacy_rar4_volume(
        is_first: bool,
        has_next_volume: bool,
        chunks: &[LegacyChunkSpec<'_>],
    ) -> Vec<u8> {
        let entries: Vec<Rar4RawEntry<'_>> = chunks
            .iter()
            .map(|&(name, slice, unp_size, crc, sb, sa)| {
                Rar4RawEntry::stored(name, slice, unp_size, crc, sb, sa)
            })
            .collect();
        encode_rar4_raw_volume(
            0x0001 | if is_first { 0x0100 } else { 0 },
            &entries,
            Rar4Endarc::Minimal(u16::from(has_next_volume)),
            None,
            None,
        )
    }

    let dir = tempdir().unwrap();

    let file1: Vec<u8> = (0..10_000usize)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 4) ^ 0x11) & 0xFF) as u8)
        .collect();
    let file2: Vec<u8> = (0..7_000usize)
        .map(|i| ((i.wrapping_mul(43) ^ (i >> 3) ^ 0x22) & 0xFF) as u8)
        .collect();
    let file3: Vec<u8> = (0..6_000usize)
        .map(|i| ((i.wrapping_mul(59) ^ (i >> 5) ^ 0x33) & 0xFF) as u8)
        .collect();
    let crc1 = crc32fast::hash(&file1);
    let crc2 = crc32fast::hash(&file2);
    let crc3 = crc32fast::hash(&file3);

    // 1. Exact-filename and renamed-first-volume 3-file, 5-volume obfuscated legacy RAR4 sets:
    //    - mmm_v1: file1 part 1 (first volume)
    //    - zzz_v2: file1 part 2 (continuation-only middle; sorts AFTER aaa_v3!)
    //    - aaa_v3: file1 part 3 (closing) + file2 part 1 (sorts BEFORE zzz_v2!)
    //    - kkk_v4: file2 part 2 (closing) + file3 part 1
    //    - bbb_v5: file3 part 2 (terminal volume)
    for (label, f1_first_name, f1_cont_name) in [
        ("exact_name", "alpha.bin", "alpha.bin"),
        ("renamed_first", "alpha_renamed.bin", "alpha_orig.bin"),
    ] {
        let work = dir.path().join(format!("work_{label}"));
        std::fs::create_dir_all(&work).unwrap();

        let vol_specs: [(&str, Vec<u8>); 5] = [
            (
                "mmm_v1",
                build_legacy_rar4_volume(
                    true,
                    true,
                    &[(
                        f1_first_name,
                        &file1[0..4_000],
                        file1.len() as u32,
                        crc32fast::hash(&file1[0..4_000]),
                        false,
                        true,
                    )],
                ),
            ),
            (
                "zzz_v2",
                build_legacy_rar4_volume(
                    false,
                    true,
                    &[(
                        f1_cont_name,
                        &file1[4_000..8_000],
                        file1.len() as u32,
                        crc32fast::hash(&file1[4_000..8_000]),
                        true,
                        true,
                    )],
                ),
            ),
            (
                "aaa_v3",
                build_legacy_rar4_volume(
                    false,
                    true,
                    &[
                        (
                            f1_cont_name,
                            &file1[8_000..],
                            file1.len() as u32,
                            crc1,
                            true,
                            false,
                        ),
                        (
                            "beta.bin",
                            &file2[0..3_000],
                            file2.len() as u32,
                            crc32fast::hash(&file2[0..3_000]),
                            false,
                            true,
                        ),
                    ],
                ),
            ),
            (
                "kkk_v4",
                build_legacy_rar4_volume(
                    false,
                    true,
                    &[
                        (
                            "beta.bin",
                            &file2[3_000..],
                            file2.len() as u32,
                            crc2,
                            true,
                            false,
                        ),
                        (
                            "gamma.bin",
                            &file3[0..2_500],
                            file3.len() as u32,
                            crc32fast::hash(&file3[0..2_500]),
                            false,
                            true,
                        ),
                    ],
                ),
            ),
            (
                "bbb_v5",
                build_legacy_rar4_volume(
                    false,
                    false,
                    &[(
                        "gamma.bin",
                        &file3[2_500..],
                        file3.len() as u32,
                        crc3,
                        true,
                        false,
                    )],
                ),
            ),
        ];

        let mut expected_order = Vec::with_capacity(5);
        for (name, bytes) in vol_specs {
            let path = work.join(name);
            std::fs::write(&path, bytes).unwrap();
            let hdr = parse_rar_volume_headers_from_file(&path, None).unwrap();
            assert_eq!(
                hdr.volume_number, None,
                "case={label}: legacy volume {name} must lack EARC_VOLNUMBER"
            );
            expected_order.push(path);
        }

        // Deliberately present in alphabetical order (`aaa_v3`, `bbb_v5`, `kkk_v4`, `mmm_v1`, `zzz_v2`)
        let shuffled = vec![
            expected_order[2].clone(),
            expected_order[4].clone(),
            expected_order[3].clone(),
            expected_order[0].clone(),
            expected_order[1].clone(),
        ];

        let out_dir = dir.path().join(format!("out_{label}"));
        assert_obfuscated_rar_discovery_and_extract(
            label,
            &expected_order,
            &shuffled,
            Some(2),
            &[],
            &out_dir,
            &[
                (f1_first_name, &file1),
                ("beta.bin", &file2),
                ("gamma.bin", &file3),
            ],
        );
    }

    // 2. Clean file-boundary fallback (`!last.split_after`): when volume 1 ends cleanly at a file
    //    boundary, prefer a middle volume starting a new file (`!first.split_before`, `zzz_v2`)
    //    ahead of an alphabetically earlier continuation volume (`first.split_before`, `aaa_v3`).
    let clean_work = dir.path().join("work_clean_boundary");
    std::fs::create_dir_all(&clean_work).unwrap();
    let clean_specs: [(&str, Vec<u8>); 4] = [
        (
            "mmm_v1",
            build_legacy_rar4_volume(
                true,
                true,
                &[(
                    "series.bin",
                    &file3[0..1_000],
                    1_000,
                    crc32fast::hash(&file3[0..1_000]),
                    false,
                    false,
                )],
            ),
        ),
        (
            "zzz_v2",
            build_legacy_rar4_volume(
                false,
                true,
                &[(
                    "series.bin",
                    &file2[0..2_000],
                    file2.len() as u32,
                    crc32fast::hash(&file2[0..2_000]),
                    false,
                    true,
                )],
            ),
        ),
        (
            "aaa_v3",
            build_legacy_rar4_volume(
                false,
                true,
                &[(
                    "series.bin",
                    &file2[2_000..4_500],
                    file2.len() as u32,
                    crc32fast::hash(&file2[2_000..4_500]),
                    true,
                    true,
                )],
            ),
        ),
        (
            "bbb_v4",
            build_legacy_rar4_volume(
                false,
                false,
                &[(
                    "series.bin",
                    &file2[4_500..],
                    file2.len() as u32,
                    crc2,
                    true,
                    false,
                )],
            ),
        ),
    ];
    let mut clean_expected = Vec::with_capacity(4);
    for (name, bytes) in clean_specs {
        let path = clean_work.join(name);
        std::fs::write(&path, bytes).unwrap();
        clean_expected.push(path);
    }
    let clean_shuffled = vec![
        clean_expected[2].clone(),
        clean_expected[3].clone(),
        clean_expected[0].clone(),
        clean_expected[1].clone(),
    ];
    let clean_discovered =
        discover_rar_volumes_with_passwords(&clean_expected[0], &clean_shuffled, &[], None)
            .unwrap();
    assert_eq!(
        clean_discovered, clean_expected,
        "after a clean file boundary, new-file volume zzz_v2 must precede continuation aaa_v3"
    );
}

#[derive(Clone, Copy)]
enum LegacyMultiMode<'a> {
    Plain,
    FileEncrypted(&'a str),
    HeaderEncrypted(&'a str),
}

fn build_multifile_legacy_rar4_volumes(
    files: &[(&str, &[u8], u8)],
    vol_names: &[&str],
    vol_plan: &[&[(usize, Option<usize>)]],
    output_dir: &Path,
    mode: LegacyMultiMode<'_>,
) -> Vec<PathBuf> {
    use super::super::rar::{
        aes_cbc_encrypt, encode_rar4_raw_volume, lz::compress_rar29_stream,
        parse_rar_volume_headers_from_file, rar4_derive_aes128_key_iv, Rar4Endarc, Rar4RawEntry,
    };

    assert_eq!(vol_names.len(), vol_plan.len());
    std::fs::create_dir_all(output_dir).unwrap();

    let pw_opt = match mode {
        LegacyMultiMode::Plain => None,
        LegacyMultiMode::FileEncrypted(pw) | LegacyMultiMode::HeaderEncrypted(pw) => Some(pw),
    };
    let encrypt_headers = matches!(mode, LegacyMultiMode::HeaderEncrypted(_));

    struct EncodedEntry<'a> {
        name: &'a str,
        method: u8,
        unp_size: u32,
        file_crc: u32,
        file_salt: Option<[u8; 8]>,
        payload: Vec<u8>,
        offset: usize,
    }

    let mut entries: Vec<EncodedEntry<'_>> = files
        .iter()
        .enumerate()
        .map(|(idx, &(name, raw, method))| {
            let file_crc = crc32fast::hash(raw);
            let encoded = if method == 0x33 {
                compress_rar29_stream(raw)
            } else {
                raw.to_vec()
            };
            let (file_salt, payload) = if let Some(pw) = pw_opt {
                let salt = [
                    0x21u8.wrapping_add((idx as u8).wrapping_mul(0x13)),
                    0x32,
                    0x43,
                    0x54,
                    0x65,
                    0x76,
                    0x87,
                    0x98,
                ];
                let (fkey, fiv) = rar4_derive_aes128_key_iv(pw, Some(&salt));
                (Some(salt), aes_cbc_encrypt(&fkey, &fiv, &encoded))
            } else {
                (None, encoded)
            };
            EncodedEntry {
                name,
                method,
                unp_size: raw.len() as u32,
                file_crc,
                file_salt,
                payload,
                offset: 0,
            }
        })
        .collect();

    let hdr_salt: [u8; 8] = [0x90, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07];
    let hdr_key_iv = match mode {
        LegacyMultiMode::HeaderEncrypted(pw) => {
            Some(rar4_derive_aes128_key_iv(pw, Some(&hdr_salt)))
        }
        LegacyMultiMode::Plain | LegacyMultiMode::FileEncrypted(_) => None,
    };

    let num_vols = vol_names.len();
    let mut out_paths = Vec::with_capacity(num_vols);
    for (vidx, (&vname, plan)) in vol_names.iter().zip(vol_plan.iter()).enumerate() {
        let mut mflags: u16 = 0x0001;
        if vidx == 0 {
            mflags |= 0x0100;
        }
        if encrypt_headers {
            mflags |= 0x0080;
        }

        let mut ranges = Vec::with_capacity(plan.len());
        for &(file_idx, len_opt) in *plan {
            let entry = &mut entries[file_idx];
            let start = entry.offset;
            let end = match len_opt {
                Some(n) => (start + n).min(entry.payload.len()),
                None => entry.payload.len(),
            };
            assert!(
                end > start,
                "empty chunk slice for file {file_idx} in {vname}"
            );
            entry.offset = end;
            ranges.push((file_idx, start, end));
        }

        let raw_entries: Vec<Rar4RawEntry<'_>> = ranges
            .into_iter()
            .map(|(file_idx, start, end)| {
                let entry = &entries[file_idx];
                let slice = &entry.payload[start..end];
                let split_before = start > 0;
                let split_after = end < entry.payload.len();
                let chunk_crc = if split_after {
                    crc32fast::hash(slice)
                } else {
                    entry.file_crc
                };
                Rar4RawEntry::stored(
                    entry.name,
                    slice,
                    entry.unp_size,
                    chunk_crc,
                    split_before,
                    split_after,
                )
                .with_codec(29, entry.method)
                .with_salt(entry.file_salt)
            })
            .collect();

        let crypt = hdr_key_iv.as_ref().map(|(k, iv)| (&hdr_salt, k, iv));
        let buf = encode_rar4_raw_volume(
            mflags,
            &raw_entries,
            Rar4Endarc::Minimal(u16::from(vidx + 1 < num_vols)),
            crypt,
            crypt,
        );

        let path = output_dir.join(vname);
        std::fs::write(&path, &buf).unwrap();
        let hp_pw = match mode {
            LegacyMultiMode::HeaderEncrypted(pw) => Some(pw),
            LegacyMultiMode::Plain | LegacyMultiMode::FileEncrypted(_) => None,
        };
        let hdr = parse_rar_volume_headers_from_file(&path, hp_pw).unwrap();
        assert_eq!(
            hdr.volume_number, None,
            "legacy volume {vname} must lack EARC_VOLNUMBER"
        );
        out_paths.push(path);
    }

    for entry in &entries {
        assert_eq!(
            entry.offset,
            entry.payload.len(),
            "file {} was not completely consumed across volumes",
            entry.name
        );
    }
    out_paths
}

fn assert_multifile_legacy_rar4_shape(
    dir: &Path,
    shape_label: &str,
    files: &[(&str, &[u8], u8)],
    vol_names: &[&str],
    vol_plan: &[&[(usize, Option<usize>)]],
    mid_probe_idx: usize,
) {
    for (mode_label, mode) in [
        ("plain", LegacyMultiMode::Plain),
        ("p", LegacyMultiMode::FileEncrypted("MultiSpanP#Pass")),
        ("hp", LegacyMultiMode::HeaderEncrypted("MultiSpanHp#Pass")),
    ] {
        let label = format!("{shape_label}_{mode_label}");
        let work = dir.join(format!("work_{label}"));
        let expected_order =
            build_multifile_legacy_rar4_volumes(files, vol_names, vol_plan, &work, mode);

        // Present volumes in alphabetical filename order (maximally breaking reverse-named spans).
        let mut shuffled = expected_order.clone();
        shuffled.sort();

        let pws: Vec<PasswordCandidate> = match mode {
            LegacyMultiMode::Plain => Vec::new(),
            LegacyMultiMode::FileEncrypted(pw) | LegacyMultiMode::HeaderEncrypted(pw) => {
                pw_cands(&[("password_file:1", "wrong_pw_first"), ("nzb_meta", pw)])
            }
        };

        let out_dir = dir.join(format!("out_{label}"));
        let expected_files: Vec<(&str, &[u8])> = files
            .iter()
            .map(|&(fname, bytes, _)| (fname, bytes))
            .collect();
        assert_obfuscated_rar_discovery_and_extract(
            &label,
            &expected_order,
            &shuffled,
            Some(mid_probe_idx),
            &pws,
            &out_dir,
            &expected_files,
        );
    }
}

#[test]
fn test_obfuscated_rar4_legacy_multifile_crc_reorder_spans() {
    let dir = tempdir().unwrap();

    // Non-16-byte-aligned payloads so AES-128-CBC spans exercise cross-volume phase transitions.
    let file_a: Vec<u8> = (0..11_117usize)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 4) ^ 0x11) & 0xFF) as u8)
        .collect();
    let file_b: Vec<u8> = (0..9_509usize)
        .map(|i| ((i.wrapping_mul(43) ^ (i >> 3) ^ 0x22) & 0xFF) as u8)
        .collect();
    let file_c: Vec<u8> = (0..1_237usize)
        .map(|i| ((i.wrapping_mul(59) ^ (i >> 5) ^ 0x33) & 0xFF) as u8)
        .collect();
    let file_mid3: Vec<u8> = (0..14_117usize)
        .map(|i| ((i.wrapping_mul(67) ^ (i >> 5) ^ 0x44) & 0xFF) as u8)
        .collect();

    // 1. multi3_n7: 3 files, 7 volumes, two independent stored spans each with 2 pure middles:
    //    - a_first.bin: vols [0, 1, 2, 3] (middles zzz_v2 & bbb_v3 deliberately reverse-sorted)
    //    - b_second.bin: vols [3, 4, 5, 6] (middles yyy_v5 & ccc_v6 deliberately reverse-sorted)
    //    - c_third.bin: complete in vol 6 (aaa_v7)
    let multi3_n7_files: [(&str, &[u8], u8); 3] = [
        ("a_first.bin", &file_a, 0x30),
        ("b_second.bin", &file_b, 0x30),
        ("c_third.bin", &file_c, 0x30),
    ];
    let multi3_n7_names = [
        "mmm_v1", "zzz_v2", "bbb_v3", "kkk_v4", "yyy_v5", "ccc_v6", "aaa_v7",
    ];
    let multi3_n7_plan: [&[(usize, Option<usize>)]; 7] = [
        &[(0, Some(3_003))],
        &[(0, Some(3_005))],
        &[(0, Some(3_007))],
        &[(0, None), (1, Some(2_503))],
        &[(1, Some(2_505))],
        &[(1, Some(2_507))],
        &[(1, None), (2, None)],
    ];
    assert_multifile_legacy_rar4_shape(
        dir.path(),
        "multi3_n7",
        &multi3_n7_files,
        &multi3_n7_names,
        &multi3_n7_plan,
        4,
    );

    // 2. c9_mid3: 3 files, 6 volumes, file1 spans 3 pure continuation middles [v1, v2, v3]:
    //    - alpha.bin: vols [0, 1, 2, 3, 4] (middles zzz_v2, ddd_v3, bbb_v4 reverse-sorted)
    //    - beta.bin: vols [4, 5]
    //    - gamma.bin: complete in vol 5 (aaa_v6)
    let c9_mid3_files: [(&str, &[u8], u8); 3] = [
        ("alpha.bin", &file_mid3, 0x30),
        ("beta.bin", &file_b, 0x30),
        ("gamma.bin", &file_c, 0x30),
    ];
    let c9_mid3_names = ["mmm_v1", "zzz_v2", "ddd_v3", "bbb_v4", "kkk_v5", "aaa_v6"];
    let c9_mid3_plan: [&[(usize, Option<usize>)]; 6] = [
        &[(0, Some(3_003))],
        &[(0, Some(3_005))],
        &[(0, Some(3_007))],
        &[(0, Some(3_009))],
        &[(0, None), (1, Some(4_503))],
        &[(1, None), (2, None)],
    ];
    assert_multifile_legacy_rar4_shape(
        dir.path(),
        "c9_mid3",
        &c9_mid3_files,
        &c9_mid3_names,
        &c9_mid3_plan,
        2,
    );

    // 3. Edge case: span1 with >6 pure middles (7) is skipped cleanly without hang while span2
    //    with 2 pure middles in the same archive is still CRC-reordered.
    // 4. Edge case: compressed file1 (-m3, method 0x33) with 2 middles is skipped cleanly while
    //    stored file2 (-m0, method 0x30) with 2 reverse-named middles in the same archive is resolved.
    let assert_tail_span_reordered =
        |work_name: &str,
         files: &[(&str, &[u8], u8)],
         names: &[&str],
         plan: &[&[(usize, Option<usize>)]],
         tail_range: std::ops::Range<usize>| {
            let work = dir.path().join(work_name);
            let vols = build_multifile_legacy_rar4_volumes(
                files,
                names,
                plan,
                &work,
                LegacyMultiMode::Plain,
            );
            let mut shuffled = vols.clone();
            shuffled.sort();
            let discovered =
                discover_rar_volumes_with_passwords(&vols[0], &shuffled, &[], None).unwrap();
            assert_eq!(
                &discovered[tail_range.clone()],
                &vols[tail_range],
                "{work_name}: trailing stored span must still be CRC-reordered"
            );
        };

    let file_gt6: Vec<u8> = (0..25_000usize)
        .map(|i| ((i.wrapping_mul(83) ^ (i >> 4) ^ 0x66) & 0xFF) as u8)
        .collect();
    let gt6_plan: [&[(usize, Option<usize>)]; 12] = [
        &[(0, Some(2_700))],
        &[(0, Some(2_700))],
        &[(0, Some(2_700))],
        &[(0, Some(2_700))],
        &[(0, Some(2_700))],
        &[(0, Some(2_700))],
        &[(0, Some(2_700))],
        &[(0, Some(2_700))],
        &[(0, None), (1, Some(2_503))],
        &[(1, Some(2_505))],
        &[(1, Some(2_507))],
        &[(1, None)],
    ];
    assert_tail_span_reordered(
        "work_gt6_then_mid2",
        &[
            ("over_cap.bin", &file_gt6, 0x30),
            ("resolvable.bin", &file_b, 0x30),
        ],
        &[
            "mmm_v01", "v_m7", "v_m6", "v_m5", "v_m4", "v_m3", "v_m2", "v_m1", "kkk_v09",
            "yyy_v10", "ccc_v11", "aaa_v12",
        ],
        &gt6_plan,
        8..12,
    );

    let file_comp: Vec<u8> = (0..12_000usize)
        .map(|i| ((i / 7).wrapping_mul(19) ^ (i % 13)) as u8)
        .collect();
    let mixed_plan: [&[(usize, Option<usize>)]; 7] = [
        &[(0, Some(800))],
        &[(0, Some(800))],
        &[(0, Some(800))],
        &[(0, None), (1, Some(2_503))],
        &[(1, Some(2_505))],
        &[(1, Some(2_507))],
        &[(1, None)],
    ];
    assert_tail_span_reordered(
        "work_mixed_comp_then_stored",
        &[
            ("compressed.bin", &file_comp, 0x33),
            ("stored.bin", &file_b, 0x30),
        ],
        &[
            "mmm_v1", "zzz_v2", "bbb_v3", "kkk_v4", "yyy_v5", "ccc_v6", "aaa_v7",
        ],
        &mixed_plan,
        3..7,
    );
}

#[test]
fn test_obfuscated_rar4_legacy_multifile_crc_reorder_eq6_cap() {
    let dir = tempdir().unwrap();

    let file_eq6: Vec<u8> = (0..22_117usize)
        .map(|i| ((i.wrapping_mul(73) ^ (i >> 6) ^ 0x55) & 0xFF) as u8)
        .collect();
    let file_b: Vec<u8> = (0..9_509usize)
        .map(|i| ((i.wrapping_mul(43) ^ (i >> 3) ^ 0x22) & 0xFF) as u8)
        .collect();
    let file_c: Vec<u8> = (0..1_237usize)
        .map(|i| ((i.wrapping_mul(59) ^ (i >> 5) ^ 0x33) & 0xFF) as u8)
        .collect();

    // c9_eq6: 3 files, 9 volumes, file1 spans 6 pure continuation middles [v1..=v6] (exact cap):
    let c9_eq6_files: [(&str, &[u8], u8); 3] = [
        ("big6.bin", &file_eq6, 0x30),
        ("next.bin", &file_b, 0x30),
        ("tail.bin", &file_c, 0x30),
    ];
    let c9_eq6_names = [
        "mmm_v1", "zzz_v2", "www_v3", "ttt_v4", "qqq_v5", "ddd_v6", "bbb_v7", "kkk_v8", "aaa_v9",
    ];
    let c9_eq6_plan: [&[(usize, Option<usize>)]; 9] = [
        &[(0, Some(2_701))],
        &[(0, Some(2_703))],
        &[(0, Some(2_705))],
        &[(0, Some(2_707))],
        &[(0, Some(2_709))],
        &[(0, Some(2_711))],
        &[(0, Some(2_713))],
        &[(0, None), (1, Some(4_503))],
        &[(1, None), (2, None)],
    ];
    assert_multifile_legacy_rar4_shape(
        dir.path(),
        "c9_eq6",
        &c9_eq6_files,
        &c9_eq6_names,
        &c9_eq6_plan,
        3,
    );
}

#[test]
fn test_strip_dedup_numeric_suffix_patterns_and_rejections() {
    for (input, base, idx) in [
        ("nr.part1.1.rar", "nr.part1.rar", 1),
        ("nr.part2.2.rar", "nr.part2.rar", 2),
        ("nr.part01.10.rar", "nr.part01.rar", 10),
        ("foo.1.rar", "foo.rar", 1),
        ("foo.1.r00", "foo.r00", 1),
        ("foo.2.s05", "foo.s05", 2),
        ("obf_hash.1.bin", "obf_hash.bin", 1),
        ("obf_noext.1", "obf_noext", 1),
        (".hidden.1", ".hidden", 1),
    ] {
        assert_eq!(
            strip_dedup_numeric_suffix(input),
            Some((base.to_string(), idx)),
            "expected dedup strip for {input}"
        );
    }

    // Leading-zero tokens and ordinary RAR / 7z split names must NEVER be stripped.
    for rejected in [
        "nr.part1.rar",
        "nr.part01.rar",
        "foo.rar",
        "foo.r00",
        "foo.001.rar",
        "foo.01.rar",
        "foo.0.rar",
        "foo.7z.001",
        "foo.001",
        ".hidden",
        "plain",
    ] {
        assert_eq!(
            strip_dedup_numeric_suffix(rejected),
            None,
            "{rejected} must not strip"
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn assert_single_ep_extract_and_sources(
    label: &str,
    ep_candidates: &[PathBuf],
    all: &[PathBuf],
    expected_ep: &Path,
    out_dir: &Path,
    pws: &[PasswordCandidate],
    keep_broken: bool,
    expected_payload: &[u8],
    expected_src_len: usize,
    must_contain_srcs: &[&Path],
) -> ExtractReport {
    let eps = select_rar_entrypoints_with_passwords(ep_candidates, pws, None).unwrap();
    assert_eq!(
        eps,
        vec![expected_ep.to_path_buf()],
        "{label}: entrypoint mismatch"
    );
    match extract_archive_set_with_options(
        expected_ep,
        all,
        out_dir,
        ExtractOptions {
            preserve_rar_mtime: false,
            flat: false,
            keep_broken,
        },
        pws,
        None,
    )
    .unwrap()
    {
        ExtractOutcome::Success(rep) => {
            assert_eq!(rep.extracted_files.len(), 1);
            assert_eq!(
                std::fs::read(&rep.extracted_files[0]).unwrap(),
                expected_payload,
                "{label}: payload mismatch"
            );
            assert_eq!(
                rep.source_volumes.len(),
                expected_src_len,
                "{label}: source_volumes count mismatch"
            );
            for &src in must_contain_srcs {
                assert!(
                    rep.source_volumes.contains(&src.to_path_buf()),
                    "{label}: source_volumes missing {}",
                    src.display()
                );
            }
            rep
        }
        other => panic!("{label}: expected Success, got {other:?}"),
    }
}

#[test]
fn test_duplicate_rar_d1_d1b_identical_part1_suppressed_and_in_source_volumes() {
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..16_384usize)
        .map(|i| ((i.wrapping_mul(37) ^ (i >> 5) ^ 0xA5) & 0xFF) as u8)
        .collect();
    let names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();

    for (label, use_rar5) in [("rar5", true), ("rar4", false)] {
        let work = dir.path().join(label);
        let vols = if use_rar5 {
            create_rar5_volumes(&[("payload.bin", &payload)], &work, &names, false, None).unwrap()
        } else {
            create_rar4_volumes(&[("payload.bin", &payload)], &work, &names, None).unwrap()
        };

        let dup_p1 = work.join("nr.part1.1.rar");
        let dup_p2 = work.join("nr.part2.1.rar");
        std::fs::copy(&vols[0], &dup_p1).unwrap();
        std::fs::copy(&vols[1], &dup_p2).unwrap();

        assert!(
            !is_first_rar_volume(&dup_p2),
            "{label}: nr.part2.1.rar must not be classified as first volume"
        );

        let mut all = vols.clone();
        all.push(dup_p1.clone());
        all.push(dup_p2.clone());

        let eps = select_rar_entrypoints_with_passwords(&all, &[], None).unwrap();
        assert_eq!(
            eps,
            vec![vols[0].clone()],
            "{label}: duplicate part1/part2 must not spawn extra entrypoints"
        );

        let discovered = discover_rar_volumes(&vols[0], &all).unwrap();
        assert_eq!(
            discovered, vols,
            "{label}: primary volume discovery must keep exact 4 unique volumes"
        );

        let out_dir = dir.path().join(format!("out_{label}"));
        match extract_archive_set(&vols[0], &all, &out_dir, false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(rep.extracted_files.len(), 1);
                assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
                for expected_src in &all {
                    assert!(
                        rep.source_volumes.contains(expected_src),
                        "{label}: source_volumes must include {}",
                        expected_src.display()
                    );
                }
            }
            other => panic!("{label}: expected Success, got {other:?}"),
        }

        // DirectUnpacker must also skip confirmed duplicate volumes and include them in source_volumes.
        let du_feed = vec![
            vols[0].clone(),
            dup_p1.clone(),
            vols[1].clone(),
            dup_p2.clone(),
            vols[2].clone(),
            vols[3].clone(),
        ];
        let du_rep = feed_all_direct_unpack(
            &du_feed,
            &dir.path().join(format!("du_{label}")),
            false,
            &[],
        );
        assert_eq!(du_rep.extracted_files.len(), 1);
        assert_eq!(std::fs::read(&du_rep.extracted_files[0]).unwrap(), payload);
        assert!(du_rep.source_volumes.contains(&dup_p1));
        assert!(du_rep.source_volumes.contains(&dup_p2));
    }
}

#[test]
fn test_duplicate_rar_d2_damaged_primary_falls_back_to_intact_duplicate() {
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..20_000usize)
        .map(|i| ((i.wrapping_mul(53) ^ (i >> 4) ^ 0x3C) & 0xFF) as u8)
        .collect();
    let names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();

    #[derive(Clone, Copy)]
    enum DamageKind {
        MidHole(usize),
        Seg0Hole(usize),
    }

    struct D2Case<'a> {
        tag: &'a str,
        dup_slots: &'a [(usize, &'a str)],
        damages: &'a [(usize, DamageKind)],
        filter_detected_for_ep: bool,
        ep_is_first_dup: bool,
        test_keep_broken_both: bool,
    }

    // Case A: middle hole in part2; Case B: seg0 hole in part2; Case C: seg0 hole in part1;
    // Case D: two damaged primary volumes (part1 & part3) rescued simultaneously by `.1` copies.
    let cases = [
        D2Case {
            tag: "d2_mid_hole",
            dup_slots: &[(1, "nr.part2.1.rar")],
            damages: &[(1, DamageKind::MidHole(512))],
            filter_detected_for_ep: false,
            ep_is_first_dup: false,
            test_keep_broken_both: true,
        },
        D2Case {
            tag: "d2_seg0_part2",
            dup_slots: &[(1, "nr.part2.1.rar")],
            damages: &[(1, DamageKind::Seg0Hole(256))],
            filter_detected_for_ep: true,
            ep_is_first_dup: false,
            test_keep_broken_both: false,
        },
        D2Case {
            tag: "d2_seg0_part1",
            dup_slots: &[(0, "nr.part1.1.rar")],
            damages: &[(0, DamageKind::Seg0Hole(256))],
            filter_detected_for_ep: true,
            ep_is_first_dup: true,
            test_keep_broken_both: false,
        },
        D2Case {
            tag: "d2_multi_slot",
            dup_slots: &[(0, "nr.part1.1.rar"), (2, "nr.part3.1.rar")],
            damages: &[(0, DamageKind::MidHole(256)), (2, DamageKind::MidHole(256))],
            filter_detected_for_ep: false,
            ep_is_first_dup: false,
            test_keep_broken_both: false,
        },
    ];

    for c in cases {
        let work = dir.path().join(c.tag);
        let vols =
            create_rar5_volumes(&[("payload.bin", &payload)], &work, &names, false, None).unwrap();
        let mut dups = Vec::with_capacity(c.dup_slots.len());
        for &(slot, dup_name) in c.dup_slots {
            let dup = work.join(dup_name);
            std::fs::copy(&vols[slot], &dup).unwrap();
            dups.push(dup);
        }
        for &(slot, kind) in c.damages {
            let mut b = std::fs::read(&vols[slot]).unwrap();
            match kind {
                DamageKind::MidHole(len) => {
                    let mid = b.len() / 2;
                    let end = (mid + len).min(b.len());
                    b[mid..end].fill(0);
                }
                DamageKind::Seg0Hole(len) => {
                    b[..len].fill(0);
                }
            }
            std::fs::write(&vols[slot], &b).unwrap();
            if matches!(kind, DamageKind::Seg0Hole(_)) {
                assert_eq!(detect_archive_format(&vols[slot]), None);
            }
        }

        let mut all = vols.clone();
        all.extend(dups.iter().cloned());
        let ep_inputs: Vec<PathBuf> = if c.filter_detected_for_ep {
            all.iter()
                .filter(|p| {
                    matches!(
                        detect_archive_format(p),
                        Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
                    )
                })
                .cloned()
                .collect()
        } else {
            all.clone()
        };
        let expected_ep = if c.ep_is_first_dup {
            &dups[0]
        } else {
            &vols[0]
        };
        let mut required_srcs: Vec<&Path> = dups.iter().map(PathBuf::as_path).collect();
        for &(slot, _) in c.damages {
            required_srcs.push(&vols[slot]);
        }

        let kb_modes: &[bool] = if c.test_keep_broken_both {
            &[false, true]
        } else {
            &[false]
        };
        for &kb in kb_modes {
            assert_single_ep_extract_and_sources(
                c.tag,
                &ep_inputs,
                &all,
                expected_ep,
                &dir.path().join(format!("out_{}_{kb}", c.tag)),
                &[],
                kb,
                &payload,
                4 + dups.len(),
                &required_srcs,
            );
        }
    }
}

#[test]
fn test_duplicate_rar_d2b_r5_damaged_duplicate_suppressed_and_in_source_volumes() {
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..18_000usize)
        .map(|i| ((i.wrapping_mul(71) ^ (i >> 3) ^ 0x5A) & 0xFF) as u8)
        .collect();
    let names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();

    for mode in ["mid_hole", "seg0_hole", "all_zero"] {
        let work = dir.path().join(mode);
        let vols =
            create_rar5_volumes(&[("payload.bin", &payload)], &work, &names, false, None).unwrap();
        let dup_p2 = work.join("nr.part2.1.rar");
        let mut dup_bytes = std::fs::read(&vols[1]).unwrap();
        match mode {
            "mid_hole" => {
                let mid = dup_bytes.len() / 2;
                let end = (mid + 512).min(dup_bytes.len());
                dup_bytes[mid..end].fill(0);
            }
            "seg0_hole" => dup_bytes[..256].fill(0),
            "all_zero" => dup_bytes.fill(0),
            _ => unreachable!(),
        }
        std::fs::write(&dup_p2, &dup_bytes).unwrap();

        let mut all = vols.clone();
        all.push(dup_p2.clone());
        assert_single_ep_extract_and_sources(
            mode,
            &all,
            &all,
            &vols[0],
            &dir.path().join(format!("out_{mode}")),
            &[],
            false,
            &payload,
            5,
            &[&dup_p2],
        );
    }
}

#[test]
fn test_duplicate_rar_d4_rar5_with_recovery_record_and_duplicate_part1() {
    let dir = tempdir().unwrap();
    let work = dir.path().join("d4_rr");
    let payload: Vec<u8> = (0..16_384usize)
        .map(|i| ((i.wrapping_mul(19) ^ (i >> 2) ^ 0xC3) & 0xFF) as u8)
        .collect();
    let names: Vec<String> = (1..=4).map(|i| format!("rr.part{i}.rar")).collect();
    let vols =
        create_rar5_volumes(&[("payload.bin", &payload)], &work, &names, false, None).unwrap();
    for v in &vols {
        rar_recovery::append_rar5_recovery_record(v, 2).unwrap();
    }

    let dup_p1 = work.join("rr.part1.1.rar");
    std::fs::copy(&vols[0], &dup_p1).unwrap();

    // Corrupt a sector in `rr.part2.rar` (with no `rr.part2.1.rar`), verify RR repairs it, and
    // verify `rr.part1.1.rar` never spawns a bogus set and lands in `source_volumes`.
    let mut p2 = std::fs::read(&vols[1]).unwrap();
    let flip_off = (p2.len() / 4).max(128);
    p2[flip_off] ^= 0xFF;
    std::fs::write(&vols[1], &p2).unwrap();

    let mut all = vols.clone();
    all.push(dup_p1.clone());

    assert_eq!(
        select_rar_entrypoints_with_passwords(&all, &[], None).unwrap(),
        vec![vols[0].clone()]
    );

    // Before RR repair, extraction should fail cleanly (without wasting retries on identical rr.part1.1.rar).
    let out_before = dir.path().join("out_before");
    assert!(matches!(
        extract_archive_set(&vols[0], &all, &out_before, false, &[]).unwrap(),
        ExtractOutcome::Corrupt(_)
    ));

    // After RR repair, extraction succeeds and records `rr.part1.1.rar` in `source_volumes`.
    let rrep = rar_recovery::attempt_rar_recovery(&work, &all, None).unwrap();
    assert!(rrep.did_repair(), "RAR5 RR should repair rr.part2.rar");

    let out_after = dir.path().join("out_after");
    match extract_archive_set(&vols[0], &all, &out_after, false, &[]).unwrap() {
        ExtractOutcome::Success(rep) => {
            assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
            assert!(rep.source_volumes.contains(&dup_p1));
            assert_eq!(rep.source_volumes.len(), 5);
        }
        other => panic!("d4 after RR repair: expected Success, got {other:?}"),
    }
}

#[test]
fn test_duplicate_rar_single_volume_distinct_preserved_and_identical_deduplicated() {
    let dir = tempdir().unwrap();

    // Case 1: Two genuinely distinct single-volume archives (`pack.rar` with `a.txt` and
    // `pack.1.rar` with `b.txt`) MUST BOTH be selected and extracted!
    {
        let work = dir.path().join("distinct_names");
        let a_vol = create_rar5_volumes(
            &[("a.txt", b"alpha content")],
            &work,
            &["pack.rar".into()],
            false,
            None,
        )
        .unwrap();
        let b_vol = create_rar5_volumes(
            &[("b.txt", b"beta content")],
            &work,
            &["pack.1.rar".into()],
            false,
            None,
        )
        .unwrap();
        let all = vec![a_vol[0].clone(), b_vol[0].clone()];

        let eps = select_rar_entrypoints_with_passwords(&all, &[], None).unwrap();
        assert_eq!(
            eps, all,
            "distinct single-volume pack.rar and pack.1.rar must BOTH be entrypoints"
        );

        let out_dir = dir.path().join("out_distinct_names");
        for (idx, ep) in eps.iter().enumerate() {
            match extract_archive_set(ep, &all, &out_dir, false, &[]).unwrap() {
                ExtractOutcome::Success(rep) => {
                    assert_eq!(
                        rep.source_volumes,
                        vec![ep.clone()],
                        "distinct archive {idx} must not claim sibling as its source_volume"
                    );
                }
                other => panic!("distinct single-volume {idx}: expected Success, got {other:?}"),
            }
        }
        assert_eq!(
            std::fs::read(out_dir.join("a.txt")).unwrap(),
            b"alpha content"
        );
        assert_eq!(
            std::fs::read(out_dir.join("b.txt")).unwrap(),
            b"beta content"
        );

        // DirectUnpacker must also extract both distinct single-volume archives.
        let du_dir = dir.path().join("du_distinct");
        let du_rep = feed_all_direct_unpack(&all, &du_dir, false, &[]);
        assert_eq!(du_rep.extracted_files.len(), 2);
        assert_eq!(
            std::fs::read(du_dir.join("a.txt")).unwrap(),
            b"alpha content"
        );
        assert_eq!(
            std::fs::read(du_dir.join("b.txt")).unwrap(),
            b"beta content"
        );
    }

    // Case 2: Two distinct single-volume archives sharing the SAME member name & size but
    // differing in 1 byte of content MUST BOTH be preserved!
    {
        let work = dir.path().join("distinct_same_member");
        let a_vol = create_rar5_volumes(
            &[("same.txt", b"payload-version-A")],
            &work,
            &["pack.rar".into()],
            false,
            None,
        )
        .unwrap();
        let b_vol = create_rar5_volumes(
            &[("same.txt", b"payload-version-B")],
            &work,
            &["pack.1.rar".into()],
            false,
            None,
        )
        .unwrap();
        let all = vec![a_vol[0].clone(), b_vol[0].clone()];
        let eps = select_rar_entrypoints_with_passwords(&all, &[], None).unwrap();
        assert_eq!(eps, all);
    }

    // Case 3: Exact byte-identical single-volume `pack.rar` + `pack.1.rar` MUST deduplicate
    // cleanly with `pack.1.rar` recorded in `source_volumes`.
    {
        let work = dir.path().join("identical_single");
        let a_vol = create_rar5_volumes(
            &[("a.txt", b"exact duplicate payload")],
            &work,
            &["pack.rar".into()],
            false,
            None,
        )
        .unwrap();
        let dup = work.join("pack.1.rar");
        std::fs::copy(&a_vol[0], &dup).unwrap();
        let all = vec![a_vol[0].clone(), dup.clone()];

        let rep = assert_single_ep_extract_and_sources(
            "identical_single",
            &all,
            &all,
            &a_vol[0],
            &dir.path().join("out_identical_single"),
            &[],
            false,
            b"exact duplicate payload",
            2,
            &[&a_vol[0], &dup],
        );
        assert_eq!(rep.collision_renames, 0);

        // DirectUnpacker must also deduplicate byte-identical single-volume `pack.1.rar`.
        let du_rep =
            feed_all_direct_unpack(&all, &dir.path().join("du_identical_single"), false, &[]);
        assert_eq!(du_rep.extracted_files.len(), 1);
        assert_eq!(du_rep.collision_renames, 0);
        assert!(du_rep.source_volumes.contains(&dup));
    }
}

#[test]
fn test_duplicate_rar_legacy_obfuscated_and_hp_encrypted_sets() {
    let dir = tempdir().unwrap();

    // 1. Two genuinely distinct legacy multi-volume sets (`foo.rar`+`foo.r00` vs
    //    `foo.1.rar`+`foo.1.r00`) MUST BOTH be extracted.
    {
        let work = dir.path().join("distinct_legacy");
        let payload_a = vec![0x11u8; 4096];
        let payload_b = vec![0x22u8; 4096];
        let set_a = create_rar4_volumes(
            &[("disc_a.bin", &payload_a)],
            &work,
            &["foo.rar".into(), "foo.r00".into()],
            None,
        )
        .unwrap();
        let set_b = create_rar4_volumes(
            &[("disc_b.bin", &payload_b)],
            &work,
            &["foo.1.rar".into(), "foo.1.r00".into()],
            None,
        )
        .unwrap();
        let mut all = set_a.clone();
        all.extend(set_b.iter().cloned());

        let eps = select_rar_entrypoints_with_passwords(&all, &[], None).unwrap();
        assert_eq!(eps, vec![set_a[0].clone(), set_b[0].clone()]);

        let out_dir = dir.path().join("out_distinct_legacy");
        for ep in &eps {
            assert!(matches!(
                extract_archive_set(ep, &all, &out_dir, false, &[]).unwrap(),
                ExtractOutcome::Success(_)
            ));
        }
        assert_eq!(
            std::fs::read(out_dir.join("disc_a.bin")).unwrap(),
            payload_a
        );
        assert_eq!(
            std::fs::read(out_dir.join("disc_b.bin")).unwrap(),
            payload_b
        );
    }

    // 2. Legacy multi-volume set with orphan duplicate `.1.rar` and `.1.r00`.
    {
        let work = dir.path().join("dup_legacy");
        let payload = vec![0x42u8; 6144];
        let vols = create_rar4_volumes(
            &[("movie.bin", &payload)],
            &work,
            &["foo.rar".into(), "foo.r00".into(), "foo.r01".into()],
            None,
        )
        .unwrap();
        let dup_rar = work.join("foo.1.rar");
        let dup_r00 = work.join("foo.1.r00");
        std::fs::copy(&vols[0], &dup_rar).unwrap();
        std::fs::copy(&vols[1], &dup_r00).unwrap();

        let mut all = vols.clone();
        all.push(dup_rar.clone());
        all.push(dup_r00.clone());
        assert_single_ep_extract_and_sources(
            "dup_legacy",
            &all,
            &all,
            &vols[0],
            &dir.path().join("out_dup_legacy"),
            &[],
            false,
            &payload,
            5,
            &[&dup_rar, &dup_r00],
        );
    }

    // 3. Encrypted `-hp` RAR5 multi-volume set with damaged `enc.part2.rar` + intact `enc.part2.1.rar`.
    {
        let work = dir.path().join("hp_dup");
        let payload: Vec<u8> = (0..12_288usize)
            .map(|i| ((i.wrapping_mul(29) ^ 0x77) & 0xFF) as u8)
            .collect();
        let names: Vec<String> = (1..=3).map(|i| format!("enc.part{i}.rar")).collect();
        let vols =
            create_rar5_hp_test_volumes(&[("secret.bin", &payload)], &work, &names, "s3cr3t");
        let dup_p2 = work.join("enc.part2.1.rar");
        std::fs::copy(&vols[1], &dup_p2).unwrap();

        // Zero out a middle slice of `enc.part2.rar`.
        let mut p2_bytes = std::fs::read(&vols[1]).unwrap();
        let mid = p2_bytes.len() / 2;
        let end = (mid + 256).min(p2_bytes.len());
        p2_bytes[mid..end].fill(0);
        std::fs::write(&vols[1], &p2_bytes).unwrap();

        let mut all = vols.clone();
        all.push(dup_p2.clone());
        assert_single_ep_extract_and_sources(
            "hp_dup",
            &all,
            &all,
            &vols[0],
            &dir.path().join("out_hp_dup"),
            &pw_cands(&[("manual", "s3cr3t")]),
            false,
            &payload,
            4,
            &[&vols[1], &dup_p2],
        );
    }

    // 4. Obfuscated multi-volume set (`aaa111.bin`, `bbb222.bin`, `ccc333.bin`) + duplicate `bbb222.1.bin`.
    {
        let work = dir.path().join("obf_dup");
        let payload: Vec<u8> = (0..12_000usize)
            .map(|i| ((i.wrapping_mul(41) ^ (i >> 2)) & 0xFF) as u8)
            .collect();
        let names = vec![
            "aaa111.bin".to_string(),
            "bbb222.bin".to_string(),
            "ccc333.bin".to_string(),
        ];
        let vols =
            create_rar5_volumes(&[("obf.bin", &payload)], &work, &names, false, None).unwrap();
        let dup_mid = work.join("bbb222.1.bin");
        std::fs::copy(&vols[1], &dup_mid).unwrap();

        let all = vec![
            vols[2].clone(),
            dup_mid.clone(),
            vols[0].clone(),
            vols[1].clone(),
        ];
        assert_single_ep_extract_and_sources(
            "obf_dup",
            &all,
            &all,
            &vols[0],
            &dir.path().join("out_obf_dup"),
            &[],
            false,
            &payload,
            4,
            &[&dup_mid],
        );
    }
}
