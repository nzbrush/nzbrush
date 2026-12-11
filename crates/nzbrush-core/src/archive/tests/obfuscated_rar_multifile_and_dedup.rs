use super::*;

#[test]
fn test_obfuscated_rar4_legacy_multifile_continuation_before_closing() {
    use super::super::rar::{parse_rar_volume_headers_from_file, RAR4_SIGNATURE};

    type LegacyChunkSpec<'a> = (&'a str, &'a [u8], u32, u32, bool, bool);

    fn build_legacy_rar4_volume(
        is_first: bool,
        has_next_volume: bool,
        chunks: &[LegacyChunkSpec<'_>],
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(RAR4_SIGNATURE);

        // MHD_VOLUME (0x0001) | optional MHD_FIRSTVOLUME (0x0100), legacy (no EARC_VOLNUMBER)
        let mut mflags: u16 = 0x0001;
        if is_first {
            mflags |= 0x0100;
        }
        let mut mhdr = vec![0u8, 0, 0x73];
        mhdr.extend_from_slice(&mflags.to_le_bytes());
        mhdr.extend_from_slice(&13u16.to_le_bytes());
        mhdr.extend_from_slice(&[0u8; 6]);
        let mcrc = (crc32fast::hash(&mhdr[2..]) & 0xFFFF) as u16;
        mhdr[0..2].copy_from_slice(&mcrc.to_le_bytes());
        buf.extend_from_slice(&mhdr);

        for &(name, slice, unp_size, crc, split_before, split_after) in chunks {
            let nb = name.as_bytes();
            let head_size = (32 + nb.len()) as u16;
            let mut flags: u16 = 0x8000; // LHD_LONG_BLOCK
            if split_before {
                flags |= 0x0001;
            }
            if split_after {
                flags |= 0x0002;
            }
            let mut fhdr = Vec::with_capacity(head_size as usize);
            fhdr.extend_from_slice(&[0u8, 0, 0x74]);
            fhdr.extend_from_slice(&flags.to_le_bytes());
            fhdr.extend_from_slice(&head_size.to_le_bytes());
            fhdr.extend_from_slice(&(slice.len() as u32).to_le_bytes());
            fhdr.extend_from_slice(&unp_size.to_le_bytes());
            fhdr.push(3); // Unix
            fhdr.extend_from_slice(&crc.to_le_bytes());
            fhdr.extend_from_slice(&0u32.to_le_bytes());
            fhdr.push(29);
            fhdr.push(0x30); // Stored
            fhdr.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            fhdr.extend_from_slice(&0o100644u32.to_le_bytes());
            fhdr.extend_from_slice(nb);
            let fcrc = (crc32fast::hash(&fhdr[2..]) & 0xFFFF) as u16;
            fhdr[0..2].copy_from_slice(&fcrc.to_le_bytes());
            buf.extend_from_slice(&fhdr);
            buf.extend_from_slice(slice);
        }

        // Legacy minimal HEAD_ENDARC (no EARC_VOLNUMBER)
        let eflags: u16 = if has_next_volume { 0x0001 } else { 0x0000 };
        let mut ehdr = vec![0u8, 0, 0x7B];
        ehdr.extend_from_slice(&eflags.to_le_bytes());
        ehdr.extend_from_slice(&7u16.to_le_bytes());
        let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
        ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
        buf.extend_from_slice(&ehdr);
        buf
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

        let eps = select_rar_entrypoints_with_passwords(&shuffled, &[], None).unwrap();
        assert_eq!(
            eps,
            vec![expected_order[0].clone()],
            "case={label}: entrypoint must be mmm_v1 only"
        );

        let discovered =
            discover_rar_volumes_with_passwords(&expected_order[0], &shuffled, &[], None).unwrap();
        assert_eq!(
            discovered, expected_order,
            "case={label}: continuation-only zzz_v2 must precede closing aaa_v3"
        );

        let discovered_from_closing =
            discover_rar_volumes_with_passwords(&expected_order[2], &shuffled, &[], None).unwrap();
        assert_eq!(
            discovered_from_closing, expected_order,
            "case={label}: discovery starting from aaa_v3 must still recover exact order"
        );

        let out_dir = dir.path().join(format!("out_{label}"));
        match extract_archive_set_with_options(
            &eps[0],
            &shuffled,
            &out_dir,
            ExtractOptions {
                flat: false,
                keep_broken: false,
            },
            &[],
            None,
        )
        .unwrap()
        {
            ExtractOutcome::Success(rep) => {
                assert_eq!(
                    rep.source_volumes, expected_order,
                    "case={label}: source_volumes mismatch"
                );
                assert_eq!(
                    std::fs::read(out_dir.join(f1_first_name)).unwrap(),
                    file1,
                    "case={label}: extracted file1 mismatch"
                );
                assert_eq!(
                    std::fs::read(out_dir.join("beta.bin")).unwrap(),
                    file2,
                    "case={label}: extracted beta.bin mismatch"
                );
                assert_eq!(
                    std::fs::read(out_dir.join("gamma.bin")).unwrap(),
                    file3,
                    "case={label}: extracted gamma.bin mismatch"
                );
            }
            other => panic!("case={label}: expected Success, got {other:?}"),
        }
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
        aes_cbc_encrypt, lz::compress_rar29_stream, parse_rar_volume_headers_from_file,
        rar4_derive_aes128_key_iv, RAR4_SIGNATURE,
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

    // Reuse one header salt (distinct from every per-file salt) so real RAR4 AES-128-CBC + SHA-1
    // header derivation is exercised while keeping debug-build RarKeyCache hit rate high.
    let hdr_salt: [u8; 8] = [0x90, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07];
    let hdr_key_iv: Option<([u8; 16], [u8; 16])> = match mode {
        LegacyMultiMode::HeaderEncrypted(pw) => {
            Some(rar4_derive_aes128_key_iv(pw, Some(&hdr_salt)))
        }
        LegacyMultiMode::Plain | LegacyMultiMode::FileEncrypted(_) => None,
    };

    let num_vols = vol_names.len();
    let mut out_paths = Vec::with_capacity(num_vols);
    for (vidx, (&vname, plan)) in vol_names.iter().zip(vol_plan.iter()).enumerate() {
        let mut buf = Vec::new();
        buf.extend_from_slice(RAR4_SIGNATURE);

        let mut mflags: u16 = 0x0001; // MHD_VOLUME
        if vidx == 0 {
            mflags |= 0x0100; // MHD_FIRSTVOLUME
        }
        if encrypt_headers {
            mflags |= 0x0080; // MHD_PASSWORD
        }
        let mut mhdr = vec![0u8, 0, 0x73];
        mhdr.extend_from_slice(&mflags.to_le_bytes());
        mhdr.extend_from_slice(&13u16.to_le_bytes());
        mhdr.extend_from_slice(&[0u8; 6]);
        let mcrc = (crc32fast::hash(&mhdr[2..]) & 0xFFFF) as u16;
        mhdr[0..2].copy_from_slice(&mcrc.to_le_bytes());
        buf.extend_from_slice(&mhdr);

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
            let slice = &entry.payload[start..end];
            let split_before = start > 0;
            let split_after = end < entry.payload.len();
            entry.offset = end;

            let nb = entry.name.as_bytes();
            let salt_len = if entry.file_salt.is_some() { 8 } else { 0 };
            let head_size = (32 + nb.len() + salt_len) as u16;
            let mut flags: u16 = 0x8000; // LHD_LONG_BLOCK
            if split_before {
                flags |= 0x0001;
            }
            if split_after {
                flags |= 0x0002;
            }
            if entry.file_salt.is_some() {
                flags |= 0x0004 | 0x0400; // LHD_PASSWORD | LHD_SALT
            }
            let chunk_crc = if split_after {
                crc32fast::hash(slice)
            } else {
                entry.file_crc
            };

            let mut fhdr = Vec::with_capacity(head_size as usize);
            fhdr.extend_from_slice(&[0u8, 0, 0x74]);
            fhdr.extend_from_slice(&flags.to_le_bytes());
            fhdr.extend_from_slice(&head_size.to_le_bytes());
            fhdr.extend_from_slice(&(slice.len() as u32).to_le_bytes());
            fhdr.extend_from_slice(&entry.unp_size.to_le_bytes());
            fhdr.push(3); // Unix
            fhdr.extend_from_slice(&chunk_crc.to_le_bytes());
            fhdr.extend_from_slice(&0u32.to_le_bytes());
            fhdr.push(29);
            fhdr.push(entry.method);
            fhdr.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            fhdr.extend_from_slice(&0o100644u32.to_le_bytes());
            fhdr.extend_from_slice(nb);
            if let Some(salt) = entry.file_salt {
                fhdr.extend_from_slice(&salt);
            }
            let fcrc = (crc32fast::hash(&fhdr[2..]) & 0xFFFF) as u16;
            fhdr[0..2].copy_from_slice(&fcrc.to_le_bytes());

            if let Some((ref hkey, ref hiv)) = hdr_key_iv {
                buf.extend_from_slice(&hdr_salt);
                buf.extend_from_slice(&aes_cbc_encrypt(hkey, hiv, &fhdr));
            } else {
                buf.extend_from_slice(&fhdr);
            }
            buf.extend_from_slice(slice);
        }

        // Legacy minimal HEAD_ENDARC (no EARC_VOLNUMBER)
        let eflags: u16 = if vidx + 1 < num_vols { 0x0001 } else { 0x0000 };
        let mut ehdr = vec![0u8, 0, 0x7B];
        ehdr.extend_from_slice(&eflags.to_le_bytes());
        ehdr.extend_from_slice(&7u16.to_le_bytes());
        let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
        ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
        if let Some((ref hkey, ref hiv)) = hdr_key_iv {
            buf.extend_from_slice(&hdr_salt);
            buf.extend_from_slice(&aes_cbc_encrypt(hkey, hiv, &ehdr));
        } else {
            buf.extend_from_slice(&ehdr);
        }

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
            LegacyMultiMode::FileEncrypted(pw) | LegacyMultiMode::HeaderEncrypted(pw) => vec![
                PasswordCandidate {
                    source: "password_file:1".into(),
                    value: "wrong_pw_first".into(),
                },
                PasswordCandidate {
                    source: "nzb_meta".into(),
                    value: pw.to_string(),
                },
            ],
        };

        let eps = select_rar_entrypoints_with_passwords(&shuffled, &pws, None).unwrap();
        assert_eq!(
            eps,
            vec![expected_order[0].clone()],
            "case={label}: entrypoint must be only vol 0"
        );

        let discovered =
            discover_rar_volumes_with_passwords(&expected_order[0], &shuffled, &pws, None).unwrap();
        assert_eq!(
            discovered, expected_order,
            "case={label}: discovery from vol 0 must recover exact multi-span order"
        );

        let discovered_from_mid = discover_rar_volumes_with_passwords(
            &expected_order[mid_probe_idx],
            &shuffled,
            &pws,
            None,
        )
        .unwrap();
        assert_eq!(
            discovered_from_mid, expected_order,
            "case={label}: discovery from middle volume must recover exact multi-span order"
        );

        let out_dir = dir.join(format!("out_{label}"));
        match extract_archive_set_with_options(
            &eps[0],
            &shuffled,
            &out_dir,
            ExtractOptions {
                flat: false,
                keep_broken: false,
            },
            &pws,
            None,
        )
        .unwrap()
        {
            ExtractOutcome::Success(rep) => {
                assert_eq!(
                    rep.source_volumes, expected_order,
                    "case={label}: source_volumes mismatch"
                );
                for &(fname, expected_bytes, _) in files {
                    assert_eq!(
                        std::fs::read(out_dir.join(fname)).unwrap(),
                        expected_bytes,
                        "case={label}: extracted {fname} mismatch"
                    );
                }
            }
            other => panic!(
                "case={label}: expected Success (never Corrupt or false WrongPassword), got {other:?}"
            ),
        }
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
    let file_gt6: Vec<u8> = (0..25_000usize)
        .map(|i| ((i.wrapping_mul(83) ^ (i >> 4) ^ 0x66) & 0xFF) as u8)
        .collect();
    let gt6_files: [(&str, &[u8], u8); 2] = [
        ("over_cap.bin", &file_gt6, 0x30),
        ("resolvable.bin", &file_b, 0x30),
    ];
    let gt6_names = [
        "mmm_v01", "v_m7", "v_m6", "v_m5", "v_m4", "v_m3", "v_m2", "v_m1", "kkk_v09", "yyy_v10",
        "ccc_v11", "aaa_v12",
    ];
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
    let gt6_work = dir.path().join("work_gt6_then_mid2");
    let gt6_vols = build_multifile_legacy_rar4_volumes(
        &gt6_files,
        &gt6_names,
        &gt6_plan,
        &gt6_work,
        LegacyMultiMode::Plain,
    );
    let mut gt6_shuffled = gt6_vols.clone();
    gt6_shuffled.sort();
    let gt6_discovered =
        discover_rar_volumes_with_passwords(&gt6_vols[0], &gt6_shuffled, &[], None).unwrap();
    assert_eq!(
        &gt6_discovered[8..12],
        &gt6_vols[8..12],
        "2-middle span following a 7-middle over-cap span must still be CRC-reordered"
    );

    // 4. Edge case: compressed file1 (-m3, method 0x33) with 2 middles is skipped cleanly while
    //    stored file2 (-m0, method 0x30) with 2 reverse-named middles in the same archive is resolved.
    let file_comp: Vec<u8> = (0..12_000usize)
        .map(|i| ((i / 7).wrapping_mul(19) ^ (i % 13)) as u8)
        .collect();
    let mixed_files: [(&str, &[u8], u8); 2] = [
        ("compressed.bin", &file_comp, 0x33),
        ("stored.bin", &file_b, 0x30),
    ];
    let mixed_names = [
        "mmm_v1", "zzz_v2", "bbb_v3", "kkk_v4", "yyy_v5", "ccc_v6", "aaa_v7",
    ];
    let mixed_plan: [&[(usize, Option<usize>)]; 7] = [
        &[(0, Some(800))],
        &[(0, Some(800))],
        &[(0, Some(800))],
        &[(0, None), (1, Some(2_503))],
        &[(1, Some(2_505))],
        &[(1, Some(2_507))],
        &[(1, None)],
    ];
    let mixed_work = dir.path().join("work_mixed_comp_then_stored");
    let mixed_vols = build_multifile_legacy_rar4_volumes(
        &mixed_files,
        &mixed_names,
        &mixed_plan,
        &mixed_work,
        LegacyMultiMode::Plain,
    );
    let mut mixed_shuffled = mixed_vols.clone();
    mixed_shuffled.sort();
    let mixed_discovered =
        discover_rar_volumes_with_passwords(&mixed_vols[0], &mixed_shuffled, &[], None).unwrap();
    assert_eq!(
        &mixed_discovered[3..7],
        &mixed_vols[3..7],
        "stored span following a compressed span must still be CRC-reordered"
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
    assert_eq!(
        strip_dedup_numeric_suffix("nr.part1.1.rar"),
        Some(("nr.part1.rar".to_string(), 1))
    );
    assert_eq!(
        strip_dedup_numeric_suffix("nr.part2.2.rar"),
        Some(("nr.part2.rar".to_string(), 2))
    );
    assert_eq!(
        strip_dedup_numeric_suffix("nr.part01.10.rar"),
        Some(("nr.part01.rar".to_string(), 10))
    );
    assert_eq!(
        strip_dedup_numeric_suffix("foo.1.rar"),
        Some(("foo.rar".to_string(), 1))
    );
    assert_eq!(
        strip_dedup_numeric_suffix("foo.1.r00"),
        Some(("foo.r00".to_string(), 1))
    );
    assert_eq!(
        strip_dedup_numeric_suffix("foo.2.s05"),
        Some(("foo.s05".to_string(), 2))
    );
    assert_eq!(
        strip_dedup_numeric_suffix("obf_hash.1.bin"),
        Some(("obf_hash.bin".to_string(), 1))
    );
    assert_eq!(
        strip_dedup_numeric_suffix("obf_noext.1"),
        Some(("obf_noext".to_string(), 1))
    );
    assert_eq!(
        strip_dedup_numeric_suffix(".hidden.1"),
        Some((".hidden".to_string(), 1))
    );

    // Leading-zero tokens and ordinary RAR / 7z split names must NEVER be stripped.
    assert_eq!(strip_dedup_numeric_suffix("nr.part1.rar"), None);
    assert_eq!(strip_dedup_numeric_suffix("nr.part01.rar"), None);
    assert_eq!(strip_dedup_numeric_suffix("foo.rar"), None);
    assert_eq!(strip_dedup_numeric_suffix("foo.r00"), None);
    assert_eq!(strip_dedup_numeric_suffix("foo.001.rar"), None);
    assert_eq!(strip_dedup_numeric_suffix("foo.01.rar"), None);
    assert_eq!(strip_dedup_numeric_suffix("foo.0.rar"), None);
    assert_eq!(strip_dedup_numeric_suffix("foo.7z.001"), None);
    assert_eq!(strip_dedup_numeric_suffix("foo.001"), None);
    assert_eq!(strip_dedup_numeric_suffix(".hidden"), None);
    assert_eq!(strip_dedup_numeric_suffix("plain"), None);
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
        let du_dir = dir.path().join(format!("du_{label}"));
        let mut du = DirectUnpacker::new(du_dir, false);
        assert!(du.feed_volume(&vols[0]).unwrap());
        assert!(du.feed_volume(&dup_p1).unwrap());
        assert!(du.feed_volume(&vols[1]).unwrap());
        assert!(du.feed_volume(&dup_p2).unwrap());
        assert!(du.feed_volume(&vols[2]).unwrap());
        assert!(du.feed_volume(&vols[3]).unwrap());
        assert!(
            !du.is_aborted(),
            "{label}: DirectUnpacker must not abort on duplicate volume"
        );
        let du_rep = du.finish().expect("DirectUnpacker should finish cleanly");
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

    // Case A: `nr.part2.rar` has a zeroed missing-segment hole in the middle, `nr.part2.1.rar` is intact.
    {
        let work = dir.path().join("d2_mid_hole");
        let vols =
            create_rar5_volumes(&[("payload.bin", &payload)], &work, &names, false, None).unwrap();
        let dup_p2 = work.join("nr.part2.1.rar");
        std::fs::copy(&vols[1], &dup_p2).unwrap();

        let mut p2_bytes = std::fs::read(&vols[1]).unwrap();
        let hole_start = p2_bytes.len() / 2;
        let hole_end = (hole_start + 512).min(p2_bytes.len());
        p2_bytes[hole_start..hole_end].fill(0);
        std::fs::write(&vols[1], &p2_bytes).unwrap();

        let mut all = vols.clone();
        all.push(dup_p2.clone());

        let eps = select_rar_entrypoints_with_passwords(&all, &[], None).unwrap();
        assert_eq!(eps, vec![vols[0].clone()]);

        for keep_broken in [false, true] {
            let out_dir = dir.path().join(format!("out_mid_kb_{keep_broken}"));
            let outcome = extract_archive_set_with_options(
                &vols[0],
                &all,
                &out_dir,
                ExtractOptions {
                    flat: false,
                    keep_broken,
                },
                &[],
                None,
            )
            .unwrap();
            match outcome {
                ExtractOutcome::Success(rep) => {
                    assert_eq!(rep.extracted_files.len(), 1);
                    assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
                    assert!(rep.source_volumes.contains(&vols[1]));
                    assert!(rep.source_volumes.contains(&dup_p2));
                    assert_eq!(rep.source_volumes.len(), 5);
                }
                other => panic!(
                    "d2 middle hole (keep_broken={keep_broken}): expected Success, got {other:?}"
                ),
            }
        }
    }

    // Case B: `nr.part2.rar` has a leading-zero missing-seg0 hole (no RAR magic!), `nr.part2.1.rar` is intact.
    {
        let work = dir.path().join("d2_seg0_part2");
        let vols =
            create_rar5_volumes(&[("payload.bin", &payload)], &work, &names, false, None).unwrap();
        let dup_p2 = work.join("nr.part2.1.rar");
        std::fs::copy(&vols[1], &dup_p2).unwrap();

        let mut p2_bytes = std::fs::read(&vols[1]).unwrap();
        p2_bytes[..256].fill(0);
        std::fs::write(&vols[1], &p2_bytes).unwrap();
        assert_eq!(detect_archive_format(&vols[1]), None);

        let mut all = vols.clone();
        all.push(dup_p2.clone());
        let rar_detected: Vec<PathBuf> = all
            .iter()
            .filter(|p| {
                matches!(
                    detect_archive_format(p),
                    Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
                )
            })
            .cloned()
            .collect();

        let eps = select_rar_entrypoints_with_passwords(&rar_detected, &[], None).unwrap();
        assert_eq!(eps, vec![vols[0].clone()]);

        let out_dir = dir.path().join("out_seg0_part2");
        match extract_archive_set(&vols[0], &all, &out_dir, false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
                assert!(rep.source_volumes.contains(&vols[1]));
                assert!(rep.source_volumes.contains(&dup_p2));
                assert_eq!(rep.source_volumes.len(), 5);
            }
            other => panic!("d2 seg0 part2: expected Success, got {other:?}"),
        }
    }

    // Case C: `nr.part1.rar` has a leading-zero seg0 hole (no RAR magic!), `nr.part1.1.rar` is intact.
    {
        let work = dir.path().join("d2_seg0_part1");
        let vols =
            create_rar5_volumes(&[("payload.bin", &payload)], &work, &names, false, None).unwrap();
        let dup_p1 = work.join("nr.part1.1.rar");
        std::fs::copy(&vols[0], &dup_p1).unwrap();

        let mut p1_bytes = std::fs::read(&vols[0]).unwrap();
        p1_bytes[..256].fill(0);
        std::fs::write(&vols[0], &p1_bytes).unwrap();
        assert_eq!(detect_archive_format(&vols[0]), None);

        let mut all = vols.clone();
        all.push(dup_p1.clone());
        let rar_detected: Vec<PathBuf> = all
            .iter()
            .filter(|p| {
                matches!(
                    detect_archive_format(p),
                    Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
                )
            })
            .cloned()
            .collect();

        let eps = select_rar_entrypoints_with_passwords(&rar_detected, &[], None).unwrap();
        assert_eq!(eps, vec![dup_p1.clone()]);

        let out_dir = dir.path().join("out_seg0_part1");
        match extract_archive_set(&dup_p1, &all, &out_dir, false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
                assert!(rep.source_volumes.contains(&vols[0]));
                assert!(rep.source_volumes.contains(&dup_p1));
                assert_eq!(rep.source_volumes.len(), 5);
            }
            other => panic!("d2 seg0 part1: expected Success, got {other:?}"),
        }
    }

    // Case D: TWO damaged primary volumes (`part1` and `part3`) rescued simultaneously by `.1` copies.
    {
        let work = dir.path().join("d2_multi_slot");
        let vols =
            create_rar5_volumes(&[("payload.bin", &payload)], &work, &names, false, None).unwrap();
        let dup_p1 = work.join("nr.part1.1.rar");
        let dup_p3 = work.join("nr.part3.1.rar");
        std::fs::copy(&vols[0], &dup_p1).unwrap();
        std::fs::copy(&vols[2], &dup_p3).unwrap();

        for idx in [0usize, 2] {
            let mut b = std::fs::read(&vols[idx]).unwrap();
            let mid = b.len() / 2;
            let end = (mid + 256).min(b.len());
            b[mid..end].fill(0);
            std::fs::write(&vols[idx], &b).unwrap();
        }

        let mut all = vols.clone();
        all.push(dup_p1.clone());
        all.push(dup_p3.clone());
        assert_eq!(
            select_rar_entrypoints_with_passwords(&all, &[], None).unwrap(),
            vec![vols[0].clone()]
        );

        let out_dir = dir.path().join("out_multi_slot");
        match extract_archive_set(&vols[0], &all, &out_dir, false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
                assert_eq!(rep.source_volumes.len(), 6);
                assert!(rep.source_volumes.contains(&dup_p1));
                assert!(rep.source_volumes.contains(&dup_p3));
            }
            other => panic!("d2 multi-slot: expected Success, got {other:?}"),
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
            "seg0_hole" => {
                dup_bytes[..256].fill(0);
            }
            "all_zero" => {
                dup_bytes.fill(0);
            }
            _ => unreachable!(),
        }
        std::fs::write(&dup_p2, &dup_bytes).unwrap();

        let mut all = vols.clone();
        all.push(dup_p2.clone());

        let eps = select_rar_entrypoints_with_passwords(&all, &[], None).unwrap();
        assert_eq!(
            eps,
            vec![vols[0].clone()],
            "r5/d2b ({mode}): damaged nr.part2.1.rar must not spawn an entrypoint"
        );

        let out_dir = dir.path().join(format!("out_{mode}"));
        match extract_archive_set(&vols[0], &all, &out_dir, false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(rep.extracted_files.len(), 1);
                assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
                assert!(
                    rep.source_volumes.contains(&dup_p2),
                    "r5/d2b ({mode}): source_volumes must include damaged duplicate nr.part2.1.rar"
                );
                assert_eq!(rep.source_volumes.len(), 5);
            }
            other => panic!("r5/d2b ({mode}): expected Success, got {other:?}"),
        }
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
        let mut du = DirectUnpacker::new(du_dir.clone(), false);
        assert!(du.feed_volume(&a_vol[0]).unwrap());
        assert!(du.feed_volume(&b_vol[0]).unwrap());
        let du_rep = du.finish().expect("DirectUnpacker distinct single-volume");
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

        let eps = select_rar_entrypoints_with_passwords(&all, &[], None).unwrap();
        assert_eq!(eps, vec![a_vol[0].clone()]);

        let out_dir = dir.path().join("out_identical_single");
        match extract_archive_set(&a_vol[0], &all, &out_dir, false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(rep.extracted_files.len(), 1);
                assert_eq!(rep.collision_renames, 0);
                assert_eq!(
                    std::fs::read(&rep.extracted_files[0]).unwrap(),
                    b"exact duplicate payload"
                );
                assert!(rep.source_volumes.contains(&a_vol[0]));
                assert!(rep.source_volumes.contains(&dup));
            }
            other => panic!("identical single-volume: expected Success, got {other:?}"),
        }

        // DirectUnpacker must also deduplicate byte-identical single-volume `pack.1.rar`.
        let du_dir = dir.path().join("du_identical_single");
        let mut du = DirectUnpacker::new(du_dir, false);
        assert!(du.feed_volume(&a_vol[0]).unwrap());
        assert!(du.feed_volume(&dup).unwrap());
        let du_rep = du.finish().expect("DirectUnpacker identical single-volume");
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

        assert_eq!(
            select_rar_entrypoints_with_passwords(&all, &[], None).unwrap(),
            vec![vols[0].clone()]
        );
        let out_dir = dir.path().join("out_dup_legacy");
        match extract_archive_set(&vols[0], &all, &out_dir, false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
                assert_eq!(rep.source_volumes.len(), 5);
                assert!(rep.source_volumes.contains(&dup_rar));
                assert!(rep.source_volumes.contains(&dup_r00));
            }
            other => panic!("dup legacy: expected Success, got {other:?}"),
        }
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
        let pws = vec![PasswordCandidate {
            source: "manual".into(),
            value: "s3cr3t".into(),
        }];

        assert_eq!(
            select_rar_entrypoints_with_passwords(&all, &pws, None).unwrap(),
            vec![vols[0].clone()]
        );
        let out_dir = dir.path().join("out_hp_dup");
        match extract_archive_set(&vols[0], &all, &out_dir, false, &pws).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
                assert_eq!(rep.source_volumes.len(), 4);
                assert!(rep.source_volumes.contains(&vols[1]));
                assert!(rep.source_volumes.contains(&dup_p2));
            }
            other => panic!("hp dup fallback: expected Success, got {other:?}"),
        }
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
        assert_eq!(
            select_rar_entrypoints_with_passwords(&all, &[], None).unwrap(),
            vec![vols[0].clone()]
        );
        let out_dir = dir.path().join("out_obf_dup");
        match extract_archive_set(&vols[0], &all, &out_dir, false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
                assert_eq!(rep.source_volumes.len(), 4);
                assert!(rep.source_volumes.contains(&dup_mid));
            }
            other => panic!("obf dup: expected Success, got {other:?}"),
        }
    }
}
