use super::*;

#[test]
fn test_obfuscated_rar5_hp_multivolume_discovery_and_extraction_without_par2() {
    let dir = tempdir().unwrap();
    let work = dir.path().join("rar5_obf_hp");
    // Non-16-byte-aligned payload split across 3 volumes
    let payload: Vec<u8> = (0..98_317usize)
        .map(|i| ((i * 29 + 13) & 0xFF) as u8)
        .collect();
    let named = create_rar5_hp_test_volumes(
        &[("secret_movie.bin", &payload)],
        &work,
        &[
            "tmp.part1.rar".into(),
            "tmp.part2.rar".into(),
            "tmp.part3.rar".into(),
        ],
        "ObfHpPass#5",
    );

    // Rename all 3 volumes to shuffled extensionless obfuscated names
    let obf_vol1 = work.join("mmm_vol1");
    let obf_vol2 = work.join("aaa_vol2");
    let obf_vol3 = work.join("zzz_vol3");
    std::fs::rename(&named[0], &obf_vol1).unwrap();
    std::fs::rename(&named[1], &obf_vol2).unwrap();
    std::fs::rename(&named[2], &obf_vol3).unwrap();
    let shuffled = vec![obf_vol3.clone(), obf_vol2.clone(), obf_vol1.clone()];

    let good_pws = vec![
        PasswordCandidate {
            source: "manual".into(),
            value: "wrong_first".into(),
        },
        PasswordCandidate {
            source: "nzb_meta".into(),
            value: "ObfHpPass#5".into(),
        },
    ];

    // (a) Entrypoint selection with passwords returns ONLY the true first volume (`mmm_vol1`)
    let eps = select_rar_entrypoints_with_passwords(&shuffled, &good_pws, None).unwrap();
    assert_eq!(eps, vec![obf_vol1.clone()]);

    // (b) Volume discovery returns all 3 volumes in exact volume order
    let ordered =
        discover_rar_volumes_with_passwords(&obf_vol1, &shuffled, &good_pws, None).unwrap();
    assert_eq!(
        ordered,
        vec![obf_vol1.clone(), obf_vol2.clone(), obf_vol3.clone()]
    );
    // Even starting from a continuation volume discovers and orders all 3 volumes accurately
    let ordered_from_v2 =
        discover_rar_volumes_with_passwords(&obf_vol2, &shuffled, &good_pws, None).unwrap();
    assert_eq!(
        ordered_from_v2,
        vec![obf_vol1.clone(), obf_vol2.clone(), obf_vol3.clone()]
    );

    // (c) End-to-end extraction succeeds with byte-exact payload and tracks all 3 source volumes
    let out_good = dir.path().join("out_good");
    match extract_archive_set_with_options(
        &eps[0],
        &shuffled,
        &out_good,
        ExtractOptions {
            flat: false,
            keep_broken: false,
        },
        &good_pws,
        None,
    )
    .unwrap()
    {
        ExtractOutcome::Success(rep) => {
            assert!(rep.encrypted);
            assert_eq!(rep.used_password_source.as_deref(), Some("nzb_meta"));
            assert_eq!(
                rep.source_volumes,
                vec![obf_vol1.clone(), obf_vol2.clone(), obf_vol3.clone()]
            );
            assert_eq!(
                std::fs::read(out_good.join("secret_movie.bin")).unwrap(),
                payload
            );
        }
        other => panic!("expected Success for obfuscated RAR5 -hp set, got {other:?}"),
    }

    // (d) With WRONG or EMPTY passwords, entrypoint selection returns 1 representative and
    //     extraction returns `WrongPassword { encrypted: true }` (never `"Missing first volume"`).
    let wrong_pws = [PasswordCandidate {
        source: "manual".into(),
        value: "totally_wrong".into(),
    }];
    for (label, pws) in [("empty", &[][..]), ("wrong", &wrong_pws[..])] {
        let locked_eps = select_rar_entrypoints_with_passwords(&shuffled, pws, None).unwrap();
        assert_eq!(
            locked_eps.len(),
            1,
            "locked obfuscated RAR5 -hp ({label}) must emit exactly 1 representative entrypoint"
        );
        let out_locked = dir.path().join(format!("out_locked_{label}"));
        match extract_archive_set_with_options(
            &locked_eps[0],
            &shuffled,
            &out_locked,
            ExtractOptions {
                flat: false,
                keep_broken: false,
            },
            pws,
            None,
        )
        .unwrap()
        {
            ExtractOutcome::WrongPassword { encrypted: true } => {}
            other => panic!(
                "expected WrongPassword {{ encrypted: true }} for locked RAR5 -hp ({label}), got {other:?}"
            ),
        }
    }
}

#[test]
fn test_obfuscated_rar4_hp_multivolume_discovery_and_extraction_without_par2() {
    let dir = tempdir().unwrap();
    let work = dir.path().join("rar4_obf_hp");
    let payload: Vec<u8> = (0..112_345usize)
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    let named = create_rar4_hp_test_volumes(
        "stream_obf_r4.bin",
        &payload,
        &work,
        &[
            "r4tmp.part1.rar".into(),
            "r4tmp.part2.rar".into(),
            "r4tmp.part3.rar".into(),
        ],
        "Rar4ObfHp#9",
    );

    // Deliberately make vol 3 alphabetically FIRST and vol 2 alphabetically LAST to prove
    // ordering uses RAR4 first/middle/last header markers instead of filename order.
    let obf_vol1 = work.join("mmm_vol1");
    let obf_vol2 = work.join("zzz_vol2");
    let obf_vol3 = work.join("aaa_vol3");
    std::fs::rename(&named[0], &obf_vol1).unwrap();
    std::fs::rename(&named[1], &obf_vol2).unwrap();
    std::fs::rename(&named[2], &obf_vol3).unwrap();
    let shuffled = vec![obf_vol3.clone(), obf_vol2.clone(), obf_vol1.clone()];

    let good_pws = vec![PasswordCandidate {
        source: "nzb_meta".into(),
        value: "Rar4ObfHp#9".into(),
    }];

    // (a) Entrypoint selection returns ONLY vol 1
    let eps = select_rar_entrypoints_with_passwords(&shuffled, &good_pws, None).unwrap();
    assert_eq!(eps, vec![obf_vol1.clone()]);

    // (b) Volume discovery returns [vol1, vol2, vol3] in exact order
    let ordered =
        discover_rar_volumes_with_passwords(&obf_vol1, &shuffled, &good_pws, None).unwrap();
    assert_eq!(
        ordered,
        vec![obf_vol1.clone(), obf_vol2.clone(), obf_vol3.clone()]
    );

    // (c) Extraction succeeds byte-for-byte
    let out_good = dir.path().join("out_r4_good");
    match extract_archive_set_with_options(
        &eps[0],
        &shuffled,
        &out_good,
        ExtractOptions {
            flat: false,
            keep_broken: false,
        },
        &good_pws,
        None,
    )
    .unwrap()
    {
        ExtractOutcome::Success(rep) => {
            assert!(rep.encrypted);
            assert_eq!(rep.used_password_source.as_deref(), Some("nzb_meta"));
            assert_eq!(
                rep.source_volumes,
                vec![obf_vol1.clone(), obf_vol2.clone(), obf_vol3.clone()]
            );
            assert_eq!(
                std::fs::read(out_good.join("stream_obf_r4.bin")).unwrap(),
                payload
            );
        }
        other => panic!("expected Success for obfuscated RAR4 -hp set, got {other:?}"),
    }

    // (d) With WRONG or EMPTY passwords, entrypoint selection returns 1 representative (vol 1 via
    //     RAR4 plaintext MHD_FIRSTVOLUME) and extraction yields `WrongPassword { encrypted: true }`.
    let wrong_pws = [PasswordCandidate {
        source: "manual".into(),
        value: "bad_pw".into(),
    }];
    for (label, pws) in [("empty", &[][..]), ("wrong", &wrong_pws[..])] {
        let locked_eps = select_rar_entrypoints_with_passwords(&shuffled, pws, None).unwrap();
        assert_eq!(locked_eps, vec![obf_vol1.clone()]);
        let out_locked = dir.path().join(format!("out_r4_locked_{label}"));
        match extract_archive_set_with_options(
            &locked_eps[0],
            &shuffled,
            &out_locked,
            ExtractOptions {
                flat: false,
                keep_broken: false,
            },
            pws,
            None,
        )
        .unwrap()
        {
            ExtractOutcome::WrongPassword { encrypted: true } => {}
            other => panic!(
                "expected WrongPassword {{ encrypted: true }} for locked RAR4 -hp ({label}), got {other:?}"
            ),
        }
    }
}

/// Strip `EARC_VOLNUMBER (0x0008)` from a multi-volume RAR4 file's trailing `HEAD_ENDARC`
/// (re-computing header CRC16 and re-encrypting when `hp_password` is `Some`), simulating
/// legacy pre-RAR3.6 archives whose volumes have `volume_number == None`.
fn strip_rar4_endarc_volnumber(path: &Path, hp_password: Option<&str>) {
    use super::super::rar::{aes_cbc_decrypt, aes_cbc_encrypt, rar4_derive_aes128_key_iv};
    let mut data = std::fs::read(path).unwrap();
    if let Some(pw) = hp_password {
        // Multi-volume `create_rar4_hp_test_volumes` writes 8-byte salt + 32-byte encrypted 20B ENDARC
        assert!(data.len() >= 40, "expected 40-byte encrypted HEAD_ENDARC");
        let end_off = data.len() - 40;
        let salt: [u8; 8] = data[end_off..end_off + 8].try_into().unwrap();
        let (key, iv) = rar4_derive_aes128_key_iv(pw, Some(&salt));
        let pt = aes_cbc_decrypt(&key, &iv, &data[end_off + 8..]);
        assert_eq!(pt[2], 0x7B, "expected decrypted HEAD_ENDARC");
        let flags = u16::from_le_bytes([pt[3], pt[4]]);
        assert_ne!(flags & 0x0008, 0, "expected EARC_VOLNUMBER before strip");

        data.truncate(end_off);
        let mut minimal_ehdr = vec![0u8, 0, 0x7B, 0, 0, 7, 0];
        let ecrc = (crc32fast::hash(&minimal_ehdr[2..]) & 0xFFFF) as u16;
        minimal_ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
        data.extend_from_slice(&salt);
        data.extend_from_slice(&aes_cbc_encrypt(&key, &iv, &minimal_ehdr));
    } else {
        // `create_rar4_volumes_real` writes a 20-byte HEAD_ENDARC with DATACRC | VOLNUMBER | REVSPACE
        assert!(data.len() >= 20, "expected 20-byte HEAD_ENDARC");
        let end_off = data.len() - 20;
        assert_eq!(data[end_off + 2], 0x7B, "expected HEAD_ENDARC");
        let orig_flags = u16::from_le_bytes([data[end_off + 3], data[end_off + 4]]);
        assert_ne!(
            orig_flags & 0x0008,
            0,
            "expected EARC_VOLNUMBER before strip"
        );
        let orig_size = u16::from_le_bytes([data[end_off + 5], data[end_off + 6]]);
        assert_eq!(orig_size, 20);

        data.truncate(end_off);
        let arc_data_crc = crc32fast::hash(&data);
        let new_flags = orig_flags & !0x0008;
        let mut ehdr = Vec::with_capacity(18);
        ehdr.extend_from_slice(&[0u8, 0u8, 0x7B]);
        ehdr.extend_from_slice(&new_flags.to_le_bytes());
        ehdr.extend_from_slice(&18u16.to_le_bytes());
        ehdr.extend_from_slice(&arc_data_crc.to_le_bytes());
        ehdr.extend_from_slice(&[0u8; 7]);
        let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
        ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
        data.extend_from_slice(&ehdr);
    }
    std::fs::write(path, &data).unwrap();
}

#[test]
fn test_obfuscated_rar4_5_volumes_ordered_by_earc_volnumber() {
    let dir = tempdir().unwrap();
    // Deliberately scrambled lexical names so lexical order (`aaa_v5, bbb_v3, kkk_v4, mmm_v1,
    // zzz_v2`) and middle-only lexical order (`bbb_v3, kkk_v4, zzz_v2`) differ from true order.
    let obf_names = ["mmm_v1", "zzz_v2", "bbb_v3", "kkk_v4", "aaa_v5"];
    let tmp_names: Vec<String> = (1..=5).map(|i| format!("r4set.part{i}.rar")).collect();

    // Plaintext with varied pattern (compressible for `-m3` yet distinct per volume)
    let payload: Vec<u8> = (0..131_085usize)
        .map(|i| ((i.wrapping_mul(37) ^ (i >> 7)) & 0xFF) as u8)
        .collect();

    enum Mode<'a> {
        PlainStored,
        PlainCompressed,
        FileEncrypted(&'a str),
        HeaderEncrypted(&'a str),
    }

    let modes = [
        ("plain_stored", Mode::PlainStored),
        ("plain_m3", Mode::PlainCompressed),
        ("file_p", Mode::FileEncrypted("Rar4Obf5Pass#P")),
        ("header_hp", Mode::HeaderEncrypted("Rar4Obf5Pass#HP")),
    ];

    for (label, mode) in modes {
        let work = dir.path().join(format!("work_{label}"));
        let named = match mode {
            Mode::PlainStored => create_rar4_volumes_real(
                &[("movie_5vol.bin", &payload)],
                &work,
                &tmp_names,
                false,
                None,
            )
            .unwrap(),
            Mode::PlainCompressed => create_rar4_volumes_real(
                &[("movie_5vol.bin", &payload)],
                &work,
                &tmp_names,
                true,
                None,
            )
            .unwrap(),
            Mode::FileEncrypted(pw) => create_rar4_volumes_real(
                &[("movie_5vol.bin", &payload)],
                &work,
                &tmp_names,
                false,
                Some(pw),
            )
            .unwrap(),
            Mode::HeaderEncrypted(pw) => {
                create_rar4_hp_test_volumes("movie_5vol.bin", &payload, &work, &tmp_names, pw)
            }
        };

        let mut expected_order = Vec::with_capacity(5);
        for (src, name) in named.iter().zip(obf_names.iter()) {
            let dst = work.join(name);
            std::fs::rename(src, &dst).unwrap();
            expected_order.push(dst);
        }
        // Input listing in reversed/scrambled order
        let shuffled = vec![
            expected_order[4].clone(),
            expected_order[2].clone(),
            expected_order[3].clone(),
            expected_order[1].clone(),
            expected_order[0].clone(),
        ];

        let pws: Vec<PasswordCandidate> = match mode {
            Mode::PlainStored | Mode::PlainCompressed => Vec::new(),
            Mode::FileEncrypted(pw) | Mode::HeaderEncrypted(pw) => vec![
                PasswordCandidate {
                    source: "password_file:1".into(),
                    value: "wrong_candidate".into(),
                },
                PasswordCandidate {
                    source: "nzb_meta".into(),
                    value: pw.to_string(),
                },
            ],
        };

        // (a) Entrypoint selection returns ONLY `mmm_v1`
        let eps = select_rar_entrypoints_with_passwords(&shuffled, &pws, None).unwrap();
        assert_eq!(
            eps,
            vec![expected_order[0].clone()],
            "mode={label}: entrypoint must be mmm_v1 only"
        );

        // (b) Discovery returns exact [v1, v2, v3, v4, v5] starting from v1 OR middle volume v3
        let discovered =
            discover_rar_volumes_with_passwords(&expected_order[0], &shuffled, &pws, None).unwrap();
        assert_eq!(
            discovered, expected_order,
            "mode={label}: discovered volume order mismatch"
        );
        let discovered_from_mid =
            discover_rar_volumes_with_passwords(&expected_order[2], &shuffled, &pws, None).unwrap();
        assert_eq!(
            discovered_from_mid, expected_order,
            "mode={label}: discovered order from middle volume mismatch"
        );

        // (c) End-to-end extraction succeeds with byte-exact payload
        let out_dir = dir.path().join(format!("out_{label}"));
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
                    "mode={label}: source_volumes mismatch"
                );
                assert_eq!(
                    std::fs::read(out_dir.join("movie_5vol.bin")).unwrap(),
                    payload,
                    "mode={label}: extracted payload mismatch"
                );
            }
            other => panic!("mode={label}: expected Success, got {other:?}"),
        }
    }
}

#[test]
fn test_obfuscated_rar4_5_volumes_legacy_without_earc_volnumber_crc_fallback() {
    use super::super::rar::parse_rar_volume_headers_from_file;
    let dir = tempdir().unwrap();
    let obf_names = ["mmm_v1", "zzz_v2", "bbb_v3", "kkk_v4", "aaa_v5"];
    let tmp_names: Vec<String> = (1..=5).map(|i| format!("legacy.part{i}.rar")).collect();

    // Non-16-byte-aligned payload length (131_085 -> AES padded 131_088 -> div_ceil(5) = 26_218,
    // 26_218 % 16 == 10!) so BOTH `-p` and `-hp` exercise unaligned cross-volume AES-128-CBC boundaries!
    let payload: Vec<u8> = (0..131_085usize)
        .map(|i| ((i.wrapping_mul(41) ^ (i >> 6) ^ 0xA5) & 0xFF) as u8)
        .collect();

    enum LegacyMode<'a> {
        Plain,
        FileEncrypted(&'a str),
        HeaderEncrypted(&'a str),
    }

    for (label, mode) in [
        ("legacy_plain", LegacyMode::Plain),
        ("legacy_p", LegacyMode::FileEncrypted("LegacyP5#Pass")),
        ("legacy_hp", LegacyMode::HeaderEncrypted("LegacyHp5#Pass")),
    ] {
        let work = dir.path().join(format!("work_{label}"));
        let named = match mode {
            LegacyMode::Plain => create_rar4_volumes_real(
                &[("legacy_split.bin", &payload)],
                &work,
                &tmp_names,
                false,
                None,
            )
            .unwrap(),
            LegacyMode::FileEncrypted(pw) => create_rar4_volumes_real(
                &[("legacy_split.bin", &payload)],
                &work,
                &tmp_names,
                false,
                Some(pw),
            )
            .unwrap(),
            LegacyMode::HeaderEncrypted(pw) => {
                create_rar4_hp_test_volumes("legacy_split.bin", &payload, &work, &tmp_names, pw)
            }
        };

        let hp_pw = match mode {
            LegacyMode::HeaderEncrypted(pw) => Some(pw),
            LegacyMode::Plain | LegacyMode::FileEncrypted(_) => None,
        };

        let mut expected_order = Vec::with_capacity(5);
        for (src, name) in named.iter().zip(obf_names.iter()) {
            strip_rar4_endarc_volnumber(src, hp_pw);
            let dst = work.join(name);
            std::fs::rename(src, &dst).unwrap();
            let hdr = parse_rar_volume_headers_from_file(&dst, hp_pw).unwrap();
            assert_eq!(
                hdr.volume_number, None,
                "mode={label}: EARC_VOLNUMBER must be stripped on {name}"
            );
            expected_order.push(dst);
        }

        let shuffled = vec![
            expected_order[4].clone(),
            expected_order[2].clone(),
            expected_order[3].clone(),
            expected_order[1].clone(),
            expected_order[0].clone(),
        ];

        let pws: Vec<PasswordCandidate> = match mode {
            LegacyMode::Plain => Vec::new(),
            LegacyMode::FileEncrypted(pw) | LegacyMode::HeaderEncrypted(pw) => vec![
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
            "mode={label}: entrypoint must be mmm_v1"
        );

        let discovered =
            discover_rar_volumes_with_passwords(&expected_order[0], &shuffled, &pws, None).unwrap();
        assert_eq!(
            discovered, expected_order,
            "mode={label}: CRC fallback must recover exact [v1, v2, v3, v4, v5]"
        );
        let discovered_from_mid =
            discover_rar_volumes_with_passwords(&expected_order[2], &shuffled, &pws, None).unwrap();
        assert_eq!(
            discovered_from_mid, expected_order,
            "mode={label}: CRC fallback from middle volume must recover exact [v1, v2, v3, v4, v5]"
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
            &pws,
            None,
        )
        .unwrap()
        {
            ExtractOutcome::Success(rep) => {
                assert_eq!(
                    rep.source_volumes, expected_order,
                    "mode={label}: source_volumes mismatch"
                );
                assert_eq!(
                    std::fs::read(out_dir.join("legacy_split.bin")).unwrap(),
                    payload,
                    "mode={label}: extracted payload mismatch"
                );
            }
            other => panic!("mode={label}: expected Success via CRC fallback, got {other:?}"),
        }
    }
}

#[test]
fn test_rar4_earc_volnumber_parsing_and_partial_volnumber_ordering() {
    use super::super::rar::{
        parse_rar4_unified, parse_rar4_unified_with_password, parse_rar_volume_headers_from_file,
    };
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..65_537usize)
        .map(|i| ((i * 19 + 3) & 0xFF) as u8)
        .collect();

    // 1. Plain multi-volume RAR4: both file parser and in-memory parser extract volume_number 0, 1, 2
    let plain_vols = create_rar4_volumes_real(
        &[("sample.bin", &payload)],
        &dir.path().join("plain3"),
        &[
            "vol.part1.rar".into(),
            "vol.part2.rar".into(),
            "vol.part3.rar".into(),
        ],
        false,
        None,
    )
    .unwrap();
    for (idx, p) in plain_vols.iter().enumerate() {
        let info = parse_rar_volume_headers_from_file(p, None).unwrap();
        assert_eq!(info.volume_number, Some(idx as u64));
        let mem = parse_rar4_unified(&std::fs::read(p).unwrap()).unwrap();
        assert_eq!(mem.volume_number, Some(idx as u64));
    }

    // 2. Real WinRAR-style HEAD_ENDARC flags 0x400f (SKIP_IF_UNKNOWN | NEXT_VOLUME | DATACRC | REVSPACE | VOLNUMBER)
    let mut winrar_style = std::fs::read(&plain_vols[1]).unwrap();
    let end_off = winrar_style.len() - 20;
    assert_eq!(winrar_style[end_off + 2], 0x7B);
    winrar_style[end_off + 3..end_off + 5].copy_from_slice(&0x400fu16.to_le_bytes());
    let new_crc = (crc32fast::hash(&winrar_style[end_off + 2..]) & 0xFFFF) as u16;
    winrar_style[end_off..end_off + 2].copy_from_slice(&new_crc.to_le_bytes());
    let winrar_path = dir.path().join("winrar_style_v1.rar");
    std::fs::write(&winrar_path, &winrar_style).unwrap();
    assert_eq!(
        parse_rar_volume_headers_from_file(&winrar_path, None)
            .unwrap()
            .volume_number,
        Some(1)
    );
    assert_eq!(
        parse_rar4_unified(&winrar_style).unwrap().volume_number,
        Some(1)
    );

    // 3. `-hp` encrypted-header RAR4: both file parser and in-memory parser extract volume_number 0, 1, 2
    let hp_pw = "EndArcHpVol#3";
    let hp_vols = create_rar4_hp_test_volumes(
        "hp_sample.bin",
        &payload,
        &dir.path().join("hp3"),
        &[
            "hp.part1.rar".into(),
            "hp.part2.rar".into(),
            "hp.part3.rar".into(),
        ],
        hp_pw,
    );
    for (idx, p) in hp_vols.iter().enumerate() {
        let info = parse_rar_volume_headers_from_file(p, Some(hp_pw)).unwrap();
        assert_eq!(info.volume_number, Some(idx as u64));
        let mem =
            parse_rar4_unified_with_password(&std::fs::read(p).unwrap(), Some(hp_pw)).unwrap();
        assert_eq!(mem.volume_number, Some(idx as u64));
    }

    // 4. Partial volume_number edge case: last volume (`aaa_v5`, lexically first!) lacks EARC_VOLNUMBER
    //    while v1..v4 carry Some(0..3) -> last volume must sort at the end (usize::MAX), never first/middle.
    let partial_dir = dir.path().join("partial_vn");
    let obf_names = ["mmm_v1", "zzz_v2", "bbb_v3", "kkk_v4", "aaa_v5"];
    let named5 = create_rar4_volumes_real(
        &[("partial.bin", &payload)],
        &partial_dir,
        &(1..=5)
            .map(|i| format!("p.part{i}.rar"))
            .collect::<Vec<_>>(),
        false,
        None,
    )
    .unwrap();
    let mut expected5 = Vec::with_capacity(5);
    for (i, (src, name)) in named5.iter().zip(obf_names.iter()).enumerate() {
        if i == 4 {
            strip_rar4_endarc_volnumber(src, None);
        }
        let dst = partial_dir.join(name);
        std::fs::rename(src, &dst).unwrap();
        expected5.push(dst);
    }
    assert_eq!(
        parse_rar_volume_headers_from_file(&expected5[4], None)
            .unwrap()
            .volume_number,
        None
    );
    let shuffled5 = vec![
        expected5[4].clone(),
        expected5[2].clone(),
        expected5[3].clone(),
        expected5[1].clone(),
        expected5[0].clone(),
    ];
    let discovered5 =
        discover_rar_volumes_with_passwords(&expected5[0], &shuffled5, &[], None).unwrap();
    assert_eq!(discovered5, expected5);

    // 5. Pass 2 grouping for RAR4: 3 obfuscated multi-volume RAR4 files whose members do NOT span
    //    volume boundaries still group and sort cleanly via distinct EARC_VOLNUMBER (0, 1, 2).
    let non_split_dir = dir.path().join("rar4_pass2_distinct_vn");
    std::fs::create_dir_all(&non_split_dir).unwrap();
    let pass2_names = ["mmm_ns0", "zzz_ns1", "aaa_ns2"];
    let mut pass2_paths = Vec::with_capacity(3);
    for (vidx, vname) in pass2_names.iter().enumerate() {
        let mut buf = Vec::new();
        buf.extend_from_slice(super::super::rar::RAR4_SIGNATURE);
        let mut mflags: u16 = 0x0001; // MHD_VOLUME
        if vidx == 0 {
            mflags |= 0x0100; // MHD_FIRSTVOLUME
        }
        let mut main_hdr = vec![0u8, 0, 0x73];
        main_hdr.extend_from_slice(&mflags.to_le_bytes());
        main_hdr.extend_from_slice(&13u16.to_le_bytes());
        main_hdr.extend_from_slice(&[0u8; 6]);
        let mcrc = (crc32fast::hash(&main_hdr[2..]) & 0xFFFF) as u16;
        main_hdr[0..2].copy_from_slice(&mcrc.to_le_bytes());
        buf.extend_from_slice(&main_hdr);

        let fname = format!("independent_{vidx}.txt");
        let fdata = format!("volume-{vidx}-payload").into_bytes();
        let nb = fname.as_bytes();
        let head_size = (32 + nb.len()) as u16;
        let mut fhdr = Vec::with_capacity(head_size as usize);
        fhdr.extend_from_slice(&[0u8, 0, 0x74]);
        fhdr.extend_from_slice(&0x8000u16.to_le_bytes()); // LONG_BLOCK only (not split)
        fhdr.extend_from_slice(&head_size.to_le_bytes());
        fhdr.extend_from_slice(&(fdata.len() as u32).to_le_bytes());
        fhdr.extend_from_slice(&(fdata.len() as u32).to_le_bytes());
        fhdr.push(3);
        fhdr.extend_from_slice(&crc32fast::hash(&fdata).to_le_bytes());
        fhdr.extend_from_slice(&0u32.to_le_bytes());
        fhdr.push(29);
        fhdr.push(0x30);
        fhdr.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        fhdr.extend_from_slice(&0o100644u32.to_le_bytes());
        fhdr.extend_from_slice(nb);
        let fcrc = (crc32fast::hash(&fhdr[2..]) & 0xFFFF) as u16;
        fhdr[0..2].copy_from_slice(&fcrc.to_le_bytes());
        buf.extend_from_slice(&fhdr);
        buf.extend_from_slice(&fdata);

        let arc_data_crc = crc32fast::hash(&buf);
        let mut eflags: u16 = 0x0002 | 0x0004 | 0x0008;
        if vidx + 1 < 3 {
            eflags |= 0x0001;
        }
        let mut ehdr = Vec::with_capacity(20);
        ehdr.extend_from_slice(&[0u8, 0, 0x7B]);
        ehdr.extend_from_slice(&eflags.to_le_bytes());
        ehdr.extend_from_slice(&20u16.to_le_bytes());
        ehdr.extend_from_slice(&arc_data_crc.to_le_bytes());
        ehdr.extend_from_slice(&(vidx as u16).to_le_bytes());
        ehdr.extend_from_slice(&[0u8; 7]);
        let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
        ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
        buf.extend_from_slice(&ehdr);

        let p = non_split_dir.join(vname);
        std::fs::write(&p, &buf).unwrap();
        pass2_paths.push(p);
    }
    let shuffled_ns = vec![
        pass2_paths[2].clone(),
        pass2_paths[1].clone(),
        pass2_paths[0].clone(),
    ];
    let eps_ns = select_rar_entrypoints_with_passwords(&shuffled_ns, &[], None).unwrap();
    assert_eq!(eps_ns, vec![pass2_paths[0].clone()]);
    let disc_ns =
        discover_rar_volumes_with_passwords(&pass2_paths[0], &shuffled_ns, &[], None).unwrap();
    assert_eq!(disc_ns, pass2_paths);
}

#[test]
fn test_obfuscated_rar4_legacy_encrypted_padding_only_last_volume() {
    use super::super::rar::{
        aes_cbc_encrypt, parse_rar_volume_headers_from_file, rar4_derive_aes128_key_iv,
        RAR4_SIGNATURE,
    };

    #[allow(clippy::too_many_arguments)]
    fn build_custom_split_legacy_rar4_encrypted(
        filename: &str,
        plain: &[u8],
        extra_padding_block: bool,
        split_sizes: &[usize],
        output_dir: &Path,
        volume_names: &[&str],
        password: &str,
        encrypt_headers: bool,
    ) -> Vec<PathBuf> {
        assert_eq!(split_sizes.len(), volume_names.len());
        std::fs::create_dir_all(output_dir).unwrap();

        let file_crc = crc32fast::hash(plain);
        let file_salt = [0x21u8, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98];
        let (fkey, fiv) = rar4_derive_aes128_key_iv(password, Some(&file_salt));
        let encrypted_payload = if extra_padding_block {
            let mut padded = Vec::with_capacity(plain.len() + 16);
            padded.extend_from_slice(plain);
            padded.extend_from_slice(&[0u8; 16]);
            aes_cbc_encrypt(&fkey, &fiv, &padded)
        } else {
            aes_cbc_encrypt(&fkey, &fiv, plain)
        };
        assert_eq!(
            split_sizes.iter().sum::<usize>(),
            encrypted_payload.len(),
            "split_sizes must sum to encrypted ciphertext length"
        );

        let num_vols = volume_names.len();
        let hdr_salts: [[u8; 8]; 2] = [
            [0x90, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07],
            [0x91, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07],
        ];
        let end_salts: [[u8; 8]; 2] = [
            [0x40, 0x51, 0x62, 0x73, 0x84, 0x95, 0xA6, 0xB7],
            [0x41, 0x51, 0x62, 0x73, 0x84, 0x95, 0xA6, 0xB7],
        ];
        let hdr_keys: Option<[([u8; 16], [u8; 16]); 2]> = encrypt_headers.then(|| {
            [
                rar4_derive_aes128_key_iv(password, Some(&hdr_salts[0])),
                rar4_derive_aes128_key_iv(password, Some(&hdr_salts[1])),
            ]
        });
        let end_keys: Option<[([u8; 16], [u8; 16]); 2]> = encrypt_headers.then(|| {
            [
                rar4_derive_aes128_key_iv(password, Some(&end_salts[0])),
                rar4_derive_aes128_key_iv(password, Some(&end_salts[1])),
            ]
        });
        let mut offset = 0usize;
        let mut out_paths = Vec::with_capacity(num_vols);
        for (vidx, (&vname, &sz)) in volume_names.iter().zip(split_sizes.iter()).enumerate() {
            let slice = &encrypted_payload[offset..offset + sz];
            offset += sz;
            let split_before = vidx > 0;
            let split_after = vidx + 1 < num_vols;

            let mut buf = Vec::new();
            buf.extend_from_slice(RAR4_SIGNATURE);

            let mut mflags: u16 = 0x0001; // MHD_VOLUME
            if vidx == 0 {
                mflags |= 0x0100; // MHD_FIRSTVOLUME
            }
            if encrypt_headers {
                mflags |= 0x0080; // MHD_PASSWORD
            }
            let mut main_hdr = vec![0u8, 0, 0x73];
            main_hdr.extend_from_slice(&mflags.to_le_bytes());
            main_hdr.extend_from_slice(&13u16.to_le_bytes());
            main_hdr.extend_from_slice(&[0u8; 6]);
            let mcrc = (crc32fast::hash(&main_hdr[2..]) & 0xFFFF) as u16;
            main_hdr[0..2].copy_from_slice(&mcrc.to_le_bytes());
            buf.extend_from_slice(&main_hdr);

            let nb = filename.as_bytes();
            let head_size = (32 + nb.len() + 8) as u16;
            let mut flags: u16 = 0x8000 | 0x0004 | 0x0400; // LONG_BLOCK | PASSWORD | SALT
            if split_before {
                flags |= 0x0001;
            }
            if split_after {
                flags |= 0x0002;
            }
            let chunk_crc = if split_after {
                crc32fast::hash(slice)
            } else {
                file_crc
            };
            let mut fhdr = Vec::with_capacity(head_size as usize);
            fhdr.extend_from_slice(&[0u8, 0, 0x74]);
            fhdr.extend_from_slice(&flags.to_le_bytes());
            fhdr.extend_from_slice(&head_size.to_le_bytes());
            fhdr.extend_from_slice(&(slice.len() as u32).to_le_bytes());
            fhdr.extend_from_slice(&(plain.len() as u32).to_le_bytes());
            fhdr.push(3);
            fhdr.extend_from_slice(&chunk_crc.to_le_bytes());
            fhdr.extend_from_slice(&0u32.to_le_bytes());
            fhdr.push(29);
            fhdr.push(0x30); // Stored
            fhdr.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            fhdr.extend_from_slice(&0o100644u32.to_le_bytes());
            fhdr.extend_from_slice(nb);
            fhdr.extend_from_slice(&file_salt);
            let fcrc = (crc32fast::hash(&fhdr[2..]) & 0xFFFF) as u16;
            fhdr[0..2].copy_from_slice(&fcrc.to_le_bytes());

            if let Some(ref hkeys) = hdr_keys {
                let (ref hkey, ref hiv) = hkeys[vidx & 1];
                buf.extend_from_slice(&hdr_salts[vidx & 1]);
                buf.extend_from_slice(&aes_cbc_encrypt(hkey, hiv, &fhdr));
            } else {
                buf.extend_from_slice(&fhdr);
            }
            buf.extend_from_slice(slice);

            // Legacy pre-RAR3.6 minimal HEAD_ENDARC (no EARC_VOLNUMBER)
            let eflags: u16 = if split_after { 0x0001 } else { 0x0000 };
            let mut ehdr = vec![0u8, 0, 0x7B];
            ehdr.extend_from_slice(&eflags.to_le_bytes());
            ehdr.extend_from_slice(&7u16.to_le_bytes());
            let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
            ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
            if let Some(ref ekeys) = end_keys {
                let (ref ekey, ref eiv) = ekeys[vidx & 1];
                buf.extend_from_slice(&end_salts[vidx & 1]);
                buf.extend_from_slice(&aes_cbc_encrypt(ekey, eiv, &ehdr));
            } else {
                buf.extend_from_slice(&ehdr);
            }

            let p = output_dir.join(vname);
            std::fs::write(&p, &buf).unwrap();
            out_paths.push(p);
        }
        out_paths
    }

    let dir = tempdir().unwrap();
    let obf_names = ["mmm_v1", "zzz_v2", "bbb_v3", "kkk_v4", "aaa_v5"];

    struct PaddingOnlyCase<'a> {
        label: &'a str,
        unpacked_len: usize,
        extra_pad: bool,
        split_sizes: [usize; 5],
        pw: &'a str,
        encrypt_headers: bool,
    }

    // Case 1: unpacked_size % 16 != 0 (200_005 -> total_packed = 200_016, last_vol = 8 -> last_offset = 200_008 > 200_005)
    // Case 2: unpacked_size % 16 == 0 with full 16-byte padding block split across vol4 + vol5
    //         (200_000 -> total_packed = 200_016, last_vol = 6 -> last_offset = 200_010 > 200_000)
    let cases = [
        PaddingOnlyCase {
            label: "unaligned_p",
            unpacked_len: 200_005,
            extra_pad: false,
            split_sizes: [50_003, 50_001, 50_005, 49_999, 8],
            pw: "PadOnlyP#Unaligned",
            encrypt_headers: false,
        },
        PaddingOnlyCase {
            label: "unaligned_hp",
            unpacked_len: 200_005,
            extra_pad: false,
            split_sizes: [50_003, 50_001, 50_005, 49_999, 8],
            pw: "PadOnlyHP#Unaligned",
            encrypt_headers: true,
        },
        PaddingOnlyCase {
            label: "aligned16_fullpad_p",
            unpacked_len: 200_000,
            extra_pad: true,
            split_sizes: [50_003, 50_001, 50_005, 50_001, 6],
            pw: "PadOnlyP#Aligned16",
            encrypt_headers: false,
        },
        PaddingOnlyCase {
            label: "aligned16_fullpad_hp",
            unpacked_len: 200_000,
            extra_pad: true,
            split_sizes: [50_003, 50_001, 50_005, 50_001, 6],
            pw: "PadOnlyHP#Aligned16",
            encrypt_headers: true,
        },
    ];

    for PaddingOnlyCase {
        label,
        unpacked_len,
        extra_pad,
        split_sizes,
        pw,
        encrypt_headers,
    } in cases
    {
        let payload: Vec<u8> = (0..unpacked_len)
            .map(|i| ((i.wrapping_mul(53) ^ (i >> 5) ^ 0x5C) & 0xFF) as u8)
            .collect();
        let last_offset: usize = split_sizes[..4].iter().sum();
        assert!(
            last_offset > unpacked_len,
            "case={label}: last_offset ({last_offset}) must exceed unpacked_size ({unpacked_len})"
        );

        let work = dir.path().join(format!("work_{label}"));
        let expected_order = build_custom_split_legacy_rar4_encrypted(
            "pad_only_last.bin",
            &payload,
            extra_pad,
            &split_sizes,
            &work,
            &obf_names,
            pw,
            encrypt_headers,
        );
        let hdr_pw = encrypt_headers.then_some(pw);
        for (i, p) in expected_order.iter().enumerate() {
            let hdr = parse_rar_volume_headers_from_file(p, hdr_pw).unwrap();
            assert_eq!(
                hdr.volume_number, None,
                "case={label}: legacy volume {i} must lack EARC_VOLNUMBER"
            );
            assert_eq!(
                hdr.chunks[0].pack_size, split_sizes[i] as u64,
                "case={label}: volume {i} pack_size mismatch"
            );
        }

        let shuffled = vec![
            expected_order[4].clone(),
            expected_order[2].clone(),
            expected_order[3].clone(),
            expected_order[1].clone(),
            expected_order[0].clone(),
        ];
        let pws = vec![
            PasswordCandidate {
                source: "password_file:1".into(),
                value: "wrong_pw_first".into(),
            },
            PasswordCandidate {
                source: "nzb_meta".into(),
                value: pw.to_string(),
            },
        ];

        let eps = select_rar_entrypoints_with_passwords(&shuffled, &pws, None).unwrap();
        assert_eq!(
            eps,
            vec![expected_order[0].clone()],
            "case={label}: entrypoint must be mmm_v1 only"
        );

        let discovered =
            discover_rar_volumes_with_passwords(&expected_order[0], &shuffled, &pws, None).unwrap();
        assert_eq!(
            discovered, expected_order,
            "case={label}: CRC fallback must recover exact [mmm_v1, zzz_v2, bbb_v3, kkk_v4, aaa_v5]"
        );

        let discovered_from_mid =
            discover_rar_volumes_with_passwords(&expected_order[2], &shuffled, &pws, None).unwrap();
        assert_eq!(
            discovered_from_mid, expected_order,
            "case={label}: CRC fallback from middle volume must recover exact order"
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
                assert_eq!(
                    std::fs::read(out_dir.join("pad_only_last.bin")).unwrap(),
                    payload,
                    "case={label}: extracted payload mismatch"
                );
            }
            other => panic!("case={label}: expected Success, got {other:?}"),
        }
    }

    // Safety guard: when `last_vol.pack_size == 0` pushes a full padded AES block (`200_016`)
    // into the middle chunks (`(last_offset / 16) * 16 > unpacked_size`), CRC reordering must
    // cleanly bail out (`Ok(None)`) instead of over-hashing padding bytes in `tail_hasher`.
    let guard_payload: Vec<u8> = (0..200_005usize)
        .map(|i| ((i.wrapping_mul(17) ^ 0x3A) & 0xFF) as u8)
        .collect();
    let guard_pw = "GuardZeroLast#Pass";
    let guard_work = dir.path().join("work_zero_last_guard");
    let guard_vols = build_custom_split_legacy_rar4_encrypted(
        "zero_last_guard.bin",
        &guard_payload,
        false,
        &[50_003, 50_001, 50_005, 50_007, 0],
        &guard_work,
        &obf_names,
        guard_pw,
        false,
    );
    let guard_shuffled = vec![
        guard_vols[4].clone(),
        guard_vols[2].clone(),
        guard_vols[3].clone(),
        guard_vols[1].clone(),
        guard_vols[0].clone(),
    ];
    let guard_pws = vec![PasswordCandidate {
        source: "nzb_meta".into(),
        value: guard_pw.to_string(),
    }];
    let guard_discovered =
        discover_rar_volumes_with_passwords(&guard_vols[0], &guard_shuffled, &guard_pws, None)
            .unwrap();
    // Falls back to lexical middle ordering (`bbb_v3`, `kkk_v4`, `zzz_v2`) without panic.
    assert_eq!(
        guard_discovered,
        vec![
            guard_vols[0].clone(),
            guard_vols[2].clone(),
            guard_vols[3].clone(),
            guard_vols[1].clone(),
            guard_vols[4].clone(),
        ]
    );
}
