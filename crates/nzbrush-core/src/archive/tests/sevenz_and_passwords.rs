use super::*;

#[test]
fn test_multivolume_reader_seek_cross_boundary_zero_read_and_premature_eof() {
    use super::super::sevenz::MultiVolumeReader;
    use std::io::{Read, Seek, SeekFrom};

    let dir = tempdir().unwrap();
    let v1 = dir.path().join("set.7z.001");
    let v2 = dir.path().join("set.7z.002");
    let v3 = dir.path().join("set.7z.003");
    let v4 = dir.path().join("set.7z.004");
    std::fs::write(&v1, b"AAAA").unwrap();
    std::fs::write(&v2, b"").unwrap(); // 0-byte volume
    std::fs::write(&v3, b"BBBBBB").unwrap();
    std::fs::write(&v4, b"CCCC").unwrap();

    let vols = vec![v1.clone(), v2.clone(), v3.clone(), v4.clone()];
    let mut r = MultiVolumeReader::open(&vols).unwrap();
    assert_eq!(r.total_len(), 14);

    // Zero-byte read leaves position unchanged
    let mut empty = [];
    assert_eq!(r.read(&mut empty).unwrap(), 0);
    assert_eq!(r.stream_position().unwrap(), 0);

    // Full cross-volume read skipping 0-byte volume seamlessly
    let mut all = Vec::new();
    r.read_to_end(&mut all).unwrap();
    assert_eq!(all, b"AAAABBBBBBCCCC");
    assert_eq!(r.read(&mut [0u8; 4]).unwrap(), 0);

    // SeekFrom::End, SeekFrom::Current, and SeekFrom::Start across volume boundaries
    assert_eq!(r.seek(SeekFrom::End(-6)).unwrap(), 8);
    let mut tail = [0u8; 6];
    r.read_exact(&mut tail).unwrap();
    assert_eq!(&tail, b"BBCCCC");

    assert_eq!(r.seek(SeekFrom::Current(-12)).unwrap(), 2);
    let mut mid = [0u8; 5];
    r.read_exact(&mut mid).unwrap();
    assert_eq!(&mid, b"AABBB");

    assert!(r.seek(SeekFrom::End(-15)).is_err());
    assert!(r.seek(SeekFrom::Current(-100)).is_err());

    // Premature EOF: shrink v4 after open -> read must error with UnexpectedEof (not silent EOF)
    let mut r2 = MultiVolumeReader::open(&vols).unwrap();
    std::fs::write(&v4, b"CC").unwrap();
    r2.seek(SeekFrom::Start(10)).unwrap();
    let mut buf = [0u8; 4];
    let err = r2.read_exact(&mut buf).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
}

#[test]
fn test_7z_volume_discovery_entrypoints_and_continuation_magic() {
    let dir = tempdir().unwrap();
    let sub_a = dir.path().join("A");
    let sub_b = dir.path().join("B");
    std::fs::create_dir_all(&sub_a).unwrap();
    std::fs::create_dir_all(&sub_b).unwrap();

    // Create 11 volumes out of order (verifies numeric sort .002 before .010, .011)
    let mut files = Vec::new();
    for i in [11u32, 2, 10, 1, 3, 4, 5, 6, 7, 8, 9] {
        let p = sub_a.join(format!("Release.7z.{i:03}"));
        let body: &[u8] = if i == 1 {
            b"\x37\x7A\xBC\xAF\x27\x1C\x00\x04rest"
        } else if i == 2 {
            // Leading bytes happen to match ZIP magic; continuation volume must stay SevenZ!
            b"PK\x03\x04random_payload"
        } else {
            b"payload"
        };
        std::fs::write(&p, body).unwrap();
        files.push(p);
    }
    let single = sub_a.join("Release.7z");
    std::fs::write(&single, b"\x37\x7A\xBC\xAF\x27\x1C\x00\x04single").unwrap();
    files.push(single.clone());

    let sibling = sub_b.join("Release.7z.001");
    std::fs::write(&sibling, b"\x37\x7A\xBC\xAF\x27\x1C\x00\x04sib").unwrap();
    files.push(sibling.clone());

    assert_eq!(
        detect_archive_format(&sub_a.join("Release.7z.002")),
        Some(ArchiveFormat::SevenZ),
        "continuation .7z.002 with accidental PK magic must not be misclassified as Zip"
    );

    let eps = select_7z_entrypoints(&files);
    assert_eq!(
        eps,
        vec![
            sub_a.join("Release.7z.001"),
            single.clone(),
            sibling.clone()
        ]
    );

    let discovered = discover_7z_volumes(&sub_a.join("Release.7z.001"), &files).unwrap();
    assert_eq!(discovered.len(), 11);
    assert_eq!(discovered[0], sub_a.join("Release.7z.001"));
    assert_eq!(discovered[9], sub_a.join("Release.7z.010"));
    assert_eq!(discovered[10], sub_a.join("Release.7z.011"));

    // Duplicate volume number (`.01` and `.001`) must error explicitly
    let dup = sub_a.join("Release.7z.01");
    std::fs::write(&dup, b"dup").unwrap();
    let mut with_dup = files.clone();
    with_dup.push(dup);
    assert!(matches!(
        discover_7z_volumes(&sub_a.join("Release.7z.001"), &with_dup),
        Err(SevenZVolumeSetError::DuplicateVolume {
            volume_number: 1,
            ..
        })
    ));
}

#[test]
fn test_encrypted_multivolume_7z_success_wrong_password_and_structural_errors() {
    let dir = tempdir().unwrap();
    let gen_bytes = |seed: u64, len: usize| -> Vec<u8> {
        let mut s = seed;
        (0..len)
            .map(|_| {
                s = s
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (s >> 33) as u8
            })
            .collect()
    };
    let payload_a = gen_bytes(0xA11CE, 16_384);
    let payload_b = gen_bytes(0xBEEF, 8_192);

    // Split into small volumes (~4 KiB) so the encrypted archive spans many volumes and the
    // end header sits strictly in the final volume (mirroring the 41-volume 2.66 GiB failure).
    let vol_dir = dir.path().join("vols");
    let vols = create_7z_volumes(
        &[("dir/alpha.txt", &payload_a), ("beta.bin", &payload_b)],
        &vol_dir,
        "pack",
        4096,
        Some("Secret7zPass!"),
        true,
    )
    .unwrap();
    assert!(
        vols.len() >= 4,
        "expected >= 4 split volumes, got {}",
        vols.len()
    );

    let good_pws = vec![
        PasswordCandidate {
            source: "wrong_cand".into(),
            value: "nope".into(),
        },
        PasswordCandidate {
            source: "nzb_meta".into(),
            value: "Secret7zPass!".into(),
        },
    ];
    let bad_pws = vec![PasswordCandidate {
        source: "nzb_meta".into(),
        value: "WrongPass!".into(),
    }];

    // 1. Correct password -> extracts all files and reports ALL source volumes
    let out_ok = dir.path().join("out_ok");
    match extract_archive_set(&vols[0], &vols, &out_ok, false, &good_pws).unwrap() {
        ExtractOutcome::Success(rep) => {
            assert_eq!(rep.format, ArchiveFormat::SevenZ);
            assert!(rep.encrypted);
            assert_eq!(rep.used_password_source.as_deref(), Some("nzb_meta"));
            assert_eq!(rep.source_volumes, vols);
            assert_eq!(
                std::fs::read(out_ok.join("dir/alpha.txt")).unwrap(),
                payload_a
            );
            assert_eq!(std::fs::read(out_ok.join("beta.bin")).unwrap(), payload_b);
        }
        other => panic!("expected Success for multi-volume encrypted 7z, got {other:?}"),
    }

    // 2. Wrong password -> WrongPassword (never leaves partial output)
    let out_wrong = dir.path().join("out_wrong");
    match extract_archive_set(&vols[0], &vols, &out_wrong, false, &bad_pws).unwrap() {
        ExtractOutcome::WrongPassword { encrypted: true } => {}
        other => panic!("expected WrongPassword, got {other:?}"),
    }
    assert!(
        std::fs::read_dir(&out_wrong).unwrap().next().is_none(),
        "failed password attempt must not leave partial output files"
    );

    // 3. Missing first volume (.002..N only) WITH candidate password -> Corrupt (NOT WrongPassword!)
    let missing_first = &vols[1..];
    match extract_archive_set(
        &missing_first[0],
        missing_first,
        &dir.path().join("out_mf"),
        false,
        &good_pws,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(
                msg.contains("missing first volume"),
                "unexpected msg: {msg}"
            );
        }
        other => panic!("missing first volume must return Corrupt, got {other:?}"),
    }

    // 4. Missing middle volume WITH candidate password -> Corrupt (NOT WrongPassword!)
    let mut missing_mid = vols.clone();
    missing_mid.remove(1);
    match extract_archive_set(
        &missing_mid[0],
        &missing_mid,
        &dir.path().join("out_mm"),
        false,
        &good_pws,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(msg.contains("missing volume"), "unexpected msg: {msg}");
            assert!(msg.contains('2'), "expected missing volume 2 in msg: {msg}");
        }
        other => panic!("missing middle volume must return Corrupt, got {other:?}"),
    }

    // 5. Missing trailing volume (truncated tail) WITH candidate password -> Corrupt (NOT WrongPassword!)
    let truncated_tail = &vols[..vols.len() - 1];
    match extract_archive_set(
        &truncated_tail[0],
        truncated_tail,
        &dir.path().join("out_trunc"),
        false,
        &good_pws,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(
                msg.contains("truncated") || msg.contains("incomplete tail"),
                "unexpected truncated tail msg: {msg}"
            );
        }
        other => panic!("truncated tail must return Corrupt, got {other:?}"),
    }

    // 6. Corrupted start header CRC WITH candidate password -> Corrupt (NOT WrongPassword!)
    let bad_hdr_dir = dir.path().join("bad_start_crc");
    std::fs::create_dir_all(&bad_hdr_dir).unwrap();
    let mut bad_hdr_vols = Vec::new();
    for v in &vols {
        let dst = bad_hdr_dir.join(v.file_name().unwrap());
        std::fs::copy(v, &dst).unwrap();
        bad_hdr_vols.push(dst);
    }
    let mut v1_bytes = std::fs::read(&bad_hdr_vols[0]).unwrap();
    v1_bytes[10] ^= 0xFF; // corrupt start_header_crc
    std::fs::write(&bad_hdr_vols[0], &v1_bytes).unwrap();
    match extract_archive_set(
        &bad_hdr_vols[0],
        &bad_hdr_vols,
        &dir.path().join("out_bad_start"),
        false,
        &good_pws,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(msg.contains("start header CRC"), "unexpected msg: {msg}");
        }
        other => panic!("corrupt start header CRC must return Corrupt, got {other:?}"),
    }

    // 7. Corrupted next header CRC (last byte of last volume flipped) WITH candidate password -> Corrupt!
    let bad_next_dir = dir.path().join("bad_next_crc");
    std::fs::create_dir_all(&bad_next_dir).unwrap();
    let mut bad_next_vols = Vec::new();
    for v in &vols {
        let dst = bad_next_dir.join(v.file_name().unwrap());
        std::fs::copy(v, &dst).unwrap();
        bad_next_vols.push(dst);
    }
    let last_path = bad_next_vols.last().unwrap();
    let mut last_bytes = std::fs::read(last_path).unwrap();
    *last_bytes.last_mut().unwrap() ^= 0xFF;
    std::fs::write(last_path, &last_bytes).unwrap();
    match extract_archive_set(
        &bad_next_vols[0],
        &bad_next_vols,
        &dir.path().join("out_bad_next"),
        false,
        &good_pws,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(msg.contains("next header CRC"), "unexpected msg: {msg}");
        }
        other => panic!("corrupt next header CRC must return Corrupt, got {other:?}"),
    }

    // 8. Single-volume encrypted .7z continues to work
    let single_vols = create_7z_volumes(
        &[("solo.txt", &payload_b)],
        &dir.path().join("single"),
        "solo",
        0,
        Some("Secret7zPass!"),
        true,
    )
    .unwrap();
    assert_eq!(single_vols.len(), 1);
    let out_single = dir.path().join("out_single");
    match extract_archive_set(&single_vols[0], &single_vols, &out_single, false, &good_pws).unwrap()
    {
        ExtractOutcome::Success(rep) => {
            assert_eq!(rep.source_volumes, single_vols);
            assert_eq!(
                std::fs::read(out_single.join("solo.txt")).unwrap(),
                payload_b
            );
        }
        other => panic!("single-volume encrypted 7z failed: {other:?}"),
    }

    // 9. Zeroed start header (CRC=0 + 20 zero bytes) preserves `sevenz-rust` end-header recovery
    //    path (`try_to_locale_end_header`): build a minimal valid unencoded-header 7z with 9 empty
    //    files (so the raw header has no interior 0x01/0x17 bytes that confuse sevenz-rust 0.6.1's
    //    backward scanner), zero bytes 8..32, and verify extraction still succeeds end-to-end.
    let zero_hdr_dir = dir.path().join("zero_hdr");
    std::fs::create_dir_all(&zero_hdr_dir).unwrap();
    let zero_hdr_path = zero_hdr_dir.join("zero.7z");
    let mut raw_header = vec![
        0x01, // K_HEADER
        0x05, // K_FILES_INFO
        0x09, // num_files = 9
        0x0e, // K_EMPTY_STREAM
        0x02, // property size = 2 bytes (9 bits)
        0xff, 0x80, // all 9 files have empty stream
        0x0f, // K_EMPTY_FILE
        0x02, // property size = 2 bytes
        0xff, 0x80, // all 9 are empty files (not dirs)
        0x11, // K_NAME
        0x25, // size = 1 (external) + 9 * 4 bytes (UTF-16LE "a\0".."i\0") = 37 (0x25)
        0x00, // external = 0
    ];
    for ch in b'a'..=b'i' {
        raw_header.extend_from_slice(&[ch, 0x00, 0x00, 0x00]);
    }
    raw_header.extend_from_slice(&[0x00, 0x00]); // K_END (FilesInfo), K_END (Header)
    assert!(
        !raw_header[1..].contains(&0x01) && !raw_header[1..].contains(&0x17),
        "test fixture header must not contain interior K_HEADER/K_ENCODED_HEADER bytes"
    );
    let mut zero_raw = Vec::with_capacity(32 + raw_header.len());
    zero_raw.extend_from_slice(&[b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04]);
    zero_raw.extend_from_slice(&[0u8; 24]); // start_header_crc=0 + 20 zero bytes
    zero_raw.extend_from_slice(&raw_header);
    std::fs::write(&zero_hdr_path, &zero_raw).unwrap();
    let zero_hdr_vols = vec![zero_hdr_path];
    let out_zero = dir.path().join("out_zero");
    match extract_archive_set(&zero_hdr_vols[0], &zero_hdr_vols, &out_zero, false, &[]).unwrap() {
        ExtractOutcome::Success(rep) => {
            assert_eq!(rep.extracted_files.len(), 9);
            assert!(out_zero.join("a").is_file());
            assert!(out_zero.join("i").is_file());
            assert_eq!(rep.source_volumes, zero_hdr_vols);
        }
        other => panic!("zeroed start header recovery path regressed: {other:?}"),
    }
}

#[test]
fn test_parse_7z_volume_name_and_detect_format_unicode_safety() {
    // Non-7z filenames with multi-byte UTF-8 stems + numeric suffix must return None
    // without panicking on UTF-8 char boundaries.
    for name in ["Фильм.001", "Фильм.002", "été.001", "🎬.001"] {
        assert_eq!(
            parse_7z_volume_name(name),
            None,
            "non-7z Unicode filename '{name}' must return None"
        );
    }

    // Valid Unicode split 7z volume parses cleanly.
    let parsed = parse_7z_volume_name("Фильм.7z.001").expect("valid Unicode 7z volume");
    assert_eq!(parsed.stem, "Фильм");
    assert_eq!(parsed.volume_number, 1);
    assert_eq!(parsed.suffix_width, 3);

    // Real temp files with multi-byte UTF-8 + numeric suffix must not panic in detect_archive_format.
    let dir = tempdir().unwrap();
    for name in ["Фильм.001", "Фильм.002", "été.001", "🎬.001"] {
        let p = dir.path().join(name);
        std::fs::write(&p, b"plain non-archive content").unwrap();
        assert_eq!(
            detect_archive_format(&p),
            None,
            "detect_archive_format must return None for non-archive '{name}'"
        );
    }

    let valid_v1 = dir.path().join("Фильм.7z.001");
    let valid_v2 = dir.path().join("Фильм.7z.002");
    std::fs::write(&valid_v1, b"\x37\x7A\xBC\xAF\x27\x1C\x00\x04body").unwrap();
    std::fs::write(&valid_v2, b"continuation slice").unwrap();
    assert_eq!(
        detect_archive_format(&valid_v1),
        Some(ArchiveFormat::SevenZ)
    );
    assert_eq!(
        detect_archive_format(&valid_v2),
        Some(ArchiveFormat::SevenZ)
    );
}

#[test]
fn test_7z_discover_and_extract_huge_gap_and_many_gaps_bounded() {
    let dir = tempdir().unwrap();

    // 1. Huge volume-number gap: sparse.7z.001 + sparse.7z.999999999 must run in O(K) time,
    //    report Corrupt (not WrongPassword), include range 2..=999999998, and stay < 512 bytes.
    let sparse_dir = dir.path().join("sparse");
    std::fs::create_dir_all(&sparse_dir).unwrap();
    let v1 = sparse_dir.join("sparse.7z.001");
    let v_huge = sparse_dir.join("sparse.7z.999999999");
    std::fs::write(&v1, b"\x37\x7A\xBC\xAF\x27\x1C\x00\x04sparse").unwrap();
    std::fs::write(&v_huge, b"tail").unwrap();
    let sparse_vols = vec![v1.clone(), v_huge];

    let start = std::time::Instant::now();
    let err = discover_7z_volumes(&v1, &sparse_vols)
        .expect_err("huge gap must return MissingVolumes error");
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "discover_7z_volumes took too long: {:?}",
        start.elapsed()
    );
    match &err {
        SevenZVolumeSetError::MissingVolumes {
            archive_name,
            missing_ranges,
            max_volume,
        } => {
            assert_eq!(archive_name, "sparse.7z");
            assert_eq!(missing_ranges, &vec![(2, 999_999_998)]);
            assert_eq!(*max_volume, 999_999_999);
        }
        other => panic!("expected MissingVolumes, got {other:?}"),
    }
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("missing volume"),
        "unexpected msg: {err_msg}"
    );
    assert!(
        err_msg.contains("2..=999999998"),
        "unexpected msg: {err_msg}"
    );
    assert!(
        err_msg.contains("999999997"),
        "expected total missing count: {err_msg}"
    );
    assert!(
        err_msg.len() < 512,
        "error message exceeded 512 bytes ({}): {err_msg}",
        err_msg.len()
    );

    let pws = vec![PasswordCandidate {
        source: "manual".into(),
        value: "candidate".into(),
    }];
    let extract_start = std::time::Instant::now();
    match extract_archive_set(
        &v1,
        &sparse_vols,
        &dir.path().join("out_sparse"),
        false,
        &pws,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(
                extract_start.elapsed() < std::time::Duration::from_secs(2),
                "extract_archive_set took too long: {:?}",
                extract_start.elapsed()
            );
            assert!(msg.contains("missing volume"), "unexpected msg: {msg}");
            assert!(msg.contains("2..=999999998"), "unexpected msg: {msg}");
            assert!(
                msg.len() < 512,
                "extract error message exceeded 512 bytes ({}): {msg}",
                msg.len()
            );
        }
        other => panic!("huge gap must return Corrupt (not WrongPassword), got {other:?}"),
    }

    // 2. More than 8 small gaps: Display must cap shown ranges and emit "... (+N more gap(s))".
    let gaps_dir = dir.path().join("many_gaps");
    std::fs::create_dir_all(&gaps_dir).unwrap();
    // Present: 1, 3, 6, 8, 10, 12, 14, 16, 18, 20, 22 -> 10 gaps (11 total missing volumes):
    // 2, 4..=5, 7, 9, 11, 13, 15, 17, 19, 21.
    let present = [1u32, 3, 6, 8, 10, 12, 14, 16, 18, 20, 22];
    let mut gap_vols = Vec::with_capacity(present.len());
    for vol in present {
        let p = gaps_dir.join(format!("gaps.7z.{vol:03}"));
        std::fs::write(&p, b"slice").unwrap();
        gap_vols.push(p);
    }
    let many_err = discover_7z_volumes(&gap_vols[0], &gap_vols)
        .expect_err("many gaps must return MissingVolumes");
    match &many_err {
        SevenZVolumeSetError::MissingVolumes {
            missing_ranges,
            max_volume,
            ..
        } => {
            assert_eq!(missing_ranges.len(), 10);
            assert_eq!(*max_volume, 22);
        }
        other => panic!("expected MissingVolumes, got {other:?}"),
    }
    let many_msg = many_err.to_string();
    assert!(
        many_msg.contains("missing volume"),
        "unexpected msg: {many_msg}"
    );
    assert!(
        many_msg.contains("2, 4..=5, 7, 9, 11, 13, 15, 17"),
        "expected first 8 gaps in msg: {many_msg}"
    );
    assert!(
        many_msg.contains("more gap"),
        "expected bounded overflow indicator in msg: {many_msg}"
    );
    assert!(
        many_msg.contains("+2 more gap"),
        "expected '+2 more gap' in msg: {many_msg}"
    );
    assert!(
        many_msg.contains("11 total missing"),
        "expected total missing count in msg: {many_msg}"
    );
    assert!(
        !many_msg.contains("19") && !many_msg.contains("21"),
        "gaps past the 8-range cap must be omitted: {many_msg}"
    );
    assert!(
        many_msg.len() < 512,
        "many-gap error message exceeded 512 bytes ({}): {many_msg}",
        many_msg.len()
    );
}

#[test]
fn test_7z_wrong_password_lzma2_early_eos_never_returns_false_success() {
    let dir = tempdir().unwrap();
    let correct_pw = "correct-7z-pass";
    let mut seed: u64 = 0x5EED_7200_1234_5678;
    let payload: Vec<u8> = (0..2048)
        .map(|_| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u8
        })
        .collect();

    // Build a deterministic encrypted 7z archive (unencrypted header, AES256SHA256 + LZMA2 stream)
    // with `num_cycles_power = 0` (1 SHA-256 round) so finding a wrong password whose decrypted
    // first LZMA2 control byte is 0x00 (immediate EOS) is 100% deterministic and takes <1ms.
    let aes_opts = sevenz_rust::AesEncoderOptions {
        password: sevenz_rust::Password::from(correct_pw),
        iv: [0x11; 16],
        salt: [0x22; 16],
        num_cycles_power: 0,
    };
    let aes_props = aes_opts.properties();
    let mut cursor = std::io::Cursor::new(Vec::<u8>::new());
    {
        let mut writer = sevenz_rust::SevenZWriter::new(&mut cursor).unwrap();
        let lzma2_opts = sevenz_rust::lzma::LZMA2Options::with_preset(0);
        writer.set_content_methods(vec![aes_opts.into(), lzma2_opts.into()]);
        writer.set_encrypt_header(false);
        let mut entry = sevenz_rust::SevenZArchiveEntry::default();
        entry.name = "movie.mkv".to_string();
        entry.is_directory = false;
        entry.has_stream = true;
        entry.size = payload.len() as u64;
        writer
            .push_archive_entry(entry, Some(payload.as_slice()))
            .unwrap();
        writer.finish().unwrap();
    }
    let raw = cursor.into_inner();
    assert!(raw.len() >= 48);
    let first_cipher_block = &raw[32..48];

    // Deterministically locate a wrong password that decrypts byte 0 of the LZMA2 stream to 0x00.
    let poison_pw = (0u32..4096)
        .map(|i| format!("poison_wrong_{i}"))
        .find(|cand| {
            let pw = sevenz_rust::Password::from(cand.as_str());
            let mut slice = first_cipher_block;
            let mut dec =
                sevenz_rust::Aes256Sha256Decoder::new(&mut slice, &aes_props, pw.as_ref()).unwrap();
            let mut first = [0u8; 1];
            dec.read_exact(&mut first).is_ok() && first[0] == 0x00
        })
        .expect("must find deterministic wrong password decrypting LZMA2 byte 0 to 0x00");

    // 1. Self-verify fixture: raw `sevenz-rust` silently returns Ok(()) with 0 bytes extracted.
    let mut raw_bytes = 0u64;
    let raw_probe_dir = dir.path().join("raw_probe");
    let raw_res = sevenz_rust::decompress_with_extract_fn_and_password(
        std::io::Cursor::new(&raw),
        &raw_probe_dir,
        sevenz_rust::Password::from(poison_pw.as_str()),
        |_entry, reader, _| {
            let mut buf = Vec::new();
            reader.read_to_end(&mut buf)?;
            raw_bytes += buf.len() as u64;
            Ok(true)
        },
    );
    assert!(
        raw_res.is_ok() && raw_bytes == 0,
        "poison fixture must trigger upstream sevenz-rust 0x00 early-EOS bug: res={raw_res:?}, bytes={raw_bytes}"
    );

    let archive_path = dir.path().join("poison.7z");
    std::fs::write(&archive_path, &raw).unwrap();
    let vols = vec![archive_path.clone()];

    // 2. With ONLY the poison wrong password -> MUST return WrongPassword and leave 0 files.
    let out_wrong = dir.path().join("out_wrong");
    let wrong_only = vec![PasswordCandidate {
        source: "manual".into(),
        value: poison_pw.clone(),
    }];
    match extract_archive_set_with_options(
        &archive_path,
        &vols,
        &out_wrong,
        ExtractOptions {
            flat: false,
            keep_broken: true,
        },
        &wrong_only,
        None,
    )
    .unwrap()
    {
        ExtractOutcome::WrongPassword { encrypted: true } => {}
        other => panic!(
            "poison wrong password must return WrongPassword (not false Success!), got {other:?}"
        ),
    }
    assert!(
        std::fs::read_dir(&out_wrong).unwrap().next().is_none(),
        "poison wrong password must not leave any 0-byte or partial output files"
    );

    // 3. With [poison_pw, correct_pw] -> MUST reject poison_pw, advance to correct_pw, and succeed.
    let out_ok = dir.path().join("out_ok");
    let cands = vec![
        PasswordCandidate {
            source: "password_file:1".into(),
            value: poison_pw,
        },
        PasswordCandidate {
            source: "nzb_meta".into(),
            value: correct_pw.into(),
        },
    ];
    match extract_archive_set_with_options(
        &archive_path,
        &vols,
        &out_ok,
        ExtractOptions {
            flat: false,
            keep_broken: false,
        },
        &cands,
        None,
    )
    .unwrap()
    {
        ExtractOutcome::Success(rep) => {
            assert!(rep.encrypted);
            assert_eq!(rep.used_password_source.as_deref(), Some("nzb_meta"));
            assert_eq!(std::fs::read(out_ok.join("movie.mkv")).unwrap(), payload);
        }
        other => panic!("expected Success after rejecting poison password, got {other:?}"),
    }
}

#[test]
fn test_7z_unencrypted_truncated_lzma2_and_corrupt_crc_rejection() {
    let dir = tempdir().unwrap();
    let mut seed: u64 = 0xCAFE_B00B_9988_7766;
    let payload: Vec<u8> = (0..2048)
        .map(|_| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u8
        })
        .collect();

    let mut cursor = std::io::Cursor::new(Vec::<u8>::new());
    {
        let mut writer = sevenz_rust::SevenZWriter::new(&mut cursor).unwrap();
        let lzma2_opts = sevenz_rust::lzma::LZMA2Options::with_preset(0);
        writer.set_content_methods(vec![lzma2_opts.into()]);
        writer.set_encrypt_header(false);
        let mut entry = sevenz_rust::SevenZArchiveEntry::default();
        entry.name = "trunc.bin".to_string();
        entry.is_directory = false;
        entry.has_stream = true;
        entry.size = payload.len() as u64;
        writer
            .push_archive_entry(entry, Some(payload.as_slice()))
            .unwrap();
        writer.finish().unwrap();
    }
    let plain_raw = cursor.into_inner();
    let next_hdr_off = u64::from_le_bytes(plain_raw[12..20].try_into().unwrap()) as usize;
    let hdr_start = 32 + next_hdr_off;
    assert!(hdr_start >= 32 + 68, "packed stream too short: {hdr_start}");
    assert_eq!(
        plain_raw[32], 0x01,
        "incompressible 2048B payload should emit uncompressed LZMA2 chunk"
    );

    // (a) Truncated LZMA2 stream: valid 64-byte uncompressed chunk followed immediately by 0x00 EOS
    //     while the 7z header still declares 2048 bytes.
    let mut trunc_raw = plain_raw.clone();
    trunc_raw[32] = 0x01; // LZMA2 uncompressed chunk with dict reset
    trunc_raw[33] = 0x00;
    trunc_raw[34] = 0x3F; // 63 + 1 = 64 bytes
    trunc_raw[35..99].copy_from_slice(&payload[..64]);
    trunc_raw[99] = 0x00; // premature LZMA2 EOS

    // Self-verify upstream `sevenz-rust` silently succeeds with 64/2048 bytes.
    let mut raw_trunc_bytes = 0u64;
    let raw_trunc_res = sevenz_rust::decompress_with_extract_fn(
        std::io::Cursor::new(&trunc_raw),
        dir.path().join("raw_trunc_probe"),
        |_entry, reader, _| {
            let mut buf = Vec::new();
            reader.read_to_end(&mut buf)?;
            raw_trunc_bytes += buf.len() as u64;
            Ok(true)
        },
    );
    assert!(
        raw_trunc_res.is_ok() && raw_trunc_bytes == 64,
        "expected upstream sevenz-rust premature EOS of 64 bytes, got res={raw_trunc_res:?}, bytes={raw_trunc_bytes}"
    );

    let trunc_path = dir.path().join("trunc.7z");
    std::fs::write(&trunc_path, &trunc_raw).unwrap();
    let trunc_vols = vec![trunc_path.clone()];

    // With `keep_broken = false` -> Corrupt and 0 files left behind.
    let out_corrupt = dir.path().join("out_trunc_corrupt");
    match extract_archive_set_with_options(
        &trunc_path,
        &trunc_vols,
        &out_corrupt,
        ExtractOptions {
            flat: false,
            keep_broken: false,
        },
        &[],
        None,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(reason) => {
            assert!(
                reason.contains("truncated") || reason.contains("size mismatch"),
                "unexpected truncation reason: {reason}"
            );
        }
        other => panic!("expected Corrupt for truncated LZMA2 stream, got {other:?}"),
    }
    assert!(std::fs::read_dir(&out_corrupt).unwrap().next().is_none());

    // With `keep_broken = true` -> PartialCorrupt retaining the 64-byte partial file in corrupt_files.
    let out_kb = dir.path().join("out_trunc_kb");
    match extract_archive_set_with_options(
        &trunc_path,
        &trunc_vols,
        &out_kb,
        ExtractOptions {
            flat: false,
            keep_broken: true,
        },
        &[],
        None,
    )
    .unwrap()
    {
        ExtractOutcome::PartialCorrupt { report, reason } => {
            assert!(
                reason.contains("truncated") || reason.contains("size mismatch"),
                "unexpected PartialCorrupt reason: {reason}"
            );
            let partial = out_kb.join("trunc.bin");
            assert_eq!(report.extracted_files, vec![partial.clone()]);
            assert_eq!(report.corrupt_files, vec![partial.clone()]);
            assert_eq!(std::fs::read(&partial).unwrap(), &payload[..64]);
        }
        other => {
            panic!("expected PartialCorrupt for truncated LZMA2 with keep_broken, got {other:?}")
        }
    }

    // (b) Full-length stream with 1 corrupted byte -> CRC failure returns Corrupt and leaves 0 files.
    let mut bad_crc_raw = plain_raw;
    bad_crc_raw[35] ^= 0xFF;
    let bad_crc_path = dir.path().join("bad_crc.7z");
    std::fs::write(&bad_crc_path, &bad_crc_raw).unwrap();
    let bad_crc_vols = vec![bad_crc_path.clone()];
    let out_bad_crc = dir.path().join("out_bad_crc");
    match extract_archive_set_with_options(
        &bad_crc_path,
        &bad_crc_vols,
        &out_bad_crc,
        ExtractOptions {
            flat: false,
            keep_broken: false,
        },
        &[],
        None,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(_) => {}
        other => panic!("expected Corrupt for corrupted-CRC 7z entry, got {other:?}"),
    }
    assert!(std::fs::read_dir(&out_bad_crc).unwrap().next().is_none());
}

#[test]
fn test_7z_create_volumes_encrypt_header_truly_encrypts_header() {
    let dir = tempdir().unwrap();
    let pw = "RealHdrPass#9";
    let wrong_pw = "WrongHdrPass#0";
    let mut seed: u64 = 0x1234_ABCD_5678_EF01;
    let payload: Vec<u8> = (0..512)
        .map(|_| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u8
        })
        .collect();

    for (label, vol_size) in [("single", 0usize), ("multi", 128usize)] {
        let vol_dir = dir.path().join(label);
        let vols = create_7z_volumes(
            &[("movie.mkv", payload.as_slice())],
            &vol_dir,
            "hdrtest",
            vol_size,
            Some(pw),
            true,
        )
        .unwrap();
        if vol_size == 0 {
            assert_eq!(vols.len(), 1);
        } else {
            assert!(vols.len() >= 3, "expected >=3 volumes, got {}", vols.len());
        }

        let mut combined = Vec::new();
        for v in &vols {
            combined.extend_from_slice(&std::fs::read(v).unwrap());
        }

        // Plaintext UTF-16LE filename must NOT appear anywhere in the encrypted-header archive.
        let utf16_name: Vec<u8> = "movie.mkv"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert!(
            !combined
                .windows(utf16_name.len())
                .any(|w| w == utf16_name.as_slice()),
            "{label}: plaintext UTF-16LE filename leaked into encrypted-header 7z"
        );

        // `Archive::read` with empty password must fail with `PasswordRequired`.
        let empty_res = sevenz_rust::Archive::read(
            &mut std::io::Cursor::new(&combined),
            combined.len() as u64,
            &[],
        );
        assert!(
            matches!(empty_res, Err(sevenz_rust::Error::PasswordRequired)),
            "{label}: expected PasswordRequired with empty password, got {empty_res:?}"
        );

        // `Archive::read` with wrong password must fail.
        let wrong_hdr_res = sevenz_rust::Archive::read(
            &mut std::io::Cursor::new(&combined),
            combined.len() as u64,
            sevenz_rust::Password::from(wrong_pw).as_ref(),
        );
        assert!(
            wrong_hdr_res.is_err(),
            "{label}: Archive::read with wrong password must fail, got {wrong_hdr_res:?}"
        );

        // `Archive::read` with right password must succeed and list "movie.mkv".
        let ok_arch = sevenz_rust::Archive::read(
            &mut std::io::Cursor::new(&combined),
            combined.len() as u64,
            sevenz_rust::Password::from(pw).as_ref(),
        )
        .expect("Archive::read with right password must succeed");
        assert_eq!(ok_arch.files.len(), 1);
        assert_eq!(ok_arch.files[0].name(), "movie.mkv");

        // Extraction with wrong password returns WrongPassword and leaves no files.
        let out_wrong = dir.path().join(format!("out_wrong_{label}"));
        let bad_cands = vec![PasswordCandidate {
            source: "manual".into(),
            value: wrong_pw.into(),
        }];
        match extract_archive_set_with_options(
            &vols[0],
            &vols,
            &out_wrong,
            ExtractOptions {
                flat: false,
                keep_broken: false,
            },
            &bad_cands,
            None,
        )
        .unwrap()
        {
            ExtractOutcome::WrongPassword { encrypted: true } => {}
            other => panic!("{label}: expected WrongPassword, got {other:?}"),
        }
        assert!(std::fs::read_dir(&out_wrong).unwrap().next().is_none());

        // Extraction with right password returns Success and exact payload bytes.
        let out_ok = dir.path().join(format!("out_ok_{label}"));
        let good_cands = vec![
            PasswordCandidate {
                source: "password_file:1".into(),
                value: wrong_pw.into(),
            },
            PasswordCandidate {
                source: "manual".into(),
                value: pw.into(),
            },
        ];
        match extract_archive_set_with_options(
            &vols[0],
            &vols,
            &out_ok,
            ExtractOptions {
                flat: false,
                keep_broken: false,
            },
            &good_cands,
            None,
        )
        .unwrap()
        {
            ExtractOutcome::Success(rep) => {
                assert_eq!(rep.format, ArchiveFormat::SevenZ);
                assert!(rep.encrypted);
                assert_eq!(rep.used_password_source.as_deref(), Some("manual"));
                assert_eq!(rep.source_volumes, vols);
                assert_eq!(std::fs::read(out_ok.join("movie.mkv")).unwrap(), payload);
            }
            other => panic!("{label}: expected Success, got {other:?}"),
        }
    }
}

#[test]
fn test_resolve_password_candidates_preserves_whitespace_and_nzb_meta_extract() {
    let dir = tempdir().unwrap();

    // 1. Each source preserves leading/trailing whitespace first, followed by trimmed fallback.
    let pw_file = dir.path().join("passwords.txt");
    std::fs::write(&pw_file, "   \r\n secret \r\n\nplain_pw\n").unwrap();

    let manual_only = resolve_password_candidates(Some(" secret "), None, None, None, None);
    assert_eq!(
        manual_only
            .iter()
            .map(|c| (c.source.as_str(), c.value.as_str()))
            .collect::<Vec<_>>(),
        vec![("manual", " secret "), ("manual:trimmed", "secret")]
    );

    let name_only = resolve_password_candidates(None, Some(" secret "), None, None, None);
    assert_eq!(
        name_only
            .iter()
            .map(|c| (c.source.as_str(), c.value.as_str()))
            .collect::<Vec<_>>(),
        vec![("filename", " secret "), ("filename:trimmed", "secret")]
    );

    let meta_only = resolve_password_candidates(None, None, Some(" secret "), None, None);
    assert_eq!(
        meta_only
            .iter()
            .map(|c| (c.source.as_str(), c.value.as_str()))
            .collect::<Vec<_>>(),
        vec![("nzb_meta", " secret "), ("nzb_meta:trimmed", "secret")]
    );

    let idx_only = resolve_password_candidates(None, None, None, Some(" secret "), None);
    assert_eq!(
        idx_only
            .iter()
            .map(|c| (c.source.as_str(), c.value.as_str()))
            .collect::<Vec<_>>(),
        vec![
            ("indexer_header", " secret "),
            ("indexer_header:trimmed", "secret"),
        ]
    );

    let file_only = resolve_password_candidates(None, None, None, None, Some(&pw_file));
    assert_eq!(
        file_only
            .iter()
            .map(|c| (c.source.as_str(), c.value.as_str()))
            .collect::<Vec<_>>(),
        vec![
            ("password_file:2", " secret "),
            ("password_file:2:trimmed", "secret"),
            ("password_file:4", "plain_pw"),
        ]
    );

    // Precedence order across all 5 sources with deduplication.
    let combined = resolve_password_candidates(
        Some(" m_pw "),
        Some(" f_pw "),
        Some(" n_pw "),
        Some(" i_pw "),
        Some(&pw_file),
    );
    assert_eq!(
        combined
            .iter()
            .map(|c| (c.source.as_str(), c.value.as_str()))
            .collect::<Vec<_>>(),
        vec![
            ("manual", " m_pw "),
            ("manual:trimmed", "m_pw"),
            ("filename", " f_pw "),
            ("filename:trimmed", "f_pw"),
            ("nzb_meta", " n_pw "),
            ("nzb_meta:trimmed", "n_pw"),
            ("indexer_header", " i_pw "),
            ("indexer_header:trimmed", "i_pw"),
            ("password_file:2", " secret "),
            ("password_file:2:trimmed", "secret"),
            ("password_file:4", "plain_pw"),
        ]
    );

    // 2. `extract_nzb_meta_password` and `parse_nzb` both preserve leading/trailing spaces
    //    inside `<meta type="password">`, ignore blank/empty tags, and stop at `</head>` / `<file>`.
    let nzb_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <head>
    <meta type="title">Release</meta>
    <meta type="password"> lead trail </meta>
    <meta type="password">   </meta>
  </head>
  <file poster="p" date="1700000000" subject="&quot;a.bin&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="10" number="1">m1@test</segment></segments>
  </file>
</nzb>"#;
    assert_eq!(
        crate::nzb::extract_nzb_meta_password(nzb_xml).as_deref(),
        Some(" lead trail ")
    );
    let parsed = crate::nzb::parse_nzb(nzb_xml.as_bytes(), false).unwrap();
    assert_eq!(
        parsed.document.meta.password.as_deref(),
        Some(" lead trail ")
    );
    let roundtrip = crate::nzb::parse_nzb(parsed.document.to_xml().as_bytes(), false).unwrap();
    assert_eq!(
        roundtrip.document.meta.password.as_deref(),
        Some(" lead trail ")
    );

    let cdata_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb><head><meta TYPE="Password"><![CDATA[ cdata pad ]]></meta></head><file/></nzb>"#;
    assert_eq!(
        crate::nzb::extract_nzb_meta_password(cdata_xml).as_deref(),
        Some(" cdata pad ")
    );

    let empty_pw_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb><head><meta type="password">   </meta></head><file/></nzb>"#;
    assert_eq!(crate::nzb::extract_nzb_meta_password(empty_pw_xml), None);

    // 3. End-to-end encrypted 7z extraction with a truly space-padded password AND trimmed fallback.
    let payload = b"space-padded-password-7z-payload";
    let padded_vols = create_7z_volumes(
        &[("padded.txt", payload.as_slice())],
        &dir.path().join("padded_7z"),
        "padded",
        0,
        Some(" secret "),
        true,
    )
    .unwrap();
    let out_padded = dir.path().join("out_padded");
    match extract_archive_set_with_options(
        &padded_vols[0],
        &padded_vols,
        &out_padded,
        ExtractOptions {
            flat: false,
            keep_broken: false,
        },
        &manual_only,
        None,
    )
    .unwrap()
    {
        ExtractOutcome::Success(rep) => {
            assert_eq!(rep.used_password_source.as_deref(), Some("manual"));
            assert_eq!(
                std::fs::read(out_padded.join("padded.txt")).unwrap(),
                payload
            );
        }
        other => panic!("expected Success with space-padded password, got {other:?}"),
    }

    let trimmed_vols = create_7z_volumes(
        &[("trimmed.txt", payload.as_slice())],
        &dir.path().join("trimmed_7z"),
        "trimmed",
        0,
        Some("secret"),
        true,
    )
    .unwrap();
    let out_trimmed = dir.path().join("out_trimmed");
    match extract_archive_set_with_options(
        &trimmed_vols[0],
        &trimmed_vols,
        &out_trimmed,
        ExtractOptions {
            flat: false,
            keep_broken: false,
        },
        &manual_only,
        None,
    )
    .unwrap()
    {
        ExtractOutcome::Success(rep) => {
            assert_eq!(rep.used_password_source.as_deref(), Some("manual:trimmed"));
            assert_eq!(
                std::fs::read(out_trimmed.join("trimmed.txt")).unwrap(),
                payload
            );
        }
        other => panic!("expected Success via trimmed fallback password, got {other:?}"),
    }
}
