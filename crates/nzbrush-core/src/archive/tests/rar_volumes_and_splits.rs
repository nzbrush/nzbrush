use super::*;

fn legacy_rar_volume_names(stem: &str, count: usize, uppercase_boundaries: bool) -> Vec<String> {
    assert!((1..=901).contains(&count));
    let mut names = Vec::with_capacity(count);
    names.push(if uppercase_boundaries {
        format!("{stem}.RAR")
    } else {
        format!("{stem}.rar")
    });
    for idx in 0..(count - 1) {
        let letter = (b'r' + (idx / 100) as u8) as char;
        let num = idx % 100;
        let upper = uppercase_boundaries
            && (num == 0 || num == 99 || idx + 1 == count - 1 || idx == count - 2);
        let ch = if upper {
            letter.to_ascii_uppercase()
        } else {
            letter
        };
        names.push(format!("{stem}.{ch}{num:02}"));
    }
    names
}

#[test]
fn test_rar_legacy_volume_rollover_383_volumes_and_edge_cases() {
    // 0. Exact order mapping across `.rar`, `.r00..r99`, `.s00..s99`, `.t00..t99`, `.u00..u81`, `.z99`,
    //    uppercase variants, `.partNNN.rar`, UTF-8 stems, and invalid non-RAR suffixes.
    assert_eq!(rar_volume_order("rune-control.resonant.rar"), 0);
    assert_eq!(rar_volume_order("rune-control.resonant.RAR"), 0);
    assert_eq!(rar_volume_order("rune-control.resonant.r00"), 1);
    assert_eq!(rar_volume_order("rune-control.resonant.r99"), 100);
    assert_eq!(rar_volume_order("rune-control.resonant.s00"), 101);
    assert_eq!(rar_volume_order("rune-control.resonant.S00"), 101);
    assert_eq!(rar_volume_order("rune-control.resonant.s99"), 200);
    assert_eq!(rar_volume_order("rune-control.resonant.t00"), 201);
    assert_eq!(rar_volume_order("rune-control.resonant.t99"), 300);
    assert_eq!(rar_volume_order("rune-control.resonant.u00"), 301);
    assert_eq!(rar_volume_order("rune-control.resonant.u81"), 382);
    assert_eq!(rar_volume_order("rune-control.resonant.U81"), 382);
    assert_eq!(rar_volume_order("rune-control.resonant.z99"), 900);
    assert_eq!(rar_volume_order("sample.part001.rar"), 1);
    assert_eq!(rar_volume_order("SAMPLE.PART383.RAR"), 383);
    assert_eq!(rar_volume_order("movie.part.rar"), 0);
    assert_eq!(rar_volume_order("电影.s00"), 101);
    assert_eq!(rar_volume_order("sample.q99"), usize::MAX);
    assert_eq!(rar_volume_order("sample.a00"), usize::MAX);
    assert_eq!(rar_volume_order("sample.r0"), usize::MAX);
    assert_eq!(rar_volume_order("sample.r000"), usize::MAX);
    assert_eq!(rar_volume_order("sample.001"), usize::MAX);
    assert_eq!(rar_volume_order(".rar"), usize::MAX);
    assert_eq!(rar_volume_order(".r00"), usize::MAX);

    // 1. Field volume naming reproduction: 6,128 deterministic bytes split across 383 volumes
    //    (16 bytes payload per volume: `.rar`, `.r00..r99`, `.s00..s99`, `.t00..t99`, `.u00..u81`).
    const VOLUME_COUNT: usize = 383;
    const PAYLOAD_LEN: usize = VOLUME_COUNT * 16; // 6,128 bytes
    let payload: Vec<u8> = (0..PAYLOAD_LEN)
        .map(|i| ((i.wrapping_mul(131).wrapping_add(17) ^ (i >> 5)) & 0xFF) as u8)
        .collect();

    let dir = tempdir().unwrap();
    let legacy_dir = dir.path().join("legacy_383");
    std::fs::create_dir_all(&legacy_dir).unwrap();
    let legacy_names = legacy_rar_volume_names("rune-control.resonant", VOLUME_COUNT, false);
    assert_eq!(legacy_names.len(), VOLUME_COUNT);
    assert_eq!(legacy_names[0], "rune-control.resonant.rar");
    assert_eq!(legacy_names[100], "rune-control.resonant.r99");
    assert_eq!(legacy_names[101], "rune-control.resonant.s00");
    assert_eq!(legacy_names[200], "rune-control.resonant.s99");
    assert_eq!(legacy_names[201], "rune-control.resonant.t00");
    assert_eq!(legacy_names[300], "rune-control.resonant.t99");
    assert_eq!(legacy_names[301], "rune-control.resonant.u00");
    assert_eq!(legacy_names[382], "rune-control.resonant.u81");

    let legacy_vols = create_rar4_volumes(
        &[("rune-control.resonant.iso", &payload)],
        &legacy_dir,
        &legacy_names,
        None,
    )
    .unwrap();
    assert_eq!(legacy_vols.len(), VOLUME_COUNT);
    assert!(is_first_rar_volume(&legacy_vols[0]));
    assert!(!is_first_rar_volume(&legacy_vols[1]));
    assert!(!is_first_rar_volume(&legacy_vols[101]));
    assert!(!is_first_rar_volume(&legacy_vols[382]));

    let discovered_legacy = discover_rar_volumes(&legacy_vols[0], &legacy_vols).unwrap();
    assert_eq!(discovered_legacy, legacy_vols);

    let out_legacy = dir.path().join("out_legacy");
    let legacy_extracted = match extract_archive_set(
        &legacy_vols[0],
        &legacy_vols,
        &out_legacy,
        false,
        &[],
    )
    .unwrap()
    {
        ExtractOutcome::Success(rep) => {
            assert_eq!(rep.format, ArchiveFormat::Rar4);
            assert_eq!(
                rep.extracted_files,
                vec![out_legacy.join("rune-control.resonant.iso")]
            );
            std::fs::read(&rep.extracted_files[0]).unwrap()
        }
        other => panic!("expected Success for 383 legacy RAR volumes, got {other:?}"),
    };
    assert_eq!(legacy_extracted, payload);

    // 2. Control comparison: identical 383 volumes renamed to `sample.part001.rar..sample.part383.rar`.
    let part_dir = dir.path().join("part_383");
    std::fs::create_dir_all(&part_dir).unwrap();
    let mut part_vols = Vec::with_capacity(VOLUME_COUNT);
    for (idx, src) in legacy_vols.iter().enumerate() {
        let dst = part_dir.join(format!("sample.part{:03}.rar", idx + 1));
        std::fs::copy(src, &dst).unwrap();
        part_vols.push(dst);
    }
    assert!(is_first_rar_volume(&part_vols[0]));
    assert!(!is_first_rar_volume(&part_vols[1]));
    assert!(!is_first_rar_volume(&part_vols[382]));

    let discovered_parts = discover_rar_volumes(&part_vols[0], &part_vols).unwrap();
    assert_eq!(discovered_parts, part_vols);

    let out_part = dir.path().join("out_part");
    let part_extracted =
        match extract_archive_set(&part_vols[0], &part_vols, &out_part, false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(rep.format, ArchiveFormat::Rar4);
                std::fs::read(&rep.extracted_files[0]).unwrap()
            }
            other => panic!("expected Success for 383 .partNNN.rar volumes, got {other:?}"),
        };
    assert_eq!(part_extracted, legacy_extracted);

    // 3. Shuffled input order + adjacent archive in the same directory + same-stem `.part001.rar`
    //    scheme isolation + uppercase extensions across rollover boundaries.
    let mixed_dir = dir.path().join("mixed_383");
    std::fs::create_dir_all(&mixed_dir).unwrap();
    let mixed_names = legacy_rar_volume_names("rune-control.resonant", VOLUME_COUNT, true);
    let mut expected_mixed = Vec::with_capacity(VOLUME_COUNT);
    for (src, name) in legacy_vols.iter().zip(mixed_names.iter()) {
        let dst = mixed_dir.join(name);
        std::fs::copy(src, &dst).unwrap();
        expected_mixed.push(dst);
    }
    // Adjacent unrelated archive sharing rollover letters in the same directory
    let neighbor_payload = vec![0xA5u8; 64];
    let neighbor_vols = create_rar4_volumes(
        &[("neighbor.bin", &neighbor_payload)],
        &mixed_dir,
        &[
            "neighbor.rar".into(),
            "neighbor.r00".into(),
            "neighbor.s00".into(),
            "neighbor.u81".into(),
        ],
        None,
    )
    .unwrap();
    // Same-stem new-style `.part001.rar` archive must NOT contaminate legacy rollover discovery
    let same_stem_part = create_rar4_volumes(
        &[("other_scheme.bin", b"different-scheme-data")],
        &mixed_dir,
        &["rune-control.resonant.part001.rar".into()],
        None,
    )
    .unwrap();

    // Deterministically scramble directory order (stride-coprime permutation + interleaved neighbors)
    let mut shuffled_all: Vec<PathBuf> = Vec::with_capacity(VOLUME_COUNT + 5);
    shuffled_all.extend(neighbor_vols.iter().cloned());
    shuffled_all.extend(same_stem_part.iter().cloned());
    let stride = 97usize; // gcd(97, 383) == 1
    for i in 0..VOLUME_COUNT {
        let idx = (i * stride + 211) % VOLUME_COUNT;
        shuffled_all.push(expected_mixed[idx].clone());
    }

    let discovered_mixed = discover_rar_volumes(&expected_mixed[0], &shuffled_all).unwrap();
    assert_eq!(discovered_mixed.len(), VOLUME_COUNT);
    assert_eq!(discovered_mixed, expected_mixed);
    for (idx, suffix) in [
        (0usize, ".RAR"),
        (100, ".R99"),
        (101, ".S00"),
        (200, ".S99"),
        (201, ".T00"),
        (300, ".T99"),
        (301, ".U00"),
        (382, ".U81"),
    ] {
        let fname = discovered_mixed[idx].file_name().unwrap().to_string_lossy();
        assert!(
            fname.ends_with(suffix),
            "volume index {idx} expected suffix {suffix}, got {fname}"
        );
    }

    let out_mixed = dir.path().join("out_mixed");
    match extract_archive_set(&expected_mixed[0], &shuffled_all, &out_mixed, false, &[]).unwrap() {
        ExtractOutcome::Success(rep) => {
            assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
        }
        other => panic!("expected Success for shuffled uppercase 383 volumes, got {other:?}"),
    }

    // 4. Genuine missing middle volume (`.s00`) and missing trailing volume (`.u81`) MUST fail
    //    and avoid publishing a partial ISO as completed.
    let without_s00: Vec<PathBuf> = legacy_vols
        .iter()
        .filter(|p| !p.to_string_lossy().ends_with(".s00"))
        .cloned()
        .collect();
    assert_eq!(without_s00.len(), VOLUME_COUNT - 1);
    let out_missing_mid = dir.path().join("out_missing_s00");
    match extract_archive_set(&legacy_vols[0], &without_s00, &out_missing_mid, false, &[]).unwrap()
    {
        ExtractOutcome::Corrupt(_) => {}
        other => panic!("missing middle volume .s00 must report Corrupt, got {other:?}"),
    }
    assert!(
        !out_missing_mid.join("rune-control.resonant.iso").exists(),
        "missing middle volume must not leave a partial ISO published"
    );

    let without_u81: Vec<PathBuf> = legacy_vols
        .iter()
        .filter(|p| !p.to_string_lossy().ends_with(".u81"))
        .cloned()
        .collect();
    assert_eq!(without_u81.len(), VOLUME_COUNT - 1);
    let out_missing_tail = dir.path().join("out_missing_u81");
    match extract_archive_set(&legacy_vols[0], &without_u81, &out_missing_tail, false, &[]).unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(
                msg.contains("missing trailing volume"),
                "expected missing trailing volume error, got: {msg}"
            );
        }
        other => panic!("missing trailing volume .u81 must report Corrupt, got {other:?}"),
    }
    assert!(
        !out_missing_tail.join("rune-control.resonant.iso").exists(),
        "missing trailing volume must not leave a partial ISO published"
    );
}

fn write_raw_rar4_multivolume(
    dir: &Path,
    vol_names: &[&str],
    inner_name: &str,
    compressed_stream: &[u8],
    unpacked_len: u64,
    file_crc32: u32,
    method: u8,
) -> Vec<PathBuf> {
    let mut out_paths = Vec::with_capacity(vol_names.len());
    let chunk_sz = compressed_stream.len().div_ceil(vol_names.len()).max(1);
    for (vidx, vname) in vol_names.iter().enumerate() {
        let start = (vidx * chunk_sz).min(compressed_stream.len());
        let end = ((vidx + 1) * chunk_sz).min(compressed_stream.len());
        let slice = &compressed_stream[start..end];
        let split_before = vidx > 0;
        let split_after = vidx + 1 < vol_names.len();

        let mut buf = Vec::new();
        buf.extend_from_slice(b"Rar!\x1a\x07\x00");

        // Main header (0x73)
        let mut main_body = vec![0x73u8];
        let mut mflags: u16 = 0x0001; // MHD_VOLUME
        if vidx == 0 {
            mflags |= 0x0100; // MHD_FIRSTVOLUME
        }
        main_body.extend_from_slice(&mflags.to_le_bytes());
        main_body.extend_from_slice(&13u16.to_le_bytes());
        main_body.extend_from_slice(&[0u8; 6]);
        let mcrc = (crc32fast::hash(&main_body) & 0xFFFF) as u16;
        buf.extend_from_slice(&mcrc.to_le_bytes());
        buf.extend_from_slice(&main_body);

        // File header (0x74) with method=0x31 and unp_ver=29
        let name_bytes = inner_name.as_bytes();
        let hsize = (32 + name_bytes.len()) as u16;
        let mut fflags: u16 = 0x8000 | 0x0040; // LHD_LONG_BLOCK | 1 MiB dict
        if split_before {
            fflags |= 0x0001;
        }
        if split_after {
            fflags |= 0x0002;
        }
        let mut fbody = vec![0x74u8];
        fbody.extend_from_slice(&fflags.to_le_bytes());
        fbody.extend_from_slice(&hsize.to_le_bytes());
        fbody.extend_from_slice(&(slice.len() as u32).to_le_bytes());
        fbody.extend_from_slice(&(unpacked_len as u32).to_le_bytes());
        fbody.push(2); // host_os = Win32
        fbody.extend_from_slice(&file_crc32.to_le_bytes());
        fbody.extend_from_slice(&0u32.to_le_bytes()); // ftime
        fbody.push(29); // unp_ver = 29 (RAR 2.9 / RAR4)
        fbody.push(method); // e.g. 0x31 (Fastest)
        fbody.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        fbody.extend_from_slice(&0x20u32.to_le_bytes()); // attr
        fbody.extend_from_slice(name_bytes);
        let fcrc = (crc32fast::hash(&fbody) & 0xFFFF) as u16;
        buf.extend_from_slice(&fcrc.to_le_bytes());
        buf.extend_from_slice(&fbody);
        buf.extend_from_slice(slice);

        // End of archive header (0x7B)
        let mut ebody = vec![0x7Bu8];
        let eflags: u16 = if split_after { 0x0001 } else { 0x0000 };
        ebody.extend_from_slice(&eflags.to_le_bytes());
        ebody.extend_from_slice(&7u16.to_le_bytes());
        let ecrc = (crc32fast::hash(&ebody) & 0xFFFF) as u16;
        buf.extend_from_slice(&ecrc.to_le_bytes());
        buf.extend_from_slice(&ebody);

        let p = dir.join(vname);
        std::fs::write(&p, &buf).unwrap();
        out_paths.push(p);
    }
    out_paths
}

#[test]
fn test_rar4_method_0x31_sym16_multivolume_and_corrupt_control() {
    let (stream, expected) = super::super::rar::lz::tests::build_rar29_sym16_and_keep_old_fixture();
    let expected_crc = crc32fast::hash(&expected);

    let dir = tempdir().unwrap();
    let ok_dir = dir.path().join("ok_vols");
    std::fs::create_dir_all(&ok_dir).unwrap();
    let vols = write_raw_rar4_multivolume(
        &ok_dir,
        &["sample.rar", "sample.r00", "sample.r01"],
        "payload.iso",
        &stream,
        expected.len() as u64,
        expected_crc,
        0x31,
    );

    let out_ok = dir.path().join("out_ok");
    match extract_archive_set(&vols[0], &vols, &out_ok, false, &[]).unwrap() {
        ExtractOutcome::Success(rep) => {
            assert_eq!(rep.format, ArchiveFormat::Rar4);
            assert_eq!(rep.extracted_files, vec![out_ok.join("payload.iso")]);
            assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), expected);
        }
        other => panic!("expected Success for RAR4 method 0x31 sym16 multivolume, got {other:?}"),
    }

    // Corrupt control sample: flip bits inside the compressed stream and verify extraction fails
    // without publishing a partial output file.
    let mut bad_stream = stream.clone();
    bad_stream[20] ^= 0xFF;
    bad_stream[21] ^= 0x55;
    let bad_dir = dir.path().join("bad_vols");
    std::fs::create_dir_all(&bad_dir).unwrap();
    let bad_vols = write_raw_rar4_multivolume(
        &bad_dir,
        &["sample.rar", "sample.r00", "sample.r01"],
        "payload.iso",
        &bad_stream,
        expected.len() as u64,
        expected_crc,
        0x31,
    );
    let out_bad = dir.path().join("out_bad");
    match extract_archive_set(&bad_vols[0], &bad_vols, &out_bad, false, &[]).unwrap() {
        ExtractOutcome::Corrupt(_) => {}
        other => panic!("corrupted RAR4 compressed stream must return Corrupt, got {other:?}"),
    }
    assert!(
        !out_bad.join("payload.iso").exists(),
        "corrupted RAR4 archive must not leave a partial payload.iso published"
    );
}

#[test]
fn test_rar_legacy_set_starting_at_r00_is_detected_by_first_volume_flag() {
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..48u32).map(|i| (i * 7 + 3) as u8).collect();

    // A legacy set posted without `.rar` starts at `.r00`; its main header carries the
    // first-volume flag, so it must still be an entrypoint and extract completely.
    let set_dir = dir.path().join("r00_first");
    std::fs::create_dir_all(&set_dir).unwrap();
    let vols = create_rar4_volumes(
        &[("data.bin", &payload)],
        &set_dir,
        &["noext.r00".into(), "noext.r01".into(), "noext.r02".into()],
        None,
    )
    .unwrap();
    assert!(is_first_rar_volume(&vols[0]));
    assert!(!is_first_rar_volume(&vols[1]));
    assert!(!is_first_rar_volume(&vols[2]));
    let shuffled = vec![vols[2].clone(), vols[0].clone(), vols[1].clone()];
    assert_eq!(discover_rar_volumes(&vols[0], &shuffled).unwrap(), vols);
    let out = dir.path().join("out_r00_first");
    match extract_archive_set(&vols[0], &shuffled, &out, false, &[]).unwrap() {
        ExtractOutcome::Success(rep) => {
            assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
        }
        other => panic!("expected Success for a .r00-first legacy set, got {other:?}"),
    }

    // A standalone (non-multivolume) archive named `.r00` is its own entrypoint.
    let solo_dir = dir.path().join("solo");
    std::fs::create_dir_all(&solo_dir).unwrap();
    let solo = create_rar4_volumes(
        &[("solo.bin", b"solo")],
        &solo_dir,
        &["solo.r00".into()],
        None,
    )
    .unwrap();
    assert!(is_first_rar_volume(&solo[0]));

    // A regular `.r00` continuation of a `.rar` set lacks the flag even when it starts a new
    // file, so it is never reported as a second entrypoint.
    let cont_dir = dir.path().join("continuation");
    std::fs::create_dir_all(&cont_dir).unwrap();
    let cont = create_rar4_volumes(
        &[("a.bin", &[0x11u8; 16][..]), ("b.bin", &[0x22u8; 16][..])],
        &cont_dir,
        &["multi.rar".into(), "multi.r00".into()],
        None,
    )
    .unwrap();
    assert!(is_first_rar_volume(&cont[0]));
    assert!(!is_first_rar_volume(&cont[1]));
}

#[test]
fn test_rar_discovery_stays_in_first_volume_dir_and_drops_duplicate_entries() {
    let dir = tempdir().unwrap();
    let make_set = |sub: &str, seed: u32, count: usize| {
        let set_dir = dir.path().join(sub);
        std::fs::create_dir_all(&set_dir).unwrap();
        let mut names = vec!["x.rar".to_string()];
        names.extend((0..count - 1).map(|i| format!("x.r{i:02}")));
        let payload: Vec<u8> = (0..16 * count as u32)
            .map(|i| (i * 13 + seed) as u8)
            .collect();
        let vols = create_rar4_volumes(&[("x.bin", &payload)], &set_dir, &names, None).unwrap();
        (vols, payload)
    };
    // Multi-disc layout with identical volume names; CD2 has more volumes than CD1.
    let (cd1, cd1_payload) = make_set("CD1", 5, 3);
    let (cd2, cd2_payload) = make_set("CD2", 9, 5);

    // A repeated input entry for CD1's `.r00` shares the lowercased name and order.
    let mut all: Vec<PathBuf> = cd2.iter().rev().cloned().collect();
    all.extend(cd1.iter().cloned());
    all.push(cd1[1].clone());

    assert_eq!(discover_rar_volumes(&cd1[0], &all).unwrap(), cd1);
    assert_eq!(discover_rar_volumes(&cd2[0], &all).unwrap(), cd2);

    for (first, payload, out) in [
        (&cd1[0], &cd1_payload, "out_cd1"),
        (&cd2[0], &cd2_payload, "out_cd2"),
    ] {
        match extract_archive_set(first, &all, &dir.path().join(out), false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(&std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
            }
            other => panic!("expected Success for {out}, got {other:?}"),
        }
    }
}

#[test]
fn test_sort_rar_volumes_within_sets_reorders_only_set_slots() {
    let mut items: Vec<(&str, bool)> = vec![
        ("show.par2", true),
        ("show.r00", false),
        ("notes.nfo", false),
        ("show.r99", false),
        ("show.rar", false),
        ("pack.part02.rar", false),
        ("SHOW.S00", false),
        ("pack.part01.rar", false),
        ("show.part01.rar", false),
        ("hidden.r01", true),
        ("hidden.r00", false),
    ];
    sort_rar_volumes_within_sets(&mut items, |(name, skip)| (!*skip).then_some(*name));
    let names: Vec<&str> = items.iter().map(|(n, _)| *n).collect();
    assert_eq!(
        names,
        vec![
            "show.par2",
            "show.rar",
            "notes.nfo",
            "show.r00",
            "show.r99",
            "pack.part01.rar",
            "SHOW.S00",
            "pack.part02.rar",
            "show.part01.rar",
            "hidden.r01",
            "hidden.r00",
        ]
    );

    let mut already: Vec<&str> = vec!["a.rar", "a.r00", "a.r01", "b.bin"];
    sort_rar_volumes_within_sets(&mut already, |n| Some(*n));
    assert_eq!(already, vec!["a.rar", "a.r00", "a.r01", "b.bin"]);
}

#[test]
fn test_rar4_renamed_first_volume_split_continuation_extract_and_direct_unpack() {
    use super::super::rar_extract::DirectUnpacker;

    type Rar4TestEntry<'a> = (&'a str, &'a [u8], u32, u32, bool, bool);

    fn build_rar4_volume_with_entries(is_first: bool, entries: &[Rar4TestEntry<'_>]) -> Vec<u8> {
        const RAR4_SIG: &[u8] = b"Rar!\x1a\x07\x00";
        let mut buf = Vec::new();
        buf.extend_from_slice(RAR4_SIG);

        // Main header: MHD_VOLUME (0x0001) | MHD_NEWNUMBERING (0x0010) | optional MHD_FIRSTVOLUME (0x0100)
        let mut mflags: u16 = 0x0011;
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

        for &(name, slice, unp_size, crc, split_before, split_after) in entries {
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
            fhdr.push(3); // host OS Unix
            fhdr.extend_from_slice(&crc.to_le_bytes());
            fhdr.extend_from_slice(&0x5d73_b993u32.to_le_bytes());
            fhdr.push(20); // unp_ver
            fhdr.push(0x30); // Stored
            fhdr.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            fhdr.extend_from_slice(&0o100644u32.to_le_bytes());
            fhdr.extend_from_slice(nb);
            let fcrc = (crc32fast::hash(&fhdr[2..]) & 0xFFFF) as u16;
            fhdr[0..2].copy_from_slice(&fcrc.to_le_bytes());
            buf.extend_from_slice(&fhdr);
            buf.extend_from_slice(slice);
        }

        // End of archive header (0x7B)
        let mut ehdr = vec![0u8, 0, 0x7B];
        ehdr.extend_from_slice(&0x4000u16.to_le_bytes());
        ehdr.extend_from_slice(&7u16.to_le_bytes());
        let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
        ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
        buf.extend_from_slice(&ehdr);
        buf
    }

    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..12_000usize)
        .map(|i| ((i.wrapping_mul(37) ^ (i >> 3) ^ 0x5A) & 0xFF) as u8)
        .collect();
    let full_crc = crc32fast::hash(&payload);
    let extra_notes = b"companion-trailing-file-in-final-volume";
    let extra_crc = crc32fast::hash(extra_notes);

    // 1. Part01 carries renamed filename; parts 02..04 retain original pre-rename filename,
    //    and part04 also carries a trailing non-split file after the continuation.
    let v1_name = "clip-release.1080p.mp4";
    let old_name = "Original Release Title.mp4";
    let vols_dir = dir.path().join("renamed_part01");
    std::fs::create_dir_all(&vols_dir).unwrap();
    let vol_specs: Vec<(&str, Vec<u8>)> = vec![
        (
            "clip.part01.rar",
            build_rar4_volume_with_entries(
                true,
                &[(
                    v1_name,
                    &payload[0..3000],
                    payload.len() as u32,
                    crc32fast::hash(&payload[0..3000]),
                    false,
                    true,
                )],
            ),
        ),
        (
            "clip.part02.rar",
            build_rar4_volume_with_entries(
                false,
                &[(
                    old_name,
                    &payload[3000..6000],
                    payload.len() as u32,
                    crc32fast::hash(&payload[3000..6000]),
                    true,
                    true,
                )],
            ),
        ),
        (
            "clip.part03.rar",
            build_rar4_volume_with_entries(
                false,
                &[(
                    old_name,
                    &payload[6000..9000],
                    payload.len() as u32,
                    crc32fast::hash(&payload[6000..9000]),
                    true,
                    true,
                )],
            ),
        ),
        (
            "clip.part04.rar",
            build_rar4_volume_with_entries(
                false,
                &[
                    (
                        old_name,
                        &payload[9000..12000],
                        payload.len() as u32,
                        full_crc,
                        true,
                        false,
                    ),
                    (
                        "notes.txt",
                        extra_notes,
                        extra_notes.len() as u32,
                        extra_crc,
                        false,
                        false,
                    ),
                ],
            ),
        ),
    ];
    let mut vol_paths = Vec::new();
    for (fname, bytes) in &vol_specs {
        let p = vols_dir.join(fname);
        std::fs::write(&p, bytes).unwrap();
        vol_paths.push(p);
    }

    // (a) Post-processing `extract_archive_set` extracts under part01's filename + trailing file.
    let out_pp = dir.path().join("out_pp");
    match extract_archive_set(&vol_paths[0], &vol_paths, &out_pp, false, &[]).unwrap() {
        ExtractOutcome::Success(rep) => {
            assert_eq!(rep.extracted_files.len(), 2);
            assert_eq!(std::fs::read(out_pp.join(v1_name)).unwrap(), payload);
            assert_eq!(
                std::fs::read(out_pp.join("notes.txt")).unwrap(),
                extra_notes
            );
            assert!(!out_pp.join(old_name).exists());
        }
        other => panic!("expected Success for renamed part01 RAR4 set, got {other:?}"),
    }

    // (b) Streaming `DirectUnpacker` extracts identically under part01's filename.
    let out_du = dir.path().join("out_du");
    let mut du = DirectUnpacker::new(out_du.clone(), false);
    for vp in &vol_paths {
        assert!(
            du.feed_volume(vp).unwrap(),
            "DirectUnpacker aborted on {:?}: {:?}",
            vp,
            du.abort_reason()
        );
    }
    let du_rep = du.finish().expect("DirectUnpacker must finish cleanly");
    assert_eq!(du_rep.extracted_files.len(), 2);
    assert_eq!(std::fs::read(out_du.join(v1_name)).unwrap(), payload);
    assert_eq!(
        std::fs::read(out_du.join("notes.txt")).unwrap(),
        extra_notes
    );
    assert!(!out_du.join(old_name).exists());

    // 2. Truly missing part01 (starting at part02 with split_before=true) MUST still fail.
    match extract_archive_set(
        &vol_paths[1],
        &vol_paths[1..],
        &dir.path().join("out_missing_v1"),
        false,
        &[],
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(
                msg.contains("Missing first volume"),
                "unexpected msg: {msg}"
            );
        }
        other => panic!("expected Corrupt when part01 is missing, got {other:?}"),
    }

    // 3. Incompatible split continuation (different unpacked_size across volumes) MUST fail.
    let bad_compat_dir = dir.path().join("bad_compat");
    std::fs::create_dir_all(&bad_compat_dir).unwrap();
    let bc1 = bad_compat_dir.join("bad.part01.rar");
    let bc2 = bad_compat_dir.join("bad.part02.rar");
    std::fs::write(
        &bc1,
        build_rar4_volume_with_entries(
            true,
            &[(
                v1_name,
                &payload[0..3000],
                payload.len() as u32,
                crc32fast::hash(&payload[0..3000]),
                false,
                true,
            )],
        ),
    )
    .unwrap();
    std::fs::write(
        &bc2,
        build_rar4_volume_with_entries(
            false,
            &[(
                "different_file.mp4",
                &payload[3000..6000],
                6000, // mismatched unpacked size!
                crc32fast::hash(&payload[3000..6000]),
                true,
                false,
            )],
        ),
    )
    .unwrap();
    let bc_vols = vec![bc1.clone(), bc2.clone()];
    match extract_archive_set(&bc1, &bc_vols, &dir.path().join("out_bc"), false, &[]).unwrap() {
        ExtractOutcome::Corrupt(msg) => {
            assert!(
                msg.contains("Missing first volume"),
                "unexpected msg: {msg}"
            );
        }
        other => panic!("expected Corrupt for incompatible continuation, got {other:?}"),
    }
    let mut du_bc = DirectUnpacker::new(dir.path().join("out_du_bc"), false);
    assert!(du_bc.feed_volume(&bc1).unwrap());
    assert!(!du_bc.feed_volume(&bc2).unwrap());
    assert!(du_bc.is_aborted());

    // 4. Dangling split_after followed by a brand-new split_before=false file MUST fail
    //    (and under keep_broken retain the intact trailing file while marking partial error).
    let dangling_dir = dir.path().join("dangling_split");
    std::fs::create_dir_all(&dangling_dir).unwrap();
    let dn1 = dangling_dir.join("dn.part01.rar");
    let dn2 = dangling_dir.join("dn.part02.rar");
    std::fs::write(
        &dn1,
        build_rar4_volume_with_entries(
            true,
            &[(
                v1_name,
                &payload[0..3000],
                payload.len() as u32,
                crc32fast::hash(&payload[0..3000]),
                false,
                true,
            )],
        ),
    )
    .unwrap();
    std::fs::write(
        &dn2,
        build_rar4_volume_with_entries(
            false,
            &[(
                "notes.txt",
                extra_notes,
                extra_notes.len() as u32,
                extra_crc,
                false,
                false,
            )],
        ),
    )
    .unwrap();
    let dn_vols = vec![dn1.clone(), dn2.clone()];
    match extract_archive_set(&dn1, &dn_vols, &dir.path().join("out_dn"), false, &[]).unwrap() {
        ExtractOutcome::Corrupt(msg) => {
            assert!(
                msg.contains("missing continuation"),
                "unexpected msg: {msg}"
            );
        }
        other => panic!("expected Corrupt for dangling split continuation, got {other:?}"),
    }
    let out_dn_kb = dir.path().join("out_dn_kb");
    match extract_archive_set_with_options(
        &dn1,
        &dn_vols,
        &out_dn_kb,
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
            assert!(reason.contains("missing continuation"), "{reason}");
            assert_eq!(
                std::fs::read(out_dn_kb.join("notes.txt")).unwrap(),
                extra_notes
            );
            assert!(
                report
                    .corrupt_files
                    .iter()
                    .any(|p| p.file_name().unwrap().to_string_lossy() == v1_name),
                "truncated part01 file must be marked corrupt: {:?}",
                report.corrupt_files
            );
        }
        other => panic!("expected PartialCorrupt under keep_broken, got {other:?}"),
    }
    let mut du_dn = DirectUnpacker::new(dir.path().join("out_du_dn"), false);
    assert!(du_dn.feed_volume(&dn1).unwrap());
    assert!(!du_dn.feed_volume(&dn2).unwrap());
    assert!(du_dn.is_aborted());
}

#[test]
fn test_rar5_open_splits_interleaved_dangling_and_missing_middle_volume() {
    use super::super::rar_extract::DirectUnpacker;

    fn write_rar5_vint(mut val: u64, out: &mut Vec<u8>) {
        loop {
            let mut byte = (val & 0x7F) as u8;
            val >>= 7;
            if val != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if val == 0 {
                break;
            }
        }
    }

    fn wrap_rar5_block(body: &[u8]) -> Vec<u8> {
        let mut size_vint = Vec::new();
        write_rar5_vint(body.len() as u64, &mut size_vint);
        let mut to_crc = Vec::with_capacity(size_vint.len() + body.len());
        to_crc.extend_from_slice(&size_vint);
        to_crc.extend_from_slice(body);
        let crc = crc32fast::hash(&to_crc);
        let mut out = Vec::with_capacity(4 + to_crc.len());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&to_crc);
        out
    }

    type Rar5TestEntry<'a> = (&'a str, &'a [u8], u64, u32, bool, bool);

    fn build_rar5_volume_with_entries(
        vol_num: u64,
        has_next_vol: bool,
        entries: &[Rar5TestEntry<'_>],
    ) -> Vec<u8> {
        const RAR5_SIG: &[u8] = b"Rar!\x1a\x07\x01\x00";
        const RAR5_HEAD_MAIN: u64 = 1;
        const RAR5_HEAD_FILE: u64 = 2;
        const RAR5_HEAD_ENDARC: u64 = 5;
        const RAR5_HFL_DATA: u64 = 0x0002;
        const RAR5_HFL_SPLITBEFORE: u64 = 0x0008;
        const RAR5_HFL_SPLITAFTER: u64 = 0x0010;
        const RAR5_MHFL_VOLUME: u64 = 0x0001;
        const RAR5_MHFL_VOLNUMBER: u64 = 0x0002;
        const RAR5_FHFL_CRC32: u64 = 0x0004;

        let mut buf = Vec::new();
        buf.extend_from_slice(RAR5_SIG);

        let mut main_body = Vec::new();
        write_rar5_vint(RAR5_HEAD_MAIN, &mut main_body);
        write_rar5_vint(0, &mut main_body);
        let mut arch_flags = RAR5_MHFL_VOLUME;
        if vol_num > 0 {
            arch_flags |= RAR5_MHFL_VOLNUMBER;
        }
        write_rar5_vint(arch_flags, &mut main_body);
        if vol_num > 0 {
            write_rar5_vint(vol_num, &mut main_body);
        }
        buf.extend_from_slice(&wrap_rar5_block(&main_body));

        for &(name, slice, unpacked_size, crc32, split_before, split_after) in entries {
            let mut hflags = RAR5_HFL_DATA;
            if split_before {
                hflags |= RAR5_HFL_SPLITBEFORE;
            }
            if split_after {
                hflags |= RAR5_HFL_SPLITAFTER;
            }
            let mut fbody = Vec::new();
            write_rar5_vint(RAR5_HEAD_FILE, &mut fbody);
            write_rar5_vint(hflags, &mut fbody);
            write_rar5_vint(slice.len() as u64, &mut fbody);
            let file_flags = if split_after { 0 } else { RAR5_FHFL_CRC32 };
            write_rar5_vint(file_flags, &mut fbody);
            write_rar5_vint(unpacked_size, &mut fbody);
            write_rar5_vint(0o644, &mut fbody);
            if !split_after {
                fbody.extend_from_slice(&crc32.to_le_bytes());
            }
            let comp_info = 1u64 << 10; // stored (method 0), dict 256 KiB
            write_rar5_vint(comp_info, &mut fbody);
            write_rar5_vint(1, &mut fbody); // Unix
            let nb = name.as_bytes();
            write_rar5_vint(nb.len() as u64, &mut fbody);
            fbody.extend_from_slice(nb);
            buf.extend_from_slice(&wrap_rar5_block(&fbody));
            buf.extend_from_slice(slice);
        }

        let mut ebody = Vec::new();
        write_rar5_vint(RAR5_HEAD_ENDARC, &mut ebody);
        write_rar5_vint(0, &mut ebody);
        write_rar5_vint(if has_next_vol { 1 } else { 0 }, &mut ebody);
        buf.extend_from_slice(&wrap_rar5_block(&ebody));
        buf
    }

    let dir = tempdir().unwrap();

    // (a) Interleaved multi-file multi-volume RAR5 archive (`create_rar5_volumes` with 2 files
    //     across 2 volumes: vol 0 opens both files with `split_after=true`, vol 1 closes both
    //     with `split_before=true`) MUST succeed in BOTH `extract_archive_set` and `DirectUnpacker`.
    let alpha: Vec<u8> = (0..9_000usize)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 2) ^ 0xA5) & 0xFF) as u8)
        .collect();
    let beta: Vec<u8> = (0..7_500usize)
        .map(|i| ((i.wrapping_mul(17) ^ (i >> 1) ^ 0x3C) & 0xFF) as u8)
        .collect();
    for (label, compress) in [("stored", false), ("compressed", true)] {
        let vol_dir = dir.path().join(format!("interleaved_{label}"));
        let vols = create_rar5_volumes(
            &[("alpha.bin", &alpha), ("beta.bin", &beta)],
            &vol_dir,
            &[
                format!("interleaved_{label}.part1.rar"),
                format!("interleaved_{label}.part2.rar"),
            ],
            compress,
            None,
        )
        .unwrap();

        let out_pp = dir.path().join(format!("out_interleaved_pp_{label}"));
        match extract_archive_set(&vols[0], &vols, &out_pp, false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(rep.extracted_files.len(), 2);
                assert_eq!(std::fs::read(out_pp.join("alpha.bin")).unwrap(), alpha);
                assert_eq!(std::fs::read(out_pp.join("beta.bin")).unwrap(), beta);
            }
            other => {
                panic!("interleaved RAR5 ({label}) extract_archive_set must succeed, got {other:?}")
            }
        }

        let out_du = dir.path().join(format!("out_interleaved_du_{label}"));
        let mut du = DirectUnpacker::new(out_du.clone(), false);
        for vp in &vols {
            assert!(
                du.feed_volume(vp).unwrap(),
                "interleaved RAR5 ({label}) DirectUnpacker aborted on {:?}: {:?}",
                vp,
                du.abort_reason()
            );
        }
        let du_rep = du
            .finish()
            .expect("interleaved RAR5 DirectUnpacker must finish cleanly");
        assert_eq!(du_rep.extracted_files.len(), 2);
        assert_eq!(std::fs::read(out_du.join("alpha.bin")).unwrap(), alpha);
        assert_eq!(std::fs::read(out_du.join("beta.bin")).unwrap(), beta);
    }

    // (b) Dangling RAR5 split continuation across volumes (`part1.rar` has `split_after=true`,
    //     `part2.rar` starts a different file with `split_before=false`) MUST be rejected in BOTH
    //     `extract_archive_set` and `DirectUnpacker`, and retain the intact sibling under
    //     `keep_broken = true`.
    let sibling = b"intact-rar5-sibling-file-in-vol2";
    let sibling_crc = crc32fast::hash(sibling);
    let dangling_dir = dir.path().join("rar5_dangling");
    std::fs::create_dir_all(&dangling_dir).unwrap();
    let d_part1 = dangling_dir.join("dangling.part1.rar");
    let d_part2 = dangling_dir.join("dangling.part2.rar");
    std::fs::write(
        &d_part1,
        build_rar5_volume_with_entries(
            0,
            true,
            &[(
                "truncated.bin",
                &alpha[..4_000],
                alpha.len() as u64,
                crc32fast::hash(&alpha),
                false,
                true,
            )],
        ),
    )
    .unwrap();
    std::fs::write(
        &d_part2,
        build_rar5_volume_with_entries(
            1,
            false,
            &[(
                "sibling.txt",
                sibling,
                sibling.len() as u64,
                sibling_crc,
                false,
                false,
            )],
        ),
    )
    .unwrap();
    let d_vols = vec![d_part1.clone(), d_part2.clone()];

    match extract_archive_set(
        &d_part1,
        &d_vols,
        &dir.path().join("out_rar5_dangling"),
        false,
        &[],
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(
                msg.contains("missing continuation"),
                "unexpected dangling RAR5 msg: {msg}"
            );
        }
        other => panic!("expected Corrupt for dangling RAR5 split, got {other:?}"),
    }

    let out_d_kb = dir.path().join("out_rar5_dangling_kb");
    match extract_archive_set_with_options(
        &d_part1,
        &d_vols,
        &out_d_kb,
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
                reason.contains("missing continuation"),
                "unexpected keep_broken reason: {reason}"
            );
            assert_eq!(
                std::fs::read(out_d_kb.join("sibling.txt")).unwrap(),
                sibling
            );
            assert!(
                report
                    .corrupt_files
                    .iter()
                    .any(|p| p.file_name().unwrap().to_string_lossy() == "truncated.bin"),
                "truncated split member must be flagged corrupt: {:?}",
                report.corrupt_files
            );
        }
        other => panic!("expected PartialCorrupt for dangling RAR5 keep_broken, got {other:?}"),
    }

    let mut du_d = DirectUnpacker::new(dir.path().join("out_rar5_dangling_du"), false);
    assert!(du_d.feed_volume(&d_part1).unwrap());
    assert!(!du_d.feed_volume(&d_part2).unwrap());
    assert!(du_d.is_aborted());
    assert!(du_d.finish().is_none());

    // (c) Missing middle volume in a 3-volume RAR5 set (`[part1, part3]`) MUST be rejected
    //     cleanly in `extract_archive_set` (and `DirectUnpacker`) without publishing partial output.
    let mid_dir = dir.path().join("rar5_missing_mid");
    let three_vols = create_rar5_volumes(
        &[("movie.mkv", &alpha), ("subtitles.srt", &beta)],
        &mid_dir,
        &[
            "release.part1.rar".into(),
            "release.part2.rar".into(),
            "release.part3.rar".into(),
        ],
        false,
        None,
    )
    .unwrap();
    let missing_mid_vols = vec![three_vols[0].clone(), three_vols[2].clone()];
    let out_mid = dir.path().join("out_rar5_missing_mid");
    match extract_archive_set(
        &missing_mid_vols[0],
        &missing_mid_vols,
        &out_mid,
        false,
        &[],
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(
                msg.contains("missing volume") || msg.contains("Incomplete"),
                "expected clear missing-volume message, got: {msg}"
            );
        }
        other => panic!("expected Corrupt for missing middle RAR5 volume, got {other:?}"),
    }
    assert!(
        !out_mid.join("movie.mkv").exists() && !out_mid.join("subtitles.srt").exists(),
        "missing middle volume must not leave partial extracted files"
    );

    let mut du_mid = DirectUnpacker::new(dir.path().join("out_rar5_missing_mid_du"), false);
    assert!(du_mid.feed_volume(&missing_mid_vols[0]).unwrap());
    assert!(!du_mid.feed_volume(&missing_mid_vols[1]).unwrap());
    assert!(du_mid.is_aborted());
    assert!(du_mid.finish().is_none());
}

#[test]
fn test_rar4_split_continuation_method_mismatch_does_not_panic() {
    use crate::archive::rar::{parse_rar_volume_headers_from_file, RAR4_SIGNATURE};

    /// Mutate the compression method byte (`offset 25`) inside the first `RAR4_HEAD_FILE` (`0x74`)
    /// block of `vol_path` and recompute its 16-bit header CRC (plus any `RAR4_HEAD_ENDARC`
    /// archive-data CRC + 16-bit header CRC) so the mutated volume passes header CRC checks.
    fn mutate_rar4_file_header_method(vol_path: &Path, new_method: u8) {
        let mut bytes = std::fs::read(vol_path).unwrap();
        assert!(bytes.starts_with(RAR4_SIGNATURE));
        let mut pos = RAR4_SIGNATURE.len();
        let mut mutated_file = false;
        while pos + 7 <= bytes.len() {
            let head_type = bytes[pos + 2];
            let head_flags = u16::from_le_bytes([bytes[pos + 3], bytes[pos + 4]]);
            let head_size = u16::from_le_bytes([bytes[pos + 5], bytes[pos + 6]]) as usize;
            assert!(pos + head_size <= bytes.len());

            if head_type == 0x74 && !mutated_file {
                assert!(head_size >= 32);
                assert_ne!(
                    bytes[pos + 25],
                    new_method,
                    "expected header method to differ before mutation"
                );
                bytes[pos + 25] = new_method;
                let crc16 = (crc32fast::hash(&bytes[pos + 2..pos + head_size]) & 0xFFFF) as u16;
                bytes[pos..pos + 2].copy_from_slice(&crc16.to_le_bytes());
                mutated_file = true;
            } else if head_type == 0x7B {
                if (head_flags & 0x0002) != 0 && head_size >= 11 {
                    let arc_crc = crc32fast::hash(&bytes[..pos]);
                    bytes[pos + 7..pos + 11].copy_from_slice(&arc_crc.to_le_bytes());
                }
                let ecrc16 = (crc32fast::hash(&bytes[pos + 2..pos + head_size]) & 0xFFFF) as u16;
                bytes[pos..pos + 2].copy_from_slice(&ecrc16.to_le_bytes());
                break;
            }

            let add_size = if (head_flags & 0x8000) != 0 || head_type == 0x74 {
                u32::from_le_bytes(bytes[pos + 7..pos + 11].try_into().unwrap()) as usize
            } else {
                0
            };
            pos += head_size + add_size;
        }
        assert!(mutated_file, "RAR4_HEAD_FILE block not found in volume");
        std::fs::write(vol_path, &bytes).unwrap();

        let parsed = parse_rar_volume_headers_from_file(vol_path, None).unwrap();
        assert_eq!(parsed.chunks.len(), 1);
        assert_eq!(parsed.chunks[0].method, new_method);
    }

    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..4_096usize)
        .map(|i| ((i.wrapping_mul(73).wrapping_add(19) ^ (i >> 3)) & 0xFF) as u8)
        .collect();

    // 1. Forward mismatch (P2-2 panic reproducer):
    //    Volume 1 is compressed `0x33` (`split_after = true`), while Volume 2 claims stored `0x30`
    //    (`split_before = true`).
    let fwd_dir = dir.path().join("fwd_mismatch");
    let fwd_vols = crate::archive::rar::create_rar4_volumes_real(
        &[("episode.mkv", &payload)],
        &fwd_dir,
        &["show.part1.rar".into(), "show.part2.rar".into()],
        true,
        None,
    )
    .unwrap();
    mutate_rar4_file_header_method(&fwd_vols[1], 0x30);

    let mut du_fwd = DirectUnpacker::new(dir.path().join("out_du_fwd"), false);
    assert!(
        du_fwd.feed_volume(&fwd_vols[0]).unwrap(),
        "volume 1 must be accepted cleanly into DirectUnpacker"
    );
    assert!(
        !du_fwd.feed_volume(&fwd_vols[1]).unwrap(),
        "mismatched continuation volume 2 must abort cleanly without panicking"
    );
    assert!(du_fwd.is_aborted());
    assert!(
        du_fwd
            .abort_reason()
            .unwrap_or_default()
            .contains("Incompatible RAR split continuation header"),
        "unexpected DirectUnpacker abort reason: {:?}",
        du_fwd.abort_reason()
    );
    assert!(du_fwd.finish().is_none());

    match extract_archive_set(
        &fwd_vols[0],
        &fwd_vols,
        &dir.path().join("out_pp_fwd"),
        false,
        &[],
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(
                msg.contains("Incompatible RAR split continuation header"),
                "unexpected Corrupt message: {msg}"
            );
        }
        other => panic!("expected Corrupt for 0x33 -> 0x30 split mismatch, got {other:?}"),
    }

    // 2. Reverse mismatch:
    //    Volume 1 is stored `0x30` (`split_after = true`), while Volume 2 claims compressed `0x33`
    //    (`split_before = true`) with a valid 16-bit header CRC.
    let rev_dir = dir.path().join("rev_mismatch");
    let rev_vols = create_rar4_volumes(
        &[("episode.mkv", &payload)],
        &rev_dir,
        &["show.part1.rar".into(), "show.part2.rar".into()],
        None,
    )
    .unwrap();
    mutate_rar4_file_header_method(&rev_vols[1], 0x33);

    let mut du_rev = DirectUnpacker::new(dir.path().join("out_du_rev"), false);
    assert!(
        du_rev.feed_volume(&rev_vols[0]).unwrap(),
        "volume 1 must be accepted cleanly into DirectUnpacker"
    );
    assert!(
        !du_rev.feed_volume(&rev_vols[1]).unwrap(),
        "reverse mismatched continuation volume 2 must abort cleanly without panicking"
    );
    assert!(du_rev.is_aborted());
    assert!(
        du_rev
            .abort_reason()
            .unwrap_or_default()
            .contains("Incompatible RAR split continuation header"),
        "unexpected DirectUnpacker abort reason: {:?}",
        du_rev.abort_reason()
    );
    assert!(du_rev.finish().is_none());

    match extract_archive_set(
        &rev_vols[0],
        &rev_vols,
        &dir.path().join("out_pp_rev"),
        false,
        &[],
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(
                msg.contains("Incompatible RAR split continuation header"),
                "unexpected Corrupt message: {msg}"
            );
        }
        other => panic!("expected Corrupt for 0x30 -> 0x33 split mismatch, got {other:?}"),
    }
}
