use super::*;
use nzbrush_core::archive::create_rar5_volumes;

fn pp_tag(pp_level: PostProcessLevel) -> &'static str {
    match pp_level {
        PostProcessLevel::Repair => "repair",
        PostProcessLevel::Unpack => "unpack",
        PostProcessLevel::Delete => "delete",
        _ => unreachable!(),
    }
}

fn make_rar5_4vol_set(seed: u64) -> (Vec<u8>, [Vec<u8>; 4]) {
    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let payload = deterministic_payload(seed, 64 * 1024);
    let vol_names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();
    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let bytes = [
        std::fs::read(&vols[0]).unwrap(),
        std::fs::read(&vols[1]).unwrap(),
        std::fs::read(&vols[2]).unwrap(),
        std::fs::read(&vols[3]).unwrap(),
    ];
    (payload, bytes)
}

async fn run_sfv_case(
    tag: &str,
    bodies: HashMap<String, Vec<u8>>,
    nzb_xml: &str,
    pp_level: PostProcessLevel,
    serial: bool,
    direct_unpack: Option<bool>,
) -> (TestEngine, String) {
    let srv = MockNntpTestServer::spawn(bodies).await;
    let mut builder = TestEngine::builder().default_pp(PostProcessLevel::Delete);
    assert!(
        builder.config_ref().sfv_check,
        "{tag}: sfv_check must default to true"
    );
    builder = if serial {
        builder.serial_server(&srv)
    } else {
        builder.server(&srv, 2)
    };
    if let Some(du) = direct_unpack {
        builder = builder.direct_unpack(du);
    }
    let engine = builder.configure(|c| c.sfv_check = true).build();
    let nzo_id = engine
        .add_simple_and_run_idle(
            &format!("{tag}.nzb"),
            nzb_xml,
            &format!("Case_{tag}"),
            pp_level,
        )
        .await;
    (engine, nzo_id)
}

fn assert_sfv_failed(engine: &TestEngine, nzo_id: &str, tag: &str, expect_sfv_reason: bool) {
    let done = engine.assert_failed(nzo_id);
    if expect_sfv_reason {
        assert!(
            done.fail_message.contains("SFV"),
            "{tag}: fail_message must mention SFV, got {:?}",
            done.fail_message
        );
    } else {
        assert!(
            !done.fail_message.is_empty(),
            "{tag}: failed job must record a fail_message"
        );
    }
    assert!(!done.published, "{tag}: failed job must not be published");
    let complete_dir = engine.complete_dir();
    assert!(
        !complete_dir.exists() || std::fs::read_dir(complete_dir).unwrap().next().is_none(),
        "{tag}: complete_dir must remain empty on failed job"
    );
}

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

fn assert_rar5_4vol_published_for_pp(
    tag: &str,
    final_dir: &Path,
    pp_level: PostProcessLevel,
    vols: &[&[u8]; 4],
    payload: &[u8],
) {
    let entries: Vec<PathBuf> = std::fs::read_dir(final_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    let bin_files: Vec<&PathBuf> = entries
        .iter()
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
        .collect();
    let mut published_rars: Vec<String> = entries
        .iter()
        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .filter(|name| name.ends_with(".rar"))
        .collect();
    published_rars.sort();

    assert!(
        !final_dir.join("nr.part2.1.rar").exists(),
        "{tag}: published dir must NOT contain stray nr.part2.1.rar"
    );

    let canonical_rars = [
        "nr.part1.rar",
        "nr.part2.rar",
        "nr.part3.rar",
        "nr.part4.rar",
    ];
    let assert_vols_intact = || {
        assert_eq!(
            published_rars.as_slice(),
            canonical_rars.as_slice(),
            "{tag}: {pp_level:?} must publish only the 4 canonical RAR volumes"
        );
        for (vol_name, expected_bytes) in [
            ("nr.part1.rar", vols[0]),
            ("nr.part2.rar", vols[1]),
            ("nr.part3.rar", vols[2]),
            ("nr.part4.rar", vols[3]),
        ] {
            assert_eq!(
                std::fs::read(final_dir.join(vol_name)).unwrap(),
                expected_bytes,
                "{tag}: published {vol_name} must match intact original byte-for-byte"
            );
        }
    };

    match pp_level {
        PostProcessLevel::Repair => {
            assert!(
                bin_files.is_empty(),
                "{tag}: pp=Repair must not unpack .bin files, got {bin_files:?}"
            );
            assert_vols_intact();
        }
        PostProcessLevel::Unpack => {
            assert_eq!(
                bin_files.len(),
                1,
                "{tag}: expected 1 extracted .bin file in {final_dir:?}, got {entries:?}"
            );
            assert_eq!(
                std::fs::read(bin_files[0]).unwrap(),
                payload,
                "{tag}: extracted payload must be byte-exact"
            );
            assert_vols_intact();
        }
        PostProcessLevel::Delete => {
            assert_eq!(
                bin_files.len(),
                1,
                "{tag}: expected 1 extracted .bin file in {final_dir:?}, got {entries:?}"
            );
            assert_eq!(
                std::fs::read(bin_files[0]).unwrap(),
                payload,
                "{tag}: extracted payload must be byte-exact"
            );
            assert!(
                published_rars.is_empty(),
                "{tag}: pp=Delete must remove all .rar files, got {published_rars:?}"
            );
        }
        _ => unreachable!(),
    }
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
    let mut sfv_s3a_seg1 = Vec::with_capacity(9 * 1024);
    for _ in 0..270 {
        sfv_s3a_seg1.extend_from_slice(b"; scene comment padding_nonhex\n");
    }
    sfv_s3a_seg1.extend_from_slice(format!("x.bin {x_crc:08x}\n").as_bytes());
    assert!(sfv_s3a_seg1.len() > 8192 && sfv_s3a_seg1.len() < 12288);

    // s3a (middle seg / seg_idx=1 dropped): 3-segment SFV where 32-byte `;` comments end cleanly
    // at byte 4096 and byte 8192, so a middle 4 KiB NUL hole starts a fresh NUL-prefixed line
    // while `x.bin <crc32>` sits intact in seg 3.
    let mut sfv_s3a_mid = Vec::with_capacity(9 * 1024);
    for _ in 0..257 {
        sfv_s3a_mid.extend_from_slice(b"; scene comment padding_nonhex\r\n");
    }
    sfv_s3a_mid.extend_from_slice(format!("x.bin {x_crc:08x}\r\n").as_bytes());
    assert!(sfv_s3a_mid.len() > 8192 && sfv_s3a_mid.len() < 12288);

    // s6a: 3-segment SFV with repeated 15-byte `x.bin <crc32>\n` lines so byte 4096 and byte 8192
    // slice right through `x.bin`, leaving a NUL-corrupted line with a valid 8-hex CRC at the hole
    // boundary whether seg 1 (seg_idx=0) or seg 2 (seg_idx=1) returns 430.
    let sfv_s6a_line = format!("x.bin {x_crc:08x}\n");
    assert_eq!(sfv_s6a_line.len(), 15);
    let mut sfv_s6a = Vec::with_capacity(9 * 1024);
    for _ in 0..600 {
        sfv_s6a.extend_from_slice(sfv_s6a_line.as_bytes());
    }
    assert!(sfv_s6a.len() > 8192 && sfv_s6a.len() < 12288);

    // s_cp437: complete 1-segment SFV with a non-UTF8 CP437/Latin-1 `;` comment line + `x.bin`.
    let mut sfv_cp437 = Vec::new();
    sfv_cp437.extend_from_slice(b"; \xc4\xc4\xc4 scene \xc4\xc4\xc4\r\n");
    sfv_cp437.extend_from_slice(format!("x.bin {x_crc:08x}\r\n").as_bytes());
    assert!(std::str::from_utf8(&sfv_cp437).is_err());

    // Negative-control SFVs.
    let sfv_corrupt_data =
        format!("; Release SFV\r\nx.bin {wrong_x_crc:08x}\r\nx.nfo {nfo_crc:08x}\r\n").into_bytes();
    let sfv_solo_nfo_wrong =
        format!("; Solo NFO SFV\r\nonly.nfo {wrong_nfo_crc:08x}\r\n").into_bytes();
    let sfv_solo_nfo_good = format!("; Solo NFO SFV\r\nonly.nfo {nfo_crc:08x}\r\n").into_bytes();

    #[allow(clippy::type_complexity)]
    let pass_cases: Vec<(
        &str,
        PostProcessLevel,
        Vec<(&str, &[u8])>,
        Option<(usize, usize)>,
        Vec<usize>,
    )> = vec![
        (
            "s1_nfo_damaged_in_sfv_pp_repair",
            PostProcessLevel::Repair,
            vec![("x.bin", &x_data), ("x.nfo", &nfo_data), ("x.sfv", &sfv_s1)],
            Some((1, 1)),
            vec![2, 2, 1],
        ),
        (
            "s1_nfo_damaged_in_sfv_pp_delete",
            PostProcessLevel::Delete,
            vec![("x.bin", &x_data), ("x.nfo", &nfo_data), ("x.sfv", &sfv_s1)],
            Some((1, 1)),
            vec![2, 2, 1],
        ),
        (
            "s3a_incomplete_sfv_seg1_hole_pp_repair",
            PostProcessLevel::Repair,
            vec![("x.bin", &x_data), ("x.sfv", &sfv_s3a_seg1)],
            Some((1, 0)),
            vec![2, 3],
        ),
        (
            "s3a_incomplete_sfv_mid_hole_pp_repair",
            PostProcessLevel::Repair,
            vec![("x.bin", &x_data), ("x.sfv", &sfv_s3a_mid)],
            Some((1, 1)),
            vec![2, 3],
        ),
        (
            "s6a_incomplete_sfv_repeated_seg1_hole_pp_repair",
            PostProcessLevel::Repair,
            vec![("x.bin", &x_data), ("x.sfv", &sfv_s6a)],
            Some((1, 0)),
            vec![2, 3],
        ),
        (
            "s6a_incomplete_sfv_repeated_mid_hole_pp_repair",
            PostProcessLevel::Repair,
            vec![("x.bin", &x_data), ("x.sfv", &sfv_s6a)],
            Some((1, 1)),
            vec![2, 3],
        ),
        (
            "s_cp437_non_utf8_comment_sfv_pp_repair",
            PostProcessLevel::Repair,
            vec![("x.bin", &x_data), ("x.sfv", &sfv_cp437)],
            None,
            vec![2, 1],
        ),
    ];

    for (tag, pp_level, files, drop_seg, expected_seg_counts) in pass_cases {
        let fixture_specs: Vec<(&str, &[u8], usize)> = files
            .iter()
            .map(|&(name, data)| (name, data, 4096))
            .collect();
        let (nzb_xml, mut bodies, file_mids) = build_yenc_nzb(tag, &fixture_specs);
        for (fidx, expected_cnt) in expected_seg_counts.iter().enumerate() {
            assert_eq!(
                file_mids[fidx].len(),
                *expected_cnt,
                "{tag}: unexpected segment count for file index {fidx}"
            );
        }
        if let Some((fidx, sidx)) = drop_seg {
            assert!(
                bodies.remove(&file_mids[fidx][sidx]).is_some(),
                "{tag}: missing expected segment ({fidx}, {sidx})"
            );
        }

        let (engine, nzo_id) = run_sfv_case(tag, bodies, &nzb_xml, pp_level, false, None).await;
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
    let fail_cases: Vec<(&str, Vec<(&str, &[u8])>, Option<(usize, usize)>, bool)> = vec![
        (
            "s_corrupt_data_wrong_crc_pp_repair",
            vec![
                ("x.bin", &x_data),
                ("x.nfo", &nfo_data),
                ("x.sfv", &sfv_corrupt_data),
            ],
            None,
            true,
        ),
        (
            "s_solo_nfo_wrong_crc_pp_repair",
            vec![("only.nfo", &nfo_data), ("only.sfv", &sfv_solo_nfo_wrong)],
            None,
            true,
        ),
        (
            "s_solo_nfo_damaged_pp_repair",
            vec![("only.nfo", &nfo_data), ("only.sfv", &sfv_solo_nfo_good)],
            Some((0, 1)),
            false,
        ),
    ];

    for (tag, files, drop_seg, expect_sfv_reason) in fail_cases {
        let fixture_specs: Vec<(&str, &[u8], usize)> = files
            .iter()
            .map(|&(name, data)| (name, data, 4096))
            .collect();
        let (nzb_xml, mut bodies, file_mids) = build_yenc_nzb(tag, &fixture_specs);
        if let Some((fidx, sidx)) = drop_seg {
            assert!(
                bodies.remove(&file_mids[fidx][sidx]).is_some(),
                "{tag}: missing expected segment ({fidx}, {sidx})"
            );
        }
        let (engine, nzo_id) =
            run_sfv_case(tag, bodies, &nzb_xml, PostProcessLevel::Repair, false, None).await;
        assert_sfv_failed(&engine, &nzo_id, tag, expect_sfv_reason);
    }
}

#[tokio::test]
async fn test_sfv_fallback_dedup_sibling_recovery_o_d2s_and_o_dm12s() {
    // Part 1 (`o_d2s`): 4-volume RAR5 set (`nr.part1.rar`..`nr.part4.rar` containing `payload.bin`)
    // plus duplicate `nr.part2.rar` (saved as `nr.part2.1.rar`) plus `nr.sfv` listing all 4 RAR
    // CRCs, NO PAR2, `sfv_check = true`. Primary `nr.part2.rar` drops 1 segment (430) while
    // `nr.part2.1.rar` is intact. Exercised across Repair/Unpack/Delete with direct_unpack off/on.
    let (payload, [v1, v2, v3, v4]) = make_rar5_4vol_set(0x5346_1801);
    let nr_sfv = format!(
        "; RAR5 set SFV\r\n\
         nr.part1.rar {:08x}\r\n\
         nr.part2.rar {:08x}\r\n\
         nr.part3.rar {:08x}\r\n\
         nr.part4.rar {:08x}\r\n",
        crc32fast::hash(&v1),
        crc32fast::hash(&v2),
        crc32fast::hash(&v3),
        crc32fast::hash(&v4),
    )
    .into_bytes();

    for pp_level in [
        PostProcessLevel::Repair,
        PostProcessLevel::Unpack,
        PostProcessLevel::Delete,
    ] {
        for direct_unpack in [false, true] {
            let du_tag = if direct_unpack { "du_on" } else { "du_off" };
            let tag = format!("o_d2s_{}_{du_tag}", pp_tag(pp_level));
            let (nzb_xml, mut bodies, file_mids) = build_yenc_nzb(
                &tag,
                &[
                    ("nr.part1.rar", &v1, 4096),
                    ("nr.part2.rar", &v2, 4096),
                    ("nr.part2.rar", &v2, 4096),
                    ("nr.part3.rar", &v3, 4096),
                    ("nr.part4.rar", &v4, 4096),
                    ("nr.sfv", &nr_sfv, 4096),
                ],
            );
            assert!(
                file_mids[1].len() >= 3,
                "{tag}: expected >= 3 segments in primary nr.part2.rar"
            );
            assert!(
                bodies.remove(&file_mids[1][1]).is_some(),
                "{tag}: missing expected segment (1, 1)"
            );

            let (engine, nzo_id) =
                run_sfv_case(&tag, bodies, &nzb_xml, pp_level, true, Some(direct_unpack)).await;
            let (_done, final_dir) = engine.assert_published(&nzo_id);
            assert_rar5_4vol_published_for_pp(
                &tag,
                &final_dir,
                pp_level,
                &[&v1, &v2, &v3, &v4],
                &payload,
            );
        }
    }

    // Part 2 (`o_dm12s`): single file `x.bin` duplicated in NZB (primary `x.bin` drops 1 seg,
    // `x.1.bin` intact) + `x.sfv` listing `x.bin <crc>`, NO PAR2, across Repair & Delete.
    let x_data = deterministic_payload(0x5346_1802, 16 * 1024);
    let x_crc = crc32fast::hash(&x_data);
    let x_sfv = format!("; Single file SFV\r\nx.bin {x_crc:08x}\r\n").into_bytes();

    for (tag, pp_level) in [
        ("o_dm12s_repair", PostProcessLevel::Repair),
        ("o_dm12s_delete", PostProcessLevel::Delete),
    ] {
        let (nzb_xml, mut bodies, file_mids) = build_yenc_nzb(
            tag,
            &[
                ("x.bin", &x_data, 4096),
                ("x.bin", &x_data, 4096),
                ("x.sfv", &x_sfv, 4096),
            ],
        );
        assert_eq!(file_mids[0].len(), 4);
        assert!(
            bodies.remove(&file_mids[0][1]).is_some(),
            "{tag}: missing expected segment (0, 1)"
        );

        let (engine, nzo_id) = run_sfv_case(tag, bodies, &nzb_xml, pp_level, false, None).await;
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
    // segments delivered cleanly on NNTP (0 missing segs) with corrupted bytes alongside intact
    // `x.1.bin` matching `x.sfv` CRC, `pp=Repair`, NO PAR2 -> MUST FAIL (`SFV`), nothing published.
    {
        let tag = "o_dm12s_complete_corrupt_primary_fails";
        let mut x_corrupt = x_data.clone();
        x_corrupt[1024] ^= 0x5a;
        assert_ne!(crc32fast::hash(&x_corrupt), x_crc);

        let (nzb_xml, bodies, file_mids) = build_yenc_nzb(
            tag,
            &[
                ("x.bin", &x_corrupt, 4096),
                ("x.bin", &x_data, 4096),
                ("x.sfv", &x_sfv, 4096),
            ],
        );
        assert_eq!(file_mids[0].len(), 4);
        assert_eq!(file_mids[1].len(), 4);

        let (engine, nzo_id) =
            run_sfv_case(tag, bodies, &nzb_xml, PostProcessLevel::Repair, false, None).await;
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

    // `o_lat1`: raw Latin-1/CP1252 `caf\xe9.bin` entry matching UTF-8 `café.bin` delivered by NZB.
    let mut sfv_lat1 = b"caf\xe9.bin ".to_vec();
    sfv_lat1.extend_from_slice(format!("{x_crc:08x}\r\n").as_bytes());
    assert!(std::str::from_utf8(&sfv_lat1).is_err());

    let sfv_sub = format!("sub\\x.bin {x_crc:08x}\r\n").into_bytes();
    let sfv_case = format!("X.BIN {x_crc:08x}\r\n").into_bytes();
    let sfv_cr = format!("; mac sfv\ra.bin {a_crc:08x}\rb.bin {b_crc:08x}\r").into_bytes();
    let sfv_obf_crc = format!("original_release.bin {x_crc:08x}\r\n").into_bytes();

    // Negative controls.
    let sfv_extra = format!("x.bin {x_crc:08x}\r\nx.jpg 12345678\r\n").into_bytes();
    let sfv_extra_same_crc_first =
        format!("ghost.bin {x_crc:08x}\r\nx.bin {x_crc:08x}\r\n").into_bytes();
    let sfv_cr_wrong_crc =
        format!("; mac sfv\ra.bin {a_crc:08x}\rb.bin {wrong_b_crc:08x}\r").into_bytes();

    #[allow(clippy::type_complexity)]
    let pass_cases: Vec<(&str, Vec<(&str, &[u8])>, usize, Vec<(&str, &[u8])>)> = vec![
        (
            "o_lat1",
            vec![("caf\u{00e9}.bin", &x_data), ("release.sfv", &sfv_lat1)],
            1,
            vec![("caf\u{00e9}.bin", &x_data)],
        ),
        (
            "o_sub",
            vec![("x.bin", &x_data), ("release.sfv", &sfv_sub)],
            1,
            vec![("x.bin", &x_data)],
        ),
        (
            "o_case",
            vec![("x.bin", &x_data), ("release.sfv", &sfv_case)],
            1,
            vec![("x.bin", &x_data)],
        ),
        (
            "o_cr",
            vec![
                ("a.bin", &a_data),
                ("b.bin", &b_data),
                ("release.sfv", &sfv_cr),
            ],
            2,
            vec![("a.bin", &a_data), ("b.bin", &b_data)],
        ),
    ];

    for (tag, files, expected_verified, expected_outputs) in pass_cases {
        let fixture_specs: Vec<(&str, &[u8], usize)> = files
            .iter()
            .map(|&(name, data)| (name, data, 4096))
            .collect();
        let (nzb_xml, bodies, _file_mids) = build_yenc_nzb(tag, &fixture_specs);
        let (engine, nzo_id) =
            run_sfv_case(tag, bodies, &nzb_xml, PostProcessLevel::Repair, false, None).await;
        let (done, final_dir) = engine.assert_published(&nzo_id);
        assert_verify_stage_contains(
            &done,
            &format!("SFV verified {expected_verified} file(s)"),
            tag,
        );
        for (out_name, expected_bytes) in expected_outputs {
            assert_eq!(
                std::fs::read(final_dir.join(out_name)).unwrap(),
                expected_bytes,
                "{tag}: published {out_name} must match byte-for-byte"
            );
        }
    }

    // `o_obf_crc`: NZB delivers `9f8e7d6c5b4a.bin` (intact) + `release.sfv` listing
    // `original_release.bin <crc>` -> Completed, published `.bin` file byte-exact.
    {
        let tag = "o_obf_crc";
        let (nzb_xml, bodies, _mids) = build_yenc_nzb(
            tag,
            &[
                ("9f8e7d6c5b4a.bin", &x_data, 4096),
                ("release.sfv", &sfv_obf_crc, 4096),
            ],
        );
        let (engine, nzo_id) =
            run_sfv_case(tag, bodies, &nzb_xml, PostProcessLevel::Repair, false, None).await;
        let (done, final_dir) = engine.assert_published(&nzo_id);
        assert_verify_stage_contains(&done, "SFV verified 1 file(s)", tag);
        assert_single_obf_or_named_bin(
            &final_dir,
            &["9f8e7d6c5b4a.bin", "original_release.bin"],
            &x_data,
            tag,
        );
    }

    // Negative controls: `o_extra` (undelivered `x.jpg`), `o_extra_same_crc_first` (undelivered
    // `ghost.bin` with same CRC listed before `x.bin`), and `o_cr_wrong_crc` (bare `\r` SFV with
    // wrong CRC on `b.bin`) MUST FAIL with SFV error and publish nothing.
    #[allow(clippy::type_complexity)]
    let fail_cases: Vec<(&str, Vec<(&str, &[u8])>)> = vec![
        (
            "o_extra",
            vec![("x.bin", &x_data), ("release.sfv", &sfv_extra)],
        ),
        (
            "o_extra_same_crc_first",
            vec![
                ("x.bin", &x_data),
                ("release.sfv", &sfv_extra_same_crc_first),
            ],
        ),
        (
            "o_cr_wrong_crc",
            vec![
                ("a.bin", &a_data),
                ("b.bin", &b_data),
                ("release.sfv", &sfv_cr_wrong_crc),
            ],
        ),
    ];

    for (tag, files) in fail_cases {
        let fixture_specs: Vec<(&str, &[u8], usize)> = files
            .iter()
            .map(|&(name, data)| (name, data, 4096))
            .collect();
        let (nzb_xml, bodies, _mids) = build_yenc_nzb(tag, &fixture_specs);
        let (engine, nzo_id) =
            run_sfv_case(tag, bodies, &nzb_xml, PostProcessLevel::Repair, false, None).await;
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

    // F1 (`v_obf2sfv`, `v_obf2name`, `v_obfdupl`): obfuscated `9f8e7d6c5b4a.bin` (intact) with
    // duplicate identical SFV entries across duplicate/multiple SFV files or repeated lines in a
    // single SFV -> Completed with byte-exact published file (NO PAR2, `sfv_check = true`).
    #[allow(clippy::type_complexity)]
    let f1_obf_cases: Vec<(&str, Vec<(&str, &[u8])>)> = vec![
        (
            "v_obf2sfv",
            vec![
                ("9f8e7d6c5b4a.bin", &x_data),
                ("x.sfv", &sfv_x),
                ("x.sfv", &sfv_x),
            ],
        ),
        (
            "v_obf2name",
            vec![
                ("9f8e7d6c5b4a.bin", &x_data),
                ("x.sfv", &sfv_x),
                ("release.sfv", &sfv_x),
            ],
        ),
        (
            "v_obfdupl",
            vec![("9f8e7d6c5b4a.bin", &x_data), ("x.sfv", &sfv_x_dupl)],
        ),
    ];

    for (tag, files) in f1_obf_cases {
        let fixture_specs: Vec<(&str, &[u8], usize)> = files
            .iter()
            .map(|&(name, data)| (name, data, 4096))
            .collect();
        let (nzb_xml, bodies, _mids) = build_yenc_nzb(tag, &fixture_specs);
        let (engine, nzo_id) =
            run_sfv_case(tag, bodies, &nzb_xml, PostProcessLevel::Repair, false, None).await;
        let (done, final_dir) = engine.assert_published(&nzo_id);
        assert_verify_stage_contains(&done, "SFV verified", tag);
        assert_single_obf_or_named_bin(&final_dir, &["9f8e7d6c5b4a.bin", "x.bin"], &x_data, tag);
    }

    // F1 (`v_miss2sfv`): 4-volume RAR5 (`nr.part1..4.rar`) + duplicate `nr.part2.rar` + TWO
    // `nr.sfv` files; ALL segments of primary `nr.part2.rar` return 430 (absent on disk) while
    // `nr.part2.1.rar` is intact -> Completed across Repair, Unpack, and Delete.
    {
        let (payload, [v1, v2, v3, v4]) = make_rar5_4vol_set(0x5346_1902);
        let nr_sfv = format!(
            "; RAR5 set SFV\r\n\
             nr.part1.rar {:08x}\r\n\
             nr.part2.rar {:08x}\r\n\
             nr.part3.rar {:08x}\r\n\
             nr.part4.rar {:08x}\r\n",
            crc32fast::hash(&v1),
            crc32fast::hash(&v2),
            crc32fast::hash(&v3),
            crc32fast::hash(&v4),
        )
        .into_bytes();

        for pp_level in [
            PostProcessLevel::Repair,
            PostProcessLevel::Unpack,
            PostProcessLevel::Delete,
        ] {
            let tag = format!("v_miss2sfv_{}", pp_tag(pp_level));
            let (nzb_xml, mut bodies, file_mids) = build_yenc_nzb(
                &tag,
                &[
                    ("nr.part1.rar", &v1, 4096),
                    ("nr.part2.rar", &v2, 4096),
                    ("nr.part2.rar", &v2, 4096),
                    ("nr.part3.rar", &v3, 4096),
                    ("nr.part4.rar", &v4, 4096),
                    ("nr.sfv", &nr_sfv, 4096),
                    ("nr.sfv", &nr_sfv, 4096),
                ],
            );
            assert!(
                file_mids[1].len() >= 3,
                "{tag}: expected >= 3 segments in primary nr.part2.rar"
            );
            for mid in &file_mids[1] {
                assert!(
                    bodies.remove(mid).is_some(),
                    "{tag}: missing expected segment {mid} for primary nr.part2.rar"
                );
            }

            let (engine, nzo_id) =
                run_sfv_case(&tag, bodies, &nzb_xml, pp_level, true, Some(false)).await;
            let (_done, final_dir) = engine.assert_published(&nzo_id);
            assert_rar5_4vol_published_for_pp(
                &tag,
                &final_dir,
                pp_level,
                &[&v1, &v2, &v3, &v4],
                &payload,
            );
        }
    }

    // F1 negative control: conflicting CRCs for `x.bin` across `a.sfv` (right CRC) and `b.sfv`
    // (wrong CRC) MUST FAIL with SFV error and publish nothing.
    {
        let tag = "f1_conflicting_sfv_crcs_fails";
        let (nzb_xml, bodies, _mids) = build_yenc_nzb(
            tag,
            &[
                ("x.bin", &x_data, 4096),
                ("a.sfv", &sfv_x, 4096),
                ("b.sfv", &sfv_x_wrong, 4096),
            ],
        );
        let (engine, nzo_id) =
            run_sfv_case(tag, bodies, &nzb_xml, PostProcessLevel::Repair, false, None).await;
        assert_sfv_failed(&engine, &nzo_id, tag, true);
    }

    // F3 (`o_cd` & `o_cdr`): NZB delivers two distinct files both named `x.bin` (`t1` and `t2`,
    // auto-deduped to `x.bin` and `x.1.bin`) + `release.sfv` listing `CD1\x.bin <crc(t1)>` and
    // `CD2\x.bin <crc(t2)>` in both orderings -> Completed with both files byte-exact.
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
        let (nzb_xml, bodies, _mids) = build_yenc_nzb(
            tag,
            &[
                ("x.bin", first_bytes, 4096),
                ("x.bin", second_bytes, 4096),
                ("release.sfv", &sfv_cd, 4096),
            ],
        );
        let (engine, nzo_id) =
            run_sfv_case(tag, bodies, &nzb_xml, PostProcessLevel::Repair, false, None).await;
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

    // F3 negative control: NZB delivers ONLY ONE `x.bin` (`t1`) + `release.sfv` listing both
    // `CD1\x.bin <crc(t1)>` and `CD2\x.bin <crc(t1)>` (missing second copy with same CRC) -> MUST
    // FAIL with SFV error and publish nothing.
    {
        let tag = "f3_cd_missing_second_copy_same_crc_fails";
        let sfv_cd_same_crc = format!(
            "; Multi-CD same CRC\r\nCD1\\x.bin {t1_crc:08x}\r\nCD2\\x.bin {t1_crc:08x}\r\n"
        )
        .into_bytes();
        let (nzb_xml, bodies, _mids) = build_yenc_nzb(
            tag,
            &[
                ("x.bin", &t1, 4096),
                ("release.sfv", &sfv_cd_same_crc, 4096),
            ],
        );
        let (engine, nzo_id) =
            run_sfv_case(tag, bodies, &nzb_xml, PostProcessLevel::Repair, false, None).await;
        assert_sfv_failed(&engine, &nzo_id, tag, true);
    }
}
