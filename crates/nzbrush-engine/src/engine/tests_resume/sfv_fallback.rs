use super::*;

#[tokio::test]
async fn test_sfv_fallback_aux_exemption_incomplete_sfv_and_strict_data_s1_s3a_s6a() {
    let x_data = test_deterministic_payload(0x5346_0001, 8 * 1024);
    let nfo_data = test_deterministic_payload(0x5346_0002, 8 * 1024);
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
        Option<(usize, usize)>, // optional (file_idx, seg_idx) to drop -> 430
        Vec<usize>,             // expected segment counts per file
    )> = vec![
        (
            "s1_nfo_damaged_in_sfv_pp_repair",
            PostProcessLevel::Repair,
            vec![
                ("x.bin", x_data.as_slice()),
                ("x.nfo", nfo_data.as_slice()),
                ("x.sfv", sfv_s1.as_slice()),
            ],
            Some((1, 1)),
            vec![2, 2, 1],
        ),
        (
            "s1_nfo_damaged_in_sfv_pp_delete",
            PostProcessLevel::Delete,
            vec![
                ("x.bin", x_data.as_slice()),
                ("x.nfo", nfo_data.as_slice()),
                ("x.sfv", sfv_s1.as_slice()),
            ],
            Some((1, 1)),
            vec![2, 2, 1],
        ),
        (
            "s3a_incomplete_sfv_seg1_hole_pp_repair",
            PostProcessLevel::Repair,
            vec![
                ("x.bin", x_data.as_slice()),
                ("x.sfv", sfv_s3a_seg1.as_slice()),
            ],
            Some((1, 0)),
            vec![2, 3],
        ),
        (
            "s3a_incomplete_sfv_mid_hole_pp_repair",
            PostProcessLevel::Repair,
            vec![
                ("x.bin", x_data.as_slice()),
                ("x.sfv", sfv_s3a_mid.as_slice()),
            ],
            Some((1, 1)),
            vec![2, 3],
        ),
        (
            "s6a_incomplete_sfv_repeated_seg1_hole_pp_repair",
            PostProcessLevel::Repair,
            vec![("x.bin", x_data.as_slice()), ("x.sfv", sfv_s6a.as_slice())],
            Some((1, 0)),
            vec![2, 3],
        ),
        (
            "s6a_incomplete_sfv_repeated_mid_hole_pp_repair",
            PostProcessLevel::Repair,
            vec![("x.bin", x_data.as_slice()), ("x.sfv", sfv_s6a.as_slice())],
            Some((1, 1)),
            vec![2, 3],
        ),
        (
            "s_cp437_non_utf8_comment_sfv_pp_repair",
            PostProcessLevel::Repair,
            vec![
                ("x.bin", x_data.as_slice()),
                ("x.sfv", sfv_cp437.as_slice()),
            ],
            None,
            vec![2, 1],
        ),
    ];

    for (tag, pp_level, files, drop_seg, expected_seg_counts) in pass_cases {
        let tmp = tempfile::tempdir().unwrap();
        let fixture_specs: Vec<(&str, &[u8], usize)> = files
            .iter()
            .map(|(name, data)| (*name, *data, 4096))
            .collect();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(tag, &fixture_specs);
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

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        assert!(cfg.sfv_check, "{tag}: sfv_check must default to true");
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(pp_level),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: expected Completed via SFV fallback: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(
            done.fail_message.is_empty(),
            "{tag}: unexpected fail_message: {:?}",
            done.fail_message
        );
        assert!(done.published, "{tag}: completed job must be published");
        let final_dir = done.final_dir.unwrap();
        assert_eq!(
            std::fs::read(final_dir.join("x.bin")).unwrap(),
            x_data,
            "{tag}: published x.bin must match byte-for-byte"
        );
        srv.abort();
    }

    // Negative controls: corrupt data CRC in SFV (with 0 missing segments) AND solo damaged or
    // wrong-CRC `.nfo` with no non-aux data file MUST FAIL cleanly and publish nothing.
    #[allow(clippy::type_complexity)]
    let fail_cases: Vec<(
        &str,
        Vec<(&str, &[u8])>,
        Option<(usize, usize)>,
        bool, // expect fail_message to mention "SFV"
    )> = vec![
        (
            "s_corrupt_data_wrong_crc_pp_repair",
            vec![
                ("x.bin", x_data.as_slice()),
                ("x.nfo", nfo_data.as_slice()),
                ("x.sfv", sfv_corrupt_data.as_slice()),
            ],
            None,
            true,
        ),
        (
            "s_solo_nfo_wrong_crc_pp_repair",
            vec![
                ("only.nfo", nfo_data.as_slice()),
                ("only.sfv", sfv_solo_nfo_wrong.as_slice()),
            ],
            None,
            true,
        ),
        (
            "s_solo_nfo_damaged_pp_repair",
            vec![
                ("only.nfo", nfo_data.as_slice()),
                ("only.sfv", sfv_solo_nfo_good.as_slice()),
            ],
            Some((0, 1)),
            false,
        ),
    ];

    for (tag, files, drop_seg, expect_sfv_reason) in fail_cases {
        let tmp = tempfile::tempdir().unwrap();
        let fixture_specs: Vec<(&str, &[u8], usize)> = files
            .iter()
            .map(|(name, data)| (*name, *data, 4096))
            .collect();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(tag, &fixture_specs);
        if let Some((fidx, sidx)) = drop_seg {
            assert!(
                bodies.remove(&file_mids[fidx][sidx]).is_some(),
                "{tag}: missing expected segment ({fidx}, {sidx})"
            );
        }

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        assert!(cfg.sfv_check, "{tag}: sfv_check must default to true");
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Failed,
            "{tag}: negative control must FAIL: stage_log={:?}",
            done.stage_log
        );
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
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{tag}: complete_dir must remain empty on failed job"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_sfv_fallback_dedup_sibling_recovery_o_d2s_and_o_dm12s() {
    use nzbrush_core::archive::create_rar5_volumes;

    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // Part 1 (`o_d2s`): 4-volume RAR5 set (`nr.part1.rar`..`nr.part4.rar` containing `payload.bin`)
    // plus duplicate `nr.part2.rar` (saved as `nr.part2.1.rar`) plus `nr.sfv` listing all 4 RAR
    // CRCs, NO PAR2, `sfv_check = true`. Primary `nr.part2.rar` drops 1 segment (430) while
    // `nr.part2.1.rar` is intact. Exercised across Repair/Unpack/Delete with direct_unpack off/on.
    let payload = test_deterministic_payload(0x5346_1801, 64 * 1024);
    let vol_names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();
    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let v1 = std::fs::read(&vols[0]).unwrap();
    let v2 = std::fs::read(&vols[1]).unwrap();
    let v3 = std::fs::read(&vols[2]).unwrap();
    let v4 = std::fs::read(&vols[3]).unwrap();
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
            let pp_tag = match pp_level {
                PostProcessLevel::Repair => "repair",
                PostProcessLevel::Unpack => "unpack",
                PostProcessLevel::Delete => "delete",
                _ => unreachable!(),
            };
            let du_tag = if direct_unpack { "du_on" } else { "du_off" };
            let tag = format!("o_d2s_{pp_tag}_{du_tag}");

            let tmp = tempfile::tempdir().unwrap();
            let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
                &tag,
                &[
                    ("nr.part1.rar", v1.as_slice(), 4096),
                    ("nr.part2.rar", v2.as_slice(), 4096),
                    ("nr.part2.rar", v2.as_slice(), 4096),
                    ("nr.part3.rar", v3.as_slice(), 4096),
                    ("nr.part4.rar", v4.as_slice(), 4096),
                    ("nr.sfv", nr_sfv.as_slice(), 4096),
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

            let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
            let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
            cfg.direct_unpack = direct_unpack;
            cfg.sfv_check = true;
            let engine = NzbEngine::new(cfg).unwrap();
            let nzo_id = engine
                .add_nzb_bytes(
                    &format!("{tag}.nzb"),
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("Case_{tag}")),
                        pp: Some(pp_level),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .nzo_ids[0]
                .clone();

            engine.run_until_idle().await.unwrap();
            let done = engine.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(
                done.status,
                JobStatus::Completed,
                "{tag}: expected Completed via SFV + dedup sibling recovery: fail={:?}, stage_log={:?}",
                done.fail_message,
                done.stage_log
            );
            assert!(
                done.fail_message.is_empty(),
                "{tag}: unexpected fail_message: {:?}",
                done.fail_message
            );
            assert!(done.published, "{tag}: completed job must be published");
            let final_dir = done.final_dir.unwrap();

            let entries: Vec<PathBuf> = std::fs::read_dir(&final_dir)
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

            match pp_level {
                PostProcessLevel::Repair => {
                    assert!(
                        bin_files.is_empty(),
                        "{tag}: pp=Repair must not unpack .bin files, got {bin_files:?}"
                    );
                    assert_eq!(
                        published_rars,
                        vec![
                            "nr.part1.rar",
                            "nr.part2.rar",
                            "nr.part3.rar",
                            "nr.part4.rar",
                        ],
                        "{tag}: pp=Repair must publish only the 4 canonical RAR volumes"
                    );
                    for (vol_name, expected_bytes) in [
                        ("nr.part1.rar", &v1),
                        ("nr.part2.rar", &v2),
                        ("nr.part3.rar", &v3),
                        ("nr.part4.rar", &v4),
                    ] {
                        assert_eq!(
                            std::fs::read(final_dir.join(vol_name)).unwrap(),
                            *expected_bytes,
                            "{tag}: published {vol_name} must match intact original byte-for-byte (zero holes)"
                        );
                    }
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
                    assert_eq!(
                        published_rars,
                        vec![
                            "nr.part1.rar",
                            "nr.part2.rar",
                            "nr.part3.rar",
                            "nr.part4.rar",
                        ],
                        "{tag}: pp=Unpack must publish only the 4 canonical RAR volumes"
                    );
                    for (vol_name, expected_bytes) in [
                        ("nr.part1.rar", &v1),
                        ("nr.part2.rar", &v2),
                        ("nr.part3.rar", &v3),
                        ("nr.part4.rar", &v4),
                    ] {
                        assert_eq!(
                            std::fs::read(final_dir.join(vol_name)).unwrap(),
                            *expected_bytes,
                            "{tag}: published {vol_name} must match intact original byte-for-byte (zero holes)"
                        );
                    }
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
            srv.abort();
        }
    }

    // Part 2 (`o_dm12s`): single file `x.bin` duplicated in NZB (primary `x.bin` drops 1 seg,
    // `x.1.bin` intact) + `x.sfv` listing `x.bin <crc>`, NO PAR2, across Repair & Delete.
    let x_data = test_deterministic_payload(0x5346_1802, 16 * 1024);
    let x_crc = crc32fast::hash(&x_data);
    let x_sfv = format!("; Single file SFV\r\nx.bin {x_crc:08x}\r\n").into_bytes();

    for (tag, pp_level) in [
        ("o_dm12s_repair", PostProcessLevel::Repair),
        ("o_dm12s_delete", PostProcessLevel::Delete),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("x.bin", x_data.as_slice(), 4096),
                ("x.bin", x_data.as_slice(), 4096),
                ("x.sfv", x_sfv.as_slice(), 4096),
            ],
        );
        assert_eq!(file_mids[0].len(), 4);
        assert!(
            bodies.remove(&file_mids[0][1]).is_some(),
            "{tag}: missing expected segment (0, 1)"
        );

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(pp_level),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: expected Completed via dedup sibling recovery + SFV: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(
            done.fail_message.is_empty(),
            "{tag}: unexpected fail_message: {:?}",
            done.fail_message
        );
        assert!(done.published, "{tag}: completed job must be published");
        let final_dir = done.final_dir.unwrap();
        assert_eq!(
            std::fs::read(final_dir.join("x.bin")).unwrap(),
            x_data,
            "{tag}: published x.bin must match byte-for-byte"
        );
        assert!(
            !final_dir.join("x.1.bin").exists(),
            "{tag}: published dir must NOT contain stray x.1.bin"
        );
        srv.abort();
    }

    // Part 3 (negative control `o_dm12s_complete_corrupt_primary_fails`): primary `x.bin` has ALL
    // segments delivered cleanly on NNTP (0 missing segs) with corrupted bytes alongside intact
    // `x.1.bin` matching `x.sfv` CRC, `pp=Repair`, NO PAR2 -> MUST FAIL (`SFV`), nothing published.
    {
        let tag = "o_dm12s_complete_corrupt_primary_fails";
        let mut x_corrupt = x_data.clone();
        x_corrupt[1024] ^= 0x5a;
        assert_ne!(crc32fast::hash(&x_corrupt), x_crc);

        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, bodies, file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("x.bin", x_corrupt.as_slice(), 4096),
                ("x.bin", x_data.as_slice(), 4096),
                ("x.sfv", x_sfv.as_slice(), 4096),
            ],
        );
        assert_eq!(file_mids[0].len(), 4);
        assert_eq!(file_mids[1].len(), 4);

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Failed,
            "{tag}: complete primary with wrong CRC must FAIL even with intact sibling: stage_log={:?}",
            done.stage_log
        );
        assert!(
            done.fail_message.contains("SFV"),
            "{tag}: fail_message must mention SFV, got {:?}",
            done.fail_message
        );
        assert!(!done.published, "{tag}: failed job must not be published");
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{tag}: complete_dir must remain empty on failed job"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_sfv_fallback_filename_encoding_subpath_cr_and_crc_fallback_o_lat1_o_sub_o_cr() {
    let x_data = test_deterministic_payload(0x5346_1811, 8 * 1024);
    let a_data = test_deterministic_payload(0x5346_1812, 8 * 1024);
    let b_data = test_deterministic_payload(0x5346_1813, 8 * 1024);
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

    // `o_sub`: relative Windows subpath `sub\x.bin` matching flat `x.bin` delivered by NZB.
    let sfv_sub = format!("sub\\x.bin {x_crc:08x}\r\n").into_bytes();

    // `o_case`: case-mismatched `X.BIN` matching `x.bin` delivered by NZB.
    let sfv_case = format!("X.BIN {x_crc:08x}\r\n").into_bytes();

    // `o_cr`: bare `\r` (classic Mac) line endings with `; mac sfv` header + two files.
    let sfv_cr = format!("; mac sfv\ra.bin {a_crc:08x}\rb.bin {b_crc:08x}\r").into_bytes();

    // `o_obf_crc`: obfuscated delivered filename `9f8e7d6c5b4a.bin` matched via CRC fallback to
    // `original_release.bin <crc>` in `release.sfv`.
    let sfv_obf_crc = format!("original_release.bin {x_crc:08x}\r\n").into_bytes();

    // Negative controls.
    let sfv_extra = format!("x.bin {x_crc:08x}\r\nx.jpg 12345678\r\n").into_bytes();
    let sfv_extra_same_crc_first =
        format!("ghost.bin {x_crc:08x}\r\nx.bin {x_crc:08x}\r\n").into_bytes();
    let sfv_cr_wrong_crc =
        format!("; mac sfv\ra.bin {a_crc:08x}\rb.bin {wrong_b_crc:08x}\r").into_bytes();

    #[allow(clippy::type_complexity)]
    let pass_cases: Vec<(
        &str,
        Vec<(&str, &[u8])>,
        usize, // expected `SFV verified N file(s)` count
        Vec<(&str, &[u8])>,
    )> = vec![
        (
            "o_lat1",
            vec![
                ("caf\u{00e9}.bin", x_data.as_slice()),
                ("release.sfv", sfv_lat1.as_slice()),
            ],
            1,
            vec![("caf\u{00e9}.bin", x_data.as_slice())],
        ),
        (
            "o_sub",
            vec![
                ("x.bin", x_data.as_slice()),
                ("release.sfv", sfv_sub.as_slice()),
            ],
            1,
            vec![("x.bin", x_data.as_slice())],
        ),
        (
            "o_case",
            vec![
                ("x.bin", x_data.as_slice()),
                ("release.sfv", sfv_case.as_slice()),
            ],
            1,
            vec![("x.bin", x_data.as_slice())],
        ),
        (
            "o_cr",
            vec![
                ("a.bin", a_data.as_slice()),
                ("b.bin", b_data.as_slice()),
                ("release.sfv", sfv_cr.as_slice()),
            ],
            2,
            vec![("a.bin", a_data.as_slice()), ("b.bin", b_data.as_slice())],
        ),
    ];

    for (tag, files, expected_verified, expected_outputs) in pass_cases {
        let tmp = tempfile::tempdir().unwrap();
        let fixture_specs: Vec<(&str, &[u8], usize)> = files
            .iter()
            .map(|(name, data)| (*name, *data, 4096))
            .collect();
        let (nzb_xml, bodies, _file_mids) = build_multi_seg_nzb_fixture(tag, &fixture_specs);

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: expected Completed via SFV fallback: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(
            done.fail_message.is_empty(),
            "{tag}: unexpected fail_message: {:?}",
            done.fail_message
        );
        assert!(done.published, "{tag}: completed job must be published");
        let expected_verify_msg = format!("SFV verified {expected_verified} file(s)");
        assert!(
            done.stage_log.iter().any(|s| {
                s.name == "Verify" && s.actions.iter().any(|a| a.contains(&expected_verify_msg))
            }),
            "{tag}: expected Verify stage containing {expected_verify_msg:?}, got {:?}",
            done.stage_log
        );
        let final_dir = done.final_dir.unwrap();
        for (out_name, expected_bytes) in expected_outputs {
            assert_eq!(
                std::fs::read(final_dir.join(out_name)).unwrap(),
                expected_bytes,
                "{tag}: published {out_name} must match byte-for-byte"
            );
        }
        srv.abort();
    }

    // `o_obf_crc`: NZB delivers `9f8e7d6c5b4a.bin` (intact) + `release.sfv` listing
    // `original_release.bin <crc>` -> Completed, published `.bin` file byte-exact.
    {
        let tag = "o_obf_crc";
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, bodies, _file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("9f8e7d6c5b4a.bin", x_data.as_slice(), 4096),
                ("release.sfv", sfv_obf_crc.as_slice(), 4096),
            ],
        );

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: expected Completed via SFV CRC fallback: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(
            done.fail_message.is_empty(),
            "{tag}: unexpected fail_message: {:?}",
            done.fail_message
        );
        assert!(done.published, "{tag}: completed job must be published");
        assert!(
            done.stage_log.iter().any(|s| {
                s.name == "Verify"
                    && s.actions
                        .iter()
                        .any(|a| a.contains("SFV verified 1 file(s)"))
            }),
            "{tag}: expected Verify stage containing SFV verified 1 file(s), got {:?}",
            done.stage_log
        );
        let final_dir = done.final_dir.unwrap();
        let bin_files: Vec<PathBuf> = std::fs::read_dir(&final_dir)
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
            published_name == "9f8e7d6c5b4a.bin" || published_name == "original_release.bin",
            "{tag}: unexpected published filename {published_name:?}"
        );
        assert_eq!(
            std::fs::read(&bin_files[0]).unwrap(),
            x_data,
            "{tag}: published file must match byte-for-byte"
        );
        srv.abort();
    }

    // Negative controls: `o_extra` (undelivered `x.jpg`), `o_extra_same_crc_first` (undelivered
    // `ghost.bin` with same CRC listed before `x.bin`), and `o_cr_wrong_crc` (bare `\r` SFV with
    // wrong CRC on `b.bin`) MUST FAIL with SFV error and publish nothing.
    #[allow(clippy::type_complexity)]
    let fail_cases: Vec<(&str, Vec<(&str, &[u8])>)> = vec![
        (
            "o_extra",
            vec![
                ("x.bin", x_data.as_slice()),
                ("release.sfv", sfv_extra.as_slice()),
            ],
        ),
        (
            "o_extra_same_crc_first",
            vec![
                ("x.bin", x_data.as_slice()),
                ("release.sfv", sfv_extra_same_crc_first.as_slice()),
            ],
        ),
        (
            "o_cr_wrong_crc",
            vec![
                ("a.bin", a_data.as_slice()),
                ("b.bin", b_data.as_slice()),
                ("release.sfv", sfv_cr_wrong_crc.as_slice()),
            ],
        ),
    ];

    for (tag, files) in fail_cases {
        let tmp = tempfile::tempdir().unwrap();
        let fixture_specs: Vec<(&str, &[u8], usize)> = files
            .iter()
            .map(|(name, data)| (*name, *data, 4096))
            .collect();
        let (nzb_xml, bodies, _file_mids) = build_multi_seg_nzb_fixture(tag, &fixture_specs);

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Failed,
            "{tag}: negative control must FAIL: stage_log={:?}",
            done.stage_log
        );
        assert!(
            done.fail_message.contains("SFV"),
            "{tag}: fail_message must mention SFV, got {:?}",
            done.fail_message
        );
        assert!(!done.published, "{tag}: failed job must not be published");
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{tag}: complete_dir must remain empty on failed job"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_sfv_duplicate_entries_and_flattened_cd_subpaths_f1_f3() {
    use nzbrush_core::archive::create_rar5_volumes;

    let x_data = test_deterministic_payload(0x5346_1901, 8 * 1024);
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
                ("9f8e7d6c5b4a.bin", x_data.as_slice()),
                ("x.sfv", sfv_x.as_slice()),
                ("x.sfv", sfv_x.as_slice()),
            ],
        ),
        (
            "v_obf2name",
            vec![
                ("9f8e7d6c5b4a.bin", x_data.as_slice()),
                ("x.sfv", sfv_x.as_slice()),
                ("release.sfv", sfv_x.as_slice()),
            ],
        ),
        (
            "v_obfdupl",
            vec![
                ("9f8e7d6c5b4a.bin", x_data.as_slice()),
                ("x.sfv", sfv_x_dupl.as_slice()),
            ],
        ),
    ];

    for (tag, files) in f1_obf_cases {
        let tmp = tempfile::tempdir().unwrap();
        let fixture_specs: Vec<(&str, &[u8], usize)> = files
            .iter()
            .map(|(name, data)| (*name, *data, 4096))
            .collect();
        let (nzb_xml, bodies, _file_mids) = build_multi_seg_nzb_fixture(tag, &fixture_specs);

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: expected Completed via deduped SFV entries: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(
            done.fail_message.is_empty(),
            "{tag}: unexpected fail_message: {:?}",
            done.fail_message
        );
        assert!(done.published, "{tag}: completed job must be published");
        assert!(
            done.stage_log.iter().any(|s| {
                s.name == "Verify" && s.actions.iter().any(|a| a.contains("SFV verified"))
            }),
            "{tag}: expected Verify stage containing SFV verified, got {:?}",
            done.stage_log
        );
        let final_dir = done.final_dir.unwrap();
        let bin_files: Vec<PathBuf> = std::fs::read_dir(&final_dir)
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
            published_name == "9f8e7d6c5b4a.bin" || published_name == "x.bin",
            "{tag}: unexpected published filename {published_name:?}"
        );
        assert_eq!(
            std::fs::read(&bin_files[0]).unwrap(),
            x_data,
            "{tag}: published file must match byte-for-byte"
        );
        srv.abort();
    }

    // F1 (`v_miss2sfv`): 4-volume RAR5 (`nr.part1..4.rar`) + duplicate `nr.part2.rar` + TWO
    // `nr.sfv` files; ALL segments of primary `nr.part2.rar` return 430 (absent on disk) while
    // `nr.part2.1.rar` is intact -> Completed across Repair, Unpack, and Delete.
    {
        let tmp_src = tempfile::tempdir().unwrap();
        let src_dir = tmp_src.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();

        let payload = test_deterministic_payload(0x5346_1902, 64 * 1024);
        let vol_names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &src_dir,
            &vol_names,
            false,
            None,
        )
        .unwrap();
        let v1 = std::fs::read(&vols[0]).unwrap();
        let v2 = std::fs::read(&vols[1]).unwrap();
        let v3 = std::fs::read(&vols[2]).unwrap();
        let v4 = std::fs::read(&vols[3]).unwrap();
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
            let pp_tag = match pp_level {
                PostProcessLevel::Repair => "repair",
                PostProcessLevel::Unpack => "unpack",
                PostProcessLevel::Delete => "delete",
                _ => unreachable!(),
            };
            let tag = format!("v_miss2sfv_{pp_tag}");

            let tmp = tempfile::tempdir().unwrap();
            let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
                &tag,
                &[
                    ("nr.part1.rar", v1.as_slice(), 4096),
                    ("nr.part2.rar", v2.as_slice(), 4096),
                    ("nr.part2.rar", v2.as_slice(), 4096),
                    ("nr.part3.rar", v3.as_slice(), 4096),
                    ("nr.part4.rar", v4.as_slice(), 4096),
                    ("nr.sfv", nr_sfv.as_slice(), 4096),
                    ("nr.sfv", nr_sfv.as_slice(), 4096),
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

            let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
            let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
            cfg.direct_unpack = false;
            cfg.sfv_check = true;
            let engine = NzbEngine::new(cfg).unwrap();
            let nzo_id = engine
                .add_nzb_bytes(
                    &format!("{tag}.nzb"),
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("Case_{tag}")),
                        pp: Some(pp_level),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .nzo_ids[0]
                .clone();

            engine.run_until_idle().await.unwrap();
            let done = engine.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(
                done.status,
                JobStatus::Completed,
                "{tag}: expected Completed with absent primary + duplicate SFV: fail={:?}, stage_log={:?}",
                done.fail_message,
                done.stage_log
            );
            assert!(
                done.fail_message.is_empty(),
                "{tag}: unexpected fail_message: {:?}",
                done.fail_message
            );
            assert!(done.published, "{tag}: completed job must be published");
            let final_dir = done.final_dir.unwrap();

            let entries: Vec<PathBuf> = std::fs::read_dir(&final_dir)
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

            match pp_level {
                PostProcessLevel::Repair => {
                    assert!(
                        bin_files.is_empty(),
                        "{tag}: pp=Repair must not unpack .bin files, got {bin_files:?}"
                    );
                    assert_eq!(
                        published_rars,
                        vec![
                            "nr.part1.rar",
                            "nr.part2.rar",
                            "nr.part3.rar",
                            "nr.part4.rar",
                        ],
                        "{tag}: pp=Repair must publish only the 4 canonical RAR volumes"
                    );
                    for (vol_name, expected_bytes) in [
                        ("nr.part1.rar", &v1),
                        ("nr.part2.rar", &v2),
                        ("nr.part3.rar", &v3),
                        ("nr.part4.rar", &v4),
                    ] {
                        assert_eq!(
                            std::fs::read(final_dir.join(vol_name)).unwrap(),
                            *expected_bytes,
                            "{tag}: published {vol_name} must match intact original byte-for-byte"
                        );
                    }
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
                    assert_eq!(
                        published_rars,
                        vec![
                            "nr.part1.rar",
                            "nr.part2.rar",
                            "nr.part3.rar",
                            "nr.part4.rar",
                        ],
                        "{tag}: pp=Unpack must publish only the 4 canonical RAR volumes"
                    );
                    for (vol_name, expected_bytes) in [
                        ("nr.part1.rar", &v1),
                        ("nr.part2.rar", &v2),
                        ("nr.part3.rar", &v3),
                        ("nr.part4.rar", &v4),
                    ] {
                        assert_eq!(
                            std::fs::read(final_dir.join(vol_name)).unwrap(),
                            *expected_bytes,
                            "{tag}: published {vol_name} must match intact original byte-for-byte"
                        );
                    }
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
            srv.abort();
        }
    }

    // F1 negative control: conflicting CRCs for `x.bin` across `a.sfv` (right CRC) and `b.sfv`
    // (wrong CRC) MUST FAIL with SFV error and publish nothing.
    {
        let tag = "f1_conflicting_sfv_crcs_fails";
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, bodies, _file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("x.bin", x_data.as_slice(), 4096),
                ("a.sfv", sfv_x.as_slice(), 4096),
                ("b.sfv", sfv_x_wrong.as_slice(), 4096),
            ],
        );

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Failed,
            "{tag}: conflicting SFV CRCs must FAIL: stage_log={:?}",
            done.stage_log
        );
        assert!(
            done.fail_message.contains("SFV"),
            "{tag}: fail_message must mention SFV, got {:?}",
            done.fail_message
        );
        assert!(!done.published, "{tag}: failed job must not be published");
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{tag}: complete_dir must remain empty on failed job"
        );
        srv.abort();
    }

    // F3 (`o_cd` & `o_cdr`): NZB delivers two distinct files both named `x.bin` (`t1` and `t2`,
    // auto-deduped to `x.bin` and `x.1.bin`) + `release.sfv` listing `CD1\x.bin <crc(t1)>` and
    // `CD2\x.bin <crc(t2)>` in both orderings -> Completed with both files byte-exact.
    let t1 = test_deterministic_payload(0x5346_1903, 8 * 1024);
    let t2 = test_deterministic_payload(0x5346_1904, 8 * 1024);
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
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, bodies, _file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("x.bin", first_bytes, 4096),
                ("x.bin", second_bytes, 4096),
                ("release.sfv", sfv_cd.as_slice(), 4096),
            ],
        );

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: expected Completed for flattened multi-CD subpaths: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(
            done.fail_message.is_empty(),
            "{tag}: unexpected fail_message: {:?}",
            done.fail_message
        );
        assert!(done.published, "{tag}: completed job must be published");
        assert!(
            done.stage_log.iter().any(|s| {
                s.name == "Verify" && s.actions.iter().any(|a| a.contains("SFV verified"))
            }),
            "{tag}: expected Verify stage containing SFV verified, got {:?}",
            done.stage_log
        );
        let final_dir = done.final_dir.unwrap();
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
        srv.abort();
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

        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, bodies, _file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("x.bin", t1.as_slice(), 4096),
                ("release.sfv", sfv_cd_same_crc.as_slice(), 4096),
            ],
        );

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Failed,
            "{tag}: missing second CD copy with same CRC must FAIL: stage_log={:?}",
            done.stage_log
        );
        assert!(
            done.fail_message.contains("SFV"),
            "{tag}: fail_message must mention SFV, got {:?}",
            done.fail_message
        );
        assert!(!done.published, "{tag}: failed job must not be published");
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{tag}: complete_dir must remain empty on failed job"
        );
        srv.abort();
    }
}
