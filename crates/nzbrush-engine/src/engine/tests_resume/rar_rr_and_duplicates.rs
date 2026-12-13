use super::*;
use nzbrush_core::archive::create_rar5_volumes;
use nzbrush_core::par2::create_par2_set;

fn make_par2_bytes_for_files(
    src_dir: &Path,
    files: &[(&str, &[u8])],
    stem: &str,
    vols: &[(u32, u32)],
) -> Vec<Vec<u8>> {
    std::fs::create_dir_all(src_dir).unwrap();
    let paths: Vec<PathBuf> = files
        .iter()
        .map(|&(name, bytes)| {
            let p = src_dir.join(name);
            std::fs::write(&p, bytes).unwrap();
            p
        })
        .collect();
    create_par2_set(&paths, src_dir, stem, 4096, vols)
        .unwrap()
        .into_iter()
        .map(|p| std::fs::read(p).unwrap())
        .collect()
}

#[tokio::test]
async fn test_r4_damaged_duplicate_of_par2_verified_file_completes_and_different_content_fails() {
    let x_data = deterministic_payload(0x5234_0001, 32 * 1024);
    let diff_data = deterministic_payload(0x5234_0002, 32 * 1024);
    let tmp_src = tempfile::tempdir().unwrap();
    let par2_files = make_par2_bytes_for_files(
        &tmp_src.path().join("src"),
        &[("x.bin", &x_data)],
        "x",
        &[(0, 8)],
    );
    let (px, vx) = (&par2_files[0], &par2_files[1]);

    // Subcase A (`r4`): NZB lists `x.bin` twice with different message-ids (`x.bin` + `x.1.bin`)
    // plus `x.par2` + `x.vol0+8.par2`. Copy 2 (`x.1.bin`) is missing segment 3.
    for (tag, drop_copy1_seg0) in [("r4_copy1_intact", false), ("r4_copy1_repaired", true)] {
        let mut copy1 = NzbFileSpec::new("x.bin", &x_data, 4096);
        if drop_copy1_seg0 {
            copy1 = copy1.drop_articles(&[0]);
        }
        let (nzb_xml, bodies) = NzbFixtureBuilder::new(tag)
            .add_file(copy1)
            .add_file(NzbFileSpec::new("x.bin", &x_data, 4096).drop_articles(&[2]))
            .file("x.par2", px, 4096)
            .file("x.vol0+8.par2", vx, 4096)
            .build()
            .into_xml_and_bodies();

        let (engine, nzo_id) = run_job_with_bodies(
            bodies,
            false,
            None,
            &format!("{tag}.nzb"),
            &nzb_xml,
            &format!("R4Dup_{tag}"),
            PostProcessLevel::Delete,
        )
        .await;
        let (done, final_dir) = engine.assert_published(&nzo_id);
        assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_data);
        assert!(
            !final_dir.join("x.1.bin").exists(),
            "{tag}: damaged duplicate x.1.bin must be removed and never published"
        );
        let slog = serde_json::to_string(&done.stage_log).unwrap();
        assert!(
            slog.contains("Removed damaged duplicate 'x.1.bin'"),
            "{tag}: stage log should record removal of damaged duplicate: {slog}"
        );
    }

    // Subcase B (negative control): `x.1.bin` has genuinely different bytes colliding on `x.bin`.
    let (nzb_xml, bodies) = NzbFixtureBuilder::new("r4_neg_diff")
        .file("x.bin", &x_data, 4096)
        .add_file(NzbFileSpec::new("x.bin", &diff_data, 4096).drop_articles(&[2]))
        .file("x.par2", px, 4096)
        .file("x.vol0+8.par2", vx, 4096)
        .build()
        .into_xml_and_bodies();
    let (engine, nzo_id) = run_job_with_bodies(
        bodies,
        false,
        None,
        "r4_neg_diff.nzb",
        &nzb_xml,
        "R4NegDiff",
        PostProcessLevel::Delete,
    )
    .await;
    let failed = assert_failed_empty_complete(&engine, &nzo_id, "r4_neg_diff");
    assert!(
        failed.fail_message.contains("x.1.bin"),
        "fail_message must identify x.1.bin: {:?}",
        failed.fail_message
    );
}

#[tokio::test]
async fn test_k16_uncovered_absent_obfuscated_data_file_fails_while_k22_absent_index_passes() {
    // Subcase A (`k16`): uncovered 100%-missing `k5f6g7h8` (16 segments, 512 KiB) MUST FAIL.
    {
        let tmp = tempfile::tempdir().unwrap();
        let x_data = deterministic_payload(0x4B16_0001, 32 * 1024);
        let y_data = deterministic_payload(0x4B16_0002, 512 * 1024);
        let par2_x = make_par2_bytes_for_files(
            &tmp.path().join("src"),
            &[("x.bin", &x_data)],
            "x",
            &[(0, 8)],
        );
        let (nzb_xml, mut bodies, file_mids) = build_yenc_nzb(
            "k16_obf_uncovered",
            &[
                ("k1a2s3d4", &x_data, 4096),
                ("k5f6g7h8", &y_data, 32 * 1024),
                ("p1o2i3u4", &par2_x[0], 4096),
                ("v1c2x3z4", &par2_x[1], 4096),
            ],
        );
        assert_eq!(file_mids[1].len(), 16);
        drop_all_file_mids(&mut bodies, &file_mids[1]);

        let (engine, nzo_id) = run_job_with_bodies(
            bodies,
            false,
            None,
            "k16_obf_uncovered.nzb",
            &nzb_xml,
            "K16ObfUncovered",
            PostProcessLevel::Delete,
        )
        .await;
        let failed = assert_failed_empty_complete(&engine, &nzo_id, "k16");
        assert!(
            failed.fail_message.contains("k5f6g7h8"),
            "k16: fail_message must name k5f6g7h8: {:?}",
            failed.fail_message
        );
    }

    // Subcase B (`k22`): absent obfuscated index `p5o6i7u8` with recovery volumes `v5..v8` PASSES.
    {
        let tmp = tempfile::tempdir().unwrap();
        let y_data = deterministic_payload(0x4B22_0001, 32 * 1024);
        let par2_y = make_par2_bytes_for_files(
            &tmp.path().join("src"),
            &[("y.bin", &y_data)],
            "y",
            &[(0, 2), (2, 2), (4, 2), (6, 2)],
        );
        assert_eq!(par2_y.len(), 5);

        let (nzb_xml, mut bodies, file_mids) = build_fixed_seg_nzb(
            "k22_multi_obf_vols",
            &[
                ("k5f6g7h8", &y_data),
                ("p5o6i7u8", &par2_y[0]),
                ("v5c6x7z8", &par2_y[1]),
                ("v6c7x8z9", &par2_y[2]),
                ("v7c8x9z0", &par2_y[3]),
                ("v8c9x0z1", &par2_y[4]),
            ],
            4096,
        );
        assert!(bodies.remove(&file_mids[0][3]).is_some());
        drop_all_file_mids(&mut bodies, &file_mids[1]);

        let (engine, nzo_id) = run_job_with_bodies(
            bodies,
            false,
            None,
            "k22_multi_obf_vols.nzb",
            &nzb_xml,
            "K22MultiObfVols",
            PostProcessLevel::Delete,
        )
        .await;
        let (_done, final_dir) = engine.assert_published(&nzo_id);
        assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), y_data);
        for obf in ["p5o6i7u8", "v5c6x7z8", "v6c7x8z9", "v7c8x9z0", "v8c9x0z1"] {
            assert!(!final_dir.join(obf).exists());
        }
    }
}

#[tokio::test]
async fn test_u1_through_u5_reconstructed_spec_blocks_unrelated_missing_files_and_allows_match() {
    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    let (payload, vols, [p1, p2, p3, p4]) =
        make_rar5_4vol_set_in(&src_dir, "nr", 0x5531_0001, false);

    let slice_size = 4096u64;
    let p4_slices = p4.len().div_ceil(slice_size as usize) as u32;
    let par2_files =
        create_par2_set(&vols, &src_dir, "nr", slice_size, &[(0, p4_slices + 4)]).unwrap();
    let nr_par2 = std::fs::read(&par2_files[0]).unwrap();
    let nr_vol = std::fs::read(&par2_files[1]).unwrap();

    let small_jpg = deterministic_payload(0x5531_0002, 4 * 1024);
    let partial_jpg = deterministic_payload(0x5531_0003, 8 * 1024);
    let tiny_obf = deterministic_payload(0x5531_0004, 1024);
    let same_size_cover = deterministic_payload(0x5531_0005, p4.len());

    enum ExtraKind<'a> {
        None,
        AllMissing(&'a str, &'a [u8]),
        PartialMissing(&'a str, &'a [u8]),
    }

    for (tag, extra, expect_completed) in [
        (
            "u1_absent_y_jpg",
            ExtraKind::AllMissing("y.jpg", &small_jpg),
            false,
        ),
        ("u2_omitted_part4_only", ExtraKind::None, true),
        (
            "u3_partial_y_jpg",
            ExtraKind::PartialMissing("y.jpg", &partial_jpg),
            false,
        ),
        (
            "u4_absent_obf_wrong_size",
            ExtraKind::AllMissing("deadbeef", &tiny_obf),
            false,
        ),
        (
            "u5_absent_cover_jpg_same_size",
            ExtraKind::AllMissing("cover.jpg", &same_size_cover),
            false,
        ),
        (
            "u_obf_matching_size",
            ExtraKind::AllMissing("k5f6g7h8", &p4),
            true,
        ),
    ] {
        let mut fixture: Vec<(&str, &[u8])> = vec![
            ("nr.part1.rar", &p1),
            ("nr.part2.rar", &p2),
            ("nr.part3.rar", &p3),
            ("nr.par2", &nr_par2),
            ("nr.vol0+8.par2", &nr_vol),
        ];
        let extra_name = match extra {
            ExtraKind::None => None,
            ExtraKind::AllMissing(name, bytes) => {
                fixture.push((name, bytes));
                Some((name, true))
            }
            ExtraKind::PartialMissing(name, bytes) => {
                fixture.push((name, bytes));
                Some((name, false))
            }
        };

        let (nzb_xml, mut bodies, file_mids) = build_fixed_seg_nzb(tag, &fixture, 4096);
        if let Some((_, drop_all)) = extra_name {
            let extra_mids = file_mids.last().unwrap();
            if drop_all {
                drop_all_file_mids(&mut bodies, extra_mids);
            } else {
                assert!(bodies.remove(&extra_mids[0]).is_some());
            }
        }

        let (engine, nzo_id) = run_job_with_bodies(
            bodies,
            false,
            None,
            &format!("{tag}.nzb"),
            &nzb_xml,
            &format!("Case_{tag}"),
            PostProcessLevel::Delete,
        )
        .await;
        if expect_completed {
            let (_done, final_dir) = engine.assert_published(&nzo_id);
            assert_single_extracted_bin(&final_dir, &payload, tag);
        } else {
            let expected_name = extra_name.unwrap().0;
            let failed = assert_failed_empty_complete(&engine, &nzo_id, tag);
            assert!(
                failed.fail_message.contains(expected_name),
                "{tag}: fail_message must identify {expected_name}: {:?}",
                failed.fail_message
            );
        }
    }
}

#[tokio::test]
async fn test_q1_q2_q3_q5_g4_rar5_rr_repair_pp_levels_and_uncovered_failures() {
    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    let (payload, _vols, [v1, v2, v3, v4]) =
        make_rar5_4vol_set_in(&src_dir, "rr", 0x5131_0001, true);

    // Subcases `q1` (pp=Repair), `q2` (pp=Unpack), `q3` (pp=Delete):
    for (tag, pp_level) in [
        ("q1_pp_repair", PostProcessLevel::Repair),
        ("q2_pp_unpack", PostProcessLevel::Unpack),
        ("q3_pp_delete", PostProcessLevel::Delete),
    ] {
        let (nzb_xml, mut bodies, file_mids) = build_fixed_seg_nzb(
            tag,
            &[
                ("rr.part1.rar", &v1),
                ("rr.part2.rar", &v2),
                ("rr.part3.rar", &v3),
                ("rr.part4.rar", &v4),
            ],
            4096,
        );
        assert!(file_mids[1].len() >= 4);
        assert!(bodies.remove(&file_mids[1][2]).is_some());

        let (engine, nzo_id) = run_job_with_bodies(
            bodies,
            true,
            None,
            &format!("{tag}.nzb"),
            &nzb_xml,
            &format!("Case_{tag}"),
            pp_level,
        )
        .await;
        let (done, final_dir) = engine.assert_published(&nzo_id);
        assert_rar5_4vol_published_for_pp_with_stem(
            tag,
            &final_dir,
            "rr",
            pp_level,
            &[&v1, &v2, &v3, &v4],
            &payload,
        );
        if pp_level == PostProcessLevel::Repair {
            let slog = serde_json::to_string(&done.stage_log).unwrap();
            assert!(
                slog.contains("RAR5 RR"),
                "q1: stage log must record RAR5 RR repair: {slog}"
            );
        }
    }

    // Subcases `q5`, `g4`, `g4_rr`: uncovered missing segments MUST FAIL at `pp=Repair`.
    let q5_x = deterministic_payload(0x5135_0001, 32 * 1024);
    let g4_x = deterministic_payload(0x4734_0001, 32 * 1024);
    let g4_cover = deterministic_payload(0x4734_0002, 16 * 1024);
    let g4_rr_cover = deterministic_payload(0x4734_0003, 16 * 1024);
    let par2_x = make_par2_bytes_for_files(&src_dir, &[("g4_x.bin", &g4_x)], "g4_x", &[(0, 8)]);

    for (ctx, serial, nzb_name, job_name, expected_target, built) in [
        (
            "q5",
            true,
            "q5.nzb",
            "Q5NoPar2NoRr",
            None,
            NzbFixtureBuilder::new("q5_no_rr_no_par2")
                .add_file(NzbFileSpec::new("x.bin", &q5_x, 4096).drop_articles(&[2]))
                .build(),
        ),
        (
            "g4",
            false,
            "g4.nzb",
            "G4UncoveredCoverJpg",
            Some("cover.jpg"),
            NzbFixtureBuilder::new("g4_uncovered_cover_jpg")
                .file("g4_x.bin", &g4_x, 4096)
                .add_file(NzbFileSpec::new("cover.jpg", &g4_cover, 4096).drop_articles(&[1]))
                .file("g4_x.par2", &par2_x[0], 4096)
                .file("g4_x.vol0+8.par2", &par2_x[1], 4096)
                .build(),
        ),
        (
            "g4_rr",
            true,
            "g4_rr.nzb",
            "G4RrUncoveredCoverJpg",
            None,
            NzbFixtureBuilder::new("g4_rr_uncovered_cover_jpg")
                .file("rr.part1.rar", &v1, 4096)
                .add_file(NzbFileSpec::new("rr.part2.rar", &v2, 4096).drop_articles(&[2]))
                .file("rr.part3.rar", &v3, 4096)
                .file("rr.part4.rar", &v4, 4096)
                .add_file(NzbFileSpec::new("cover.jpg", &g4_rr_cover, 4096).drop_articles(&[1]))
                .build(),
        ),
    ] {
        let (nzb_xml, bodies) = built.into_xml_and_bodies();
        let (engine, nzo_id) = run_job_with_bodies(
            bodies,
            serial,
            None,
            nzb_name,
            &nzb_xml,
            job_name,
            PostProcessLevel::Repair,
        )
        .await;
        let failed = assert_failed_empty_complete(&engine, &nzo_id, ctx);
        if let Some(target) = expected_target {
            assert!(
                failed.fail_message.contains(target),
                "{ctx}: fail_message must identify {target}: {:?}",
                failed.fail_message
            );
        }
    }
}

#[tokio::test]
async fn test_duplicate_rar_without_par2_download_continuation_and_fallback_d2_v1_through_v14_svd_mvd(
) {
    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    let (payload, _vols, [v1, v2, v3, v4]) =
        make_rar5_4vol_set_in(&src_dir, "nr", 0x4432_0001, false);

    let make_single_vol = |sub: &str, seed: u64, entry: &str| -> (Vec<u8>, Vec<u8>) {
        let dir = src_dir.join(sub);
        std::fs::create_dir_all(&dir).unwrap();
        let data = deterministic_payload(seed, 48 * 1024);
        let vols = create_rar5_volumes(
            &[(entry, &data)],
            &dir,
            &["pack.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        (data, std::fs::read(&vols[0]).unwrap())
    };
    let (payload_a, sv_a) = make_single_vol("sv_a", 0x5356_0001, "payload_a.bin");
    let (_payload_b, sv_b) = make_single_vol("sv_b", 0x5356_0002, "payload_b.bin");

    #[derive(Clone, Copy)]
    enum DropSpec {
        Single(usize, usize),
        All(usize),
    }

    let dup_part2: &[(&str, &[u8])] = &[
        ("nr.part1.rar", &v1),
        ("nr.part2.rar", &v2),
        ("nr.part2.rar", &v2),
        ("nr.part3.rar", &v3),
        ("nr.part4.rar", &v4),
    ];
    let dup_part1: &[(&str, &[u8])] = &[
        ("nr.part1.rar", &v1),
        ("nr.part1.rar", &v1),
        ("nr.part2.rar", &v2),
        ("nr.part3.rar", &v3),
        ("nr.part4.rar", &v4),
    ];

    let apply_drops = |tag: &str,
                       bodies: &mut HashMap<String, Vec<u8>>,
                       mids: &[Vec<String>],
                       drops: &[DropSpec]| {
        for &drop in drops {
            match drop {
                DropSpec::Single(fidx, sidx) => {
                    assert!(
                        bodies.remove(&mids[fidx][sidx]).is_some(),
                        "{tag}: missing expected segment ({fidx}, {sidx})"
                    );
                }
                DropSpec::All(fidx) => drop_all_file_mids(bodies, &mids[fidx]),
            }
        }
    };

    #[allow(clippy::type_complexity)]
    let pass_cases: &[(
        &str,
        PostProcessLevel,
        &[(&str, &[u8])],
        &[DropSpec],
        &str,
        &[u8],
    )] = &[
        (
            "d2_part2_first_holed",
            PostProcessLevel::Delete,
            dup_part2,
            &[DropSpec::Single(1, 2)],
            "payload.bin",
            &payload,
        ),
        (
            "d2_part2_first_holed_pp_unpack",
            PostProcessLevel::Unpack,
            dup_part2,
            &[DropSpec::Single(1, 2)],
            "payload.bin",
            &payload,
        ),
        (
            "d2b_part2_second_holed",
            PostProcessLevel::Delete,
            dup_part2,
            &[DropSpec::Single(2, 2)],
            "payload.bin",
            &payload,
        ),
        (
            "v1_part2_first_seg0_missing",
            PostProcessLevel::Delete,
            dup_part2,
            &[DropSpec::Single(1, 0)],
            "payload.bin",
            &payload,
        ),
        (
            "v2_part1_first_seg0_missing",
            PostProcessLevel::Delete,
            dup_part1,
            &[DropSpec::Single(0, 0)],
            "payload.bin",
            &payload,
        ),
        (
            "v3_part3_first_seg0_missing",
            PostProcessLevel::Delete,
            &[
                ("nr.part1.rar", &v1),
                ("nr.part2.rar", &v2),
                ("nr.part3.rar", &v3),
                ("nr.part3.rar", &v3),
                ("nr.part4.rar", &v4),
            ],
            &[DropSpec::Single(2, 0)],
            "payload.bin",
            &payload,
        ),
        (
            "v4_part4_first_seg0_missing",
            PostProcessLevel::Delete,
            &[
                ("nr.part1.rar", &v1),
                ("nr.part2.rar", &v2),
                ("nr.part3.rar", &v3),
                ("nr.part4.rar", &v4),
                ("nr.part4.rar", &v4),
            ],
            &[DropSpec::Single(3, 0)],
            "payload.bin",
            &payload,
        ),
        (
            "v6_three_copies_first_two_holed",
            PostProcessLevel::Delete,
            &[
                ("nr.part1.rar", &v1),
                ("nr.part2.rar", &v2),
                ("nr.part2.rar", &v2),
                ("nr.part2.rar", &v2),
                ("nr.part3.rar", &v3),
                ("nr.part4.rar", &v4),
            ],
            &[DropSpec::Single(1, 1), DropSpec::Single(2, 2)],
            "payload.bin",
            &payload,
        ),
        (
            "v10_part1_second_seg0_missing",
            PostProcessLevel::Delete,
            dup_part1,
            &[DropSpec::Single(1, 0)],
            "payload.bin",
            &payload,
        ),
        (
            "v13_part2_second_seg0_missing",
            PostProcessLevel::Delete,
            dup_part2,
            &[DropSpec::Single(2, 0)],
            "payload.bin",
            &payload,
        ),
        (
            "mvd10_full_dup_set_part2_holed",
            PostProcessLevel::Delete,
            &[
                ("nr.part1.rar", &v1),
                ("nr.part2.rar", &v2),
                ("nr.part3.rar", &v3),
                ("nr.part4.rar", &v4),
                ("nr.part1.rar", &v1),
                ("nr.part2.rar", &v2),
                ("nr.part3.rar", &v3),
                ("nr.part4.rar", &v4),
            ],
            &[DropSpec::Single(1, 2)],
            "payload.bin",
            &payload,
        ),
        (
            "svd4_single_vol_first_holed",
            PostProcessLevel::Delete,
            &[("pack.rar", &sv_a), ("pack.rar", &sv_a)],
            &[DropSpec::Single(0, 2)],
            "payload_a.bin",
            &payload_a,
        ),
        (
            "svd5_single_vol_first_seg0_missing",
            PostProcessLevel::Delete,
            &[("pack.rar", &sv_a), ("pack.rar", &sv_a)],
            &[DropSpec::Single(0, 0)],
            "payload_a.bin",
            &payload_a,
        ),
        (
            "v7_part2_first_all_missing",
            PostProcessLevel::Delete,
            dup_part2,
            &[DropSpec::All(1)],
            "payload.bin",
            &payload,
        ),
        (
            "v8_part1_first_all_missing",
            PostProcessLevel::Delete,
            dup_part1,
            &[DropSpec::All(0)],
            "payload.bin",
            &payload,
        ),
        (
            "v14_part2_second_all_missing",
            PostProcessLevel::Delete,
            dup_part2,
            &[DropSpec::All(2)],
            "payload.bin",
            &payload,
        ),
    ];

    for &(tag, pp_level, entries, drops, expected_name, expected_payload) in pass_cases {
        let (nzb_xml, mut bodies, file_mids) = build_fixed_seg_nzb(tag, entries, 4096);
        apply_drops(tag, &mut bodies, &file_mids, drops);
        let (engine, nzo_id) = run_job_with_bodies(
            bodies,
            true,
            None,
            &format!("{tag}.nzb"),
            &nzb_xml,
            &format!("Case_{tag}"),
            pp_level,
        )
        .await;
        let (_done, final_dir) = engine.assert_published(&nzo_id);
        assert_single_extracted_bin(
            &final_dir,
            expected_payload,
            &format!("{tag} ({expected_name})"),
        );
    }

    #[allow(clippy::type_complexity)]
    let fail_cases: &[(
        &str,
        PostProcessLevel,
        &[(&str, &[u8])],
        &[DropSpec],
        Option<&str>,
    )] = &[
        (
            "v5_both_copies_holed",
            PostProcessLevel::Delete,
            dup_part2,
            &[DropSpec::Single(1, 1), DropSpec::Single(2, 2)],
            Some("Download failed - Not on your server(s)"),
        ),
        (
            "svd6_distinct_single_vol",
            PostProcessLevel::Delete,
            &[("pack.rar", &sv_a), ("pack.rar", &sv_b)],
            &[DropSpec::Single(0, 0)],
            None,
        ),
        (
            "d2_pp_download_expect_fail",
            PostProcessLevel::Download,
            dup_part2,
            &[DropSpec::Single(1, 2)],
            Some("Download failed - Not on your server(s)"),
        ),
    ];

    for &(tag, pp_level, entries, drops, expected_fail_msg) in fail_cases {
        let (nzb_xml, mut bodies, file_mids) = build_fixed_seg_nzb(tag, entries, 4096);
        apply_drops(tag, &mut bodies, &file_mids, drops);
        let (engine, nzo_id) = run_job_with_bodies(
            bodies,
            true,
            None,
            &format!("{tag}.nzb"),
            &nzb_xml,
            &format!("Case_{tag}"),
            pp_level,
        )
        .await;
        let failed = assert_failed_empty_complete(&engine, &nzo_id, tag);
        if let Some(msg) = expected_fail_msg {
            assert_eq!(failed.fail_message, msg, "{tag}: unexpected fail_message");
        }
    }
}

#[tokio::test]
async fn test_q7_rr5_pp_download_fails_instead_of_publishing_damaged_rar() {
    let tmp_src = tempfile::tempdir().unwrap();
    let (_payload, _vols, [v1, v2, v3, v4]) =
        make_rar5_4vol_set_in(&tmp_src.path().join("src"), "rr", 0x5137_0001, true);

    for (tag, names) in [
        (
            "q7_rr5_pp_download",
            [
                "rr.part1.rar",
                "rr.part2.rar",
                "rr.part3.rar",
                "rr.part4.rar",
            ],
        ),
        (
            "q7_obf_rr5_pp_download",
            ["obf_alpha", "obf_beta", "obf_gamma", "obf_delta"],
        ),
    ] {
        let (nzb_xml, mut bodies, file_mids) = build_fixed_seg_nzb(
            tag,
            &[
                (names[0], &v1),
                (names[1], &v2),
                (names[2], &v3),
                (names[3], &v4),
            ],
            4096,
        );
        assert!(file_mids[1].len() >= 4);
        assert!(bodies.remove(&file_mids[1][2]).is_some());

        let (engine, nzo_id) = run_job_with_bodies(
            bodies,
            true,
            None,
            &format!("{tag}.nzb"),
            &nzb_xml,
            &format!("Case_{tag}"),
            PostProcessLevel::Download,
        )
        .await;
        let failed = assert_failed_empty_complete(&engine, &nzo_id, tag);
        assert_eq!(
            failed.fail_message, "Download failed - Not on your server(s)",
            "{tag}: unexpected fail_message"
        );
    }
}

#[tokio::test]
async fn test_d2_unpack_replaces_damaged_duplicate_rar_volume_without_publishing_hole() {
    let tmp_src = tempfile::tempdir().unwrap();
    let (payload, _vols, [v1, v2, v3, v4]) =
        make_rar5_4vol_set_in(&tmp_src.path().join("src"), "nr", 0x4432_1701, false);

    for (tag, dup_nzb_name, drop_fidx, drop_sidx, direct_unpack) in [
        ("d2_unpack_mid_hole", "nr.part2.1.rar", 1usize, 1usize, true),
        ("d2_unpack_seg0_hole", "nr.part2.1.rar", 1, 0, true),
        (
            "d2_unpack_same_name_dup_mid_hole",
            "nr.part2.rar",
            1,
            1,
            false,
        ),
        (
            "d2_reverse_unpack_mid_hole_du_on",
            "nr.part2.1.rar",
            2,
            1,
            true,
        ),
        (
            "d2_reverse_unpack_mid_hole_du_off",
            "nr.part2.1.rar",
            2,
            1,
            false,
        ),
        (
            "d2_reverse_unpack_seg0_hole_du_off",
            "nr.part2.1.rar",
            2,
            0,
            false,
        ),
    ] {
        let (nzb_xml, mut bodies, file_mids) = build_fixed_seg_nzb(
            tag,
            &[
                ("nr.part1.rar", &v1),
                ("nr.part2.rar", &v2),
                (dup_nzb_name, &v2),
                ("nr.part3.rar", &v3),
                ("nr.part4.rar", &v4),
            ],
            4096,
        );
        assert!(
            file_mids[drop_fidx].len() >= 3,
            "{tag}: expected >= 3 segments in file {drop_fidx} so dropping seg {drop_sidx} leaves a 4 KiB hole"
        );
        assert!(
            bodies.remove(&file_mids[drop_fidx][drop_sidx]).is_some(),
            "{tag}: missing expected segment ({drop_fidx}, {drop_sidx})"
        );

        let (engine, nzo_id) = run_job_with_bodies(
            bodies,
            true,
            Some(direct_unpack),
            &format!("{tag}.nzb"),
            &nzb_xml,
            &format!("Case_{tag}"),
            PostProcessLevel::Unpack,
        )
        .await;
        let (_done, final_dir) = engine.assert_published(&nzo_id);
        assert_rar5_4vol_published_for_pp(
            tag,
            &final_dir,
            PostProcessLevel::Unpack,
            &[&v1, &v2, &v3, &v4],
            &payload,
        );
    }
}
