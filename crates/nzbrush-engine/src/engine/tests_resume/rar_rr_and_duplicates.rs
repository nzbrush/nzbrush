use super::*;
use nzbrush_core::archive::create_rar5_volumes;
use nzbrush_core::par2::create_par2_set;
use nzbrush_core::rar_recovery::append_rar5_recovery_record;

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

fn make_rar5_4vol_set(
    src_dir: &Path,
    stem: &str,
    payload_seed: u64,
    with_rr: bool,
) -> (Vec<u8>, Vec<PathBuf>, [Vec<u8>; 4]) {
    std::fs::create_dir_all(src_dir).unwrap();
    let payload = deterministic_payload(payload_seed, 64 * 1024);
    let vol_names: Vec<String> = (1..=4).map(|i| format!("{stem}.part{i}.rar")).collect();
    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    if with_rr {
        for v in &vols {
            append_rar5_recovery_record(v, 6).unwrap();
        }
    }
    let bytes = [
        std::fs::read(&vols[0]).unwrap(),
        std::fs::read(&vols[1]).unwrap(),
        std::fs::read(&vols[2]).unwrap(),
        std::fs::read(&vols[3]).unwrap(),
    ];
    (payload, vols, bytes)
}

async fn run_job_with_bodies(
    bodies: HashMap<String, Vec<u8>>,
    serial: bool,
    direct_unpack: Option<bool>,
    nzb_filename: &str,
    nzb_xml: &str,
    job_name: &str,
    pp: PostProcessLevel,
) -> (TestEngine, String) {
    let srv = MockNntpTestServer::spawn(bodies).await;
    let mut builder = TestEngine::builder().default_pp(PostProcessLevel::Delete);
    builder = if serial {
        builder.serial_server(&srv)
    } else {
        builder.server(&srv, 2)
    };
    if let Some(du) = direct_unpack {
        builder = builder.direct_unpack(du);
    }
    let engine = builder.build();
    let nzo_id = engine
        .add_simple_and_run_idle(nzb_filename, nzb_xml, job_name, pp)
        .await;
    (engine, nzo_id)
}

fn assert_failed_with_empty_complete_dir(
    engine: &TestEngine,
    nzo_id: &str,
    ctx: &str,
) -> JobRecord {
    let failed = engine.assert_failed(nzo_id);
    assert!(!failed.published, "{ctx}: failed job must not be published");
    let complete_dir = engine.complete_dir();
    assert!(
        !complete_dir.exists() || std::fs::read_dir(complete_dir).unwrap().next().is_none(),
        "{ctx}: nothing may publish to complete_dir"
    );
    failed
}

fn assert_single_bin_in_dir(final_dir: &Path, expected_payload: &[u8], ctx: &str) {
    let bin_files: Vec<PathBuf> = std::fs::read_dir(final_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
        .collect();
    assert_eq!(
        bin_files.len(),
        1,
        "{ctx}: expected 1 extracted .bin file in {final_dir:?}, got {bin_files:?}"
    );
    assert_eq!(
        std::fs::read(&bin_files[0]).unwrap(),
        expected_payload,
        "{ctx}: extracted payload must be byte-exact"
    );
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
    // plus `x.par2` + `x.vol0+8.par2`. Copy 2 (`x.1.bin`) is missing segment 3; test both when
    // copy 1 is intact and when copy 1 also needs PAR2 repair. Only clean `x.bin` may publish
    // and damaged `x.1.bin` must be removed.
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

    // Subcase B (negative control): `x.bin` (`content_A`) is PAR2-verified, while `x.1.bin`
    // (`content_B`, genuinely different bytes colliding on name `x.bin`) is missing segment 3.
    // Must FAIL cleanly and NEVER delete/exempt different content!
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
    let failed = assert_failed_with_empty_complete_dir(&engine, &nzo_id, "r4_neg_diff");
    assert!(
        failed.fail_message.contains("x.1.bin"),
        "fail_message must identify x.1.bin: {:?}",
        failed.fail_message
    );
}

#[tokio::test]
async fn test_k16_uncovered_absent_obfuscated_data_file_fails_while_k22_absent_index_passes() {
    // Subcase A (`k16`): fully obfuscated job with `k1a2s3d4` (`x.bin`), `p1o2i3u4` (`x.par2`),
    // `v1c2x3z4` (`x.vol0+8.par2`), plus uncovered 100%-missing `k5f6g7h8` (16 segments, 512 KiB).
    // Because set `x` already has index-only `p1o2i3u4`, `missing_obf_index_max_bytes` is empty
    // and `k16` MUST FAIL cleanly without silently losing `y`.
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
        for mid in &file_mids[1] {
            assert!(bodies.remove(mid).is_some());
        }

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
        let failed = assert_failed_with_empty_complete_dir(&engine, &nzo_id, "k16");
        assert!(
            failed.fail_message.contains("k5f6g7h8"),
            "k16: fail_message must name k5f6g7h8: {:?}",
            failed.fail_message
        );
    }

    // Subcase B (`k22`): absent obfuscated index `p5o6i7u8` (1 seg, 430) with multiple
    // recovery-slice-bearing obfuscated volumes `v5..v8` and 1 damaged segment of `k5f6g7h8`.
    // Must still PASS cleanly and publish byte-exact `y.bin`.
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

        let (nzb_xml, mut bodies, file_mids) = build_yenc_nzb(
            "k22_multi_obf_vols",
            &[
                ("k5f6g7h8", &y_data, 4096),
                ("p5o6i7u8", &par2_y[0], 4096),
                ("v5c6x7z8", &par2_y[1], 4096),
                ("v6c7x8z9", &par2_y[2], 4096),
                ("v7c8x9z0", &par2_y[3], 4096),
                ("v8c9x0z1", &par2_y[4], 4096),
            ],
        );
        // Drop 1 data segment of `k5f6g7h8` and ALL segments of index `p5o6i7u8`.
        assert!(bodies.remove(&file_mids[0][3]).is_some());
        for mid in &file_mids[1] {
            assert!(bodies.remove(mid).is_some());
        }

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
    let (payload, vols, [p1, p2, p3, p4]) = make_rar5_4vol_set(&src_dir, "nr", 0x5531_0001, false);

    // Enough recovery blocks to reconstruct the entire omitted `nr.part4.rar` from scratch.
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

    let cases = [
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
    ];

    for (tag, extra, expect_completed) in cases {
        let mut fixture: Vec<(&str, &[u8], usize)> = vec![
            ("nr.part1.rar", &p1, 4096),
            ("nr.part2.rar", &p2, 4096),
            ("nr.part3.rar", &p3, 4096),
            ("nr.par2", &nr_par2, 4096),
            ("nr.vol0+8.par2", &nr_vol, 4096),
        ];
        let extra_name = match extra {
            ExtraKind::None => None,
            ExtraKind::AllMissing(name, bytes) => {
                fixture.push((name, bytes, 4096));
                Some((name, true))
            }
            ExtraKind::PartialMissing(name, bytes) => {
                fixture.push((name, bytes, 4096));
                Some((name, false))
            }
        };

        let (nzb_xml, mut bodies, file_mids) = build_yenc_nzb(tag, &fixture);
        if let Some((_, drop_all)) = extra_name {
            let extra_mids = file_mids.last().unwrap();
            if drop_all {
                for mid in extra_mids {
                    assert!(bodies.remove(mid).is_some());
                }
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
            assert_single_bin_in_dir(&final_dir, &payload, tag);
        } else {
            let expected_name = extra_name.unwrap().0;
            let failed = assert_failed_with_empty_complete_dir(&engine, &nzo_id, tag);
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
    let (payload, _vols, [v1, v2, v3, v4]) = make_rar5_4vol_set(&src_dir, "rr", 0x5131_0001, true);

    // Subcases `q1` (pp=Repair), `q2` (pp=Unpack), `q3` (pp=Delete):
    // 4-volume RAR5 with embedded RR, ZERO PAR2 files, segment 3 (index 2) of `rr.part2.rar` missing.
    for (tag, pp_level) in [
        ("q1_pp_repair", PostProcessLevel::Repair),
        ("q2_pp_unpack", PostProcessLevel::Unpack),
        ("q3_pp_delete", PostProcessLevel::Delete),
    ] {
        let (nzb_xml, mut bodies, file_mids) = build_yenc_nzb(
            tag,
            &[
                ("rr.part1.rar", &v1, 4096),
                ("rr.part2.rar", &v2, 4096),
                ("rr.part3.rar", &v3, 4096),
                ("rr.part4.rar", &v4, 4096),
            ],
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
        match pp_level {
            PostProcessLevel::Repair => {
                assert_eq!(std::fs::read(final_dir.join("rr.part1.rar")).unwrap(), v1);
                assert_eq!(
                    std::fs::read(final_dir.join("rr.part2.rar")).unwrap(),
                    v2,
                    "q1: repaired rr.part2.rar must be published byte-exact"
                );
                assert_eq!(std::fs::read(final_dir.join("rr.part3.rar")).unwrap(), v3);
                assert_eq!(std::fs::read(final_dir.join("rr.part4.rar")).unwrap(), v4);
                assert!(
                    !final_dir.join("payload.bin").exists(),
                    "q1: pp=Repair must not unpack archive"
                );
                let slog = serde_json::to_string(&done.stage_log).unwrap();
                assert!(
                    slog.contains("RAR5 RR"),
                    "q1: stage log must record RAR5 RR repair: {slog}"
                );
            }
            PostProcessLevel::Unpack => {
                assert_single_bin_in_dir(&final_dir, &payload, tag);
                assert_eq!(std::fs::read(final_dir.join("rr.part2.rar")).unwrap(), v2);
            }
            PostProcessLevel::Delete => {
                assert_single_bin_in_dir(&final_dir, &payload, tag);
                assert!(!final_dir.join("rr.part2.rar").exists());
            }
            _ => unreachable!(),
        }
    }

    // Subcase `q5`: `pp=Repair` on `x.bin` with NO PAR2 and NO RAR RR, missing 1 segment -> MUST FAIL.
    {
        let x_data = deterministic_payload(0x5135_0001, 32 * 1024);
        let (nzb_xml, bodies) = NzbFixtureBuilder::new("q5_no_rr_no_par2")
            .add_file(NzbFileSpec::new("x.bin", &x_data, 4096).drop_articles(&[2]))
            .build()
            .into_xml_and_bodies();
        let (engine, nzo_id) = run_job_with_bodies(
            bodies,
            true,
            None,
            "q5.nzb",
            &nzb_xml,
            "Q5NoPar2NoRr",
            PostProcessLevel::Repair,
        )
        .await;
        assert_failed_with_empty_complete_dir(&engine, &nzo_id, "q5");
    }

    // Subcase `g4`: uncovered `cover.jpg` missing 1 segment alongside PAR2-covered `x.bin` -> MUST FAIL.
    {
        let x_data = deterministic_payload(0x4734_0001, 32 * 1024);
        let cover_jpg = deterministic_payload(0x4734_0002, 16 * 1024);
        let par2_x =
            make_par2_bytes_for_files(&src_dir, &[("g4_x.bin", &x_data)], "g4_x", &[(0, 8)]);
        let (nzb_xml, bodies) = NzbFixtureBuilder::new("g4_uncovered_cover_jpg")
            .file("g4_x.bin", &x_data, 4096)
            .add_file(NzbFileSpec::new("cover.jpg", &cover_jpg, 4096).drop_articles(&[1]))
            .file("g4_x.par2", &par2_x[0], 4096)
            .file("g4_x.vol0+8.par2", &par2_x[1], 4096)
            .build()
            .into_xml_and_bodies();
        let (engine, nzo_id) = run_job_with_bodies(
            bodies,
            false,
            None,
            "g4.nzb",
            &nzb_xml,
            "G4UncoveredCoverJpg",
            PostProcessLevel::Repair,
        )
        .await;
        let failed = assert_failed_with_empty_complete_dir(&engine, &nzo_id, "g4");
        assert!(
            failed.fail_message.contains("cover.jpg"),
            "g4: fail_message must identify cover.jpg: {:?}",
            failed.fail_message
        );
    }

    // Subcase `g4_rr`: uncovered `cover.jpg` missing 1 segment alongside RAR5 RR volumes -> MUST FAIL.
    {
        let cover_jpg = deterministic_payload(0x4734_0003, 16 * 1024);
        let (nzb_xml, bodies) = NzbFixtureBuilder::new("g4_rr_uncovered_cover_jpg")
            .file("rr.part1.rar", &v1, 4096)
            .add_file(NzbFileSpec::new("rr.part2.rar", &v2, 4096).drop_articles(&[2]))
            .file("rr.part3.rar", &v3, 4096)
            .file("rr.part4.rar", &v4, 4096)
            .add_file(NzbFileSpec::new("cover.jpg", &cover_jpg, 4096).drop_articles(&[1]))
            .build()
            .into_xml_and_bodies();
        let (engine, nzo_id) = run_job_with_bodies(
            bodies,
            true,
            None,
            "g4_rr.nzb",
            &nzb_xml,
            "G4RrUncoveredCoverJpg",
            PostProcessLevel::Repair,
        )
        .await;
        assert_failed_with_empty_complete_dir(&engine, &nzo_id, "g4_rr");
    }
}

#[tokio::test]
async fn test_duplicate_rar_without_par2_download_continuation_and_fallback_d2_v1_through_v14_svd_mvd(
) {
    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");

    // 4-volume RAR5 set with ZERO PAR2 files and ZERO embedded RR.
    let (payload, _vols, [v1, v2, v3, v4]) = make_rar5_4vol_set(&src_dir, "nr", 0x4432_0001, false);

    // Two distinct single-volume RAR5 archives for svd4/svd5/svd6.
    let sv_dir_a = src_dir.join("sv_a");
    let sv_dir_b = src_dir.join("sv_b");
    std::fs::create_dir_all(&sv_dir_a).unwrap();
    std::fs::create_dir_all(&sv_dir_b).unwrap();
    let payload_a = deterministic_payload(0x5356_0001, 48 * 1024);
    let payload_b = deterministic_payload(0x5356_0002, 48 * 1024);
    let sv_a_vols = create_rar5_volumes(
        &[("payload_a.bin", &payload_a)],
        &sv_dir_a,
        &["pack.rar".to_string()],
        false,
        None,
    )
    .unwrap();
    let sv_b_vols = create_rar5_volumes(
        &[("payload_b.bin", &payload_b)],
        &sv_dir_b,
        &["pack.rar".to_string()],
        false,
        None,
    )
    .unwrap();
    let sv_a = std::fs::read(&sv_a_vols[0]).unwrap();
    let sv_b = std::fs::read(&sv_b_vols[0]).unwrap();

    enum DropSpec {
        Single(usize, usize),
        All(usize),
    }

    let dup_part2 = || {
        vec![
            ("nr.part1.rar", v1.as_slice()),
            ("nr.part2.rar", v2.as_slice()),
            ("nr.part2.rar", v2.as_slice()),
            ("nr.part3.rar", v3.as_slice()),
            ("nr.part4.rar", v4.as_slice()),
        ]
    };
    let dup_part1 = || {
        vec![
            ("nr.part1.rar", v1.as_slice()),
            ("nr.part1.rar", v1.as_slice()),
            ("nr.part2.rar", v2.as_slice()),
            ("nr.part3.rar", v3.as_slice()),
            ("nr.part4.rar", v4.as_slice()),
        ]
    };

    // Success & absent-volume cases: intact duplicate sibling exists in the same NZB (NO PAR2, NO RAR RR).
    #[allow(clippy::type_complexity)]
    let pass_cases: Vec<(
        &str,
        PostProcessLevel,
        Vec<(&str, &[u8])>,
        Vec<DropSpec>,
        &str,
        &[u8],
    )> = vec![
        (
            "d2_part2_first_holed",
            PostProcessLevel::Delete,
            dup_part2(),
            vec![DropSpec::Single(1, 2)],
            "payload.bin",
            &payload,
        ),
        (
            "d2_part2_first_holed_pp_unpack",
            PostProcessLevel::Unpack,
            dup_part2(),
            vec![DropSpec::Single(1, 2)],
            "payload.bin",
            &payload,
        ),
        (
            "d2b_part2_second_holed",
            PostProcessLevel::Delete,
            dup_part2(),
            vec![DropSpec::Single(2, 2)],
            "payload.bin",
            &payload,
        ),
        (
            "v1_part2_first_seg0_missing",
            PostProcessLevel::Delete,
            dup_part2(),
            vec![DropSpec::Single(1, 0)],
            "payload.bin",
            &payload,
        ),
        (
            "v2_part1_first_seg0_missing",
            PostProcessLevel::Delete,
            dup_part1(),
            vec![DropSpec::Single(0, 0)],
            "payload.bin",
            &payload,
        ),
        (
            "v3_part3_first_seg0_missing",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", &v1),
                ("nr.part2.rar", &v2),
                ("nr.part3.rar", &v3),
                ("nr.part3.rar", &v3),
                ("nr.part4.rar", &v4),
            ],
            vec![DropSpec::Single(2, 0)],
            "payload.bin",
            &payload,
        ),
        (
            "v4_part4_first_seg0_missing",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", &v1),
                ("nr.part2.rar", &v2),
                ("nr.part3.rar", &v3),
                ("nr.part4.rar", &v4),
                ("nr.part4.rar", &v4),
            ],
            vec![DropSpec::Single(3, 0)],
            "payload.bin",
            &payload,
        ),
        (
            "v6_three_copies_first_two_holed",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", &v1),
                ("nr.part2.rar", &v2),
                ("nr.part2.rar", &v2),
                ("nr.part2.rar", &v2),
                ("nr.part3.rar", &v3),
                ("nr.part4.rar", &v4),
            ],
            vec![DropSpec::Single(1, 1), DropSpec::Single(2, 2)],
            "payload.bin",
            &payload,
        ),
        (
            "v10_part1_second_seg0_missing",
            PostProcessLevel::Delete,
            dup_part1(),
            vec![DropSpec::Single(1, 0)],
            "payload.bin",
            &payload,
        ),
        (
            "v13_part2_second_seg0_missing",
            PostProcessLevel::Delete,
            dup_part2(),
            vec![DropSpec::Single(2, 0)],
            "payload.bin",
            &payload,
        ),
        (
            "mvd10_full_dup_set_part2_holed",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", &v1),
                ("nr.part2.rar", &v2),
                ("nr.part3.rar", &v3),
                ("nr.part4.rar", &v4),
                ("nr.part1.rar", &v1),
                ("nr.part2.rar", &v2),
                ("nr.part3.rar", &v3),
                ("nr.part4.rar", &v4),
            ],
            vec![DropSpec::Single(1, 2)],
            "payload.bin",
            &payload,
        ),
        (
            "svd4_single_vol_first_holed",
            PostProcessLevel::Delete,
            vec![("pack.rar", &sv_a), ("pack.rar", &sv_a)],
            vec![DropSpec::Single(0, 2)],
            "payload_a.bin",
            &payload_a,
        ),
        (
            "svd5_single_vol_first_seg0_missing",
            PostProcessLevel::Delete,
            vec![("pack.rar", &sv_a), ("pack.rar", &sv_a)],
            vec![DropSpec::Single(0, 0)],
            "payload_a.bin",
            &payload_a,
        ),
        // Full E2E absent-volume cases `v7`, `v8`, `v14`: ALL segments of one duplicate copy missing.
        (
            "v7_part2_first_all_missing",
            PostProcessLevel::Delete,
            dup_part2(),
            vec![DropSpec::All(1)],
            "payload.bin",
            &payload,
        ),
        (
            "v8_part1_first_all_missing",
            PostProcessLevel::Delete,
            dup_part1(),
            vec![DropSpec::All(0)],
            "payload.bin",
            &payload,
        ),
        (
            "v14_part2_second_all_missing",
            PostProcessLevel::Delete,
            dup_part2(),
            vec![DropSpec::All(2)],
            "payload.bin",
            &payload,
        ),
    ];

    for (tag, pp_level, entries, drops, expected_name, expected_payload) in pass_cases {
        let fixture_files: Vec<(&str, &[u8], usize)> = entries
            .iter()
            .map(|&(name, bytes)| (name, bytes, 4096))
            .collect();
        let (nzb_xml, mut bodies, file_mids) = build_yenc_nzb(tag, &fixture_files);
        for drop in drops {
            match drop {
                DropSpec::Single(fidx, sidx) => {
                    assert!(
                        bodies.remove(&file_mids[fidx][sidx]).is_some(),
                        "{tag}: missing expected segment ({fidx}, {sidx})"
                    );
                }
                DropSpec::All(fidx) => {
                    for mid in &file_mids[fidx] {
                        assert!(bodies.remove(mid).is_some());
                    }
                }
            }
        }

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
        assert_single_bin_in_dir(
            &final_dir,
            expected_payload,
            &format!("{tag} ({expected_name})"),
        );
    }

    // Failure cases:
    // - `v5`: BOTH copies of `nr.part2.rar` holed on different segments -> download phase FAIL.
    // - `svd6`: two DISTINCT single-volume archives with the same filename -> FAIL cleanly.
    // - `d2_pp_download`: duplicate RAR without PAR2/RR at `pp=Download` (< Repair) -> download phase FAIL.
    #[allow(clippy::type_complexity)]
    let fail_cases: Vec<(
        &str,
        PostProcessLevel,
        Vec<(&str, &[u8])>,
        Vec<(usize, usize)>,
        Option<&str>,
    )> = vec![
        (
            "v5_both_copies_holed",
            PostProcessLevel::Delete,
            dup_part2(),
            vec![(1, 1), (2, 2)],
            Some("Download failed - Not on your server(s)"),
        ),
        (
            "svd6_distinct_single_vol",
            PostProcessLevel::Delete,
            vec![("pack.rar", &sv_a), ("pack.rar", &sv_b)],
            vec![(0, 0)],
            None,
        ),
        (
            "d2_pp_download_expect_fail",
            PostProcessLevel::Download,
            dup_part2(),
            vec![(1, 2)],
            Some("Download failed - Not on your server(s)"),
        ),
    ];

    for (tag, pp_level, entries, drops, expected_fail_msg) in fail_cases {
        let fixture_files: Vec<(&str, &[u8], usize)> = entries
            .iter()
            .map(|&(name, bytes)| (name, bytes, 4096))
            .collect();
        let (nzb_xml, mut bodies, file_mids) = build_yenc_nzb(tag, &fixture_files);
        for (fidx, sidx) in drops {
            assert!(bodies.remove(&file_mids[fidx][sidx]).is_some());
        }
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
        let failed = assert_failed_with_empty_complete_dir(&engine, &nzo_id, tag);
        if let Some(msg) = expected_fail_msg {
            assert_eq!(failed.fail_message, msg, "{tag}: unexpected fail_message");
        }
    }
}

#[tokio::test]
async fn test_q7_rr5_pp_download_fails_instead_of_publishing_damaged_rar() {
    let tmp_src = tempfile::tempdir().unwrap();
    let (_payload, _vols, [v1, v2, v3, v4]) =
        make_rar5_4vol_set(&tmp_src.path().join("src"), "rr", 0x5137_0001, true);

    // `q7` (named RAR5 with embedded RR) & `q7_obf` (obfuscated extensionless RAR5 with embedded RR
    // reaching `uninspected_recovery_candidates` in `download.rs`): 1 segment missing from volume 2
    // at `pp=Download` -> MUST FAIL instead of skipping Step 1 Repair and publishing a damaged RAR!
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
        let (nzb_xml, mut bodies, file_mids) = build_yenc_nzb(
            tag,
            &[
                (names[0], &v1, 4096),
                (names[1], &v2, 4096),
                (names[2], &v3, 4096),
                (names[3], &v4, 4096),
            ],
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
        let failed = assert_failed_with_empty_complete_dir(&engine, &nzo_id, tag);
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
        make_rar5_4vol_set(&tmp_src.path().join("src"), "nr", 0x4432_1701, false);

    // Case B (`d2@Unpack`): damaged `nr.part2.rar` + intact duplicate `nr.part2.1.rar` ->
    // `nr.part2.1.rar` must replace damaged `nr.part2.rar` before publish so no 4 KiB zero hole
    // is published and no stray `nr.part2.1.rar` remains.
    // Case A (`d2_reverse@Unpack`): intact `nr.part2.rar` + damaged `nr.part2.1.rar` ->
    // damaged `nr.part2.1.rar` must be removed before publish (exercised with Direct Unpack both
    // enabled and disabled so PostProc `archive_source_files` contains `nr.part2.1.rar`).
    let cases = [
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
    ];

    for (tag, dup_nzb_name, drop_fidx, drop_sidx, direct_unpack) in cases {
        let (nzb_xml, mut bodies, file_mids) = build_yenc_nzb(
            tag,
            &[
                ("nr.part1.rar", &v1, 4096),
                ("nr.part2.rar", &v2, 4096),
                (dup_nzb_name, &v2, 4096),
                ("nr.part3.rar", &v3, 4096),
                ("nr.part4.rar", &v4, 4096),
            ],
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
        assert_single_bin_in_dir(&final_dir, &payload, tag);

        for (vol_name, expected_bytes) in [
            ("nr.part1.rar", &v1),
            ("nr.part2.rar", &v2),
            ("nr.part3.rar", &v3),
            ("nr.part4.rar", &v4),
        ] {
            assert_eq!(
                std::fs::read(final_dir.join(vol_name)).unwrap(),
                *expected_bytes,
                "{tag}: published {vol_name} must match intact original volume byte-for-byte (no 4 KiB hole)"
            );
        }
        assert!(
            !final_dir.join("nr.part2.1.rar").exists(),
            "{tag}: published dir must NOT contain stray nr.part2.1.rar"
        );
        let mut published_rars: Vec<String> = std::fs::read_dir(&final_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".rar"))
            .collect();
        published_rars.sort();
        assert_eq!(
            published_rars,
            vec![
                "nr.part1.rar",
                "nr.part2.rar",
                "nr.part3.rar",
                "nr.part4.rar",
            ],
            "{tag}: published dir must contain only the 4 canonical intact RAR volumes"
        );
    }
}
