use super::*;

#[tokio::test]
async fn test_r4_damaged_duplicate_of_par2_verified_file_completes_and_different_content_fails() {
    use nzbrush_core::par2::create_par2_set;

    let x_data = test_deterministic_payload(0x5234_0001, 32 * 1024);
    let diff_data = test_deterministic_payload(0x5234_0002, 32 * 1024);

    // Subcase A (`r4`): NZB lists `x.bin` twice with different message-ids (`x.bin` + `x.1.bin`)
    // plus `x.par2` + `x.vol0+8.par2`. Copy 2 (`x.1.bin`) is missing segment 3; test both when
    // copy 1 is intact and when copy 1 also needs PAR2 repair. Only clean `x.bin` may publish
    // and damaged `x.1.bin` must be removed.
    for (tag, drop_copy1_seg0) in [("r4_copy1_intact", false), ("r4_copy1_repaired", true)] {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let x_path = src_dir.join("x.bin");
        std::fs::write(&x_path, &x_data).unwrap();
        let par2_files = create_par2_set(
            std::slice::from_ref(&x_path),
            &src_dir,
            "x",
            4096,
            &[(0, 8)],
        )
        .unwrap();
        let px = std::fs::read(&par2_files[0]).unwrap();
        let vx = std::fs::read(&par2_files[1]).unwrap();

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("x.bin", x_data.as_slice(), 4096),
                ("x.bin", x_data.as_slice(), 4096),
                ("x.par2", px.as_slice(), 4096),
                ("x.vol0+8.par2", vx.as_slice(), 4096),
            ],
        );
        if drop_copy1_seg0 {
            assert!(bodies.remove(&file_mids[0][0]).is_some());
        }
        // Drop segment 3 (index 2) of copy 2 (`x.1.bin`).
        assert!(bodies.remove(&file_mids[1][2]).is_some());

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data"),
            port,
            false,
        ))
        .unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("R4Dup_{tag}")),
                    pp: Some(PostProcessLevel::Delete),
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
            "{tag}: damaged duplicate of PAR2-verified x.bin must complete: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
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
        srv.abort();
    }

    // Subcase B (negative control): `x.bin` (`content_A`) is PAR2-verified, while `x.1.bin`
    // (`content_B`, genuinely different bytes colliding on name `x.bin`) is missing segment 3.
    // Must FAIL cleanly and NEVER delete/exempt different content!
    {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let x_path = src_dir.join("x.bin");
        std::fs::write(&x_path, &x_data).unwrap();
        let par2_files = create_par2_set(
            std::slice::from_ref(&x_path),
            &src_dir,
            "x",
            4096,
            &[(0, 8)],
        )
        .unwrap();
        let px = std::fs::read(&par2_files[0]).unwrap();
        let vx = std::fs::read(&par2_files[1]).unwrap();

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "r4_neg_diff",
            &[
                ("x.bin", x_data.as_slice(), 4096),
                ("x.bin", diff_data.as_slice(), 4096),
                ("x.par2", px.as_slice(), 4096),
                ("x.vol0+8.par2", vx.as_slice(), 4096),
            ],
        );
        assert!(bodies.remove(&file_mids[1][2]).is_some());

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "r4_neg_diff.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("R4NegDiff".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let failed = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            failed.status,
            JobStatus::Failed,
            "different-content damaged x.1.bin must FAIL: stage_log={:?}",
            failed.stage_log
        );
        assert!(!failed.published);
        assert!(
            failed.fail_message.contains("x.1.bin"),
            "fail_message must identify x.1.bin: {:?}",
            failed.fail_message
        );
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "nothing may publish to complete_dir on negative control failure"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_k16_uncovered_absent_obfuscated_data_file_fails_while_k22_absent_index_passes() {
    use nzbrush_core::par2::create_par2_set;

    // Subcase A (`k16`): fully obfuscated job with `k1a2s3d4` (`x.bin`), `p1o2i3u4` (`x.par2`),
    // `v1c2x3z4` (`x.vol0+8.par2`), plus uncovered 100%-missing `k5f6g7h8` (16 segments, 512 KiB).
    // Because set `x` already has index-only `p1o2i3u4`, `missing_obf_index_max_bytes` is empty
    // and `k16` MUST FAIL cleanly without silently losing `y`.
    {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let x_data = test_deterministic_payload(0x4B16_0001, 32 * 1024);
        let y_data = test_deterministic_payload(0x4B16_0002, 512 * 1024);
        let x_path = src_dir.join("x.bin");
        std::fs::write(&x_path, &x_data).unwrap();
        let par2_x = create_par2_set(
            std::slice::from_ref(&x_path),
            &src_dir,
            "x",
            4096,
            &[(0, 8)],
        )
        .unwrap();
        let px = std::fs::read(&par2_x[0]).unwrap();
        let vx = std::fs::read(&par2_x[1]).unwrap();

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "k16_obf_uncovered",
            &[
                ("k1a2s3d4", x_data.as_slice(), 4096),
                ("k5f6g7h8", y_data.as_slice(), 32 * 1024),
                ("p1o2i3u4", px.as_slice(), 4096),
                ("v1c2x3z4", vx.as_slice(), 4096),
            ],
        );
        assert_eq!(file_mids[1].len(), 16);
        for mid in &file_mids[1] {
            assert!(bodies.remove(mid).is_some());
        }

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "k16_obf_uncovered.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("K16ObfUncovered".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let failed = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            failed.status,
            JobStatus::Failed,
            "k16: 100%-missing uncovered obfuscated k5f6g7h8 must FAIL: stage_log={:?}",
            failed.stage_log
        );
        assert!(!failed.published);
        assert!(
            failed.fail_message.contains("k5f6g7h8"),
            "k16: fail_message must name k5f6g7h8: {:?}",
            failed.fail_message
        );
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "k16: nothing may be published to complete_dir"
        );
        srv.abort();
    }

    // Subcase B (`k22`): absent obfuscated index `p5o6i7u8` (1 seg, 430) with multiple
    // recovery-slice-bearing obfuscated volumes `v5..v8` and 1 damaged segment of `k5f6g7h8`.
    // Must still PASS cleanly and publish byte-exact `y.bin`.
    {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let y_data = test_deterministic_payload(0x4B22_0001, 32 * 1024);
        let y_path = src_dir.join("y.bin");
        std::fs::write(&y_path, &y_data).unwrap();
        let par2_y = create_par2_set(
            std::slice::from_ref(&y_path),
            &src_dir,
            "y",
            4096,
            &[(0, 2), (2, 2), (4, 2), (6, 2)],
        )
        .unwrap();
        assert_eq!(par2_y.len(), 5);
        let py = std::fs::read(&par2_y[0]).unwrap();
        let v5 = std::fs::read(&par2_y[1]).unwrap();
        let v6 = std::fs::read(&par2_y[2]).unwrap();
        let v7 = std::fs::read(&par2_y[3]).unwrap();
        let v8 = std::fs::read(&par2_y[4]).unwrap();

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "k22_multi_obf_vols",
            &[
                ("k5f6g7h8", y_data.as_slice(), 4096),
                ("p5o6i7u8", py.as_slice(), 4096),
                ("v5c6x7z8", v5.as_slice(), 4096),
                ("v6c7x8z9", v6.as_slice(), 4096),
                ("v7c8x9z0", v7.as_slice(), 4096),
                ("v8c9x0z1", v8.as_slice(), 4096),
            ],
        );
        // Drop 1 data segment of `k5f6g7h8` and ALL segments of index `p5o6i7u8`.
        assert!(bodies.remove(&file_mids[0][3]).is_some());
        for mid in &file_mids[1] {
            assert!(bodies.remove(mid).is_some());
        }

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data"),
            port,
            false,
        ))
        .unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "k22_multi_obf_vols.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("K22MultiObfVols".into()),
                    pp: Some(PostProcessLevel::Delete),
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
            "k22: absent obfuscated PAR2 index with v5..v8 must complete: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), y_data);
        for obf in ["p5o6i7u8", "v5c6x7z8", "v6c7x8z9", "v7c8x9z0", "v8c9x0z1"] {
            assert!(!final_dir.join(obf).exists());
        }
        srv.abort();
    }
}

#[tokio::test]
async fn test_u1_through_u5_reconstructed_spec_blocks_unrelated_missing_files_and_allows_match() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::par2::create_par2_set;

    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = test_deterministic_payload(0x5531_0001, 64 * 1024);
    let vol_names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();
    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let p1 = std::fs::read(&vols[0]).unwrap();
    let p2 = std::fs::read(&vols[1]).unwrap();
    let p3 = std::fs::read(&vols[2]).unwrap();
    let p4 = std::fs::read(&vols[3]).unwrap();

    // Enough recovery blocks to reconstruct the entire omitted `nr.part4.rar` from scratch.
    let slice_size = 4096u64;
    let p4_slices = p4.len().div_ceil(slice_size as usize) as u32;
    let par2_files =
        create_par2_set(&vols, &src_dir, "nr", slice_size, &[(0, p4_slices + 4)]).unwrap();
    let nr_par2 = std::fs::read(&par2_files[0]).unwrap();
    let nr_vol = std::fs::read(&par2_files[1]).unwrap();

    let small_jpg = test_deterministic_payload(0x5531_0002, 4 * 1024);
    let partial_jpg = test_deterministic_payload(0x5531_0003, 8 * 1024);
    let tiny_obf = test_deterministic_payload(0x5531_0004, 1024);
    let same_size_cover = test_deterministic_payload(0x5531_0005, p4.len());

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
        let tmp = tempfile::tempdir().unwrap();
        let mut fixture: Vec<(&str, &[u8], usize)> = vec![
            ("nr.part1.rar", p1.as_slice(), 4096),
            ("nr.part2.rar", p2.as_slice(), 4096),
            ("nr.part3.rar", p3.as_slice(), 4096),
            ("nr.par2", nr_par2.as_slice(), 4096),
            ("nr.vol0+8.par2", nr_vol.as_slice(), 4096),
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

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(tag, &fixture);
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

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        if expect_completed {
            assert_eq!(
                done.status,
                JobStatus::Completed,
                "{tag}: expected Completed: fail={:?}, stage_log={:?}",
                done.fail_message,
                done.stage_log
            );
            assert!(done.published);
            let final_dir = done.final_dir.unwrap();
            let bin_files: Vec<PathBuf> = std::fs::read_dir(&final_dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
                .collect();
            assert_eq!(
                bin_files.len(),
                1,
                "{tag}: expected 1 extracted .bin payload in {final_dir:?}, got {bin_files:?}"
            );
            assert_eq!(std::fs::read(&bin_files[0]).unwrap(), payload);
        } else {
            let expected_name = extra_name.unwrap().0;
            assert_eq!(
                done.status,
                JobStatus::Failed,
                "{tag}: expected Failed for unrelated {expected_name}: stage_log={:?}",
                done.stage_log
            );
            assert!(!done.published);
            assert!(
                done.fail_message.contains(expected_name),
                "{tag}: fail_message must identify {expected_name}: {:?}",
                done.fail_message
            );
            assert!(
                !complete_dir.exists()
                    || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
                "{tag}: nothing may publish to complete_dir"
            );
        }
        srv.abort();
    }
}

#[tokio::test]
async fn test_q1_q2_q3_q5_g4_rar5_rr_repair_pp_levels_and_uncovered_failures() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::rar_recovery::append_rar5_recovery_record;

    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = test_deterministic_payload(0x5131_0001, 64 * 1024);
    let vol_names: Vec<String> = (1..=4).map(|i| format!("rr.part{i}.rar")).collect();
    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    for v in &vols {
        append_rar5_recovery_record(v, 6).unwrap();
    }
    let v1 = std::fs::read(&vols[0]).unwrap();
    let v2 = std::fs::read(&vols[1]).unwrap();
    let v3 = std::fs::read(&vols[2]).unwrap();
    let v4 = std::fs::read(&vols[3]).unwrap();

    // Subcases `q1` (pp=Repair), `q2` (pp=Unpack), `q3` (pp=Delete):
    // 4-volume RAR5 with embedded RR, ZERO PAR2 files, segment 3 (index 2) of `rr.part2.rar` missing.
    for (tag, pp_level) in [
        ("q1_pp_repair", PostProcessLevel::Repair),
        ("q2_pp_unpack", PostProcessLevel::Unpack),
        ("q3_pp_delete", PostProcessLevel::Delete),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("rr.part1.rar", v1.as_slice(), 4096),
                ("rr.part2.rar", v2.as_slice(), 4096),
                ("rr.part3.rar", v3.as_slice(), 4096),
                ("rr.part4.rar", v4.as_slice(), 4096),
            ],
        );
        assert!(file_mids[1].len() >= 4);
        assert!(bodies.remove(&file_mids[1][2]).is_some());

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data"),
            port,
            true,
        ))
        .unwrap();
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
            "{tag}: RAR5 embedded RR must repair and complete at {pp_level:?}: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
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
                let bin_files: Vec<PathBuf> = std::fs::read_dir(&final_dir)
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
                    .collect();
                assert_eq!(
                    bin_files.len(),
                    1,
                    "{tag}: expected 1 extracted .bin payload in {final_dir:?}, got {bin_files:?}"
                );
                assert_eq!(std::fs::read(&bin_files[0]).unwrap(), payload);
                assert_eq!(std::fs::read(final_dir.join("rr.part2.rar")).unwrap(), v2);
            }
            PostProcessLevel::Delete => {
                let bin_files: Vec<PathBuf> = std::fs::read_dir(&final_dir)
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
                    .collect();
                assert_eq!(
                    bin_files.len(),
                    1,
                    "{tag}: expected 1 extracted .bin payload in {final_dir:?}, got {bin_files:?}"
                );
                assert_eq!(std::fs::read(&bin_files[0]).unwrap(), payload);
                assert!(!final_dir.join("rr.part2.rar").exists());
            }
            _ => unreachable!(),
        }
        srv.abort();
    }

    // Subcase `q5`: `pp=Repair` on `x.bin` with NO PAR2 and NO RAR RR, missing 1 segment -> MUST FAIL.
    {
        let tmp = tempfile::tempdir().unwrap();
        let x_data = test_deterministic_payload(0x5135_0001, 32 * 1024);
        let (nzb_xml, mut bodies, file_mids) =
            build_multi_seg_nzb_fixture("q5_no_rr_no_par2", &[("x.bin", x_data.as_slice(), 4096)]);
        assert!(bodies.remove(&file_mids[0][2]).is_some());

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "q5.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("Q5NoPar2NoRr".into()),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let failed = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(failed.status, JobStatus::Failed);
        assert!(!failed.published);
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none()
        );
        srv.abort();
    }

    // Subcase `g4`: uncovered `cover.jpg` missing 1 segment alongside PAR2-covered `x.bin` -> MUST FAIL.
    {
        let tmp = tempfile::tempdir().unwrap();
        let x_data = test_deterministic_payload(0x4734_0001, 32 * 1024);
        let cover_jpg = test_deterministic_payload(0x4734_0002, 16 * 1024);
        let x_path = src_dir.join("g4_x.bin");
        std::fs::write(&x_path, &x_data).unwrap();
        let par2_x = create_par2_set(
            std::slice::from_ref(&x_path),
            &src_dir,
            "g4_x",
            4096,
            &[(0, 8)],
        )
        .unwrap();
        let px = std::fs::read(&par2_x[0]).unwrap();
        let vx = std::fs::read(&par2_x[1]).unwrap();

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "g4_uncovered_cover_jpg",
            &[
                ("g4_x.bin", x_data.as_slice(), 4096),
                ("cover.jpg", cover_jpg.as_slice(), 4096),
                ("g4_x.par2", px.as_slice(), 4096),
                ("g4_x.vol0+8.par2", vx.as_slice(), 4096),
            ],
        );
        assert!(bodies.remove(&file_mids[1][1]).is_some());

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "g4.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("G4UncoveredCoverJpg".into()),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let failed = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            failed.status,
            JobStatus::Failed,
            "g4: uncovered damaged cover.jpg must FAIL: stage_log={:?}",
            failed.stage_log
        );
        assert!(!failed.published);
        assert!(
            failed.fail_message.contains("cover.jpg"),
            "g4: fail_message must identify cover.jpg: {:?}",
            failed.fail_message
        );
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none()
        );
        srv.abort();
    }

    // Subcase `g4_rr`: uncovered `cover.jpg` missing 1 segment alongside RAR5 RR volumes -> MUST FAIL.
    {
        let tmp = tempfile::tempdir().unwrap();
        let cover_jpg = test_deterministic_payload(0x4734_0003, 16 * 1024);
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "g4_rr_uncovered_cover_jpg",
            &[
                ("rr.part1.rar", v1.as_slice(), 4096),
                ("rr.part2.rar", v2.as_slice(), 4096),
                ("rr.part3.rar", v3.as_slice(), 4096),
                ("rr.part4.rar", v4.as_slice(), 4096),
                ("cover.jpg", cover_jpg.as_slice(), 4096),
            ],
        );
        assert!(bodies.remove(&file_mids[1][2]).is_some());
        assert!(bodies.remove(&file_mids[4][1]).is_some());

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "g4_rr.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("G4RrUncoveredCoverJpg".into()),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let failed = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(failed.status, JobStatus::Failed);
        assert!(!failed.published);
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none()
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_duplicate_rar_without_par2_download_continuation_and_fallback_d2_v1_through_v14_svd_mvd(
) {
    use nzbrush_core::archive::create_rar5_volumes;

    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // 4-volume RAR5 set with ZERO PAR2 files and ZERO embedded RR.
    let payload = test_deterministic_payload(0x4432_0001, 64 * 1024);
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

    // Two distinct single-volume RAR5 archives for svd4/svd5/svd6.
    let sv_dir_a = src_dir.join("sv_a");
    let sv_dir_b = src_dir.join("sv_b");
    std::fs::create_dir_all(&sv_dir_a).unwrap();
    std::fs::create_dir_all(&sv_dir_b).unwrap();
    let payload_a = test_deterministic_payload(0x5356_0001, 48 * 1024);
    let payload_b = test_deterministic_payload(0x5356_0002, 48 * 1024);
    let sv_a_vols = create_rar5_volumes(
        &[("payload_a.bin", payload_a.as_slice())],
        &sv_dir_a,
        &["pack.rar".to_string()],
        false,
        None,
    )
    .unwrap();
    let sv_b_vols = create_rar5_volumes(
        &[("payload_b.bin", payload_b.as_slice())],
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
    }

    // Success cases: intact duplicate sibling exists in the same NZB (NO PAR2, NO RAR RR).
    #[allow(clippy::type_complexity)]
    let success_cases: Vec<(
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
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            vec![DropSpec::Single(1, 2)],
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "d2_part2_first_holed_pp_unpack",
            PostProcessLevel::Unpack,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            vec![DropSpec::Single(1, 2)],
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "d2b_part2_second_holed",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            vec![DropSpec::Single(2, 2)],
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "v1_part2_first_seg0_missing",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            vec![DropSpec::Single(1, 0)],
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "v2_part1_first_seg0_missing",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            vec![DropSpec::Single(0, 0)],
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "v3_part3_first_seg0_missing",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            vec![DropSpec::Single(2, 0)],
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "v4_part4_first_seg0_missing",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            vec![DropSpec::Single(3, 0)],
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "v6_three_copies_first_two_holed",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            vec![DropSpec::Single(1, 1), DropSpec::Single(2, 2)],
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "v10_part1_second_seg0_missing",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            vec![DropSpec::Single(1, 0)],
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "v13_part2_second_seg0_missing",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            vec![DropSpec::Single(2, 0)],
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "mvd10_full_dup_set_part2_holed",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            vec![DropSpec::Single(1, 2)],
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "svd4_single_vol_first_holed",
            PostProcessLevel::Delete,
            vec![("pack.rar", sv_a.as_slice()), ("pack.rar", sv_a.as_slice())],
            vec![DropSpec::Single(0, 2)],
            "payload_a.bin",
            payload_a.as_slice(),
        ),
        (
            "svd5_single_vol_first_seg0_missing",
            PostProcessLevel::Delete,
            vec![("pack.rar", sv_a.as_slice()), ("pack.rar", sv_a.as_slice())],
            vec![DropSpec::Single(0, 0)],
            "payload_a.bin",
            payload_a.as_slice(),
        ),
    ];

    for (tag, pp_level, entries, drops, expected_name, expected_payload) in success_cases {
        let tmp = tempfile::tempdir().unwrap();
        let fixture_files: Vec<(&str, &[u8], usize)> = entries
            .iter()
            .map(|&(name, bytes)| (name, bytes, 4096))
            .collect();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(tag, &fixture_files);
        for drop in drops {
            match drop {
                DropSpec::Single(fidx, sidx) => {
                    assert!(
                        bodies.remove(&file_mids[fidx][sidx]).is_some(),
                        "{tag}: missing expected segment ({fidx}, {sidx})"
                    );
                }
            }
        }

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data"),
            port,
            true,
        ))
        .unwrap();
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
            "{tag}: expected Completed via intact dedup sibling: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        let bin_files: Vec<PathBuf> = std::fs::read_dir(&final_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
            .collect();
        assert_eq!(
            bin_files.len(),
            1,
            "{tag}: expected 1 extracted .bin file ({expected_name}) in {final_dir:?}, got {bin_files:?}"
        );
        assert_eq!(
            std::fs::read(&bin_files[0]).unwrap(),
            expected_payload,
            "{tag}: extracted payload must be byte-exact"
        );
        srv.abort();
    }

    // Full E2E absent-volume cases `v7`, `v8`, `v14`: ALL segments of one duplicate copy are
    // missing (absent primary or secondary volume on disk) while its dedup sibling is intact.
    // The download phase MUST continue into PostProc and PostProc MUST extract byte-exact!
    #[allow(clippy::type_complexity)]
    let absent_vol_cases: Vec<(&str, Vec<(&str, &[u8])>, usize, &str, &[u8])> = vec![
        (
            "v7_part2_first_all_missing",
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            1,
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "v8_part1_first_all_missing",
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            0,
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "v14_part2_second_all_missing",
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            2,
            "payload.bin",
            payload.as_slice(),
        ),
    ];
    for (tag, entries, absent_fidx, expected_name, expected_payload) in absent_vol_cases {
        let tmp = tempfile::tempdir().unwrap();
        let fixture_files: Vec<(&str, &[u8], usize)> = entries
            .iter()
            .map(|&(name, bytes)| (name, bytes, 4096))
            .collect();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(tag, &fixture_files);
        for mid in &file_mids[absent_fidx] {
            assert!(bodies.remove(mid).is_some());
        }

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data"),
            port,
            true,
        ))
        .unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Delete),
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
            "{tag}: absent duplicate volume must complete via intact dedup sibling: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        let bin_files: Vec<PathBuf> = std::fs::read_dir(&final_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
            .collect();
        assert_eq!(
            bin_files.len(),
            1,
            "{tag}: expected 1 extracted .bin file ({expected_name}) in {final_dir:?}, got {bin_files:?}"
        );
        assert_eq!(
            std::fs::read(&bin_files[0]).unwrap(),
            expected_payload,
            "{tag}: extracted payload must be byte-exact"
        );
        srv.abort();
    }

    // Failure case `v5`: BOTH copies of `nr.part2.rar` holed on different segments -> MUST FAIL
    // cleanly at download phase ("Download failed - Not on your server(s)").
    {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "v5_both_copies_holed",
            &[
                ("nr.part1.rar", v1.as_slice(), 4096),
                ("nr.part2.rar", v2.as_slice(), 4096),
                ("nr.part2.rar", v2.as_slice(), 4096),
                ("nr.part3.rar", v3.as_slice(), 4096),
                ("nr.part4.rar", v4.as_slice(), 4096),
            ],
        );
        assert!(bodies.remove(&file_mids[1][1]).is_some());
        assert!(bodies.remove(&file_mids[2][2]).is_some());

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "v5.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("Case_v5".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let failed = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            failed.status,
            JobStatus::Failed,
            "v5: both copies holed must FAIL: stage_log={:?}",
            failed.stage_log
        );
        assert_eq!(
            failed.fail_message,
            "Download failed - Not on your server(s)"
        );
        assert!(!failed.published);
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none()
        );
        srv.abort();
    }

    // Failure case `svd6`: two DISTINCT single-volume archives with the same filename
    // (`pack.rar` [A, seg0 missing] + `pack.rar` [B, intact]) -> MUST FAIL cleanly.
    {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "svd6_distinct_single_vol",
            &[
                ("pack.rar", sv_a.as_slice(), 4096),
                ("pack.rar", sv_b.as_slice(), 4096),
            ],
        );
        assert!(bodies.remove(&file_mids[0][0]).is_some());

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "svd6.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("Case_svd6".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let failed = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            failed.status,
            JobStatus::Failed,
            "svd6: distinct damaged single-volume archive must FAIL: stage_log={:?}",
            failed.stage_log
        );
        assert!(!failed.published);
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none()
        );
        srv.abort();
    }

    // Failure case: duplicate RAR without PAR2/RR at `pp=Download` (< Repair) MUST FAIL cleanly
    // instead of continuing into PostProc when repair/dedup recovery is disabled.
    {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "d2_pp_download_expect_fail",
            &[
                ("nr.part1.rar", v1.as_slice(), 4096),
                ("nr.part2.rar", v2.as_slice(), 4096),
                ("nr.part2.rar", v2.as_slice(), 4096),
                ("nr.part3.rar", v3.as_slice(), 4096),
                ("nr.part4.rar", v4.as_slice(), 4096),
            ],
        );
        assert!(bodies.remove(&file_mids[1][2]).is_some());

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "d2_pp_download.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("Case_d2_pp_download".into()),
                    pp: Some(PostProcessLevel::Download),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let failed = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(failed.status, JobStatus::Failed);
        assert_eq!(
            failed.fail_message,
            "Download failed - Not on your server(s)"
        );
        assert!(!failed.published);
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none()
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_q7_rr5_pp_download_fails_instead_of_publishing_damaged_rar() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::rar_recovery::append_rar5_recovery_record;

    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = test_deterministic_payload(0x5137_0001, 64 * 1024);
    let vol_names: Vec<String> = (1..=4).map(|i| format!("rr.part{i}.rar")).collect();
    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    for v in &vols {
        append_rar5_recovery_record(v, 6).unwrap();
    }
    let v1 = std::fs::read(&vols[0]).unwrap();
    let v2 = std::fs::read(&vols[1]).unwrap();
    let v3 = std::fs::read(&vols[2]).unwrap();
    let v4 = std::fs::read(&vols[3]).unwrap();

    // `q7`: 4-volume RAR5 with embedded RR, ZERO PAR2 files, 1 segment missing from `rr.part2.rar`,
    // `pp=Download` -> MUST FAIL instead of skipping Step 1 Repair and publishing a damaged RAR!
    let tmp = tempfile::tempdir().unwrap();
    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
        "q7_rr5_pp_download",
        &[
            ("rr.part1.rar", v1.as_slice(), 4096),
            ("rr.part2.rar", v2.as_slice(), 4096),
            ("rr.part3.rar", v3.as_slice(), 4096),
            ("rr.part4.rar", v4.as_slice(), 4096),
        ],
    );
    assert!(file_mids[1].len() >= 4);
    assert!(bodies.remove(&file_mids[1][2]).is_some());

    let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
    let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
    let complete_dir = cfg.complete_dir.clone();
    let engine = NzbEngine::new(cfg).unwrap();
    let nzo_id = engine
        .add_nzb_bytes(
            "q7.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("Case_q7_pp_download".into()),
                pp: Some(PostProcessLevel::Download),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    engine.run_until_idle().await.unwrap();
    let failed = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        failed.status,
        JobStatus::Failed,
        "q7: pp=Download with missing segment on RAR5 RR must FAIL instead of publishing damaged RAR: stage_log={:?}",
        failed.stage_log
    );
    assert_eq!(
        failed.fail_message,
        "Download failed - Not on your server(s)"
    );
    assert!(!failed.published);
    assert!(
        !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
        "q7: complete_dir must remain empty on failed download"
    );
    srv.abort();

    // `q7_obf`: obfuscated extensionless RAR5 with embedded RR + a trailing obfuscated file so
    // `uninspected_recovery_candidates` reaches the download final safety net (`download.rs`).
    // At `pp=Download`, the final safety net MUST also refuse embedded RR and FAIL cleanly.
    {
        let tmp_obf = tempfile::tempdir().unwrap();
        let (nzb_xml_obf, mut bodies_obf, file_mids_obf) = build_multi_seg_nzb_fixture(
            "q7_obf_rr5_pp_download",
            &[
                ("obf_alpha", v1.as_slice(), 4096),
                ("obf_beta", v2.as_slice(), 4096),
                ("obf_gamma", v3.as_slice(), 4096),
                ("obf_delta", v4.as_slice(), 4096),
            ],
        );
        assert!(bodies_obf.remove(&file_mids_obf[1][2]).is_some());

        let (port_obf, _reqs_obf, srv_obf) = spawn_obf_par2_mock_nntp(bodies_obf).await;
        let cfg_obf = make_obf_par2_test_config(&tmp_obf.path().join("data"), port_obf, true);
        let complete_dir_obf = cfg_obf.complete_dir.clone();
        let engine_obf = NzbEngine::new(cfg_obf).unwrap();
        let nzo_obf = engine_obf
            .add_nzb_bytes(
                "q7_obf.nzb",
                nzb_xml_obf.as_bytes(),
                AddJobOptions {
                    name: Some("Case_q7_obf_pp_download".into()),
                    pp: Some(PostProcessLevel::Download),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine_obf.run_until_idle().await.unwrap();
        let failed_obf = engine_obf.get_job(&nzo_obf).unwrap().unwrap();
        assert_eq!(
            failed_obf.status,
            JobStatus::Failed,
            "q7_obf: pp=Download final safety net must reject RAR5 RR instead of publishing damaged archive: stage_log={:?}",
            failed_obf.stage_log
        );
        assert_eq!(
            failed_obf.fail_message,
            "Download failed - Not on your server(s)"
        );
        assert!(!failed_obf.published);
        assert!(
            !complete_dir_obf.exists()
                || std::fs::read_dir(&complete_dir_obf)
                    .unwrap()
                    .next()
                    .is_none()
        );
        srv_obf.abort();
    }
}

#[tokio::test]
async fn test_d2_unpack_replaces_damaged_duplicate_rar_volume_without_publishing_hole() {
    use nzbrush_core::archive::create_rar5_volumes;

    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // 4-volume RAR5 set with NO PAR2 files and NO embedded recovery record.
    let payload = test_deterministic_payload(0x4432_1701, 64 * 1024);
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

    // Case B (`d2@Unpack`): damaged `nr.part2.rar` + intact duplicate `nr.part2.1.rar` ->
    // `nr.part2.1.rar` must replace damaged `nr.part2.rar` before publish so no 4 KiB zero hole
    // is published and no stray `nr.part2.1.rar` remains.
    // Case A (`d2_reverse@Unpack`): intact `nr.part2.rar` + damaged `nr.part2.1.rar` ->
    // damaged `nr.part2.1.rar` must be removed before publish (exercised with Direct Unpack both
    // enabled and disabled so PostProc `archive_source_files` contains `nr.part2.1.rar`).
    let cases: Vec<(
        &str,
        &str,  // NZB filename of the 3rd entry (`nr.part2.1.rar` or duplicate `nr.part2.rar`)
        usize, // file index whose segment returns 430 (1 = primary, 2 = duplicate)
        usize, // segment index to drop (0 = seg 1 / leading hole, 1 = seg 2 / middle hole)
        bool,  // cfg.direct_unpack
    )> = vec![
        ("d2_unpack_mid_hole", "nr.part2.1.rar", 1, 1, true),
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
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("nr.part1.rar", v1.as_slice(), 4096),
                ("nr.part2.rar", v2.as_slice(), 4096),
                (dup_nzb_name, v2.as_slice(), 4096),
                ("nr.part3.rar", v3.as_slice(), 4096),
                ("nr.part4.rar", v4.as_slice(), 4096),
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

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
        cfg.direct_unpack = direct_unpack;
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Unpack),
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
            "{tag}: expected Completed at pp=Unpack: fail={:?}, stage_log={:?}",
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
        srv.abort();
    }
}
