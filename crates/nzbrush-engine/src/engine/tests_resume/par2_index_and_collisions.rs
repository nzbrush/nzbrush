use super::*;

#[tokio::test]
async fn test_missing_par2_index_multiset_named_bootstraps_deferred_vol_and_repairs() {
    use nzbrush_core::par2::create_par2_set;

    // Repro k1 / iso i8 / vhdx i8:
    // Two independent named PAR2 sets (`x` and `y`). `x` is fully intact with `x.par2` and
    // deferred `x.vol0+8.par2`. `y.bin` is missing 1 segment, `y.par2` is missing (430), and
    // `y.vol0+8.par2` is deferred during download.
    // PostProc must bootstrap ONLY `y.vol0+8.par2` (never touching `x.vol0+8.par2`), discover
    // `y`'s PAR2 set, repair `y.bin` byte-exact, clean up `.par2` under Delete PP, and complete.
    let tmp = tempfile::tempdir().unwrap();
    let src_x = tmp.path().join("src_x");
    let src_y = tmp.path().join("src_y");
    std::fs::create_dir_all(&src_x).unwrap();
    std::fs::create_dir_all(&src_y).unwrap();

    let x_data = test_deterministic_payload(0x4B31_0001, 32 * 1024);
    let y_data = test_deterministic_payload(0x4B31_0002, 32 * 1024);
    let x_path = src_x.join("x.bin");
    let y_path = src_y.join("y.bin");
    std::fs::write(&x_path, &x_data).unwrap();
    std::fs::write(&y_path, &y_data).unwrap();

    let par2_x =
        create_par2_set(std::slice::from_ref(&x_path), &src_x, "x", 4096, &[(0, 8)]).unwrap();
    let par2_y =
        create_par2_set(std::slice::from_ref(&y_path), &src_y, "y", 4096, &[(0, 8)]).unwrap();
    let px = std::fs::read(&par2_x[0]).unwrap();
    let vx = std::fs::read(&par2_x[1]).unwrap();
    let py = std::fs::read(&par2_y[0]).unwrap();
    let vy = std::fs::read(&par2_y[1]).unwrap();

    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
        "k1_multiset_missing_idx",
        &[
            ("x.bin", x_data.as_slice(), 4096),
            ("x.par2", px.as_slice(), 4096),
            ("x.vol0+8.par2", vx.as_slice(), 4096),
            ("y.bin", y_data.as_slice(), 4096),
            ("y.par2", py.as_slice(), 4096),
            ("y.vol0+8.par2", vy.as_slice(), 4096),
        ],
    );
    // Drop segment 4 (index 3) of `y.bin` and ALL segments of `y.par2`.
    assert!(bodies.remove(&file_mids[3][3]).is_some());
    for mid in &file_mids[4] {
        assert!(bodies.remove(mid).is_some());
    }

    let (port, requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
    let engine = NzbEngine::new(make_obf_par2_test_config(
        &tmp.path().join("data"),
        port,
        false,
    ))
    .unwrap();

    let nzo_id = engine
        .add_nzb_bytes(
            "k1_multiset_missing_idx.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("K1MultisetMissingIdx".into()),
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
        "k1 must bootstrap y.vol0+8.par2, repair y.bin, and complete: fail_message={:?}, stage_log={:?}",
        done.fail_message,
        done.stage_log
    );
    assert!(done.fail_message.is_empty());
    assert!(
        done.warnings.is_empty(),
        "unexpected warnings: {:?}",
        done.warnings
    );
    assert!(done.published);

    let final_dir = done.final_dir.unwrap();
    assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_data);
    assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), y_data);
    assert!(!final_dir.join("x.par2").exists());
    assert!(!final_dir.join("x.vol0+8.par2").exists());
    assert!(!final_dir.join("y.par2").exists());
    assert!(!final_dir.join("y.vol0+8.par2").exists());

    let reqs = requested.lock().clone();
    for mid in &file_mids[2] {
        assert!(
            !reqs.contains(mid),
            "covered stem x must NOT spuriously fetch x.vol0+8.par2 ({mid})"
        );
    }
    assert!(
        file_mids[5].iter().all(|mid| reqs.contains(mid)),
        "uncovered stem y must bootstrap y.vol0+8.par2"
    );
    let slog = serde_json::to_string(&done.stage_log).unwrap();
    assert!(
        slog.contains("PAR2 missing-index bootstrap"),
        "stage log must document missing-index bootstrap: {slog}"
    );
    srv.abort();
}

#[tokio::test]
async fn test_missing_par2_index_multiset_obfuscated_repairs_without_false_gate_failure() {
    use nzbrush_core::par2::create_par2_set;

    // Repro k3:
    // Two independent fully obfuscated extensionless PAR2 sets. `p5o6i7u8` (set y's index)
    // is 100% missing (430, never written to disk, `is_par2 == false` in DB because of its
    // obfuscated extensionless name), `k5f6g7h8` (`y.bin`) is missing 1 segment, and `v5c6x7z8`
    // (`y.vol0+8.par2`) is intact.
    // The completeness gate must NOT falsely fail on absent `p5o6i7u8`, and both `x.bin` and
    // `y.bin` must be repaired/renamed and published byte-exact.
    let tmp = tempfile::tempdir().unwrap();
    let src_x = tmp.path().join("src_x");
    let src_y = tmp.path().join("src_y");
    std::fs::create_dir_all(&src_x).unwrap();
    std::fs::create_dir_all(&src_y).unwrap();

    let x_data = test_deterministic_payload(0x4B33_0001, 32 * 1024);
    let y_data = test_deterministic_payload(0x4B33_0002, 32 * 1024);
    let x_path = src_x.join("x.bin");
    let y_path = src_y.join("y.bin");
    std::fs::write(&x_path, &x_data).unwrap();
    std::fs::write(&y_path, &y_data).unwrap();

    let par2_x =
        create_par2_set(std::slice::from_ref(&x_path), &src_x, "x", 4096, &[(0, 8)]).unwrap();
    let par2_y =
        create_par2_set(std::slice::from_ref(&y_path), &src_y, "y", 4096, &[(0, 8)]).unwrap();
    let px = std::fs::read(&par2_x[0]).unwrap();
    let vx = std::fs::read(&par2_x[1]).unwrap();
    let py = std::fs::read(&par2_y[0]).unwrap();
    let vy = std::fs::read(&par2_y[1]).unwrap();

    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
        "k3_multiset_obf",
        &[
            ("k1a2s3d4", x_data.as_slice(), 4096),
            ("k5f6g7h8", y_data.as_slice(), 4096),
            ("p1o2i3u4", px.as_slice(), 4096),
            ("v1c2x3z4", vx.as_slice(), 4096),
            ("p5o6i7u8", py.as_slice(), 4096),
            ("v5c6x7z8", vy.as_slice(), 4096),
        ],
    );
    // Drop segment 4 (index 3) of `k5f6g7h8` and ALL segments of `p5o6i7u8`.
    assert!(bodies.remove(&file_mids[1][3]).is_some());
    for mid in &file_mids[4] {
        assert!(bodies.remove(mid).is_some());
    }

    let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
    let engine = NzbEngine::new(make_obf_par2_test_config(
        &tmp.path().join("data"),
        port,
        false,
    ))
    .unwrap();

    let nzo_id = engine
        .add_nzb_bytes(
            "k3_multiset_obf.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("K3MultisetObf".into()),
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
        "k3 must complete with absent obfuscated PAR2 index p5o6i7u8: fail_message={:?}, stage_log={:?}",
        done.fail_message,
        done.stage_log
    );
    assert!(done.fail_message.is_empty());
    assert!(done.published);
    let final_dir = done.final_dir.unwrap();
    assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_data);
    assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), y_data);
    for obf_par2 in ["p1o2i3u4", "v1c2x3z4", "p5o6i7u8", "v5c6x7z8"] {
        assert!(
            !final_dir.join(obf_par2).exists(),
            "obfuscated PAR2 file {obf_par2} must be removed under Delete PP"
        );
    }
    srv.abort();
}

#[tokio::test]
async fn test_uncovered_incomplete_file_not_covered_by_par2_fails_instead_of_publishing() {
    use nzbrush_core::par2::create_par2_set;

    // Repro k4:
    // `x.bin` is covered by `x.par2` + `x.vol0+8.par2` (so download sees confirmed recovery and
    // proceeds to postproc). `y.bin` is NOT covered by any PAR2 set and has missing segment(s).
    // PostProc MUST fail the job instead of silently publishing `y.bin` with holes (or missing).
    for (tag, drop_all_y_segs) in [("partial_hole", false), ("all_missing", true)] {
        let tmp = tempfile::tempdir().unwrap();
        let src_x = tmp.path().join("src_x");
        std::fs::create_dir_all(&src_x).unwrap();

        let x_data = test_deterministic_payload(0x4B34_0001, 32 * 1024);
        let y_data = test_deterministic_payload(0x4B34_0002, 32 * 1024);
        let x_path = src_x.join("x.bin");
        std::fs::write(&x_path, &x_data).unwrap();

        let par2_x =
            create_par2_set(std::slice::from_ref(&x_path), &src_x, "x", 4096, &[(0, 8)]).unwrap();
        let px = std::fs::read(&par2_x[0]).unwrap();
        let vx = std::fs::read(&par2_x[1]).unwrap();

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            &format!("k4_{tag}"),
            &[
                ("x.bin", x_data.as_slice(), 4096),
                ("y.bin", y_data.as_slice(), 4096),
                ("x.par2", px.as_slice(), 4096),
                ("x.vol0+8.par2", vx.as_slice(), 4096),
            ],
        );
        if drop_all_y_segs {
            for mid in &file_mids[1] {
                assert!(bodies.remove(mid).is_some());
            }
        } else {
            assert!(bodies.remove(&file_mids[1][3]).is_some());
        }

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let data_dir = tmp.path().join("data");
        let cfg = make_obf_par2_test_config(&data_dir, port, false);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                &format!("k4_{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("K4Uncovered_{tag}")),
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
            "k4 ({tag}): uncovered incomplete y.bin must FAIL, never publish as Completed: stage_log={:?}",
            failed.stage_log
        );
        assert!(!failed.published, "k4 ({tag}): must not publish");
        assert!(
            failed.fail_message.contains("y.bin")
                && failed.fail_message.contains("not covered by PAR2"),
            "k4 ({tag}): fail_message must identify uncovered y.bin: {:?}",
            failed.fail_message
        );
        let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
        assert_eq!(hist.status, "Failed");
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "k4 ({tag}): nothing may be published to complete_dir"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_missing_par2_index_single_set_bootstraps_smallest_vol_and_repairs() {
    use nzbrush_core::par2::create_par2_set;

    // Subcase A (k5): single PAR2 set where `y.par2` is missing, `y.vol0+8.par2` is deferred,
    // and `y.bin` is missing 1 segment -> bootstraps `y.vol0+8.par2`, repairs `y.bin` byte-exact,
    // and completes cleanly.
    {
        let tmp = tempfile::tempdir().unwrap();
        let src_y = tmp.path().join("src_y");
        std::fs::create_dir_all(&src_y).unwrap();

        let y_data = test_deterministic_payload(0x4B35_0001, 32 * 1024);
        let y_path = src_y.join("y.bin");
        std::fs::write(&y_path, &y_data).unwrap();

        let par2_y =
            create_par2_set(std::slice::from_ref(&y_path), &src_y, "y", 4096, &[(0, 8)]).unwrap();
        let py = std::fs::read(&par2_y[0]).unwrap();
        let vy = std::fs::read(&par2_y[1]).unwrap();

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "k5_single_missing_idx",
            &[
                ("y.bin", y_data.as_slice(), 4096),
                ("y.par2", py.as_slice(), 4096),
                ("y.vol0+8.par2", vy.as_slice(), 4096),
            ],
        );
        assert!(bodies.remove(&file_mids[0][3]).is_some());
        for mid in &file_mids[1] {
            assert!(bodies.remove(mid).is_some());
        }

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data"),
            port,
            false,
        ))
        .unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                "k5_single_missing_idx.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("K5SingleMissingIdx".into()),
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
            "k5 must bootstrap y.vol0+8.par2 and repair y.bin: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), y_data);
        assert!(!final_dir.join("y.vol0+8.par2").exists());
        srv.abort();
    }

    // Subcase B (k9 multi-vol smallest-first fallback): `y.par2` is missing, smallest
    // `y.vol00+01.par2` is ALSO missing (430), `y.vol01+02.par2` is intact, and larger
    // `y.vol03+08.par2` is intact. Bootstrap must try `y.vol00+01.par2`, fall through to
    // `y.vol01+02.par2`, discover the set, stop BEFORE touching `y.vol03+08.par2`, repair `y.bin`
    // byte-exact, and complete cleanly.
    {
        let tmp = tempfile::tempdir().unwrap();
        let src_y = tmp.path().join("src_y");
        std::fs::create_dir_all(&src_y).unwrap();

        let y_data = test_deterministic_payload(0x4B39_0001, 32 * 1024);
        let y_path = src_y.join("y.bin");
        std::fs::write(&y_path, &y_data).unwrap();

        let par2_y = create_par2_set(
            std::slice::from_ref(&y_path),
            &src_y,
            "y",
            4096,
            &[(0, 1), (1, 2), (3, 8)],
        )
        .unwrap();
        assert_eq!(par2_y.len(), 4);
        let py = std::fs::read(&par2_y[0]).unwrap();
        let v1 = std::fs::read(&par2_y[1]).unwrap();
        let v2 = std::fs::read(&par2_y[2]).unwrap();
        let v8 = std::fs::read(&par2_y[3]).unwrap();

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "k9_multivol_fallback",
            &[
                ("y.bin", y_data.as_slice(), 4096),
                ("y.par2", py.as_slice(), 4096),
                ("y.vol00+01.par2", v1.as_slice(), 4096),
                ("y.vol01+02.par2", v2.as_slice(), 4096),
                ("y.vol03+08.par2", v8.as_slice(), 4096),
            ],
        );
        // Drop 1 segment of `y.bin`, all segments of `y.par2`, AND all segments of `y.vol00+01.par2`.
        assert!(bodies.remove(&file_mids[0][3]).is_some());
        for mid in &file_mids[1] {
            assert!(bodies.remove(mid).is_some());
        }
        for mid in &file_mids[2] {
            assert!(bodies.remove(mid).is_some());
        }

        let (port, requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data"),
            port,
            false,
        ))
        .unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                "k9_multivol_fallback.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("K9MultiVolFallback".into()),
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
            "k9 must fall through missing vol00+01 to vol01+02 and repair y.bin: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), y_data);
        assert!(!final_dir.join("y.vol01+02.par2").exists());

        let reqs = requested.lock().clone();
        for mid in &file_mids[4] {
            assert!(
                !reqs.contains(mid),
                "bootstrap must stop once vol01+02 yields a valid index and never fetch vol03+08 ({mid})"
            );
        }
        srv.abort();
    }
}

#[tokio::test]
async fn test_missing_par2_index_and_missing_deferred_vol_fails_cleanly() {
    use nzbrush_core::par2::create_par2_set;

    // Repro k5_vol_also_missing:
    // `y.par2` is missing AND `y.vol0+8.par2` is ALSO missing (all 430), while `y.bin` is
    // missing 1 segment. Bootstrap attempts `y.vol0+8.par2` (0 usable volumes), then the
    // completeness gate MUST fail the job instead of publishing damaged `y.bin` as Completed.
    let tmp = tempfile::tempdir().unwrap();
    let src_y = tmp.path().join("src_y");
    std::fs::create_dir_all(&src_y).unwrap();

    let y_data = test_deterministic_payload(0x4B35_F001, 32 * 1024);
    let y_path = src_y.join("y.bin");
    std::fs::write(&y_path, &y_data).unwrap();

    let par2_y =
        create_par2_set(std::slice::from_ref(&y_path), &src_y, "y", 4096, &[(0, 8)]).unwrap();
    let py = std::fs::read(&par2_y[0]).unwrap();
    let vy = std::fs::read(&par2_y[1]).unwrap();

    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
        "k5_vol_also_missing",
        &[
            ("y.bin", y_data.as_slice(), 4096),
            ("y.par2", py.as_slice(), 4096),
            ("y.vol0+8.par2", vy.as_slice(), 4096),
        ],
    );
    assert!(bodies.remove(&file_mids[0][3]).is_some());
    for mid in &file_mids[1] {
        assert!(bodies.remove(mid).is_some());
    }
    for mid in &file_mids[2] {
        assert!(bodies.remove(mid).is_some());
    }

    let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
    let data_dir = tmp.path().join("data");
    let cfg = make_obf_par2_test_config(&data_dir, port, false);
    let complete_dir = cfg.complete_dir.clone();
    let engine = NzbEngine::new(cfg).unwrap();

    let nzo_id = engine
        .add_nzb_bytes(
            "k5_vol_also_missing.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("K5VolAlsoMissing".into()),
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
        "k5_vol_also_missing must FAIL when both index and deferred vol are missing: stage_log={:?}",
        failed.stage_log
    );
    assert!(!failed.published);
    assert!(
        failed.fail_message.contains("y.bin")
            && failed.fail_message.contains("not covered by PAR2"),
        "unexpected fail_message: {:?}",
        failed.fail_message
    );
    let slog = serde_json::to_string(&failed.stage_log).unwrap();
    assert!(
        slog.contains("PAR2 missing-index bootstrap") && slog.contains("1 failed volume(s)"),
        "stage log must record failed bootstrap attempt: {slog}"
    );
    assert!(
        !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
        "damaged y.bin must never be published"
    );
    srv.abort();
}

#[tokio::test]
async fn test_missing_par2_index_with_intact_data_bootstraps_verifies_and_completes() {
    use nzbrush_core::par2::create_par2_set;

    // Repro k8:
    // Single PAR2 set where `y.par2` is missing (430), `y.bin` is 100% intact, and
    // `y.vol0+8.par2` is deferred. Bootstrap fetches `y.vol0+8.par2`, verifies `y.bin` intact,
    // strips `y.vol0+8.par2` under Delete PP, and publishes `y.bin` byte-exact as Completed.
    let tmp = tempfile::tempdir().unwrap();
    let src_y = tmp.path().join("src_y");
    std::fs::create_dir_all(&src_y).unwrap();

    let y_data = test_deterministic_payload(0x4B38_0001, 32 * 1024);
    let y_path = src_y.join("y.bin");
    std::fs::write(&y_path, &y_data).unwrap();

    let par2_y =
        create_par2_set(std::slice::from_ref(&y_path), &src_y, "y", 4096, &[(0, 8)]).unwrap();
    let py = std::fs::read(&par2_y[0]).unwrap();
    let vy = std::fs::read(&par2_y[1]).unwrap();

    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
        "k8_missing_idx_intact",
        &[
            ("y.bin", y_data.as_slice(), 4096),
            ("y.par2", py.as_slice(), 4096),
            ("y.vol0+8.par2", vy.as_slice(), 4096),
        ],
    );
    // Drop ONLY `y.par2`; `y.bin` and `y.vol0+8.par2` are intact.
    for mid in &file_mids[1] {
        assert!(bodies.remove(mid).is_some());
    }

    let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
    let engine = NzbEngine::new(make_obf_par2_test_config(
        &tmp.path().join("data"),
        port,
        false,
    ))
    .unwrap();

    let nzo_id = engine
        .add_nzb_bytes(
            "k8_missing_idx_intact.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("K8MissingIdxIntact".into()),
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
        "k8 must bootstrap y.vol0+8.par2, verify y.bin intact, and complete: fail_message={:?}, stage_log={:?}",
        done.fail_message,
        done.stage_log
    );
    assert!(done.fail_message.is_empty());
    assert!(done.published);
    let final_dir = done.final_dir.unwrap();
    assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), y_data);
    assert!(!final_dir.join("y.par2").exists());
    assert!(!final_dir.join("y.vol0+8.par2").exists());
    srv.abort();
}

#[tokio::test]
async fn test_multiset_colliding_par2_target_filenames_s1_through_s10() {
    use nzbrush_core::par2::{create_par2_set, load_par2_files};

    let tmp = tempfile::tempdir().unwrap();
    let src_1 = tmp.path().join("src_1");
    let src_2 = tmp.path().join("src_2");
    std::fs::create_dir_all(&src_1).unwrap();
    std::fs::create_dir_all(&src_2).unwrap();

    const FILE_LEN: usize = 512 * 1024;
    const SLICE_SIZE: usize = 64 * 1024;
    const SEG_SIZE: usize = 64 * 1024;

    let c1 = test_deterministic_payload(0xF11D_0001, FILE_LEN);
    let c2 = test_deterministic_payload(0xF11D_0002, FILE_LEN);
    assert_ne!(c1, c2);

    let p1_data = src_1.join("same.bin");
    let p2_data = src_2.join("same.bin");
    std::fs::write(&p1_data, &c1).unwrap();
    std::fs::write(&p2_data, &c2).unwrap();

    let par2_1 = create_par2_set(
        std::slice::from_ref(&p1_data),
        &src_1,
        "s1",
        SLICE_SIZE as u64,
        &[(0, 8)],
    )
    .unwrap();
    let par2_2 = create_par2_set(
        std::slice::from_ref(&p2_data),
        &src_2,
        "s2",
        SLICE_SIZE as u64,
        &[(0, 8)],
    )
    .unwrap();
    let s1_idx = std::fs::read(&par2_1[0]).unwrap();
    let s1_vol = std::fs::read(&par2_1[1]).unwrap();
    let s2_idx = std::fs::read(&par2_2[0]).unwrap();
    let s2_vol = std::fs::read(&par2_2[1]).unwrap();
    let sid1 = *load_par2_files(&par2_1).unwrap().keys().next().unwrap();
    let sid2 = *load_par2_files(&par2_2).unwrap().keys().next().unwrap();
    assert_ne!(sid1, sid2);

    struct CaseSpec<'a> {
        label: &'a str,
        entries: Vec<(&'a str, &'a [u8], usize)>,
        drops: Vec<(usize, usize)>,
        serial: bool,
        assert_no_vol_fetch: Option<Vec<usize>>,
    }

    let cases = vec![
        // s1: two NZB `same.bin`, both intact -> zero recovery volumes fetched, both preserved.
        CaseSpec {
            label: "s1_two_same_intact",
            entries: vec![
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("same.bin", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![],
            serial: false,
            assert_no_vol_fetch: Some(vec![3, 5]),
        },
        // s2: two NZB `same.bin`, drop seg in 2nd (`c2`).
        CaseSpec {
            label: "s2_two_same_drop_2nd",
            entries: vec![
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("same.bin", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![(1, 3)],
            serial: false,
            assert_no_vol_fetch: Some(vec![3]),
        },
        // s3: two NZB `same.bin`, drop seg in 1st (`c1`).
        CaseSpec {
            label: "s3_two_same_drop_1st",
            entries: vec![
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("same.bin", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![(0, 3)],
            serial: false,
            assert_no_vol_fetch: Some(vec![5]),
        },
        // s4: two NZB `same.bin`, drop seg in BOTH `c1` and `c2`.
        CaseSpec {
            label: "s4_two_same_drop_both",
            entries: vec![
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("same.bin", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![(0, 2), (1, 5)],
            serial: false,
            assert_no_vol_fetch: None,
        },
        // s4 reversed payload order so BOTH `sid_first < sid_second` and `sid_first > sid_second`
        // are exercised in multi-set Phase 1/2 + disambiguation.
        CaseSpec {
            label: "s4_two_same_drop_both_swapped_sid",
            entries: vec![
                ("same.bin", c2.as_slice(), SEG_SIZE),
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![(0, 2), (1, 5)],
            serial: false,
            assert_no_vol_fetch: None,
        },
        // s5: PAR2 files FIRST in NZB (streaming verifier sees colliding `same.bin` before data),
        // drop seg in 2nd `same.bin`.
        CaseSpec {
            label: "s5_par2_first_drop_2nd",
            entries: vec![
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("same.bin", c2.as_slice(), SEG_SIZE),
            ],
            drops: vec![(5, 3)],
            serial: true,
            assert_no_vol_fetch: Some(vec![1]),
        },
        // s6: obfuscated `k1a2s3d4` + `k5f6g7h8` intact with named PAR2 sets.
        CaseSpec {
            label: "s6_obf_data_intact",
            entries: vec![
                ("k1a2s3d4", c1.as_slice(), SEG_SIZE),
                ("k5f6g7h8", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![],
            serial: false,
            assert_no_vol_fetch: Some(vec![3, 5]),
        },
        // s7: obfuscated `k1a2s3d4` + `k5f6g7h8`, drop seg in 2nd (`k5f6g7h8`).
        CaseSpec {
            label: "s7_obf_data_drop_2nd",
            entries: vec![
                ("k1a2s3d4", c1.as_slice(), SEG_SIZE),
                ("k5f6g7h8", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![(1, 3)],
            serial: false,
            assert_no_vol_fetch: Some(vec![3]),
        },
        // s8: ALL obfuscated including PAR2, drop seg in 1st (`k1a2s3d4`).
        CaseSpec {
            label: "s8_all_obf_drop_1st",
            entries: vec![
                ("k1a2s3d4", c1.as_slice(), SEG_SIZE),
                ("k5f6g7h8", c2.as_slice(), SEG_SIZE),
                ("p1o2i3u4", s1_idx.as_slice(), SEG_SIZE),
                ("v1c2x3z4", s1_vol.as_slice(), SEG_SIZE),
                ("p5o6i7u8", s2_idx.as_slice(), SEG_SIZE),
                ("v5c6x7z8", s2_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![(0, 4)],
            serial: false,
            assert_no_vol_fetch: None,
        },
        // s9: ALL obfuscated including PAR2, drop seg 0 of 2nd (`k5f6g7h8`, breaking `hash_16k`).
        CaseSpec {
            label: "s9_all_obf_drop_seg0_2nd",
            entries: vec![
                ("k1a2s3d4", c1.as_slice(), SEG_SIZE),
                ("k5f6g7h8", c2.as_slice(), SEG_SIZE),
                ("p1o2i3u4", s1_idx.as_slice(), SEG_SIZE),
                ("v1c2x3z4", s1_vol.as_slice(), SEG_SIZE),
                ("p5o6i7u8", s2_idx.as_slice(), SEG_SIZE),
                ("v5c6x7z8", s2_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![(1, 0)],
            serial: false,
            assert_no_vol_fetch: None,
        },
        // s10: one named `same.bin` dropped + one obfuscated `k5f6g7h8` intact.
        CaseSpec {
            label: "s10_named_dropped_obf_intact",
            entries: vec![
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("k5f6g7h8", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![(0, 3)],
            serial: false,
            assert_no_vol_fetch: Some(vec![5]),
        },
        // s10 swapped set-id order (`same.bin` = c2 dropped, `k5f6g7h8` = c1 intact).
        CaseSpec {
            label: "s10_named_dropped_obf_intact_swapped_sid",
            entries: vec![
                ("same.bin", c2.as_slice(), SEG_SIZE),
                ("k5f6g7h8", c1.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![(0, 3)],
            serial: false,
            assert_no_vol_fetch: Some(vec![3]),
        },
        // s10 reverse damage: named `same.bin` intact + obfuscated `k5f6g7h8` missing seg 0.
        CaseSpec {
            label: "s10_named_intact_obf_drop_seg0",
            entries: vec![
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("k5f6g7h8", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![(1, 0)],
            serial: false,
            assert_no_vol_fetch: Some(vec![3]),
        },
    ];

    for case in cases {
        let (nzb_xml, mut bodies, file_mids) =
            build_multi_seg_nzb_fixture(case.label, &case.entries);
        for &(fidx, sidx) in &case.drops {
            assert!(
                bodies.remove(&file_mids[fidx][sidx]).is_some(),
                "{}: missing drop target ({fidx}, {sidx})",
                case.label
            );
        }

        let (port, requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(
            &tmp.path().join(format!("data_{}", case.label)),
            port,
            case.serial,
        );
        cfg.direct_write = true;
        cfg.par2_streaming_verify = true;
        let engine = NzbEngine::new(cfg).unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{}.nzb", case.label),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Colliding_{}", case.label)),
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
            "{}: colliding-target multi-set job must complete: fail_message={:?}, stage_log={:?}",
            case.label,
            done.fail_message,
            done.stage_log
        );
        assert!(
            done.fail_message.is_empty(),
            "{}: unexpected fail_message={:?}",
            case.label,
            done.fail_message
        );
        assert!(done.published, "{}: job must publish", case.label);

        let final_dir = done.final_dir.unwrap();
        assert_colliding_same_bin_outputs(case.label, &final_dir, &c1, &c2);

        if let Some(unfetched_indices) = case.assert_no_vol_fetch {
            let reqs = requested.lock().clone();
            for fidx in unfetched_indices {
                for mid in &file_mids[fidx] {
                    assert!(
                        !reqs.contains(mid),
                        "{}: intact set should not fetch recovery volume file[{fidx}] ({mid})",
                        case.label
                    );
                }
            }
        }
        srv.abort();
    }

    // Extra adversarial check A (shared zero slice 1): BOTH `z1` and `z2` have distinct prefixes
    // (so their PAR2 `file_id` and `set_id` are distinct per PAR2 spec) while sharing an identical
    // all-zero 64 KiB slice 1, so Phase 1 reports `valid_slices = 1` on `same.bin` for the
    // non-owning set while the true owner reports `valid_slices = 7`. Exercises
    // `resolve_multi_set_owned_paths` winner-takes-all ownership and `implicit_orig_slices`
    // re-anchoring in BOTH `set_id` orders.
    {
        let mut z1 = test_deterministic_payload(0xF11D_A001, FILE_LEN);
        let mut z2 = test_deterministic_payload(0xF11D_A002, FILE_LEN);
        z1[SLICE_SIZE..2 * SLICE_SIZE].fill(0);
        z2[SLICE_SIZE..2 * SLICE_SIZE].fill(0);
        let zsrc_1 = tmp.path().join("zsrc_1");
        let zsrc_2 = tmp.path().join("zsrc_2");
        std::fs::create_dir_all(&zsrc_1).unwrap();
        std::fs::create_dir_all(&zsrc_2).unwrap();
        let zp1 = zsrc_1.join("same.bin");
        let zp2 = zsrc_2.join("same.bin");
        std::fs::write(&zp1, &z1).unwrap();
        std::fs::write(&zp2, &z2).unwrap();
        let zpar1 = create_par2_set(
            std::slice::from_ref(&zp1),
            &zsrc_1,
            "z1",
            SLICE_SIZE as u64,
            &[(0, 8)],
        )
        .unwrap();
        let zpar2 = create_par2_set(
            std::slice::from_ref(&zp2),
            &zsrc_2,
            "z2",
            SLICE_SIZE as u64,
            &[(0, 8)],
        )
        .unwrap();
        let zsid1 = *load_par2_files(&zpar1).unwrap().keys().next().unwrap();
        let zsid2 = *load_par2_files(&zpar2).unwrap().keys().next().unwrap();
        assert_ne!(
            zsid1, zsid2,
            "distinct prefixes must yield distinct set_ids"
        );
        let z1_idx = std::fs::read(&zpar1[0]).unwrap();
        let z1_vol = std::fs::read(&zpar1[1]).unwrap();
        let z2_idx = std::fs::read(&zpar2[0]).unwrap();
        let z2_vol = std::fs::read(&zpar2[1]).unwrap();

        for (label, first_data, second_data) in [
            ("s11_shared_zero_slice1_fwd", z1.as_slice(), z2.as_slice()),
            ("s11_shared_zero_slice1_rev", z2.as_slice(), z1.as_slice()),
        ] {
            let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
                label,
                &[
                    ("same.bin", first_data, SEG_SIZE),
                    ("same.bin", second_data, SEG_SIZE),
                    ("z1.par2", z1_idx.as_slice(), SEG_SIZE),
                    ("z1.vol0+8.par2", z1_vol.as_slice(), SEG_SIZE),
                    ("z2.par2", z2_idx.as_slice(), SEG_SIZE),
                    ("z2.vol0+8.par2", z2_vol.as_slice(), SEG_SIZE),
                ],
            );
            assert!(bodies.remove(&file_mids[0][3]).is_some());
            assert!(bodies.remove(&file_mids[1][5]).is_some());

            let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
            let engine = NzbEngine::new(make_obf_par2_test_config(
                &tmp.path().join(format!("data_{label}")),
                port,
                false,
            ))
            .unwrap();
            let nzo_id = engine
                .add_nzb_bytes(
                    &format!("{label}.nzb"),
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("Colliding_{label}")),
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
                "{label}: shared zero slice 1 multi-set job must complete: fail_message={:?}, stage_log={:?}",
                done.fail_message,
                done.stage_log
            );
            assert!(done.fail_message.is_empty());
            assert!(done.published);
            assert_colliding_same_bin_outputs(label, &done.final_dir.unwrap(), &z1, &z2);
            srv.abort();
        }
    }

    // Extra adversarial check B (3-way collision): three distinct files (`c1`, `c2`, `c3`)
    // protected by three independent PAR2 sets all targeting `same.bin`, obfuscated and each
    // missing 1 segment -> must publish `same.bin`, `same.1.bin`, and `same.2.bin` byte-exact.
    {
        let c3 = test_deterministic_payload(0xF11D_0003, FILE_LEN);
        let src_3 = tmp.path().join("src_3");
        std::fs::create_dir_all(&src_3).unwrap();
        let p3_data = src_3.join("same.bin");
        std::fs::write(&p3_data, &c3).unwrap();
        let par2_3 = create_par2_set(
            std::slice::from_ref(&p3_data),
            &src_3,
            "s3",
            SLICE_SIZE as u64,
            &[(0, 8)],
        )
        .unwrap();
        let s3_idx = std::fs::read(&par2_3[0]).unwrap();
        let s3_vol = std::fs::read(&par2_3[1]).unwrap();

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "s12_three_way_obf_collision",
            &[
                ("k1a2s3d4", c1.as_slice(), SEG_SIZE),
                ("k5f6g7h8", c2.as_slice(), SEG_SIZE),
                ("k9j0l1m2", c3.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
                ("s3.par2", s3_idx.as_slice(), SEG_SIZE),
                ("s3.vol0+8.par2", s3_vol.as_slice(), SEG_SIZE),
            ],
        );
        assert!(bodies.remove(&file_mids[0][1]).is_some());
        assert!(bodies.remove(&file_mids[1][0]).is_some());
        assert!(bodies.remove(&file_mids[2][6]).is_some());

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data_s12_three_way"),
            port,
            false,
        ))
        .unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "s12_three_way.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("Colliding_s12_three_way".into()),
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
            "s12_three_way must complete: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);

        let final_dir = done.final_dir.unwrap();
        let mut files = nzbrush_core::sorting::collect_files_recursive(&final_dir).unwrap();
        files.sort();
        let rel_names: Vec<String> = files
            .iter()
            .map(|p| {
                p.strip_prefix(&final_dir)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        assert_eq!(
            rel_names,
            vec![
                "same.1.bin".to_string(),
                "same.2.bin".to_string(),
                "same.bin".to_string()
            ]
        );
        let mut actual_blobs: Vec<Vec<u8>> =
            files.iter().map(|p| std::fs::read(p).unwrap()).collect();
        actual_blobs.sort();
        let mut expected_blobs = vec![c1.clone(), c2.clone(), c3];
        expected_blobs.sort();
        assert_eq!(
            actual_blobs, expected_blobs,
            "s12_three_way: all 3 payloads must be published byte-exact"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_multiset_colliding_par2_target_pause_pp_restart_and_tamper_p4_through_p10() {
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let src_1 = tmp.path().join("src_1");
    let src_2 = tmp.path().join("src_2");
    std::fs::create_dir_all(&src_1).unwrap();
    std::fs::create_dir_all(&src_2).unwrap();

    const FILE_LEN: usize = 512 * 1024;
    const SLICE_SIZE: usize = 64 * 1024;
    const SEG_SIZE: usize = 64 * 1024;

    let c1 = test_deterministic_payload(0xF11E_0001, FILE_LEN);
    let c2 = test_deterministic_payload(0xF11E_0002, FILE_LEN);
    assert_ne!(c1, c2);

    let p1_data = src_1.join("same.bin");
    let p2_data = src_2.join("same.bin");
    std::fs::write(&p1_data, &c1).unwrap();
    std::fs::write(&p2_data, &c2).unwrap();

    let par2_1 = create_par2_set(
        std::slice::from_ref(&p1_data),
        &src_1,
        "s1",
        SLICE_SIZE as u64,
        &[(0, 8)],
    )
    .unwrap();
    let par2_2 = create_par2_set(
        std::slice::from_ref(&p2_data),
        &src_2,
        "s2",
        SLICE_SIZE as u64,
        &[(0, 8)],
    )
    .unwrap();
    let s1_idx = std::fs::read(&par2_1[0]).unwrap();
    let s1_vol = std::fs::read(&par2_1[1]).unwrap();
    let s2_idx = std::fs::read(&par2_2[0]).unwrap();
    let s2_vol = std::fs::read(&par2_2[1]).unwrap();

    struct PauseCase<'a> {
        label: &'a str,
        entries: Vec<(&'a str, &'a [u8], usize)>,
        /// `(work_dir_filename, byte_offset)` pairs to XOR-tamper while stopped between restart.
        tampers: Vec<(&'a str, usize)>,
    }

    let cases = vec![
        // p4: two NZB `same.bin` -> `pause_pp` -> clean shutdown -> no tamper -> restart.
        PauseCase {
            label: "p4_two_same_clean_restart",
            entries: vec![
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("same.bin", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            tampers: vec![],
        },
        // p5: two NZB `same.bin` -> tamper `c1` (`same.bin`) while stopped -> restart.
        PauseCase {
            label: "p5_two_same_tamper_c1",
            entries: vec![
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("same.bin", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            tampers: vec![("same.bin", 1200)],
        },
        // p6: two NZB `same.bin` -> tamper `c2` (`same.1.bin`) while stopped -> restart.
        PauseCase {
            label: "p6_two_same_tamper_c2",
            entries: vec![
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("same.bin", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            tampers: vec![("same.1.bin", 1200)],
        },
        // p7: two NZB `same.bin` (PAR2 first) -> tamper BOTH `same.bin` and `same.1.bin` while
        // stopped (one in prefix, one mid-file) -> restart.
        PauseCase {
            label: "p7_two_same_par2_first_tamper_both",
            entries: vec![
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("same.bin", c2.as_slice(), SEG_SIZE),
            ],
            tampers: vec![("same.bin", 1200), ("same.1.bin", 3 * SLICE_SIZE + 100)],
        },
        // p8: distinct names `one.bin` + `two.bin` with colliding PAR2 target `same.bin`, clean
        // restart without tamper.
        PauseCase {
            label: "p8_one_two_clean_restart",
            entries: vec![
                ("one.bin", c1.as_slice(), SEG_SIZE),
                ("two.bin", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            tampers: vec![],
        },
        // p9: distinct names `one.bin` + `two.bin` with colliding PAR2 target `same.bin`, tamper
        // `one.bin` (`c1`) while stopped -> restart.
        PauseCase {
            label: "p9_one_two_tamper_c1",
            entries: vec![
                ("one.bin", c1.as_slice(), SEG_SIZE),
                ("two.bin", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            tampers: vec![("one.bin", 1200)],
        },
        // p10: distinct names `one.bin` + `two.bin` with colliding PAR2 target `same.bin`, tamper
        // `two.bin` (`c2`) while stopped -> restart.
        PauseCase {
            label: "p10_one_two_tamper_c2",
            entries: vec![
                ("one.bin", c1.as_slice(), SEG_SIZE),
                ("two.bin", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            tampers: vec![("two.bin", 1200)],
        },
        // p10_both: distinct names `one.bin` + `two.bin` (PAR2 first), tamper BOTH while stopped.
        PauseCase {
            label: "p10_one_two_par2_first_tamper_both",
            entries: vec![
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
                ("one.bin", c1.as_slice(), SEG_SIZE),
                ("two.bin", c2.as_slice(), SEG_SIZE),
            ],
            tampers: vec![("one.bin", 1200), ("two.bin", 3 * SLICE_SIZE + 100)],
        },
    ];

    for case in cases {
        let (nzb_xml, bodies, _file_mids) = build_multi_seg_nzb_fixture(case.label, &case.entries);
        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;

        let data_dir = tmp.path().join(format!("data_{}", case.label));
        let make_cfg = || {
            let mut cfg = make_obf_par2_test_config(&data_dir, port, false);
            cfg.direct_write = true;
            cfg.par2_streaming_verify = true;
            cfg.par2_full_md5_verify = false;
            cfg
        };

        // Phase 1: pause post-processing, download the whole job into `pending_postproc`, and
        // perform a clean shutdown.
        let (nzo_id, work_dir) = {
            let eng1 = NzbEngine::new(make_cfg()).unwrap();
            eng1.pause_pp();
            let add = eng1
                .add_nzb_bytes(
                    &format!("{}.nzb", case.label),
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("CollidingPP_{}", case.label)),
                        pp: Some(PostProcessLevel::Delete),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let nzo_id = add.nzo_ids[0].clone();
            assert!(
                eng1.download_next_job().await.unwrap(),
                "{}: download_next_job must download job",
                case.label
            );
            let job = eng1.store.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(
                job.status,
                JobStatus::Verifying,
                "{}: job must wait in Verifying while PP is paused",
                case.label
            );
            let work_dir = job.work_dir.clone();

            eng1.request_shutdown();
            eng1.wait_for_active_flush(Duration::from_secs(5)).await;
            (nzo_id, work_dir)
        };

        // Optional on-disk tamper while engine is stopped.
        for &(fname, off) in &case.tampers {
            let target = work_dir.join(fname);
            let mut bytes = std::fs::read(&target)
                .unwrap_or_else(|e| panic!("{}: expected {fname} in work_dir: {e}", case.label));
            for b in &mut bytes[off..off + 32] {
                *b ^= 0xFF;
            }
            std::fs::write(&target, &bytes).unwrap();
        }

        // Phase 2: fresh engine restarts, runs `queue_repair`, and completes post-processing.
        let eng2 = NzbEngine::new(make_cfg()).unwrap();
        let rep = eng2.queue_repair().unwrap();
        assert_eq!(
            rep.resumed_postproc_ids,
            vec![nzo_id.clone()],
            "{}: queue_repair must resume paused postproc job",
            case.label
        );
        assert_eq!(
            eng2.store.get_job(&nzo_id).unwrap().unwrap().status,
            JobStatus::Verifying
        );
        assert!(
            eng2.run_until_idle().await.unwrap() > 0,
            "{}: restarted engine must finish resumed postproc job",
            case.label
        );

        let done = eng2.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{}: restarted colliding-target job must complete: fail_message={:?}, stage_log={:?}",
            case.label,
            done.fail_message,
            done.stage_log
        );
        assert!(
            done.fail_message.is_empty(),
            "{}: unexpected fail_message={:?}",
            case.label,
            done.fail_message
        );
        assert!(done.published, "{}: job must publish", case.label);

        let final_dir = done.final_dir.unwrap();
        assert_colliding_same_bin_outputs(case.label, &final_dir, &c1, &c2);

        eng2.request_shutdown();
        srv.abort();
    }
}
