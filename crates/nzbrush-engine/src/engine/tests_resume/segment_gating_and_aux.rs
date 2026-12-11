use super::*;

#[tokio::test]
async fn test_nzb_omitted_segment_coverage_gap_gated_and_repaired_ctl1_through_ctl6_and_sub5_sub6()
{
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::rar_recovery::append_rar5_recovery_record;

    let x_data = test_deterministic_payload(0x4354_0001, 32 * 1024);
    let y_data = test_deterministic_payload(0x4354_0002, 32 * 1024);
    let diff_data = test_deterministic_payload(0x4354_0003, 32 * 1024);

    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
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

    // 1. ctl1 (omitted middle segment, no PAR2) & ctl2 (omitted trailing segment, no PAR2): MUST FAIL.
    for (tag, omit_seg_idx) in [("ctl1_omitted_mid", 2usize), ("ctl2_omitted_tail", 7usize)] {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, bodies, file_mids) =
            build_multi_seg_nzb_fixture(tag, &[("x.bin", x_data.as_slice(), 4096)]);
        let nzb_xml = omit_nzb_segment_mid(&nzb_xml, &file_mids[0][omit_seg_idx]);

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
        assert_eq!(
            done.status,
            JobStatus::Failed,
            "{tag}: omitted segment without PAR2 must FAIL: stage_log={:?}",
            done.stage_log
        );
        assert!(!done.published);
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{tag}: complete_dir must remain empty on failed job"
        );
        srv.abort();
    }

    // 2. ctl3 (`x.bin` + `x.par2` + `x.vol0+8.par2`, omitted middle segment): PAR2 repairs & Completed byte-exact.
    {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, bodies, file_mids) = build_multi_seg_nzb_fixture(
            "ctl3_par2_repaired",
            &[
                ("x.bin", x_data.as_slice(), 4096),
                ("x.par2", px.as_slice(), 4096),
                ("x.vol0+8.par2", vx.as_slice(), 4096),
            ],
        );
        let nzb_xml = omit_nzb_segment_mid(&nzb_xml, &file_mids[0][2]);

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "ctl3.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("Case_ctl3".into()),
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
            "ctl3: PAR2-covered omitted segment must repair & complete: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_data);
        srv.abort();
    }

    // 3. ctl5 (uncovered `y.bin` omitted middle seg) & ctl6 (uncovered `y.bin` omitted trailing seg)
    //    alongside PAR2-covered `x.bin`: MUST FAIL and NEVER publish `y.bin` with a zero hole!
    for (tag, omit_seg_idx) in [
        ("ctl5_uncovered_omitted_mid", 2usize),
        ("ctl6_uncovered_omitted_tail", 7usize),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, bodies, file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("x.bin", x_data.as_slice(), 4096),
                ("y.bin", y_data.as_slice(), 4096),
                ("x.par2", px.as_slice(), 4096),
                ("x.vol0+8.par2", vx.as_slice(), 4096),
            ],
        );
        let nzb_xml = omit_nzb_segment_mid(&nzb_xml, &file_mids[1][omit_seg_idx]);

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
        assert_eq!(
            done.status,
            JobStatus::Failed,
            "{tag}: uncovered y.bin with omitted NZB segment must FAIL: stage_log={:?}",
            done.stage_log
        );
        assert!(!done.published);
        assert!(
            done.fail_message.contains("y.bin")
                && done
                    .fail_message
                    .contains("incomplete assembly / missing NZB segment"),
            "{tag}: unexpected fail_message: {:?}",
            done.fail_message
        );
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{tag}: complete_dir must remain empty when uncovered y.bin has a zero hole"
        );
        srv.abort();
    }

    // 4. sub5_diff_mids (middle gap inside and outside 16 KiB prefix) & sub6_diff_mids (trailing gap):
    //    second copy `x.1.bin` with DIFFERENT message-ids and omitted NZB segment -> Completed,
    //    damaged `x.1.bin` removed, ONLY intact `x.bin` published byte-exact!
    for (tag, omit_seg_idx) in [
        ("sub5_diff_mids_mid_in_16k", 2usize),
        ("sub5_diff_mids_mid_post_16k", 4usize),
        ("sub6_diff_mids_tail", 7usize),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, bodies, file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("x.bin", x_data.as_slice(), 4096),
                ("x.bin", x_data.as_slice(), 4096),
                ("x.par2", px.as_slice(), 4096),
                ("x.vol0+8.par2", vx.as_slice(), 4096),
            ],
        );
        let nzb_xml = omit_nzb_segment_mid(&nzb_xml, &file_mids[1][omit_seg_idx]);

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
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
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: damaged duplicate x.1.bin with omitted NZB segment must clean up & complete: fail={:?}, stage_log={:?}",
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
            slog.contains(
                "Removed damaged duplicate 'x.1.bin' (incomplete assembly / missing NZB segment; verified base 'x.bin')"
            ),
            "{tag}: stage log must explain incomplete-assembly duplicate removal: {slog}"
        );
        srv.abort();
    }

    // 5. sub5_diff_content_expect_fail: DIFFERENT-content `x.1.bin` with omitted middle segment -> MUST FAIL!
    {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, bodies, file_mids) = build_multi_seg_nzb_fixture(
            "sub5_diff_content",
            &[
                ("x.bin", x_data.as_slice(), 4096),
                ("x.bin", diff_data.as_slice(), 4096),
                ("x.par2", px.as_slice(), 4096),
                ("x.vol0+8.par2", vx.as_slice(), 4096),
            ],
        );
        let nzb_xml = omit_nzb_segment_mid(&nzb_xml, &file_mids[1][2]);

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "sub5_diff_content.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("Case_sub5_diff_content".into()),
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
            JobStatus::Failed,
            "sub5_diff_content: different-content x.1.bin with omitted segment must FAIL: stage_log={:?}",
            done.stage_log
        );
        assert!(!done.published);
        assert!(
            done.fail_message.contains("x.1.bin")
                && done
                    .fail_message
                    .contains("incomplete assembly / missing NZB segment"),
            "sub5_diff_content: unexpected fail_message: {:?}",
            done.fail_message
        );
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "sub5_diff_content: complete_dir must remain empty on failure"
        );
        srv.abort();
    }

    // 6. Step 1b RAR5 RR E2E: RAR5 volume with embedded RR, NO PAR2, omitted middle NZB segment,
    //    `pp=Repair` -> Step 1b detects incomplete assembly, repairs via RR, publishes byte-exact!
    {
        let tmp = tempfile::tempdir().unwrap();
        let rr_src = tmp.path().join("rr_src");
        std::fs::create_dir_all(&rr_src).unwrap();
        let payload = test_deterministic_payload(0x5252_0005, 64 * 1024);
        let vol_names: Vec<String> = (1..=4).map(|i| format!("rr.part{i}.rar")).collect();
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &rr_src,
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

        let (nzb_xml, bodies, file_mids) = build_multi_seg_nzb_fixture(
            "rr5_omitted_seg_repair",
            &[
                ("rr.part1.rar", v1.as_slice(), 4096),
                ("rr.part2.rar", v2.as_slice(), 4096),
                ("rr.part3.rar", v3.as_slice(), 4096),
                ("rr.part4.rar", v4.as_slice(), 4096),
            ],
        );
        let nzb_xml = omit_nzb_segment_mid(&nzb_xml, &file_mids[1][2]);

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "rr5_omitted_seg.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("Case_rr5_omitted_seg".into()),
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
            "rr5_omitted_seg: Step 1b RR must repair omitted NZB segment at pp=Repair: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("rr.part2.rar")).unwrap(), v2);
        srv.abort();
    }
}

#[tokio::test]
async fn test_e26z_z1_and_w13_end_to_end() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::par2::create_par2_set;

    // 1. `e26z_z1`: distinct `same.1.bin` (`z2`) whose ONLY verified segment is an all-zero slice
    //    shared with PAR2-covered `same.bin` (`z1`) -> MUST FAIL and NEVER silently delete `same.1.bin`!
    //    Verify both NNTP-missing segments (1..7 absent on server) and NZB-omitted segments (1..7 omitted).
    let mut z1 = test_deterministic_payload(0x4532_6001, 32 * 1024);
    let mut z2 = test_deterministic_payload(0x4532_6002, 32 * 1024);
    z1[28_672..32_768].fill(0);
    z2[28_672..32_768].fill(0);

    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let z1_path = src_dir.join("same.bin");
    std::fs::write(&z1_path, &z1).unwrap();
    let par2_files = create_par2_set(
        std::slice::from_ref(&z1_path),
        &src_dir,
        "same",
        4096,
        &[(0, 8)],
    )
    .unwrap();
    let p_same = std::fs::read(&par2_files[0]).unwrap();
    let v_same = std::fs::read(&par2_files[1]).unwrap();

    for (tag, omit_in_nzb) in [
        ("e26z_z1_missing_segs", false),
        ("e26z_z1_omitted_segs", true),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (mut nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("same.bin", z1.as_slice(), 4096),
                ("same.bin", z2.as_slice(), 4096),
                ("same.par2", p_same.as_slice(), 4096),
                ("same.vol0+8.par2", v_same.as_slice(), 4096),
            ],
        );
        // Leave ONLY segment 8 (index 7, the all-zero slice) available for `same.1.bin`.
        for mid in &file_mids[1][0..7] {
            if omit_in_nzb {
                nzb_xml = omit_nzb_segment_mid(&nzb_xml, mid);
            } else {
                assert!(bodies.remove(mid).is_some());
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
        assert_eq!(
            done.status,
            JobStatus::Failed,
            "{tag}: zero-only verified segment must NEVER allow deleting distinct same.1.bin: stage_log={:?}",
            done.stage_log
        );
        assert!(!done.published);
        assert!(
            done.fail_message.contains("same.1.bin"),
            "{tag}: fail_message must identify same.1.bin: {:?}",
            done.fail_message
        );
        assert!(
            done.work_dir.join("same.1.bin").is_file(),
            "{tag}: distinct same.1.bin must NOT be deleted on failure"
        );
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{tag}: complete_dir must remain empty on failure"
        );
        srv.abort();
    }

    // 2. `w13`: 4-volume RAR5 set with NO PAR2 and NO RR; `nr.part1.rar` is 100% absent on NNTP,
    //    while duplicate `nr.part1.1.rar` is intact -> MUST COMPLETE byte-exact!
    {
        let tmp = tempfile::tempdir().unwrap();
        let rar_src = tmp.path().join("rar_src");
        std::fs::create_dir_all(&rar_src).unwrap();
        let payload = test_deterministic_payload(0x5731_3001, 64 * 1024);
        let vol_names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &rar_src,
            &vol_names,
            false,
            None,
        )
        .unwrap();
        let v1 = std::fs::read(&vols[0]).unwrap();
        let v2 = std::fs::read(&vols[1]).unwrap();
        let v3 = std::fs::read(&vols[2]).unwrap();
        let v4 = std::fs::read(&vols[3]).unwrap();

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "w13_part1_absent",
            &[
                ("nr.part1.rar", v1.as_slice(), 4096),
                ("nr.part1.rar", v1.as_slice(), 4096),
                ("nr.part2.rar", v2.as_slice(), 4096),
                ("nr.part3.rar", v3.as_slice(), 4096),
                ("nr.part4.rar", v4.as_slice(), 4096),
            ],
        );
        // Drop ALL segments of `nr.part1.rar` so it is 100% absent on disk.
        for mid in &file_mids[0] {
            assert!(bodies.remove(mid).is_some());
        }

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "w13.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("Case_w13".into()),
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
            "w13: 100% absent nr.part1.rar with intact nr.part1.1.rar must complete: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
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
            "w13: expected 1 extracted .bin file in {final_dir:?}, got {entries:?}"
        );
        assert_eq!(
            std::fs::read(bin_files[0]).unwrap(),
            payload,
            "w13: extracted payload must match byte-for-byte"
        );
        assert!(
            entries
                .iter()
                .all(|p| p.extension().and_then(|e| e.to_str()) != Some("rar")),
            "w13: Delete mode must clean up source RAR volumes, got {entries:?}"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_pp_download_fails_on_missing_or_omitted_segments_even_when_par2_present_k4_through_k8_c5d_c6d(
) {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::par2::create_par2_set;

    let x_data = test_deterministic_payload(0x4B34_0001, 32 * 1024);
    let y_data = test_deterministic_payload(0x4B34_0002, 32 * 1024);
    let rar_payload = test_deterministic_payload(0x4B37_0001, 64 * 1024);

    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // PAR2 set covering `x.bin` only (leaving `y.bin` uncovered).
    let x_path = src_dir.join("x.bin");
    std::fs::write(&x_path, &x_data).unwrap();
    let x_par2 = create_par2_set(
        std::slice::from_ref(&x_path),
        &src_dir,
        "x",
        4096,
        &[(0, 8)],
    )
    .unwrap();
    let px = std::fs::read(&x_par2[0]).unwrap();
    let vx = std::fs::read(&x_par2[1]).unwrap();

    // Multi-volume RAR5 set + PAR2 covering all 4 volumes (for `k7` and `k7_rev`).
    let rar_dir = tmp_src.path().join("rar");
    std::fs::create_dir_all(&rar_dir).unwrap();
    let vol_names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();
    let vols = create_rar5_volumes(
        &[("payload.bin", rar_payload.as_slice())],
        &rar_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let set_par2 = create_par2_set(&vols, &rar_dir, "set", 4096, &[(0, 8)]).unwrap();
    let v1 = std::fs::read(&vols[0]).unwrap();
    let v2 = std::fs::read(&vols[1]).unwrap();
    let v3 = std::fs::read(&vols[2]).unwrap();
    let v4 = std::fs::read(&vols[3]).unwrap();
    let p_set = std::fs::read(&set_par2[0]).unwrap();
    let v_set = std::fs::read(&set_par2[1]).unwrap();
    let fake_rev = test_deterministic_payload(0x5245_5601, 16 * 1024);

    enum FaultKind {
        MissingNntp { file_idx: usize, seg_idx: usize },
        OmitNzbSeg { file_idx: usize, seg_idx: usize },
    }

    #[allow(clippy::type_complexity)]
    let fail_cases: Vec<(
        &str,
        Vec<(&str, &[u8])>,
        FaultKind,
        Option<usize>, // optional `.vol` file index that must NEVER be fetched
    )> = vec![
        // k4: uncovered `y.bin` missing 1 NNTP segment while `x.par2` + `x.vol` exist
        (
            "k4_uncovered_nntp_missing",
            vec![
                ("x.bin", x_data.as_slice()),
                ("y.bin", y_data.as_slice()),
                ("x.par2", px.as_slice()),
                ("x.vol0+8.par2", vx.as_slice()),
            ],
            FaultKind::MissingNntp {
                file_idx: 1,
                seg_idx: 2,
            },
            Some(3),
        ),
        // c5d: uncovered `y.bin` omitted middle NZB segment while `x.par2` + `x.vol` exist
        (
            "c5d_uncovered_omitted_mid",
            vec![
                ("x.bin", x_data.as_slice()),
                ("y.bin", y_data.as_slice()),
                ("x.par2", px.as_slice()),
                ("x.vol0+8.par2", vx.as_slice()),
            ],
            FaultKind::OmitNzbSeg {
                file_idx: 1,
                seg_idx: 2,
            },
            Some(3),
        ),
        // c6d: uncovered `y.bin` omitted trailing NZB segment while `x.par2` + `x.vol` exist
        (
            "c6d_uncovered_omitted_tail",
            vec![
                ("x.bin", x_data.as_slice()),
                ("y.bin", y_data.as_slice()),
                ("x.par2", px.as_slice()),
                ("x.vol0+8.par2", vx.as_slice()),
            ],
            FaultKind::OmitNzbSeg {
                file_idx: 1,
                seg_idx: 7,
            },
            Some(3),
        ),
        // k5: PAR2-covered `x.bin` missing 1 NNTP segment with `x.par2` + `x.vol`
        (
            "k5_covered_nntp_missing",
            vec![
                ("x.bin", x_data.as_slice()),
                ("x.par2", px.as_slice()),
                ("x.vol0+8.par2", vx.as_slice()),
            ],
            FaultKind::MissingNntp {
                file_idx: 0,
                seg_idx: 2,
            },
            Some(2),
        ),
        // k5_obf: PAR2-covered `x.bin` missing 1 NNTP segment with obfuscated recovery volume
        (
            "k5_obf_recovery_nntp_missing",
            vec![
                ("obf_rec_blob", vx.as_slice()),
                ("x.bin", x_data.as_slice()),
                ("x.par2", px.as_slice()),
            ],
            FaultKind::MissingNntp {
                file_idx: 1,
                seg_idx: 2,
            },
            None,
        ),
        // k6: PAR2-covered `x.bin` omitted middle NZB segment with `x.par2` + `x.vol`
        (
            "k6_covered_omitted_mid",
            vec![
                ("x.bin", x_data.as_slice()),
                ("x.par2", px.as_slice()),
                ("x.vol0+8.par2", vx.as_slice()),
            ],
            FaultKind::OmitNzbSeg {
                file_idx: 0,
                seg_idx: 2,
            },
            Some(2),
        ),
        // k7: multi-volume RAR `nr.part2.rar` missing 1 NNTP segment with `set.par2` + `set.vol`
        (
            "k7_rar_par2_nntp_missing",
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
                ("set.par2", p_set.as_slice()),
                ("set.vol0+8.par2", v_set.as_slice()),
            ],
            FaultKind::MissingNntp {
                file_idx: 1,
                seg_idx: 2,
            },
            Some(5),
        ),
        // k7_rev: multi-volume RAR `nr.part2.rar` missing 1 NNTP segment with `.rev` file present
        (
            "k7_rar_rev_nntp_missing",
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
                ("nr.part01.rev", fake_rev.as_slice()),
            ],
            FaultKind::MissingNntp {
                file_idx: 1,
                seg_idx: 2,
            },
            None,
        ),
        // k8: control (no PAR2), `x.bin` missing 1 NNTP segment
        (
            "k8_no_par2_nntp_missing",
            vec![("x.bin", x_data.as_slice())],
            FaultKind::MissingNntp {
                file_idx: 0,
                seg_idx: 2,
            },
            None,
        ),
    ];

    for (tag, files, fault, vol_idx) in fail_cases {
        let tmp = tempfile::tempdir().unwrap();
        let fixture_specs: Vec<(&str, &[u8], usize)> = files
            .iter()
            .map(|(name, data)| (*name, *data, 4096))
            .collect();
        let (mut nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(tag, &fixture_specs);
        match fault {
            FaultKind::MissingNntp { file_idx, seg_idx } => {
                assert!(bodies.remove(&file_mids[file_idx][seg_idx]).is_some());
            }
            FaultKind::OmitNzbSeg { file_idx, seg_idx } => {
                nzb_xml = omit_nzb_segment_mid(&nzb_xml, &file_mids[file_idx][seg_idx]);
            }
        }

        let (port, reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Download),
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
            "{tag}: pp=Download with missing/omitted segment must FAIL even if PAR2/REV exists: stage_log={:?}",
            done.stage_log
        );
        assert_eq!(
            done.fail_message, "Download failed - Not on your server(s)",
            "{tag}: unexpected fail_message"
        );
        assert!(!done.published, "{tag}: failed job must not be published");
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{tag}: complete_dir must remain empty on failed download"
        );
        if let Some(v_idx) = vol_idx {
            let fetched = reqs.lock().clone();
            for vol_mid in &file_mids[v_idx] {
                assert!(
                    !fetched.iter().any(|r| r == vol_mid),
                    "{tag}: pp=Download must never fetch PAR2 recovery volume segment {vol_mid}"
                );
            }
        }
        srv.abort();
    }

    // Positive controls at `pp=Download`:
    // 1. Intact `x.bin` + `x.par2` + `x.vol0+8.par2` -> MUST COMPLETE byte-exact without fetching `.vol`.
    // 2. Intact `x.bin` + `x.par2` (missing 1 NNTP seg) + `x.vol0+8.par2` -> MUST COMPLETE byte-exact without fetching `.vol`.
    for (tag, drop_par2_index_seg) in [
        ("pos_ctrl_intact_with_par2", false),
        ("pos_ctrl_intact_data_missing_par2_seg", true),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("x.bin", x_data.as_slice(), 4096),
                ("x.par2", px.as_slice(), 4096),
                ("x.vol0+8.par2", vx.as_slice(), 4096),
            ],
        );
        if drop_par2_index_seg {
            assert!(bodies.remove(&file_mids[1][0]).is_some());
        }

        let (port, reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Download),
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
            "{tag}: intact data at pp=Download must complete: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(
            std::fs::read(final_dir.join("x.bin")).unwrap(),
            x_data,
            "{tag}: published x.bin must match byte-for-byte"
        );
        let fetched = reqs.lock().clone();
        for vol_mid in &file_mids[2] {
            assert!(
                !fetched.iter().any(|r| r == vol_mid),
                "{tag}: pp=Download must never fetch PAR2 recovery volume segment {vol_mid}"
            );
        }
        srv.abort();
    }
}

#[tokio::test]
async fn test_ignorable_aux_and_rev_missing_segments_succeed_when_data_intact_p3_p4_p5_p12() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::par2::create_par2_set;

    let x_data = test_deterministic_payload(0x5033_0001, 32 * 1024);
    let nfo_data = test_deterministic_payload(0x5033_0002, 12 * 1024);
    let sfv_data = test_deterministic_payload(0x5033_0003, 12 * 1024);
    let fake_rev = test_deterministic_payload(0x5035_0001, 16 * 1024);
    let rar_payload = test_deterministic_payload(0x5035_0002, 64 * 1024);

    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // PAR2 set covering both `x.bin` and `x.nfo` (for `p3` / `p3o`).
    let x_path = src_dir.join("x.bin");
    let nfo_path = src_dir.join("x.nfo");
    std::fs::write(&x_path, &x_data).unwrap();
    std::fs::write(&nfo_path, &nfo_data).unwrap();
    let xnfo_par2 = create_par2_set(
        &[x_path.clone(), nfo_path.clone()],
        &src_dir,
        "x",
        4096,
        &[(0, 8)],
    )
    .unwrap();
    let px_with_nfo = std::fs::read(&xnfo_par2[0]).unwrap();
    let vx_with_nfo = std::fs::read(&xnfo_par2[1]).unwrap();

    // PAR2 set covering `x.bin` only (for `p12` with `x.sfv`).
    let sfv_dir = tmp_src.path().join("sfv");
    std::fs::create_dir_all(&sfv_dir).unwrap();
    let x_sfv_path = sfv_dir.join("x.bin");
    std::fs::write(&x_sfv_path, &x_data).unwrap();
    let x_only_par2 = create_par2_set(
        std::slice::from_ref(&x_sfv_path),
        &sfv_dir,
        "x",
        4096,
        &[(0, 8)],
    )
    .unwrap();
    let px_only = std::fs::read(&x_only_par2[0]).unwrap();
    let vx_only = std::fs::read(&x_only_par2[1]).unwrap();

    // PAR2 set covering solo `only.nfo` (for negative control).
    let solo_dir = tmp_src.path().join("solo");
    std::fs::create_dir_all(&solo_dir).unwrap();
    let solo_nfo_path = solo_dir.join("only.nfo");
    std::fs::write(&solo_nfo_path, &nfo_data).unwrap();
    let solo_par2 = create_par2_set(
        std::slice::from_ref(&solo_nfo_path),
        &solo_dir,
        "only",
        4096,
        &[(0, 8)],
    )
    .unwrap();
    let p_solo = std::fs::read(&solo_par2[0]).unwrap();
    let v_solo = std::fs::read(&solo_par2[1]).unwrap();

    // Intact 4-volume RAR5 set + PAR2 covering the volumes (for `p5` and `p5p`).
    let rar_dir = tmp_src.path().join("rar");
    std::fs::create_dir_all(&rar_dir).unwrap();
    let vol_names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();
    let vols = create_rar5_volumes(
        &[("payload.bin", rar_payload.as_slice())],
        &rar_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let set_par2 = create_par2_set(&vols, &rar_dir, "set", 4096, &[(0, 8)]).unwrap();
    let v1 = std::fs::read(&vols[0]).unwrap();
    let v2 = std::fs::read(&vols[1]).unwrap();
    let v3 = std::fs::read(&vols[2]).unwrap();
    let v4 = std::fs::read(&vols[3]).unwrap();
    let p_set = std::fs::read(&set_par2[0]).unwrap();
    let v_set = std::fs::read(&set_par2[1]).unwrap();

    enum AuxFault {
        MissingNntp { file_idx: usize, seg_idx: usize },
        OmitNzbSeg { file_idx: usize, seg_idx: usize },
    }

    #[allow(clippy::type_complexity)]
    let pass_cases: Vec<(
        &str,
        PostProcessLevel,
        Vec<(&str, &[u8])>,
        AuxFault,
        Vec<(&str, &[u8])>, // files that must exist byte-exact in final_dir
        Option<usize>,      // optional `.vol` file index that must NEVER be fetched
    )> = vec![
        // p3: intact x.bin + x.par2 + x.vol0+8.par2 + x.nfo (missing 1 NNTP seg) at pp=Download
        (
            "p3_nfo_missing_pp_download",
            PostProcessLevel::Download,
            vec![
                ("x.bin", x_data.as_slice()),
                ("x.nfo", nfo_data.as_slice()),
                ("x.par2", px_with_nfo.as_slice()),
                ("x.vol0+8.par2", vx_with_nfo.as_slice()),
            ],
            AuxFault::MissingNntp {
                file_idx: 1,
                seg_idx: 1,
            },
            vec![("x.bin", x_data.as_slice())],
            Some(3),
        ),
        // p3o: intact x.bin + x.par2 + x.vol0+8.par2 + x.nfo (omitted 1 NZB seg) at pp=Download
        (
            "p3o_nfo_omitted_pp_download",
            PostProcessLevel::Download,
            vec![
                ("x.bin", x_data.as_slice()),
                ("x.nfo", nfo_data.as_slice()),
                ("x.par2", px_with_nfo.as_slice()),
                ("x.vol0+8.par2", vx_with_nfo.as_slice()),
            ],
            AuxFault::OmitNzbSeg {
                file_idx: 1,
                seg_idx: 1,
            },
            vec![("x.bin", x_data.as_slice())],
            Some(3),
        ),
        // p4 (pp=Download): intact x.bin + x.nfo missing 1 seg WITHOUT PAR2
        (
            "p4_no_par2_nfo_missing_pp_download",
            PostProcessLevel::Download,
            vec![("x.bin", x_data.as_slice()), ("x.nfo", nfo_data.as_slice())],
            AuxFault::MissingNntp {
                file_idx: 1,
                seg_idx: 1,
            },
            vec![("x.bin", x_data.as_slice())],
            None,
        ),
        // p4 (pp=Delete): intact x.bin + x.nfo missing 1 seg WITHOUT PAR2
        (
            "p4_no_par2_nfo_missing_pp_delete",
            PostProcessLevel::Delete,
            vec![("x.bin", x_data.as_slice()), ("x.nfo", nfo_data.as_slice())],
            AuxFault::MissingNntp {
                file_idx: 1,
                seg_idx: 1,
            },
            vec![("x.bin", x_data.as_slice())],
            None,
        ),
        // p12: intact x.bin + x.par2 + x.vol0+8.par2 + x.sfv missing 1 seg at pp=Download
        (
            "p12_sfv_missing_pp_download",
            PostProcessLevel::Download,
            vec![
                ("x.bin", x_data.as_slice()),
                ("x.sfv", sfv_data.as_slice()),
                ("x.par2", px_only.as_slice()),
                ("x.vol0+8.par2", vx_only.as_slice()),
            ],
            AuxFault::MissingNntp {
                file_idx: 1,
                seg_idx: 1,
            },
            vec![("x.bin", x_data.as_slice())],
            Some(3),
        ),
        // p5: intact RAR volumes + nr.part01.rev missing 1 seg (without PAR2) at pp=Download
        (
            "p5_rar_rev_missing_no_par2_pp_download",
            PostProcessLevel::Download,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
                ("nr.part01.rev", fake_rev.as_slice()),
            ],
            AuxFault::MissingNntp {
                file_idx: 4,
                seg_idx: 1,
            },
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            None,
        ),
        // p5p: intact RAR volumes + nr.part01.rev missing 1 seg (with PAR2) at pp=Download
        (
            "p5p_rar_rev_missing_with_par2_pp_download",
            PostProcessLevel::Download,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
                ("nr.part01.rev", fake_rev.as_slice()),
                ("set.par2", p_set.as_slice()),
                ("set.vol0+8.par2", v_set.as_slice()),
            ],
            AuxFault::MissingNntp {
                file_idx: 4,
                seg_idx: 1,
            },
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            Some(6),
        ),
    ];

    for (tag, pp_level, files, fault, expected_intact, vol_idx) in pass_cases {
        let tmp = tempfile::tempdir().unwrap();
        let fixture_specs: Vec<(&str, &[u8], usize)> = files
            .iter()
            .map(|(name, data)| (*name, *data, 4096))
            .collect();
        let (mut nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(tag, &fixture_specs);
        match fault {
            AuxFault::MissingNntp { file_idx, seg_idx } => {
                assert!(bodies.remove(&file_mids[file_idx][seg_idx]).is_some());
            }
            AuxFault::OmitNzbSeg { file_idx, seg_idx } => {
                nzb_xml = omit_nzb_segment_mid(&nzb_xml, &file_mids[file_idx][seg_idx]);
            }
        }

        let (port, reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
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
            "{tag}: intact data with missing/omitted aux or .rev segment must complete: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(
            done.fail_message.is_empty(),
            "{tag}: unexpected fail_message"
        );
        assert!(done.published, "{tag}: completed job must be published");
        let final_dir = done.final_dir.unwrap();
        for (fname, expected_bytes) in expected_intact {
            assert_eq!(
                std::fs::read(final_dir.join(fname)).unwrap(),
                expected_bytes,
                "{tag}: published {fname} must match byte-for-byte"
            );
        }
        if let Some(v_idx) = vol_idx {
            let fetched = reqs.lock().clone();
            for vol_mid in &file_mids[v_idx] {
                assert!(
                    !fetched.iter().any(|r| r == vol_mid),
                    "{tag}: pp=Download must never fetch PAR2 recovery volume segment {vol_mid}"
                );
            }
        }
        srv.abort();
    }

    // Negative controls: solo ignorable aux file (NO non-aux data file) missing 1 seg MUST FAIL.
    #[allow(clippy::type_complexity)]
    let neg_cases: Vec<(&str, PostProcessLevel, Vec<(&str, &[u8])>, Option<usize>)> = vec![
        (
            "neg_solo_nfo_missing_pp_download",
            PostProcessLevel::Download,
            vec![("only.nfo", nfo_data.as_slice())],
            None,
        ),
        (
            "neg_solo_nfo_with_par2_missing_pp_download",
            PostProcessLevel::Download,
            vec![
                ("only.nfo", nfo_data.as_slice()),
                ("only.par2", p_solo.as_slice()),
                ("only.vol0+8.par2", v_solo.as_slice()),
            ],
            Some(2),
        ),
        (
            "neg_solo_nfo_missing_pp_delete",
            PostProcessLevel::Delete,
            vec![("only.nfo", nfo_data.as_slice())],
            None,
        ),
    ];

    for (tag, pp_level, files, vol_idx) in neg_cases {
        let tmp = tempfile::tempdir().unwrap();
        let fixture_specs: Vec<(&str, &[u8], usize)> = files
            .iter()
            .map(|(name, data)| (*name, *data, 4096))
            .collect();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(tag, &fixture_specs);
        assert!(bodies.remove(&file_mids[0][1]).is_some());

        let (port, reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let complete_dir = cfg.complete_dir.clone();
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
            JobStatus::Failed,
            "{tag}: solo ignorable aux file with no non-aux data file must FAIL: stage_log={:?}",
            done.stage_log
        );
        assert_eq!(
            done.fail_message, "Download failed - Not on your server(s)",
            "{tag}: unexpected fail_message"
        );
        assert!(!done.published, "{tag}: failed job must not be published");
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{tag}: complete_dir must remain empty on failed download"
        );
        if let Some(v_idx) = vol_idx {
            let fetched = reqs.lock().clone();
            for vol_mid in &file_mids[v_idx] {
                assert!(
                    !fetched.iter().any(|r| r == vol_mid),
                    "{tag}: pp=Download must never fetch PAR2 recovery volume segment {vol_mid}"
                );
            }
        }
        srv.abort();
    }
}
