use super::*;
use nzbrush_core::archive::create_rar5_volumes;
use nzbrush_core::par2::create_par2_set;
use nzbrush_core::rar_recovery::append_rar5_recovery_record;

#[derive(Clone, Copy)]
enum SegFault {
    None,
    MissingNntp { file_idx: usize, seg_idx: usize },
    OmitNzbSeg { file_idx: usize, seg_idx: usize },
}

fn build_faulted_nzb(tag: &str, files: &[(&str, &[u8])], fault: SegFault) -> BuiltYencNzb {
    let mut builder = NzbFixtureBuilder::new(tag);
    for (idx, &(fname, data)) in files.iter().enumerate() {
        let mut spec = NzbFileSpec::new(fname, data, 4096);
        match fault {
            SegFault::MissingNntp { file_idx, seg_idx } if file_idx == idx => {
                spec = spec.drop_articles(&[seg_idx]);
            }
            SegFault::OmitNzbSeg { file_idx, seg_idx } if file_idx == idx => {
                spec = spec.omit_segments(&[seg_idx]);
            }
            _ => {}
        }
        builder = builder.add_file(spec);
    }
    builder.build().into_parts()
}

fn make_par2_pair(src_dir: &Path, files: &[(&str, &[u8])], stem: &str) -> (Vec<u8>, Vec<u8>) {
    std::fs::create_dir_all(src_dir).unwrap();
    let paths: Vec<PathBuf> = files
        .iter()
        .map(|&(name, bytes)| {
            let p = src_dir.join(name);
            std::fs::write(&p, bytes).unwrap();
            p
        })
        .collect();
    let out = create_par2_set(&paths, src_dir, stem, 4096, &[(0, 8)]).unwrap();
    (
        std::fs::read(&out[0]).unwrap(),
        std::fs::read(&out[1]).unwrap(),
    )
}

fn make_rar5_4vols(
    rar_dir: &Path,
    stem: &str,
    payload: &[u8],
    with_rr: bool,
) -> (Vec<PathBuf>, [Vec<u8>; 4]) {
    std::fs::create_dir_all(rar_dir).unwrap();
    let vol_names: Vec<String> = (1..=4).map(|i| format!("{stem}.part{i}.rar")).collect();
    let vols = create_rar5_volumes(
        &[("payload.bin", payload)],
        rar_dir,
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
    (vols, bytes)
}

fn assert_failed_empty_complete(engine: &TestEngine, nzo_id: &str, tag: &str) -> JobRecord {
    let failed = engine.assert_failed(nzo_id);
    assert!(!failed.published, "{tag}: failed job must not be published");
    let complete_dir = engine.complete_dir();
    assert!(
        !complete_dir.exists() || std::fs::read_dir(complete_dir).unwrap().next().is_none(),
        "{tag}: complete_dir must remain empty on failed job"
    );
    failed
}

fn assert_vol_never_fetched(srv: &MockNntpTestServer, vol_mids: &[String], tag: &str) {
    let fetched = srv.requested_mids();
    for vol_mid in vol_mids {
        assert!(
            !fetched.iter().any(|r| r == vol_mid),
            "{tag}: pp=Download must never fetch PAR2 recovery volume segment {vol_mid}"
        );
    }
}

#[tokio::test]
async fn test_nzb_omitted_segment_coverage_gap_gated_and_repaired_ctl1_through_ctl6_and_sub5_sub6()
{
    let x_data = deterministic_payload(0x4354_0001, 32 * 1024);
    let y_data = deterministic_payload(0x4354_0002, 32 * 1024);
    let diff_data = deterministic_payload(0x4354_0003, 32 * 1024);

    let tmp_src = tempfile::tempdir().unwrap();
    let (px, vx) = make_par2_pair(&tmp_src.path().join("src"), &[("x.bin", &x_data)], "x");

    // 1. Omitted-segment failure cases:
    // - ctl1 & ctl2: omitted middle/trailing segment without PAR2 -> MUST FAIL.
    // - ctl5 & ctl6: uncovered `y.bin` omitted middle/trailing seg alongside PAR2-covered `x.bin` -> MUST FAIL.
    // - sub5_diff_content: DIFFERENT-content `x.1.bin` omitted middle seg -> MUST FAIL.
    #[allow(clippy::type_complexity)]
    let omitted_fail_cases: Vec<(&str, Vec<(&str, &[u8])>, usize, usize, Option<&str>)> = vec![
        ("ctl1_omitted_mid", vec![("x.bin", &x_data)], 0, 2, None),
        ("ctl2_omitted_tail", vec![("x.bin", &x_data)], 0, 7, None),
        (
            "ctl5_uncovered_omitted_mid",
            vec![
                ("x.bin", &x_data),
                ("y.bin", &y_data),
                ("x.par2", &px),
                ("x.vol0+8.par2", &vx),
            ],
            1,
            2,
            Some("y.bin"),
        ),
        (
            "ctl6_uncovered_omitted_tail",
            vec![
                ("x.bin", &x_data),
                ("y.bin", &y_data),
                ("x.par2", &px),
                ("x.vol0+8.par2", &vx),
            ],
            1,
            7,
            Some("y.bin"),
        ),
        (
            "sub5_diff_content",
            vec![
                ("x.bin", &x_data),
                ("x.bin", &diff_data),
                ("x.par2", &px),
                ("x.vol0+8.par2", &vx),
            ],
            1,
            2,
            Some("x.1.bin"),
        ),
    ];

    for (tag, files, file_idx, seg_idx, expected_target) in omitted_fail_cases {
        let (nzb_xml, bodies, _mids) =
            build_faulted_nzb(tag, &files, SegFault::OmitNzbSeg { file_idx, seg_idx });
        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::with_nntp(&srv);
        let nzo_id = engine
            .add_simple_and_run_idle(
                &format!("{tag}.nzb"),
                &nzb_xml,
                &format!("Case_{tag}"),
                PostProcessLevel::Delete,
            )
            .await;
        let done = assert_failed_empty_complete(&engine, &nzo_id, tag);
        if let Some(target_name) = expected_target {
            assert!(
                done.fail_message.contains(target_name)
                    && done
                        .fail_message
                        .contains("incomplete assembly / missing NZB segment"),
                "{tag}: unexpected fail_message: {:?}",
                done.fail_message
            );
        }
    }

    // 2. ctl3 (`x.bin` + `x.par2` + `x.vol0+8.par2`, omitted middle segment): PAR2 repairs & Completed byte-exact.
    {
        let (nzb_xml, bodies, _mids) = build_faulted_nzb(
            "ctl3_par2_repaired",
            &[("x.bin", &x_data), ("x.par2", &px), ("x.vol0+8.par2", &vx)],
            SegFault::OmitNzbSeg {
                file_idx: 0,
                seg_idx: 2,
            },
        );
        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::with_nntp(&srv);
        let nzo_id = engine
            .add_simple_and_run_idle("ctl3.nzb", &nzb_xml, "Case_ctl3", PostProcessLevel::Delete)
            .await;
        let (_done, final_dir) = engine.assert_published(&nzo_id);
        assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_data);
    }

    // 3. sub5_diff_mids (middle gap inside and outside 16 KiB prefix) & sub6_diff_mids (trailing gap):
    //    second copy `x.1.bin` with DIFFERENT message-ids and omitted NZB segment -> Completed,
    //    damaged `x.1.bin` removed, ONLY intact `x.bin` published byte-exact!
    for (tag, omit_seg_idx) in [
        ("sub5_diff_mids_mid_in_16k", 2usize),
        ("sub5_diff_mids_mid_post_16k", 4usize),
        ("sub6_diff_mids_tail", 7usize),
    ] {
        let (nzb_xml, bodies, _mids) = build_faulted_nzb(
            tag,
            &[
                ("x.bin", &x_data),
                ("x.bin", &x_data),
                ("x.par2", &px),
                ("x.vol0+8.par2", &vx),
            ],
            SegFault::OmitNzbSeg {
                file_idx: 1,
                seg_idx: omit_seg_idx,
            },
        );
        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::with_nntp(&srv);
        let nzo_id = engine
            .add_simple_and_run_idle(
                &format!("{tag}.nzb"),
                &nzb_xml,
                &format!("Case_{tag}"),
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
            slog.contains(
                "Removed damaged duplicate 'x.1.bin' (incomplete assembly / missing NZB segment; verified base 'x.bin')"
            ),
            "{tag}: stage log must explain incomplete-assembly duplicate removal: {slog}"
        );
    }

    // 4. Step 1b RAR5 RR E2E: RAR5 volume with embedded RR, NO PAR2, omitted middle NZB segment,
    //    `pp=Repair` -> Step 1b detects incomplete assembly, repairs via RR, publishes byte-exact!
    {
        let payload = deterministic_payload(0x5252_0005, 64 * 1024);
        let (_vols, [v1, v2, v3, v4]) =
            make_rar5_4vols(&tmp_src.path().join("rr_src"), "rr", &payload, true);
        let (nzb_xml, bodies, _mids) = build_faulted_nzb(
            "rr5_omitted_seg_repair",
            &[
                ("rr.part1.rar", &v1),
                ("rr.part2.rar", &v2),
                ("rr.part3.rar", &v3),
                ("rr.part4.rar", &v4),
            ],
            SegFault::OmitNzbSeg {
                file_idx: 1,
                seg_idx: 2,
            },
        );
        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::with_nntp(&srv);
        let nzo_id = engine
            .add_simple_and_run_idle(
                "rr5_omitted_seg.nzb",
                &nzb_xml,
                "Case_rr5_omitted_seg",
                PostProcessLevel::Repair,
            )
            .await;
        let (_done, final_dir) = engine.assert_published(&nzo_id);
        assert_eq!(std::fs::read(final_dir.join("rr.part2.rar")).unwrap(), v2);
    }
}

#[tokio::test]
async fn test_e26z_z1_and_w13_end_to_end() {
    // 1. `e26z_z1`: distinct `same.1.bin` (`z2`) whose ONLY verified segment is an all-zero slice
    //    shared with PAR2-covered `same.bin` (`z1`) -> MUST FAIL and NEVER silently delete `same.1.bin`!
    //    Verify both NNTP-missing segments (1..7 absent on server) and NZB-omitted segments (1..7 omitted).
    let mut z1 = deterministic_payload(0x4532_6001, 32 * 1024);
    let mut z2 = deterministic_payload(0x4532_6002, 32 * 1024);
    z1[28_672..32_768].fill(0);
    z2[28_672..32_768].fill(0);

    let tmp_src = tempfile::tempdir().unwrap();
    let (p_same, v_same) =
        make_par2_pair(&tmp_src.path().join("src"), &[("same.bin", &z1)], "same");

    for (tag, omit_in_nzb) in [
        ("e26z_z1_missing_segs", false),
        ("e26z_z1_omitted_segs", true),
    ] {
        // Leave ONLY segment 8 (index 7, the all-zero slice) available for `same.1.bin`.
        let drop_or_omit = [0, 1, 2, 3, 4, 5, 6];
        let dup_spec = if omit_in_nzb {
            NzbFileSpec::new("same.bin", &z2, 4096).omit_segments(&drop_or_omit)
        } else {
            NzbFileSpec::new("same.bin", &z2, 4096).drop_articles(&drop_or_omit)
        };
        let (nzb_xml, bodies) = NzbFixtureBuilder::new(tag)
            .file("same.bin", &z1, 4096)
            .add_file(dup_spec)
            .file("same.par2", &p_same, 4096)
            .file("same.vol0+8.par2", &v_same, 4096)
            .build()
            .into_xml_and_bodies();

        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::with_nntp(&srv);
        let nzo_id = engine
            .add_simple_and_run_idle(
                &format!("{tag}.nzb"),
                &nzb_xml,
                &format!("Case_{tag}"),
                PostProcessLevel::Delete,
            )
            .await;
        let done = assert_failed_empty_complete(&engine, &nzo_id, tag);
        assert!(
            done.fail_message.contains("same.1.bin"),
            "{tag}: fail_message must identify same.1.bin: {:?}",
            done.fail_message
        );
        assert!(
            done.work_dir.join("same.1.bin").is_file(),
            "{tag}: distinct same.1.bin must NOT be deleted on failure"
        );
    }

    // 2. `w13`: 4-volume RAR5 set with NO PAR2 and NO RR; `nr.part1.rar` is 100% absent on NNTP,
    //    while duplicate `nr.part1.1.rar` is intact -> MUST COMPLETE byte-exact!
    {
        let payload = deterministic_payload(0x5731_3001, 64 * 1024);
        let (_vols, [v1, v2, v3, v4]) =
            make_rar5_4vols(&tmp_src.path().join("rar_src"), "nr", &payload, false);
        let (nzb_xml, mut bodies, file_mids) = build_yenc_nzb(
            "w13_part1_absent",
            &[
                ("nr.part1.rar", &v1, 4096),
                ("nr.part1.rar", &v1, 4096),
                ("nr.part2.rar", &v2, 4096),
                ("nr.part3.rar", &v3, 4096),
                ("nr.part4.rar", &v4, 4096),
            ],
        );
        for mid in &file_mids[0] {
            assert!(bodies.remove(mid).is_some());
        }

        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::with_serial_nntp(&srv);
        let nzo_id = engine
            .add_simple_and_run_idle("w13.nzb", &nzb_xml, "Case_w13", PostProcessLevel::Delete)
            .await;
        let (_done, final_dir) = engine.assert_published(&nzo_id);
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
    }
}

#[tokio::test]
async fn test_pp_download_fails_on_missing_or_omitted_segments_even_when_par2_present_k4_through_k8_c5d_c6d(
) {
    let x_data = deterministic_payload(0x4B34_0001, 32 * 1024);
    let y_data = deterministic_payload(0x4B34_0002, 32 * 1024);
    let rar_payload = deterministic_payload(0x4B37_0001, 64 * 1024);

    let tmp_src = tempfile::tempdir().unwrap();
    let (px, vx) = make_par2_pair(&tmp_src.path().join("src"), &[("x.bin", &x_data)], "x");

    let rar_dir = tmp_src.path().join("rar");
    let (vols, [v1, v2, v3, v4]) = make_rar5_4vols(&rar_dir, "nr", &rar_payload, false);
    let set_par2 = create_par2_set(&vols, &rar_dir, "set", 4096, &[(0, 8)]).unwrap();
    let p_set = std::fs::read(&set_par2[0]).unwrap();
    let v_set = std::fs::read(&set_par2[1]).unwrap();
    let fake_rev = deterministic_payload(0x5245_5601, 16 * 1024);

    #[allow(clippy::type_complexity)]
    let fail_cases: Vec<(
        &str,
        Vec<(&str, &[u8])>,
        SegFault,
        Option<usize>, // optional `.vol` file index that must NEVER be fetched
    )> = vec![
        (
            "k4_uncovered_nntp_missing",
            vec![
                ("x.bin", &x_data),
                ("y.bin", &y_data),
                ("x.par2", &px),
                ("x.vol0+8.par2", &vx),
            ],
            SegFault::MissingNntp {
                file_idx: 1,
                seg_idx: 2,
            },
            Some(3),
        ),
        (
            "c5d_uncovered_omitted_mid",
            vec![
                ("x.bin", &x_data),
                ("y.bin", &y_data),
                ("x.par2", &px),
                ("x.vol0+8.par2", &vx),
            ],
            SegFault::OmitNzbSeg {
                file_idx: 1,
                seg_idx: 2,
            },
            Some(3),
        ),
        (
            "c6d_uncovered_omitted_tail",
            vec![
                ("x.bin", &x_data),
                ("y.bin", &y_data),
                ("x.par2", &px),
                ("x.vol0+8.par2", &vx),
            ],
            SegFault::OmitNzbSeg {
                file_idx: 1,
                seg_idx: 7,
            },
            Some(3),
        ),
        (
            "k5_covered_nntp_missing",
            vec![("x.bin", &x_data), ("x.par2", &px), ("x.vol0+8.par2", &vx)],
            SegFault::MissingNntp {
                file_idx: 0,
                seg_idx: 2,
            },
            Some(2),
        ),
        (
            "k5_obf_recovery_nntp_missing",
            vec![("obf_rec_blob", &vx), ("x.bin", &x_data), ("x.par2", &px)],
            SegFault::MissingNntp {
                file_idx: 1,
                seg_idx: 2,
            },
            None,
        ),
        (
            "k6_covered_omitted_mid",
            vec![("x.bin", &x_data), ("x.par2", &px), ("x.vol0+8.par2", &vx)],
            SegFault::OmitNzbSeg {
                file_idx: 0,
                seg_idx: 2,
            },
            Some(2),
        ),
        (
            "k7_rar_par2_nntp_missing",
            vec![
                ("nr.part1.rar", &v1),
                ("nr.part2.rar", &v2),
                ("nr.part3.rar", &v3),
                ("nr.part4.rar", &v4),
                ("set.par2", &p_set),
                ("set.vol0+8.par2", &v_set),
            ],
            SegFault::MissingNntp {
                file_idx: 1,
                seg_idx: 2,
            },
            Some(5),
        ),
        (
            "k7_rar_rev_nntp_missing",
            vec![
                ("nr.part1.rar", &v1),
                ("nr.part2.rar", &v2),
                ("nr.part3.rar", &v3),
                ("nr.part4.rar", &v4),
                ("nr.part01.rev", &fake_rev),
            ],
            SegFault::MissingNntp {
                file_idx: 1,
                seg_idx: 2,
            },
            None,
        ),
        (
            "k8_no_par2_nntp_missing",
            vec![("x.bin", &x_data)],
            SegFault::MissingNntp {
                file_idx: 0,
                seg_idx: 2,
            },
            None,
        ),
    ];

    for (tag, files, fault, vol_idx) in fail_cases {
        let (nzb_xml, bodies, file_mids) = build_faulted_nzb(tag, &files, fault);
        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::with_nntp(&srv);
        let nzo_id = engine
            .add_simple_and_run_idle(
                &format!("{tag}.nzb"),
                &nzb_xml,
                &format!("Case_{tag}"),
                PostProcessLevel::Download,
            )
            .await;
        let done = assert_failed_empty_complete(&engine, &nzo_id, tag);
        assert_eq!(
            done.fail_message, "Download failed - Not on your server(s)",
            "{tag}: unexpected fail_message"
        );
        if let Some(v_idx) = vol_idx {
            assert_vol_never_fetched(&srv, &file_mids[v_idx], tag);
        }
    }

    // Positive controls at `pp=Download`:
    // 1. Intact `x.bin` + `x.par2` + `x.vol0+8.par2` -> MUST COMPLETE byte-exact without fetching `.vol`.
    // 2. Intact `x.bin` + `x.par2` (missing 1 NNTP seg) + `x.vol0+8.par2` -> MUST COMPLETE byte-exact without fetching `.vol`.
    for (tag, drop_par2_index_seg) in [
        ("pos_ctrl_intact_with_par2", false),
        ("pos_ctrl_intact_data_missing_par2_seg", true),
    ] {
        let fault = if drop_par2_index_seg {
            SegFault::MissingNntp {
                file_idx: 1,
                seg_idx: 0,
            }
        } else {
            SegFault::None
        };
        let (nzb_xml, bodies, file_mids) = build_faulted_nzb(
            tag,
            &[("x.bin", &x_data), ("x.par2", &px), ("x.vol0+8.par2", &vx)],
            fault,
        );
        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::with_nntp(&srv);
        let nzo_id = engine
            .add_simple_and_run_idle(
                &format!("{tag}.nzb"),
                &nzb_xml,
                &format!("Case_{tag}"),
                PostProcessLevel::Download,
            )
            .await;
        let (_done, final_dir) = engine.assert_published(&nzo_id);
        assert_eq!(
            std::fs::read(final_dir.join("x.bin")).unwrap(),
            x_data,
            "{tag}: published x.bin must match byte-for-byte"
        );
        assert_vol_never_fetched(&srv, &file_mids[2], tag);
    }
}

#[tokio::test]
async fn test_ignorable_aux_and_rev_missing_segments_succeed_when_data_intact_p3_p4_p5_p12() {
    let x_data = deterministic_payload(0x5033_0001, 32 * 1024);
    let nfo_data = deterministic_payload(0x5033_0002, 12 * 1024);
    let sfv_data = deterministic_payload(0x5033_0003, 12 * 1024);
    let fake_rev = deterministic_payload(0x5035_0001, 16 * 1024);
    let rar_payload = deterministic_payload(0x5035_0002, 64 * 1024);

    let tmp_src = tempfile::tempdir().unwrap();
    let (px_with_nfo, vx_with_nfo) = make_par2_pair(
        &tmp_src.path().join("src"),
        &[("x.bin", &x_data), ("x.nfo", &nfo_data)],
        "x",
    );
    let (px_only, vx_only) =
        make_par2_pair(&tmp_src.path().join("sfv"), &[("x.bin", &x_data)], "x");
    let (p_solo, v_solo) = make_par2_pair(
        &tmp_src.path().join("solo"),
        &[("only.nfo", &nfo_data)],
        "only",
    );

    let rar_dir = tmp_src.path().join("rar");
    let (vols, [v1, v2, v3, v4]) = make_rar5_4vols(&rar_dir, "nr", &rar_payload, false);
    let set_par2 = create_par2_set(&vols, &rar_dir, "set", 4096, &[(0, 8)]).unwrap();
    let p_set = std::fs::read(&set_par2[0]).unwrap();
    let v_set = std::fs::read(&set_par2[1]).unwrap();

    #[allow(clippy::type_complexity)]
    let pass_cases: Vec<(
        &str,
        PostProcessLevel,
        Vec<(&str, &[u8])>,
        SegFault,
        Vec<(&str, &[u8])>,
        Option<usize>,
    )> = vec![
        (
            "p3_nfo_missing_pp_download",
            PostProcessLevel::Download,
            vec![
                ("x.bin", &x_data),
                ("x.nfo", &nfo_data),
                ("x.par2", &px_with_nfo),
                ("x.vol0+8.par2", &vx_with_nfo),
            ],
            SegFault::MissingNntp {
                file_idx: 1,
                seg_idx: 1,
            },
            vec![("x.bin", &x_data)],
            Some(3),
        ),
        (
            "p3o_nfo_omitted_pp_download",
            PostProcessLevel::Download,
            vec![
                ("x.bin", &x_data),
                ("x.nfo", &nfo_data),
                ("x.par2", &px_with_nfo),
                ("x.vol0+8.par2", &vx_with_nfo),
            ],
            SegFault::OmitNzbSeg {
                file_idx: 1,
                seg_idx: 1,
            },
            vec![("x.bin", &x_data)],
            Some(3),
        ),
        (
            "p4_no_par2_nfo_missing_pp_download",
            PostProcessLevel::Download,
            vec![("x.bin", &x_data), ("x.nfo", &nfo_data)],
            SegFault::MissingNntp {
                file_idx: 1,
                seg_idx: 1,
            },
            vec![("x.bin", &x_data)],
            None,
        ),
        (
            "p4_no_par2_nfo_missing_pp_delete",
            PostProcessLevel::Delete,
            vec![("x.bin", &x_data), ("x.nfo", &nfo_data)],
            SegFault::MissingNntp {
                file_idx: 1,
                seg_idx: 1,
            },
            vec![("x.bin", &x_data)],
            None,
        ),
        (
            "p12_sfv_missing_pp_download",
            PostProcessLevel::Download,
            vec![
                ("x.bin", &x_data),
                ("x.sfv", &sfv_data),
                ("x.par2", &px_only),
                ("x.vol0+8.par2", &vx_only),
            ],
            SegFault::MissingNntp {
                file_idx: 1,
                seg_idx: 1,
            },
            vec![("x.bin", &x_data)],
            Some(3),
        ),
        (
            "p5_rar_rev_missing_no_par2_pp_download",
            PostProcessLevel::Download,
            vec![
                ("nr.part1.rar", &v1),
                ("nr.part2.rar", &v2),
                ("nr.part3.rar", &v3),
                ("nr.part4.rar", &v4),
                ("nr.part01.rev", &fake_rev),
            ],
            SegFault::MissingNntp {
                file_idx: 4,
                seg_idx: 1,
            },
            vec![
                ("nr.part1.rar", &v1),
                ("nr.part2.rar", &v2),
                ("nr.part3.rar", &v3),
                ("nr.part4.rar", &v4),
            ],
            None,
        ),
        (
            "p5p_rar_rev_missing_with_par2_pp_download",
            PostProcessLevel::Download,
            vec![
                ("nr.part1.rar", &v1),
                ("nr.part2.rar", &v2),
                ("nr.part3.rar", &v3),
                ("nr.part4.rar", &v4),
                ("nr.part01.rev", &fake_rev),
                ("set.par2", &p_set),
                ("set.vol0+8.par2", &v_set),
            ],
            SegFault::MissingNntp {
                file_idx: 4,
                seg_idx: 1,
            },
            vec![
                ("nr.part1.rar", &v1),
                ("nr.part2.rar", &v2),
                ("nr.part3.rar", &v3),
                ("nr.part4.rar", &v4),
            ],
            Some(6),
        ),
    ];

    for (tag, pp_level, files, fault, expected_intact, vol_idx) in pass_cases {
        let (nzb_xml, bodies, file_mids) = build_faulted_nzb(tag, &files, fault);
        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::with_nntp(&srv);
        let nzo_id = engine
            .add_simple_and_run_idle(
                &format!("{tag}.nzb"),
                &nzb_xml,
                &format!("Case_{tag}"),
                pp_level,
            )
            .await;
        let (_done, final_dir) = engine.assert_published(&nzo_id);
        for (fname, expected_bytes) in expected_intact {
            assert_eq!(
                std::fs::read(final_dir.join(fname)).unwrap(),
                expected_bytes,
                "{tag}: published {fname} must match byte-for-byte"
            );
        }
        if let Some(v_idx) = vol_idx {
            assert_vol_never_fetched(&srv, &file_mids[v_idx], tag);
        }
    }

    // Negative controls: solo ignorable aux file (NO non-aux data file) missing 1 seg MUST FAIL.
    #[allow(clippy::type_complexity)]
    let neg_cases: Vec<(&str, PostProcessLevel, Vec<(&str, &[u8])>, Option<usize>)> = vec![
        (
            "neg_solo_nfo_missing_pp_download",
            PostProcessLevel::Download,
            vec![("only.nfo", &nfo_data)],
            None,
        ),
        (
            "neg_solo_nfo_with_par2_missing_pp_download",
            PostProcessLevel::Download,
            vec![
                ("only.nfo", &nfo_data),
                ("only.par2", &p_solo),
                ("only.vol0+8.par2", &v_solo),
            ],
            Some(2),
        ),
        (
            "neg_solo_nfo_missing_pp_delete",
            PostProcessLevel::Delete,
            vec![("only.nfo", &nfo_data)],
            None,
        ),
    ];

    for (tag, pp_level, files, vol_idx) in neg_cases {
        let (nzb_xml, bodies, file_mids) = build_faulted_nzb(
            tag,
            &files,
            SegFault::MissingNntp {
                file_idx: 0,
                seg_idx: 1,
            },
        );
        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::with_nntp(&srv);
        let nzo_id = engine
            .add_simple_and_run_idle(
                &format!("{tag}.nzb"),
                &nzb_xml,
                &format!("Case_{tag}"),
                pp_level,
            )
            .await;
        let done = assert_failed_empty_complete(&engine, &nzo_id, tag);
        assert_eq!(
            done.fail_message, "Download failed - Not on your server(s)",
            "{tag}: unexpected fail_message"
        );
        if let Some(v_idx) = vol_idx {
            assert_vol_never_fetched(&srv, &file_mids[v_idx], tag);
        }
    }
}
