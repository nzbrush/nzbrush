use super::*;
use nzbrush_core::par2::{create_par2_set, load_par2_files};

const COLLIDING_FILE_LEN: usize = 512 * 1024;
const COLLIDING_SLICE_SIZE: usize = 64 * 1024;
const COLLIDING_SEG_SIZE: usize = 64 * 1024;

struct SingleFilePar2Set {
    data: Vec<u8>,
    par2_idx: Vec<u8>,
    par2_vols: Vec<Vec<u8>>,
    set_id: [u8; 16],
}

fn build_par2_set_for_bytes(
    data: Vec<u8>,
    filename: &str,
    stem: &str,
    slice_size: u64,
    vol_specs: &[(u32, u32)],
) -> SingleFilePar2Set {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let file_path = src_dir.join(filename);
    std::fs::write(&file_path, &data).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&file_path),
        &src_dir,
        stem,
        slice_size,
        vol_specs,
    )
    .unwrap();
    assert_eq!(par2_paths.len(), 1 + vol_specs.len());
    let set_id = *load_par2_files(&par2_paths).unwrap().keys().next().unwrap();
    let par2_idx = std::fs::read(&par2_paths[0]).unwrap();
    let par2_vols = par2_paths[1..]
        .iter()
        .map(|p| std::fs::read(p).unwrap())
        .collect();
    SingleFilePar2Set {
        data,
        par2_idx,
        par2_vols,
        set_id,
    }
}

fn build_single_file_par2_set(
    seed: u64,
    len: usize,
    filename: &str,
    stem: &str,
    slice_size: u64,
    vol_specs: &[(u32, u32)],
) -> SingleFilePar2Set {
    build_par2_set_for_bytes(
        deterministic_payload(seed, len),
        filename,
        stem,
        slice_size,
        vol_specs,
    )
}

fn drop_all_file_mids(bodies: &mut HashMap<String, Vec<u8>>, mids: &[String]) {
    for mid in mids {
        assert!(bodies.remove(mid).is_some());
    }
}

fn assert_complete_dir_empty(engine: &TestEngine, ctx: &str) {
    let dir = engine.complete_dir();
    assert!(
        !dir.exists() || std::fs::read_dir(dir).unwrap().next().is_none(),
        "{ctx}: nothing may be published to complete_dir"
    );
}

fn build_fixed_seg_nzb(tag: &str, entries: &[(&str, &[u8])], seg_size: usize) -> BuiltYencNzb {
    let mut builder = NzbFixtureBuilder::new(tag);
    for &(fname, raw) in entries {
        builder = builder.file(fname, raw, seg_size);
    }
    builder.build().into_parts()
}

#[tokio::test]
async fn test_missing_par2_index_multiset_named_bootstraps_deferred_vol_and_repairs() {
    // Repro k1 / iso i8 / vhdx i8:
    // Two independent named PAR2 sets (`x` and `y`). `x` is fully intact with `x.par2` and
    // deferred `x.vol0+8.par2`. `y.bin` is missing 1 segment, `y.par2` is missing (430), and
    // `y.vol0+8.par2` is deferred during download.
    let sx = build_single_file_par2_set(0x4B31_0001, 32 * 1024, "x.bin", "x", 4096, &[(0, 8)]);
    let sy = build_single_file_par2_set(0x4B31_0002, 32 * 1024, "y.bin", "y", 4096, &[(0, 8)]);

    let (nzb_xml, mut bodies, file_mids) = build_fixed_seg_nzb(
        "k1_multiset_missing_idx",
        &[
            ("x.bin", &sx.data),
            ("x.par2", &sx.par2_idx),
            ("x.vol0+8.par2", &sx.par2_vols[0]),
            ("y.bin", &sy.data),
            ("y.par2", &sy.par2_idx),
            ("y.vol0+8.par2", &sy.par2_vols[0]),
        ],
        4096,
    );
    assert!(bodies.remove(&file_mids[3][3]).is_some());
    drop_all_file_mids(&mut bodies, &file_mids[4]);

    let srv = MockNntpTestServer::spawn(bodies).await;
    let engine = TestEngine::with_nntp(&srv);
    let nzo_id = engine
        .add_simple_and_run_idle(
            "k1_multiset_missing_idx.nzb",
            &nzb_xml,
            "K1MultisetMissingIdx",
            PostProcessLevel::Delete,
        )
        .await;

    let (done, final_dir) = engine.assert_published(&nzo_id);
    assert!(
        done.warnings.is_empty(),
        "unexpected warnings: {:?}",
        done.warnings
    );
    assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), sx.data);
    assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), sy.data);
    for par2_name in ["x.par2", "x.vol0+8.par2", "y.par2", "y.vol0+8.par2"] {
        assert!(!final_dir.join(par2_name).exists());
    }

    let reqs = srv.requested_mids();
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
}

#[tokio::test]
async fn test_missing_par2_index_multiset_obfuscated_repairs_without_false_gate_failure() {
    // Repro k3:
    // Two independent fully obfuscated extensionless PAR2 sets. `p5o6i7u8` (set y's index)
    // is 100% missing (430), `k5f6g7h8` (`y.bin`) is missing 1 segment, and `v5c6x7z8`
    // (`y.vol0+8.par2`) is intact.
    let sx = build_single_file_par2_set(0x4B33_0001, 32 * 1024, "x.bin", "x", 4096, &[(0, 8)]);
    let sy = build_single_file_par2_set(0x4B33_0002, 32 * 1024, "y.bin", "y", 4096, &[(0, 8)]);

    let (nzb_xml, mut bodies, file_mids) = build_fixed_seg_nzb(
        "k3_multiset_obf",
        &[
            ("k1a2s3d4", &sx.data),
            ("k5f6g7h8", &sy.data),
            ("p1o2i3u4", &sx.par2_idx),
            ("v1c2x3z4", &sx.par2_vols[0]),
            ("p5o6i7u8", &sy.par2_idx),
            ("v5c6x7z8", &sy.par2_vols[0]),
        ],
        4096,
    );
    assert!(bodies.remove(&file_mids[1][3]).is_some());
    drop_all_file_mids(&mut bodies, &file_mids[4]);

    let srv = MockNntpTestServer::spawn(bodies).await;
    let engine = TestEngine::with_nntp(&srv);
    let nzo_id = engine
        .add_simple_and_run_idle(
            "k3_multiset_obf.nzb",
            &nzb_xml,
            "K3MultisetObf",
            PostProcessLevel::Delete,
        )
        .await;

    let (_done, final_dir) = engine.assert_published(&nzo_id);
    assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), sx.data);
    assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), sy.data);
    for obf_par2 in ["p1o2i3u4", "v1c2x3z4", "p5o6i7u8", "v5c6x7z8"] {
        assert!(
            !final_dir.join(obf_par2).exists(),
            "obfuscated PAR2 file {obf_par2} must be removed under Delete PP"
        );
    }
}

#[tokio::test]
async fn test_uncovered_incomplete_file_not_covered_by_par2_fails_instead_of_publishing() {
    // Repro k4:
    // `x.bin` is covered by `x.par2` + `x.vol0+8.par2` while `y.bin` is NOT covered by any PAR2
    // set and has missing segment(s). PostProc MUST fail instead of publishing `y.bin`.
    let sx = build_single_file_par2_set(0x4B34_0001, 32 * 1024, "x.bin", "x", 4096, &[(0, 8)]);
    let y_data = deterministic_payload(0x4B34_0002, 32 * 1024);

    for (tag, drop_all_y_segs) in [("partial_hole", false), ("all_missing", true)] {
        let (nzb_xml, mut bodies, file_mids) = build_fixed_seg_nzb(
            &format!("k4_{tag}"),
            &[
                ("x.bin", &sx.data),
                ("y.bin", &y_data),
                ("x.par2", &sx.par2_idx),
                ("x.vol0+8.par2", &sx.par2_vols[0]),
            ],
            4096,
        );
        if drop_all_y_segs {
            drop_all_file_mids(&mut bodies, &file_mids[1]);
        } else {
            assert!(bodies.remove(&file_mids[1][3]).is_some());
        }

        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::with_nntp(&srv);
        let nzo_id = engine
            .add_simple_and_run_idle(
                &format!("k4_{tag}.nzb"),
                &nzb_xml,
                &format!("K4Uncovered_{tag}"),
                PostProcessLevel::Delete,
            )
            .await;

        let failed = engine.assert_failed(&nzo_id);
        assert!(!failed.published, "k4 ({tag}): must not publish");
        assert!(
            failed.fail_message.contains("y.bin")
                && failed.fail_message.contains("not covered by PAR2"),
            "k4 ({tag}): fail_message must identify uncovered y.bin: {:?}",
            failed.fail_message
        );
        engine.assert_history_failed(&nzo_id);
        assert_complete_dir_empty(&engine, &format!("k4 ({tag})"));
    }
}

#[tokio::test]
async fn test_missing_par2_index_single_set_bootstraps_smallest_vol_and_repairs() {
    // Subcase A (k5): single PAR2 set where `y.par2` is missing, `y.vol0+8.par2` is deferred,
    // and `y.bin` is missing 1 segment -> bootstraps `y.vol0+8.par2` and repairs `y.bin`.
    {
        let sy = build_single_file_par2_set(0x4B35_0001, 32 * 1024, "y.bin", "y", 4096, &[(0, 8)]);
        let (nzb_xml, mut bodies, file_mids) = build_fixed_seg_nzb(
            "k5_single_missing_idx",
            &[
                ("y.bin", &sy.data),
                ("y.par2", &sy.par2_idx),
                ("y.vol0+8.par2", &sy.par2_vols[0]),
            ],
            4096,
        );
        assert!(bodies.remove(&file_mids[0][3]).is_some());
        drop_all_file_mids(&mut bodies, &file_mids[1]);

        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::with_nntp(&srv);
        let nzo_id = engine
            .add_simple_and_run_idle(
                "k5_single_missing_idx.nzb",
                &nzb_xml,
                "K5SingleMissingIdx",
                PostProcessLevel::Delete,
            )
            .await;

        let (_done, final_dir) = engine.assert_published(&nzo_id);
        assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), sy.data);
        assert!(!final_dir.join("y.vol0+8.par2").exists());
    }

    // Subcase B (k9 multi-vol smallest-first fallback): `y.par2` is missing, smallest
    // `y.vol00+01.par2` is ALSO missing (430), `y.vol01+02.par2` is intact, and larger
    // `y.vol03+08.par2` is intact. Bootstrap must stop BEFORE touching `y.vol03+08.par2`.
    {
        let sy = build_single_file_par2_set(
            0x4B39_0001,
            32 * 1024,
            "y.bin",
            "y",
            4096,
            &[(0, 1), (1, 2), (3, 8)],
        );
        let (nzb_xml, mut bodies, file_mids) = build_fixed_seg_nzb(
            "k9_multivol_fallback",
            &[
                ("y.bin", &sy.data),
                ("y.par2", &sy.par2_idx),
                ("y.vol00+01.par2", &sy.par2_vols[0]),
                ("y.vol01+02.par2", &sy.par2_vols[1]),
                ("y.vol03+08.par2", &sy.par2_vols[2]),
            ],
            4096,
        );
        assert!(bodies.remove(&file_mids[0][3]).is_some());
        drop_all_file_mids(&mut bodies, &file_mids[1]);
        drop_all_file_mids(&mut bodies, &file_mids[2]);

        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::with_nntp(&srv);
        let nzo_id = engine
            .add_simple_and_run_idle(
                "k9_multivol_fallback.nzb",
                &nzb_xml,
                "K9MultiVolFallback",
                PostProcessLevel::Delete,
            )
            .await;

        let (_done, final_dir) = engine.assert_published(&nzo_id);
        assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), sy.data);
        assert!(!final_dir.join("y.vol01+02.par2").exists());

        let reqs = srv.requested_mids();
        for mid in &file_mids[4] {
            assert!(
                !reqs.contains(mid),
                "bootstrap must stop once vol01+02 yields a valid index and never fetch vol03+08 ({mid})"
            );
        }
    }
}

#[tokio::test]
async fn test_missing_par2_index_and_missing_deferred_vol_fails_cleanly() {
    // Repro k5_vol_also_missing:
    // `y.par2` is missing AND `y.vol0+8.par2` is ALSO missing (all 430), while `y.bin` is
    // missing 1 segment.
    let sy = build_single_file_par2_set(0x4B35_F001, 32 * 1024, "y.bin", "y", 4096, &[(0, 8)]);
    let (nzb_xml, mut bodies, file_mids) = build_fixed_seg_nzb(
        "k5_vol_also_missing",
        &[
            ("y.bin", &sy.data),
            ("y.par2", &sy.par2_idx),
            ("y.vol0+8.par2", &sy.par2_vols[0]),
        ],
        4096,
    );
    assert!(bodies.remove(&file_mids[0][3]).is_some());
    drop_all_file_mids(&mut bodies, &file_mids[1]);
    drop_all_file_mids(&mut bodies, &file_mids[2]);

    let srv = MockNntpTestServer::spawn(bodies).await;
    let engine = TestEngine::with_nntp(&srv);
    let nzo_id = engine
        .add_simple_and_run_idle(
            "k5_vol_also_missing.nzb",
            &nzb_xml,
            "K5VolAlsoMissing",
            PostProcessLevel::Delete,
        )
        .await;

    let failed = engine.assert_failed(&nzo_id);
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
    assert_complete_dir_empty(&engine, "k5_vol_also_missing");
}

#[tokio::test]
async fn test_missing_par2_index_with_intact_data_bootstraps_verifies_and_completes() {
    // Repro k8:
    // Single PAR2 set where `y.par2` is missing (430), `y.bin` is 100% intact, and
    // `y.vol0+8.par2` is deferred.
    let sy = build_single_file_par2_set(0x4B38_0001, 32 * 1024, "y.bin", "y", 4096, &[(0, 8)]);
    let (nzb_xml, mut bodies, file_mids) = build_fixed_seg_nzb(
        "k8_missing_idx_intact",
        &[
            ("y.bin", &sy.data),
            ("y.par2", &sy.par2_idx),
            ("y.vol0+8.par2", &sy.par2_vols[0]),
        ],
        4096,
    );
    drop_all_file_mids(&mut bodies, &file_mids[1]);

    let srv = MockNntpTestServer::spawn(bodies).await;
    let engine = TestEngine::with_nntp(&srv);
    let nzo_id = engine
        .add_simple_and_run_idle(
            "k8_missing_idx_intact.nzb",
            &nzb_xml,
            "K8MissingIdxIntact",
            PostProcessLevel::Delete,
        )
        .await;

    let (_done, final_dir) = engine.assert_published(&nzo_id);
    assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), sy.data);
    assert!(!final_dir.join("y.par2").exists());
    assert!(!final_dir.join("y.vol0+8.par2").exists());
}

#[tokio::test]
async fn test_multiset_colliding_par2_target_filenames_s1_through_s10() {
    let s1 = build_single_file_par2_set(
        0xF11D_0001,
        COLLIDING_FILE_LEN,
        "same.bin",
        "s1",
        COLLIDING_SLICE_SIZE as u64,
        &[(0, 8)],
    );
    let s2 = build_single_file_par2_set(
        0xF11D_0002,
        COLLIDING_FILE_LEN,
        "same.bin",
        "s2",
        COLLIDING_SLICE_SIZE as u64,
        &[(0, 8)],
    );
    assert_ne!(s1.data, s2.data);
    assert_ne!(s1.set_id, s2.set_id);

    let c1 = s1.data.as_slice();
    let c2 = s2.data.as_slice();
    let s1_idx = s1.par2_idx.as_slice();
    let s1_vol = s1.par2_vols[0].as_slice();
    let s2_idx = s2.par2_idx.as_slice();
    let s2_vol = s2.par2_vols[0].as_slice();

    let with_named_par2 = |n1, d1, n2, d2| {
        [
            (n1, d1),
            (n2, d2),
            ("s1.par2", s1_idx),
            ("s1.vol0+8.par2", s1_vol),
            ("s2.par2", s2_idx),
            ("s2.vol0+8.par2", s2_vol),
        ]
    };

    struct CaseSpec<'a> {
        label: &'a str,
        entries: [(&'a str, &'a [u8]); 6],
        drops: &'a [(usize, usize)],
        serial: bool,
        unfetched: &'a [usize],
    }

    let all_obf_entries = [
        ("k1a2s3d4", c1),
        ("k5f6g7h8", c2),
        ("p1o2i3u4", s1_idx),
        ("v1c2x3z4", s1_vol),
        ("p5o6i7u8", s2_idx),
        ("v5c6x7z8", s2_vol),
    ];

    let cases = [
        CaseSpec {
            label: "s1_two_same_intact",
            entries: with_named_par2("same.bin", c1, "same.bin", c2),
            drops: &[],
            serial: false,
            unfetched: &[3, 5],
        },
        CaseSpec {
            label: "s2_two_same_drop_2nd",
            entries: with_named_par2("same.bin", c1, "same.bin", c2),
            drops: &[(1, 3)],
            serial: false,
            unfetched: &[3],
        },
        CaseSpec {
            label: "s3_two_same_drop_1st",
            entries: with_named_par2("same.bin", c1, "same.bin", c2),
            drops: &[(0, 3)],
            serial: false,
            unfetched: &[5],
        },
        CaseSpec {
            label: "s4_two_same_drop_both",
            entries: with_named_par2("same.bin", c1, "same.bin", c2),
            drops: &[(0, 2), (1, 5)],
            serial: false,
            unfetched: &[],
        },
        CaseSpec {
            label: "s4_two_same_drop_both_swapped_sid",
            entries: [
                ("same.bin", c2),
                ("same.bin", c1),
                ("s2.par2", s2_idx),
                ("s2.vol0+8.par2", s2_vol),
                ("s1.par2", s1_idx),
                ("s1.vol0+8.par2", s1_vol),
            ],
            drops: &[(0, 2), (1, 5)],
            serial: false,
            unfetched: &[],
        },
        CaseSpec {
            label: "s5_par2_first_drop_2nd",
            entries: [
                ("s1.par2", s1_idx),
                ("s1.vol0+8.par2", s1_vol),
                ("s2.par2", s2_idx),
                ("s2.vol0+8.par2", s2_vol),
                ("same.bin", c1),
                ("same.bin", c2),
            ],
            drops: &[(5, 3)],
            serial: true,
            unfetched: &[1],
        },
        CaseSpec {
            label: "s6_obf_data_intact",
            entries: with_named_par2("k1a2s3d4", c1, "k5f6g7h8", c2),
            drops: &[],
            serial: false,
            unfetched: &[3, 5],
        },
        CaseSpec {
            label: "s7_obf_data_drop_2nd",
            entries: with_named_par2("k1a2s3d4", c1, "k5f6g7h8", c2),
            drops: &[(1, 3)],
            serial: false,
            unfetched: &[3],
        },
        CaseSpec {
            label: "s8_all_obf_drop_1st",
            entries: all_obf_entries,
            drops: &[(0, 4)],
            serial: false,
            unfetched: &[],
        },
        CaseSpec {
            label: "s9_all_obf_drop_seg0_2nd",
            entries: all_obf_entries,
            drops: &[(1, 0)],
            serial: false,
            unfetched: &[],
        },
        CaseSpec {
            label: "s10_named_dropped_obf_intact",
            entries: with_named_par2("same.bin", c1, "k5f6g7h8", c2),
            drops: &[(0, 3)],
            serial: false,
            unfetched: &[5],
        },
        CaseSpec {
            label: "s10_named_dropped_obf_intact_swapped_sid",
            entries: with_named_par2("same.bin", c2, "k5f6g7h8", c1),
            drops: &[(0, 3)],
            serial: false,
            unfetched: &[3],
        },
        CaseSpec {
            label: "s10_named_intact_obf_drop_seg0",
            entries: with_named_par2("same.bin", c1, "k5f6g7h8", c2),
            drops: &[(1, 0)],
            serial: false,
            unfetched: &[3],
        },
    ];

    for case in cases {
        let (nzb_xml, mut bodies, file_mids) =
            build_fixed_seg_nzb(case.label, &case.entries, COLLIDING_SEG_SIZE);
        for &(fidx, sidx) in case.drops {
            assert!(
                bodies.remove(&file_mids[fidx][sidx]).is_some(),
                "{}: missing drop target ({fidx}, {sidx})",
                case.label
            );
        }

        let srv = MockNntpTestServer::spawn(bodies).await;
        let builder = TestEngine::builder()
            .default_pp(PostProcessLevel::Delete)
            .direct_write(true)
            .configure(|cfg| {
                cfg.par2_streaming_verify = true;
            });
        let engine = if case.serial {
            builder.serial_server(&srv).build()
        } else {
            builder.server(&srv, 2).build()
        };

        let nzo_id = engine
            .add_simple_and_run_idle(
                &format!("{}.nzb", case.label),
                &nzb_xml,
                &format!("Colliding_{}", case.label),
                PostProcessLevel::Delete,
            )
            .await;

        let (_done, final_dir) = engine.assert_published(&nzo_id);
        assert_colliding_same_bin_outputs(case.label, &final_dir, c1, c2);

        if !case.unfetched.is_empty() {
            let reqs = srv.requested_mids();
            for &fidx in case.unfetched {
                for mid in &file_mids[fidx] {
                    assert!(
                        !reqs.contains(mid),
                        "{}: intact set should not fetch recovery volume file[{fidx}] ({mid})",
                        case.label
                    );
                }
            }
        }
    }

    // Extra adversarial check A (shared zero slice 1): BOTH `z1` and `z2` have distinct prefixes
    // while sharing an identical all-zero 64 KiB slice 1.
    {
        let mut z1_raw = deterministic_payload(0xF11D_A001, COLLIDING_FILE_LEN);
        let mut z2_raw = deterministic_payload(0xF11D_A002, COLLIDING_FILE_LEN);
        z1_raw[COLLIDING_SLICE_SIZE..2 * COLLIDING_SLICE_SIZE].fill(0);
        z2_raw[COLLIDING_SLICE_SIZE..2 * COLLIDING_SLICE_SIZE].fill(0);
        let z1 = build_par2_set_for_bytes(
            z1_raw,
            "same.bin",
            "z1",
            COLLIDING_SLICE_SIZE as u64,
            &[(0, 8)],
        );
        let z2 = build_par2_set_for_bytes(
            z2_raw,
            "same.bin",
            "z2",
            COLLIDING_SLICE_SIZE as u64,
            &[(0, 8)],
        );
        assert_ne!(
            z1.set_id, z2.set_id,
            "distinct prefixes must yield distinct set_ids"
        );

        for (label, first_data, second_data) in [
            (
                "s11_shared_zero_slice1_fwd",
                z1.data.as_slice(),
                z2.data.as_slice(),
            ),
            (
                "s11_shared_zero_slice1_rev",
                z2.data.as_slice(),
                z1.data.as_slice(),
            ),
        ] {
            let (nzb_xml, mut bodies, file_mids) = build_fixed_seg_nzb(
                label,
                &[
                    ("same.bin", first_data),
                    ("same.bin", second_data),
                    ("z1.par2", &z1.par2_idx),
                    ("z1.vol0+8.par2", &z1.par2_vols[0]),
                    ("z2.par2", &z2.par2_idx),
                    ("z2.vol0+8.par2", &z2.par2_vols[0]),
                ],
                COLLIDING_SEG_SIZE,
            );
            assert!(bodies.remove(&file_mids[0][3]).is_some());
            assert!(bodies.remove(&file_mids[1][5]).is_some());

            let srv = MockNntpTestServer::spawn(bodies).await;
            let engine = TestEngine::with_nntp(&srv);
            let nzo_id = engine
                .add_simple_and_run_idle(
                    &format!("{label}.nzb"),
                    &nzb_xml,
                    &format!("Colliding_{label}"),
                    PostProcessLevel::Delete,
                )
                .await;

            let (_done, final_dir) = engine.assert_published(&nzo_id);
            assert_colliding_same_bin_outputs(label, &final_dir, &z1.data, &z2.data);
        }
    }

    // Extra adversarial check B (3-way collision): three distinct files (`c1`, `c2`, `c3`)
    // protected by three independent PAR2 sets all targeting `same.bin`, obfuscated and each
    // missing 1 segment -> must publish `same.bin`, `same.1.bin`, and `same.2.bin` byte-exact.
    {
        let s3 = build_single_file_par2_set(
            0xF11D_0003,
            COLLIDING_FILE_LEN,
            "same.bin",
            "s3",
            COLLIDING_SLICE_SIZE as u64,
            &[(0, 8)],
        );

        let (nzb_xml, mut bodies, file_mids) = build_fixed_seg_nzb(
            "s12_three_way_obf_collision",
            &[
                ("k1a2s3d4", c1),
                ("k5f6g7h8", c2),
                ("k9j0l1m2", &s3.data),
                ("s1.par2", s1_idx),
                ("s1.vol0+8.par2", s1_vol),
                ("s2.par2", s2_idx),
                ("s2.vol0+8.par2", s2_vol),
                ("s3.par2", &s3.par2_idx),
                ("s3.vol0+8.par2", &s3.par2_vols[0]),
            ],
            COLLIDING_SEG_SIZE,
        );
        assert!(bodies.remove(&file_mids[0][1]).is_some());
        assert!(bodies.remove(&file_mids[1][0]).is_some());
        assert!(bodies.remove(&file_mids[2][6]).is_some());

        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::with_nntp(&srv);
        let nzo_id = engine
            .add_simple_and_run_idle(
                "s12_three_way.nzb",
                &nzb_xml,
                "Colliding_s12_three_way",
                PostProcessLevel::Delete,
            )
            .await;

        let (_done, final_dir) = engine.assert_published(&nzo_id);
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
        let mut expected_blobs = vec![s1.data, s2.data, s3.data];
        expected_blobs.sort();
        assert_eq!(
            actual_blobs, expected_blobs,
            "s12_three_way: all 3 payloads must be published byte-exact"
        );
    }
}

#[tokio::test]
async fn test_multiset_colliding_par2_target_pause_pp_restart_and_tamper_p4_through_p10() {
    let tmp = tempfile::tempdir().unwrap();
    let s1 = build_single_file_par2_set(
        0xF11E_0001,
        COLLIDING_FILE_LEN,
        "same.bin",
        "s1",
        COLLIDING_SLICE_SIZE as u64,
        &[(0, 8)],
    );
    let s2 = build_single_file_par2_set(
        0xF11E_0002,
        COLLIDING_FILE_LEN,
        "same.bin",
        "s2",
        COLLIDING_SLICE_SIZE as u64,
        &[(0, 8)],
    );
    assert_ne!(s1.data, s2.data);

    let c1 = s1.data.as_slice();
    let c2 = s2.data.as_slice();
    let s1_idx = s1.par2_idx.as_slice();
    let s1_vol = s1.par2_vols[0].as_slice();
    let s2_idx = s2.par2_idx.as_slice();
    let s2_vol = s2.par2_vols[0].as_slice();

    let two_same_data_first = [
        ("same.bin", c1),
        ("same.bin", c2),
        ("s1.par2", s1_idx),
        ("s1.vol0+8.par2", s1_vol),
        ("s2.par2", s2_idx),
        ("s2.vol0+8.par2", s2_vol),
    ];
    let one_two_data_first = [
        ("one.bin", c1),
        ("two.bin", c2),
        ("s1.par2", s1_idx),
        ("s1.vol0+8.par2", s1_vol),
        ("s2.par2", s2_idx),
        ("s2.vol0+8.par2", s2_vol),
    ];

    struct PauseCase<'a> {
        label: &'a str,
        entries: [(&'a str, &'a [u8]); 6],
        /// `(work_dir_filename, byte_offset)` pairs to XOR-tamper while stopped between restart.
        tampers: &'a [(&'a str, usize)],
    }

    let cases = [
        PauseCase {
            label: "p4_two_same_clean_restart",
            entries: two_same_data_first,
            tampers: &[],
        },
        PauseCase {
            label: "p5_two_same_tamper_c1",
            entries: two_same_data_first,
            tampers: &[("same.bin", 1200)],
        },
        PauseCase {
            label: "p6_two_same_tamper_c2",
            entries: two_same_data_first,
            tampers: &[("same.1.bin", 1200)],
        },
        PauseCase {
            label: "p7_two_same_par2_first_tamper_both",
            entries: [
                ("s1.par2", s1_idx),
                ("s1.vol0+8.par2", s1_vol),
                ("s2.par2", s2_idx),
                ("s2.vol0+8.par2", s2_vol),
                ("same.bin", c1),
                ("same.bin", c2),
            ],
            tampers: &[
                ("same.bin", 1200),
                ("same.1.bin", 3 * COLLIDING_SLICE_SIZE + 100),
            ],
        },
        PauseCase {
            label: "p8_one_two_clean_restart",
            entries: one_two_data_first,
            tampers: &[],
        },
        PauseCase {
            label: "p9_one_two_tamper_c1",
            entries: one_two_data_first,
            tampers: &[("one.bin", 1200)],
        },
        PauseCase {
            label: "p10_one_two_tamper_c2",
            entries: one_two_data_first,
            tampers: &[("two.bin", 1200)],
        },
        PauseCase {
            label: "p10_one_two_par2_first_tamper_both",
            entries: [
                ("s1.par2", s1_idx),
                ("s1.vol0+8.par2", s1_vol),
                ("s2.par2", s2_idx),
                ("s2.vol0+8.par2", s2_vol),
                ("one.bin", c1),
                ("two.bin", c2),
            ],
            tampers: &[
                ("one.bin", 1200),
                ("two.bin", 3 * COLLIDING_SLICE_SIZE + 100),
            ],
        },
    ];

    for case in cases {
        let (nzb_xml, bodies, _file_mids) =
            build_fixed_seg_nzb(case.label, &case.entries, COLLIDING_SEG_SIZE);
        let srv = MockNntpTestServer::spawn(bodies).await;

        let data_dir = tmp.path().join(format!("data_{}", case.label));
        let make_eng = || {
            TestEngine::at(&data_dir)
                .default_pp(PostProcessLevel::Delete)
                .server(&srv, 2)
                .direct_write(true)
                .configure(|cfg| {
                    cfg.par2_streaming_verify = true;
                    cfg.par2_full_md5_verify = false;
                })
                .build()
        };

        // Phase 1: pause post-processing, download the whole job into `pending_postproc`, and
        // perform a clean shutdown.
        let (nzo_id, work_dir) = {
            let eng1 = make_eng();
            eng1.pause_pp();
            let nzo_id = eng1
                .add_nzb_simple(
                    &format!("{}.nzb", case.label),
                    &nzb_xml,
                    &format!("CollidingPP_{}", case.label),
                    PostProcessLevel::Delete,
                )
                .await;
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
            let work_dir = job.work_dir;

            eng1.request_shutdown();
            eng1.wait_for_active_flush(Duration::from_secs(5)).await;
            (nzo_id, work_dir)
        };

        // Optional on-disk tamper while engine is stopped.
        for &(fname, off) in case.tampers {
            let target = work_dir.join(fname);
            let mut bytes = std::fs::read(&target)
                .unwrap_or_else(|e| panic!("{}: expected {fname} in work_dir: {e}", case.label));
            for b in &mut bytes[off..off + 32] {
                *b ^= 0xFF;
            }
            std::fs::write(&target, &bytes).unwrap();
        }

        // Phase 2: fresh engine restarts, runs `queue_repair`, and completes post-processing.
        let eng2 = make_eng();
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

        let (_done, final_dir) = eng2.assert_published(&nzo_id);
        assert_colliding_same_bin_outputs(case.label, &final_dir, c1, c2);

        eng2.request_shutdown();
    }
}
