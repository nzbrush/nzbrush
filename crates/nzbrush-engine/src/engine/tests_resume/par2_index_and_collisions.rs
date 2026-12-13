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

struct MissingIdxPublishSpec<'a> {
    tag: &'a str,
    job_name: &'a str,
    entries: &'a [(&'a str, &'a [u8])],
    drop_segs: &'a [(usize, usize)],
    drop_files: &'a [usize],
    expected_outputs: &'a [(&'a str, &'a [u8])],
    absent_outputs: &'a [&'a str],
    unfetched_files: &'a [usize],
    fetched_files: &'a [usize],
}

async fn run_missing_index_publish_case(spec: MissingIdxPublishSpec<'_>) -> JobRecord {
    let (nzb_xml, mut bodies, file_mids) = build_fixed_seg_nzb(spec.tag, spec.entries, 4096);
    for &(fidx, sidx) in spec.drop_segs {
        assert!(bodies.remove(&file_mids[fidx][sidx]).is_some());
    }
    for &fidx in spec.drop_files {
        drop_all_file_mids(&mut bodies, &file_mids[fidx]);
    }

    let srv = MockNntpTestServer::spawn(bodies).await;
    let engine = TestEngine::with_nntp(&srv);
    let nzo_id = engine
        .add_simple_and_run_idle(
            &format!("{}.nzb", spec.tag),
            &nzb_xml,
            spec.job_name,
            PostProcessLevel::Delete,
        )
        .await;

    let (done, final_dir) = engine.assert_published(&nzo_id);
    for &(fname, expected_bytes) in spec.expected_outputs {
        assert_eq!(
            std::fs::read(final_dir.join(fname)).unwrap(),
            expected_bytes
        );
    }
    for &absent in spec.absent_outputs {
        assert!(!final_dir.join(absent).exists());
    }
    if !spec.unfetched_files.is_empty() || !spec.fetched_files.is_empty() {
        let reqs = srv.requested_mids();
        for &fidx in spec.unfetched_files {
            for mid in &file_mids[fidx] {
                assert!(
                    !reqs.contains(mid),
                    "{}: file[{fidx}] must NOT be spuriously fetched ({mid})",
                    spec.tag
                );
            }
        }
        for &fidx in spec.fetched_files {
            assert!(
                file_mids[fidx].iter().all(|mid| reqs.contains(mid)),
                "{}: file[{fidx}] must be fetched during bootstrap",
                spec.tag
            );
        }
    }
    done
}

#[tokio::test]
async fn test_missing_par2_index_multiset_named_bootstraps_deferred_vol_and_repairs() {
    let sx = build_single_file_par2_set(0x4B31_0001, 32 * 1024, "x.bin", "x", 4096, &[(0, 8)]);
    let sy = build_single_file_par2_set(0x4B31_0002, 32 * 1024, "y.bin", "y", 4096, &[(0, 8)]);

    let done = run_missing_index_publish_case(MissingIdxPublishSpec {
        tag: "k1_multiset_missing_idx",
        job_name: "K1MultisetMissingIdx",
        entries: &[
            ("x.bin", &sx.data),
            ("x.par2", &sx.par2_idx),
            ("x.vol0+8.par2", &sx.par2_vols[0]),
            ("y.bin", &sy.data),
            ("y.par2", &sy.par2_idx),
            ("y.vol0+8.par2", &sy.par2_vols[0]),
        ],
        drop_segs: &[(3, 3)],
        drop_files: &[4],
        expected_outputs: &[("x.bin", &sx.data), ("y.bin", &sy.data)],
        absent_outputs: &["x.par2", "x.vol0+8.par2", "y.par2", "y.vol0+8.par2"],
        unfetched_files: &[2],
        fetched_files: &[5],
    })
    .await;

    assert!(
        done.warnings.is_empty(),
        "unexpected warnings: {:?}",
        done.warnings
    );
    let slog = serde_json::to_string(&done.stage_log).unwrap();
    assert!(
        slog.contains("PAR2 missing-index bootstrap"),
        "stage log must document missing-index bootstrap: {slog}"
    );
}

#[tokio::test]
async fn test_missing_par2_index_multiset_obfuscated_repairs_without_false_gate_failure() {
    let sx = build_single_file_par2_set(0x4B33_0001, 32 * 1024, "x.bin", "x", 4096, &[(0, 8)]);
    let sy = build_single_file_par2_set(0x4B33_0002, 32 * 1024, "y.bin", "y", 4096, &[(0, 8)]);

    run_missing_index_publish_case(MissingIdxPublishSpec {
        tag: "k3_multiset_obf",
        job_name: "K3MultisetObf",
        entries: &[
            ("k1a2s3d4", &sx.data),
            ("k5f6g7h8", &sy.data),
            ("p1o2i3u4", &sx.par2_idx),
            ("v1c2x3z4", &sx.par2_vols[0]),
            ("p5o6i7u8", &sy.par2_idx),
            ("v5c6x7z8", &sy.par2_vols[0]),
        ],
        drop_segs: &[(1, 3)],
        drop_files: &[4],
        expected_outputs: &[("x.bin", &sx.data), ("y.bin", &sy.data)],
        absent_outputs: &["p1o2i3u4", "v1c2x3z4", "p5o6i7u8", "v5c6x7z8"],
        unfetched_files: &[],
        fetched_files: &[],
    })
    .await;
}

#[tokio::test]
async fn test_uncovered_incomplete_file_not_covered_by_par2_fails_instead_of_publishing() {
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

        let failed = assert_failed_empty_complete(&engine, &nzo_id, &format!("k4 ({tag})"));
        assert!(
            failed.fail_message.contains("y.bin")
                && failed.fail_message.contains("not covered by PAR2"),
            "k4 ({tag}): fail_message must identify uncovered y.bin: {:?}",
            failed.fail_message
        );
        engine.assert_history_failed(&nzo_id);
    }
}

#[tokio::test]
async fn test_missing_par2_index_single_set_bootstraps_smallest_vol_and_repairs() {
    // Subcase A (k5): single PAR2 set where `y.par2` is missing and `y.vol0+8.par2` is deferred.
    let sy_a = build_single_file_par2_set(0x4B35_0001, 32 * 1024, "y.bin", "y", 4096, &[(0, 8)]);
    run_missing_index_publish_case(MissingIdxPublishSpec {
        tag: "k5_single_missing_idx",
        job_name: "K5SingleMissingIdx",
        entries: &[
            ("y.bin", &sy_a.data),
            ("y.par2", &sy_a.par2_idx),
            ("y.vol0+8.par2", &sy_a.par2_vols[0]),
        ],
        drop_segs: &[(0, 3)],
        drop_files: &[1],
        expected_outputs: &[("y.bin", &sy_a.data)],
        absent_outputs: &["y.vol0+8.par2"],
        unfetched_files: &[],
        fetched_files: &[],
    })
    .await;

    // Subcase B (k9 multi-vol smallest-first fallback): `y.par2` and `y.vol00+01.par2` missing,
    // `y.vol01+02.par2` intact -> bootstrap stops BEFORE touching `y.vol03+08.par2`.
    let sy_b = build_single_file_par2_set(
        0x4B39_0001,
        32 * 1024,
        "y.bin",
        "y",
        4096,
        &[(0, 1), (1, 2), (3, 8)],
    );
    run_missing_index_publish_case(MissingIdxPublishSpec {
        tag: "k9_multivol_fallback",
        job_name: "K9MultiVolFallback",
        entries: &[
            ("y.bin", &sy_b.data),
            ("y.par2", &sy_b.par2_idx),
            ("y.vol00+01.par2", &sy_b.par2_vols[0]),
            ("y.vol01+02.par2", &sy_b.par2_vols[1]),
            ("y.vol03+08.par2", &sy_b.par2_vols[2]),
        ],
        drop_segs: &[(0, 3)],
        drop_files: &[1, 2],
        expected_outputs: &[("y.bin", &sy_b.data)],
        absent_outputs: &["y.vol01+02.par2"],
        unfetched_files: &[4],
        fetched_files: &[],
    })
    .await;
}

#[tokio::test]
async fn test_missing_par2_index_and_missing_deferred_vol_fails_cleanly() {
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

    let failed = assert_failed_empty_complete(&engine, &nzo_id, "k5_vol_also_missing");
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
}

#[tokio::test]
async fn test_missing_par2_index_with_intact_data_bootstraps_verifies_and_completes() {
    let sy = build_single_file_par2_set(0x4B38_0001, 32 * 1024, "y.bin", "y", 4096, &[(0, 8)]);
    run_missing_index_publish_case(MissingIdxPublishSpec {
        tag: "k8_missing_idx_intact",
        job_name: "K8MissingIdxIntact",
        entries: &[
            ("y.bin", &sy.data),
            ("y.par2", &sy.par2_idx),
            ("y.vol0+8.par2", &sy.par2_vols[0]),
        ],
        drop_segs: &[],
        drop_files: &[1],
        expected_outputs: &[("y.bin", &sy.data)],
        absent_outputs: &["y.par2", "y.vol0+8.par2"],
        unfetched_files: &[],
        fetched_files: &[],
    })
    .await;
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

    let (c1, c2) = (s1.data.as_slice(), s2.data.as_slice());
    let (s1_idx, s1_vol) = (s1.par2_idx.as_slice(), s1.par2_vols[0].as_slice());
    let (s2_idx, s2_vol) = (s2.par2_idx.as_slice(), s2.par2_vols[0].as_slice());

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
    let all_obf_entries = [
        ("k1a2s3d4", c1),
        ("k5f6g7h8", c2),
        ("p1o2i3u4", s1_idx),
        ("v1c2x3z4", s1_vol),
        ("p5o6i7u8", s2_idx),
        ("v5c6x7z8", s2_vol),
    ];

    #[allow(clippy::type_complexity)]
    let cases: &[(&str, [(&str, &[u8]); 6], &[(usize, usize)], bool, &[usize])] = &[
        (
            "s1_two_same_intact",
            with_named_par2("same.bin", c1, "same.bin", c2),
            &[],
            false,
            &[3, 5],
        ),
        (
            "s2_two_same_drop_2nd",
            with_named_par2("same.bin", c1, "same.bin", c2),
            &[(1, 3)],
            false,
            &[3],
        ),
        (
            "s3_two_same_drop_1st",
            with_named_par2("same.bin", c1, "same.bin", c2),
            &[(0, 3)],
            false,
            &[5],
        ),
        (
            "s4_two_same_drop_both",
            with_named_par2("same.bin", c1, "same.bin", c2),
            &[(0, 2), (1, 5)],
            false,
            &[],
        ),
        (
            "s4_two_same_drop_both_swapped_sid",
            [
                ("same.bin", c2),
                ("same.bin", c1),
                ("s2.par2", s2_idx),
                ("s2.vol0+8.par2", s2_vol),
                ("s1.par2", s1_idx),
                ("s1.vol0+8.par2", s1_vol),
            ],
            &[(0, 2), (1, 5)],
            false,
            &[],
        ),
        (
            "s5_par2_first_drop_2nd",
            [
                ("s1.par2", s1_idx),
                ("s1.vol0+8.par2", s1_vol),
                ("s2.par2", s2_idx),
                ("s2.vol0+8.par2", s2_vol),
                ("same.bin", c1),
                ("same.bin", c2),
            ],
            &[(5, 3)],
            true,
            &[1],
        ),
        (
            "s6_obf_data_intact",
            with_named_par2("k1a2s3d4", c1, "k5f6g7h8", c2),
            &[],
            false,
            &[3, 5],
        ),
        (
            "s7_obf_data_drop_2nd",
            with_named_par2("k1a2s3d4", c1, "k5f6g7h8", c2),
            &[(1, 3)],
            false,
            &[3],
        ),
        (
            "s8_all_obf_drop_1st",
            all_obf_entries,
            &[(0, 4)],
            false,
            &[],
        ),
        (
            "s9_all_obf_drop_seg0_2nd",
            all_obf_entries,
            &[(1, 0)],
            false,
            &[],
        ),
        (
            "s10_named_dropped_obf_intact",
            with_named_par2("same.bin", c1, "k5f6g7h8", c2),
            &[(0, 3)],
            false,
            &[5],
        ),
        (
            "s10_named_dropped_obf_intact_swapped_sid",
            with_named_par2("same.bin", c2, "k5f6g7h8", c1),
            &[(0, 3)],
            false,
            &[3],
        ),
        (
            "s10_named_intact_obf_drop_seg0",
            with_named_par2("same.bin", c1, "k5f6g7h8", c2),
            &[(1, 0)],
            false,
            &[3],
        ),
    ];

    for &(label, ref entries, drops, serial, unfetched) in cases {
        let (nzb_xml, mut bodies, file_mids) =
            build_fixed_seg_nzb(label, entries, COLLIDING_SEG_SIZE);
        for &(fidx, sidx) in drops {
            assert!(
                bodies.remove(&file_mids[fidx][sidx]).is_some(),
                "{label}: missing drop target ({fidx}, {sidx})"
            );
        }

        let srv = MockNntpTestServer::spawn(bodies).await;
        let builder = TestEngine::builder()
            .default_pp(PostProcessLevel::Delete)
            .direct_write(true)
            .configure(|cfg| cfg.par2_streaming_verify = true);
        let engine = if serial {
            builder.serial_server(&srv).build()
        } else {
            builder.server(&srv, 2).build()
        };

        let nzo_id = engine
            .add_simple_and_run_idle(
                &format!("{label}.nzb"),
                &nzb_xml,
                &format!("Colliding_{label}"),
                PostProcessLevel::Delete,
            )
            .await;

        let (_done, final_dir) = engine.assert_published(&nzo_id);
        assert_colliding_same_bin_outputs(label, &final_dir, c1, c2);

        if !unfetched.is_empty() {
            let reqs = srv.requested_mids();
            for &fidx in unfetched {
                for mid in &file_mids[fidx] {
                    assert!(
                        !reqs.contains(mid),
                        "{label}: intact set should not fetch recovery volume file[{fidx}] ({mid})"
                    );
                }
            }
        }
    }

    // Extra adversarial check A (shared zero slice 1): BOTH `z1` and `z2` share an all-zero slice 1.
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
        assert_ne!(z1.set_id, z2.set_id);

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

    // Extra adversarial check B (3-way collision): `c1`, `c2`, `c3` all targeting `same.bin`.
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
        assert_eq!(rel_names, vec!["same.1.bin", "same.2.bin", "same.bin"]);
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

    let (c1, c2) = (s1.data.as_slice(), s2.data.as_slice());
    let (s1_idx, s1_vol) = (s1.par2_idx.as_slice(), s1.par2_vols[0].as_slice());
    let (s2_idx, s2_vol) = (s2.par2_idx.as_slice(), s2.par2_vols[0].as_slice());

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

    #[allow(clippy::type_complexity)]
    let cases: &[(&str, [(&str, &[u8]); 6], &[(&str, usize)])] = &[
        ("p4_two_same_clean_restart", two_same_data_first, &[]),
        (
            "p5_two_same_tamper_c1",
            two_same_data_first,
            &[("same.bin", 1200)],
        ),
        (
            "p6_two_same_tamper_c2",
            two_same_data_first,
            &[("same.1.bin", 1200)],
        ),
        (
            "p7_two_same_par2_first_tamper_both",
            [
                ("s1.par2", s1_idx),
                ("s1.vol0+8.par2", s1_vol),
                ("s2.par2", s2_idx),
                ("s2.vol0+8.par2", s2_vol),
                ("same.bin", c1),
                ("same.bin", c2),
            ],
            &[
                ("same.bin", 1200),
                ("same.1.bin", 3 * COLLIDING_SLICE_SIZE + 100),
            ],
        ),
        ("p8_one_two_clean_restart", one_two_data_first, &[]),
        (
            "p9_one_two_tamper_c1",
            one_two_data_first,
            &[("one.bin", 1200)],
        ),
        (
            "p10_one_two_tamper_c2",
            one_two_data_first,
            &[("two.bin", 1200)],
        ),
        (
            "p10_one_two_par2_first_tamper_both",
            [
                ("s1.par2", s1_idx),
                ("s1.vol0+8.par2", s1_vol),
                ("s2.par2", s2_idx),
                ("s2.vol0+8.par2", s2_vol),
                ("one.bin", c1),
                ("two.bin", c2),
            ],
            &[
                ("one.bin", 1200),
                ("two.bin", 3 * COLLIDING_SLICE_SIZE + 100),
            ],
        ),
    ];

    for &(label, ref entries, tampers) in cases {
        let (nzb_xml, bodies, _file_mids) = build_fixed_seg_nzb(label, entries, COLLIDING_SEG_SIZE);
        let srv = MockNntpTestServer::spawn(bodies).await;

        let data_dir = tmp.path().join(format!("data_{label}"));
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

        let (nzo_id, work_dir) = {
            let eng1 = make_eng();
            eng1.pause_pp();
            let nzo_id = eng1
                .add_nzb_simple(
                    &format!("{label}.nzb"),
                    &nzb_xml,
                    &format!("CollidingPP_{label}"),
                    PostProcessLevel::Delete,
                )
                .await;
            assert!(
                eng1.download_next_job().await.unwrap(),
                "{label}: download_next_job must download job"
            );
            let job = eng1.store.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(
                job.status,
                JobStatus::Verifying,
                "{label}: job must wait in Verifying while PP is paused"
            );
            eng1.request_shutdown();
            eng1.wait_for_active_flush(Duration::from_secs(5)).await;
            (nzo_id, job.work_dir)
        };

        for &(fname, off) in tampers {
            let target = work_dir.join(fname);
            let mut bytes = std::fs::read(&target)
                .unwrap_or_else(|e| panic!("{label}: expected {fname} in work_dir: {e}"));
            for b in &mut bytes[off..off + 32] {
                *b ^= 0xFF;
            }
            std::fs::write(&target, &bytes).unwrap();
        }

        let eng2 = make_eng();
        let rep = eng2.queue_repair().unwrap();
        assert_eq!(
            rep.resumed_postproc_ids,
            vec![nzo_id.clone()],
            "{label}: queue_repair must resume paused postproc job"
        );
        assert_eq!(
            eng2.store.get_job(&nzo_id).unwrap().unwrap().status,
            JobStatus::Verifying
        );
        assert!(
            eng2.run_until_idle().await.unwrap() > 0,
            "{label}: restarted engine must finish resumed postproc job"
        );

        let (_done, final_dir) = eng2.assert_published(&nzo_id);
        assert_colliding_same_bin_outputs(label, &final_dir, c1, c2);
        eng2.request_shutdown();
    }
}
