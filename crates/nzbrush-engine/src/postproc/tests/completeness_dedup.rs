use super::*;

#[test]
fn dedup_suffix_stripping_content_verification_and_reconstructed_spec_matching() {
    use nzbrush_core::state::{JobSegmentRecord, SegmentState};

    // 1. Positive decimal dedup suffix stripping matches `deduplicate_job_filename` conventions.
    for (input, expected) in [
        ("x.1.bin", Some("x.bin")),
        ("sub/a.b.12.rar", Some("sub/a.b.rar")),
        ("payload.1", Some("payload")),
        (".hidden.2", Some(".hidden")),
        ("x.0.bin", None),
        ("x.01.bin", None),
        ("release.001", None),
        ("archive.part1.rar", None),
        (".1", None),
        ("x.bin", None),
    ] {
        assert_eq!(strip_dedup_filename_suffix(input).as_deref(), expected);
    }

    // 2. Content verification requires matching verified segments & bounds, never different bytes.
    let tmp = tempfile::tempdir().unwrap();
    let content_a: Vec<u8> = (0..16_384).map(|i| ((i * 37 + 5) & 0xFF) as u8).collect();
    let content_b: Vec<u8> = (0..16_384).map(|i| ((i * 91 + 17) & 0xFF) as u8).collect();
    let base_path = tmp.path().join("x.bin");
    let dup_ok = tmp.path().join("x.1.bin");
    let dup_diff = tmp.path().join("x.2.bin");
    std::fs::write(&base_path, &content_a).unwrap();

    let mut damaged_a = content_a.clone();
    damaged_a[8192..12_288].fill(0);
    std::fs::write(&dup_ok, &damaged_a).unwrap();

    let mut damaged_b = content_b.clone();
    damaged_b[8192..12_288].fill(0);
    std::fs::write(&dup_diff, &damaged_b).unwrap();

    let make_seg =
        |num: u32, state: SegmentState, off: Option<u64>, len: Option<u64>| JobSegmentRecord {
            nzo_id: "nzo".into(),
            file_index: 1,
            seg_number: num,
            message_id: format!("<m{num}>"),
            declared_bytes: 4096,
            state,
            offset: off,
            decoded_len: len,
            crc32: None,
            attempts: 1,
        };
    let segs = vec![
        make_seg(1, SegmentState::Verified, Some(0), Some(4096)),
        make_seg(2, SegmentState::Verified, Some(4096), Some(4096)),
        make_seg(3, SegmentState::Missing, None, None),
        make_seg(4, SegmentState::Verified, Some(12_288), Some(4096)),
    ];

    assert!(is_content_verified_duplicate_of_base(
        &dup_ok,
        &base_path,
        Some(16_384),
        &segs
    ));
    assert!(!is_content_verified_duplicate_of_base(
        &dup_diff,
        &base_path,
        Some(16_384),
        &segs
    ));
    assert!(!is_content_verified_duplicate_of_base(
        &dup_ok,
        &base_path,
        Some(12_288),
        &segs
    ));
    assert!(!is_content_verified_duplicate_of_base(
        &base_path,
        &base_path,
        Some(16_384),
        &segs
    ));

    // 3. Reconstructed spec matching enforces BOTH name compatibility AND realistic yEnc wire size.
    let mut specs = vec![("nr.part4.rar".to_string(), 65_536u64)];
    assert!(!consume_matching_reconstructed_spec(
        &mut specs, "y.jpg", 65_536, 16
    ));
    assert!(!consume_matching_reconstructed_spec(
        &mut specs,
        "cover.jpg",
        65_536,
        16
    ));
    assert!(!consume_matching_reconstructed_spec(
        &mut specs, "deadbeef", 2_048, 1
    ));
    assert!(!consume_matching_reconstructed_spec(
        &mut specs, "deadbeef", 2_000_000, 16
    ));
    assert_eq!(specs.len(), 1);
    assert!(consume_matching_reconstructed_spec(
        &mut specs, "k5f6g7h8", 65_536, 16
    ));
    assert!(specs.is_empty());
    assert!(!consume_matching_reconstructed_spec(
        &mut specs, "k5f6g7h8", 65_536, 16
    ));

    let mut exact_specs = vec![("nr.part4.rar".to_string(), 65_536u64)];
    assert!(consume_matching_reconstructed_spec(
        &mut exact_specs,
        "NR.PART4.RAR",
        67_000,
        16
    ));
    assert!(exact_specs.is_empty());
}

#[test]
fn content_verified_duplicate_rejects_zero_only_verified_segments() {
    use nzbrush_core::state::{JobSegmentRecord, SegmentState};

    let tmp = tempfile::tempdir().unwrap();
    // Two distinct files that happen to share an all-zero segment at offset 12_288..16_384 (`e26z_z1`).
    let mut base_bytes: Vec<u8> = (0..16_384).map(|i| ((i * 53 + 7) & 0xFF) as u8).collect();
    base_bytes[12_288..16_384].fill(0);

    // Distinct file `same.1.bin` lost segs 1..=3 (sparse zeros on disk) and only verified seg 4 (all zeros).
    let zero_only_dup = vec![0u8; 16_384];
    let base_path = tmp.path().join("same.bin");
    let dup_zero_path = tmp.path().join("same.1.bin");
    std::fs::write(&base_path, &base_bytes).unwrap();
    std::fs::write(&dup_zero_path, &zero_only_dup).unwrap();

    let make_seg =
        |num: u32, state: SegmentState, off: Option<u64>, len: Option<u64>| JobSegmentRecord {
            nzo_id: "nzo_z1".into(),
            file_index: 1,
            seg_number: num,
            message_id: format!("<z{num}>"),
            declared_bytes: 4096,
            state,
            offset: off,
            decoded_len: len,
            crc32: None,
            attempts: 1,
        };
    let segs_only_zero_verified = vec![
        make_seg(1, SegmentState::Missing, None, None),
        make_seg(2, SegmentState::Missing, None, None),
        make_seg(3, SegmentState::Missing, None, None),
        make_seg(4, SegmentState::Verified, Some(12_288), Some(4096)),
    ];

    assert!(
        !is_content_verified_duplicate_of_base(
            &dup_zero_path,
            &base_path,
            Some(16_384),
            &segs_only_zero_verified
        ),
        "all-zero verified segment alone must never prove duplicate identity"
    );

    // Real partial duplicate (`r4`) with at least one verified non-zero segment still passes.
    let mut real_partial_dup = base_bytes.clone();
    real_partial_dup[4096..12_288].fill(0);
    let dup_real_path = tmp.path().join("same.2.bin");
    std::fs::write(&dup_real_path, &real_partial_dup).unwrap();

    let segs_with_nonzero_verified = vec![
        make_seg(1, SegmentState::Verified, Some(0), Some(4096)),
        make_seg(2, SegmentState::Missing, None, None),
        make_seg(3, SegmentState::Missing, None, None),
        make_seg(4, SegmentState::Verified, Some(12_288), Some(4096)),
    ];
    assert!(
        is_content_verified_duplicate_of_base(
            &dup_real_path,
            &base_path,
            Some(16_384),
            &segs_with_nonzero_verified
        ),
        "partial duplicate with verified non-zero bytes matching base must still pass"
    );
}

#[test]
fn absent_multivolume_archive_dedup_sibling_exempts_only_safe_multivolume_cases() {
    let seed_set = |w: &Path, extracted: &[&str], extra: &[&str]| -> HashSet<PathBuf> {
        let mut sources = HashSet::new();
        for rel in extracted {
            let p = w.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&p, b"rar-vol").unwrap();
            sources.insert(p);
        }
        for rel in extra {
            let p = w.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&p, b"extra").unwrap();
        }
        sources
    };

    // 1..5: Table of multi-volume vs single-volume RAR dedup sibling exemption cases.
    for (extracted, extra, checks) in [
        (
            &[
                "nr.part1.rar",
                "nr.part2.1.rar",
                "nr.part3.rar",
                "nr.part4.rar",
            ][..],
            &[][..],
            &[("nr.part2.rar", true)][..],
        ),
        (
            &[
                "nr.part1.rar",
                "nr.part2.rar",
                "nr.part3.rar",
                "nr.part4.1.rar",
            ][..],
            &[][..],
            &[("nr.part4.rar", true)][..],
        ),
        (
            &[
                "nr.part1.rar",
                "nr.part2.rar",
                "nr.part3.rar",
                "nr.part4.rar",
            ][..],
            &["readme.1.txt"][..],
            &[("nr.part4.1.rar", true)][..],
        ),
        (
            &[
                "nr.part1.rar",
                "nr.part2.rar",
                "nr.part3.rar",
                "nr.part4.rar",
            ][..],
            &["nr.part1.1.rar"][..],
            &[("nr.part4.1.rar", false)][..],
        ),
        (
            &[
                "nr.part1.1.rar",
                "nr.part2.1.rar",
                "nr.part3.1.rar",
                "nr.part4.1.rar",
            ][..],
            &["nr.part1.rar"][..],
            &[("nr.part4.rar", false)][..],
        ),
        (
            &["pack.1.rar", "other.part1.rar", "other.part2.rar"][..],
            &[][..],
            &[("pack.rar", false), ("pack.2.rar", false)][..],
        ),
        (
            &["CD1/foo.1.rar", "CD1/foo.r00", "CD1/foo.r01"][..],
            &[][..],
            &[
                ("CD1/foo.rar", true),
                ("CD1/foo.1.r00", true),
                ("CD2/foo.rar", false),
            ][..],
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let _ = std::fs::create_dir_all(tmp.path().join("CD2"));
        let sources = seed_set(tmp.path(), extracted, extra);
        for &(candidate, expected) in checks {
            assert_eq!(
                is_absent_multivolume_archive_dedup_sibling(tmp.path(), candidate, &sources),
                expected,
                "candidate={candidate} extracted={extracted:?} extra={extra:?}"
            );
        }
    }

    // On-disk file must NEVER be exempted even if damaged/empty.
    let tmp = tempfile::tempdir().unwrap();
    let sources = seed_set(
        tmp.path(),
        &[
            "nr.part1.rar",
            "nr.part2.1.rar",
            "nr.part3.rar",
            "nr.part4.rar",
        ],
        &["nr.part2.rar"],
    );
    assert!(!is_absent_multivolume_archive_dedup_sibling(
        tmp.path(),
        "nr.part2.rar",
        &sources
    ));
}

#[tokio::test]
async fn completeness_gate_enforces_zero_only_dup_and_absent_multivolume_rar_rules() {
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();

    // 1. e26z_z1: `same.bin` (PAR2-covered) and distinct `same.1.bin` share an all-zero segment 2,
    //    while `same.1.bin` is missing segment 1 -> must FAIL and preserve `same.1.bin`.
    {
        let mut h = PostProcTestHarness::with_file_segments(
            &tmp.path().join("e26z_z1_e2e"),
            "e26z_z1",
            PostProcessLevel::Delete,
            &[
                ("same.bin", &[1, 2]),
                ("same.bin", &[1, 2]),
                ("same.par2", &[1]),
            ],
        );

        let mut base_bytes = vec![0x42u8; 8192];
        base_bytes[4096..8192].fill(0);
        let base_path = h.write_work_file("same.bin", &base_bytes);
        let dup_path = h.write_work_file("same.1.bin", &[0u8; 8192]);
        create_par2_set(
            std::slice::from_ref(&base_path),
            h.work_dir(),
            "same",
            2048,
            &[],
        )
        .unwrap();

        h.store
            .mark_segments_verified_batch(
                h.nzo_id(),
                0,
                &[(1, 0, 4096, 0), (2, 4096, 4096, 0)],
                8192,
            )
            .unwrap();
        h.store
            .update_job_file_meta(h.nzo_id(), 0, Some(8192), None, true)
            .unwrap();
        h.mark_segment_missing(1, 1);
        h.store
            .mark_segments_verified_batch(h.nzo_id(), 1, &[(2, 4096, 4096, 0)], 8192)
            .unwrap();

        let res = h.bytes_tried(16_384).run_ok().await;

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("same.1.bin"),
                    "expected same.1.bin in failure reason: {reason}"
                );
                assert!(
                    dup_path.is_file(),
                    "zero-only verified file must not be deleted on failure"
                );
            }
            other => panic!("expected Failed for e26z_z1 zero-only dup, got {other:?}"),
        }
    }

    // 2. w4/v8 (absent `nr.part2.rar` rescued by `nr.part2.1.rar`), v14 (absent `nr.part4.1.rar`
    //    with `nr.part1..4.rar` extracted), and incomplete 2nd set B (`nr.part1.1.rar` unextracted
    //    on disk + absent `nr.part4.1.rar` -> must fail) via `run_post_processing`.
    let payload = b"extracted-multivolume-payload-exact";
    for (tag, nzb_files, extracted_names, absent_idx, extra_unextracted, expect_ok) in [
        (
            "w4_absent_part2",
            vec![
                "nr.part1.rar",
                "nr.part2.rar",
                "nr.part2.1.rar",
                "nr.part3.rar",
                "nr.part4.rar",
            ],
            vec![
                "nr.part1.rar",
                "nr.part2.1.rar",
                "nr.part3.rar",
                "nr.part4.rar",
            ],
            1usize,
            None,
            true,
        ),
        (
            "v14_absent_part4_dup",
            vec![
                "nr.part1.rar",
                "nr.part2.rar",
                "nr.part3.rar",
                "nr.part4.rar",
                "nr.part4.1.rar",
            ],
            vec![
                "nr.part1.rar",
                "nr.part2.rar",
                "nr.part3.rar",
                "nr.part4.rar",
            ],
            4usize,
            None,
            true,
        ),
        (
            "incomplete_set_b_rejected",
            vec![
                "nr.part1.rar",
                "nr.part2.rar",
                "nr.part3.rar",
                "nr.part4.rar",
                "nr.part1.1.rar",
                "nr.part4.1.rar",
            ],
            vec![
                "nr.part1.rar",
                "nr.part2.rar",
                "nr.part3.rar",
                "nr.part4.rar",
            ],
            5usize,
            Some("nr.part1.1.rar"),
            false,
        ),
    ] {
        let mut h = PostProcTestHarness::new(&tmp.path().join(tag), tag, &nzb_files);
        let mut source_volumes = Vec::new();
        for name in &extracted_names {
            source_volumes.push(h.write_work_file(name, b"rar-vol-data"));
        }
        if let Some(extra) = extra_unextracted {
            h.write_work_file(extra, b"set-b-vol1");
        }
        for (idx, _) in nzb_files.iter().enumerate() {
            if idx == absent_idx {
                h.mark_segment_missing(idx, 1);
            } else {
                h.mark_file_completed(idx, 12);
            }
        }
        let unpack_staging = h.work_dir().join(format!("_UNPACK_{}", h.nzo_id()));
        std::fs::create_dir_all(&unpack_staging).unwrap();
        let extracted_payload = unpack_staging.join("payload.bin");
        std::fs::write(&extracted_payload, payload).unwrap();
        let du_rep = ExtractReport {
            format: ArchiveFormat::Rar5,
            extracted_files: vec![extracted_payload],
            corrupt_files: Vec::new(),
            collision_renames: 0,
            source_volumes,
            used_password_source: None,
            encrypted: false,
            direct_unpack_multiset: None,
            nested_par2_cache: None,
        };

        let res = h
            .bytes_tried(4096)
            .direct_unpack_report(du_rep)
            .run_ok()
            .await;

        if expect_ok {
            match res {
                PostProcResult::Completed { final_dir, .. } => {
                    assert_eq!(
                        std::fs::read(final_dir.join("payload.bin")).unwrap(),
                        payload
                    );
                }
                other => panic!("{tag}: expected Completed, got {other:?}"),
            }
        } else {
            match res {
                PostProcResult::Failed { reason, .. } => {
                    assert!(
                        reason.contains(nzb_files[absent_idx]),
                        "{tag}: expected absent volume in failure reason: {reason}"
                    );
                }
                other => panic!("{tag}: expected Failed, got {other:?}"),
            }
        }
    }
}

#[tokio::test]
async fn completeness_gate_recovers_intact_dedup_duplicate_without_par2_dm10_dm11_dm12() {
    let tmp = tempfile::tempdir().unwrap();
    let content_a: Vec<u8> = (0..16_384).map(|i| ((i * 43 + 7) & 0xFF) as u8).collect();
    let content_b: Vec<u8> = (0..16_384).map(|i| ((i * 97 + 29) & 0xFF) as u8).collect();

    let make_env = |tag: &str, pp_level: PostProcessLevel, file_specs: &[(&str, &[u32])]| {
        PostProcTestHarness::with_file_segments(&tmp.path().join(tag), tag, pp_level, file_specs)
    };

    let mark_intact_4seg = |h: &PostProcTestHarness, file_index: usize| {
        h.mark_verified_segments_completed(
            file_index,
            &[
                (1, 0, 4096, 0),
                (2, 4096, 4096, 0),
                (3, 8192, 4096, 0),
                (4, 12_288, 4096, 0),
            ],
            16_384,
        );
    };
    let mut damaged_seg2 = content_a.clone();
    damaged_seg2[4096..8192].fill(0);
    let mut damaged_seg3 = content_a.clone();
    damaged_seg3[8192..12_288].fill(0);

    // 1..3: dm10 (missing seg 3 in dup), dm11 (missing seg 2 in primary), dm12 (omitted seg 3 in dup).
    for (tag, pp_level, dup_segs, primary_damaged, missing_seg, expected_log) in [
        (
            "dm10_no_par2",
            PostProcessLevel::Delete,
            &[1u32, 2, 3, 4][..],
            false,
            &[3u32][..],
            "Removed damaged duplicate 'x.1.bin'",
        ),
        (
            "dm11_no_par2",
            PostProcessLevel::Repair,
            &[1u32, 2, 3, 4][..],
            true,
            &[2u32][..],
            "Replaced damaged 'x.bin' with verified intact duplicate 'x.1.bin'",
        ),
        (
            "dm12_no_par2",
            PostProcessLevel::Delete,
            &[1u32, 2, 4][..],
            false,
            &[][..],
            "Removed damaged duplicate 'x.1.bin' (incomplete assembly / missing NZB segment; verified base 'x.bin')",
        ),
    ] {
        let mut h = make_env(tag, pp_level, &[("x.bin", &[1, 2, 3, 4]), ("x.bin", dup_segs)]);
        if primary_damaged {
            h.write_work_file("x.bin", &damaged_seg2);
            h.write_work_file("x.1.bin", &content_a);
            h.mark_partial_file(
                0,
                &[(1, 0, 4096, 0), (3, 8192, 4096, 0), (4, 12_288, 4096, 0)],
                missing_seg,
                16_384,
            );
            mark_intact_4seg(&h, 1);
        } else {
            h.write_work_file("x.bin", &content_a);
            h.write_work_file("x.1.bin", &damaged_seg3);
            mark_intact_4seg(&h, 0);
            h.mark_partial_file(
                1,
                &[(1, 0, 4096, 0), (2, 4096, 4096, 0), (4, 12_288, 4096, 0)],
                missing_seg,
                16_384,
            );
        }

        match h.bytes_tried(32_768).run_ok().await {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), content_a);
                assert!(!final_dir.join("x.1.bin").exists());
                let slog = serde_json::to_string(&h.job.stage_log).unwrap();
                assert!(slog.contains(expected_log), "{tag}: {slog}");
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // 4. 3-copy case: `x.bin` damaged, `x.1.bin` damaged, `x.2.bin` intact -> removes `x.1.bin`,
    //    renames `x.2.bin -> x.bin`, and publishes a single clean `x.bin`.
    {
        let mut h = make_env(
            "three_copy_no_par2",
            PostProcessLevel::Delete,
            &[
                ("x.bin", &[1, 2, 3, 4]),
                ("x.bin", &[1, 2, 3, 4]),
                ("x.bin", &[1, 2, 3, 4]),
            ],
        );
        h.write_work_file("x.bin", &damaged_seg2);
        h.write_work_file("x.1.bin", &damaged_seg3);
        h.write_work_file("x.2.bin", &content_a);
        h.mark_partial_file(
            0,
            &[(1, 0, 4096, 0), (3, 8192, 4096, 0), (4, 12_288, 4096, 0)],
            &[2],
            16_384,
        );
        h.mark_partial_file(
            1,
            &[(1, 0, 4096, 0), (2, 4096, 4096, 0), (4, 12_288, 4096, 0)],
            &[3],
            16_384,
        );
        mark_intact_4seg(&h, 2);

        match h.bytes_tried(49_152).run_ok().await {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 1, "must publish exactly one clean file");
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), content_a);
                assert!(!final_dir.join("x.1.bin").exists());
                assert!(!final_dir.join("x.2.bin").exists());
                h.assert_stage_action("Repair", "Removed damaged duplicate 'x.1.bin'", "3-copy");
                h.assert_stage_action(
                    "Repair",
                    "Replaced damaged 'x.bin' with verified intact duplicate 'x.2.bin'",
                    "3-copy",
                );
            }
            other => panic!("3-copy: expected Completed, got {other:?}"),
        }
    }

    // 5a & 5b: Negative controls (`dm5` distinct content & `z1` zero-only verified segment, Case A & B).
    let mut damaged_b = content_b.clone();
    damaged_b[8192..12_288].fill(0);
    let mut base_with_zero_tail = content_a.clone();
    base_with_zero_tail[12_288..16_384].fill(0);
    let all_zero_file = vec![0u8; 16_384];

    for (tag, fname, dup_fname, primary_damaged, zero_only) in [
        ("dm5_no_par2_case_a", "x.bin", "x.1.bin", false, false),
        ("dm5_no_par2_case_b", "x.bin", "x.1.bin", true, false),
        ("z1_no_par2_case_a", "same.bin", "same.1.bin", false, true),
        ("z1_no_par2_case_b", "same.bin", "same.1.bin", true, true),
    ] {
        let mut h = make_env(
            tag,
            PostProcessLevel::Delete,
            &[(fname, &[1, 2, 3, 4]), (fname, &[1, 2, 3, 4])],
        );
        let (intact_idx, damaged_idx) = if primary_damaged { (1, 0) } else { (0, 1) };
        let (p_bytes, d_bytes): (&[u8], &[u8]) = match (zero_only, primary_damaged) {
            (false, true) => (&damaged_seg2, &content_b),
            (false, false) => (&content_a, &damaged_b),
            (true, true) => (&all_zero_file, &base_with_zero_tail),
            (true, false) => (&base_with_zero_tail, &all_zero_file),
        };
        let base_path = h.write_work_file(fname, p_bytes);
        let dup_path = h.write_work_file(dup_fname, d_bytes);
        mark_intact_4seg(&h, intact_idx);
        if zero_only {
            h.mark_partial_file(damaged_idx, &[(4, 12_288, 4096, 0)], &[1, 2, 3], 16_384);
        } else if primary_damaged {
            h.mark_partial_file(
                0,
                &[(1, 0, 4096, 0), (3, 8192, 4096, 0), (4, 12_288, 4096, 0)],
                &[2],
                16_384,
            );
        } else {
            h.mark_partial_file(
                1,
                &[(1, 0, 4096, 0), (2, 4096, 4096, 0), (4, 12_288, 4096, 0)],
                &[3],
                16_384,
            );
        }

        match h.bytes_tried(32_768).run_ok().await {
            PostProcResult::Failed { reason, .. } => {
                let expected = if primary_damaged { fname } else { dup_fname };
                assert!(reason.contains(expected), "{tag}: {reason}");
                assert!(base_path.is_file() && dup_path.is_file(), "{tag}");
            }
            other => panic!("{tag}: expected Failed, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn completeness_gate_d2_unpack_cleans_damaged_duplicate_archive_volumes() {
    use nzbrush_core::archive::create_rar5_volumes;

    let tmp = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..(64 * 1024))
        .map(|i| ((i * 59 + 31) & 0xFF) as u8)
        .collect();

    // Generate a 4-volume RAR5 archive so each volume is ~16 KiB (> 8 KiB for multi-segment holes).
    let src_dir = tmp.path().join("rar_src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let vol_names = vec![
        "nr.part1.rar".to_string(),
        "nr.part2.rar".to_string(),
        "nr.part3.rar".to_string(),
        "nr.part4.rar".to_string(),
    ];
    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let v_bytes: Vec<Vec<u8>> = vols.iter().map(|p| std::fs::read(p).unwrap()).collect();
    assert!(
        v_bytes[1].len() > 8192,
        "expected part2 volume > 8 KiB, got {} bytes",
        v_bytes[1].len()
    );
    let mut damaged_v2 = v_bytes[1].clone();
    damaged_v2[..4096].fill(0);
    let mut damaged_mid_v2 = v_bytes[1].clone();
    damaged_mid_v2[4096..8192].fill(0);
    let total_v2 = v_bytes[1].len() as u64;

    // 1 (`d2@Unpack` Case B head hole), 1b (`d2@Unpack` Case B mid hole), 2 (`d2@Unpack` Case A).
    for (tag, primary_damaged, mid_hole, expected_repair_action) in [
        (
            "d2_unpack_case_b",
            true,
            false,
            Some("Replaced damaged 'nr.part2.rar'"),
        ),
        ("d2_unpack_case_b_mid_hole", true, true, None),
        (
            "d2_unpack_case_a",
            false,
            false,
            Some("Removed damaged duplicate 'nr.part2.1.rar'"),
        ),
    ] {
        let dmg_segs: &[u32] = if mid_hole { &[1, 2, 3] } else { &[1, 2] };
        let (p_segs, d_segs): (&[u32], &[u32]) = if primary_damaged {
            (dmg_segs, &[1])
        } else {
            (&[1], dmg_segs)
        };
        let mut h = PostProcTestHarness::with_file_segments(
            &tmp.path().join(tag),
            tag,
            PostProcessLevel::Unpack,
            &[
                ("nr.part1.rar", &[1]),
                ("nr.part2.rar", p_segs),
                ("nr.part2.rar", d_segs),
                ("nr.part3.rar", &[1]),
                ("nr.part4.rar", &[1]),
            ],
        );
        h.no_deobfuscate();

        let dmg_bytes = if mid_hole {
            &damaged_mid_v2
        } else {
            &damaged_v2
        };
        h.write_work_file("nr.part1.rar", &v_bytes[0]);
        h.write_work_file(
            "nr.part2.rar",
            if primary_damaged {
                dmg_bytes
            } else {
                &v_bytes[1]
            },
        );
        h.write_work_file(
            "nr.part2.1.rar",
            if primary_damaged {
                &v_bytes[1]
            } else {
                dmg_bytes
            },
        );
        h.write_work_file("nr.part3.rar", &v_bytes[2]);
        h.write_work_file("nr.part4.rar", &v_bytes[3]);

        h.mark_file_completed(0, v_bytes[0].len() as u64);
        let (dmg_idx, intact_idx) = if primary_damaged { (1, 2) } else { (2, 1) };
        if mid_hole {
            h.mark_partial_file(
                dmg_idx,
                &[(1, 0, 4096, 0), (3, 8192, total_v2 - 8192, 0)],
                &[2],
                total_v2,
            );
        } else {
            h.mark_partial_file(dmg_idx, &[(2, 4096, total_v2 - 4096, 0)], &[1], total_v2);
        }
        h.mark_file_completed(intact_idx, total_v2);
        h.mark_file_completed(3, v_bytes[2].len() as u64);
        h.mark_file_completed(4, v_bytes[3].len() as u64);

        match h.bytes_tried(payload.len() as u64).run_ok().await {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                for (i, name) in vol_names.iter().enumerate() {
                    assert_eq!(std::fs::read(final_dir.join(name)).unwrap(), v_bytes[i]);
                }
                assert!(!final_dir.join("nr.part2.1.rar").exists(), "{tag}");
                if let Some(expected_act) = expected_repair_action {
                    h.assert_stage_action("Repair", expected_act, tag);
                }
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }
}
