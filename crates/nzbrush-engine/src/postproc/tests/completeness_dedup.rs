use super::*;

#[test]
fn dedup_suffix_stripping_content_verification_and_reconstructed_spec_matching() {
    use nzbrush_core::state::{JobSegmentRecord, SegmentState};

    // 1. Positive decimal dedup suffix stripping matches `deduplicate_job_filename` conventions.
    assert_eq!(
        strip_dedup_filename_suffix("x.1.bin").as_deref(),
        Some("x.bin")
    );
    assert_eq!(
        strip_dedup_filename_suffix("sub/a.b.12.rar").as_deref(),
        Some("sub/a.b.rar")
    );
    assert_eq!(
        strip_dedup_filename_suffix("payload.1").as_deref(),
        Some("payload")
    );
    assert_eq!(
        strip_dedup_filename_suffix(".hidden.2").as_deref(),
        Some(".hidden")
    );
    // Reject leading zeros, zero, non-numeric, and unsuffixed names.
    assert_eq!(strip_dedup_filename_suffix("x.0.bin"), None);
    assert_eq!(strip_dedup_filename_suffix("x.01.bin"), None);
    assert_eq!(strip_dedup_filename_suffix("release.001"), None);
    assert_eq!(strip_dedup_filename_suffix("archive.part1.rar"), None);
    assert_eq!(strip_dedup_filename_suffix(".1"), None);
    assert_eq!(strip_dedup_filename_suffix("x.bin"), None);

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
    // 1. w4 / v8: absent `nr.part2.rar` replaced by extracted `nr.part2.1.rar`.
    {
        let tmp = tempfile::tempdir().unwrap();
        let w = tmp.path();
        let extracted = [
            w.join("nr.part1.rar"),
            w.join("nr.part2.1.rar"),
            w.join("nr.part3.rar"),
            w.join("nr.part4.rar"),
        ];
        for p in &extracted {
            std::fs::write(p, b"rar-vol").unwrap();
        }
        let sources: HashSet<PathBuf> = extracted.into_iter().collect();
        assert!(is_absent_multivolume_archive_dedup_sibling(
            w,
            "nr.part2.rar",
            &sources
        ));
        // On-disk file must NEVER be exempted even if damaged/empty.
        std::fs::write(w.join("nr.part2.rar"), b"").unwrap();
        assert!(!is_absent_multivolume_archive_dedup_sibling(
            w,
            "nr.part2.rar",
            &sources
        ));
    }

    // 2. w5 / v7: absent `nr.part4.rar` replaced by extracted `nr.part4.1.rar`.
    {
        let tmp = tempfile::tempdir().unwrap();
        let w = tmp.path();
        let extracted = [
            w.join("nr.part1.rar"),
            w.join("nr.part2.rar"),
            w.join("nr.part3.rar"),
            w.join("nr.part4.1.rar"),
        ];
        for p in &extracted {
            std::fs::write(p, b"rar-vol").unwrap();
        }
        let sources: HashSet<PathBuf> = extracted.into_iter().collect();
        assert!(is_absent_multivolume_archive_dedup_sibling(
            w,
            "nr.part4.rar",
            &sources
        ));
    }

    // 3. v14: absent redundant `nr.part4.1.rar` alongside extracted `nr.part1..4.rar`,
    //    even with unrelated `.1.` non-archive file on disk; must reject once an unextracted
    //    `nr.part1.1.rar` (distinct 2nd archive set B) sits on disk.
    {
        let tmp = tempfile::tempdir().unwrap();
        let w = tmp.path();
        let extracted = [
            w.join("nr.part1.rar"),
            w.join("nr.part2.rar"),
            w.join("nr.part3.rar"),
            w.join("nr.part4.rar"),
        ];
        for p in &extracted {
            std::fs::write(p, b"rar-vol").unwrap();
        }
        std::fs::write(w.join("readme.1.txt"), b"unrelated").unwrap();
        let sources: HashSet<PathBuf> = extracted.into_iter().collect();
        assert!(is_absent_multivolume_archive_dedup_sibling(
            w,
            "nr.part4.1.rar",
            &sources
        ));

        // Add unextracted `nr.part1.1.rar` belonging to an incomplete distinct 2nd set B.
        std::fs::write(w.join("nr.part1.1.rar"), b"set-b-vol1").unwrap();
        assert!(
            !is_absent_multivolume_archive_dedup_sibling(w, "nr.part4.1.rar", &sources),
            "absent volume of incomplete 2nd set B must never be exempted"
        );
    }

    // 4. Mirror incomplete set A: set B (`nr.part1.1..4.1.rar`) extracted while unextracted
    //    `nr.part1.rar` sits on disk and `nr.part4.rar` is absent -> must reject.
    {
        let tmp = tempfile::tempdir().unwrap();
        let w = tmp.path();
        let extracted = [
            w.join("nr.part1.1.rar"),
            w.join("nr.part2.1.rar"),
            w.join("nr.part3.1.rar"),
            w.join("nr.part4.1.rar"),
        ];
        for p in &extracted {
            std::fs::write(p, b"set-b").unwrap();
        }
        std::fs::write(w.join("nr.part1.rar"), b"set-a-vol1").unwrap();
        let sources: HashSet<PathBuf> = extracted.into_iter().collect();
        assert!(!is_absent_multivolume_archive_dedup_sibling(
            w,
            "nr.part4.rar",
            &sources
        ));
    }

    // 5. svd6 / standalone single-volume RAR: `pack.rar` vs `pack.1.rar` must NEVER be exempted,
    //    even if an unrelated multi-volume RAR set was also extracted in the same directory.
    {
        let tmp = tempfile::tempdir().unwrap();
        let w = tmp.path();
        let extracted = [
            w.join("pack.1.rar"),
            w.join("other.part1.rar"),
            w.join("other.part2.rar"),
        ];
        for p in &extracted {
            std::fs::write(p, b"rar").unwrap();
        }
        let sources: HashSet<PathBuf> = extracted.into_iter().collect();
        assert!(!is_absent_multivolume_archive_dedup_sibling(
            w, "pack.rar", &sources
        ));
        assert!(!is_absent_multivolume_archive_dedup_sibling(
            w,
            "pack.2.rar",
            &sources
        ));
    }

    // 6. Legacy multi-volume RAR (`.rar` + `.r00` + `.r01`) and subdirectory isolation.
    {
        let tmp = tempfile::tempdir().unwrap();
        let w = tmp.path();
        let cd1 = w.join("CD1");
        let cd2 = w.join("CD2");
        std::fs::create_dir_all(&cd1).unwrap();
        std::fs::create_dir_all(&cd2).unwrap();
        let extracted = [
            cd1.join("foo.1.rar"),
            cd1.join("foo.r00"),
            cd1.join("foo.r01"),
        ];
        for p in &extracted {
            std::fs::write(p, b"legacy-rar").unwrap();
        }
        let sources: HashSet<PathBuf> = extracted.into_iter().collect();
        assert!(is_absent_multivolume_archive_dedup_sibling(
            w,
            "CD1/foo.rar",
            &sources
        ));
        assert!(is_absent_multivolume_archive_dedup_sibling(
            w,
            "CD1/foo.1.r00",
            &sources
        ));
        // Sibling directory must not cross-exempt.
        assert!(!is_absent_multivolume_archive_dedup_sibling(
            w,
            "CD2/foo.rar",
            &sources
        ));
    }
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
        h.store
            .mark_segments_verified_batch(
                h.nzo_id(),
                file_index,
                &[
                    (1, 0, 4096, 0),
                    (2, 4096, 4096, 0),
                    (3, 8192, 4096, 0),
                    (4, 12_288, 4096, 0),
                ],
                16_384,
            )
            .unwrap();
        h.store
            .update_job_file_meta(h.nzo_id(), file_index, Some(16_384), None, true)
            .unwrap();
    };

    // 1. dm10: `x.bin` intact completed, `x.1.bin` missing seg 3, NO PAR2 -> removes damaged
    //    `x.1.bin` and publishes clean `x.bin`.
    {
        let mut h = make_env(
            "dm10_no_par2",
            PostProcessLevel::Delete,
            &[("x.bin", &[1, 2, 3, 4]), ("x.bin", &[1, 2, 3, 4])],
        );
        let mut damaged = content_a.clone();
        damaged[8192..12_288].fill(0);
        h.write_work_file("x.bin", &content_a);
        h.write_work_file("x.1.bin", &damaged);
        mark_intact_4seg(&h, 0);
        h.store
            .mark_segments_verified_batch(
                h.nzo_id(),
                1,
                &[(1, 0, 4096, 0), (2, 4096, 4096, 0), (4, 12_288, 4096, 0)],
                12_288,
            )
            .unwrap();
        h.mark_segment_missing(1, 3);
        h.store
            .update_job_file_meta(h.nzo_id(), 1, Some(16_384), None, false)
            .unwrap();

        let res = h.bytes_tried(32_768).run_ok().await;

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), content_a);
                assert!(!final_dir.join("x.1.bin").exists());
                let slog = serde_json::to_string(&h.job.stage_log).unwrap();
                assert!(
                    slog.contains("Removed damaged duplicate 'x.1.bin'"),
                    "stage log should record dm10 cleanup: {slog}"
                );
            }
            other => panic!("dm10: expected Completed, got {other:?}"),
        }
    }

    // 2. dm11: `x.bin` missing seg 2, `x.1.bin` intact completed, NO PAR2 (at `pp=Repair`) ->
    //    replaces damaged `x.bin` with intact `x.1.bin` and publishes byte-exact `x.bin`.
    {
        let mut h = make_env(
            "dm11_no_par2",
            PostProcessLevel::Repair,
            &[("x.bin", &[1, 2, 3, 4]), ("x.bin", &[1, 2, 3, 4])],
        );
        let mut damaged = content_a.clone();
        damaged[4096..8192].fill(0);
        h.write_work_file("x.bin", &damaged);
        h.write_work_file("x.1.bin", &content_a);
        h.store
            .mark_segments_verified_batch(
                h.nzo_id(),
                0,
                &[(1, 0, 4096, 0), (3, 8192, 4096, 0), (4, 12_288, 4096, 0)],
                12_288,
            )
            .unwrap();
        h.mark_segment_missing(0, 2);
        h.store
            .update_job_file_meta(h.nzo_id(), 0, Some(16_384), None, false)
            .unwrap();
        mark_intact_4seg(&h, 1);

        let res = h.bytes_tried(32_768).run_ok().await;

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), content_a);
                assert!(!final_dir.join("x.1.bin").exists());
                let slog = serde_json::to_string(&h.job.stage_log).unwrap();
                assert!(
                    slog.contains(
                        "Replaced damaged 'x.bin' with verified intact duplicate 'x.1.bin'"
                    ),
                    "stage log should record dm11 replacement: {slog}"
                );
            }
            other => panic!("dm11: expected Completed, got {other:?}"),
        }
    }

    // 3. dm12: `x.bin` intact completed, `x.1.bin` incomplete assembly (omitted NZB seg 3, all
    //    listed segs Verified, `completed=false`), NO PAR2 -> removes damaged `x.1.bin`.
    {
        let mut h = make_env(
            "dm12_no_par2",
            PostProcessLevel::Delete,
            &[("x.bin", &[1, 2, 3, 4]), ("x.bin", &[1, 2, 4])],
        );
        let mut damaged = content_a.clone();
        damaged[8192..12_288].fill(0);
        h.write_work_file("x.bin", &content_a);
        h.write_work_file("x.1.bin", &damaged);
        mark_intact_4seg(&h, 0);
        h.store
            .mark_segments_verified_batch(
                h.nzo_id(),
                1,
                &[(1, 0, 4096, 0), (2, 4096, 4096, 0), (4, 12_288, 4096, 0)],
                12_288,
            )
            .unwrap();
        h.store
            .update_job_file_meta(h.nzo_id(), 1, Some(16_384), None, false)
            .unwrap();

        let res = h.bytes_tried(32_768).run_ok().await;

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), content_a);
                assert!(!final_dir.join("x.1.bin").exists());
                let slog = serde_json::to_string(&h.job.stage_log).unwrap();
                assert!(
                    slog.contains(
                        "Removed damaged duplicate 'x.1.bin' (incomplete assembly / missing NZB segment; verified base 'x.bin')"
                    ),
                    "stage log should record dm12 cleanup: {slog}"
                );
            }
            other => panic!("dm12: expected Completed, got {other:?}"),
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
        let mut damaged_primary = content_a.clone();
        damaged_primary[4096..8192].fill(0);
        let mut damaged_dup = content_a.clone();
        damaged_dup[8192..12_288].fill(0);
        h.write_work_file("x.bin", &damaged_primary);
        h.write_work_file("x.1.bin", &damaged_dup);
        h.write_work_file("x.2.bin", &content_a);

        h.store
            .mark_segments_verified_batch(
                h.nzo_id(),
                0,
                &[(1, 0, 4096, 0), (3, 8192, 4096, 0), (4, 12_288, 4096, 0)],
                12_288,
            )
            .unwrap();
        h.mark_segment_missing(0, 2);
        h.store
            .update_job_file_meta(h.nzo_id(), 0, Some(16_384), None, false)
            .unwrap();

        h.store
            .mark_segments_verified_batch(
                h.nzo_id(),
                1,
                &[(1, 0, 4096, 0), (2, 4096, 4096, 0), (4, 12_288, 4096, 0)],
                12_288,
            )
            .unwrap();
        h.mark_segment_missing(1, 3);
        h.store
            .update_job_file_meta(h.nzo_id(), 1, Some(16_384), None, false)
            .unwrap();

        mark_intact_4seg(&h, 2);

        let res = h.bytes_tried(49_152).run_ok().await;

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 1, "must publish exactly one clean file");
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), content_a);
                assert!(!final_dir.join("x.1.bin").exists());
                assert!(!final_dir.join("x.2.bin").exists());
                let slog = serde_json::to_string(&h.job.stage_log).unwrap();
                assert!(
                    slog.contains("Removed damaged duplicate 'x.1.bin'"),
                    "stage log should record Case A removal of x.1.bin: {slog}"
                );
                assert!(
                    slog.contains(
                        "Replaced damaged 'x.bin' with verified intact duplicate 'x.2.bin'"
                    ),
                    "stage log should record Case B replacement with x.2.bin: {slog}"
                );
            }
            other => panic!("3-copy: expected Completed, got {other:?}"),
        }
    }

    // 5a. Negative control (`dm5` without PAR2, Case A & Case B): different content -> MUST FAIL
    //     and preserve BOTH files untouched.
    for (tag, primary_damaged) in [("dm5_no_par2_case_a", false), ("dm5_no_par2_case_b", true)] {
        let mut h = make_env(
            tag,
            PostProcessLevel::Delete,
            &[("x.bin", &[1, 2, 3, 4]), ("x.bin", &[1, 2, 3, 4])],
        );
        let base_path = h.work_dir().join("x.bin");
        let dup_path = h.work_dir().join("x.1.bin");
        if primary_damaged {
            let mut damaged_a = content_a.clone();
            damaged_a[4096..8192].fill(0);
            h.write_work_file("x.bin", &damaged_a);
            h.write_work_file("x.1.bin", &content_b);
            h.store
                .mark_segments_verified_batch(
                    h.nzo_id(),
                    0,
                    &[(1, 0, 4096, 0), (3, 8192, 4096, 0), (4, 12_288, 4096, 0)],
                    12_288,
                )
                .unwrap();
            h.mark_segment_missing(0, 2);
            h.store
                .update_job_file_meta(h.nzo_id(), 0, Some(16_384), None, false)
                .unwrap();
            mark_intact_4seg(&h, 1);
        } else {
            let mut damaged_b = content_b.clone();
            damaged_b[8192..12_288].fill(0);
            h.write_work_file("x.bin", &content_a);
            h.write_work_file("x.1.bin", &damaged_b);
            mark_intact_4seg(&h, 0);
            h.store
                .mark_segments_verified_batch(
                    h.nzo_id(),
                    1,
                    &[(1, 0, 4096, 0), (2, 4096, 4096, 0), (4, 12_288, 4096, 0)],
                    12_288,
                )
                .unwrap();
            h.mark_segment_missing(1, 3);
            h.store
                .update_job_file_meta(h.nzo_id(), 1, Some(16_384), None, false)
                .unwrap();
        }

        let res = h.bytes_tried(32_768).run_ok().await;

        match res {
            PostProcResult::Failed { reason, .. } => {
                let expected = if primary_damaged { "x.bin" } else { "x.1.bin" };
                assert!(reason.contains(expected), "{tag}: {reason}");
                assert!(base_path.is_file(), "{tag}: x.bin must be preserved");
                assert!(dup_path.is_file(), "{tag}: x.1.bin must be preserved");
            }
            other => panic!("{tag}: expected Failed for distinct content, got {other:?}"),
        }
    }

    // 5b. Negative control (`z1` without PAR2, Case A & Case B): zero-only verified segment ->
    //     MUST FAIL and preserve BOTH files untouched.
    let mut base_with_zero_tail = content_a.clone();
    base_with_zero_tail[12_288..16_384].fill(0);
    let all_zero_file = vec![0u8; 16_384];
    for (tag, primary_damaged) in [("z1_no_par2_case_a", false), ("z1_no_par2_case_b", true)] {
        let mut h = make_env(
            tag,
            PostProcessLevel::Delete,
            &[("same.bin", &[1, 2, 3, 4]), ("same.bin", &[1, 2, 3, 4])],
        );
        let (intact_idx, damaged_idx) = if primary_damaged { (1, 0) } else { (0, 1) };
        let (base_path, dup_path) = if primary_damaged {
            (
                h.write_work_file("same.bin", &all_zero_file),
                h.write_work_file("same.1.bin", &base_with_zero_tail),
            )
        } else {
            (
                h.write_work_file("same.bin", &base_with_zero_tail),
                h.write_work_file("same.1.bin", &all_zero_file),
            )
        };
        mark_intact_4seg(&h, intact_idx);
        for seg_num in 1..=3 {
            h.mark_segment_missing(damaged_idx, seg_num);
        }
        h.store
            .mark_segments_verified_batch(h.nzo_id(), damaged_idx, &[(4, 12_288, 4096, 0)], 4096)
            .unwrap();
        h.store
            .update_job_file_meta(h.nzo_id(), damaged_idx, Some(16_384), None, false)
            .unwrap();

        let res = h.bytes_tried(32_768).run_ok().await;

        match res {
            PostProcResult::Failed { reason, .. } => {
                let expected = if primary_damaged {
                    "same.bin"
                } else {
                    "same.1.bin"
                };
                assert!(reason.contains(expected), "{tag}: {reason}");
                assert!(base_path.is_file(), "{tag}: same.bin must be preserved");
                assert!(dup_path.is_file(), "{tag}: same.1.bin must be preserved");
            }
            other => panic!("{tag}: expected Failed for zero-only verified seg, got {other:?}"),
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

    let make_env = |tag: &str, file_specs: &[(&str, &[u32])]| {
        let mut h = PostProcTestHarness::with_file_segments(
            &tmp.path().join(tag),
            tag,
            PostProcessLevel::Unpack,
            file_specs,
        );
        h.no_deobfuscate();
        h
    };
    let mark_damaged_v2 = |h: &PostProcTestHarness, fidx: usize, total_len: u64| {
        h.mark_segment_missing(fidx, 1);
        h.store
            .mark_segments_verified_batch(
                h.nzo_id(),
                fidx,
                &[(2, 4096, total_len - 4096, 0)],
                total_len - 4096,
            )
            .unwrap();
        h.store
            .update_job_file_meta(h.nzo_id(), fidx, Some(total_len), None, false)
            .unwrap();
    };

    // 1. d2@Unpack (Case B): damaged primary `nr.part2.rar` (4 KiB hole in seg 1) + intact dedup
    //    sibling `nr.part2.1.rar` at `pp=Unpack` -> extracts `payload.bin` AND atomically replaces
    //    damaged `nr.part2.rar` with intact `nr.part2.1.rar` so ONLY intact `nr.part1..4.rar` +
    //    `payload.bin` are published.
    {
        let mut h = make_env(
            "d2_unpack_case_b",
            &[
                ("nr.part1.rar", &[1]),
                ("nr.part2.rar", &[1, 2]),
                ("nr.part2.rar", &[1]),
                ("nr.part3.rar", &[1]),
                ("nr.part4.rar", &[1]),
            ],
        );
        h.write_work_file("nr.part1.rar", &v_bytes[0]);
        h.write_work_file("nr.part2.rar", &damaged_v2);
        h.write_work_file("nr.part2.1.rar", &v_bytes[1]);
        h.write_work_file("nr.part3.rar", &v_bytes[2]);
        h.write_work_file("nr.part4.rar", &v_bytes[3]);

        h.mark_file_completed(0, v_bytes[0].len() as u64);
        mark_damaged_v2(&h, 1, v_bytes[1].len() as u64);
        h.mark_file_completed(2, v_bytes[1].len() as u64);
        h.mark_file_completed(3, v_bytes[2].len() as u64);
        h.mark_file_completed(4, v_bytes[3].len() as u64);

        let res = h.bytes_tried(payload.len() as u64).run_ok().await;

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                let entries: Vec<String> = std::fs::read_dir(&final_dir)
                    .unwrap()
                    .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                    .collect();
                assert!(
                    final_dir.join("payload.bin").is_file(),
                    "d2@Unpack Case B missing payload.bin; final_dir={entries:?}, stage_log={:?}",
                    h.job.stage_log
                );
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part1.rar")).unwrap(),
                    v_bytes[0]
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part2.rar")).unwrap(),
                    v_bytes[1],
                    "d2@Unpack must publish intact nr.part2.rar instead of the 4 KiB-hole copy"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part3.rar")).unwrap(),
                    v_bytes[2]
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part4.rar")).unwrap(),
                    v_bytes[3]
                );
                assert!(
                    !final_dir.join("nr.part2.1.rar").exists(),
                    "d2@Unpack must not leave redundant nr.part2.1.rar behind after replacing nr.part2.rar"
                );
                assert!(
                    h.job.stage_log.iter().any(|s| s.name == "Repair"
                        && s.actions
                            .iter()
                            .any(|a| a.contains("Replaced damaged 'nr.part2.rar'"))),
                    "d2@Unpack Case B must record replacement in Repair stage, got {:?}",
                    h.job.stage_log
                );
            }
            other => panic!("d2@Unpack Case B: expected Completed, got {other:?}"),
        }
    }

    // 1b. d2@Unpack (Case B, middle 4 KiB hole in seg 2 while seg 1 header & seg 3 are intact):
    //     both `nr.part2.rar` and `nr.part2.1.rar` have valid RAR5 headers and land in
    //     `archive_source_files`; `pp=Unpack` must still replace damaged `nr.part2.rar` with
    //     intact `nr.part2.1.rar`.
    {
        let mut damaged_mid_v2 = v_bytes[1].clone();
        damaged_mid_v2[4096..8192].fill(0);
        let total_v2 = v_bytes[1].len() as u64;
        let mut h = make_env(
            "d2_unpack_case_b_mid_hole",
            &[
                ("nr.part1.rar", &[1]),
                ("nr.part2.rar", &[1, 2, 3]),
                ("nr.part2.rar", &[1]),
                ("nr.part3.rar", &[1]),
                ("nr.part4.rar", &[1]),
            ],
        );
        h.write_work_file("nr.part1.rar", &v_bytes[0]);
        h.write_work_file("nr.part2.rar", &damaged_mid_v2);
        h.write_work_file("nr.part2.1.rar", &v_bytes[1]);
        h.write_work_file("nr.part3.rar", &v_bytes[2]);
        h.write_work_file("nr.part4.rar", &v_bytes[3]);

        h.mark_file_completed(0, v_bytes[0].len() as u64);
        h.store
            .mark_segments_verified_batch(
                h.nzo_id(),
                1,
                &[(1, 0, 4096, 0), (3, 8192, total_v2 - 8192, 0)],
                total_v2 - 4096,
            )
            .unwrap();
        h.mark_segment_missing(1, 2);
        h.store
            .update_job_file_meta(h.nzo_id(), 1, Some(total_v2), None, false)
            .unwrap();
        h.mark_file_completed(2, total_v2);
        h.mark_file_completed(3, v_bytes[2].len() as u64);
        h.mark_file_completed(4, v_bytes[3].len() as u64);

        let res = h.bytes_tried(payload.len() as u64).run_ok().await;

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part2.rar")).unwrap(),
                    v_bytes[1],
                    "d2@Unpack mid-hole must publish intact nr.part2.rar"
                );
                assert!(
                    !final_dir.join("nr.part2.1.rar").exists(),
                    "d2@Unpack mid-hole must not leave nr.part2.1.rar behind"
                );
            }
            other => panic!("d2@Unpack Case B mid-hole: expected Completed, got {other:?}"),
        }
    }

    // 2. d2@Unpack (Case A): intact primary `nr.part2.rar` + damaged dedup sibling `nr.part2.1.rar`
    //    at `pp=Unpack` -> extracts `payload.bin` AND deletes damaged `nr.part2.1.rar` so ONLY
    //    intact `nr.part1..4.rar` + `payload.bin` are published.
    {
        let mut h = make_env(
            "d2_unpack_case_a",
            &[
                ("nr.part1.rar", &[1]),
                ("nr.part2.rar", &[1]),
                ("nr.part2.rar", &[1, 2]),
                ("nr.part3.rar", &[1]),
                ("nr.part4.rar", &[1]),
            ],
        );
        h.write_work_file("nr.part1.rar", &v_bytes[0]);
        h.write_work_file("nr.part2.rar", &v_bytes[1]);
        h.write_work_file("nr.part2.1.rar", &damaged_v2);
        h.write_work_file("nr.part3.rar", &v_bytes[2]);
        h.write_work_file("nr.part4.rar", &v_bytes[3]);

        h.mark_file_completed(0, v_bytes[0].len() as u64);
        h.mark_file_completed(1, v_bytes[1].len() as u64);
        mark_damaged_v2(&h, 2, v_bytes[1].len() as u64);
        h.mark_file_completed(3, v_bytes[2].len() as u64);
        h.mark_file_completed(4, v_bytes[3].len() as u64);

        let res = h.bytes_tried(payload.len() as u64).run_ok().await;

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part1.rar")).unwrap(),
                    v_bytes[0]
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part2.rar")).unwrap(),
                    v_bytes[1]
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part3.rar")).unwrap(),
                    v_bytes[2]
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part4.rar")).unwrap(),
                    v_bytes[3]
                );
                assert!(
                    !final_dir.join("nr.part2.1.rar").exists(),
                    "d2@Unpack Case A must delete damaged nr.part2.1.rar before publishing"
                );
                assert!(
                    h.job.stage_log.iter().any(|s| s.name == "Repair"
                        && s.actions
                            .iter()
                            .any(|a| a.contains("Removed damaged duplicate 'nr.part2.1.rar'"))),
                    "d2@Unpack Case A must record removal in Repair stage, got {:?}",
                    h.job.stage_log
                );
            }
            other => panic!("d2@Unpack Case A: expected Completed, got {other:?}"),
        }
    }
}
