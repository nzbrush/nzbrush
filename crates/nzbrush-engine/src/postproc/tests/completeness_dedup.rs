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
    use nzbrush_core::config::Priority;
    use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::state::{JobSource, SegmentState};

    let tmp = tempfile::tempdir().unwrap();

    // 1. e26z_z1: `same.bin` (PAR2-covered) and distinct `same.1.bin` share an all-zero segment 2,
    //    while `same.1.bin` is missing segment 1 -> must FAIL and preserve `same.1.bin`.
    {
        let base = tmp.path().join("e26z_z1_e2e");
        let cfg = Config::with_base_dir(&base);
        let work_dir = cfg.download_dir.join("e26z_z1");
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&cfg.complete_dir).unwrap();
        std::fs::create_dir_all(&cfg.admin_dir).unwrap();
        let store = Arc::new(StateStore::open(cfg.admin_dir.join("state.sqlite")).unwrap());
        let mut job = JobRecord {
            nzo_id: "nzo_e26z_z1".into(),
            name: "e26z_z1".into(),
            source: JobSource {
                kind: "local".into(),
                origin: "test".into(),
                original_filename: Some("e26z_z1.nzb".into()),
            },
            category: "Default".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Delete,
            script: "None".into(),
            password: None,
            status: JobStatus::Verifying,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: "hash_e26z_z1".into(),
            failure_url: None,
            work_dir: work_dir.clone(),
            final_dir: None,
            queue_order: 0,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total: 0,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        let nzb = NzbDocument {
            meta: NzbMeta::default(),
            files: vec![
                NzbFile {
                    poster: "t@e".into(),
                    date: 1_700_000_000,
                    subject: "\"same.bin\" yEnc (1/2)".into(),
                    filename: "same.bin".into(),
                    groups: vec!["alt.binaries.test".into()],
                    segments: vec![
                        NzbSegment {
                            number: 1,
                            bytes: 4096,
                            message_id: "z1_f0_s1@test".into(),
                        },
                        NzbSegment {
                            number: 2,
                            bytes: 4096,
                            message_id: "z1_f0_s2@test".into(),
                        },
                    ],
                },
                NzbFile {
                    poster: "t@e".into(),
                    date: 1_700_000_000,
                    subject: "\"same.bin\" yEnc (1/2)".into(),
                    filename: "same.bin".into(),
                    groups: vec!["alt.binaries.test".into()],
                    segments: vec![
                        NzbSegment {
                            number: 1,
                            bytes: 4096,
                            message_id: "z1_f1_s1@test".into(),
                        },
                        NzbSegment {
                            number: 2,
                            bytes: 4096,
                            message_id: "z1_f1_s2@test".into(),
                        },
                    ],
                },
                NzbFile {
                    poster: "t@e".into(),
                    date: 1_700_000_000,
                    subject: "\"same.par2\" yEnc (1/1)".into(),
                    filename: "same.par2".into(),
                    groups: vec!["alt.binaries.test".into()],
                    segments: vec![NzbSegment {
                        number: 1,
                        bytes: 1024,
                        message_id: "z1_par2@test".into(),
                    }],
                },
            ],
            content_hash: "hash_e26z_z1".into(),
        };
        store.insert_job(&job, &nzb).unwrap();

        let mut base_bytes = vec![0x42u8; 8192];
        base_bytes[4096..8192].fill(0);
        let base_path = work_dir.join("same.bin");
        let dup_path = work_dir.join("same.1.bin");
        std::fs::write(&base_path, &base_bytes).unwrap();
        std::fs::write(&dup_path, vec![0u8; 8192]).unwrap();
        create_par2_set(
            std::slice::from_ref(&base_path),
            &work_dir,
            "same",
            2048,
            &[],
        )
        .unwrap();

        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                0,
                &[(1, 0, 4096, 0), (2, 4096, 4096, 0)],
                8192,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(8192), None, true)
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        store
            .mark_segments_verified_batch(&job.nzo_id, 1, &[(2, 4096, 4096, 0)], 8192)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            16_384,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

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
        let (cfg, store, mut job) = make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        let mut source_volumes = Vec::new();
        for name in &extracted_names {
            let p = job.work_dir.join(name);
            std::fs::write(&p, b"rar-vol-data").unwrap();
            source_volumes.push(p);
        }
        if let Some(extra) = extra_unextracted {
            std::fs::write(job.work_dir.join(extra), b"set-b-vol1").unwrap();
        }
        for (idx, _) in nzb_files.iter().enumerate() {
            if idx == absent_idx {
                store
                    .mark_segments_state_batch(&job.nzo_id, idx, &[(1, SegmentState::Missing, 1)])
                    .unwrap();
            } else {
                store
                    .mark_segments_verified_batch(&job.nzo_id, idx, &[(1, 0, 12, 0)], 12)
                    .unwrap();
                store
                    .update_job_file_meta(&job.nzo_id, idx, Some(12), None, true)
                    .unwrap();
            }
        }
        let unpack_staging = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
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

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            4096,
            None,
            Some(du_rep),
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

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
    use nzbrush_core::config::Priority;
    use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
    use nzbrush_core::state::{JobSource, SegmentState};

    let tmp = tempfile::tempdir().unwrap();
    let content_a: Vec<u8> = (0..16_384).map(|i| ((i * 43 + 7) & 0xFF) as u8).collect();
    let content_b: Vec<u8> = (0..16_384).map(|i| ((i * 97 + 29) & 0xFF) as u8).collect();

    let make_env = |tag: &str, pp_level: PostProcessLevel, file_specs: &[(&str, &[u32])]| {
        let base = tmp.path().join(tag);
        let cfg = Config::with_base_dir(&base);
        let work_dir = cfg.download_dir.join(tag);
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&cfg.complete_dir).unwrap();
        std::fs::create_dir_all(&cfg.admin_dir).unwrap();
        let store = Arc::new(StateStore::open(cfg.admin_dir.join("state.sqlite")).unwrap());
        let job = JobRecord {
            nzo_id: format!("nzo_{tag}"),
            name: tag.to_string(),
            source: JobSource {
                kind: "local".into(),
                origin: "test".into(),
                original_filename: Some(format!("{tag}.nzb")),
            },
            category: "Default".into(),
            priority: Priority::Normal,
            pp_level,
            script: "None".into(),
            password: None,
            status: JobStatus::Verifying,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: format!("hash_{tag}"),
            failure_url: None,
            work_dir,
            final_dir: None,
            queue_order: 0,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total: 0,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        let files: Vec<NzbFile> = file_specs
            .iter()
            .enumerate()
            .map(|(fidx, (fname, seg_nums))| NzbFile {
                poster: "t@e".into(),
                date: 1_700_000_000,
                subject: format!("\"{fname}\" yEnc (1/{})", seg_nums.len()),
                filename: (*fname).to_string(),
                groups: vec!["alt.binaries.test".into()],
                segments: seg_nums
                    .iter()
                    .map(|&snum| NzbSegment {
                        number: snum,
                        bytes: 4096,
                        message_id: format!("{tag}_f{fidx}_s{snum}@test"),
                    })
                    .collect(),
            })
            .collect();
        let nzb = NzbDocument {
            meta: NzbMeta::default(),
            files,
            content_hash: format!("hash_{tag}"),
        };
        store.insert_job(&job, &nzb).unwrap();
        (cfg, store, job)
    };

    let mark_intact_4seg = |store: &StateStore, nzo_id: &str, file_index: usize| {
        store
            .mark_segments_verified_batch(
                nzo_id,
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
        store
            .update_job_file_meta(nzo_id, file_index, Some(16_384), None, true)
            .unwrap();
    };

    // 1. dm10: `x.bin` intact completed, `x.1.bin` missing seg 3, NO PAR2 -> removes damaged
    //    `x.1.bin` and publishes clean `x.bin`.
    {
        let (cfg, store, mut job) = make_env(
            "dm10_no_par2",
            PostProcessLevel::Delete,
            &[("x.bin", &[1, 2, 3, 4]), ("x.bin", &[1, 2, 3, 4])],
        );
        let mut damaged = content_a.clone();
        damaged[8192..12_288].fill(0);
        std::fs::write(job.work_dir.join("x.bin"), &content_a).unwrap();
        std::fs::write(job.work_dir.join("x.1.bin"), &damaged).unwrap();
        mark_intact_4seg(&store, &job.nzo_id, 0);
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(1, 0, 4096, 0), (2, 4096, 4096, 0), (4, 12_288, 4096, 0)],
                12_288,
            )
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(3, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(16_384), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            32_768,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), content_a);
                assert!(!final_dir.join("x.1.bin").exists());
                let slog = serde_json::to_string(&job.stage_log).unwrap();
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
        let (cfg, store, mut job) = make_env(
            "dm11_no_par2",
            PostProcessLevel::Repair,
            &[("x.bin", &[1, 2, 3, 4]), ("x.bin", &[1, 2, 3, 4])],
        );
        let mut damaged = content_a.clone();
        damaged[4096..8192].fill(0);
        std::fs::write(job.work_dir.join("x.bin"), &damaged).unwrap();
        std::fs::write(job.work_dir.join("x.1.bin"), &content_a).unwrap();
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                0,
                &[(1, 0, 4096, 0), (3, 8192, 4096, 0), (4, 12_288, 4096, 0)],
                12_288,
            )
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 0, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(16_384), None, false)
            .unwrap();
        mark_intact_4seg(&store, &job.nzo_id, 1);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            32_768,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), content_a);
                assert!(!final_dir.join("x.1.bin").exists());
                let slog = serde_json::to_string(&job.stage_log).unwrap();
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
        let (cfg, store, mut job) = make_env(
            "dm12_no_par2",
            PostProcessLevel::Delete,
            &[("x.bin", &[1, 2, 3, 4]), ("x.bin", &[1, 2, 4])],
        );
        let mut damaged = content_a.clone();
        damaged[8192..12_288].fill(0);
        std::fs::write(job.work_dir.join("x.bin"), &content_a).unwrap();
        std::fs::write(job.work_dir.join("x.1.bin"), &damaged).unwrap();
        mark_intact_4seg(&store, &job.nzo_id, 0);
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(1, 0, 4096, 0), (2, 4096, 4096, 0), (4, 12_288, 4096, 0)],
                12_288,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(16_384), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            32_768,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), content_a);
                assert!(!final_dir.join("x.1.bin").exists());
                let slog = serde_json::to_string(&job.stage_log).unwrap();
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
        let (cfg, store, mut job) = make_env(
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
        std::fs::write(job.work_dir.join("x.bin"), &damaged_primary).unwrap();
        std::fs::write(job.work_dir.join("x.1.bin"), &damaged_dup).unwrap();
        std::fs::write(job.work_dir.join("x.2.bin"), &content_a).unwrap();

        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                0,
                &[(1, 0, 4096, 0), (3, 8192, 4096, 0), (4, 12_288, 4096, 0)],
                12_288,
            )
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 0, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(16_384), None, false)
            .unwrap();

        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(1, 0, 4096, 0), (2, 4096, 4096, 0), (4, 12_288, 4096, 0)],
                12_288,
            )
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(3, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(16_384), None, false)
            .unwrap();

        mark_intact_4seg(&store, &job.nzo_id, 2);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            49_152,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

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
                let slog = serde_json::to_string(&job.stage_log).unwrap();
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
        let (cfg, store, mut job) = make_env(
            tag,
            PostProcessLevel::Delete,
            &[("x.bin", &[1, 2, 3, 4]), ("x.bin", &[1, 2, 3, 4])],
        );
        let base_path = job.work_dir.join("x.bin");
        let dup_path = job.work_dir.join("x.1.bin");
        if primary_damaged {
            let mut damaged_a = content_a.clone();
            damaged_a[4096..8192].fill(0);
            std::fs::write(&base_path, &damaged_a).unwrap();
            std::fs::write(&dup_path, &content_b).unwrap();
            store
                .mark_segments_verified_batch(
                    &job.nzo_id,
                    0,
                    &[(1, 0, 4096, 0), (3, 8192, 4096, 0), (4, 12_288, 4096, 0)],
                    12_288,
                )
                .unwrap();
            store
                .mark_segments_state_batch(&job.nzo_id, 0, &[(2, SegmentState::Missing, 1)])
                .unwrap();
            store
                .update_job_file_meta(&job.nzo_id, 0, Some(16_384), None, false)
                .unwrap();
            mark_intact_4seg(&store, &job.nzo_id, 1);
        } else {
            let mut damaged_b = content_b.clone();
            damaged_b[8192..12_288].fill(0);
            std::fs::write(&base_path, &content_a).unwrap();
            std::fs::write(&dup_path, &damaged_b).unwrap();
            mark_intact_4seg(&store, &job.nzo_id, 0);
            store
                .mark_segments_verified_batch(
                    &job.nzo_id,
                    1,
                    &[(1, 0, 4096, 0), (2, 4096, 4096, 0), (4, 12_288, 4096, 0)],
                    12_288,
                )
                .unwrap();
            store
                .mark_segments_state_batch(&job.nzo_id, 1, &[(3, SegmentState::Missing, 1)])
                .unwrap();
            store
                .update_job_file_meta(&job.nzo_id, 1, Some(16_384), None, false)
                .unwrap();
        }

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            32_768,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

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
        let (cfg, store, mut job) = make_env(
            tag,
            PostProcessLevel::Delete,
            &[("same.bin", &[1, 2, 3, 4]), ("same.bin", &[1, 2, 3, 4])],
        );
        let base_path = job.work_dir.join("same.bin");
        let dup_path = job.work_dir.join("same.1.bin");
        let (intact_idx, damaged_idx) = if primary_damaged { (1, 0) } else { (0, 1) };
        if primary_damaged {
            std::fs::write(&base_path, &all_zero_file).unwrap();
            std::fs::write(&dup_path, &base_with_zero_tail).unwrap();
        } else {
            std::fs::write(&base_path, &base_with_zero_tail).unwrap();
            std::fs::write(&dup_path, &all_zero_file).unwrap();
        }
        mark_intact_4seg(&store, &job.nzo_id, intact_idx);
        store
            .mark_segments_state_batch(
                &job.nzo_id,
                damaged_idx,
                &[
                    (1, SegmentState::Missing, 1),
                    (2, SegmentState::Missing, 1),
                    (3, SegmentState::Missing, 1),
                ],
            )
            .unwrap();
        store
            .mark_segments_verified_batch(&job.nzo_id, damaged_idx, &[(4, 12_288, 4096, 0)], 4096)
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, damaged_idx, Some(16_384), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            32_768,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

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
    use nzbrush_core::config::Priority;
    use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
    use nzbrush_core::state::{JobSource, SegmentState};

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
        let base = tmp.path().join(tag);
        let mut cfg = Config::with_base_dir(&base);
        cfg.deobfuscate_final_filenames = false;
        let work_dir = cfg.download_dir.join(tag);
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&cfg.complete_dir).unwrap();
        std::fs::create_dir_all(&cfg.admin_dir).unwrap();
        let store = Arc::new(StateStore::open(cfg.admin_dir.join("state.sqlite")).unwrap());
        let job = JobRecord {
            nzo_id: format!("nzo_{tag}"),
            name: tag.to_string(),
            source: JobSource {
                kind: "local".into(),
                origin: "test".into(),
                original_filename: Some(format!("{tag}.nzb")),
            },
            category: "Default".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Unpack,
            script: "None".into(),
            password: None,
            status: JobStatus::Verifying,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: format!("hash_{tag}"),
            failure_url: None,
            work_dir,
            final_dir: None,
            queue_order: 0,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total: 0,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        let files: Vec<NzbFile> = file_specs
            .iter()
            .enumerate()
            .map(|(fidx, (fname, seg_nums))| NzbFile {
                poster: "t@e".into(),
                date: 1_700_000_000,
                subject: format!("\"{fname}\" yEnc (1/{})", seg_nums.len()),
                filename: (*fname).to_string(),
                groups: vec!["alt.binaries.test".into()],
                segments: seg_nums
                    .iter()
                    .map(|&snum| NzbSegment {
                        number: snum,
                        bytes: 4096,
                        message_id: format!("{tag}_f{fidx}_s{snum}@test"),
                    })
                    .collect(),
            })
            .collect();
        let nzb = NzbDocument {
            meta: NzbMeta::default(),
            files,
            content_hash: format!("hash_{tag}"),
        };
        store.insert_job(&job, &nzb).unwrap();
        (cfg, store, job)
    };

    let mark_intact_1seg = |store: &StateStore, nzo_id: &str, fidx: usize, len: u64| {
        store
            .mark_segments_verified_batch(nzo_id, fidx, &[(1, 0, len, 0)], len)
            .unwrap();
        store
            .update_job_file_meta(nzo_id, fidx, Some(len), None, true)
            .unwrap();
    };
    let mark_damaged_v2 = |store: &StateStore, nzo_id: &str, fidx: usize, total_len: u64| {
        store
            .mark_segments_state_batch(nzo_id, fidx, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        store
            .mark_segments_verified_batch(
                nzo_id,
                fidx,
                &[(2, 4096, total_len - 4096, 0)],
                total_len - 4096,
            )
            .unwrap();
        store
            .update_job_file_meta(nzo_id, fidx, Some(total_len), None, false)
            .unwrap();
    };

    // 1. d2@Unpack (Case B): damaged primary `nr.part2.rar` (4 KiB hole in seg 1) + intact dedup
    //    sibling `nr.part2.1.rar` at `pp=Unpack` -> extracts `payload.bin` AND atomically replaces
    //    damaged `nr.part2.rar` with intact `nr.part2.1.rar` so ONLY intact `nr.part1..4.rar` +
    //    `payload.bin` are published.
    {
        let (cfg, store, mut job) = make_env(
            "d2_unpack_case_b",
            &[
                ("nr.part1.rar", &[1]),
                ("nr.part2.rar", &[1, 2]),
                ("nr.part2.rar", &[1]),
                ("nr.part3.rar", &[1]),
                ("nr.part4.rar", &[1]),
            ],
        );
        std::fs::write(job.work_dir.join("nr.part1.rar"), &v_bytes[0]).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.rar"), &damaged_v2).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.1.rar"), &v_bytes[1]).unwrap();
        std::fs::write(job.work_dir.join("nr.part3.rar"), &v_bytes[2]).unwrap();
        std::fs::write(job.work_dir.join("nr.part4.rar"), &v_bytes[3]).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, v_bytes[0].len() as u64);
        mark_damaged_v2(&store, &job.nzo_id, 1, v_bytes[1].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 2, v_bytes[1].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 3, v_bytes[2].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 4, v_bytes[3].len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                let entries: Vec<String> = std::fs::read_dir(&final_dir)
                    .unwrap()
                    .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                    .collect();
                assert!(
                    final_dir.join("payload.bin").is_file(),
                    "d2@Unpack Case B missing payload.bin; final_dir={entries:?}, stage_log={:?}",
                    job.stage_log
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
                    job.stage_log.iter().any(|s| s.name == "Repair"
                        && s.actions
                            .iter()
                            .any(|a| a.contains("Replaced damaged 'nr.part2.rar'"))),
                    "d2@Unpack Case B must record replacement in Repair stage, got {:?}",
                    job.stage_log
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
        let (cfg, store, mut job) = make_env(
            "d2_unpack_case_b_mid_hole",
            &[
                ("nr.part1.rar", &[1]),
                ("nr.part2.rar", &[1, 2, 3]),
                ("nr.part2.rar", &[1]),
                ("nr.part3.rar", &[1]),
                ("nr.part4.rar", &[1]),
            ],
        );
        std::fs::write(job.work_dir.join("nr.part1.rar"), &v_bytes[0]).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.rar"), &damaged_mid_v2).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.1.rar"), &v_bytes[1]).unwrap();
        std::fs::write(job.work_dir.join("nr.part3.rar"), &v_bytes[2]).unwrap();
        std::fs::write(job.work_dir.join("nr.part4.rar"), &v_bytes[3]).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, v_bytes[0].len() as u64);
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(1, 0, 4096, 0), (3, 8192, total_v2 - 8192, 0)],
                total_v2 - 4096,
            )
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(total_v2), None, false)
            .unwrap();
        mark_intact_1seg(&store, &job.nzo_id, 2, total_v2);
        mark_intact_1seg(&store, &job.nzo_id, 3, v_bytes[2].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 4, v_bytes[3].len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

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
        let (cfg, store, mut job) = make_env(
            "d2_unpack_case_a",
            &[
                ("nr.part1.rar", &[1]),
                ("nr.part2.rar", &[1]),
                ("nr.part2.rar", &[1, 2]),
                ("nr.part3.rar", &[1]),
                ("nr.part4.rar", &[1]),
            ],
        );
        std::fs::write(job.work_dir.join("nr.part1.rar"), &v_bytes[0]).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.rar"), &v_bytes[1]).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.1.rar"), &damaged_v2).unwrap();
        std::fs::write(job.work_dir.join("nr.part3.rar"), &v_bytes[2]).unwrap();
        std::fs::write(job.work_dir.join("nr.part4.rar"), &v_bytes[3]).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, v_bytes[0].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 1, v_bytes[1].len() as u64);
        mark_damaged_v2(&store, &job.nzo_id, 2, v_bytes[1].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 3, v_bytes[2].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 4, v_bytes[3].len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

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
                    job.stage_log.iter().any(|s| s.name == "Repair"
                        && s.actions
                            .iter()
                            .any(|a| a.contains("Removed damaged duplicate 'nr.part2.1.rar'"))),
                    "d2@Unpack Case A must record removal in Repair stage, got {:?}",
                    job.stage_log
                );
            }
            other => panic!("d2@Unpack Case A: expected Completed, got {other:?}"),
        }
    }
}
