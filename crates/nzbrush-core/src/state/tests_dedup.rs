use super::*;
use tempfile::tempdir;

#[test]
fn deduplicate_job_filename_handles_duplicates_case_and_special_paths() {
    use std::collections::HashSet;

    // Basic duplicates + case-insensitive collision.
    let mut used = HashSet::new();
    let names = ["same.bin", "same.bin", "SAME.BIN"];
    let got: Vec<String> = names
        .iter()
        .map(|n| deduplicate_job_filename(n, &mut used))
        .collect();
    assert_eq!(got, vec!["same.bin", "same.1.bin", "SAME.2.BIN"]);

    // Avoid colliding with an existing `same.1.bin`.
    let mut used = HashSet::new();
    let names = ["same.bin", "same.1.bin", "same.bin"];
    let got: Vec<String> = names
        .iter()
        .map(|n| deduplicate_job_filename(n, &mut used))
        .collect();
    assert_eq!(got, vec!["same.bin", "same.1.bin", "same.2.bin"]);

    // Reverse order: `same.1.bin` arriving after dedup already claimed `same.1.bin`.
    let mut used = HashSet::new();
    let names = ["same.bin", "same.bin", "same.1.bin"];
    let got: Vec<String> = names
        .iter()
        .map(|n| deduplicate_job_filename(n, &mut used))
        .collect();
    assert_eq!(got, vec!["same.bin", "same.1.bin", "same.1.1.bin"]);

    // No extension and dotfiles.
    let mut used = HashSet::new();
    let names = [
        "payload",
        "payload",
        "PAYLOAD",
        ".hidden",
        ".hidden",
        ".hidden.txt",
        ".hidden.txt",
    ];
    let got: Vec<String> = names
        .iter()
        .map(|n| deduplicate_job_filename(n, &mut used))
        .collect();
    assert_eq!(
        got,
        vec![
            "payload",
            "payload.1",
            "PAYLOAD.2",
            ".hidden",
            ".hidden.1",
            ".hidden.txt",
            ".hidden.1.txt",
        ]
    );

    // Subdirectories and mixed path separators.
    let mut used = HashSet::new();
    let names = ["sub/same.bin", "sub/same.bin", "sub\\SAME.BIN"];
    let got: Vec<String> = names
        .iter()
        .map(|n| deduplicate_job_filename(n, &mut used))
        .collect();
    assert_eq!(
        got,
        vec!["sub/same.bin", "sub/same.1.bin", "sub\\SAME.2.BIN"]
    );

    // PAR2 index files and recovery volumes preserve PAR2 classification & slice counts.
    let mut used = HashSet::new();
    let names = [
        "set.par2",
        "set.par2",
        "set.vol0+8.par2",
        "set.vol0+8.par2",
        "SET.VOL0+8.PAR2",
        "set.vol00-08.par2",
        "set.vol00-08.par2",
    ];
    let got: Vec<String> = names
        .iter()
        .map(|n| deduplicate_job_filename(n, &mut used))
        .collect();
    assert_eq!(
        got,
        vec![
            "set.par2",
            "set.1.par2",
            "set.vol0+8.par2",
            "set.1.vol0+8.par2",
            "SET.2.VOL0+8.PAR2",
            "set.vol00-08.par2",
            "set.1.vol00-08.par2",
        ]
    );
    assert!(crate::nzb::is_par2_filename(&got[1]));
    assert!(!crate::nzb::is_par2_recovery_filename(&got[1]));
    assert_eq!(
        crate::nzb::par2_base_stem(&got[1]).as_deref(),
        Some("set.1")
    );

    for rec in [&got[3], &got[4], &got[6]] {
        assert!(crate::nzb::is_par2_filename(rec), "{rec} must stay is_par2");
        assert!(
            crate::nzb::is_par2_recovery_filename(rec),
            "{rec} must stay is_par2_recovery"
        );
        assert_eq!(crate::nzb::par2_volume_slice_count(rec), Some(8));
    }
    assert_eq!(
        crate::nzb::par2_base_stem(&got[3]).as_deref(),
        Some("set.1")
    );
    assert_eq!(
        crate::nzb::par2_base_stem(&got[4]).as_deref(),
        Some("set.2")
    );
}

#[test]
fn insert_job_replace_placeholder_and_merge_retry_deduplicate_filenames() {
    use std::collections::HashSet;

    let make_file = |filename: &str, msg_id: &str| crate::nzb::NzbFile {
        poster: "tester@example.com".into(),
        date: 1_700_000_000,
        subject: format!("\"{filename}\" yEnc (1/1)"),
        filename: filename.into(),
        groups: vec!["alt.binaries.test".into()],
        segments: vec![crate::nzb::NzbSegment {
            number: 1,
            bytes: 1024,
            message_id: msg_id.into(),
        }],
    };

    let make_job = |nzo_id: &str, work_dir: PathBuf, status: JobStatus| JobRecord {
        nzo_id: nzo_id.into(),
        name: format!("Job-{nzo_id}"),
        source: JobSource {
            kind: "file".into(),
            origin: "dup.nzb".into(),
            original_filename: Some("dup.nzb".into()),
        },
        category: "Default".into(),
        priority: Priority::Normal,
        pp_level: PostProcessLevel::Delete,
        script: "None".into(),
        password: None,
        status,
        paused: false,
        fail_message: String::new(),
        recovered_incomplete: false,
        recovered_files: 0,
        recovered_segments: 0,
        warnings: Vec::new(),
        content_hash: String::new(),
        failure_url: None,
        work_dir,
        final_dir: None,
        queue_order: 1,
        created_at: 1_700_000_000,
        completed_at: None,
        bytes_total: 4096,
        bytes_downloaded: 0,
        post_date: None,
        retry_count: 0,
        pre_check_done: false,
        duplicate_of: None,
        published: false,
        stage_log: Vec::new(),
    };

    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    let nzb = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![
            make_file("same.bin", "m1@example"),
            make_file("same.bin", "m2@example"),
            make_file("SAME.BIN", "m3@example"),
            make_file("s.par2", "m4@example"),
            make_file("s.par2", "m5@example"),
            make_file("s.vol0+4.par2", "m6@example"),
            make_file("s.vol0+4.par2", "m7@example"),
        ],
        content_hash: "h_dup".into(),
    };

    // 1. `insert_job` deduplicates all colliding filenames and preserves PAR2 flags.
    let job = make_job("nzo_dup_1", dir.path().join("w1"), JobStatus::Failed);
    store.insert_job(&job, &nzb).unwrap();
    let files = store.get_job_files("nzo_dup_1").unwrap();
    let fnames: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
    assert_eq!(
        fnames,
        vec![
            "same.bin",
            "same.1.bin",
            "SAME.2.BIN",
            "s.par2",
            "s.1.par2",
            "s.vol0+4.par2",
            "s.1.vol0+4.par2",
        ]
    );
    assert!(files[3].is_par2 && !files[3].is_par2_recovery);
    assert!(files[4].is_par2 && !files[4].is_par2_recovery);
    assert!(files[5].is_par2 && files[5].is_par2_recovery);
    assert!(files[6].is_par2 && files[6].is_par2_recovery);
    assert_eq!(
        store
            .reconcile_par2_recovery_flags(Some("nzo_dup_1"))
            .unwrap(),
        0
    );

    // 2. `replace_placeholder_job_with_nzb` also deduplicates filenames.
    let mut ph = make_job("nzo_dup_ph", dir.path().join("w_ph"), JobStatus::Fetching);
    store.insert_placeholder_job(&ph).unwrap();
    ph.status = JobStatus::Queued;
    let ph_nzb = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![
            make_file("same.bin", "p1@example"),
            make_file("same.bin", "p2@example"),
        ],
        content_hash: "h_ph".into(),
    };
    assert!(store
        .replace_placeholder_job_with_nzb(&ph, &ph_nzb)
        .unwrap());
    let ph_files: Vec<String> = store
        .get_job_files("nzo_dup_ph")
        .unwrap()
        .into_iter()
        .map(|f| f.filename)
        .collect();
    assert_eq!(ph_files, vec!["same.bin", "same.1.bin"]);

    // 3a. `merge_retry_nzb` retrying the same duplicate-filename pair matches existing
    //     `same.bin` and `same.1.bin` without duplicating rows.
    let retry_same_nzb = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![
            make_file("same.bin", "r1@example"),
            make_file("same.bin", "r2@example"),
        ],
        content_hash: "h_r1".into(),
    };
    store
        .merge_retry_nzb("nzo_dup_ph", &retry_same_nzb)
        .unwrap();
    let after_same_retry: Vec<String> = store
        .get_job_files("nzo_dup_ph")
        .unwrap()
        .into_iter()
        .map(|f| f.filename)
        .collect();
    assert_eq!(after_same_retry, vec!["same.bin", "same.1.bin"]);

    // 3b. `merge_retry_nzb` appending new duplicates + a case-only collision (`SAME.BIN`)
    //     against existing `same.bin`/`same.1.bin` never introduces duplicate case-folded names.
    let append_nzb = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![
            make_file("SAME.BIN", "a0@example"),
            make_file("extra.bin", "a1@example"),
            make_file("extra.bin", "a2@example"),
            make_file("EXTRA.BIN", "a3@example"),
        ],
        content_hash: "h_append".into(),
    };
    store.merge_retry_nzb("nzo_dup_ph", &append_nzb).unwrap();
    let after_append: Vec<String> = store
        .get_job_files("nzo_dup_ph")
        .unwrap()
        .into_iter()
        .map(|f| f.filename)
        .collect();
    assert_eq!(
        after_append,
        vec![
            "same.bin",
            "same.1.bin",
            "SAME.2.BIN",
            "extra.bin",
            "extra.1.bin",
            "EXTRA.2.BIN",
        ]
    );
    let unique_lower: HashSet<String> = after_append.iter().map(|s| s.to_lowercase()).collect();
    assert_eq!(unique_lower.len(), after_append.len());
}

#[test]
fn exact_duplicate_nzb_files_are_dropped_in_insert_replace_and_merge_retry() {
    let make_file_segs = |filename: &str, segs: &[(&str, u32, u64)]| crate::nzb::NzbFile {
        poster: "tester@example.com".into(),
        date: 1_700_000_000,
        subject: format!("\"{filename}\" yEnc (1/{})", segs.len().max(1)),
        filename: filename.into(),
        groups: vec!["alt.binaries.test".into()],
        segments: segs
            .iter()
            .map(|&(mid, number, bytes)| crate::nzb::NzbSegment {
                number,
                bytes,
                message_id: mid.into(),
            })
            .collect(),
    };

    let make_job =
        |nzo_id: &str, work_dir: PathBuf, status: JobStatus, bytes_total: u64| JobRecord {
            nzo_id: nzo_id.into(),
            name: format!("Job-{nzo_id}"),
            source: JobSource {
                kind: "file".into(),
                origin: "exact_dup.nzb".into(),
                original_filename: Some("exact_dup.nzb".into()),
            },
            category: "Default".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Delete,
            script: "None".into(),
            password: None,
            status,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: String::new(),
            failure_url: None,
            work_dir,
            final_dir: None,
            queue_order: 1,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };

    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    // 1. `insert_job`: exact duplicates (same order, permuted order, angle-bracket/whitespace
    //    variants, or different filename with identical message-ids) are dropped completely,
    //    do not consume dedup suffix slots, keep `file_index` contiguous, and adjust
    //    `bytes_total` accurately. Meanwhile, distinct same-name files (`same.bin`) and
    //    empty-segment synthetic files are preserved.
    let nzb = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![
            // x.bin (kept, fidx=0, 1500 B)
            make_file_segs("x.bin", &[("x-1@ex", 1, 1000), ("x-2@ex", 2, 500)]),
            // exact duplicate of x.bin in same order (dropped)
            make_file_segs("x.bin", &[("x-1@ex", 1, 1000), ("x-2@ex", 2, 500)]),
            // exact duplicate of x.bin with permuted order + whitespace/brackets (dropped)
            make_file_segs("x.bin", &[(" <x-2@ex> ", 1, 500), ("x-1@ex", 2, 1000)]),
            // exact duplicate of x.bin under a different filename (dropped)
            make_file_segs("x_alias.bin", &[("x-2@ex", 2, 500), ("x-1@ex", 1, 1000)]),
            // RAR part1 (kept, fidx=1, 2000 B) + exact dup (dropped -> no nr.part1.1.rar!)
            make_file_segs("nr.part1.rar", &[("r1-1@ex", 1, 2000)]),
            make_file_segs("nr.part1.rar", &[("r1-1@ex", 1, 2000)]),
            // Non-exact duplicate same-name files (BOTH kept: same.bin fidx=2, same.1.bin fidx=3)
            // with an exact dup in between that must NOT consume `.1`!
            make_file_segs("same.bin", &[("c1@ex", 1, 700)]),
            make_file_segs("same.bin", &[("c1@ex", 1, 700)]),
            make_file_segs("same.bin", &[("c2@ex", 1, 800)]),
            // Synthetic empty-segment fixtures must NOT be dropped as duplicates of each other.
            make_file_segs("empty_a.bin", &[]),
            make_file_segs("empty_b.bin", &[]),
        ],
        content_hash: "h_exact".into(),
    };
    assert_eq!(nzb.total_declared_bytes(), 12_200);

    let mut job = make_job(
        "nzo_exact_1",
        dir.path().join("w_exact_1"),
        JobStatus::Queued,
        nzb.total_declared_bytes(),
    );
    job.bytes_downloaded = 9_999; // ensure clamping to adjusted `bytes_total`
    store.insert_job(&job, &nzb).unwrap();

    let stored_job = store.get_job("nzo_exact_1").unwrap().unwrap();
    // Kept bytes = 1500 (x.bin) + 2000 (nr.part1.rar) + 700 (same.bin) + 800 (same.1.bin) = 5000
    assert_eq!(stored_job.bytes_total, 5_000);
    assert_eq!(stored_job.bytes_downloaded, 5_000);
    assert_eq!(
        stored_job
            .bytes_total
            .saturating_sub(stored_job.bytes_downloaded),
        0
    );

    let files = store.get_job_files("nzo_exact_1").unwrap();
    let names_and_indices: Vec<(usize, &str)> = files
        .iter()
        .map(|f| (f.file_index, f.filename.as_str()))
        .collect();
    assert_eq!(
        names_and_indices,
        vec![
            (0, "x.bin"),
            (1, "nr.part1.rar"),
            (2, "same.bin"),
            (3, "same.1.bin"),
            (4, "empty_a.bin"),
            (5, "empty_b.bin"),
        ]
    );
    assert_eq!(store.get_file_segments("nzo_exact_1", 0).unwrap().len(), 2);
    assert_eq!(store.get_file_segments("nzo_exact_1", 1).unwrap().len(), 1);
    assert_eq!(store.get_file_segments("nzo_exact_1", 2).unwrap().len(), 1);
    assert_eq!(store.get_file_segments("nzo_exact_1", 3).unwrap().len(), 1);

    // 2. `replace_placeholder_job_with_nzb`: drops exact duplicates and updates `bytes_total`.
    let mut ph = make_job(
        "nzo_exact_ph",
        dir.path().join("w_exact_ph"),
        JobStatus::Fetching,
        0,
    );
    store.insert_placeholder_job(&ph).unwrap();
    let ph_nzb = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![
            make_file_segs("x.bin", &[("px-1@ex", 1, 600), ("px-2@ex", 2, 400)]),
            make_file_segs("x.bin", &[("px-2@ex", 1, 400), ("px-1@ex", 2, 600)]),
            make_file_segs("same.bin", &[("ps-1@ex", 1, 300)]),
            make_file_segs("same.bin", &[("ps-2@ex", 1, 500)]),
        ],
        content_hash: "h_exact_ph".into(),
    };
    ph.status = JobStatus::Failed;
    ph.bytes_total = ph_nzb.total_declared_bytes(); // 2800 before dedup
    assert!(store
        .replace_placeholder_job_with_nzb(&ph, &ph_nzb)
        .unwrap());

    let stored_ph = store.get_job("nzo_exact_ph").unwrap().unwrap();
    assert_eq!(stored_ph.bytes_total, 1_800); // 1000 + 300 + 500
    assert_eq!(stored_ph.bytes_downloaded, 0);
    let ph_files: Vec<(usize, String)> = store
        .get_job_files("nzo_exact_ph")
        .unwrap()
        .into_iter()
        .map(|f| (f.file_index, f.filename))
        .collect();
    assert_eq!(
        ph_files,
        vec![
            (0, "x.bin".into()),
            (1, "same.bin".into()),
            (2, "same.1.bin".into()),
        ]
    );

    // Mark `x.bin`'s segment 2 missing so we can verify retry resets it to pending
    // even when the retried NZB is skipped as an exact duplicate of existing `x.bin`.
    store
        .mark_segments_state_batch("nzo_exact_ph", 0, &[(2, SegmentState::Missing, 3)])
        .unwrap();

    // 3a. `merge_retry_nzb` re-uploading the exact same NZB (including permuted exact dup)
    //     must insert ZERO duplicate rows, keep `bytes_total` unchanged, and reset missing
    //     segments back to pending.
    let added = store.merge_retry_nzb("nzo_exact_ph", &ph_nzb).unwrap();
    assert_eq!(added, 0);
    let after_exact_retry: Vec<(usize, String)> = store
        .get_job_files("nzo_exact_ph")
        .unwrap()
        .into_iter()
        .map(|f| (f.file_index, f.filename))
        .collect();
    assert_eq!(after_exact_retry, ph_files);
    assert_eq!(
        store.get_job("nzo_exact_ph").unwrap().unwrap().bytes_total,
        1_800
    );
    let x_segs = store.get_file_segments("nzo_exact_ph", 0).unwrap();
    assert!(x_segs
        .iter()
        .all(|s| s.state == SegmentState::Pending && s.attempts == 0));

    // 3a-ii. `merge_retry_nzb_in_place_tx` (on the now-Queued job) also drops exact duplicates.
    let in_place_added = store
        .merge_retry_nzb_in_place_tx("nzo_exact_ph", &ph_nzb, None)
        .unwrap()
        .unwrap();
    assert_eq!(in_place_added, 0);
    assert_eq!(store.get_job_files("nzo_exact_ph").unwrap().len(), 3);

    // 3b. `merge_retry_nzb` with a mixed retry NZB containing:
    //     - exact dup of existing `same.bin` (`ps-1@ex`) twice (must NOT clobber or duplicate)
    //     - replacement for existing `same.1.bin` (`ps-2-new@ex`) (must map to `same.1.bin`)
    //     - brand new file `z.bin` + intra-NZB exact dup of `z.bin` + distinct `z.bin`
    //       (must become `z.bin` and `z.1.bin` with no skipped suffix slot!)
    let mixed_retry_nzb = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![
            make_file_segs("same.bin", &[("ps-1@ex", 1, 300)]),
            make_file_segs("same.bin", &[("ps-1@ex", 1, 300)]),
            make_file_segs("same.bin", &[("ps-2-new@ex", 1, 550)]),
            make_file_segs("z.bin", &[("z1@ex", 1, 200)]),
            make_file_segs("z.bin", &[("z1@ex", 1, 200)]),
            make_file_segs("z.bin", &[("z2@ex", 1, 250)]),
        ],
        content_hash: "h_mixed_retry".into(),
    };
    store
        .merge_retry_nzb("nzo_exact_ph", &mixed_retry_nzb)
        .unwrap();
    let after_mixed: Vec<(usize, String)> = store
        .get_job_files("nzo_exact_ph")
        .unwrap()
        .into_iter()
        .map(|f| (f.file_index, f.filename))
        .collect();
    assert_eq!(
        after_mixed,
        vec![
            (0, "x.bin".into()),
            (1, "same.bin".into()),
            (2, "same.1.bin".into()),
            (3, "z.bin".into()),
            (4, "z.1.bin".into()),
        ]
    );
    // `same.bin` kept `ps-1@ex`, while `same.1.bin` got updated to `ps-2-new@ex`.
    assert_eq!(
        store.get_file_segments("nzo_exact_ph", 1).unwrap()[0].message_id,
        "ps-1@ex"
    );
    assert_eq!(
        store.get_file_segments("nzo_exact_ph", 2).unwrap()[0].message_id,
        "ps-2-new@ex"
    );
    // Total = 1000 (x.bin) + 300 (same.bin) + 550 (same.1.bin) + 200 (z.bin) + 250 (z.1.bin)
    assert_eq!(
        store.get_job("nzo_exact_ph").unwrap().unwrap().bytes_total,
        2_300
    );

    // 3c. Existing file marked `deleted = 1` does NOT block retrying those message-ids
    //     under a fresh filename in `merge_retry_nzb`.
    store.mark_job_file_deleted("nzo_exact_ph", 3).unwrap(); // delete `z.bin` (`z1@ex`)
    let restore_nzb = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![make_file_segs("z_restored.bin", &[("z1@ex", 1, 200)])],
        content_hash: "h_restore".into(),
    };
    let restored = store.merge_retry_nzb("nzo_exact_ph", &restore_nzb).unwrap();
    assert_eq!(restored, 1);
    let final_names: Vec<String> = store
        .get_job_files("nzo_exact_ph")
        .unwrap()
        .into_iter()
        .map(|f| f.filename)
        .collect();
    assert!(final_names.contains(&"z_restored.bin".to_string()));
}

#[test]
fn strip_dedup_filename_suffix_inverts_dedup_and_rejects_legitimate_numbers() {
    use std::collections::HashSet;

    // Positive cases
    let positive_cases = [
        ("x.1.bin", "x.bin"),
        ("x.2.bin", "x.bin"),
        ("x.12.bin", "x.bin"),
        ("nr.part1.1.rar", "nr.part1.rar"),
        ("nr.part01.1.rar", "nr.part01.rar"),
        ("set.1.par2", "set.par2"),
        ("set.1.vol0+8.par2", "set.vol0+8.par2"),
        ("SET.2.VOL0+8.PAR2", "SET.VOL0+8.PAR2"),
        ("set.1.vol00-08.par2", "set.vol00-08.par2"),
        ("payload.1", "payload"),
        ("PAYLOAD.2", "PAYLOAD"),
        (".hidden.1", ".hidden"),
        (".hidden.1.txt", ".hidden.txt"),
        ("sub/x.2.bin", "sub/x.bin"),
        ("sub\\X.3.BIN", "sub\\X.BIN"),
        ("sub/payload.1", "sub/payload"),
        ("sub/set.1.vol0+8.par2", "sub/set.vol0+8.par2"),
        ("same.1.1.bin", "same.1.bin"),
        ("archive.7z.1.001", "archive.7z.001"),
        ("archive.1.r01", "archive.r01"),
        ("foo.1.1", "foo.1"),
        ("foo..1", "foo."),
    ];
    for (input, expected) in positive_cases {
        assert_eq!(
            strip_dedup_filename_suffix(input).as_deref(),
            Some(expected),
            "expected strip_dedup_filename_suffix({input:?}) == Some({expected:?})"
        );
    }

    // Negative cases (must NEVER be stripped)
    let negative_cases = [
        "x.bin",
        "nr.part1.rar",
        "nr.part01.rar",
        "set.par2",
        "set.vol0+8.par2",
        "archive.001",
        "archive.7z.001",
        "archive.r00",
        "archive.r01",
        "file.0.bin",
        "file.01.bin",
        "file.001.bin",
        ".1",
        ".1.bin",
        ".1.vol0+8.par2",
        "sub/.1",
        "sub/",
        "",
        "payload",
        ".hidden",
        "foo.1.",
        "x.999999999999999999999999999999.bin",
    ];
    for input in negative_cases {
        assert_eq!(
            strip_dedup_filename_suffix(input),
            None,
            "expected strip_dedup_filename_suffix({input:?}) == None"
        );
    }

    // Exact inverse property over `deduplicate_job_filename` for diverse filenames.
    let originals = [
        "x.bin",
        "nr.part1.rar",
        "same.1.bin",
        "payload",
        ".hidden",
        ".hidden.txt",
        "sub/same.bin",
        "sub\\SAME.BIN",
        "set.par2",
        "set.vol0+8.par2",
        "SET.VOL0+8.PAR2",
        "set.vol00-08.par2",
        "archive.7z.001",
        "archive.r01",
        "foo.1",
        "foo.",
    ];
    for orig in originals {
        let mut used = HashSet::new();
        let first = deduplicate_job_filename(orig, &mut used);
        let second = deduplicate_job_filename(orig, &mut used);
        let third = deduplicate_job_filename(orig, &mut used);
        assert_eq!(first, orig);
        assert_eq!(
            strip_dedup_filename_suffix(&second).as_deref(),
            Some(orig),
            "second dedup {second:?} did not invert to {orig:?}"
        );
        assert_eq!(
            strip_dedup_filename_suffix(&third).as_deref(),
            Some(orig),
            "third dedup {third:?} did not invert to {orig:?}"
        );
    }
}

#[test]
fn subset_duplicate_nzb_files_are_dropped_in_both_orders_chains_and_merge_retry() {
    let make_file_segs = |filename: &str, segs: &[(&str, u32, u64)]| crate::nzb::NzbFile {
        poster: "tester@example.com".into(),
        date: 1_700_000_000,
        subject: format!("\"{filename}\" yEnc (1/{})", segs.len().max(1)),
        filename: filename.into(),
        groups: vec!["alt.binaries.test".into()],
        segments: segs
            .iter()
            .map(|&(mid, number, bytes)| crate::nzb::NzbSegment {
                number,
                bytes,
                message_id: mid.into(),
            })
            .collect(),
    };

    let make_job =
        |nzo_id: &str, work_dir: PathBuf, status: JobStatus, bytes_total: u64| JobRecord {
            nzo_id: nzo_id.into(),
            name: format!("Job-{nzo_id}"),
            source: JobSource {
                kind: "file".into(),
                origin: "subset_dup.nzb".into(),
                original_filename: Some("subset_dup.nzb".into()),
            },
            category: "Default".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Delete,
            script: "None".into(),
            password: None,
            status,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: String::new(),
            failure_url: None,
            work_dir,
            final_dir: None,
            queue_order: 1,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };

    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    // 1. `insert_job`:
    //    - full-before-subset (`sub1`–`sub6`): 9-seg `nr.part2.rar` followed by 8-seg subset
    //      and 3-seg alias subset -> keeps ONLY 9-seg `nr.part2.rar` (no `.1` suffix).
    //    - subset-before-full (`sub7`): 3-seg `nr.part3.rar` BEFORE 5-seg `nr.part3.rar` ->
    //      drops the earlier subset, keeps ONLY 5-seg `nr.part3.rar` (no `.1` suffix).
    //    - 3-way chain (`subset_small ⊂ subset_med ⊂ full` + exact dup of `full`) -> keeps
    //      ONLY the earliest `full` (`chain.bin`, 6 segs, no `.1` suffix).
    //    - sparse 1-seg subset of a 20-seg file (exercises binary-search subset path).
    //    - empty-segment synthetic fixtures -> preserved.
    let sparse_full_mids: Vec<String> = (1..=20).map(|i| format!("sp-{i:02}@ex")).collect();
    let sparse_full_segs: Vec<(&str, u32, u64)> = sparse_full_mids
        .iter()
        .enumerate()
        .map(|(idx, mid)| (mid.as_str(), (idx + 1) as u32, 100))
        .collect();

    let nzb = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![
            // Full-before-subset (`nr.part2.rar`: 9 segs = 9000 B kept)
            make_file_segs(
                "nr.part2.rar",
                &[
                    ("r2-1@ex", 1, 1000),
                    ("r2-2@ex", 2, 1000),
                    ("r2-3@ex", 3, 1000),
                    ("r2-4@ex", 4, 1000),
                    ("r2-5@ex", 5, 1000),
                    ("r2-6@ex", 6, 1000),
                    ("r2-7@ex", 7, 1000),
                    ("r2-8@ex", 8, 1000),
                    ("r2-9@ex", 9, 1000),
                ],
            ),
            // Strict 8-seg subset of `nr.part2.rar` (dropped)
            make_file_segs(
                "nr.part2.rar",
                &[
                    ("r2-1@ex", 1, 1000),
                    ("r2-2@ex", 2, 1000),
                    ("r2-3@ex", 3, 1000),
                    ("r2-4@ex", 4, 1000),
                    ("r2-5@ex", 5, 1000),
                    ("r2-6@ex", 6, 1000),
                    ("r2-7@ex", 7, 1000),
                    (" <r2-8@ex> ", 8, 1000),
                ],
            ),
            // Strict 3-seg subset under an alias filename (dropped)
            make_file_segs(
                "nr.part2.partial.rar",
                &[
                    ("r2-9@ex", 1, 1000),
                    ("r2-1@ex", 2, 1000),
                    ("r2-5@ex", 3, 1000),
                ],
            ),
            // Subset-before-full (`sub7`): 3-seg `nr.part3.rar` BEFORE 5-seg `nr.part3.rar`
            make_file_segs(
                "nr.part3.rar",
                &[
                    ("r3-4@ex", 1, 500),
                    ("r3-2@ex", 2, 500),
                    ("r3-1@ex", 3, 500),
                ],
            ),
            // Full 5-seg `nr.part3.rar` (kept, 2500 B, NO `.1` suffix!)
            make_file_segs(
                "nr.part3.rar",
                &[
                    ("r3-1@ex", 1, 500),
                    ("r3-2@ex", 2, 500),
                    ("r3-3@ex", 3, 500),
                    ("r3-4@ex", 4, 500),
                    ("r3-5@ex", 5, 500),
                ],
            ),
            // 3-way chain: small (2) ⊂ med (4) ⊂ full (6) + trailing exact dup of full
            make_file_segs("chain.bin", &[("ch-2@ex", 1, 200), ("ch-4@ex", 2, 200)]),
            make_file_segs(
                "chain.bin",
                &[
                    ("ch-1@ex", 1, 200),
                    ("ch-2@ex", 2, 200),
                    ("ch-3@ex", 3, 200),
                    ("ch-4@ex", 4, 200),
                ],
            ),
            make_file_segs(
                "chain.bin",
                &[
                    ("ch-1@ex", 1, 200),
                    ("ch-2@ex", 2, 200),
                    ("ch-3@ex", 3, 200),
                    ("ch-4@ex", 4, 200),
                    ("ch-5@ex", 5, 200),
                    ("ch-6@ex", 6, 200),
                ],
            ),
            make_file_segs(
                "chain_alias_full.bin",
                &[
                    ("ch-6@ex", 1, 200),
                    ("ch-5@ex", 2, 200),
                    ("ch-4@ex", 3, 200),
                    ("ch-3@ex", 4, 200),
                    ("ch-2@ex", 5, 200),
                    ("ch-1@ex", 6, 200),
                ],
            ),
            // Sparse 1-seg subset BEFORE 20-seg full file (2000 B kept)
            make_file_segs("sparse.bin", &[("sp-17@ex", 1, 100)]),
            make_file_segs("sparse.bin", &sparse_full_segs),
            // Synthetic empty-segment fixtures must never be dropped
            make_file_segs("empty_1.bin", &[]),
            make_file_segs("empty_2.bin", &[]),
        ],
        content_hash: "h_subset".into(),
    };

    // Expected kept bytes = 9000 (nr.part2.rar) + 2500 (nr.part3.rar) + 1200 (chain.bin) + 2000 (sparse.bin)
    let expected_dedup_bytes = 14_700u64;
    assert_eq!(nzb_deduplicated_declared_bytes(&nzb), expected_dedup_bytes);
    assert!(nzb.total_declared_bytes() > expected_dedup_bytes);

    let mut job = make_job(
        "nzo_sub_1",
        dir.path().join("w_sub_1"),
        JobStatus::Queued,
        nzb.total_declared_bytes(),
    );
    job.bytes_downloaded = 99_999; // must clamp to deduplicated bytes_total
    store.insert_job(&job, &nzb).unwrap();

    let stored_job = store.get_job("nzo_sub_1").unwrap().unwrap();
    assert_eq!(stored_job.bytes_total, expected_dedup_bytes);
    assert_eq!(
        stored_job.bytes_total,
        nzb_deduplicated_declared_bytes(&nzb)
    );
    assert_eq!(stored_job.bytes_downloaded, expected_dedup_bytes);

    let files = store.get_job_files("nzo_sub_1").unwrap();
    let names_and_indices: Vec<(usize, &str)> = files
        .iter()
        .map(|f| (f.file_index, f.filename.as_str()))
        .collect();
    assert_eq!(
        names_and_indices,
        vec![
            (0, "nr.part2.rar"),
            (1, "nr.part3.rar"),
            (2, "chain.bin"),
            (3, "sparse.bin"),
            (4, "empty_1.bin"),
            (5, "empty_2.bin"),
        ]
    );
    assert_eq!(store.get_file_segments("nzo_sub_1", 0).unwrap().len(), 9);
    assert_eq!(store.get_file_segments("nzo_sub_1", 1).unwrap().len(), 5);
    assert_eq!(store.get_file_segments("nzo_sub_1", 2).unwrap().len(), 6);
    assert_eq!(store.get_file_segments("nzo_sub_1", 3).unwrap().len(), 20);

    // 2. Partial overlap that is NOT a subset (`{a, b}` vs `{b, c}`, plus `{p, q}` vs `{p, r}`
    //    and `{p, q}` vs `{p, r, s}` sharing the minimum message_id) -> ALL kept!
    let overlap_nzb = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![
            make_file_segs("ov_ab.bin", &[("a@ex", 1, 300), ("b@ex", 2, 300)]),
            make_file_segs("ov_bc.bin", &[("b@ex", 1, 300), ("c@ex", 2, 300)]),
            make_file_segs("ov_pq.bin", &[("p@ex", 1, 400), ("q@ex", 2, 400)]),
            make_file_segs("ov_pr.bin", &[("p@ex", 1, 400), ("r@ex", 2, 400)]),
            make_file_segs(
                "ov_prs.bin",
                &[("p@ex", 1, 400), ("r@ex", 2, 400), ("s@ex", 3, 400)],
            ),
        ],
        content_hash: "h_overlap".into(),
    };
    // Note: `ov_pr` ({p, r}) IS a strict subset of `ov_prs` ({p, r, s}), so `ov_pr` is dropped
    // while `ov_ab`, `ov_bc`, `ov_pq`, and `ov_prs` are ALL kept (none is a subset of another).
    let overlap_expected_bytes = 600 + 600 + 800 + 1200;
    assert_eq!(
        nzb_deduplicated_declared_bytes(&overlap_nzb),
        overlap_expected_bytes
    );

    let ov_job = make_job(
        "nzo_overlap",
        dir.path().join("w_overlap"),
        JobStatus::Queued,
        nzb_deduplicated_declared_bytes(&overlap_nzb),
    );
    store.insert_job(&ov_job, &overlap_nzb).unwrap();
    let ov_files: Vec<(usize, String)> = store
        .get_job_files("nzo_overlap")
        .unwrap()
        .into_iter()
        .map(|f| (f.file_index, f.filename))
        .collect();
    assert_eq!(
        ov_files,
        vec![
            (0, "ov_ab.bin".into()),
            (1, "ov_bc.bin".into()),
            (2, "ov_pq.bin".into()),
            (3, "ov_prs.bin".into()),
        ]
    );
    assert_eq!(
        store.get_job("nzo_overlap").unwrap().unwrap().bytes_total,
        overlap_expected_bytes
    );

    // 3. `replace_placeholder_job_with_nzb` with subset-before-full (`sub7`)
    let mut ph = make_job(
        "nzo_sub_ph",
        dir.path().join("w_sub_ph"),
        JobStatus::Fetching,
        0,
    );
    store.insert_placeholder_job(&ph).unwrap();
    let ph_nzb = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![
            // Subset before full for `nr.part2.rar`
            make_file_segs("nr.part2.rar", &[("m1@ex", 1, 500), ("m2@ex", 2, 500)]),
            make_file_segs(
                "nr.part2.rar",
                &[("m1@ex", 1, 500), ("m2@ex", 2, 500), ("m3@ex", 3, 500)],
            ),
            // Incomplete file `nr.part4.rar` (2 segs initially, to be supplemented by retry)
            make_file_segs("nr.part4.rar", &[("p4-1@ex", 1, 400), ("p4-2@ex", 2, 400)]),
        ],
        content_hash: "h_sub_ph".into(),
    };
    assert_eq!(nzb_deduplicated_declared_bytes(&ph_nzb), 2_300);
    ph.status = JobStatus::Failed;
    ph.bytes_total = ph_nzb.total_declared_bytes(); // 3300 before dedup
    assert!(store
        .replace_placeholder_job_with_nzb(&ph, &ph_nzb)
        .unwrap());
    let stored_ph = store.get_job("nzo_sub_ph").unwrap().unwrap();
    assert_eq!(stored_ph.bytes_total, 2_300);
    let ph_files: Vec<(usize, String)> = store
        .get_job_files("nzo_sub_ph")
        .unwrap()
        .into_iter()
        .map(|f| (f.file_index, f.filename))
        .collect();
    assert_eq!(
        ph_files,
        vec![(0, "nr.part2.rar".into()), (1, "nr.part4.rar".into())]
    );

    // Mark seg 3 of `nr.part2.rar` missing and seg 1 of `nr.part4.rar` verified.
    store
        .mark_segments_state_batch("nzo_sub_ph", 0, &[(3, SegmentState::Missing, 2)])
        .unwrap();
    store
        .mark_segments_state_batch("nzo_sub_ph", 1, &[(1, SegmentState::Verified, 1)])
        .unwrap();

    // 4a. `merge_retry_nzb` with strict subsets of existing `nr.part2.rar`:
    //     must insert ZERO new rows, preserve `bytes_total`, and reset missing seg 3 to pending.
    let subset_only_retry = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![
            make_file_segs("nr.part2.rar", &[("m1@ex", 1, 500), ("m2@ex", 2, 500)]),
            make_file_segs("nr.part2.alias.rar", &[(" <m3@ex> ", 1, 500)]),
        ],
        content_hash: "h_sub_retry_only".into(),
    };
    let added = store
        .merge_retry_nzb("nzo_sub_ph", &subset_only_retry)
        .unwrap();
    assert_eq!(added, 0);
    assert_eq!(
        store
            .get_job_files("nzo_sub_ph")
            .unwrap()
            .into_iter()
            .map(|f| (f.file_index, f.filename))
            .collect::<Vec<_>>(),
        ph_files
    );
    assert_eq!(
        store.get_job("nzo_sub_ph").unwrap().unwrap().bytes_total,
        2_300
    );
    assert!(store
        .get_file_segments("nzo_sub_ph", 0)
        .unwrap()
        .iter()
        .all(|s| s.state == SegmentState::Pending && s.attempts == 0));

    // 4b. `merge_retry_nzb_in_place_tx` with:
    //     - strict subset of existing `nr.part2.rar` (must skip AND reserve `nr.part2.rar`
    //       so the distinct same-named `nr.part2.rar` below gets `nr.part2.1.rar`!)
    //     - distinct same-named `nr.part2.rar` (`{m-new-1@ex}`) -> must land at `nr.part2.1.rar`
    //     - intra-NZB subset-before-full for `nr.part4.rar`: `{p4-1, p4-2}` BEFORE `{p4-1, p4-2, p4-3}`
    //       -> intra-NZB dedup drops `{p4-1, p4-2}` first, then `{p4-1, p4-2, p4-3}` merges
    //       cleanly into existing `nr.part4.rar` (preserving verified seg 1 and adding seg 3)!
    let mixed_subset_retry = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![
            make_file_segs("nr.part2.rar", &[("m1@ex", 1, 500)]),
            make_file_segs("nr.part2.rar", &[("m-new-1@ex", 1, 700)]),
            make_file_segs("nr.part4.rar", &[("p4-1@ex", 1, 400), ("p4-2@ex", 2, 400)]),
            make_file_segs(
                "nr.part4.rar",
                &[
                    ("p4-1@ex", 1, 400),
                    ("p4-2@ex", 2, 400),
                    ("p4-3@ex", 3, 400),
                ],
            ),
        ],
        content_hash: "h_sub_retry_mixed".into(),
    };
    store
        .merge_retry_nzb_in_place_tx("nzo_sub_ph", &mixed_subset_retry, None)
        .unwrap()
        .unwrap();

    let after_mixed: Vec<(usize, String)> = store
        .get_job_files("nzo_sub_ph")
        .unwrap()
        .into_iter()
        .map(|f| (f.file_index, f.filename))
        .collect();
    assert_eq!(
        after_mixed,
        vec![
            (0, "nr.part2.rar".into()),
            (1, "nr.part4.rar".into()),
            (2, "nr.part2.1.rar".into()),
        ]
    );
    // Existing `nr.part2.rar` untouched (still 3 segs), `nr.part2.1.rar` has the distinct seg.
    assert_eq!(store.get_file_segments("nzo_sub_ph", 0).unwrap().len(), 3);
    assert_eq!(
        store.get_file_segments("nzo_sub_ph", 2).unwrap()[0].message_id,
        "m-new-1@ex"
    );
    // Existing `nr.part4.rar` now has 3 segs with seg 1 still Verified and seg 3 Pending!
    let p4_segs = store.get_file_segments("nzo_sub_ph", 1).unwrap();
    assert_eq!(p4_segs.len(), 3);
    assert_eq!(p4_segs[0].state, SegmentState::Verified);
    assert_eq!(p4_segs[2].message_id, "p4-3@ex");
    assert_eq!(p4_segs[2].state, SegmentState::Pending);
    // Total = 1500 (nr.part2.rar) + 1200 (nr.part4.rar) + 700 (nr.part2.1.rar) = 3400
    assert_eq!(
        store.get_job("nzo_sub_ph").unwrap().unwrap().bytes_total,
        3_400
    );

    // 4c. Deleted existing file does NOT suppress a retry file whose segments are a subset of it.
    store.mark_job_file_deleted("nzo_sub_ph", 0).unwrap(); // delete `nr.part2.rar` ({m1, m2, m3})
    let deleted_subset_retry = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![make_file_segs(
            "nr.part2.restored.rar",
            &[("m1@ex", 1, 500), ("m2@ex", 2, 500)],
        )],
        content_hash: "h_sub_retry_deleted".into(),
    };
    let restored = store
        .merge_retry_nzb_in_place_tx("nzo_sub_ph", &deleted_subset_retry, None)
        .unwrap()
        .unwrap();
    assert_eq!(restored, 2);
    let final_names: Vec<String> = store
        .get_job_files("nzo_sub_ph")
        .unwrap()
        .into_iter()
        .map(|f| f.filename)
        .collect();
    assert!(final_names.contains(&"nr.part2.restored.rar".to_string()));

    // 5. Empty NZB returns 0 from `nzb_deduplicated_declared_bytes`.
    let empty_nzb = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: Vec::new(),
        content_hash: String::new(),
    };
    assert_eq!(nzb_deduplicated_declared_bytes(&empty_nzb), 0);
}

#[test]
fn is_archive_or_split_member_filename_classifies_archives_and_standalone_media() {
    use super::sql::is_archive_or_split_member_filename;

    for archive in [
        "rel.part01.rar",
        "REL.PART02.RAR",
        "dir/sub\\pack.rev",
        "pack.r00",
        "pack.R99",
        "pack.r100",
        "pack.s00",
        "pack.t42",
        "pack.z01",
        "pack.z99",
        "pack.7z",
        "pack.zip",
        "pack.tar",
        "pack.tgz",
        "pack.tbz2",
        "pack.txz",
        "pack.gz",
        "pack.bz2",
        "pack.xz",
        "pack.lz4",
        "pack.zst",
        "pack.7z.001",
        "pack.zip.001",
        "pack.rar.001",
        "movie.mkv.001",
        "split.0001",
        "rel.par2",
        "rel.vol00+02.PAR2",
        "rel.par",
        "rel.sfv",
        "rel.md5",
        "rel.sha1",
        "rel.sha256",
    ] {
        assert!(
            is_archive_or_split_member_filename(archive),
            "expected archive/split classification for {archive}"
        );
    }

    for standalone in [
        "ep1.mkv",
        "movie.mp4",
        "subs.srt",
        "release.nfo",
        "sample.01",
        "file.r1",
        "noext",
        ".rar",
    ] {
        assert!(
            !is_archive_or_split_member_filename(standalone),
            "expected standalone classification for {standalone}"
        );
    }
}

#[test]
fn merge_retry_nzb_replaces_completed_rar_volume_on_incompatible_supplemental_source() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    let make_file = |filename: &str, prefix: &str, seg_bytes: u64, date: i64| crate::nzb::NzbFile {
        poster: "p@ex".into(),
        date,
        subject: format!("\"{filename}\" yEnc (1/3)"),
        filename: filename.into(),
        groups: vec!["alt.binaries.test".into()],
        segments: (1..=3u32)
            .map(|n| crate::nzb::NzbSegment {
                number: n,
                bytes: seg_bytes,
                message_id: format!("{prefix}-{n}@ex"),
            })
            .collect(),
    };

    let orig = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![
            make_file("rel.part01.rar", "orig-p1", 128, 1_650_000_000),
            make_file("rel.part02.rar", "orig-p2", 128, 1_650_000_000),
        ],
        content_hash: "h_p102_orig".into(),
    };
    let job = JobRecord {
        nzo_id: "nzo_p102_rar_incompat".into(),
        name: "RarIncompatRetry".into(),
        source: JobSource {
            kind: "upload".into(),
            origin: "orig.nzb".into(),
            original_filename: Some("orig.nzb".into()),
        },
        category: "*".into(),
        priority: Priority::Normal,
        pp_level: PostProcessLevel::Unpack,
        script: String::new(),
        password: None,
        status: JobStatus::Failed,
        paused: false,
        fail_message: "Missing segment 2 in rel.part02.rar".into(),
        recovered_incomplete: false,
        recovered_files: 0,
        recovered_segments: 0,
        warnings: Vec::new(),
        content_hash: "h_p102_orig".into(),
        failure_url: None,
        work_dir: dir.path().join("work_p102_incompat"),
        final_dir: None,
        queue_order: 1,
        created_at: 1_650_000_100,
        completed_at: Some(1_650_000_200),
        bytes_total: 768,
        bytes_downloaded: 600,
        post_date: Some(1_650_000_000),
        retry_count: 0,
        pre_check_done: false,
        duplicate_of: None,
        published: false,
        stage_log: Vec::new(),
    };
    store.insert_job(&job, &orig).unwrap();

    // `rel.part01.rar`: completed & all 3 segments verified.
    for n in 1..=3u32 {
        store
            .mark_segment_verified(&job.nzo_id, 0, n, u64::from(n - 1) * 120, 120, n)
            .unwrap();
    }
    store
        .update_job_file_meta(&job.nzo_id, 0, Some(360), Some(0x1111_2222), true)
        .unwrap();

    // `rel.part02.rar`: seg 1 & 3 verified, seg 2 missing, file incomplete.
    store
        .mark_segment_verified(&job.nzo_id, 1, 1, 0, 120, 11)
        .unwrap();
    store
        .mark_segment_verified(&job.nzo_id, 1, 3, 240, 120, 13)
        .unwrap();
    store
        .mark_segments_state_batch(&job.nzo_id, 1, &[(2, SegmentState::Missing, 2)])
        .unwrap();

    // Supplemental NZB from a DIFFERENT release (different Message-IDs, identical byte sizes).
    let sup = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![
            make_file("rel.part01.rar", "sup-p1", 128, 1_750_000_000),
            make_file("rel.part02.rar", "sup-p2", 128, 1_750_000_000),
        ],
        content_hash: "h_p102_sup".into(),
    };

    let (added, replaced) = store.merge_retry_nzb_detailed(&job.nzo_id, &sup).unwrap();
    assert_eq!(
        added, 6,
        "both RAR volumes must be queued for fresh download"
    );
    assert_eq!(
        replaced,
        vec!["rel.part01.rar".to_string(), "rel.part02.rar".to_string()]
    );

    let files = store.get_job_files(&job.nzo_id).unwrap();
    assert_eq!(
        files.len(),
        2,
        "must replace in place without duplicating volumes"
    );
    let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
    assert_eq!(names, vec!["rel.part01.rar", "rel.part02.rar"]);
    assert!(
        !files[0].completed,
        "rel.part01.rar must be reset to incomplete"
    );
    assert!(
        !files[1].completed,
        "rel.part02.rar must be reset to incomplete"
    );

    for (fidx, prefix) in [(0usize, "sup-p1"), (1usize, "sup-p2")] {
        let segs = store.get_file_segments(&job.nzo_id, fidx).unwrap();
        assert_eq!(segs.len(), 3);
        assert!(
            segs.iter().all(|s| s.state == SegmentState::Pending),
            "all segments of file {fidx} must be pending"
        );
        for (i, seg) in segs.iter().enumerate() {
            assert_eq!(seg.message_id, format!("{prefix}-{}@ex", i + 1));
        }
    }

    let updated = store.get_job(&job.nzo_id).unwrap().unwrap();
    assert_eq!(updated.bytes_downloaded, 0);
}

#[test]
fn merge_retry_nzb_reuses_completed_rar_volume_on_same_source_supplemental() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    let make_file = |filename: &str, segs: &[(u32, &str)], date: i64| crate::nzb::NzbFile {
        poster: "p@ex".into(),
        date,
        subject: format!("\"{filename}\" yEnc (1/{})", segs.len()),
        filename: filename.into(),
        groups: vec!["alt.binaries.test".into()],
        segments: segs
            .iter()
            .map(|(n, mid)| crate::nzb::NzbSegment {
                number: *n,
                bytes: 128,
                message_id: (*mid).into(),
            })
            .collect(),
    };

    let orig = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![
            make_file(
                "rel.part01.rar",
                &[(1, "same-p1-1@ex"), (2, "same-p1-2@ex")],
                1_650_000_000,
            ),
            // Original NZB is missing seg 2 of rel.part02.rar
            make_file("rel.part02.rar", &[(1, "same-p2-1@ex")], 1_650_000_000),
        ],
        content_hash: "h_p102_same_orig".into(),
    };
    let job = JobRecord {
        nzo_id: "nzo_p102_rar_same".into(),
        name: "RarSameSourceRetry".into(),
        source: JobSource {
            kind: "upload".into(),
            origin: "orig.nzb".into(),
            original_filename: Some("orig.nzb".into()),
        },
        category: "*".into(),
        priority: Priority::Normal,
        pp_level: PostProcessLevel::Unpack,
        script: String::new(),
        password: None,
        status: JobStatus::Failed,
        paused: false,
        fail_message: "Missing segment 2 in rel.part02.rar".into(),
        recovered_incomplete: false,
        recovered_files: 0,
        recovered_segments: 0,
        warnings: Vec::new(),
        content_hash: "h_p102_same_orig".into(),
        failure_url: None,
        work_dir: dir.path().join("work_p102_same"),
        final_dir: None,
        queue_order: 1,
        created_at: 1_650_000_100,
        completed_at: Some(1_650_000_200),
        bytes_total: 384,
        bytes_downloaded: 360,
        post_date: Some(1_650_000_000),
        retry_count: 0,
        pre_check_done: false,
        duplicate_of: None,
        published: false,
        stage_log: Vec::new(),
    };
    store.insert_job(&job, &orig).unwrap();

    // `rel.part01.rar`: completed & all segments verified.
    store
        .mark_segment_verified(&job.nzo_id, 0, 1, 0, 120, 1)
        .unwrap();
    store
        .mark_segment_verified(&job.nzo_id, 0, 2, 120, 120, 2)
        .unwrap();
    store
        .update_job_file_meta(&job.nzo_id, 0, Some(240), Some(0x3333_4444), true)
        .unwrap();

    // `rel.part02.rar`: seg 1 verified, file incomplete.
    store
        .mark_segment_verified(&job.nzo_id, 1, 1, 0, 120, 3)
        .unwrap();

    // Same-source supplemental NZB: `rel.part01.rar` shares exact Message-IDs, `rel.part02.rar` adds seg 2.
    let sup = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![
            make_file(
                "rel.part01.rar",
                &[(1, "same-p1-1@ex"), (2, "same-p1-2@ex")],
                1_650_000_000,
            ),
            make_file(
                "rel.part02.rar",
                &[(1, "same-p2-1@ex"), (2, "same-p2-2@ex")],
                1_650_000_000,
            ),
        ],
        content_hash: "h_p102_same_sup".into(),
    };

    let (added, replaced) = store.merge_retry_nzb_detailed(&job.nzo_id, &sup).unwrap();
    assert_eq!(
        added, 1,
        "only missing seg 2 of rel.part02.rar should be queued"
    );
    assert!(
        replaced.is_empty(),
        "same-source RAR retry must not mark any volume for replacement: {replaced:?}"
    );

    let files = store.get_job_files(&job.nzo_id).unwrap();
    assert_eq!(files.len(), 2);
    assert!(
        files[0].completed,
        "same-source rel.part01.rar must stay completed"
    );

    let p1_segs = store.get_file_segments(&job.nzo_id, 0).unwrap();
    assert_eq!(p1_segs.len(), 2);
    assert!(p1_segs.iter().all(|s| s.state == SegmentState::Verified));

    let p2_segs = store.get_file_segments(&job.nzo_id, 1).unwrap();
    assert_eq!(p2_segs.len(), 2);
    assert_eq!(p2_segs[0].state, SegmentState::Verified);
    assert_eq!(p2_segs[1].state, SegmentState::Pending);
    assert_eq!(p2_segs[1].message_id, "same-p2-2@ex");
}

#[test]
fn file_has_archive_or_par2_magic_detects_rar_7z_zip_par2_and_rejects_other() {
    let dir = tempdir().unwrap();
    let cases: &[(&str, &[u8], bool)] = &[
        ("rar4_obf", b"Rar!\x1a\x07\x00rest", true),
        ("rar5_obf", b"Rar!\x1a\x07\x01\x00rest", true),
        ("sevenz_obf", &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0, 4], true),
        ("zip_local", b"PK\x03\x04rest", true),
        ("zip_eocd", b"PK\x05\x06rest", true),
        ("zip_span", b"PK\x07\x08rest", true),
        ("par2_obf", b"PAR2\x00PKTrest", true),
        ("mkv_ebml", &[0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x86, 0x81], false),
        ("too_short", b"PK\x03", false),
        ("empty", b"", false),
    ];
    for (name, bytes, expected) in cases {
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        assert_eq!(
            super::retry_merge::file_has_archive_or_par2_magic(&path),
            *expected,
            "magic check mismatch for {name}"
        );
    }
    assert!(!super::retry_merge::file_has_archive_or_par2_magic(
        &dir.path().join("does_not_exist")
    ));
}

#[test]
fn merge_retry_nzb_mode_b_full_archive_replacement_and_mode_a_guards() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    let make_file = |filename: &str, prefix: &str, seg_count: u32, date: i64| crate::nzb::NzbFile {
        poster: "p@ex".into(),
        date,
        subject: format!("\"{filename}\" yEnc (1/{seg_count})"),
        filename: filename.into(),
        groups: vec!["alt.binaries.test".into()],
        segments: (1..=seg_count)
            .map(|n| crate::nzb::NzbSegment {
                number: n,
                bytes: 128,
                message_id: format!("{prefix}-{n}@ex"),
            })
            .collect(),
    };
    let make_job = |nzo_id: &str, work_dir: PathBuf, content_hash: &str| JobRecord {
        nzo_id: nzo_id.into(),
        name: nzo_id.into(),
        source: JobSource {
            kind: "upload".into(),
            origin: "orig.nzb".into(),
            original_filename: Some("orig.nzb".into()),
        },
        category: "*".into(),
        priority: Priority::Normal,
        pp_level: PostProcessLevel::Unpack,
        script: String::new(),
        password: None,
        status: JobStatus::Failed,
        paused: false,
        fail_message: "Download failed".into(),
        recovered_incomplete: false,
        recovered_files: 0,
        recovered_segments: 0,
        warnings: Vec::new(),
        content_hash: content_hash.into(),
        failure_url: None,
        work_dir,
        final_dir: None,
        queue_order: 1,
        created_at: 1_650_000_100,
        completed_at: Some(1_650_000_200),
        bytes_total: 512,
        bytes_downloaded: 256,
        post_date: Some(1_650_000_000),
        retry_count: 0,
        pre_check_done: false,
        duplicate_of: None,
        published: false,
        stage_log: Vec::new(),
    };

    // 1. Old RAR + old PAR2 replaced cleanly with new RAR + new PAR2 (no stale .par2 or .1.par2).
    {
        let nzo_id = "nzo_modeb_rar_par2";
        let orig = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("movie.part1.rar", "a-p1", 2, 1_650_000_000),
                make_file("movie.part2.rar", "a-p2", 2, 1_650_000_000),
                make_file("movie.par2", "a-par", 1, 1_650_000_000),
                make_file("movie.vol00+05.par2", "a-vol", 1, 1_650_000_000),
            ],
            content_hash: "h_orig_1".into(),
        };
        let job = make_job(nzo_id, dir.path().join("w1"), "h_orig_1");
        store.insert_job(&job, &orig).unwrap();
        for fidx in [0usize, 2, 3] {
            let segs = store.get_file_segments(nzo_id, fidx).unwrap();
            for s in segs {
                store
                    .mark_segment_verified(nzo_id, fidx, s.seg_number, 0, 120, 1)
                    .unwrap();
            }
            store
                .update_job_file_meta(nzo_id, fidx, Some(240), None, true)
                .unwrap();
        }
        store
            .mark_segments_state_batch(nzo_id, 1, &[(2, SegmentState::Missing, 2)])
            .unwrap();

        let sup = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("movie.part1.rar", "b-p1", 2, 1_750_000_000),
                make_file("movie.part2.rar", "b-p2", 2, 1_750_000_000),
                make_file("movie.par2", "b-par", 1, 1_750_000_000),
            ],
            content_hash: "h_sup_1".into(),
        };
        let (added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 5);
        replaced.sort();
        assert_eq!(
            replaced,
            vec![
                "movie.par2",
                "movie.part1.rar",
                "movie.part2.rar",
                "movie.vol00+05.par2",
            ]
        );
        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(
            names,
            vec!["movie.part1.rar", "movie.part2.rar", "movie.par2"],
            "must not keep stale vol00+05.par2 or allocate movie.1.par2"
        );
        assert_eq!(
            store.get_job(nzo_id).unwrap().unwrap().content_hash,
            "h_sup_1"
        );
    }

    // 2. 3-vol -> 2-vol drops obsolete part3.rar (total files == 2, replaced includes part3.rar).
    {
        let nzo_id = "nzo_modeb_3to2";
        let orig = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("set.part1.rar", "a3-p1", 2, 1_650_000_000),
                make_file("set.part2.rar", "a3-p2", 2, 1_650_000_000),
                make_file("set.part3.rar", "a3-p3", 2, 1_650_000_000),
            ],
            content_hash: "h_orig_2".into(),
        };
        let job = make_job(nzo_id, dir.path().join("w2"), "h_orig_2");
        store.insert_job(&job, &orig).unwrap();
        for fidx in [0usize, 1] {
            for seg in 1..=2u32 {
                store
                    .mark_segment_verified(nzo_id, fidx, seg, 0, 120, seg)
                    .unwrap();
            }
            store
                .update_job_file_meta(nzo_id, fidx, Some(240), None, true)
                .unwrap();
        }
        store
            .mark_segments_state_batch(nzo_id, 2, &[(2, SegmentState::Missing, 2)])
            .unwrap();

        let sup = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("set.part1.rar", "b2-p1", 2, 1_750_000_000),
                make_file("set.part2.rar", "b2-p2", 2, 1_750_000_000),
            ],
            content_hash: "h_sup_2".into(),
        };
        let (added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 4);
        replaced.sort();
        assert_eq!(
            replaced,
            vec!["set.part1.rar", "set.part2.rar", "set.part3.rar"]
        );
        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(names, vec!["set.part1.rar", "set.part2.rar"]);
    }

    // 3. Case-changed MOVIE.PART1.RAR replaces movie.part1.rar cleanly.
    {
        let nzo_id = "nzo_modeb_case";
        let orig = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("movie.part1.rar", "ac-p1", 2, 1_650_000_000),
                make_file("movie.part2.rar", "ac-p2", 2, 1_650_000_000),
            ],
            content_hash: "h_orig_3".into(),
        };
        let job = make_job(nzo_id, dir.path().join("w3"), "h_orig_3");
        store.insert_job(&job, &orig).unwrap();
        for seg in 1..=2u32 {
            store
                .mark_segment_verified(nzo_id, 0, seg, 0, 120, seg)
                .unwrap();
        }
        store
            .update_job_file_meta(nzo_id, 0, Some(240), None, true)
            .unwrap();

        let sup = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("MOVIE.PART1.RAR", "bc-p1", 2, 1_750_000_000),
                make_file("MOVIE.PART2.RAR", "bc-p2", 2, 1_750_000_000),
            ],
            content_hash: "h_sup_3".into(),
        };
        let (added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 4);
        replaced.sort();
        assert_eq!(replaced, vec!["movie.part1.rar", "movie.part2.rar"]);
        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(names, vec!["MOVIE.PART1.RAR", "MOVIE.PART2.RAR"]);
    }

    // 4. Obfuscated extensionless file on disk with RAR5 magic triggers Mode B replacement.
    {
        let nzo_id = "nzo_modeb_obf_magic";
        let work_dir = dir.path().join("w4");
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::write(work_dir.join("obf_vol_a"), b"Rar!\x1a\x07\x01\x00dummy").unwrap();

        let orig = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("obf_vol_a", "ao-1", 2, 1_650_000_000),
                make_file("obf_vol_b", "ao-2", 2, 1_650_000_000),
            ],
            content_hash: "h_orig_4".into(),
        };
        let job = make_job(nzo_id, work_dir, "h_orig_4");
        store.insert_job(&job, &orig).unwrap();
        for seg in 1..=2u32 {
            store
                .mark_segment_verified(nzo_id, 0, seg, 0, 120, seg)
                .unwrap();
        }
        store
            .update_job_file_meta(nzo_id, 0, Some(240), None, true)
            .unwrap();

        let sup = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("obf_vol_a", "bo-1", 2, 1_750_000_000),
                make_file("obf_vol_b", "bo-2", 2, 1_750_000_000),
            ],
            content_hash: "h_sup_4".into(),
        };
        let (added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 4);
        replaced.sort();
        assert_eq!(replaced, vec!["obf_vol_a", "obf_vol_b"]);
        let files = store.get_job_files(nzo_id).unwrap();
        assert_eq!(files.len(), 2);
        assert!(files.iter().all(|f| !f.completed));
        let obf_a = files.iter().find(|f| f.filename == "obf_vol_a").unwrap();
        assert_eq!(
            store.get_file_segments(nzo_id, obf_a.file_index).unwrap()[0].message_id,
            "bo-1-1@ex"
        );
    }

    // 5a. Single-missing-volume part2.rar repost stays in Mode A and preserves completed part1.rar.
    {
        let nzo_id = "nzo_modea_single_vol";
        let orig = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("rel.part1.rar", "as-p1", 2, 1_650_000_000),
                make_file("rel.part2.rar", "as-p2", 2, 1_650_000_000),
            ],
            content_hash: "h_orig_5a".into(),
        };
        let job = make_job(nzo_id, dir.path().join("w5a"), "h_orig_5a");
        store.insert_job(&job, &orig).unwrap();
        for seg in 1..=2u32 {
            store
                .mark_segment_verified(nzo_id, 0, seg, 0, 120, seg)
                .unwrap();
        }
        store
            .update_job_file_meta(nzo_id, 0, Some(240), None, true)
            .unwrap();
        store
            .mark_segments_state_batch(nzo_id, 1, &[(2, SegmentState::Missing, 2)])
            .unwrap();

        let sup = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![make_file("rel.part2.rar", "bs-p2", 2, 1_750_000_000)],
            content_hash: "h_sup_5a".into(),
        };
        let (added, replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 2);
        assert_eq!(replaced, vec!["rel.part2.rar".to_string()]);
        let files = store.get_job_files(nzo_id).unwrap();
        assert_eq!(files.len(), 2);
        assert!(files[0].completed, "part1.rar must stay completed in Mode A");
        assert!(!files[1].completed, "part2.rar must be replaced");
    }

    // 5b. PAR2-only supplement stays in Mode A and preserves completed part1.rar.
    {
        let nzo_id = "nzo_modea_par2_only";
        let orig = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("rel.part1.rar", "ap-p1", 2, 1_650_000_000),
                make_file("rel.part2.rar", "ap-p2", 2, 1_650_000_000),
                make_file("rel.par2", "ap-par", 1, 1_650_000_000),
            ],
            content_hash: "h_orig_5b".into(),
        };
        let job = make_job(nzo_id, dir.path().join("w5b"), "h_orig_5b");
        store.insert_job(&job, &orig).unwrap();
        for seg in 1..=2u32 {
            store
                .mark_segment_verified(nzo_id, 0, seg, 0, 120, seg)
                .unwrap();
        }
        store
            .update_job_file_meta(nzo_id, 0, Some(240), None, true)
            .unwrap();

        let sup = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![make_file("rel.vol05+10.par2", "bp-vol", 1, 1_750_000_000)],
            content_hash: "h_sup_5b".into(),
        };
        let (added, replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 1);
        assert!(replaced.is_empty());
        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "rel.part1.rar",
                "rel.part2.rar",
                "rel.par2",
                "rel.vol05+10.par2"
            ]
        );
        assert!(
            files[0].completed,
            "PAR2-only supplement must preserve part1.rar"
        );
    }

    // 5c. Single-missing-first-volume repost stays in Mode A, preserves completed part2.rar,
    //     and evicts stale rel.par2 (different Message-ID) so it cannot revert part1.rar.
    {
        let nzo_id = "nzo_modea_single_first_vol";
        let orig = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("rel.part1.rar", "af-p1", 2, 1_650_000_000),
                make_file("rel.part2.rar", "af-p2", 2, 1_650_000_000),
                make_file("rel.par2", "af-par", 1, 1_650_000_000),
            ],
            content_hash: "h_orig_5c".into(),
        };
        let job = make_job(nzo_id, dir.path().join("w5c"), "h_orig_5c");
        store.insert_job(&job, &orig).unwrap();
        store
            .mark_segments_state_batch(nzo_id, 0, &[(1, SegmentState::Missing, 2)])
            .unwrap();
        for seg in 1..=2u32 {
            store
                .mark_segment_verified(nzo_id, 1, seg, 0, 120, seg)
                .unwrap();
        }
        store
            .update_job_file_meta(nzo_id, 1, Some(240), None, true)
            .unwrap();
        store
            .mark_segment_verified(nzo_id, 2, 1, 0, 120, 1)
            .unwrap();
        store
            .update_job_file_meta(nzo_id, 2, Some(120), None, true)
            .unwrap();

        let sup = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![make_file("rel.part1.rar", "bf-p1", 2, 1_750_000_000)],
            content_hash: "h_sup_5c".into(),
        };
        let (added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 2);
        replaced.sort();
        assert_eq!(
            replaced,
            vec!["rel.par2".to_string(), "rel.part1.rar".to_string()]
        );
        let files = store.get_job_files(nzo_id).unwrap();
        assert_eq!(files.len(), 2);
        assert!(!files[0].completed, "part1.rar must be replaced");
        assert!(files[1].completed, "part2.rar must stay completed in Mode A");
        assert!(
            !files.iter().any(|f| f.filename == "rel.par2"),
            "stale rel.par2 must be evicted so it cannot revert replaced rel.part1.rar"
        );
    }
}
