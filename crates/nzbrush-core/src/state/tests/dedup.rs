use super::super::*;
use super::test_helpers::{empty_nzb, nzb_doc, nzb_file_segs};
use tempfile::tempdir;

fn job_file_names(store: &StateStore, nzo_id: &str) -> Vec<String> {
    store
        .get_job_files(nzo_id)
        .unwrap()
        .into_iter()
        .map(|f| f.filename)
        .collect()
}

fn job_files_indexed(store: &StateStore, nzo_id: &str) -> Vec<(usize, String)> {
    store
        .get_job_files(nzo_id)
        .unwrap()
        .into_iter()
        .map(|f| (f.file_index, f.filename))
        .collect()
}

#[test]
fn deduplicate_job_filename_handles_duplicates_case_and_special_paths() {
    use std::collections::HashSet;

    let run_dedup = |names: &[&str]| -> Vec<String> {
        let mut used = HashSet::new();
        names
            .iter()
            .map(|n| deduplicate_job_filename(n, &mut used))
            .collect()
    };

    for (inputs, expected) in [
        (
            &["same.bin", "same.bin", "SAME.BIN"][..],
            &["same.bin", "same.1.bin", "SAME.2.BIN"][..],
        ),
        (
            &["same.bin", "same.1.bin", "same.bin"][..],
            &["same.bin", "same.1.bin", "same.2.bin"][..],
        ),
        (
            &["same.bin", "same.bin", "same.1.bin"][..],
            &["same.bin", "same.1.bin", "same.1.1.bin"][..],
        ),
        (
            &[
                "payload",
                "payload",
                "PAYLOAD",
                ".hidden",
                ".hidden",
                ".hidden.txt",
                ".hidden.txt",
            ][..],
            &[
                "payload",
                "payload.1",
                "PAYLOAD.2",
                ".hidden",
                ".hidden.1",
                ".hidden.txt",
                ".hidden.1.txt",
            ][..],
        ),
        (
            &["sub/same.bin", "sub/same.bin", "sub\\SAME.BIN"][..],
            &["sub/same.bin", "sub/same.1.bin", "sub\\SAME.2.BIN"][..],
        ),
    ] {
        assert_eq!(run_dedup(inputs), expected);
    }

    // PAR2 index files and recovery volumes preserve PAR2 classification & slice counts.
    let got = run_dedup(&[
        "set.par2",
        "set.par2",
        "set.vol0+8.par2",
        "set.vol0+8.par2",
        "SET.VOL0+8.PAR2",
        "set.vol00-08.par2",
        "set.vol00-08.par2",
    ]);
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

    let make_file =
        |filename: &str, msg_id: &str| nzb_file_segs(filename, 1_700_000_000, &[(msg_id, 1, 1024)]);

    let make_job = |nzo_id: &str, work_dir: PathBuf, status: JobStatus| JobRecord {
        name: format!("Job-{nzo_id}"),
        source: JobSource::test_new("file", "dup.nzb", Some("dup.nzb")),
        category: "Default".into(),
        script: "None".into(),
        status,
        bytes_total: 4096,
        ..JobRecord::test_new(nzo_id, work_dir)
    };

    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    let nzb = nzb_doc(
        "h_dup",
        vec![
            make_file("same.bin", "m1@example"),
            make_file("same.bin", "m2@example"),
            make_file("SAME.BIN", "m3@example"),
            make_file("s.par2", "m4@example"),
            make_file("s.par2", "m5@example"),
            make_file("s.vol0+4.par2", "m6@example"),
            make_file("s.vol0+4.par2", "m7@example"),
        ],
    );

    // 1. `insert_job` deduplicates all colliding filenames and preserves PAR2 flags.
    let job = make_job("nzo_dup_1", dir.path().join("w1"), JobStatus::Failed);
    store.insert_job(&job, &nzb).unwrap();
    let files = store.get_job_files("nzo_dup_1").unwrap();
    assert_eq!(
        job_file_names(&store, "nzo_dup_1"),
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
    for (idx, exp_rec) in [(3, false), (4, false), (5, true), (6, true)] {
        assert!(files[idx].is_par2 && files[idx].is_par2_recovery == exp_rec);
    }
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
    let ph_nzb = nzb_doc(
        "h_ph",
        vec![
            make_file("same.bin", "p1@example"),
            make_file("same.bin", "p2@example"),
        ],
    );
    assert!(store
        .replace_placeholder_job_with_nzb(&ph, &ph_nzb)
        .unwrap());
    assert_eq!(
        job_file_names(&store, "nzo_dup_ph"),
        vec!["same.bin", "same.1.bin"]
    );

    // 3a. `merge_retry_nzb` retrying the same duplicate-filename pair matches existing rows.
    let retry_same_nzb = nzb_doc(
        "h_r1",
        vec![
            make_file("same.bin", "r1@example"),
            make_file("same.bin", "r2@example"),
        ],
    );
    store
        .merge_retry_nzb("nzo_dup_ph", &retry_same_nzb)
        .unwrap();
    assert_eq!(
        job_file_names(&store, "nzo_dup_ph"),
        vec!["same.bin", "same.1.bin"]
    );

    // 3b. `merge_retry_nzb` appending new duplicates + a case-only collision (`SAME.BIN`).
    let append_nzb = nzb_doc(
        "h_append",
        vec![
            make_file("SAME.BIN", "a0@example"),
            make_file("extra.bin", "a1@example"),
            make_file("extra.bin", "a2@example"),
            make_file("EXTRA.BIN", "a3@example"),
        ],
    );
    store.merge_retry_nzb("nzo_dup_ph", &append_nzb).unwrap();
    let after_append = job_file_names(&store, "nzo_dup_ph");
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
    let make_file_segs =
        |filename: &str, segs: &[(&str, u32, u64)]| nzb_file_segs(filename, 1_700_000_000, segs);

    let make_job =
        |nzo_id: &str, work_dir: PathBuf, status: JobStatus, bytes_total: u64| JobRecord {
            name: format!("Job-{nzo_id}"),
            source: JobSource::test_new("file", "exact_dup.nzb", Some("exact_dup.nzb")),
            category: "Default".into(),
            script: "None".into(),
            status,
            bytes_total,
            ..JobRecord::test_new(nzo_id, work_dir)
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

    assert_eq!(
        job_files_indexed(&store, "nzo_exact_1"),
        vec![
            (0, "x.bin".into()),
            (1, "nr.part1.rar".into()),
            (2, "same.bin".into()),
            (3, "same.1.bin".into()),
            (4, "empty_a.bin".into()),
            (5, "empty_b.bin".into()),
        ]
    );
    for (fidx, exp_len) in [(0, 2), (1, 1), (2, 1), (3, 1)] {
        assert_eq!(
            store.get_file_segments("nzo_exact_1", fidx).unwrap().len(),
            exp_len
        );
    }

    // 2. `replace_placeholder_job_with_nzb`: drops exact duplicates and updates `bytes_total`.
    let mut ph = make_job(
        "nzo_exact_ph",
        dir.path().join("w_exact_ph"),
        JobStatus::Fetching,
        0,
    );
    store.insert_placeholder_job(&ph).unwrap();
    let ph_nzb = nzb_doc(
        "h_exact_ph",
        vec![
            make_file_segs("x.bin", &[("px-1@ex", 1, 600), ("px-2@ex", 2, 400)]),
            make_file_segs("x.bin", &[("px-2@ex", 1, 400), ("px-1@ex", 2, 600)]),
            make_file_segs("same.bin", &[("ps-1@ex", 1, 300)]),
            make_file_segs("same.bin", &[("ps-2@ex", 1, 500)]),
        ],
    );
    ph.status = JobStatus::Failed;
    ph.bytes_total = ph_nzb.total_declared_bytes(); // 2800 before dedup
    assert!(store
        .replace_placeholder_job_with_nzb(&ph, &ph_nzb)
        .unwrap());

    let stored_ph = store.get_job("nzo_exact_ph").unwrap().unwrap();
    assert_eq!(stored_ph.bytes_total, 1_800); // 1000 + 300 + 500
    assert_eq!(stored_ph.bytes_downloaded, 0);
    let ph_files = job_files_indexed(&store, "nzo_exact_ph");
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

    // 3a. `merge_retry_nzb` re-uploading the exact same NZB inserts ZERO duplicate rows.
    let added = store.merge_retry_nzb("nzo_exact_ph", &ph_nzb).unwrap();
    assert_eq!(added, 0);
    assert_eq!(job_files_indexed(&store, "nzo_exact_ph"), ph_files);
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

    // 3b. `merge_retry_nzb` with a mixed retry NZB.
    let mixed_retry_nzb = nzb_doc(
        "h_mixed_retry",
        vec![
            make_file_segs("same.bin", &[("ps-1@ex", 1, 300)]),
            make_file_segs("same.bin", &[("ps-1@ex", 1, 300)]),
            make_file_segs("same.bin", &[("ps-2-new@ex", 1, 550)]),
            make_file_segs("z.bin", &[("z1@ex", 1, 200)]),
            make_file_segs("z.bin", &[("z1@ex", 1, 200)]),
            make_file_segs("z.bin", &[("z2@ex", 1, 250)]),
        ],
    );
    store
        .merge_retry_nzb("nzo_exact_ph", &mixed_retry_nzb)
        .unwrap();
    assert_eq!(
        job_files_indexed(&store, "nzo_exact_ph"),
        vec![
            (0, "x.bin".into()),
            (1, "same.bin".into()),
            (2, "same.1.bin".into()),
            (3, "z.bin".into()),
            (4, "z.1.bin".into()),
        ]
    );
    assert_eq!(
        store.get_file_segments("nzo_exact_ph", 1).unwrap()[0].message_id,
        "ps-1@ex"
    );
    assert_eq!(
        store.get_file_segments("nzo_exact_ph", 2).unwrap()[0].message_id,
        "ps-2-new@ex"
    );
    assert_eq!(
        store.get_job("nzo_exact_ph").unwrap().unwrap().bytes_total,
        2_300
    );

    // 3c. Existing file marked `deleted = 1` does NOT block retrying those message-ids.
    store.mark_job_file_deleted("nzo_exact_ph", 3).unwrap();
    let restore_nzb = nzb_doc(
        "h_restore",
        vec![make_file_segs("z_restored.bin", &[("z1@ex", 1, 200)])],
    );
    let restored = store.merge_retry_nzb("nzo_exact_ph", &restore_nzb).unwrap();
    assert_eq!(restored, 1);
    assert!(job_file_names(&store, "nzo_exact_ph").contains(&"z_restored.bin".to_string()));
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
    let make_file_segs =
        |filename: &str, segs: &[(&str, u32, u64)]| nzb_file_segs(filename, 1_700_000_000, segs);

    let make_job =
        |nzo_id: &str, work_dir: PathBuf, status: JobStatus, bytes_total: u64| JobRecord {
            name: format!("Job-{nzo_id}"),
            source: JobSource::test_new("file", "subset_dup.nzb", Some("subset_dup.nzb")),
            category: "Default".into(),
            script: "None".into(),
            status,
            bytes_total,
            ..JobRecord::test_new(nzo_id, work_dir)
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

    assert_eq!(
        job_files_indexed(&store, "nzo_sub_1"),
        vec![
            (0, "nr.part2.rar".into()),
            (1, "nr.part3.rar".into()),
            (2, "chain.bin".into()),
            (3, "sparse.bin".into()),
            (4, "empty_1.bin".into()),
            (5, "empty_2.bin".into()),
        ]
    );
    for (fidx, exp_len) in [(0, 9), (1, 5), (2, 6), (3, 20)] {
        assert_eq!(
            store.get_file_segments("nzo_sub_1", fidx).unwrap().len(),
            exp_len
        );
    }

    // 2. Partial overlap that is NOT a subset (`{a, b}` vs `{b, c}`, plus `{p, q}` vs `{p, r}`
    //    and `{p, q}` vs `{p, r, s}` sharing the minimum message_id) -> ALL kept!
    let overlap_nzb = nzb_doc(
        "h_overlap",
        vec![
            make_file_segs("ov_ab.bin", &[("a@ex", 1, 300), ("b@ex", 2, 300)]),
            make_file_segs("ov_bc.bin", &[("b@ex", 1, 300), ("c@ex", 2, 300)]),
            make_file_segs("ov_pq.bin", &[("p@ex", 1, 400), ("q@ex", 2, 400)]),
            make_file_segs("ov_pr.bin", &[("p@ex", 1, 400), ("r@ex", 2, 400)]),
            make_file_segs(
                "ov_prs.bin",
                &[("p@ex", 1, 400), ("r@ex", 2, 400), ("s@ex", 3, 400)],
            ),
        ],
    );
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
    assert_eq!(
        job_files_indexed(&store, "nzo_overlap"),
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
    let ph_nzb = nzb_doc(
        "h_sub_ph",
        vec![
            make_file_segs("nr.part2.rar", &[("m1@ex", 1, 500), ("m2@ex", 2, 500)]),
            make_file_segs(
                "nr.part2.rar",
                &[("m1@ex", 1, 500), ("m2@ex", 2, 500), ("m3@ex", 3, 500)],
            ),
            make_file_segs("nr.part4.rar", &[("p4-1@ex", 1, 400), ("p4-2@ex", 2, 400)]),
        ],
    );
    assert_eq!(nzb_deduplicated_declared_bytes(&ph_nzb), 2_300);
    ph.status = JobStatus::Failed;
    ph.bytes_total = ph_nzb.total_declared_bytes();
    assert!(store
        .replace_placeholder_job_with_nzb(&ph, &ph_nzb)
        .unwrap());
    assert_eq!(
        store.get_job("nzo_sub_ph").unwrap().unwrap().bytes_total,
        2_300
    );
    let ph_files = job_files_indexed(&store, "nzo_sub_ph");
    assert_eq!(
        ph_files,
        vec![(0, "nr.part2.rar".into()), (1, "nr.part4.rar".into())]
    );

    store
        .mark_segments_state_batch("nzo_sub_ph", 0, &[(3, SegmentState::Missing, 2)])
        .unwrap();
    store
        .mark_segments_state_batch("nzo_sub_ph", 1, &[(1, SegmentState::Verified, 1)])
        .unwrap();

    // 4a. `merge_retry_nzb` with strict subsets of existing `nr.part2.rar`.
    let subset_only_retry = nzb_doc(
        "h_sub_retry_only",
        vec![
            make_file_segs("nr.part2.rar", &[("m1@ex", 1, 500), ("m2@ex", 2, 500)]),
            make_file_segs("nr.part2.alias.rar", &[(" <m3@ex> ", 1, 500)]),
        ],
    );
    assert_eq!(
        store
            .merge_retry_nzb("nzo_sub_ph", &subset_only_retry)
            .unwrap(),
        0
    );
    assert_eq!(job_files_indexed(&store, "nzo_sub_ph"), ph_files);
    assert_eq!(
        store.get_job("nzo_sub_ph").unwrap().unwrap().bytes_total,
        2_300
    );
    assert!(store
        .get_file_segments("nzo_sub_ph", 0)
        .unwrap()
        .iter()
        .all(|s| s.state == SegmentState::Pending && s.attempts == 0));

    // 4b. `merge_retry_nzb_in_place_tx` with mixed subset + distinct + intra-NZB subset-before-full.
    let mixed_subset_retry = nzb_doc(
        "h_sub_retry_mixed",
        vec![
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
    );
    store
        .merge_retry_nzb_in_place_tx("nzo_sub_ph", &mixed_subset_retry, None)
        .unwrap()
        .unwrap();

    assert_eq!(
        job_files_indexed(&store, "nzo_sub_ph"),
        vec![
            (0, "nr.part2.rar".into()),
            (1, "nr.part4.rar".into()),
            (2, "nr.part2.1.rar".into()),
        ]
    );
    assert_eq!(store.get_file_segments("nzo_sub_ph", 0).unwrap().len(), 3);
    assert_eq!(
        store.get_file_segments("nzo_sub_ph", 2).unwrap()[0].message_id,
        "m-new-1@ex"
    );
    let p4_segs = store.get_file_segments("nzo_sub_ph", 1).unwrap();
    assert_eq!(p4_segs.len(), 3);
    assert_eq!(p4_segs[0].state, SegmentState::Verified);
    assert_eq!(p4_segs[2].message_id, "p4-3@ex");
    assert_eq!(p4_segs[2].state, SegmentState::Pending);
    assert_eq!(
        store.get_job("nzo_sub_ph").unwrap().unwrap().bytes_total,
        3_400
    );

    // 4c. Deleted existing file does NOT suppress a retry file whose segments are a subset of it.
    store.mark_job_file_deleted("nzo_sub_ph", 0).unwrap();
    let deleted_subset_retry = nzb_doc(
        "h_sub_retry_deleted",
        vec![make_file_segs(
            "nr.part2.restored.rar",
            &[("m1@ex", 1, 500), ("m2@ex", 2, 500)],
        )],
    );
    let restored = store
        .merge_retry_nzb_in_place_tx("nzo_sub_ph", &deleted_subset_retry, None)
        .unwrap()
        .unwrap();
    assert_eq!(restored, 2);
    assert!(job_file_names(&store, "nzo_sub_ph").contains(&"nr.part2.restored.rar".to_string()));

    // 5. Empty NZB returns 0 from `nzb_deduplicated_declared_bytes`.
    assert_eq!(nzb_deduplicated_declared_bytes(&empty_nzb()), 0);
}

#[cfg(test)]
mod corrections {
    use crate::config::{Config, DupAction};
    use crate::dedup::{check_duplicate, DupDecision};
    use crate::state::StateStore;
    use crate::state::{JobRecord, JobStatus};
    #[test]
    fn corrections_skip_only_the_first_smart_match() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(dir.path());
        cfg.no_smart_dupes = DupAction::Pause;
        let store = StateStore::open(dir.path().join("state.db")).unwrap();
        let mut job = JobRecord::test_new("old", dir.path().join("old"));
        job.status = JobStatus::Queued;
        job.name = "Series.S01E03.HD".into();
        store
            .insert_job(&job, &crate::state::test_helpers::empty_nzb())
            .unwrap();
        let unique = |c: &Config, title| {
            check_duplicate(&store, c, title, "different").unwrap() == DupDecision::Unique
        };
        assert!(!unique(&cfg, "Series.S01E03.PROPER.HD"));
        cfg.dupes_propercheck = true;
        assert!(!unique(&cfg, "Series.S01E03.Reality.HD"));
        for title in [
            "Series.S01E03.proper.HD",
            "Series.S01E03.REAL",
            "Series.S01E03.REPACK",
        ] {
            assert!(unique(&cfg, title));
        }
        job.name = "Series.S01E03.REPACK.HD".into();
        store.update_job(&job).unwrap();
        assert!(!unique(&cfg, "Series.S01E03.PROPER.HD"));
    }
}
