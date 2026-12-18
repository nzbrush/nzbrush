use super::super::*;
use super::test_helpers::{mark_file_completed, nzb_doc, nzb_file, nzb_file_segs};
use tempfile::tempdir;

#[test]
fn merge_retry_nzb_replaces_incompatible_incomplete_file_and_refreshes_metadata() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    let orig_nzb = nzb_doc(
        "h_orig",
        vec![crate::nzb::NzbFile {
            poster: "old@example.com".into(),
            subject: "\"data.bin\" old yEnc (1/3)".into(),
            groups: vec!["alt.binaries.old".into()],
            ..nzb_file("data.bin", "orig", 3, 128, 1_600_000_000)
        }],
    );

    let job = JobRecord {
        name: "ReplaceTest".into(),
        fail_message: "Missing segment 2".into(),
        created_at: 1_600_000_100,
        completed_at: Some(1_600_000_200),
        bytes_total: 384,
        bytes_downloaded: 240,
        post_date: Some(1_600_000_000),
        ..JobRecord::test_failed(
            "nzo_p1_01_replace",
            dir.path().join("work_replace"),
            "h_orig",
        )
    };
    store.insert_job(&job, &orig_nzb).unwrap();
    store
        .mark_segment_verified(&job.nzo_id, 0, 1, 0, 120, 0x1111_1111)
        .unwrap();
    store
        .mark_segment_verified(&job.nzo_id, 0, 3, 240, 120, 0x3333_3333)
        .unwrap();
    store
        .update_job_file_meta(&job.nzo_id, 0, Some(360), Some(0xdead_beef), false)
        .unwrap();
    store
        .update_job_file_crc_flags(&job.nzo_id, 0, true, true)
        .unwrap();
    store
        .mark_segments_state_batch(&job.nzo_id, 0, &[(2, SegmentState::Missing, 1)])
        .unwrap();
    store
        .save_clean_restart_state(
            &job.nzo_id,
            &[CleanRestartFileRecord {
                mtime_sec: Some(1),
                ctime_sec: Some(1),
                verified_segment_count: 2,
                declared_crc32: Some(0xdead_beef),
                ranges: vec![(0, 120), (240, 360)],
                ..CleanRestartFileRecord::test_new(0, "data.bin", 360)
            }],
            None,
        )
        .unwrap();

    // Supplemental NZB with same filename `data.bin`, 3 segments, ZERO overlapping Message-IDs.
    let sup_nzb = nzb_doc(
        "h_sup",
        vec![crate::nzb::NzbFile {
            poster: "new@example.com".into(),
            subject: "\"data.bin\" new yEnc (1/3)".into(),
            groups: vec!["alt.binaries.new".into()],
            ..nzb_file("data.bin", "rep", 3, 150, 1_750_000_000)
        }],
    );

    let (added, replaced) = store
        .merge_retry_nzb_detailed(&job.nzo_id, &sup_nzb)
        .unwrap();
    assert_eq!(added, 3);
    assert_eq!(replaced, vec!["data.bin".to_string()]);

    let segs = store.get_file_segments(&job.nzo_id, 0).unwrap();
    assert_eq!(segs.len(), 3);
    let mids: Vec<&str> = segs.iter().map(|s| s.message_id.as_str()).collect();
    assert_eq!(mids, vec!["rep-1@ex", "rep-2@ex", "rep-3@ex"]);
    assert!(segs
        .iter()
        .all(|s| s.state == SegmentState::Pending && s.attempts == 0 && s.declared_bytes == 150));
    assert!(segs
        .iter()
        .all(|s| s.offset.is_none() && s.decoded_len.is_none() && s.crc32.is_none()));

    let files = store.get_job_files(&job.nzo_id).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].filename, "data.bin");
    assert_eq!(files[0].post_date, 1_750_000_000);
    assert_eq!(files[0].poster, "new@example.com");
    assert_eq!(files[0].subject, "\"data.bin\" new yEnc (1/3)");
    assert_eq!(files[0].groups, vec!["alt.binaries.new".to_string()]);
    assert_eq!(files[0].declared_bytes, 450);
    assert_eq!(files[0].actual_total_size, None);
    assert_eq!(files[0].declared_crc32, None);
    assert!(!files[0].completed);
    assert!(store
        .get_job_file_crc_flags(&job.nzo_id)
        .unwrap()
        .is_empty());

    let updated_job = store.get_job(&job.nzo_id).unwrap().unwrap();
    assert_eq!(updated_job.bytes_total, 450);
    assert_eq!(updated_job.bytes_downloaded, 0);
    assert_eq!(updated_job.post_date, Some(1_750_000_000));
    assert!(store
        .take_clean_restart_state(&job.nzo_id)
        .unwrap()
        .0
        .is_empty());
}

#[test]
fn merge_retry_nzb_replaces_resegmented_file_cleanly() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    let make_doc = |filename: &str, segs: &[(&str, u32, u64)], date: i64| {
        nzb_doc(
            &format!("h_{filename}_{}", segs.len()),
            vec![nzb_file_segs(filename, date, segs)],
        )
    };

    for (nzo_id, new_segs, expected_count) in [
        (
            "nzo_reseg_3_to_2",
            vec![("two-1@ex", 1, 192), ("two-2@ex", 2, 192)],
            2usize,
        ),
        (
            "nzo_reseg_3_to_4",
            vec![
                ("four-1@ex", 1, 96),
                ("four-2@ex", 2, 96),
                ("four-3@ex", 3, 96),
                ("four-4@ex", 4, 96),
            ],
            4usize,
        ),
    ] {
        let orig = make_doc(
            "data.bin",
            &[
                ("orig-1@ex", 1, 128),
                ("orig-2@ex", 2, 128),
                ("orig-3@ex", 3, 128),
            ],
            1_650_000_000,
        );
        let job = JobRecord {
            fail_message: "Missing segment".into(),
            created_at: 1_650_000_000,
            completed_at: None,
            bytes_total: 384,
            bytes_downloaded: 256,
            ..JobRecord::test_failed(nzo_id, dir.path().join(nzo_id), &orig.content_hash)
        };
        store.insert_job(&job, &orig).unwrap();
        store
            .mark_segment_verified(nzo_id, 0, 1, 0, 128, 1)
            .unwrap();
        store
            .mark_segment_verified(nzo_id, 0, 3, 256, 128, 3)
            .unwrap();
        store
            .update_job_file_meta(nzo_id, 0, Some(384), None, false)
            .unwrap();
        store
            .mark_segments_state_batch(nzo_id, 0, &[(2, SegmentState::Missing, 1)])
            .unwrap();

        let sup = make_doc("data.bin", &new_segs, 1_750_000_000);
        let (added, replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, expected_count);
        assert_eq!(replaced, vec!["data.bin".to_string()]);

        let segs = store.get_file_segments(nzo_id, 0).unwrap();
        assert_eq!(segs.len(), expected_count);
        assert!(segs.iter().all(|s| s.state == SegmentState::Pending));
        let j = store.get_job(nzo_id).unwrap().unwrap();
        assert_eq!(j.bytes_total, 384);
        assert_eq!(j.bytes_downloaded, 0);
    }
}

#[test]
fn merge_retry_nzb_same_source_preserves_verified_and_refreshes_metadata() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    let orig = nzb_doc(
        "h_same_orig",
        vec![
            crate::nzb::NzbFile {
                groups: vec!["alt.binaries.a".into()],
                ..nzb_file_segs(
                    "same.bin",
                    1_600_000_000,
                    &[("s1@ex", 1, 128), ("s2@ex", 2, 128), ("s3@ex", 3, 128)],
                )
            },
            crate::nzb::NzbFile {
                groups: vec!["alt.binaries.a".into()],
                ..nzb_file_segs("done.bin", 1_700_000_000, &[("d1@ex", 1, 100)])
            },
        ],
    );

    let job = JobRecord {
        name: "SameSource".into(),
        source: JobSource::test_new("upload", "same.nzb", Some("same.nzb")),
        fail_message: "Missing seg 2".into(),
        created_at: 1_600_000_000,
        completed_at: None,
        bytes_total: 484,
        bytes_downloaded: 340,
        post_date: Some(1_600_000_000),
        ..JobRecord::test_failed("nzo_same_src", dir.path().join("work_same"), "h_same_orig")
    };
    store.insert_job(&job, &orig).unwrap();
    store
        .mark_segment_verified(&job.nzo_id, 0, 1, 0, 120, 1)
        .unwrap();
    store
        .mark_segment_verified(&job.nzo_id, 0, 3, 240, 120, 3)
        .unwrap();
    store
        .update_job_file_meta(&job.nzo_id, 0, Some(360), None, false)
        .unwrap();
    store
        .mark_segments_state_batch(&job.nzo_id, 0, &[(2, SegmentState::Missing, 2)])
        .unwrap();
    store
        .mark_segment_verified(&job.nzo_id, 1, 1, 0, 100, 9)
        .unwrap();
    store
        .update_job_file_meta(&job.nzo_id, 1, Some(100), None, true)
        .unwrap();

    // Supplemental NZB:
    // - `same.bin`: shares verified `<s1@ex>` & `s3@ex`, replaces missing seg 2 with `s2-fill@ex`,
    //   and provides a newer `post_date` + additional group.
    // - `done.bin`: unrelated Message-ID against already-complete verified non-PAR2 `done.bin` ->
    //   Case 3 replaces `done.bin` in place without creating a duplicate `done.1.bin`.
    let sup = nzb_doc(
        "h_same_sup",
        vec![
            crate::nzb::NzbFile {
                groups: vec!["alt.binaries.a".into(), "alt.binaries.b".into()],
                ..nzb_file_segs(
                    "same.bin",
                    1_760_000_000,
                    &[
                        ("<s1@ex>", 1, 128),
                        ("s2-fill@ex", 2, 128),
                        ("s3@ex", 3, 128),
                    ],
                )
            },
            crate::nzb::NzbFile {
                groups: vec!["alt.binaries.a".into()],
                ..nzb_file_segs("done.bin", 1_760_000_000, &[("d-other@ex", 1, 200)])
            },
        ],
    );

    let (added, replaced) = store.merge_retry_nzb_detailed(&job.nzo_id, &sup).unwrap();
    assert_eq!(added, 2); // seg 2 of same.bin + seg 1 of done.bin
    assert_eq!(replaced, vec!["done.bin".to_string()]);

    let same_segs = store.get_file_segments(&job.nzo_id, 0).unwrap();
    assert_eq!(same_segs[0].state, SegmentState::Verified);
    assert_eq!(same_segs[0].message_id, "s1@ex");
    assert_eq!(same_segs[1].state, SegmentState::Pending);
    assert_eq!(same_segs[1].message_id, "s2-fill@ex");
    assert_eq!(same_segs[1].attempts, 0);
    assert_eq!(same_segs[2].state, SegmentState::Verified);
    assert_eq!(same_segs[2].message_id, "s3@ex");

    let files = store.get_job_files(&job.nzo_id).unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].filename, "same.bin");
    assert_eq!(files[0].post_date, 1_760_000_000);
    assert_eq!(
        files[0].groups,
        vec!["alt.binaries.a".to_string(), "alt.binaries.b".to_string()]
    );
    assert_eq!(files[1].filename, "done.bin");
    assert!(!files[1].completed);
    let done_segs = store.get_file_segments(&job.nzo_id, 1).unwrap();
    assert_eq!(done_segs.len(), 1);
    assert_eq!(done_segs[0].state, SegmentState::Pending);
    assert_eq!(done_segs[0].message_id, "d-other@ex");

    let updated_job = store.get_job(&job.nzo_id).unwrap().unwrap();
    assert_eq!(updated_job.bytes_downloaded, 240); // 120 + 120 from verified segs of same.bin
    assert_eq!(updated_job.post_date, Some(1_760_000_000));
}

#[test]
fn merge_retry_nzb_reuses_completed_verified_file_on_multifile_partial_failure() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    let make_file = |filename: &str, prefix: &str, seg_bytes: u64, date: i64| {
        nzb_file(filename, prefix, 3, seg_bytes, date)
    };

    let setup_multifile_job = |nzo_id: &str, work_name: &str| {
        let orig = nzb_doc(
            &format!("h_{nzo_id}_orig"),
            vec![
                make_file("ep1.mkv", "orig-ep1", 128, 1_650_000_000),
                make_file("ep2.mkv", "orig-ep2", 128, 1_650_000_000),
            ],
        );
        let job = JobRecord {
            name: "MultiFileRetry".into(),
            fail_message: "Missing segment 2 in ep2.mkv".into(),
            bytes_total: 768,
            bytes_downloaded: 600,
            ..JobRecord::test_failed(nzo_id, dir.path().join(work_name), &orig.content_hash)
        };
        store.insert_job(&job, &orig).unwrap();

        // `ep1.mkv`: all 3 segments verified and file completed.
        for n in 1..=3u32 {
            store
                .mark_segment_verified(nzo_id, 0, n, u64::from(n - 1) * 120, 120, n)
                .unwrap();
        }
        store
            .update_job_file_meta(nzo_id, 0, Some(360), Some(0x1234_5678), true)
            .unwrap();

        // `ep2.mkv`: seg 1 & 3 verified, seg 2 missing, file incomplete.
        store
            .mark_segment_verified(nzo_id, 1, 1, 0, 120, 11)
            .unwrap();
        store
            .mark_segment_verified(nzo_id, 1, 3, 240, 120, 13)
            .unwrap();
        store
            .mark_segments_state_batch(nzo_id, 1, &[(2, SegmentState::Missing, 2)])
            .unwrap();
    };

    for (
        nzo_id,
        work_name,
        ep1_prefix,
        ep1_seg_bytes,
        exp_added,
        exp_replaced,
        ep1_completed,
        ep1_state,
        exp_dl_bytes,
    ) in [
        // Case A: Different-source full pack replaces BOTH `ep1.mkv` and `ep2.mkv` in place.
        (
            "nzo_p301_diff_source",
            "work_p301_diff",
            "sup-ep1",
            132u64,
            6usize,
            &["ep1.mkv", "ep2.mkv"][..],
            false,
            SegmentState::Pending,
            0u64,
        ),
        // Case B: Same-source `ep1.mkv` + different-source `ep2.mkv` reuses `ep1.mkv`.
        (
            "nzo_p301_same_source",
            "work_p301_same",
            "orig-ep1",
            128u64,
            3usize,
            &["ep2.mkv"][..],
            true,
            SegmentState::Verified,
            360u64,
        ),
    ] {
        setup_multifile_job(nzo_id, work_name);
        let sup = nzb_doc(
            &format!("h_{nzo_id}_sup"),
            vec![
                make_file("ep1.mkv", ep1_prefix, ep1_seg_bytes, 1_750_000_000),
                make_file("ep2.mkv", "sup-ep2", 132, 1_750_000_000),
            ],
        );
        let (added, replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, exp_added, "case={nzo_id}");
        assert_eq!(replaced, exp_replaced, "case={nzo_id}");

        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(names, vec!["ep1.mkv", "ep2.mkv"]);
        assert_eq!(files[0].completed, ep1_completed, "case={nzo_id}");
        assert!(!files[1].completed, "case={nzo_id}");

        let ep1_segs = store.get_file_segments(nzo_id, 0).unwrap();
        assert_eq!(ep1_segs.len(), 3);
        assert!(ep1_segs.iter().all(|s| s.state == ep1_state));
        assert_eq!(ep1_segs[0].message_id, format!("{ep1_prefix}-1@ex"));

        let ep2_segs = store.get_file_segments(nzo_id, 1).unwrap();
        assert_eq!(ep2_segs.len(), 3);
        assert!(ep2_segs.iter().all(|s| s.state == SegmentState::Pending));
        for (idx, seg) in ep2_segs.iter().enumerate() {
            assert_eq!(seg.message_id, format!("sup-ep2-{}@ex", idx + 1));
        }

        assert_eq!(
            store.get_job(nzo_id).unwrap().unwrap().bytes_downloaded,
            exp_dl_bytes
        );
    }
}

#[test]
fn merge_retry_nzb_allocates_replacement_when_all_files_already_verified() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    let make_file = |filename: &str, prefix: &str, seg_bytes: u64, date: i64| {
        nzb_file(filename, prefix, 2, seg_bytes, date)
    };

    let make_pp_job = |nzo_id: &str, work_name: &str, files: Vec<crate::nzb::NzbFile>| {
        let orig = nzb_doc(&format!("h_{nzo_id}_orig"), files);
        let file_count = orig.files.len();
        let job = JobRecord {
            name: "PostProcFailRetry".into(),
            fail_message: "PAR2 verification failed".into(),
            bytes_total: (file_count as u64) * 256,
            bytes_downloaded: (file_count as u64) * 240,
            ..JobRecord::test_failed(nzo_id, dir.path().join(work_name), &orig.content_hash)
        };
        store.insert_job(&job, &orig).unwrap();
        for fidx in 0..file_count {
            for n in 1..=2u32 {
                store
                    .mark_segment_verified(nzo_id, fidx, n, u64::from(n - 1) * 120, 120, n)
                    .unwrap();
            }
            store
                .update_job_file_meta(nzo_id, fidx, Some(240), None, true)
                .unwrap();
        }
    };

    // Case A: Incompatible non-PAR2 `ep1.mkv` on a postproc-failed job replaces `ep1.mkv` in place
    // without duplicating `ep1.1.mkv`, while untouched `ep2.mkv` remains completed.
    {
        let nzo_id = "nzo_p301_postproc_fail";
        make_pp_job(
            nzo_id,
            "work_pp_fail",
            vec![
                make_file("ep1.mkv", "orig-ep1", 128, 1_650_000_000),
                make_file("ep2.mkv", "orig-ep2", 128, 1_650_000_000),
            ],
        );

        let sup = nzb_doc(
            "h_pp_sup",
            vec![make_file("ep1.mkv", "clean-ep1", 128, 1_750_000_000)],
        );

        let (added, replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 2);
        assert_eq!(replaced, vec!["ep1.mkv".to_string()]);

        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(names, vec!["ep1.mkv", "ep2.mkv"]);
        assert!(!files[0].completed, "ep1.mkv must be replaced in place");
        assert!(files[1].completed, "untouched ep2.mkv must stay completed");
        let ep1_segs = store.get_file_segments(nzo_id, 0).unwrap();
        assert_eq!(ep1_segs.len(), 2);
        assert_eq!(ep1_segs[0].message_id, "clean-ep1-1@ex");
        assert_eq!(ep1_segs[1].message_id, "clean-ep1-2@ex");
        assert!(ep1_segs.iter().all(|s| s.state == SegmentState::Pending));
        let ep2_segs = store.get_file_segments(nzo_id, 1).unwrap();
        assert!(ep2_segs.iter().all(|s| s.state == SegmentState::Verified));
    }

    // Case B: Incompatible already-verified PAR2 file (`extra.par2`, when no protected non-PAR2
    // file was replaced) preserves `extra.par2` and allocates `extra.1.par2` (Case 1).
    {
        let nzo_id = "nzo_p301_postproc_par2";
        make_pp_job(
            nzo_id,
            "work_pp_par2",
            vec![
                make_file("ep1.mkv", "orig-ep1", 128, 1_650_000_000),
                make_file("ep2.mkv", "orig-ep2", 128, 1_650_000_000),
                make_file("extra.par2", "orig-par", 128, 1_650_000_000),
            ],
        );

        let sup_par2 = nzb_doc(
            "h_pp_par2_sup",
            vec![make_file("extra.par2", "clean-par", 128, 1_750_000_000)],
        );

        let (added, replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup_par2).unwrap();
        assert_eq!(added, 2);
        assert!(replaced.is_empty());

        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(
            names,
            vec!["ep1.mkv", "ep2.mkv", "extra.par2", "extra.1.par2"]
        );
        assert!(files[0].completed);
        assert!(files[1].completed);
        assert!(
            files[2].completed,
            "existing verified extra.par2 must not be clobbered"
        );
        assert!(
            !files[3].completed,
            "extra.1.par2 must be queued as pending"
        );
        let orig_par_segs = store.get_file_segments(nzo_id, 2).unwrap();
        assert!(orig_par_segs
            .iter()
            .all(|s| s.state == SegmentState::Verified));
        assert_eq!(orig_par_segs[0].message_id, "orig-par-1@ex");
        let alt_par_segs = store.get_file_segments(nzo_id, 3).unwrap();
        assert_eq!(alt_par_segs.len(), 2);
        assert_eq!(alt_par_segs[0].message_id, "clean-par-1@ex");
        assert!(alt_par_segs
            .iter()
            .all(|s| s.state == SegmentState::Pending));
    }
}

#[test]
fn is_archive_or_split_member_filename_classifies_archives_and_standalone_media() {
    use super::super::sql::is_archive_or_split_member_filename;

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

    let make_file = |filename: &str, prefix: &str, seg_bytes: u64, date: i64| {
        nzb_file(filename, prefix, 3, seg_bytes, date)
    };

    let orig = nzb_doc(
        "h_p102_orig",
        vec![
            make_file("rel.part01.rar", "orig-p1", 128, 1_650_000_000),
            make_file("rel.part02.rar", "orig-p2", 128, 1_650_000_000),
        ],
    );
    let job = JobRecord {
        name: "RarIncompatRetry".into(),
        fail_message: "Missing segment 2 in rel.part02.rar".into(),
        bytes_total: 768,
        bytes_downloaded: 600,
        ..JobRecord::test_failed(
            "nzo_p102_rar_incompat",
            dir.path().join("work_p102_incompat"),
            "h_p102_orig",
        )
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
    let sup = nzb_doc(
        "h_p102_sup",
        vec![
            make_file("rel.part01.rar", "sup-p1", 128, 1_750_000_000),
            make_file("rel.part02.rar", "sup-p2", 128, 1_750_000_000),
        ],
    );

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

    let make_file = |filename: &str, segs: &[(u32, &str)], date: i64| {
        let mapped: Vec<(&str, u32, u64)> = segs.iter().map(|&(n, mid)| (mid, n, 128)).collect();
        nzb_file_segs(filename, date, &mapped)
    };

    let orig = nzb_doc(
        "h_p102_same_orig",
        vec![
            make_file(
                "rel.part01.rar",
                &[(1, "same-p1-1@ex"), (2, "same-p1-2@ex")],
                1_650_000_000,
            ),
            // Original NZB is missing seg 2 of rel.part02.rar
            make_file("rel.part02.rar", &[(1, "same-p2-1@ex")], 1_650_000_000),
        ],
    );
    let job = JobRecord {
        name: "RarSameSourceRetry".into(),
        fail_message: "Missing segment 2 in rel.part02.rar".into(),
        bytes_total: 384,
        bytes_downloaded: 360,
        ..JobRecord::test_failed(
            "nzo_p102_rar_same",
            dir.path().join("work_p102_same"),
            "h_p102_same_orig",
        )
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
    let sup = nzb_doc(
        "h_p102_same_sup",
        vec![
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
    );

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
        (
            "sevenz_obf",
            &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0, 4],
            true,
        ),
        ("zip_local", b"PK\x03\x04rest", true),
        ("zip_eocd", b"PK\x05\x06rest", true),
        ("zip_span", b"PK\x07\x08rest", true),
        ("par2_obf", b"PAR2\x00PKTrest", true),
        (
            "mkv_ebml",
            &[0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x86, 0x81],
            false,
        ),
        ("too_short", b"PK\x03", false),
        ("empty", b"", false),
    ];
    for (name, bytes, expected) in cases {
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        assert_eq!(
            super::super::retry_merge::file_has_archive_or_par2_magic(&path),
            *expected,
            "magic check mismatch for {name}"
        );
    }
    assert!(!super::super::retry_merge::file_has_archive_or_par2_magic(
        &dir.path().join("does_not_exist")
    ));
}

#[test]
fn merge_retry_nzb_mode_b_full_archive_replacement_and_mode_a_guards() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    let make_file = |filename: &str, prefix: &str, seg_count: u32, date: i64| {
        nzb_file(filename, prefix, seg_count, 128, date)
    };

    struct ModeCase<'a> {
        nzo_id: &'a str,
        orig_hash: &'a str,
        sup_hash: &'a str,
        disk_seed: Option<(&'a str, &'a [u8])>,
        orig_files: Vec<crate::nzb::NzbFile>,
        completed: &'a [usize],
        missing_seg: Option<(usize, u32)>,
        sup_files: Vec<crate::nzb::NzbFile>,
        expected_added: usize,
        expected_replaced: &'a [&'a str],
        expected_files: &'a [(&'a str, bool)],
    }

    let cases = [
        // 1. Old RAR + old PAR2 replaced cleanly with new RAR + new PAR2.
        ModeCase {
            nzo_id: "nzo_modeb_rar_par2",
            orig_hash: "h_orig_1",
            sup_hash: "h_sup_1",
            disk_seed: None,
            orig_files: vec![
                make_file("movie.part1.rar", "a-p1", 2, 1_650_000_000),
                make_file("movie.part2.rar", "a-p2", 2, 1_650_000_000),
                make_file("movie.par2", "a-par", 1, 1_650_000_000),
                make_file("movie.vol00+05.par2", "a-vol", 1, 1_650_000_000),
            ],
            completed: &[0, 2, 3],
            missing_seg: Some((1, 2)),
            sup_files: vec![
                make_file("movie.part1.rar", "b-p1", 2, 1_750_000_000),
                make_file("movie.part2.rar", "b-p2", 2, 1_750_000_000),
                make_file("movie.par2", "b-par", 1, 1_750_000_000),
            ],
            expected_added: 5,
            expected_replaced: &[
                "movie.par2",
                "movie.part1.rar",
                "movie.part2.rar",
                "movie.vol00+05.par2",
            ],
            expected_files: &[
                ("movie.part1.rar", false),
                ("movie.part2.rar", false),
                ("movie.par2", false),
            ],
        },
        // 2. 3-vol -> 2-vol drops obsolete part3.rar.
        ModeCase {
            nzo_id: "nzo_modeb_3to2",
            orig_hash: "h_orig_2",
            sup_hash: "h_sup_2",
            disk_seed: None,
            orig_files: vec![
                make_file("set.part1.rar", "a3-p1", 2, 1_650_000_000),
                make_file("set.part2.rar", "a3-p2", 2, 1_650_000_000),
                make_file("set.part3.rar", "a3-p3", 2, 1_650_000_000),
            ],
            completed: &[0, 1],
            missing_seg: Some((2, 2)),
            sup_files: vec![
                make_file("set.part1.rar", "b2-p1", 2, 1_750_000_000),
                make_file("set.part2.rar", "b2-p2", 2, 1_750_000_000),
            ],
            expected_added: 4,
            expected_replaced: &["set.part1.rar", "set.part2.rar", "set.part3.rar"],
            expected_files: &[("set.part1.rar", false), ("set.part2.rar", false)],
        },
        // 3. Case-changed MOVIE.PART1.RAR replaces movie.part1.rar cleanly.
        ModeCase {
            nzo_id: "nzo_modeb_case",
            orig_hash: "h_orig_3",
            sup_hash: "h_sup_3",
            disk_seed: None,
            orig_files: vec![
                make_file("movie.part1.rar", "ac-p1", 2, 1_650_000_000),
                make_file("movie.part2.rar", "ac-p2", 2, 1_650_000_000),
            ],
            completed: &[0],
            missing_seg: None,
            sup_files: vec![
                make_file("MOVIE.PART1.RAR", "bc-p1", 2, 1_750_000_000),
                make_file("MOVIE.PART2.RAR", "bc-p2", 2, 1_750_000_000),
            ],
            expected_added: 4,
            expected_replaced: &["movie.part1.rar", "movie.part2.rar"],
            expected_files: &[("MOVIE.PART1.RAR", false), ("MOVIE.PART2.RAR", false)],
        },
        // 4. Obfuscated extensionless file on disk with RAR5 magic triggers Mode B replacement.
        ModeCase {
            nzo_id: "nzo_modeb_obf_magic",
            orig_hash: "h_orig_4",
            sup_hash: "h_sup_4",
            disk_seed: Some(("obf_vol_a", b"Rar!\x1a\x07\x01\x00dummy")),
            orig_files: vec![
                make_file("obf_vol_a", "ao-1", 2, 1_650_000_000),
                make_file("obf_vol_b", "ao-2", 2, 1_650_000_000),
            ],
            completed: &[0],
            missing_seg: None,
            sup_files: vec![
                make_file("obf_vol_a", "bo-1", 2, 1_750_000_000),
                make_file("obf_vol_b", "bo-2", 2, 1_750_000_000),
            ],
            expected_added: 4,
            expected_replaced: &["obf_vol_a", "obf_vol_b"],
            expected_files: &[("obf_vol_b", false), ("obf_vol_a", false)],
        },
        // 5a. Single-missing-volume part2.rar repost stays in Mode A and preserves completed part1.rar.
        ModeCase {
            nzo_id: "nzo_modea_single_vol",
            orig_hash: "h_orig_5a",
            sup_hash: "h_sup_5a",
            disk_seed: None,
            orig_files: vec![
                make_file("rel.part1.rar", "as-p1", 2, 1_650_000_000),
                make_file("rel.part2.rar", "as-p2", 2, 1_650_000_000),
            ],
            completed: &[0],
            missing_seg: Some((1, 2)),
            sup_files: vec![make_file("rel.part2.rar", "bs-p2", 2, 1_750_000_000)],
            expected_added: 2,
            expected_replaced: &["rel.part2.rar"],
            expected_files: &[("rel.part1.rar", true), ("rel.part2.rar", false)],
        },
        // 5b. PAR2-only supplement stays in Mode A and preserves completed part1.rar.
        ModeCase {
            nzo_id: "nzo_modea_par2_only",
            orig_hash: "h_orig_5b",
            sup_hash: "h_sup_5b",
            disk_seed: None,
            orig_files: vec![
                make_file("rel.part1.rar", "ap-p1", 2, 1_650_000_000),
                make_file("rel.part2.rar", "ap-p2", 2, 1_650_000_000),
                make_file("rel.par2", "ap-par", 1, 1_650_000_000),
            ],
            completed: &[0],
            missing_seg: None,
            sup_files: vec![make_file("rel.vol05+10.par2", "bp-vol", 1, 1_750_000_000)],
            expected_added: 1,
            expected_replaced: &[],
            expected_files: &[
                ("rel.part1.rar", true),
                ("rel.part2.rar", false),
                ("rel.par2", false),
                ("rel.vol05+10.par2", false),
            ],
        },
        // 5c. Single-missing-first-volume repost stays in Mode A, preserves part2.rar, evicts stale rel.par2.
        ModeCase {
            nzo_id: "nzo_modea_single_first_vol",
            orig_hash: "h_orig_5c",
            sup_hash: "h_sup_5c",
            disk_seed: None,
            orig_files: vec![
                make_file("rel.part1.rar", "af-p1", 2, 1_650_000_000),
                make_file("rel.part2.rar", "af-p2", 2, 1_650_000_000),
                make_file("rel.par2", "af-par", 1, 1_650_000_000),
            ],
            completed: &[1, 2],
            missing_seg: Some((0, 1)),
            sup_files: vec![make_file("rel.part1.rar", "bf-p1", 2, 1_750_000_000)],
            expected_added: 2,
            expected_replaced: &["rel.par2", "rel.part1.rar"],
            expected_files: &[("rel.part1.rar", false), ("rel.part2.rar", true)],
        },
    ];

    for c in cases {
        let work_dir = dir.path().join(c.nzo_id);
        if let Some((fname, bytes)) = c.disk_seed {
            std::fs::create_dir_all(&work_dir).unwrap();
            std::fs::write(work_dir.join(fname), bytes).unwrap();
        }
        let orig = nzb_doc(c.orig_hash, c.orig_files);
        let job = JobRecord::test_failed(c.nzo_id, work_dir, c.orig_hash);
        store.insert_job(&job, &orig).unwrap();
        for &fidx in c.completed {
            mark_file_completed(&store, c.nzo_id, fidx);
        }
        if let Some((fidx, seg_no)) = c.missing_seg {
            store
                .mark_segments_state_batch(c.nzo_id, fidx, &[(seg_no, SegmentState::Missing, 2)])
                .unwrap();
        }

        let sup = nzb_doc(c.sup_hash, c.sup_files);
        let (added, mut replaced) = store.merge_retry_nzb_detailed(c.nzo_id, &sup).unwrap();
        assert_eq!(added, c.expected_added, "case={}", c.nzo_id);
        replaced.sort();
        assert_eq!(replaced, c.expected_replaced, "case={}", c.nzo_id);

        let files = store.get_job_files(c.nzo_id).unwrap();
        let actual: Vec<(&str, bool)> = files
            .iter()
            .map(|f| (f.filename.as_str(), f.completed))
            .collect();
        assert_eq!(actual, c.expected_files, "case={}", c.nzo_id);
    }

    assert_eq!(
        store
            .get_job("nzo_modeb_rar_par2")
            .unwrap()
            .unwrap()
            .content_hash,
        "h_sup_1"
    );
    let obf_files = store.get_job_files("nzo_modeb_obf_magic").unwrap();
    let obf_a = obf_files
        .iter()
        .find(|f| f.filename == "obf_vol_a")
        .unwrap();
    assert_eq!(
        store
            .get_file_segments("nzo_modeb_obf_magic", obf_a.file_index)
            .unwrap()[0]
            .message_id,
        "bo-1-1@ex"
    );
}
