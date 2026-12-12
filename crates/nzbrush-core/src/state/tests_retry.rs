use super::retry_merge::{archive_set_stem, par2_set_stem};
use super::*;
use crate::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
use tempfile::tempdir;

fn make_file(filename: &str, prefix: &str, seg_count: u32, date: i64) -> NzbFile {
    NzbFile {
        poster: "p@ex".into(),
        date,
        subject: format!("\"{filename}\" yEnc (1/{seg_count})"),
        filename: filename.into(),
        groups: vec!["alt.binaries.test".into()],
        segments: (1..=seg_count)
            .map(|n| NzbSegment {
                number: n,
                bytes: 128,
                message_id: format!("{prefix}-{n}@ex"),
            })
            .collect(),
    }
}

fn make_job(
    nzo_id: &str,
    work_dir: PathBuf,
    content_hash: &str,
    password: Option<String>,
    original_filename: Option<String>,
) -> JobRecord {
    JobRecord {
        nzo_id: nzo_id.into(),
        name: nzo_id.into(),
        source: JobSource {
            kind: "upload".into(),
            origin: "orig.nzb".into(),
            original_filename,
        },
        category: "*".into(),
        priority: Priority::Normal,
        pp_level: PostProcessLevel::Unpack,
        script: String::new(),
        password,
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
    }
}

fn mark_file_completed(store: &StateStore, nzo_id: &str, fidx: usize) {
    let segs = store.get_file_segments(nzo_id, fidx).unwrap();
    for s in &segs {
        store
            .mark_segment_verified(nzo_id, fidx, s.seg_number, 0, 120, s.seg_number)
            .unwrap();
    }
    let total = (segs.len() as u64) * 120;
    store
        .update_job_file_meta(nzo_id, fidx, Some(total), None, true)
        .unwrap();
}

#[test]
fn archive_set_stem_and_par2_set_stem_parse_all_families() {
    assert_eq!(archive_set_stem("movie.part1.rar").as_deref(), Some("movie"));
    assert_eq!(archive_set_stem("MOVIE.PART01.RAR").as_deref(), Some("movie"));
    assert_eq!(
        archive_set_stem("sub/dir/Show.S01E02.part003.rar").as_deref(),
        Some("show.s01e02")
    );
    assert_eq!(archive_set_stem("show.s01e01.rar").as_deref(), Some("show.s01e01"));
    assert_eq!(archive_set_stem("show.s01e01.r00").as_deref(), Some("show.s01e01"));
    assert_eq!(archive_set_stem("show.s01e01.r001").as_deref(), Some("show.s01e01"));
    assert_eq!(archive_set_stem("show.s01e01.s12").as_deref(), Some("show.s01e01"));
    assert_eq!(archive_set_stem("show.s01e01.t99").as_deref(), Some("show.s01e01"));
    assert_eq!(archive_set_stem("pack.7z").as_deref(), Some("pack"));
    assert_eq!(archive_set_stem("pack.7z.001").as_deref(), Some("pack"));
    assert_eq!(archive_set_stem("PACK.7Z.012").as_deref(), Some("pack"));
    assert_eq!(archive_set_stem("pack.zip").as_deref(), Some("pack"));
    assert_eq!(archive_set_stem("pack.zip.001").as_deref(), Some("pack"));
    assert_eq!(archive_set_stem("pack.z01").as_deref(), Some("pack"));
    assert_eq!(archive_set_stem("pack.z100").as_deref(), Some("pack"));
    assert_eq!(archive_set_stem("movie.mkv.001").as_deref(), Some("movie.mkv"));
    assert_eq!(archive_set_stem("archive.002").as_deref(), Some("archive"));

    assert_eq!(archive_set_stem("release.nfo"), None);
    assert_eq!(archive_set_stem("movie.mkv"), None);
    assert_eq!(archive_set_stem("payload.bin"), None);
    assert_eq!(archive_set_stem("movie.par2"), None);
    assert_eq!(archive_set_stem("obf_vol_a"), None);
    assert_eq!(archive_set_stem("file.01"), None);
    assert_eq!(archive_set_stem("file.0001"), None);

    assert_eq!(par2_set_stem("movie.par2").as_deref(), Some("movie"));
    assert_eq!(par2_set_stem("MOVIE.VOL00+05.PAR2").as_deref(), Some("movie"));
    assert_eq!(par2_set_stem("movie.vol01-05.par2").as_deref(), Some("movie"));
    assert_eq!(
        par2_set_stem("sub\\movie.part1.rar.par2").as_deref(),
        Some("movie.part1.rar")
    );
    assert_eq!(
        par2_set_stem("movie.part1.rar.vol00+02.par2").as_deref(),
        Some("movie.part1.rar")
    );
    assert_eq!(par2_set_stem("movie.rar"), None);
    assert_eq!(par2_set_stem(".par2"), None);
}

#[test]
fn p1_01a_partial_multi_volume_supplement_preserves_completed_part1() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    // Variant 1: part1 done, part2 & part3 incomplete; retry supplies ONLY part2 + part3.
    {
        let nzo_id = "nzo_p101a_part2_part3";
        let orig = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("movie.part1.rar", "a-p1", 2, 1_650_000_000),
                make_file("movie.part2.rar", "a-p2", 2, 1_650_000_000),
                make_file("movie.part3.rar", "a-p3", 2, 1_650_000_000),
            ],
            content_hash: "h_orig_1a".into(),
        };
        let job = make_job(nzo_id, dir.path().join("w1a"), "h_orig_1a", None, None);
        store.insert_job(&job, &orig).unwrap();
        mark_file_completed(&store, nzo_id, 0);
        store
            .mark_segments_state_batch(nzo_id, 1, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .mark_segments_state_batch(nzo_id, 2, &[(1, SegmentState::Missing, 1)])
            .unwrap();

        let sup = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("movie.part2.rar", "b-p2", 2, 1_750_000_000),
                make_file("movie.part3.rar", "b-p3", 2, 1_750_000_000),
            ],
            content_hash: "h_sup_1a".into(),
        };
        let (added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 4);
        replaced.sort();
        assert_eq!(replaced, vec!["movie.part2.rar", "movie.part3.rar"]);
        let files = store.get_job_files(nzo_id).unwrap();
        assert_eq!(files.len(), 3);
        assert!(files[0].completed, "movie.part1.rar must be preserved");
        assert_eq!(
            store.get_file_segments(nzo_id, 0).unwrap()[0].message_id,
            "a-p1-1@ex"
        );
        assert!(!files[1].completed);
        assert!(!files[2].completed);
    }

    // Variant 2: retry supplies ONLY part2.rar + movie.nfo (plus case-changed PART2.RAR).
    {
        let nzo_id = "nzo_p101a_part2_nfo";
        let orig = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("movie.part1.rar", "a2-p1", 2, 1_650_000_000),
                make_file("movie.part2.rar", "a2-p2", 2, 1_650_000_000),
            ],
            content_hash: "h_orig_1a2".into(),
        };
        let job = make_job(nzo_id, dir.path().join("w1a2"), "h_orig_1a2", None, None);
        store.insert_job(&job, &orig).unwrap();
        mark_file_completed(&store, nzo_id, 0);
        store
            .mark_segments_state_batch(nzo_id, 1, &[(2, SegmentState::Missing, 1)])
            .unwrap();

        let sup = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("MOVIE.PART2.RAR", "b2-p2", 2, 1_750_000_000),
                make_file("movie.nfo", "b2-nfo", 1, 1_750_000_000),
            ],
            content_hash: "h_sup_1a2".into(),
        };
        let (added, replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 3);
        assert_eq!(replaced, vec!["movie.part2.rar"]);
        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(names, vec!["movie.part1.rar", "movie.part2.rar", "movie.nfo"]);
        assert!(files[0].completed, "movie.part1.rar must be preserved");
        assert!(!files[1].completed, "case-changed PART2.RAR must replace in place");
    }
}

#[test]
fn p1_01b_multi_episode_pack_replaces_only_retried_episode() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();
    let nzo_id = "nzo_p101b_multi_ep";

    let orig = NzbDocument {
        meta: Default::default(),
        files: vec![
            make_file("show.s01e01.rar", "ep1-a", 2, 1_650_000_000),
            make_file("show.s01e01.par2", "ep1-par", 1, 1_650_000_000),
            make_file("show.s01e02.part1.rar", "ep2-a1", 2, 1_650_000_000),
            make_file("show.s01e02.part2.rar", "ep2-a2", 2, 1_650_000_000),
            make_file("show.s01e02.par2", "ep2-par-a", 1, 1_650_000_000),
        ],
        content_hash: "h_orig_1b".into(),
    };
    let job = make_job(nzo_id, dir.path().join("w1b"), "h_orig_1b", None, None);
    store.insert_job(&job, &orig).unwrap();
    for fidx in [0usize, 1, 2, 4] {
        mark_file_completed(&store, nzo_id, fidx);
    }
    store
        .mark_segments_state_batch(nzo_id, 3, &[(2, SegmentState::Missing, 1)])
        .unwrap();

    // Retry with ONLY Episode 2 from a new source.
    let sup = NzbDocument {
        meta: Default::default(),
        files: vec![
            make_file("show.s01e02.part1.rar", "ep2-b1", 2, 1_750_000_000),
            make_file("show.s01e02.part2.rar", "ep2-b2", 2, 1_750_000_000),
            make_file("show.s01e02.par2", "ep2-par-b", 1, 1_750_000_000),
        ],
        content_hash: "h_sup_1b".into(),
    };
    let (added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
    assert_eq!(added, 5);
    replaced.sort();
    assert_eq!(
        replaced,
        vec![
            "show.s01e02.par2",
            "show.s01e02.part1.rar",
            "show.s01e02.part2.rar",
        ]
    );

    let files = store.get_job_files(nzo_id).unwrap();
    let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "show.s01e01.rar",
            "show.s01e01.par2",
            "show.s01e02.part1.rar",
            "show.s01e02.part2.rar",
            "show.s01e02.par2",
        ]
    );
    assert!(files[0].completed, "Episode 1 RAR must stay completed");
    assert!(files[1].completed, "Episode 1 PAR2 must stay completed");
    assert!(!files[2].completed && !files[3].completed && !files[4].completed);
}

#[test]
fn p1_02_shared_unrelated_msgid_does_not_block_episode_or_joint_par2_replacement() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    // Case 1: Shared S01E01 + shared release.nfo Message-IDs; S01E02 + S01E02.par2 replaced.
    {
        let nzo_id = "nzo_p102_per_ep_par2";
        let orig = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("show.s01e01.rar", "shared-ep1", 2, 1_650_000_000),
                make_file("release.nfo", "shared-nfo", 1, 1_650_000_000),
                make_file("show.s01e02.part1.rar", "ep2-b-p1", 2, 1_650_000_000),
                make_file("show.s01e02.part2.rar", "ep2-b-p2", 2, 1_650_000_000),
                make_file("show.s01e02.par2", "ep2-b-par", 1, 1_650_000_000),
                make_file("show.s01e02.vol00+02.par2", "ep2-b-vol", 1, 1_650_000_000),
            ],
            content_hash: "h_orig_102".into(),
        };
        let job = make_job(nzo_id, dir.path().join("w102"), "h_orig_102", None, None);
        store.insert_job(&job, &orig).unwrap();
        for fidx in [0usize, 1, 2, 4, 5] {
            mark_file_completed(&store, nzo_id, fidx);
        }
        store
            .mark_segments_state_batch(nzo_id, 3, &[(2, SegmentState::Missing, 1)])
            .unwrap();

        let sup = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("show.s01e01.rar", "shared-ep1", 2, 1_750_000_000),
                make_file("release.nfo", "shared-nfo", 1, 1_750_000_000),
                make_file("show.s01e02.part1.rar", "ep2-c-p1", 2, 1_750_000_000),
                make_file("show.s01e02.part2.rar", "ep2-c-p2", 2, 1_750_000_000),
                make_file("show.s01e02.par2", "ep2-c-par", 1, 1_750_000_000),
            ],
            content_hash: "h_sup_102".into(),
        };
        let (added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 5);
        replaced.sort();
        assert_eq!(
            replaced,
            vec![
                "show.s01e02.par2",
                "show.s01e02.part1.rar",
                "show.s01e02.part2.rar",
                "show.s01e02.vol00+02.par2",
            ]
        );
        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "show.s01e01.rar",
                "release.nfo",
                "show.s01e02.part1.rar",
                "show.s01e02.part2.rar",
                "show.s01e02.par2",
            ]
        );
        assert!(files[0].completed && files[1].completed);
        assert!(!files[2].completed && !files[3].completed && !files[4].completed);
    }

    // Case 2: Joint on-disk PAR2 (`season1.par2`) protecting BOTH S01E01 and S01E02 plus
    // undownloaded `season1.vol00+02.par2` sibling -> evicted when S01E02 is replaced.
    {
        let nzo_id = "nzo_p102_joint_par2";
        let work_dir = dir.path().join("w102_joint");
        std::fs::create_dir_all(&work_dir).unwrap();
        let ep1_path = work_dir.join("show.s01e01.rar");
        let ep2_p1_path = work_dir.join("show.s01e02.part1.rar");
        std::fs::write(&ep1_path, vec![0xAAu8; 512]).unwrap();
        std::fs::write(&ep2_p1_path, vec![0xBBu8; 512]).unwrap();
        let par2_paths = crate::par2::create_par2_set(
            &[ep1_path.clone(), ep2_p1_path.clone()],
            &work_dir,
            "season1",
            256,
            &[(0, 2)],
        )
        .unwrap();
        let index_par2 = par2_paths[0]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        let vol_par2 = par2_paths[1]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        // Remove recovery volume on disk to verify transitive par2_set_stem closure catches it.
        std::fs::remove_file(&par2_paths[1]).unwrap();

        let orig = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("show.s01e01.rar", "j-ep1", 2, 1_650_000_000),
                make_file("show.s01e02.part1.rar", "j-ep2-b1", 2, 1_650_000_000),
                make_file("show.s01e02.part2.rar", "j-ep2-b2", 2, 1_650_000_000),
                make_file(&index_par2, "j-par-b", 1, 1_650_000_000),
                make_file(&vol_par2, "j-vol-b", 1, 1_650_000_000),
            ],
            content_hash: "h_orig_joint".into(),
        };
        let job = make_job(nzo_id, work_dir, "h_orig_joint", None, None);
        store.insert_job(&job, &orig).unwrap();
        for fidx in [0usize, 1, 3] {
            mark_file_completed(&store, nzo_id, fidx);
        }
        store
            .mark_segments_state_batch(nzo_id, 2, &[(2, SegmentState::Missing, 1)])
            .unwrap();

        let sup = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("show.s01e01.rar", "j-ep1", 2, 1_750_000_000),
                make_file("show.s01e02.part1.rar", "j-ep2-c1", 2, 1_750_000_000),
                make_file("show.s01e02.part2.rar", "j-ep2-c2", 2, 1_750_000_000),
                make_file(&index_par2, "j-par-c", 1, 1_750_000_000),
            ],
            content_hash: "h_sup_joint".into(),
        };
        let (added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 5);
        replaced.sort();
        let mut expected = vec![
            index_par2.clone(),
            vol_par2.clone(),
            "show.s01e02.part1.rar".to_string(),
            "show.s01e02.part2.rar".to_string(),
        ];
        expected.sort();
        assert_eq!(replaced, expected);

        let files = store.get_job_files(nzo_id).unwrap();
        assert!(files[0].completed, "show.s01e01.rar must remain completed");
        assert!(
            !files.iter().any(|f| f.filename == vol_par2),
            "undownloaded stale recovery volume must be evicted via transitive stem closure"
        );
    }
}

#[test]
fn p2_01_password_and_nzb_xml_reconciliation_on_full_manual_and_partial_replacement() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    // 1. Auto-password (`oldpass`) updated to `newpass`, nzb_xml updated, indexer_password cleared.
    {
        let nzo_id = "nzo_p201_auto_pw";
        let orig = NzbDocument {
            meta: NzbMeta {
                password: Some("oldpass".into()),
                ..Default::default()
            },
            files: vec![
                make_file("movie.part1.rar", "pw-a1", 2, 1_650_000_000),
                make_file("movie.part2.rar", "pw-a2", 2, 1_650_000_000),
            ],
            content_hash: "h_pw_a".into(),
        };
        let job = make_job(
            nzo_id,
            dir.path().join("wpw1"),
            "h_pw_a",
            Some("oldpass".into()),
            Some("movie.nzb".into()),
        );
        store.insert_job(&job, &orig).unwrap();
        store.set_job_indexer_password(nzo_id, "idxold").unwrap();
        mark_file_completed(&store, nzo_id, 0);

        let sup = NzbDocument {
            meta: NzbMeta {
                password: Some("newpass".into()),
                ..Default::default()
            },
            files: vec![
                make_file("movie.part1.rar", "pw-b1", 2, 1_750_000_000),
                make_file("movie.part2.rar", "pw-b2", 2, 1_750_000_000),
            ],
            content_hash: "h_pw_b".into(),
        };
        store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(
            store.get_job(nzo_id).unwrap().unwrap().password.as_deref(),
            Some("newpass")
        );
        assert_eq!(store.get_job_indexer_password(nzo_id).unwrap(), None);
        let xml = store.get_job_nzb_xml(nzo_id).unwrap().unwrap();
        assert_eq!(
            crate::nzb::extract_nzb_meta_password(&xml).as_deref(),
            Some("newpass")
        );
    }

    // 2. Auto-password (`oldpass`) cleared to None when replacement is unencrypted.
    {
        let nzo_id = "nzo_p201_clear_auto_pw";
        let orig = NzbDocument {
            meta: NzbMeta {
                password: Some("oldpass".into()),
                ..Default::default()
            },
            files: vec![
                make_file("movie.part1.rar", "pwc-a1", 2, 1_650_000_000),
                make_file("movie.part2.rar", "pwc-a2", 2, 1_650_000_000),
            ],
            content_hash: "h_pwc_a".into(),
        };
        let job = make_job(
            nzo_id,
            dir.path().join("wpw2"),
            "h_pwc_a",
            Some("oldpass".into()),
            Some("movie.nzb".into()),
        );
        store.insert_job(&job, &orig).unwrap();
        mark_file_completed(&store, nzo_id, 0);

        let sup = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("movie.part1.rar", "pwc-b1", 2, 1_750_000_000),
                make_file("movie.part2.rar", "pwc-b2", 2, 1_750_000_000),
            ],
            content_hash: "h_pwc_b".into(),
        };
        store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(store.get_job(nzo_id).unwrap().unwrap().password, None);
        let xml = store.get_job_nzb_xml(nzo_id).unwrap().unwrap();
        assert_eq!(crate::nzb::extract_nzb_meta_password(&xml), None);
    }

    // 3. Distinct manual password is preserved while nzb_xml is updated with replacement meta.
    {
        let nzo_id = "nzo_p201_manual_pw";
        let orig = NzbDocument {
            meta: NzbMeta {
                password: Some("oldpass".into()),
                ..Default::default()
            },
            files: vec![
                make_file("movie.part1.rar", "pwm-a1", 2, 1_650_000_000),
                make_file("movie.part2.rar", "pwm-a2", 2, 1_650_000_000),
            ],
            content_hash: "h_pwm_a".into(),
        };
        let job = make_job(
            nzo_id,
            dir.path().join("wpw3"),
            "h_pwm_a",
            Some("user_manual_secret".into()),
            Some("movie.nzb".into()),
        );
        store.insert_job(&job, &orig).unwrap();
        mark_file_completed(&store, nzo_id, 0);

        let sup = NzbDocument {
            meta: NzbMeta {
                password: Some("newpass".into()),
                ..Default::default()
            },
            files: vec![
                make_file("movie.part1.rar", "pwm-b1", 2, 1_750_000_000),
                make_file("movie.part2.rar", "pwm-b2", 2, 1_750_000_000),
            ],
            content_hash: "h_pwm_b".into(),
        };
        store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(
            store.get_job(nzo_id).unwrap().unwrap().password.as_deref(),
            Some("user_manual_secret")
        );
        let xml = store.get_job_nzb_xml(nzo_id).unwrap().unwrap();
        assert_eq!(
            crate::nzb::extract_nzb_meta_password(&xml).as_deref(),
            Some("newpass")
        );
    }

    // 4. Partial replacement keeps `oldpass` in jobs.password for surviving S01E01 while
    //    putting `newpass` in rebuilt jobs.nzb_xml so unpack tries both.
    {
        let nzo_id = "nzo_p201_partial_pw";
        let orig = NzbDocument {
            meta: NzbMeta {
                password: Some("oldpass".into()),
                ..Default::default()
            },
            files: vec![
                make_file("show.s01e01.rar", "pwp-ep1", 2, 1_650_000_000),
                make_file("show.s01e02.part1.rar", "pwp-ep2-a1", 2, 1_650_000_000),
                make_file("show.s01e02.part2.rar", "pwp-ep2-a2", 2, 1_650_000_000),
            ],
            content_hash: "h_pwp_a".into(),
        };
        let job = make_job(
            nzo_id,
            dir.path().join("wpw4"),
            "h_pwp_a",
            Some("oldpass".into()),
            Some("show.nzb".into()),
        );
        store.insert_job(&job, &orig).unwrap();
        mark_file_completed(&store, nzo_id, 0);
        mark_file_completed(&store, nzo_id, 1);

        let sup = NzbDocument {
            meta: NzbMeta {
                password: Some("newpass".into()),
                ..Default::default()
            },
            files: vec![
                make_file("show.s01e02.part1.rar", "pwp-ep2-b1", 2, 1_750_000_000),
                make_file("show.s01e02.part2.rar", "pwp-ep2-b2", 2, 1_750_000_000),
            ],
            content_hash: "h_pwp_b".into(),
        };
        store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(
            store.get_job(nzo_id).unwrap().unwrap().password.as_deref(),
            Some("oldpass"),
            "surviving S01E01 must keep oldpass in jobs.password"
        );
        let xml = store.get_job_nzb_xml(nzo_id).unwrap().unwrap();
        assert_eq!(
            crate::nzb::extract_nzb_meta_password(&xml).as_deref(),
            Some("newpass"),
            "rebuilt nzb_xml must expose newpass for replaced S01E02"
        );
        assert!(xml.contains("show.s01e01.rar") && xml.contains("show.s01e02.part1.rar"));
    }
}
