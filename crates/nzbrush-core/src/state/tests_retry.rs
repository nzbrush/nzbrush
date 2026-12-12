use super::retry_merge::{
    archive_member_key, archive_set_stem, is_deliverable_package_filename, is_sidecar_filename,
    par2_set_stem, ArchiveMemberKey,
};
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
            Some("oldpass"),
            "partial replacement must preserve oldpass in <meta type=\"password\"> for orphan recovery"
        );
        assert_eq!(
            crate::nzb::extract_nzb_meta_passwords(&xml),
            vec!["oldpass".to_string(), "newpass".to_string()],
            "rebuilt nzb_xml must preserve oldpass AND record newpass as retry_password"
        );
        assert!(xml.contains("show.s01e01.rar") && xml.contains("show.s01e02.part1.rar"));
    }
}

#[test]
fn claude_p1_1_all_incomplete_partial_supplement_preserves_remaining_volumes() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();
    let nzo_id = "nzo_claude_p11_all_incomplete";

    let orig = NzbDocument {
        meta: Default::default(),
        files: vec![
            make_file("movie.part1.rar", "inc-a1", 2, 1_650_000_000),
            make_file("movie.part2.rar", "inc-a2", 2, 1_650_000_000),
            make_file("movie.part3.rar", "inc-a3", 2, 1_650_000_000),
            make_file("movie.part4.rar", "inc-a4", 2, 1_650_000_000),
        ],
        content_hash: "h_c_p11".into(),
    };
    let job = make_job(nzo_id, dir.path().join("w_c_p11"), "h_c_p11", None, None);
    store.insert_job(&job, &orig).unwrap();
    // All 4 volumes are incomplete (e.g., failed pre-check before any volume finished).
    for fidx in 0..4usize {
        store
            .mark_segments_state_batch(nzo_id, fidx, &[(1, SegmentState::Missing, 1)])
            .unwrap();
    }

    // Retry with a partial supplement supplying ONLY part1 + part2 (different Message-IDs).
    let sup = NzbDocument {
        meta: Default::default(),
        files: vec![
            make_file("movie.part1.rar", "inc-b1", 2, 1_750_000_000),
            make_file("movie.part2.rar", "inc-b2", 2, 1_750_000_000),
        ],
        content_hash: "h_c_p11_sup".into(),
    };
    let (added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
    assert_eq!(added, 4);
    replaced.sort();
    assert_eq!(
        replaced,
        vec!["movie.part1.rar", "movie.part2.rar"],
        "must NOT evict part3/part4 when all volumes are incomplete"
    );
    let files = store.get_job_files(nzo_id).unwrap();
    let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "movie.part1.rar",
            "movie.part2.rar",
            "movie.part3.rar",
            "movie.part4.rar",
        ]
    );
    assert_eq!(
        store.get_file_segments(nzo_id, 0).unwrap()[0].message_id,
        "inc-b1-1@ex"
    );
    assert_eq!(
        store.get_file_segments(nzo_id, 2).unwrap()[0].message_id,
        "inc-a3-1@ex"
    );
    assert_eq!(
        store.get_file_segments(nzo_id, 3).unwrap()[0].message_id,
        "inc-a4-1@ex"
    );
}

#[test]
fn claude_p3_1_mode_a_case3_updates_jobs_nzb_xml_with_new_msgids() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();
    let nzo_id = "nzo_claude_p31_modea_xml";

    let orig = NzbDocument {
        meta: Default::default(),
        files: vec![
            make_file("movie.part1.rar", "xml-a1", 2, 1_650_000_000),
            make_file("movie.part2.rar", "xml-a2", 2, 1_650_000_000),
            make_file("movie.part3.rar", "xml-a3", 2, 1_650_000_000),
        ],
        content_hash: "h_c_p31".into(),
    };
    let job = make_job(nzo_id, dir.path().join("w_c_p31"), "h_c_p31", None, None);
    store.insert_job(&job, &orig).unwrap();
    mark_file_completed(&store, nzo_id, 0);
    mark_file_completed(&store, nzo_id, 1);
    store
        .mark_segments_state_batch(nzo_id, 2, &[(2, SegmentState::Missing, 1)])
        .unwrap();

    // Mode A Case 3 in-place replacement of incomplete part3.rar only.
    let sup = NzbDocument {
        meta: Default::default(),
        files: vec![make_file("movie.part3.rar", "xml-b3", 2, 1_750_000_000)],
        content_hash: "h_c_p31_sup".into(),
    };
    let (added, replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
    assert_eq!(added, 2);
    assert_eq!(replaced, vec!["movie.part3.rar"]);

    let xml = store.get_job_nzb_xml(nzo_id).unwrap().unwrap();
    assert!(
        xml.contains("xml-b3-1@ex") && xml.contains("xml-b3-2@ex"),
        "jobs.nzb_xml must reflect Mode A Case 3 replacement Message-IDs"
    );
    assert!(
        !xml.contains("xml-a3-1@ex"),
        "jobs.nzb_xml must drop stale part3 Message-IDs"
    );
    assert!(
        xml.contains("xml-a1-1@ex") && xml.contains("xml-a2-1@ex"),
        "jobs.nzb_xml must retain surviving part1/part2 Message-IDs"
    );
}

#[test]
fn archive_member_key_normalizes_zero_padding_and_excludes_deliverables() {
    assert_eq!(
        archive_member_key("movie.part1.rar"),
        ArchiveMemberKey::PartRar {
            stem: "movie".into(),
            num: 1,
        }
    );
    assert_eq!(
        archive_member_key("movie.part1.rar"),
        archive_member_key("movie.part01.rar")
    );
    assert_eq!(
        archive_member_key("movie.part1.rar"),
        archive_member_key("MOVIE.PART001.RAR")
    );
    assert_ne!(
        archive_member_key("movie.part1.rar"),
        archive_member_key("movie.part2.rar")
    );
    assert_eq!(
        archive_member_key("movie.r00"),
        archive_member_key("movie.r000")
    );
    assert_eq!(
        archive_member_key("pack.7z.001"),
        archive_member_key("pack.7z.1")
    );
    assert_eq!(
        archive_member_key("pack.zip.001"),
        archive_member_key("pack.zip.1")
    );
    assert_eq!(
        archive_member_key("pack.z01"),
        archive_member_key("pack.z001")
    );
    assert_eq!(
        archive_member_key("archive.001"),
        archive_member_key("ARCHIVE.001")
    );
    assert!(matches!(
        archive_member_key("archive.001"),
        ArchiveMemberKey::NumericSplit { num: 1, .. }
    ));
    assert!(matches!(
        archive_member_key("file.01"),
        ArchiveMemberKey::Exact(_)
    ));
    assert!(matches!(
        archive_member_key("file.0001"),
        ArchiveMemberKey::Exact(_)
    ));
    assert!(matches!(
        archive_member_key("Movie.2026"),
        ArchiveMemberKey::Exact(_)
    ));

    for deliverable in ["comic.cbz", "comic.cbr", "book.epub", "app.apk", "sheet.xlsx"] {
        assert!(is_deliverable_package_filename(deliverable));
        assert!(matches!(
            archive_member_key(deliverable),
            ArchiveMemberKey::Exact(_)
        ));
    }
    assert!(!is_deliverable_package_filename("movie.part01.rar"));
    assert!(!is_deliverable_package_filename("comic.cbz.001"));
}

#[test]
fn round6_p1_01a_direct_posted_non_archive_evicts_stale_par2() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    // Case 1: Direct-posted movie.mkv + same-named PAR2 retried WITH new PAR2.
    {
        let nzo_id = "nzo_r6_p101a_with_par2";
        let orig = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("movie.mkv", "v1-mkv", 2, 1_650_000_000),
                make_file("movie.par2", "v1-par", 1, 1_650_000_000),
                make_file("movie.vol00+05.par2", "v1-vol", 1, 1_650_000_000),
            ],
            content_hash: "h_r6_1a_1".into(),
        };
        let job = make_job(nzo_id, dir.path().join("w_r6_1a_1"), "h_r6_1a_1", None, None);
        store.insert_job(&job, &orig).unwrap();
        store
            .mark_segments_state_batch(nzo_id, 0, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        mark_file_completed(&store, nzo_id, 1);
        mark_file_completed(&store, nzo_id, 2);

        let sup = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("movie.mkv", "v2-mkv", 2, 1_750_000_000),
                make_file("movie.par2", "v2-par", 1, 1_750_000_000),
            ],
            content_hash: "h_r6_1a_1_sup".into(),
        };
        let (added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 3);
        replaced.sort();
        assert_eq!(
            replaced,
            vec!["movie.mkv", "movie.par2", "movie.vol00+05.par2"]
        );
        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(names, vec!["movie.mkv", "movie.par2"]);
        assert!(files.iter().all(|f| !f.completed));
    }

    // Case 2: Direct-posted movie.mkv + same-named PAR2 retried WITHOUT PAR2.
    {
        let nzo_id = "nzo_r6_p101a_no_par2";
        let orig = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("movie.mkv", "v1b-mkv", 2, 1_650_000_000),
                make_file("movie.par2", "v1b-par", 1, 1_650_000_000),
                make_file("movie.vol00+05.par2", "v1b-vol", 1, 1_650_000_000),
            ],
            content_hash: "h_r6_1a_2".into(),
        };
        let job = make_job(nzo_id, dir.path().join("w_r6_1a_2"), "h_r6_1a_2", None, None);
        store.insert_job(&job, &orig).unwrap();
        store
            .mark_segments_state_batch(nzo_id, 0, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        mark_file_completed(&store, nzo_id, 1);
        mark_file_completed(&store, nzo_id, 2);

        let sup = NzbDocument {
            meta: Default::default(),
            files: vec![make_file("movie.mkv", "v2b-mkv", 2, 1_750_000_000)],
            content_hash: "h_r6_1a_2_sup".into(),
        };
        let (added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 2);
        replaced.sort();
        assert_eq!(
            replaced,
            vec!["movie.mkv", "movie.par2", "movie.vol00+05.par2"]
        );
        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(names, vec!["movie.mkv"]);
        let xml = store.get_job_nzb_xml(nzo_id).unwrap().unwrap();
        assert!(!xml.contains("movie.par2"), "rebuilt nzb_xml must drop stale PAR2");
    }

    // Case 3: Independently named on-disk `check.par2` protecting `movie.mkv` + undownloaded
    //         `check.vol00+02.par2` sibling -> both evicted when `movie.mkv` is replaced.
    {
        let nzo_id = "nzo_r6_p101a_indep_par2";
        let work_dir = dir.path().join("w_r6_1a_3");
        std::fs::create_dir_all(&work_dir).unwrap();
        let mkv_path = work_dir.join("movie.mkv");
        std::fs::write(&mkv_path, vec![0x42u8; 1024]).unwrap();
        let par2_paths = crate::par2::create_par2_set(
            std::slice::from_ref(&mkv_path),
            &work_dir,
            "check",
            256,
            &[(0, 2)],
        )
        .unwrap();
        let idx_name = par2_paths[0].file_name().unwrap().to_string_lossy().to_string();
        let vol_name = par2_paths[1].file_name().unwrap().to_string_lossy().to_string();
        std::fs::remove_file(&par2_paths[1]).unwrap();

        let orig = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("movie.mkv", "v1c-mkv", 2, 1_650_000_000),
                make_file(&idx_name, "v1c-par", 1, 1_650_000_000),
                make_file(&vol_name, "v1c-vol", 1, 1_650_000_000),
            ],
            content_hash: "h_r6_1a_3".into(),
        };
        let job = make_job(nzo_id, work_dir, "h_r6_1a_3", None, None);
        store.insert_job(&job, &orig).unwrap();
        store
            .mark_segments_state_batch(nzo_id, 0, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        mark_file_completed(&store, nzo_id, 1);

        let sup = NzbDocument {
            meta: Default::default(),
            files: vec![make_file("movie.mkv", "v2c-mkv", 2, 1_750_000_000)],
            content_hash: "h_r6_1a_3_sup".into(),
        };
        let (added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 2);
        replaced.sort();
        let mut expected = vec!["movie.mkv".to_string(), idx_name, vol_name];
        expected.sort();
        assert_eq!(replaced, expected);
        let files = store.get_job_files(nzo_id).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].filename, "movie.mkv");
    }

    // Case 4: Same-source guard preserves existing PAR2 set when incoming PAR2 shares a Message-ID.
    {
        let nzo_id = "nzo_r6_p101a_same_src_par2";
        let orig = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("movie.mkv", "v1d-mkv", 2, 1_650_000_000),
                make_file("movie.par2", "shared-par", 1, 1_650_000_000),
                make_file("movie.vol00+05.par2", "shared-vol", 1, 1_650_000_000),
            ],
            content_hash: "h_r6_1a_4".into(),
        };
        let job = make_job(nzo_id, dir.path().join("w_r6_1a_4"), "h_r6_1a_4", None, None);
        store.insert_job(&job, &orig).unwrap();
        store
            .mark_segments_state_batch(nzo_id, 0, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        mark_file_completed(&store, nzo_id, 1);
        mark_file_completed(&store, nzo_id, 2);

        let sup = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("movie.mkv", "v2d-mkv", 2, 1_750_000_000),
                make_file("movie.par2", "shared-par", 1, 1_750_000_000),
            ],
            content_hash: "h_r6_1a_4_sup".into(),
        };
        let (added, replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 2);
        assert_eq!(replaced, vec!["movie.mkv"]);
        let files = store.get_job_files(nzo_id).unwrap();
        assert_eq!(files.len(), 3);
        assert!(files[1].completed && files[2].completed);
    }
}

#[test]
fn round6_p1_01b_shared_part1_msgid_replaces_part2_and_evicts_stale_par2() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();
    let nzo_id = "nzo_r6_p101b_shared_p1";

    let orig = NzbDocument {
        meta: Default::default(),
        files: vec![
            make_file("movie.part1.rar", "shared-p1", 2, 1_650_000_000),
            make_file("movie.part2.rar", "v1-p2", 2, 1_650_000_000),
            make_file("movie.par2", "v1-par", 1, 1_650_000_000),
            make_file("movie.vol00+05.par2", "v1-vol", 1, 1_650_000_000),
        ],
        content_hash: "h_r6_1b".into(),
    };
    let job = make_job(nzo_id, dir.path().join("w_r6_1b"), "h_r6_1b", None, None);
    store.insert_job(&job, &orig).unwrap();
    mark_file_completed(&store, nzo_id, 0);
    store
        .mark_segments_state_batch(nzo_id, 1, &[(2, SegmentState::Missing, 1)])
        .unwrap();
    mark_file_completed(&store, nzo_id, 2);
    mark_file_completed(&store, nzo_id, 3);

    let sup = NzbDocument {
        meta: Default::default(),
        files: vec![
            make_file("movie.part1.rar", "shared-p1", 2, 1_750_000_000),
            make_file("movie.part2.rar", "v2-p2", 2, 1_750_000_000),
        ],
        content_hash: "h_r6_1b_sup".into(),
    };
    let (added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
    assert_eq!(added, 2);
    replaced.sort();
    assert_eq!(
        replaced,
        vec!["movie.par2", "movie.part2.rar", "movie.vol00+05.par2"]
    );
    let files = store.get_job_files(nzo_id).unwrap();
    let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
    assert_eq!(names, vec!["movie.part1.rar", "movie.part2.rar"]);
    assert!(files[0].completed, "shared part1.rar must stay completed");
    assert!(!files[1].completed, "part2.rar must be replaced");
}

#[test]
fn round6_p1_02_independent_extensionless_rars_and_cbz_preserve_untouched_siblings() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    // Case A: Two independent extensionless RARs + episode2.par2.
    {
        let nzo_id = "nzo_r6_p102_extless";
        let work_dir = dir.path().join("w_r6_102a");
        std::fs::create_dir_all(&work_dir).unwrap();
        let ep1_name = "ab8cf7440c63eb7e291f1";
        let ep2_name = "ab8cf7440c63eb7e291f2";
        std::fs::write(work_dir.join(ep1_name), b"Rar!\x1a\x07\x00ep1_archive_data").unwrap();
        let ep2_path = work_dir.join(ep2_name);
        std::fs::write(&ep2_path, b"Rar!\x1a\x07\x00ep2_partial_data").unwrap();
        let par2_paths = crate::par2::create_par2_set(
            std::slice::from_ref(&ep2_path),
            &work_dir,
            "episode2",
            256,
            &[(0, 2)],
        )
        .unwrap();
        let ep2_par2 = par2_paths[0].file_name().unwrap().to_string_lossy().to_string();

        let orig = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file(ep1_name, "ep1-a", 2, 1_650_000_000),
                make_file(ep2_name, "ep2-a", 2, 1_650_000_000),
                make_file(&ep2_par2, "ep2-par-a", 1, 1_650_000_000),
            ],
            content_hash: "h_r6_102a".into(),
        };
        let job = make_job(nzo_id, work_dir, "h_r6_102a", None, None);
        store.insert_job(&job, &orig).unwrap();
        mark_file_completed(&store, nzo_id, 0);
        store
            .mark_segments_state_batch(nzo_id, 1, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        mark_file_completed(&store, nzo_id, 2);

        let sup = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file(ep2_name, "ep2-b", 2, 1_750_000_000),
                make_file(&ep2_par2, "ep2-par-b", 1, 1_750_000_000),
            ],
            content_hash: "h_r6_102a_sup".into(),
        };
        let (added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 3);
        replaced.sort();
        let mut expected = vec![ep2_name.to_string(), ep2_par2.clone()];
        expected.sort();
        assert_eq!(replaced, expected, "ep1 must NOT be evicted");

        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(names, vec![ep1_name, ep2_name, ep2_par2.as_str()]);
        assert!(files[0].completed, "independent ep1 RAR must stay completed");
        assert!(!files[1].completed && !files[2].completed);
    }

    // Case B: Two deliverable `.cbz` files (ZIP magic on disk) + `book2.par2`.
    {
        let nzo_id = "nzo_r6_p102_cbz";
        let work_dir = dir.path().join("w_r6_102b");
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::write(work_dir.join("book1.cbz"), b"PK\x03\x04comic_book_1").unwrap();
        std::fs::write(work_dir.join("book2.cbz"), b"PK\x03\x04comic_book_2").unwrap();

        let orig = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("book1.cbz", "bk1-a", 2, 1_650_000_000),
                make_file("book2.cbz", "bk2-a", 2, 1_650_000_000),
                make_file("book2.par2", "bk2-par-a", 1, 1_650_000_000),
            ],
            content_hash: "h_r6_102b".into(),
        };
        let job = make_job(nzo_id, work_dir, "h_r6_102b", None, None);
        store.insert_job(&job, &orig).unwrap();
        mark_file_completed(&store, nzo_id, 0);
        store
            .mark_segments_state_batch(nzo_id, 1, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        mark_file_completed(&store, nzo_id, 2);

        let sup = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("book2.cbz", "bk2-b", 2, 1_750_000_000),
                make_file("book2.par2", "bk2-par-b", 1, 1_750_000_000),
            ],
            content_hash: "h_r6_102b_sup".into(),
        };
        let (added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 3);
        replaced.sort();
        assert_eq!(replaced, vec!["book2.cbz", "book2.par2"]);

        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(names, vec!["book1.cbz", "book2.cbz", "book2.par2"]);
        assert!(files[0].completed, "untouched book1.cbz must stay completed");
        assert!(!files[1].completed && !files[2].completed);
    }
}

#[test]
fn round6_p2_01_par2_overlap_preserves_completed_part1_and_replaces_part2_and_par2() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();
    let nzo_id = "nzo_r6_p201_sup_par2";

    let orig = NzbDocument {
        meta: Default::default(),
        files: vec![
            make_file("movie.part1.rar", "p201-a1", 2, 1_650_000_000),
            make_file("movie.part2.rar", "p201-a2", 2, 1_650_000_000),
            make_file("movie.par2", "p201-apar", 1, 1_650_000_000),
            make_file("movie.vol00+05.par2", "p201-avol", 1, 1_650_000_000),
        ],
        content_hash: "h_r6_201".into(),
    };
    let job = make_job(nzo_id, dir.path().join("w_r6_201"), "h_r6_201", None, None);
    store.insert_job(&job, &orig).unwrap();
    mark_file_completed(&store, nzo_id, 0);
    store
        .mark_segments_state_batch(nzo_id, 1, &[(2, SegmentState::Missing, 1)])
        .unwrap();
    mark_file_completed(&store, nzo_id, 2);
    mark_file_completed(&store, nzo_id, 3);

    // Supplement supplies ONLY part2.rar + re-posted movie.par2 + movie.vol00+05.par2.
    let sup = NzbDocument {
        meta: Default::default(),
        files: vec![
            make_file("movie.part2.rar", "p201-b2", 2, 1_750_000_000),
            make_file("movie.par2", "p201-bpar", 1, 1_750_000_000),
            make_file("movie.vol00+05.par2", "p201-bvol", 1, 1_750_000_000),
        ],
        content_hash: "h_r6_201_sup".into(),
    };
    let (added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
    assert_eq!(added, 4);
    replaced.sort();
    assert_eq!(
        replaced,
        vec!["movie.par2", "movie.part2.rar", "movie.vol00+05.par2"]
    );
    let files = store.get_job_files(nzo_id).unwrap();
    let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "movie.part1.rar",
            "movie.part2.rar",
            "movie.par2",
            "movie.vol00+05.par2",
        ]
    );
    assert!(files[0].completed, "completed movie.part1.rar must be preserved");
    assert!(!files[1].completed && !files[2].completed && !files[3].completed);
}

#[test]
fn round6_p2_02_zero_padding_change_evicts_old_volumes_cleanly() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    // Case A: Full replacement movie.part1.rar + movie.part2.rar -> movie.part01.rar + movie.part02.rar.
    {
        let nzo_id = "nzo_r6_p202_full";
        let orig = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("movie.part1.rar", "zp-a1", 2, 1_650_000_000),
                make_file("movie.part2.rar", "zp-a2", 2, 1_650_000_000),
            ],
            content_hash: "h_r6_202a".into(),
        };
        let job = make_job(nzo_id, dir.path().join("w_r6_202a"), "h_r6_202a", None, None);
        store.insert_job(&job, &orig).unwrap();
        mark_file_completed(&store, nzo_id, 0);
        store
            .mark_segments_state_batch(nzo_id, 1, &[(2, SegmentState::Missing, 1)])
            .unwrap();

        let sup = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("movie.part01.rar", "zp-b1", 2, 1_750_000_000),
                make_file("movie.part02.rar", "zp-b2", 2, 1_750_000_000),
            ],
            content_hash: "h_r6_202a_sup".into(),
        };
        let (added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 4);
        replaced.sort();
        assert_eq!(replaced, vec!["movie.part1.rar", "movie.part2.rar"]);
        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(names, vec!["movie.part01.rar", "movie.part02.rar"]);
    }

    // Case B: Mode A single-volume supplement movie.part2.rar -> movie.part02.rar.
    {
        let nzo_id = "nzo_r6_p202_modea";
        let orig = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("movie.part1.rar", "zpm-a1", 2, 1_650_000_000),
                make_file("movie.part2.rar", "zpm-a2", 2, 1_650_000_000),
            ],
            content_hash: "h_r6_202b".into(),
        };
        let job = make_job(nzo_id, dir.path().join("w_r6_202b"), "h_r6_202b", None, None);
        store.insert_job(&job, &orig).unwrap();
        mark_file_completed(&store, nzo_id, 0);
        store
            .mark_segments_state_batch(nzo_id, 1, &[(2, SegmentState::Missing, 1)])
            .unwrap();

        let sup = NzbDocument {
            meta: Default::default(),
            files: vec![make_file("movie.part02.rar", "zpm-b2", 2, 1_750_000_000)],
            content_hash: "h_r6_202b_sup".into(),
        };
        let (added, replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 2);
        assert_eq!(replaced, vec!["movie.part2.rar"]);
        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(names, vec!["movie.part1.rar", "movie.part02.rar"]);
        assert!(files[0].completed, "movie.part1.rar must stay completed");
        assert!(!files[1].completed, "movie.part02.rar must be pending");
    }
}

#[test]
fn p3_1_sidecar_replacement_does_not_evict_release_par2_by_stem() {
    assert!(is_sidecar_filename("movie.nfo"));
    assert!(is_sidecar_filename("SUB/MOVIE.SRT"));
    assert!(is_sidecar_filename("release.sha256"));
    assert!(!is_sidecar_filename("movie.mkv"));
    assert!(!is_sidecar_filename("movie.part01.rar"));

    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    // Case A: Replacing incomplete `movie.nfo` must NOT evict `movie.par2` / `movie.vol00+01.par2`.
    {
        let nzo_id = "nzo_p3_1_sidecar_keeps_par2";
        let orig = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("movie.part01.rar", "p31-a1", 2, 1_650_000_000),
                make_file("movie.part02.rar", "p31-a2", 2, 1_650_000_000),
                make_file("movie.nfo", "p31-anfo", 2, 1_650_000_000),
                make_file("movie.par2", "p31-apar", 1, 1_650_000_000),
                make_file("movie.vol00+01.par2", "p31-avol", 1, 1_650_000_000),
            ],
            content_hash: "h_p31_a".into(),
        };
        let job = make_job(nzo_id, dir.path().join("w_p31_a"), "h_p31_a", None, None);
        store.insert_job(&job, &orig).unwrap();
        mark_file_completed(&store, nzo_id, 0);
        store
            .mark_segments_state_batch(nzo_id, 1, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .mark_segments_state_batch(nzo_id, 2, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        mark_file_completed(&store, nzo_id, 3);
        mark_file_completed(&store, nzo_id, 4);

        let sup = NzbDocument {
            meta: Default::default(),
            files: vec![make_file("movie.nfo", "p31-bnfo", 2, 1_750_000_000)],
            content_hash: "h_p31_a_sup".into(),
        };
        let (added, replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 2);
        assert_eq!(
            replaced,
            vec!["movie.nfo"],
            "replacing movie.nfo must NOT evict movie.par2 or movie.vol00+01.par2"
        );
        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "movie.part01.rar",
                "movie.part02.rar",
                "movie.nfo",
                "movie.par2",
                "movie.vol00+01.par2",
            ]
        );
        assert!(files[3].completed && files[4].completed);
    }

    // Case B: If a PAR2 is literally named `movie.nfo.par2` (exact filename match), it IS evicted.
    {
        let nzo_id = "nzo_p3_1_exact_sidecar_par2";
        let orig = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("movie.nfo", "p31b-anfo", 2, 1_650_000_000),
                make_file("movie.nfo.par2", "p31b-apar", 1, 1_650_000_000),
            ],
            content_hash: "h_p31_b".into(),
        };
        let job = make_job(nzo_id, dir.path().join("w_p31_b"), "h_p31_b", None, None);
        store.insert_job(&job, &orig).unwrap();
        store
            .mark_segments_state_batch(nzo_id, 0, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        mark_file_completed(&store, nzo_id, 1);

        let sup = NzbDocument {
            meta: Default::default(),
            files: vec![make_file("movie.nfo", "p31b-bnfo", 2, 1_750_000_000)],
            content_hash: "h_p31_b_sup".into(),
        };
        let (_added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        replaced.sort();
        assert_eq!(replaced, vec!["movie.nfo", "movie.nfo.par2"]);
    }

    // Case C: If on-disk PAR2 FileDesc literally protects `movie.nfo`, it IS evicted.
    {
        let nzo_id = "nzo_p3_1_disk_par2_protects_nfo";
        let work_dir = dir.path().join("w_p31_c");
        std::fs::create_dir_all(&work_dir).unwrap();
        let nfo_path = work_dir.join("movie.nfo");
        std::fs::write(&nfo_path, vec![b'A'; 512]).unwrap();
        let par2_paths = crate::par2::create_par2_set(
            std::slice::from_ref(&nfo_path),
            &work_dir,
            "movie",
            256,
            &[(0, 1)],
        )
        .unwrap();
        let idx_name = par2_paths[0].file_name().unwrap().to_string_lossy().to_string();
        let orig = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("movie.nfo", "p31c-anfo", 2, 1_650_000_000),
                make_file(&idx_name, "p31c-apar", 1, 1_650_000_000),
            ],
            content_hash: "h_p31_c".into(),
        };
        let job = make_job(nzo_id, work_dir, "h_p31_c", None, None);
        store.insert_job(&job, &orig).unwrap();
        store
            .mark_segments_state_batch(nzo_id, 0, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        mark_file_completed(&store, nzo_id, 1);

        let sup = NzbDocument {
            meta: Default::default(),
            files: vec![make_file("movie.nfo", "p31c-bnfo", 2, 1_750_000_000)],
            content_hash: "h_p31_c_sup".into(),
        };
        let (_added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        replaced.sort();
        assert_eq!(replaced, vec!["movie.nfo", "movie.par2"]);
    }
}

#[test]
fn p3_2_password_only_supplemental_retry_rebuilds_nzb_xml() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();
    let nzo_id = "nzo_p3_2_pw_only";

    let orig = NzbDocument {
        meta: NzbMeta {
            password: Some("OLDPW".into()),
            ..Default::default()
        },
        files: vec![make_file("secret.rar", "p32-same", 2, 1_650_000_000)],
        content_hash: "h_p32".into(),
    };
    let job = make_job(
        nzo_id,
        dir.path().join("w_p32"),
        "h_p32",
        Some("OLDPW".into()),
        Some("secret.nzb".into()),
    );
    store.insert_job(&job, &orig).unwrap();
    mark_file_completed(&store, nzo_id, 0);

    // Supplemental NZB has identical Message-IDs, differing ONLY in `<meta type="password">`.
    let sup1 = NzbDocument {
        meta: NzbMeta {
            password: Some("NEWPW".into()),
            ..Default::default()
        },
        files: vec![make_file("secret.rar", "p32-same", 2, 1_650_000_000)],
        content_hash: "h_p32".into(),
    };
    let (added, replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup1).unwrap();
    assert_eq!(added, 0);
    assert!(replaced.is_empty());
    let xml1 = store.get_job_nzb_xml(nzo_id).unwrap().unwrap();
    assert_eq!(
        crate::nzb::extract_nzb_meta_passwords(&xml1),
        vec!["OLDPW".to_string(), "NEWPW".to_string()],
        "password-only retry must rebuild jobs.nzb_xml and record NEWPW"
    );

    // A second password-only retry appends NEWPW2 without losing OLDPW or NEWPW.
    let sup2 = NzbDocument {
        meta: NzbMeta {
            password: Some("NEWPW2".into()),
            ..Default::default()
        },
        files: vec![make_file("secret.rar", "p32-same", 2, 1_650_000_000)],
        content_hash: "h_p32".into(),
    };
    let (added2, replaced2) = store.merge_retry_nzb_detailed(nzo_id, &sup2).unwrap();
    assert_eq!(added2, 0);
    assert!(replaced2.is_empty());
    let xml2 = store.get_job_nzb_xml(nzo_id).unwrap().unwrap();
    assert_eq!(
        crate::nzb::extract_nzb_meta_passwords(&xml2),
        vec![
            "OLDPW".to_string(),
            "NEWPW".to_string(),
            "NEWPW2".to_string()
        ]
    );
}

#[test]
fn p3_4_retry_passwords_preserve_whitespace_deterministic_order_and_do_not_overwrite() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();
    let nzo_id = "nzo_p3_4_ws_order";

    let orig = NzbDocument {
        meta: NzbMeta {
            password: Some(" pass 0 ".into()),
            ..Default::default()
        },
        files: vec![make_file("pack.rar", "p34-same", 2, 1_650_000_000)],
        content_hash: "h_p34".into(),
    };
    let job = make_job(
        nzo_id,
        dir.path().join("w_p34"),
        "h_p34",
        Some(" pass 0 ".into()),
        Some("pack.nzb".into()),
    );
    store.insert_job(&job, &orig).unwrap();
    mark_file_completed(&store, nzo_id, 0);

    // Add 10 distinct retry passwords with leading/trailing spaces across successive rebuilds.
    let mut expected = vec![" pass 0 ".to_string()];
    for i in 1..=10usize {
        let pw = format!(" pass {i} ");
        expected.push(pw.clone());
        let sup = NzbDocument {
            meta: NzbMeta {
                password: Some(pw),
                ..Default::default()
            },
            files: vec![make_file("pack.rar", "p34-same", 2, 1_650_000_000)],
            content_hash: "h_p34".into(),
        };
        store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
    }

    let xml = store.get_job_nzb_xml(nzo_id).unwrap().unwrap();
    assert_eq!(crate::nzb::extract_nzb_meta_passwords(&xml), expected);

    // Round-trip via parse_nzb -> to_xml must preserve whitespace AND deterministic natural order.
    let reparsed = crate::nzb::parse_nzb(xml.as_bytes(), true).unwrap().document;
    assert_eq!(
        reparsed.meta.extra.get("retry_password").map(String::as_str),
        Some(" pass 1 ")
    );
    assert_eq!(
        reparsed
            .meta
            .extra
            .get("retry_password_10")
            .map(String::as_str),
        Some(" pass 10 ")
    );
    let xml_roundtrip = reparsed.to_xml();
    assert_eq!(xml_roundtrip, xml, "to_xml() must be deterministic across round-trips");
    let pos_2 = xml_roundtrip.find("type=\"retry_password_2\"").unwrap();
    let pos_10 = xml_roundtrip.find("type=\"retry_password_10\"").unwrap();
    assert!(
        pos_2 < pos_10,
        "retry_password_2 must be emitted before retry_password_10"
    );

    // Incoming supplemental NZB with its own `extra["retry_password"]` must NOT overwrite
    // existing `retry_password` (`" pass 1 "`); instead it appends distinct values.
    let mut sup_extra = std::collections::HashMap::new();
    sup_extra.insert("retry_password".to_string(), " incoming A ".to_string());
    sup_extra.insert("retry_password_2".to_string(), " pass 1 ".to_string()); // duplicate
    let sup_with_extra = NzbDocument {
        meta: NzbMeta {
            extra: sup_extra,
            ..Default::default()
        },
        files: vec![make_file("pack.rar", "p34-same", 2, 1_650_000_000)],
        content_hash: "h_p34".into(),
    };
    store
        .merge_retry_nzb_detailed(nzo_id, &sup_with_extra)
        .unwrap();
    expected.push(" incoming A ".to_string());
    let xml_after = store.get_job_nzb_xml(nzo_id).unwrap().unwrap();
    assert_eq!(
        crate::nzb::extract_nzb_meta_passwords(&xml_after),
        expected,
        "incoming retry_password extra must append without overwriting existing retry_password"
    );
}

#[test]
fn p2_direct_posted_multifile_within_10pct_replaces_completed_file_and_evicts_par2() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    let make_sized_file = |filename: &str, prefix: &str, seg_bytes: &[u64], date: i64| NzbFile {
        poster: "p@ex".into(),
        date,
        subject: format!("\"{filename}\" yEnc (1/{})", seg_bytes.len()),
        filename: filename.into(),
        groups: vec!["alt.binaries.test".into()],
        segments: seg_bytes
            .iter()
            .enumerate()
            .map(|(i, &bytes)| NzbSegment {
                number: (i + 1) as u32,
                bytes,
                message_id: format!("{prefix}-{}@ex", i + 1),
            })
            .collect(),
    };

    // Subcase 1: Direct-posted multi-file without PAR2.
    // V1 `movie.mkv` (65,536 B, completed) + `sample.mkv` (4,096 B, incomplete) retried with
    // incompatible V2 `movie.mkv` (64,000 B, within 10%) + `sample.mkv` (4,096 B).
    {
        let nzo_id = "nzo_p2_direct_no_par2";
        let orig = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_sized_file("movie.mkv", "v1-mkv", &[32_768, 32_768], 1_650_000_000),
                make_sized_file("sample.mkv", "v1-smp", &[2_048, 2_048], 1_650_000_000),
            ],
            content_hash: "h_p2_1_orig".into(),
        };
        let job = make_job(nzo_id, dir.path().join("w_p2_1"), "h_p2_1_orig", None, None);
        store.insert_job(&job, &orig).unwrap();
        mark_file_completed(&store, nzo_id, 0);
        store.mark_segment_verified(nzo_id, 1, 1, 0, 2_048, 11).unwrap();
        store
            .mark_segments_state_batch(nzo_id, 1, &[(2, SegmentState::Missing, 1)])
            .unwrap();

        let sup = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_sized_file("movie.mkv", "v2-mkv", &[32_000, 32_000], 1_750_000_000),
                make_sized_file("sample.mkv", "v2-smp", &[2_048, 2_048], 1_750_000_000),
            ],
            content_hash: "h_p2_1_sup".into(),
        };
        let (added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 4);
        replaced.sort();
        assert_eq!(replaced, vec!["movie.mkv", "sample.mkv"]);

        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(names, vec!["movie.mkv", "sample.mkv"]);
        assert!(files.iter().all(|f| !f.completed));
        let mkv_segs = store.get_file_segments(nzo_id, 0).unwrap();
        assert_eq!(mkv_segs[0].message_id, "v2-mkv-1@ex");
        assert_eq!(mkv_segs[1].message_id, "v2-mkv-2@ex");
        assert!(mkv_segs.iter().all(|s| s.state == SegmentState::Pending));
        let smp_segs = store.get_file_segments(nzo_id, 1).unwrap();
        assert_eq!(smp_segs[0].message_id, "v2-smp-1@ex");
        assert_eq!(smp_segs[1].message_id, "v2-smp-2@ex");
        assert!(smp_segs.iter().all(|s| s.state == SegmentState::Pending));
        assert_eq!(store.get_job(nzo_id).unwrap().unwrap().bytes_downloaded, 0);
    }

    // Subcase 2: Direct-posted multi-file with stem-matched V1 `movie.par2` retried WITHOUT PAR2.
    {
        let nzo_id = "nzo_p2_direct_movie_par2";
        let orig = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_sized_file("movie.mkv", "v1m-mkv", &[32_768, 32_768], 1_650_000_000),
                make_sized_file("sample.mkv", "v1m-smp", &[2_048, 2_048], 1_650_000_000),
                make_file("movie.par2", "v1m-par", 1, 1_650_000_000),
                make_file("movie.vol00+02.par2", "v1m-vol", 1, 1_650_000_000),
            ],
            content_hash: "h_p2_2_orig".into(),
        };
        let job = make_job(nzo_id, dir.path().join("w_p2_2"), "h_p2_2_orig", None, None);
        store.insert_job(&job, &orig).unwrap();
        mark_file_completed(&store, nzo_id, 0);
        store.mark_segment_verified(nzo_id, 1, 1, 0, 2_048, 11).unwrap();
        store
            .mark_segments_state_batch(nzo_id, 1, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        mark_file_completed(&store, nzo_id, 2);
        mark_file_completed(&store, nzo_id, 3);

        let sup = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_sized_file("movie.mkv", "v2m-mkv", &[32_000, 32_000], 1_750_000_000),
                make_sized_file("sample.mkv", "v2m-smp", &[2_048, 2_048], 1_750_000_000),
            ],
            content_hash: "h_p2_2_sup".into(),
        };
        let (added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 4);
        replaced.sort();
        assert_eq!(
            replaced,
            vec!["movie.mkv", "movie.par2", "movie.vol00+02.par2", "sample.mkv"]
        );
        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(names, vec!["movie.mkv", "sample.mkv"]);
        assert!(files.iter().all(|f| !f.completed));
        assert_eq!(store.get_job(nzo_id).unwrap().unwrap().bytes_downloaded, 0);
    }

    // Subcase 3: Direct-posted multi-file with independently named on-disk `release.par2`
    // protecting V1 `movie.mkv` (65,536 B, completed) + `sample.mkv` (4,096 B, incomplete),
    // retried with V2 `movie.mkv` (64,000 B, within 10%) + `sample.mkv` + V2 `release.par2`.
    {
        let nzo_id = "nzo_p2_direct_release_par2";
        let work_dir = dir.path().join("w_p2_3");
        std::fs::create_dir_all(&work_dir).unwrap();
        let mkv_path = work_dir.join("movie.mkv");
        let smp_path = work_dir.join("sample.mkv");
        std::fs::write(&mkv_path, vec![0x31u8; 65_536]).unwrap();
        std::fs::write(&smp_path, vec![0x41u8; 4_096]).unwrap();
        let par2_paths = crate::par2::create_par2_set(
            &[mkv_path, smp_path],
            &work_dir,
            "release",
            1_024,
            &[(0, 1)],
        )
        .unwrap();
        let idx_name = par2_paths[0].file_name().unwrap().to_string_lossy().to_string();
        let vol_name = par2_paths[1].file_name().unwrap().to_string_lossy().to_string();

        let orig = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_sized_file("movie.mkv", "v1r-mkv", &[32_768, 32_768], 1_650_000_000),
                make_sized_file("sample.mkv", "v1r-smp", &[2_048, 2_048], 1_650_000_000),
                make_file(&idx_name, "v1r-par", 1, 1_650_000_000),
                make_file(&vol_name, "v1r-vol", 1, 1_650_000_000),
            ],
            content_hash: "h_p2_3_orig".into(),
        };
        let job = make_job(nzo_id, work_dir, "h_p2_3_orig", None, None);
        store.insert_job(&job, &orig).unwrap();
        mark_file_completed(&store, nzo_id, 0);
        store.mark_segment_verified(nzo_id, 1, 1, 0, 2_048, 11).unwrap();
        store
            .mark_segments_state_batch(nzo_id, 1, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        mark_file_completed(&store, nzo_id, 2);
        mark_file_completed(&store, nzo_id, 3);

        let sup = NzbDocument {
            meta: Default::default(),
            files: vec![
                make_sized_file("movie.mkv", "v2r-mkv", &[32_000, 32_000], 1_750_000_000),
                make_sized_file("sample.mkv", "v2r-smp", &[2_048, 2_048], 1_750_000_000),
                make_file(&idx_name, "v2r-par", 1, 1_750_000_000),
            ],
            content_hash: "h_p2_3_sup".into(),
        };
        let (added, mut replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 5);
        replaced.sort();
        let mut expected_replaced = vec![
            "movie.mkv".to_string(),
            "sample.mkv".to_string(),
            idx_name.clone(),
            vol_name,
        ];
        expected_replaced.sort();
        assert_eq!(replaced, expected_replaced);

        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(names, vec!["movie.mkv", "sample.mkv", idx_name.as_str()]);
        assert!(files.iter().all(|f| !f.completed));
        for f in &files {
            let segs = store.get_file_segments(nzo_id, f.file_index).unwrap();
            assert!(
                segs.iter()
                    .all(|s| s.state == SegmentState::Pending && s.message_id.starts_with("v2r-")),
                "file {} should contain only pending V2 segments: {segs:?}",
                f.filename
            );
        }
        assert_eq!(store.get_job(nzo_id).unwrap().unwrap().bytes_downloaded, 0);
    }
}
