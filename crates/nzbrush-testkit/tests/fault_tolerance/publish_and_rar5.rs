use super::*;

#[tokio::test]
async fn test_publish_preserves_nested_directory_tree_and_bdmv_disc_structure() {
    let tmp = tempdir().unwrap();

    let s1_ep = vec![0x11u8; 70 * 1024];
    let s2_ep = vec![0x22u8; 70 * 1024];
    let extras = vec![0x33u8; 4096];
    let top = vec![0x44u8; 8192];

    // (a) Multi-season ZIP with default `flat_unpack = false` preserves exact subdirectories
    //     and does NOT rename sole files inside subdirectories to the job name!
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("tree_zip"), "tree", false);
        let zbytes = stored_zip_entries(&[
            ("Season 1/ep.bin", s1_ep.as_slice()),
            ("Season 2/ep.bin", s2_ep.as_slice()),
            ("Extras/notes.bin", extras.as_slice()),
            ("top.bin", top.as_slice()),
        ]);
        std::fs::write(job.work_dir.join("tree.zip"), &zbytes).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            zbytes.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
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
                assert_eq!(final_files.len(), 4);
                assert_eq!(
                    std::fs::read(final_dir.join("Season 1/ep.bin")).unwrap(),
                    s1_ep
                );
                assert_eq!(
                    std::fs::read(final_dir.join("Season 2/ep.bin")).unwrap(),
                    s2_ep
                );
                assert_eq!(
                    std::fs::read(final_dir.join("Extras/notes.bin")).unwrap(),
                    extras
                );
                assert_eq!(std::fs::read(final_dir.join("top.bin")).unwrap(), top);
                assert!(!final_dir.join("tree.bin").exists());
                assert!(!final_dir.join("tree.1.bin").exists());
            }
            other => panic!("expected Completed for tree_zip, got {other:?}"),
        }
    }

    // (b) Multi-season RAR4 with default `flat_unpack = false` preserves exact subdirectories
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("tree_rar"), "treerar", false);
        create_rar4_volumes_real(
            &[
                ("Season 1/ep.bin", s1_ep.as_slice()),
                ("Season 2/ep.bin", s2_ep.as_slice()),
                ("Extras/notes.bin", extras.as_slice()),
                ("top.bin", top.as_slice()),
            ],
            &job.work_dir,
            &["treerar.rar".to_string()],
            false,
            None,
        )
        .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            (s1_ep.len() + s2_ep.len()) as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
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
                assert_eq!(final_files.len(), 4);
                assert_eq!(
                    std::fs::read(final_dir.join("Season 1/ep.bin")).unwrap(),
                    s1_ep
                );
                assert_eq!(
                    std::fs::read(final_dir.join("Season 2/ep.bin")).unwrap(),
                    s2_ep
                );
                assert_eq!(
                    std::fs::read(final_dir.join("Extras/notes.bin")).unwrap(),
                    extras
                );
                assert_eq!(std::fs::read(final_dir.join("top.bin")).unwrap(), top);
            }
            other => panic!("expected Completed for tree_rar, got {other:?}"),
        }
    }

    // (c) Blu-ray BDMV/CERTIFICATE + multi-disc album tree preserves exact paths & filenames
    //     and skips deobfuscation so `id.bdmv` is never renamed to the job name!
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("tree_bd"), "treebd", false);
        let idx_bdmv = vec![0xA1u8; 4096];
        let m2ts_0 = vec![0xA2u8; 70 * 1024];
        let m2ts_1 = vec![0xA3u8; 70 * 1024];
        let id_bdmv = vec![0xA4u8; 70 * 1024];
        let cd1 = vec![0xB1u8; 8192];
        let cd2 = vec![0xB2u8; 8192];
        let zbytes = stored_zip_entries(&[
            ("Movie.2024/BDMV/index.bdmv", idx_bdmv.as_slice()),
            ("Movie.2024/BDMV/STREAM/00000.m2ts", m2ts_0.as_slice()),
            ("Movie.2024/BDMV/STREAM/00001.m2ts", m2ts_1.as_slice()),
            ("Movie.2024/CERTIFICATE/id.bdmv", id_bdmv.as_slice()),
            ("Album/CD1/01 - Intro.flac", cd1.as_slice()),
            ("Album/CD2/01 - Intro.flac", cd2.as_slice()),
        ]);
        std::fs::write(job.work_dir.join("treebd.zip"), &zbytes).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            zbytes.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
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
                assert_eq!(final_files.len(), 6);
                assert_eq!(
                    std::fs::read(final_dir.join("Movie.2024/BDMV/index.bdmv")).unwrap(),
                    idx_bdmv
                );
                assert_eq!(
                    std::fs::read(final_dir.join("Movie.2024/BDMV/STREAM/00000.m2ts")).unwrap(),
                    m2ts_0
                );
                assert_eq!(
                    std::fs::read(final_dir.join("Movie.2024/BDMV/STREAM/00001.m2ts")).unwrap(),
                    m2ts_1
                );
                assert_eq!(
                    std::fs::read(final_dir.join("Movie.2024/CERTIFICATE/id.bdmv")).unwrap(),
                    id_bdmv
                );
                assert_eq!(
                    std::fs::read(final_dir.join("Album/CD1/01 - Intro.flac")).unwrap(),
                    cd1
                );
                assert_eq!(
                    std::fs::read(final_dir.join("Album/CD2/01 - Intro.flac")).unwrap(),
                    cd2
                );
                assert!(!final_dir.join("treebd.bdmv").exists());
            }
            other => panic!("expected Completed for tree_bd, got {other:?}"),
        }
    }

    // (d) When `flat_unpack = true`, flattening still works as configured
    {
        let (mut cfg, store, mut job) =
            make_test_env(&tmp.path().join("tree_flat"), "treeflat", false);
        cfg.flat_unpack = true;
        let zbytes = stored_zip_entries(&[
            ("Season 1/ep1.bin", s1_ep.as_slice()),
            ("Season 2/ep2.bin", s2_ep.as_slice()),
        ]);
        std::fs::write(job.work_dir.join("treeflat.zip"), &zbytes).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            zbytes.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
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
                assert_eq!(final_files.len(), 2);
                assert_eq!(std::fs::read(final_dir.join("ep1.bin")).unwrap(), s1_ep);
                assert_eq!(std::fs::read(final_dir.join("ep2.bin")).unwrap(), s2_ep);
                assert!(!final_dir.join("Season 1").exists());
            }
            other => panic!("expected Completed for tree_flat, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn test_archive_extraction_collision_preserves_all_files_end_to_end() {
    let tmp = tempdir().unwrap();

    let info_a = b"ARCHIVE_A_INFO_CONTENT_DISTINCT_1111!".repeat(64);
    let info_b = b"ARCHIVE_B_INFO_CONTENT_DISTINCT_2222!".repeat(64);
    let a_only = b"ONLY_IN_ARCHIVE_A".repeat(32);
    let b_only = b"ONLY_IN_ARCHIVE_B".repeat(32);

    // (a) Two ZIPs with identical member path `info.bin` -> both preserved (`info.bin` & `info_1.bin`)
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("dupzip"), "dupzip", false);
        let za = stored_zip_entries(&[
            ("info.bin", info_a.as_slice()),
            ("a_only.bin", a_only.as_slice()),
        ]);
        let zb = stored_zip_entries(&[
            ("info.bin", info_b.as_slice()),
            ("b_only.bin", b_only.as_slice()),
        ]);
        std::fs::write(job.work_dir.join("a.zip"), &za).unwrap();
        std::fs::write(job.work_dir.join("b.zip"), &zb).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            (za.len() + zb.len()) as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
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
                assert_eq!(
                    final_files.len(),
                    4,
                    "must retain all 4 files without overwriting"
                );
                assert_eq!(std::fs::read(final_dir.join("info.bin")).unwrap(), info_a);
                assert_eq!(std::fs::read(final_dir.join("info_1.bin")).unwrap(), info_b);
                assert_eq!(std::fs::read(final_dir.join("a_only.bin")).unwrap(), a_only);
                assert_eq!(std::fs::read(final_dir.join("b_only.bin")).unwrap(), b_only);
            }
            other => panic!("expected Completed for dupzip, got {other:?}"),
        }
    }

    // (b) Two RAR4 archives with identical member path `info.bin` -> both preserved!
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("duprar"), "duprar", false);
        create_rar4_volumes_real(
            &[
                ("info.bin", info_a.as_slice()),
                ("a_only.bin", a_only.as_slice()),
            ],
            &job.work_dir,
            &["a.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        create_rar4_volumes_real(
            &[
                ("info.bin", info_b.as_slice()),
                ("b_only.bin", b_only.as_slice()),
            ],
            &job.work_dir,
            &["b.rar".to_string()],
            false,
            None,
        )
        .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            (info_a.len() + info_b.len()) as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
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
                assert_eq!(
                    final_files.len(),
                    4,
                    "must retain all 4 RAR files without overwriting"
                );
                assert_eq!(std::fs::read(final_dir.join("info.bin")).unwrap(), info_a);
                assert_eq!(
                    std::fs::read(final_dir.join("info(1).bin")).unwrap(),
                    info_b
                );
                assert_eq!(std::fs::read(final_dir.join("a_only.bin")).unwrap(), a_only);
                assert_eq!(std::fs::read(final_dir.join("b_only.bin")).unwrap(), b_only);
                assert!(
                    job.stage_log.iter().any(|s| {
                        s.name == "Unpack"
                            && s.actions
                                .iter()
                                .any(|a| a.contains("Renamed 1 colliding archive member(s)"))
                    }),
                    "Unpack stage log must record collision renames; got {:?}",
                    job.stage_log
                );
            }
            other => panic!("expected Completed for duprar, got {other:?}"),
        }
    }

    // (c) `flat_unpack = true` on a single ZIP and single RAR4 with colliding subdir filenames
    for use_rar in [false, true] {
        let tag = if use_rar {
            "flat_dup_rar"
        } else {
            "flat_dup_zip"
        };
        let (mut cfg, store, mut job) = make_test_env(&tmp.path().join(tag), tag, false);
        cfg.flat_unpack = true;
        if use_rar {
            create_rar4_volumes_real(
                &[
                    ("Season 1/ep.bin", info_a.as_slice()),
                    ("Season 2/ep.bin", info_b.as_slice()),
                ],
                &job.work_dir,
                &["flat_dup.rar".to_string()],
                false,
                None,
            )
            .unwrap();
        } else {
            let zbytes = stored_zip_entries(&[
                ("Season 1/ep.bin", info_a.as_slice()),
                ("Season 2/ep.bin", info_b.as_slice()),
            ]);
            std::fs::write(job.work_dir.join("flat_dup.zip"), &zbytes).unwrap();
        }

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            (info_a.len() + info_b.len()) as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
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
                assert_eq!(
                    final_files.len(),
                    2,
                    "{tag}: must preserve both colliding ep.bin files"
                );
                assert_eq!(std::fs::read(final_dir.join("ep.bin")).unwrap(), info_a);
                let second_name = if use_rar { "ep(1).bin" } else { "ep_1.bin" };
                assert_eq!(std::fs::read(final_dir.join(second_name)).unwrap(), info_b);
            }
            other => panic!("expected Completed for {tag}, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn test_single_top_level_wrapper_dir_unwrapping_end_to_end() {
    let tmp = tempdir().unwrap();

    // (a) `subsole`: `Some.Folder/ep.bin` (>= 64 KiB) -> unwraps wrapper & deobfuscates to `subsole.bin`
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("subsole"), "subsole", false);
        let payload = vec![0x55u8; 70 * 1024];
        let zbytes = stored_zip_entries(&[("Some.Folder/ep.bin", payload.as_slice())]);
        std::fs::write(job.work_dir.join("subsole.zip"), &zbytes).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            zbytes.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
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
                assert_eq!(final_files.len(), 1);
                assert_eq!(
                    std::fs::read(final_dir.join("subsole.bin")).unwrap(),
                    payload
                );
                assert!(!final_dir.join("Some.Folder").exists());
            }
            other => panic!("expected Completed for subsole, got {other:?}"),
        }
    }

    // (b) `vts`: `Film/VIDEO_TS/...` -> unwraps `Film`, preserves `VIDEO_TS/...`
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("vts"), "vts", false);
        let ifo = vec![0x61u8; 4096];
        let vob = vec![0x62u8; 70 * 1024];
        let zbytes = stored_zip_entries(&[
            ("Film/VIDEO_TS/VIDEO_TS.IFO", ifo.as_slice()),
            ("Film/VIDEO_TS/VTS_01_1.VOB", vob.as_slice()),
        ]);
        std::fs::write(job.work_dir.join("vts.zip"), &zbytes).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            zbytes.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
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
                assert_eq!(final_files.len(), 2);
                assert_eq!(
                    std::fs::read(final_dir.join("VIDEO_TS/VIDEO_TS.IFO")).unwrap(),
                    ifo
                );
                assert_eq!(
                    std::fs::read(final_dir.join("VIDEO_TS/VTS_01_1.VOB")).unwrap(),
                    vob
                );
                assert!(!final_dir.join("Film").exists());
            }
            other => panic!("expected Completed for vts, got {other:?}"),
        }
    }

    // (c) `nestzip`: `Disc1/inner.zip` + `Disc1/readme.bin` -> unwraps `Disc1` to job root
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("nestzip"), "nestzip", false);
        let inner_data = vec![0x71u8; 8192];
        let readme = vec![0x72u8; 2048];
        let inner_zip = stored_zip_entries(&[("inner.bin", inner_data.as_slice())]);
        let outer_zip = stored_zip_entries(&[
            ("Disc1/inner.zip", inner_zip.as_slice()),
            ("Disc1/readme.bin", readme.as_slice()),
        ]);
        std::fs::write(job.work_dir.join("nestzip.zip"), &outer_zip).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            outer_zip.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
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
                assert_eq!(final_files.len(), 2);
                assert_eq!(
                    std::fs::read(final_dir.join("inner.bin")).unwrap(),
                    inner_data
                );
                assert_eq!(std::fs::read(final_dir.join("readme.bin")).unwrap(), readme);
                assert!(!final_dir.join("Disc1").exists());
            }
            other => panic!("expected Completed for nestzip, got {other:?}"),
        }
    }

    // (d) `wrapbd`: `Wrap/Movie.2024/BDMV/...` + `Wrap/Movie.2024/CERTIFICATE/id.bdmv`
    //     -> unwraps AT MOST ONE outer wrapper (`Wrap`), preserving `Movie.2024/BDMV/...`
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("wrapbd"), "wrapbd", false);
        let idx = vec![0x81u8; 4096];
        let cert = vec![0x82u8; 2048];
        let zbytes = stored_zip_entries(&[
            ("Wrap/Movie.2024/BDMV/index.bdmv", idx.as_slice()),
            ("Wrap/Movie.2024/CERTIFICATE/id.bdmv", cert.as_slice()),
        ]);
        std::fs::write(job.work_dir.join("wrapbd.zip"), &zbytes).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            zbytes.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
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
                assert_eq!(final_files.len(), 2);
                assert_eq!(
                    std::fs::read(final_dir.join("Movie.2024/BDMV/index.bdmv")).unwrap(),
                    idx
                );
                assert_eq!(
                    std::fs::read(final_dir.join("Movie.2024/CERTIFICATE/id.bdmv")).unwrap(),
                    cert
                );
                assert!(!final_dir.join("Wrap").exists());
            }
            other => panic!("expected Completed for wrapbd, got {other:?}"),
        }
    }

    // (e) `wrap2`: `Outer/Inner/ep.bin` -> unwraps ONLY outer `Outer`,
    //     keeps `Inner/`, and deobfuscates sole job payload to `Inner/wrap2.bin`
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("wrap2"), "wrap2", false);
        let payload = vec![0x83u8; 70 * 1024];
        let zbytes = stored_zip_entries(&[("Outer/Inner/ep.bin", payload.as_slice())]);
        std::fs::write(job.work_dir.join("wrap2.zip"), &zbytes).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            zbytes.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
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
                assert_eq!(final_files.len(), 1);
                assert_eq!(
                    std::fs::read(final_dir.join("Inner/wrap2.bin")).unwrap(),
                    payload
                );
                assert!(!final_dir.join("Outer").exists());
            }
            other => panic!("expected Completed for wrap2, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn test_deobfuscation_rules_across_subdirs_and_multi_file_jobs() {
    let tmp = tempdir().unwrap();

    // (a) `obfmulti` (both flat=false and flat=true): two hex-obfuscated files in `Season 1/` and
    //     `Season 2/` MUST BOTH keep their original hex filenames.
    let hex_a = "0123456789abcdef0123456789abcdef.bin";
    let hex_b = "fedcba9876543210fedcba9876543210.bin";
    let body_a = vec![0xA1u8; 128 * 1024];
    let body_b = vec![0xB2u8; 128 * 1024];
    for flat in [false, true] {
        let tag = if flat { "obfmulti_flat" } else { "obfmulti" };
        let (mut cfg, store, mut job) = make_test_env(&tmp.path().join(tag), "obfmulti", false);
        cfg.flat_unpack = flat;
        let zbytes = stored_zip_entries(&[
            (&format!("Season 1/{hex_a}"), body_a.as_slice()),
            (&format!("Season 2/{hex_b}"), body_b.as_slice()),
        ]);
        std::fs::write(job.work_dir.join("obfmulti.zip"), &zbytes).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            zbytes.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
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
                assert_eq!(final_files.len(), 2);
                let (pa, pb) = if flat {
                    (final_dir.join(hex_a), final_dir.join(hex_b))
                } else {
                    (
                        final_dir.join("Season 1").join(hex_a),
                        final_dir.join("Season 2").join(hex_b),
                    )
                };
                assert_eq!(std::fs::read(&pa).unwrap(), body_a);
                assert_eq!(std::fs::read(&pb).unwrap(), body_b);
            }
            other => panic!("expected Completed for {tag}, got {other:?}"),
        }
    }

    // (b) `wrapnfo`: `Some.Folder/ep.bin` inside ZIP + top-level `rel.nfo` -> wrapper kept,
    //     sole payload inside subdir renamed to `Some.Folder/wrapnfo.bin`.
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("wrapnfo"), "wrapnfo", false);
        let payload = vec![0x91u8; 80 * 1024];
        let nfo = b"Release NFO info\n";
        let zbytes = stored_zip_entries(&[("Some.Folder/ep.bin", payload.as_slice())]);
        std::fs::write(job.work_dir.join("wrapnfo.zip"), &zbytes).unwrap();
        std::fs::write(job.work_dir.join("rel.nfo"), nfo).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            zbytes.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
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
                assert_eq!(final_files.len(), 2);
                assert_eq!(
                    std::fs::read(final_dir.join("Some.Folder/wrapnfo.bin")).unwrap(),
                    payload
                );
                assert_eq!(std::fs::read(final_dir.join("rel.nfo")).unwrap(), nfo);
            }
            other => panic!("expected Completed for wrapnfo, got {other:?}"),
        }
    }

    // (c) `dupmv`: two 5 MiB multi-volume RAR4 sets each containing `info.bin` ->
    //     extracts `info.bin` and `info(1).bin`, then renames dominant `info.bin` -> `dupmv.bin`
    //     while preserving `info(1).bin`.
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("dupmv"), "dupmv", false);
        let mv_a = vec![0x31u8; 5 * 1024 * 1024];
        let mv_b = vec![0x42u8; 5 * 1024 * 1024];
        create_rar4_volumes_real(
            &[("info.bin", mv_a.as_slice())],
            &job.work_dir,
            &["a.part1.rar".to_string(), "a.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        create_rar4_volumes_real(
            &[("info.bin", mv_b.as_slice())],
            &job.work_dir,
            &["b.part1.rar".to_string(), "b.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            (mv_a.len() + mv_b.len()) as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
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
                assert_eq!(final_files.len(), 2);
                assert_eq!(std::fs::read(final_dir.join("dupmv.bin")).unwrap(), mv_a);
                assert_eq!(std::fs::read(final_dir.join("info(1).bin")).unwrap(), mv_b);
            }
            other => panic!("expected Completed for dupmv, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn test_stale_unpack_staging_cleaned_on_restart_and_du_drop() {
    let tmp = tempdir().unwrap();
    let full_movie: Vec<u8> = (0..80 * 1024u32)
        .map(|i| ((i.wrapping_mul(37).wrapping_add(11)) & 0xFF) as u8)
        .collect();
    let stale_partial = vec![0xDEu8; 1024];

    // (a) Post-processing unpack after simulated crash: stale `_UNPACK_<nzo>/movie.bin` MUST be
    //     wiped before fresh extraction so `create_new` never publishes stale partial + `movie_1.bin`.
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("stale_pp"), "stale_pp", false);
        create_rar4_volumes_real(
            &[("movie.bin", full_movie.as_slice())],
            &job.work_dir,
            &["rel.part1.rar".to_string(), "rel.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();

        let unpack_dir = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        std::fs::create_dir_all(&unpack_dir).unwrap();
        std::fs::write(unpack_dir.join("movie.bin"), &stale_partial).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            full_movie.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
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
                assert_eq!(
                    final_files.len(),
                    1,
                    "stale partial file must not survive postproc restart; got {final_files:?}"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("stale_pp.bin")).unwrap(),
                    full_movie
                );
                assert!(!final_dir.join("movie_1.bin").exists());
            }
            other => panic!("expected Completed for stale_pp, got {other:?}"),
        }
    }

    // (b) DirectUnpacker graceful Drop cleanup + crash-restart stale `_UNPACK_` cleanup.
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("stale_du"), "stale_du", false);
        let vols = create_rar4_volumes_real(
            &[("movie.bin", full_movie.as_slice())],
            &job.work_dir,
            &["rel.part1.rar".to_string(), "rel.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();

        let unpack_dir = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));

        // 1. Graceful shutdown / drop mid-download removes `_UNPACK_` immediately.
        {
            let mut du = nzbrush_core::archive::DirectUnpacker::new(unpack_dir.clone(), false);
            assert!(du.feed_volume(&vols[0]).unwrap());
            assert!(unpack_dir.join("movie.bin").exists());
        }
        assert!(
            !unpack_dir.exists(),
            "dropping unfinished DirectUnpacker must clean up _UNPACK_ staging dir"
        );

        // 2. Simulated SIGKILL leaves stale partial `movie.bin` in `_UNPACK_`; fresh DirectUnpacker
        //    clears stale dir before starting and publishes ONLY the complete file.
        std::fs::create_dir_all(&unpack_dir).unwrap();
        std::fs::write(unpack_dir.join("movie.bin"), &stale_partial).unwrap();

        let mut du = nzbrush_core::archive::DirectUnpacker::new(unpack_dir.clone(), false);
        assert!(du.feed_volume(&vols[0]).unwrap());
        assert!(du.feed_volume(&vols[1]).unwrap());
        let du_rep = du
            .finish()
            .expect("fresh DirectUnpacker must finish cleanly");
        assert_eq!(du_rep.extracted_files.len(), 1);
        assert_eq!(du_rep.extracted_files[0], unpack_dir.join("movie.bin"));

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            full_movie.len() as u64,
            None,
            Some(du_rep),
            None,
            &NoopFetcher,
            &FaultInjector::default(),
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
                assert_eq!(
                    final_files.len(),
                    1,
                    "stale partial file must not survive DirectUnpack restart; got {final_files:?}"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("stale_du.bin")).unwrap(),
                    full_movie
                );
                assert!(!final_dir.join("movie_1.bin").exists());
            }
            other => panic!("expected Completed for stale_du, got {other:?}"),
        }
    }
}

fn ensure_owner_writable(path: &Path) {
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    let mut perms = meta.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if perms.mode() & 0o200 == 0 {
            perms.set_mode(perms.mode() | 0o200);
            let _ = std::fs::set_permissions(path, perms);
        }
    }
    #[cfg(not(unix))]
    if perms.readonly() {
        perms.set_readonly(false);
        let _ = std::fs::set_permissions(path, perms);
    }
}

#[test]
fn test_real_rar5_fixtures_end_to_end() {
    use nzbrush_core::archive::{
        extract_archive_set, DirectUnpacker, ExtractOutcome, PasswordCandidate,
    };
    use nzbrush_core::rar_recovery::attempt_rar_recovery;

    let fixtures_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/real_rar5");
    let tmp = tempdir().unwrap();

    // Regenerate deterministic synthetic payload (200 KiB & 44 KiB prefix) matching the fixtures.
    let mut rng: u64 = 0x1234_5678_9ABC_DEF0;
    let payload_200k: Vec<u8> = (0..200 * 1024usize)
        .map(|i| {
            if (i & 15) < 2 {
                0x41
            } else {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                (rng & 0xFF) as u8
            }
        })
        .collect();
    let payload_44k = &payload_200k[..44 * 1024];

    let copy_fixture = |name: &str, dest: &Path| -> Vec<PathBuf> {
        std::fs::create_dir_all(dest).unwrap();
        let src_dir = fixtures_root.join(name);
        let mut files = Vec::new();
        for ent in std::fs::read_dir(&src_dir).unwrap() {
            let ent = ent.unwrap();
            let dst = dest.join(ent.file_name());
            std::fs::copy(ent.path(), &dst).unwrap();
            ensure_owner_writable(&dst);
            files.push(dst);
        }
        files.sort();
        files
    };

    let good_pw = vec![PasswordCandidate {
        source: "manual".into(),
        value: "TestPass42".into(),
    }];
    let bad_pw = vec![PasswordCandidate {
        source: "manual".into(),
        value: "WrongPass!".into(),
    }];

    // 1. `m3_filter` (RAR5 -m3 with DELTA filter + real RecVol5 .rev): intact, DU, and .rev repair
    {
        let dir = tmp.path().join("m3_filter");
        let files = copy_fixture("m3_filter", &dir);
        let vols: Vec<PathBuf> = files
            .iter()
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("rar"))
            .cloned()
            .collect();
        let orig_part2 = std::fs::read(&vols[1]).unwrap();

        // Intact extract + DirectUnpacker
        let out_ok = dir.join("out_ok");
        match extract_archive_set(&vols[0], &files, &out_ok, false, &[]).unwrap() {
            ExtractOutcome::Success(r) => {
                assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload_200k);
            }
            other => panic!("m3_filter intact extract failed: {other:?}"),
        }
        let du_ok = dir.join("du_ok");
        let mut du = DirectUnpacker::new(du_ok, false);
        for v in &vols {
            assert!(du.feed_volume(v).unwrap());
        }
        let du_rep = du.finish().expect("m3_filter DU must finish");
        assert_eq!(
            std::fs::read(&du_rep.extracted_files[0]).unwrap(),
            payload_200k
        );

        // Delete part2.rar and reconstruct via real RecVol5 .rev
        std::fs::remove_file(&vols[1]).unwrap();
        let remaining: Vec<PathBuf> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        let rep = attempt_rar_recovery(&dir, &remaining, None).unwrap();
        assert!(rep.did_repair(), "real RecVol5 .rev must reconstruct part2");
        assert_eq!(std::fs::read(&vols[1]).unwrap(), orig_part2);
    }

    // 2. `enc_p` (RAR5 -m3 -p with final-volume MAC-CRC32) + Corrupt vs WrongPassword
    {
        let dir = tmp.path().join("enc_p");
        let vols = copy_fixture("enc_p", &dir);
        let out_ok = dir.join("out_ok");
        match extract_archive_set(&vols[0], &vols, &out_ok, false, &good_pw).unwrap() {
            ExtractOutcome::Success(r) => {
                assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload_44k);
            }
            other => panic!("enc_p intact extract failed: {other:?}"),
        }
        let du_ok = dir.join("du_ok");
        let mut du = DirectUnpacker::with_passwords(du_ok, false, good_pw.clone());
        for v in &vols {
            assert!(du.feed_volume(v).unwrap());
        }
        let du_rep = du.finish().expect("enc_p DU must finish");
        assert_eq!(
            std::fs::read(&du_rep.extracted_files[0]).unwrap(),
            payload_44k
        );

        // Wrong password -> WrongPassword
        match extract_archive_set(&vols[0], &vols, &dir.join("out_badpw"), false, &bad_pw).unwrap()
        {
            ExtractOutcome::WrongPassword { encrypted: true } => {}
            other => panic!("enc_p wrong pw must return WrongPassword, got {other:?}"),
        }

        // Missing middle volume with RIGHT password -> Corrupt (NOT WrongPassword!)
        let partial_vols = vec![vols[0].clone(), vols[2].clone()];
        match extract_archive_set(
            &partial_vols[0],
            &partial_vols,
            &dir.join("out_missing"),
            false,
            &good_pw,
        )
        .unwrap()
        {
            ExtractOutcome::Corrupt(_) => {}
            other => panic!(
                "enc_p missing volume with valid password must return Corrupt, got {other:?}"
            ),
        }
    }

    // 3. `enc_hp` (RAR5 -m3 -hp header-encrypted) + corrupt later volume -> Corrupt
    {
        let dir = tmp.path().join("enc_hp");
        let vols = copy_fixture("enc_hp", &dir);
        let out_ok = dir.join("out_ok");
        match extract_archive_set(&vols[0], &vols, &out_ok, false, &good_pw).unwrap() {
            ExtractOutcome::Success(r) => {
                assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload_44k);
            }
            other => panic!("enc_hp intact extract failed: {other:?}"),
        }
        let du_ok = dir.join("du_ok");
        let mut du = DirectUnpacker::with_passwords(du_ok, false, good_pw.clone());
        for v in &vols {
            assert!(du.feed_volume(v).unwrap());
        }
        let du_rep = du.finish().expect("enc_hp DU must finish");
        assert_eq!(
            std::fs::read(&du_rep.extracted_files[0]).unwrap(),
            payload_44k
        );

        // Corrupt volume 2 bytes while volume 1 header decrypts cleanly -> Corrupt!
        let mut bad_v2 = std::fs::read(&vols[1]).unwrap();
        let mid = bad_v2.len() / 2;
        bad_v2[mid] ^= 0xFF;
        std::fs::write(&vols[1], &bad_v2).unwrap();
        match extract_archive_set(&vols[0], &vols, &dir.join("out_corrupt"), false, &good_pw)
            .unwrap()
        {
            ExtractOutcome::Corrupt(_) => {}
            other => {
                panic!("enc_hp corrupt vol2 with valid password must return Corrupt, got {other:?}")
            }
        }
    }

    // 4. `htb_plain` (RAR5 -htb BLAKE2sp) intact + 1-bit flip caught by BOTH extract & DU
    {
        let dir = tmp.path().join("htb_plain");
        let vols = copy_fixture("htb_plain", &dir);
        let out_ok = dir.join("out_ok");
        match extract_archive_set(&vols[0], &vols, &out_ok, false, &[]).unwrap() {
            ExtractOutcome::Success(r) => {
                assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload_44k);
            }
            other => panic!("htb_plain intact extract failed: {other:?}"),
        }
        let du_ok = dir.join("du_ok");
        let mut du = DirectUnpacker::new(du_ok, false);
        for v in &vols {
            assert!(du.feed_volume(v).unwrap());
        }
        let du_rep = du.finish().expect("htb_plain DU must finish");
        assert_eq!(
            std::fs::read(&du_rep.extracted_files[0]).unwrap(),
            payload_44k
        );

        // Flip 1 bit in part2 stored payload -> MUST fail BLAKE2sp in BOTH extract & DU!
        let mut flipped = std::fs::read(&vols[1]).unwrap();
        let pos = flipped.len() / 2;
        flipped[pos] ^= 0x01;
        std::fs::write(&vols[1], &flipped).unwrap();

        match extract_archive_set(&vols[0], &vols, &dir.join("out_flip"), false, &[]).unwrap() {
            ExtractOutcome::Corrupt(msg) => {
                assert!(
                    msg.contains("BLAKE2sp"),
                    "expected BLAKE2sp error, got: {msg}"
                );
            }
            other => panic!("htb_plain flipped bit MUST fail as Corrupt, got {other:?}"),
        }
        let mut du_flip = DirectUnpacker::new(dir.join("du_flip"), false);
        for v in &vols {
            let _ = du_flip.feed_volume(v).unwrap();
        }
        assert!(
            du_flip.finish().is_none(),
            "DirectUnpacker MUST reject htb_plain with flipped bit"
        );
    }

    // 5. `htb_enc_p` (RAR5 -htb -p MAC-BLAKE2sp)
    {
        let dir = tmp.path().join("htb_enc_p");
        let vols = copy_fixture("htb_enc_p", &dir);
        let out_ok = dir.join("out_ok");
        match extract_archive_set(&vols[0], &vols, &out_ok, false, &good_pw).unwrap() {
            ExtractOutcome::Success(r) => {
                assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload_44k);
            }
            other => panic!("htb_enc_p intact extract failed: {other:?}"),
        }
        let du_ok = dir.join("du_ok");
        let mut du = DirectUnpacker::with_passwords(du_ok, false, good_pw.clone());
        for v in &vols {
            assert!(du.feed_volume(v).unwrap());
        }
        let du_rep = du.finish().expect("htb_enc_p DU must finish");
        assert_eq!(
            std::fs::read(&du_rep.extracted_files[0]).unwrap(),
            payload_44k
        );

        // Wrong password -> WrongPassword
        match extract_archive_set(&vols[0], &vols, &dir.join("out_badpw"), false, &bad_pw).unwrap()
        {
            ExtractOutcome::WrongPassword { encrypted: true } => {}
            other => panic!("htb_enc_p wrong pw must return WrongPassword, got {other:?}"),
        }

        // Flip 1 bit in part2 ciphertext with RIGHT password -> Corrupt (BLAKE2sp mismatch, NOT WrongPassword!)
        let mut flipped = std::fs::read(&vols[1]).unwrap();
        let pos = flipped.len() / 2;
        flipped[pos] ^= 0x01;
        std::fs::write(&vols[1], &flipped).unwrap();

        match extract_archive_set(&vols[0], &vols, &dir.join("out_flip"), false, &good_pw).unwrap()
        {
            ExtractOutcome::Corrupt(msg) => {
                assert!(
                    msg.contains("BLAKE2sp"),
                    "expected BLAKE2sp error on encrypted -htb flip, got: {msg}"
                );
            }
            other => panic!("htb_enc_p flipped bit MUST fail as Corrupt, got {other:?}"),
        }
        let mut du_flip = DirectUnpacker::with_passwords(dir.join("du_flip"), false, good_pw);
        for v in &vols {
            let _ = du_flip.feed_volume(v).unwrap();
        }
        assert!(
            du_flip.finish().is_none(),
            "DirectUnpacker MUST reject htb_enc_p with flipped bit"
        );
    }
}

/// Real RAR 7.23 `-ma5 -m3 -md16m -v20k` set whose payload is a 4 KiB random block, 9 MiB of
/// zeros, 72 KiB of random filler, then the first block again: the last copy is an LZ match
/// ~9 MiB back that is decoded only after more than 8 MiB of output has been emitted, so the
/// decoder must keep the full declared dictionary (not a fixed 4 MiB tail) in both extract paths.
#[test]
fn rar5_dictionary_larger_than_4mib_real_fixture() {
    use nzbrush_core::archive::{extract_archive_set, DirectUnpacker, ExtractOutcome};

    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut rnd = |n: usize| -> Vec<u8> {
        (0..n)
            .map(|_| {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                (rng & 0xFF) as u8
            })
            .collect()
    };
    let blk = rnd(4096);
    let filler = rnd(72 * 1024);
    let mut payload = blk.clone();
    payload.resize(blk.len() + 9 * 1024 * 1024, 0);
    payload.extend_from_slice(&filler);
    payload.extend_from_slice(&blk);

    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/real_rar5/dict16m");
    let tmp = tempdir().unwrap();
    let mut vols = Vec::new();
    for ent in std::fs::read_dir(&src).unwrap() {
        let ent = ent.unwrap();
        let dst = tmp.path().join(ent.file_name());
        std::fs::copy(ent.path(), &dst).unwrap();
        ensure_owner_writable(&dst);
        vols.push(dst);
    }
    vols.sort();
    assert_eq!(vols.len(), 4);

    match extract_archive_set(&vols[0], &vols, &tmp.path().join("x"), false, &[]).unwrap() {
        ExtractOutcome::Success(r) => {
            assert!(std::fs::read(&r.extracted_files[0]).unwrap() == payload);
        }
        other => panic!("dict16m extract failed: {other:?}"),
    }
    let mut du = DirectUnpacker::new(tmp.path().join("du"), false);
    for v in &vols {
        assert!(du.feed_volume(v).unwrap());
    }
    let rep = du.finish().expect("dict16m DirectUnpacker must finish");
    assert!(std::fs::read(&rep.extracted_files[0]).unwrap() == payload);
}
