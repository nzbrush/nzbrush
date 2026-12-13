use super::*;
use crate::common::NoopPar2Fetcher;
use nzbrush_core::archive::{
    extract_archive_set, DirectUnpacker, ExtractOutcome, PasswordCandidate,
};
use nzbrush_engine::postproc::run_post_processing;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[tokio::test]
async fn test_publish_preserves_nested_directory_tree_and_bdmv_disc_structure() {
    let tmp = tempdir().unwrap();

    let s1_ep = vec![0x11u8; 70 * 1024];
    let s2_ep = vec![0x22u8; 70 * 1024];
    let extras = vec![0x33u8; 4096];
    let top = vec![0x44u8; 8192];
    let tree_entries: &[(&str, &[u8])] = &[
        ("Season 1/ep.bin", &s1_ep),
        ("Season 2/ep.bin", &s2_ep),
        ("Extras/notes.bin", &extras),
        ("top.bin", &top),
    ];

    // (a) Multi-season ZIP & (b) Multi-season RAR4 with default `flat_unpack = false`
    for (dir_tag, job_name, use_rar) in [
        ("tree_zip", "tree", false),
        ("tree_rar", "treerar", true),
    ] {
        let mut env = PostProcEnv::new(&tmp.path().join(dir_tag), job_name, false);
        if use_rar {
            create_rar4_volumes_real(
                tree_entries,
                env.work_dir(),
                &[format!("{job_name}.rar")],
                false,
                None,
            )
            .unwrap();
            env.bytes_tried = (s1_ep.len() + s2_ep.len()) as u64;
        } else {
            let zbytes = stored_zip_entries(tree_entries);
            std::fs::write(env.work_dir().join("tree.zip"), &zbytes).unwrap();
            env.bytes_tried = zbytes.len() as u64;
        }
        let (final_dir, _, _, _) = env.run_expect_completed(tree_entries).await;
        if !use_rar {
            assert!(!final_dir.join("tree.bin").exists());
            assert!(!final_dir.join("tree.1.bin").exists());
        }
    }

    // (c) Blu-ray BDMV/CERTIFICATE + multi-disc album tree preserves exact paths & skips deobfuscation
    {
        let mut env = PostProcEnv::new(&tmp.path().join("tree_bd"), "treebd", false);
        let idx_bdmv = vec![0xA1u8; 4096];
        let m2ts_0 = vec![0xA2u8; 70 * 1024];
        let m2ts_1 = vec![0xA3u8; 70 * 1024];
        let id_bdmv = vec![0xA4u8; 70 * 1024];
        let cd1 = vec![0xB1u8; 8192];
        let cd2 = vec![0xB2u8; 8192];
        let bd_entries: &[(&str, &[u8])] = &[
            ("Movie.2024/BDMV/index.bdmv", &idx_bdmv),
            ("Movie.2024/BDMV/STREAM/00000.m2ts", &m2ts_0),
            ("Movie.2024/BDMV/STREAM/00001.m2ts", &m2ts_1),
            ("Movie.2024/CERTIFICATE/id.bdmv", &id_bdmv),
            ("Album/CD1/01 - Intro.flac", &cd1),
            ("Album/CD2/01 - Intro.flac", &cd2),
        ];
        let zbytes = stored_zip_entries(bd_entries);
        std::fs::write(env.work_dir().join("treebd.zip"), &zbytes).unwrap();
        env.bytes_tried = zbytes.len() as u64;

        let (final_dir, _, _, _) = env.run_expect_completed(bd_entries).await;
        assert!(!final_dir.join("treebd.bdmv").exists());
    }

    // (d) When `flat_unpack = true`, flattening still works as configured
    {
        let mut env = PostProcEnv::new(&tmp.path().join("tree_flat"), "treeflat", false);
        env.cfg.flat_unpack = true;
        let zbytes = stored_zip_entries(&[
            ("Season 1/ep1.bin", &s1_ep),
            ("Season 2/ep2.bin", &s2_ep),
        ]);
        std::fs::write(env.work_dir().join("treeflat.zip"), &zbytes).unwrap();
        env.bytes_tried = zbytes.len() as u64;

        let (final_dir, _, _, _) = env
            .run_expect_completed(&[("ep1.bin", &s1_ep), ("ep2.bin", &s2_ep)])
            .await;
        assert!(!final_dir.join("Season 1").exists());
    }
}

#[tokio::test]
async fn test_archive_extraction_collision_preserves_all_files_end_to_end() {
    let tmp = tempdir().unwrap();

    let info_a = b"ARCHIVE_A_INFO_CONTENT_DISTINCT_1111!".repeat(64);
    let info_b = b"ARCHIVE_B_INFO_CONTENT_DISTINCT_2222!".repeat(64);
    let a_only = b"ONLY_IN_ARCHIVE_A".repeat(32);
    let b_only = b"ONLY_IN_ARCHIVE_B".repeat(32);

    // (a) Two ZIPs & (b) Two RAR4s with identical member path `info.bin`
    for (tag, use_rar, renamed_second) in [
        ("dupzip", false, "info_1.bin"),
        ("duprar", true, "info(1).bin"),
    ] {
        let mut env = PostProcEnv::new(&tmp.path().join(tag), tag, false);
        if use_rar {
            for (arc_name, info, uniq_name, uniq_data) in [
                ("a.rar", info_a.as_slice(), "a_only.bin", a_only.as_slice()),
                ("b.rar", info_b.as_slice(), "b_only.bin", b_only.as_slice()),
            ] {
                create_rar4_volumes_real(
                    &[("info.bin", info), (uniq_name, uniq_data)],
                    env.work_dir(),
                    &[arc_name.to_string()],
                    false,
                    None,
                )
                .unwrap();
            }
            env.bytes_tried = (info_a.len() + info_b.len()) as u64;
        } else {
            let za = stored_zip_entries(&[("info.bin", &info_a), ("a_only.bin", &a_only)]);
            let zb = stored_zip_entries(&[("info.bin", &info_b), ("b_only.bin", &b_only)]);
            std::fs::write(env.work_dir().join("a.zip"), &za).unwrap();
            std::fs::write(env.work_dir().join("b.zip"), &zb).unwrap();
            env.bytes_tried = (za.len() + zb.len()) as u64;
        }

        env.run_expect_completed(&[
            ("info.bin", &info_a),
            (renamed_second, &info_b),
            ("a_only.bin", &a_only),
            ("b_only.bin", &b_only),
        ])
        .await;

        if use_rar {
            assert!(
                env.job.stage_log.iter().any(|s| {
                    s.name == "Unpack"
                        && s.actions
                            .iter()
                            .any(|a| a.contains("Renamed 1 colliding archive member(s)"))
                }),
                "Unpack stage log must record collision renames; got {:?}",
                env.job.stage_log
            );
        }
    }

    // (c) `flat_unpack = true` on a single ZIP and single RAR4 with colliding subdir filenames
    for use_rar in [false, true] {
        let tag = if use_rar {
            "flat_dup_rar"
        } else {
            "flat_dup_zip"
        };
        let mut env = PostProcEnv::new(&tmp.path().join(tag), tag, false);
        env.cfg.flat_unpack = true;
        let members: &[(&str, &[u8])] = &[
            ("Season 1/ep.bin", &info_a),
            ("Season 2/ep.bin", &info_b),
        ];
        if use_rar {
            create_rar4_volumes_real(
                members,
                env.work_dir(),
                &["flat_dup.rar".to_string()],
                false,
                None,
            )
            .unwrap();
        } else {
            std::fs::write(
                env.work_dir().join("flat_dup.zip"),
                stored_zip_entries(members),
            )
            .unwrap();
        }
        env.bytes_tried = (info_a.len() + info_b.len()) as u64;
        let second_name = if use_rar { "ep(1).bin" } else { "ep_1.bin" };
        env.run_expect_completed(&[("ep.bin", &info_a), (second_name, &info_b)])
            .await;
    }
}

#[tokio::test]
async fn test_single_top_level_wrapper_dir_unwrapping_end_to_end() {
    let tmp = tempdir().unwrap();

    let p_subsole = vec![0x55u8; 70 * 1024];
    let ifo = vec![0x61u8; 4096];
    let vob = vec![0x62u8; 70 * 1024];
    let inner_data = vec![0x71u8; 8192];
    let readme = vec![0x72u8; 2048];
    let inner_zip = stored_zip_entries(&[("inner.bin", &inner_data)]);
    let idx = vec![0x81u8; 4096];
    let cert = vec![0x82u8; 2048];
    let p_wrap2 = vec![0x83u8; 70 * 1024];

    struct UnwrapCase<'a> {
        tag: &'a str,
        zip_entries: &'a [(&'a str, &'a [u8])],
        expected_files: &'a [(&'a str, &'a [u8])],
        unwrapped_dir: &'a str,
    }

    let cases: &[UnwrapCase<'_>] = &[
        UnwrapCase {
            tag: "subsole",
            zip_entries: &[("Some.Folder/ep.bin", &p_subsole)],
            expected_files: &[("subsole.bin", &p_subsole)],
            unwrapped_dir: "Some.Folder",
        },
        UnwrapCase {
            tag: "vts",
            zip_entries: &[
                ("Film/VIDEO_TS/VIDEO_TS.IFO", &ifo),
                ("Film/VIDEO_TS/VTS_01_1.VOB", &vob),
            ],
            expected_files: &[
                ("VIDEO_TS/VIDEO_TS.IFO", &ifo),
                ("VIDEO_TS/VTS_01_1.VOB", &vob),
            ],
            unwrapped_dir: "Film",
        },
        UnwrapCase {
            tag: "nestzip",
            zip_entries: &[
                ("Disc1/inner.zip", &inner_zip),
                ("Disc1/readme.bin", &readme),
            ],
            expected_files: &[("inner.bin", &inner_data), ("readme.bin", &readme)],
            unwrapped_dir: "Disc1",
        },
        UnwrapCase {
            tag: "wrapbd",
            zip_entries: &[
                ("Wrap/Movie.2024/BDMV/index.bdmv", &idx),
                ("Wrap/Movie.2024/CERTIFICATE/id.bdmv", &cert),
            ],
            expected_files: &[
                ("Movie.2024/BDMV/index.bdmv", &idx),
                ("Movie.2024/CERTIFICATE/id.bdmv", &cert),
            ],
            unwrapped_dir: "Wrap",
        },
        UnwrapCase {
            tag: "wrap2",
            zip_entries: &[("Outer/Inner/ep.bin", &p_wrap2)],
            expected_files: &[("Inner/wrap2.bin", &p_wrap2)],
            unwrapped_dir: "Outer",
        },
    ];

    for c in cases {
        let mut env = PostProcEnv::new(&tmp.path().join(c.tag), c.tag, false);
        let zbytes = stored_zip_entries(c.zip_entries);
        std::fs::write(env.work_dir().join(format!("{}.zip", c.tag)), &zbytes).unwrap();
        env.bytes_tried = zbytes.len() as u64;
        let (final_dir, _, _, _) = env.run_expect_completed(c.expected_files).await;
        assert!(!final_dir.join(c.unwrapped_dir).exists());
    }
}

#[tokio::test]
async fn test_deobfuscation_rules_across_subdirs_and_multi_file_jobs() {
    let tmp = tempdir().unwrap();

    // (a) `obfmulti` (flat=false & flat=true): two hex-obfuscated files keep their original names
    let hex_a = "0123456789abcdef0123456789abcdef.bin";
    let hex_b = "fedcba9876543210fedcba9876543210.bin";
    let body_a = vec![0xA1u8; 128 * 1024];
    let body_b = vec![0xB2u8; 128 * 1024];
    for flat in [false, true] {
        let tag = if flat { "obfmulti_flat" } else { "obfmulti" };
        let mut env = PostProcEnv::new(&tmp.path().join(tag), "obfmulti", false);
        env.cfg.flat_unpack = flat;
        let zbytes = stored_zip_entries(&[
            (&format!("Season 1/{hex_a}"), &body_a),
            (&format!("Season 2/{hex_b}"), &body_b),
        ]);
        std::fs::write(env.work_dir().join("obfmulti.zip"), &zbytes).unwrap();
        env.bytes_tried = zbytes.len() as u64;

        let s1_rel = format!("Season 1/{hex_a}");
        let s2_rel = format!("Season 2/{hex_b}");
        let expected: [(&str, &[u8]); 2] = if flat {
            [(hex_a, &body_a), (hex_b, &body_b)]
        } else {
            [(&s1_rel, &body_a), (&s2_rel, &body_b)]
        };
        env.run_expect_completed(&expected).await;
    }

    // (b) `wrapnfo`: `Some.Folder/ep.bin` inside ZIP + top-level `rel.nfo`
    {
        let mut env = PostProcEnv::new(&tmp.path().join("wrapnfo"), "wrapnfo", false);
        let payload = vec![0x91u8; 80 * 1024];
        let nfo = b"Release NFO info\n";
        let zbytes = stored_zip_entries(&[("Some.Folder/ep.bin", &payload)]);
        std::fs::write(env.work_dir().join("wrapnfo.zip"), &zbytes).unwrap();
        std::fs::write(env.work_dir().join("rel.nfo"), nfo).unwrap();
        env.bytes_tried = zbytes.len() as u64;

        env.run_expect_completed(&[
            ("Some.Folder/wrapnfo.bin", &payload),
            ("rel.nfo", nfo.as_slice()),
        ])
        .await;
    }

    // (c) `dupmv`: two 5 MiB multi-volume RAR4 sets each containing `info.bin`
    {
        let mut env = PostProcEnv::new(&tmp.path().join("dupmv"), "dupmv", false);
        let mv_a = vec![0x31u8; 5 * 1024 * 1024];
        let mv_b = vec![0x42u8; 5 * 1024 * 1024];
        for (prefix, data) in [("a", &mv_a), ("b", &mv_b)] {
            create_rar4_volumes_real(
                &[("info.bin", data.as_slice())],
                env.work_dir(),
                &[
                    format!("{prefix}.part1.rar"),
                    format!("{prefix}.part2.rar"),
                ],
                false,
                None,
            )
            .unwrap();
        }
        env.bytes_tried = (mv_a.len() + mv_b.len()) as u64;
        env.run_expect_completed(&[("dupmv.bin", &mv_a), ("info(1).bin", &mv_b)])
            .await;
    }
}

#[tokio::test]
async fn test_stale_unpack_staging_cleaned_on_restart_and_du_drop() {
    let tmp = tempdir().unwrap();
    let full_movie = synth_bytes(80 * 1024, 37, 11, None);
    let stale_partial = vec![0xDEu8; 1024];

    // (a) Post-processing unpack after simulated crash clears stale `_UNPACK_<nzo>/movie.bin`
    {
        let mut env = PostProcEnv::new(&tmp.path().join("stale_pp"), "stale_pp", false);
        create_rar4_volumes_real(
            &[("movie.bin", full_movie.as_slice())],
            env.work_dir(),
            &["rel.part1.rar".to_string(), "rel.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();

        let unpack_dir = env.work_dir().join(format!("_UNPACK_{}", env.job.nzo_id));
        std::fs::create_dir_all(&unpack_dir).unwrap();
        std::fs::write(unpack_dir.join("movie.bin"), &stale_partial).unwrap();

        env.bytes_tried = full_movie.len() as u64;
        let (final_dir, _, _, _) = env
            .run_expect_completed(&[("stale_pp.bin", full_movie.as_slice())])
            .await;
        assert!(!final_dir.join("movie_1.bin").exists());
    }

    // (b) DirectUnpacker graceful Drop cleanup + crash-restart stale `_UNPACK_` cleanup
    {
        let mut env = PostProcEnv::new(&tmp.path().join("stale_du"), "stale_du", false);
        let vols = create_rar4_volumes_real(
            &[("movie.bin", full_movie.as_slice())],
            env.work_dir(),
            &["rel.part1.rar".to_string(), "rel.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();

        let unpack_dir = env.work_dir().join(format!("_UNPACK_{}", env.job.nzo_id));

        {
            let mut du = DirectUnpacker::new(unpack_dir.clone(), false);
            assert!(du.feed_volume(&vols[0]).unwrap());
            assert!(unpack_dir.join("movie.bin").exists());
        }
        assert!(
            !unpack_dir.exists(),
            "dropping unfinished DirectUnpacker must clean up _UNPACK_ staging dir"
        );

        std::fs::create_dir_all(&unpack_dir).unwrap();
        std::fs::write(unpack_dir.join("movie.bin"), &stale_partial).unwrap();

        let mut du = DirectUnpacker::new(unpack_dir.clone(), false);
        assert!(du.feed_volume(&vols[0]).unwrap());
        assert!(du.feed_volume(&vols[1]).unwrap());
        let du_rep = du
            .finish()
            .expect("fresh DirectUnpacker must finish cleanly");
        assert_eq!(du_rep.extracted_files, vec![unpack_dir.join("movie.bin")]);

        let res = run_post_processing(
            &env.cfg,
            &env.store,
            &mut env.job,
            "alt.binaries.test",
            1,
            100,
            full_movie.len() as u64,
            None,
            Some(du_rep),
            None,
            &NoopPar2Fetcher,
            &env.faults,
            Arc::clone(&env.cancel),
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

fn copy_rar5_fixture(name: &str, dest: &Path) -> Vec<PathBuf> {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/real_rar5")
        .join(name);
    std::fs::create_dir_all(dest).unwrap();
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
}

fn assert_rar5_extract_and_du(
    label: &str,
    vols: &[PathBuf],
    all_files: &[PathBuf],
    dir: &Path,
    pws: &[PasswordCandidate],
    expected_payload: &[u8],
) {
    let out_ok = dir.join("out_ok");
    match extract_archive_set(&vols[0], all_files, &out_ok, false, pws).unwrap() {
        ExtractOutcome::Success(r) => {
            assert_eq!(
                std::fs::read(&r.extracted_files[0]).unwrap(),
                expected_payload
            );
        }
        other => panic!("{label} intact extract failed: {other:?}"),
    }

    let du_ok = dir.join("du_ok");
    let mut du = if pws.is_empty() {
        DirectUnpacker::new(du_ok, false)
    } else {
        DirectUnpacker::with_passwords(du_ok, false, pws.to_vec())
    };
    for v in vols {
        assert!(du.feed_volume(v).unwrap());
    }
    let du_rep = du
        .finish()
        .unwrap_or_else(|| panic!("{label} DU must finish"));
    assert_eq!(
        std::fs::read(&du_rep.extracted_files[0]).unwrap(),
        expected_payload
    );
}

fn assert_rar5_blake2sp_bitflip_rejected(
    label: &str,
    vols: &[PathBuf],
    dir: &Path,
    pws: &[PasswordCandidate],
) {
    let mut flipped = std::fs::read(&vols[1]).unwrap();
    let pos = flipped.len() / 2;
    flipped[pos] ^= 0x01;
    std::fs::write(&vols[1], &flipped).unwrap();

    match extract_archive_set(&vols[0], vols, &dir.join("out_flip"), false, pws).unwrap() {
        ExtractOutcome::Corrupt(msg) => {
            assert!(
                msg.contains("BLAKE2sp"),
                "{label}: expected BLAKE2sp error, got: {msg}"
            );
        }
        other => panic!("{label} flipped bit MUST fail as Corrupt, got {other:?}"),
    }

    let du_dir = dir.join("du_flip");
    let mut du_flip = if pws.is_empty() {
        DirectUnpacker::new(du_dir, false)
    } else {
        DirectUnpacker::with_passwords(du_dir, false, pws.to_vec())
    };
    for v in vols {
        let _ = du_flip.feed_volume(v).unwrap();
    }
    assert!(
        du_flip.finish().is_none(),
        "DirectUnpacker MUST reject {label} with flipped bit"
    );
}

#[test]
fn test_real_rar5_fixtures_end_to_end() {
    use nzbrush_core::rar_recovery::attempt_rar_recovery;

    let tmp = tempdir().unwrap();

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
        let files = copy_rar5_fixture("m3_filter", &dir);
        let vols: Vec<PathBuf> = files
            .iter()
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("rar"))
            .cloned()
            .collect();
        let orig_part2 = std::fs::read(&vols[1]).unwrap();

        assert_rar5_extract_and_du("m3_filter", &vols, &files, &dir, &[], &payload_200k);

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
        let vols = copy_rar5_fixture("enc_p", &dir);
        assert_rar5_extract_and_du("enc_p", &vols, &vols, &dir, &good_pw, payload_44k);

        assert!(matches!(
            extract_archive_set(&vols[0], &vols, &dir.join("out_badpw"), false, &bad_pw).unwrap(),
            ExtractOutcome::WrongPassword { encrypted: true }
        ));

        let partial_vols = vec![vols[0].clone(), vols[2].clone()];
        assert!(matches!(
            extract_archive_set(
                &partial_vols[0],
                &partial_vols,
                &dir.join("out_missing"),
                false,
                &good_pw,
            )
            .unwrap(),
            ExtractOutcome::Corrupt(_)
        ));
    }

    // 3. `enc_hp` (RAR5 -m3 -hp header-encrypted) + corrupt later volume -> Corrupt
    {
        let dir = tmp.path().join("enc_hp");
        let vols = copy_rar5_fixture("enc_hp", &dir);
        assert_rar5_extract_and_du("enc_hp", &vols, &vols, &dir, &good_pw, payload_44k);

        let mut bad_v2 = std::fs::read(&vols[1]).unwrap();
        let mid = bad_v2.len() / 2;
        bad_v2[mid] ^= 0xFF;
        std::fs::write(&vols[1], &bad_v2).unwrap();
        assert!(matches!(
            extract_archive_set(&vols[0], &vols, &dir.join("out_corrupt"), false, &good_pw)
                .unwrap(),
            ExtractOutcome::Corrupt(_)
        ));
    }

    // 4. `htb_plain` (RAR5 -htb BLAKE2sp) intact + 1-bit flip caught by BOTH extract & DU
    {
        let dir = tmp.path().join("htb_plain");
        let vols = copy_rar5_fixture("htb_plain", &dir);
        assert_rar5_extract_and_du("htb_plain", &vols, &vols, &dir, &[], payload_44k);
        assert_rar5_blake2sp_bitflip_rejected("htb_plain", &vols, &dir, &[]);
    }

    // 5. `htb_enc_p` (RAR5 -htb -p MAC-BLAKE2sp)
    {
        let dir = tmp.path().join("htb_enc_p");
        let vols = copy_rar5_fixture("htb_enc_p", &dir);
        assert_rar5_extract_and_du("htb_enc_p", &vols, &vols, &dir, &good_pw, payload_44k);
        assert!(matches!(
            extract_archive_set(&vols[0], &vols, &dir.join("out_badpw"), false, &bad_pw).unwrap(),
            ExtractOutcome::WrongPassword { encrypted: true }
        ));
        assert_rar5_blake2sp_bitflip_rejected("htb_enc_p", &vols, &dir, &good_pw);
    }
}

#[test]
fn rar5_dictionary_larger_than_4mib_real_fixture() {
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

    let tmp = tempdir().unwrap();
    let vols = copy_rar5_fixture("dict16m", tmp.path());
    assert_eq!(vols.len(), 4);
    assert_rar5_extract_and_du("dict16m", &vols, &vols, tmp.path(), &[], &payload);
}
