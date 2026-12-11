use super::*;

#[tokio::test]
async fn opt4_cross_fs_direct_unpack_and_publish_positive_e2e() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::config::CategoryConfig;

    let tmp = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..(96 * 1024))
        .map(|i| ((i * 61 + 7) & 0xff) as u8)
        .collect();
    let nfo_bytes = b"Release NFO companion metadata\n";

    // Positive E2E 1: Normal subdir publish (`simulate_different_target_fs = true`)
    // Multi-volume RAR + companion `.nfo` -> extracts directly on `target_base/.nzbrush_unpack_<id>`,
    // stages on `target_base/.nzbrush_publish_<id>`, publishes atomically into `target_base/<job>`,
    // wipes pre-existing stale remote staging dirs, leaves ZERO hidden staging dirs in `target_base`.
    {
        let tag = "opt4_pos1_normal_subdir";
        let nzb_files = ["movie.part1.rar", "movie.part2.rar", "release.nfo"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;

        let vol_names = ["movie.part1.rar".to_string(), "movie.part2.rar".to_string()];
        create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &vol_names,
            false,
            None,
        )
        .unwrap();
        std::fs::write(job.work_dir.join("release.nfo"), nfo_bytes).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        // Pre-seed stale target-FS staging dirs to prove Opt 4 target-FS staging actually executes
        // and wipes prior crashed leftovers.
        let safe_id = nzbrush_core::nzb::sanitize_filename(&job.nzo_id);
        let stale_unpack = cfg.complete_dir.join(format!(".nzbrush_unpack_{safe_id}"));
        let stale_publish = cfg.complete_dir.join(format!(".nzbrush_publish_{safe_id}"));
        std::fs::create_dir_all(&stale_unpack).unwrap();
        std::fs::create_dir_all(&stale_publish).unwrap();
        std::fs::write(stale_unpack.join("stale_unpack.txt"), b"stale-u").unwrap();
        std::fs::write(stale_publish.join("stale_publish.txt"), b"stale-p").unwrap();

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(true, Ordering::SeqCst);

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
            &faults,
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                used_direct_unpack,
                ..
            } => {
                assert!(!used_direct_unpack);
                assert_eq!(final_dir, cfg.complete_dir.join(tag));
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                assert_eq!(
                    std::fs::read(final_dir.join("release.nfo")).unwrap(),
                    nfo_bytes
                );
                assert!(!final_dir.join("stale_unpack.txt").exists());
                assert!(!final_dir.join("stale_publish.txt").exists());
                assert!(!final_dir.join("movie.part1.rar").exists());
                assert!(!final_dir.join("movie.part2.rar").exists());
                assert!(
                    !job.work_dir.exists(),
                    "work_dir must be removed after commit"
                );
                assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // Positive E2E 2: `omit_subdir = true` (category dir with trailing `*`)
    {
        let tag = "opt4_pos2_omit_subdir";
        let nzb_files = ["ep.part1.rar", "ep.part2.rar", "ep.nfo"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;
        cfg.categories.push(CategoryConfig {
            name: "tv_flat".into(),
            dir: "tv_flat*".into(),
            ..Default::default()
        });
        job.category = "tv_flat".into();
        let target_base = cfg.complete_dir.join("tv_flat");
        std::fs::create_dir_all(&target_base).unwrap();

        let vol_names = ["ep.part1.rar".to_string(), "ep.part2.rar".to_string()];
        create_rar5_volumes(
            &[("episode.mkv", payload.as_slice())],
            &job.work_dir,
            &vol_names,
            false,
            None,
        )
        .unwrap();
        std::fs::write(job.work_dir.join("ep.nfo"), nfo_bytes).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let safe_id = nzbrush_core::nzb::sanitize_filename(&job.nzo_id);
        let stale_unpack = target_base.join(format!(".nzbrush_unpack_{safe_id}"));
        let stale_publish = target_base.join(format!(".nzbrush_publish_{safe_id}"));
        std::fs::create_dir_all(&stale_unpack).unwrap();
        std::fs::create_dir_all(&stale_publish).unwrap();
        std::fs::write(stale_unpack.join("stale.txt"), b"old").unwrap();
        std::fs::write(stale_publish.join("stale_pub.txt"), b"old").unwrap();

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(true, Ordering::SeqCst);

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
            &faults,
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
                assert_eq!(final_dir, target_base);
                assert_eq!(final_files.len(), 2);
                assert_eq!(
                    std::fs::read(target_base.join("episode.mkv")).unwrap(),
                    payload
                );
                assert_eq!(
                    std::fs::read(target_base.join("ep.nfo")).unwrap(),
                    nfo_bytes
                );
                assert!(!target_base.join("stale.txt").exists());
                assert!(!target_base.join("stale_pub.txt").exists());
                assert!(!job.work_dir.exists());
                assert_no_hidden_nzbrush_staging_dirs(&target_base);
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // Positive E2E 3: Nested RAR inside RAR (`simulate_different_target_fs = true`)
    {
        let tag = "opt4_pos3_nested_rar";
        let nzb_files = ["outer.part1.rar", "outer.part2.rar"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;
        cfg.recursive_unpack = true;

        let inner_dir = tmp.path().join("opt4_pos3_inner_build");
        let inner_vols = create_rar5_volumes(
            &[("nested_movie.mkv", payload.as_slice())],
            &inner_dir,
            &["inner.part1.rar".to_string(), "inner.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        let inner_v1 = std::fs::read(&inner_vols[0]).unwrap();
        let inner_v2 = std::fs::read(&inner_vols[1]).unwrap();

        create_rar5_volumes(
            &[
                ("inner.part1.rar", inner_v1.as_slice()),
                ("inner.part2.rar", inner_v2.as_slice()),
            ],
            &job.work_dir,
            &["outer.part1.rar".to_string(), "outer.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let safe_id = nzbrush_core::nzb::sanitize_filename(&job.nzo_id);
        let stale_unpack = cfg.complete_dir.join(format!(".nzbrush_unpack_{safe_id}"));
        std::fs::create_dir_all(&stale_unpack).unwrap();
        std::fs::write(stale_unpack.join("stale.bin"), b"stale").unwrap();

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(true, Ordering::SeqCst);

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
            &faults,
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
                    std::fs::read(final_dir.join("nested_movie.mkv")).unwrap(),
                    payload
                );
                assert!(!final_dir.join("inner.part1.rar").exists());
                assert!(!final_dir.join("stale.bin").exists());
                assert!(!job.work_dir.exists());
                assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn opt4_cross_fs_direct_unpack_and_publish_negative_e2e() {
    use nzbrush_core::archive::{create_rar5_volumes, DirectUnpacker};
    use nzbrush_core::config::CategoryConfig;

    let tmp = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..(64 * 1024))
        .map(|i| ((i * 47 + 13) & 0xff) as u8)
        .collect();

    // Negative E2E 1: Unwanted extension inside RAR -> both Pause and Fail clean BOTH
    // `.nzbrush_unpack_*` and `.nzbrush_publish_*` in `target_base` and keep `work_dir` intact.
    for (mode, label) in [
        (UnwantedExtAction::Pause, "opt4_neg1_unwanted_pause"),
        (UnwantedExtAction::Fail, "opt4_neg1_unwanted_fail"),
    ] {
        let nzb_files = ["pack.part1.rar", "pack.part2.rar"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(label), label, &nzb_files);
        cfg.deobfuscate_final_filenames = false;
        cfg.unwanted_extensions = vec!["exe".into()];
        cfg.unwanted_extensions_mode = mode;

        create_rar5_volumes(
            &[
                ("payload.bin", payload.as_slice()),
                ("malware.exe", b"MZ-fake-exe"),
            ],
            &job.work_dir,
            &["pack.part1.rar".to_string(), "pack.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let safe_id = nzbrush_core::nzb::sanitize_filename(&job.nzo_id);
        let stale_unpack = cfg.complete_dir.join(format!(".nzbrush_unpack_{safe_id}"));
        let stale_publish = cfg.complete_dir.join(format!(".nzbrush_publish_{safe_id}"));
        std::fs::create_dir_all(&stale_unpack).unwrap();
        std::fs::create_dir_all(&stale_publish).unwrap();

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(true, Ordering::SeqCst);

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
            &faults,
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match mode {
            UnwantedExtAction::Pause => assert!(
                matches!(res, PostProcResult::Paused { .. }),
                "{label}: expected Paused, got {res:?}"
            ),
            UnwantedExtAction::Fail => assert!(
                matches!(res, PostProcResult::Failed { .. }),
                "{label}: expected Failed, got {res:?}"
            ),
            UnwantedExtAction::Off => unreachable!(),
        }
        assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);
        assert!(
            !cfg.complete_dir.join(label).exists(),
            "{label}: must not publish unwanted output"
        );
        assert!(
            job.work_dir.join("pack.part1.rar").is_file()
                && job.work_dir.join("pack.part2.rar").is_file(),
            "{label}: work_dir archives must stay intact"
        );
    }

    // Negative E2E 2: Wrong password encrypted RAR -> returns Paused, ZERO `.nzbrush_unpack_*`
    // leftover in `target_base`, `work_dir` intact.
    {
        let tag = "opt4_neg2_wrong_password";
        let nzb_files = ["secret.part1.rar", "secret.part2.rar"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.pause_on_pwrar = EncryptedArchivePolicy::Pause;
        job.password = Some("definitely-wrong-password".into());

        create_rar5_volumes(
            &[("secret.bin", payload.as_slice())],
            &job.work_dir,
            &[
                "secret.part1.rar".to_string(),
                "secret.part2.rar".to_string(),
            ],
            false,
            Some("actual-secret-password"),
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let safe_id = nzbrush_core::nzb::sanitize_filename(&job.nzo_id);
        let stale_unpack = cfg.complete_dir.join(format!(".nzbrush_unpack_{safe_id}"));
        std::fs::create_dir_all(&stale_unpack).unwrap();

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(true, Ordering::SeqCst);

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
            &faults,
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        assert!(
            matches!(res, PostProcResult::Paused { .. }),
            "{tag}: expected Paused on wrong password, got {res:?}"
        );
        assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);
        assert!(job.work_dir.join("secret.part1.rar").is_file());
        assert!(job.work_dir.join("secret.part2.rar").is_file());
    }

    // Negative E2E 3a & 3b: `disk_full_complete` and `fail_at_publish_start` faults ->
    // return error, ZERO `.nzbrush_unpack_*` or `.nzbrush_publish_*` leftover, `work_dir` intact.
    for (fault_kind, tag) in [
        ("disk_full", "opt4_neg3_disk_full"),
        ("fail_at_publish", "opt4_neg3_fail_at_publish"),
        ("fail_after_publish", "opt4_neg3_fail_after_publish"),
    ] {
        let nzb_files = ["rel.part1.rar", "rel.part2.rar"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;

        create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &["rel.part1.rar".to_string(), "rel.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let safe_id = nzbrush_core::nzb::sanitize_filename(&job.nzo_id);
        std::fs::create_dir_all(cfg.complete_dir.join(format!(".nzbrush_unpack_{safe_id}")))
            .unwrap();
        std::fs::create_dir_all(cfg.complete_dir.join(format!(".nzbrush_publish_{safe_id}")))
            .unwrap();

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(true, Ordering::SeqCst);
        match fault_kind {
            "disk_full" => faults.disk_full_complete.store(true, Ordering::SeqCst),
            "fail_at_publish" => faults.fail_at_publish_start.store(true, Ordering::SeqCst),
            "fail_after_publish" => faults
                .fail_after_publish_before_commit
                .store(true, Ordering::SeqCst),
            _ => unreachable!(),
        }

        let err = run_post_processing(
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
            &faults,
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap_err();

        match fault_kind {
            "disk_full" => {
                assert!(matches!(err, NzbError::DiskFull(_)), "{tag}: got {err:?}");
                assert!(!cfg.complete_dir.join(tag).exists());
            }
            "fail_at_publish" => {
                assert!(matches!(err, NzbError::Storage(_)), "{tag}: got {err:?}");
                assert!(!cfg.complete_dir.join(tag).exists());
            }
            "fail_after_publish" => {
                assert!(matches!(err, NzbError::Storage(_)), "{tag}: got {err:?}");
                assert_eq!(
                    std::fs::read(cfg.complete_dir.join(tag).join("payload.bin")).unwrap(),
                    payload
                );
            }
            _ => unreachable!(),
        }
        assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);
        assert!(
            job.work_dir.join("rel.part1.rar").is_file()
                && job.work_dir.join("rel.part2.rar").is_file(),
            "{tag}: work_dir archives must stay intact on fault"
        );
    }

    // Negative E2E 3c: Deterministic cancellation right after target-FS unpack dir is created ->
    // returns `Err(Cancelled)`, ZERO `.nzbrush_unpack_*` leftover, `work_dir` intact.
    {
        struct CancelAfterBootstrapFetcher {
            cancel: Arc<AtomicBool>,
        }
        impl Par2VolumeFetcher for CancelAfterBootstrapFetcher {
            async fn fetch_recovery_volumes(
                &self,
                _target_set_id: [u8; 16],
                _needed_slices: usize,
            ) -> Result<Par2RecoveryFetchReport> {
                Ok(Par2RecoveryFetchReport::default())
            }

            async fn fetch_missing_index_volumes(
                &self,
                _existing_set_ids: &HashSet<[u8; 16]>,
            ) -> Result<Par2RecoveryFetchReport> {
                self.cancel.store(true, Ordering::Relaxed);
                Ok(Par2RecoveryFetchReport::default())
            }
        }

        let tag = "opt4_neg3_cancel_unpack";
        let nzb_files = ["rel.part1.rar", "rel.part2.rar"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;

        create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &["rel.part1.rar".to_string(), "rel.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let safe_id = nzbrush_core::nzb::sanitize_filename(&job.nzo_id);
        let stale_unpack = cfg.complete_dir.join(format!(".nzbrush_unpack_{safe_id}"));
        std::fs::create_dir_all(&stale_unpack).unwrap();
        std::fs::write(stale_unpack.join("stale.txt"), b"must-be-cleaned").unwrap();

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(true, Ordering::SeqCst);
        let cancel = Arc::new(AtomicBool::new(false));
        let fetcher = CancelAfterBootstrapFetcher {
            cancel: Arc::clone(&cancel),
        };

        let err = run_post_processing(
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
            &fetcher,
            &faults,
            cancel,
        )
        .await
        .unwrap_err();

        assert!(matches!(err, NzbError::Cancelled), "{tag}: got {err:?}");
        assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);
        assert!(job.work_dir.join("rel.part1.rar").is_file());
        assert!(job.work_dir.join("rel.part2.rar").is_file());
    }

    // Negative E2E 4a: `target_base` outside `allowed_root_dirs` -> falls back cleanly to local
    // staging during unpack without touching outside path, and fails only at Step 5 security check.
    {
        let tag = "opt4_neg4_outside_allowed_roots";
        let nzb_files = ["rel.part1.rar", "rel.part2.rar"];
        let base = tmp.path().join(tag);
        let (mut cfg, store, mut job) = make_postproc_test_env(&base, tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;
        cfg.categories.push(CategoryConfig {
            name: "escape".into(),
            dir: "../../escaped_target_opt4".into(),
            ..Default::default()
        });
        job.category = "escape".into();
        let escaped_dir = base.parent().unwrap().join("escaped_target_opt4");
        assert!(!escaped_dir.exists());

        create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &["rel.part1.rar".to_string(), "rel.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(true, Ordering::SeqCst);

        let err = run_post_processing(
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
            &faults,
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap_err();

        assert!(
            matches!(err, NzbError::SecurityBoundary(_)),
            "{tag}: expected SecurityBoundary at Step 5, got {err:?}"
        );
        assert_eq!(
            job.status,
            JobStatus::Moving,
            "{tag}: unpack must have completed locally and reached Step 5 before boundary check"
        );
        assert!(
            !escaped_dir.exists(),
            "{tag}: must never create directory outside allowed_root_dirs"
        );
    }

    // Negative E2E 4b: Read-only `target_base` -> falls back gracefully to local staging without
    // failing early during unpack (skipped if running with root write privileges).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let tag = "opt4_neg4_readonly_target_base";
        let nzb_files = ["rel.part1.rar", "rel.part2.rar"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;
        cfg.unwanted_extensions = vec!["exe".into()];
        cfg.unwanted_extensions_mode = UnwantedExtAction::Pause;

        create_rar5_volumes(
            &[
                ("payload.bin", payload.as_slice()),
                ("trigger_pause.exe", b"exe"),
            ],
            &job.work_dir,
            &["rel.part1.rar".to_string(), "rel.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        std::fs::set_permissions(&cfg.complete_dir, std::fs::Permissions::from_mode(0o555))
            .unwrap();
        let probe_is_blocked = std::fs::create_dir(cfg.complete_dir.join(".root_probe")).is_err();
        if !probe_is_blocked {
            // Running as root (can bypass 0o555); clean up probe and restore mode.
            let _ = std::fs::remove_dir(cfg.complete_dir.join(".root_probe"));
            let _ =
                std::fs::set_permissions(&cfg.complete_dir, std::fs::Permissions::from_mode(0o755));
        } else {
            let faults = FaultInjector::new();
            faults
                .simulate_different_target_fs
                .store(true, Ordering::SeqCst);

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
                &faults,
                Arc::new(AtomicBool::new(false)),
            )
            .await;

            // Restore writable permissions before assertions/tempdir drop.
            let _ =
                std::fs::set_permissions(&cfg.complete_dir, std::fs::Permissions::from_mode(0o755));

            match res.unwrap() {
                PostProcResult::Paused { stages, .. } => {
                    assert!(
                        stages.iter().any(|s| s.name == "Unpack"),
                        "{tag}: unpack must succeed via local fallback when target_base is read-only"
                    );
                }
                other => {
                    panic!("{tag}: expected Paused after local unpack fallback, got {other:?}")
                }
            }
            assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);
        }
    }

    // Negative E2E 5: Direct Unpack reused (`used_direct_unpack == true`) -> keeps local
    // `work_dir/_UNPACK_` and publishes cleanly without creating target-FS staging dirs.
    {
        let tag = "opt4_neg5_direct_unpack_reused";
        let nzb_files = ["movie.part1.rar", "movie.part2.rar"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;

        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &["movie.part1.rar".to_string(), "movie.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let local_unpack = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        let mut du = DirectUnpacker::new(local_unpack.clone(), false);
        assert!(du.feed_volume(&vols[0]).unwrap());
        assert!(du.feed_volume(&vols[1]).unwrap());
        let du_rep = du.finish().expect("DirectUnpacker must finish cleanly");
        std::fs::write(local_unpack.join("du_sentinel.txt"), b"local-du-reused").unwrap();

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(true, Ordering::SeqCst);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            Some(du_rep),
            None,
            &NoopPar2Fetcher,
            &faults,
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                used_direct_unpack,
                ..
            } => {
                assert!(
                    used_direct_unpack,
                    "{tag}: Direct Unpack must be reused instead of target-FS re-unpack"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("du_sentinel.txt")).unwrap(),
                    b"local-du-reused"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                assert!(!job.work_dir.exists());
                assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }
}

#[test]
fn sweep_orphaned_target_fs_staging_dirs_protects_busy_unknown_instances_symlinks_and_files() {
    use nzbrush_core::config::CategoryConfig;

    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("sandbox");
    let mut cfg = Config::with_base_dir(&base);
    let tv_dir = base.join("tv");
    let outside_dir = tmp.path().join("outside_unallowed");
    std::fs::create_dir_all(&cfg.complete_dir).unwrap();
    std::fs::create_dir_all(&tv_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    cfg.categories.push(CategoryConfig {
        name: "tv".into(),
        dir: tv_dir.to_string_lossy().into_owned(),
        ..Default::default()
    });
    cfg.categories.push(CategoryConfig {
        name: "outside".into(),
        dir: "../../outside_unallowed".into(),
        ..Default::default()
    });

    // Orphaned directories owned by THIS instance (must be swept via atomic trash rename).
    let orphan_unpack = cfg.complete_dir.join(".nzbrush_unpack_NZBrush_nzo_old1");
    let orphan_publish = tv_dir.join(".nzbrush_publish_NZBrush_nzo_old2");
    let orphan_trash = tv_dir.join(".nzbrush_trash_NZBrush_nzo_old1.__999_1");
    std::fs::create_dir_all(&orphan_unpack).unwrap();
    std::fs::write(orphan_unpack.join("partial.mkv"), b"junk").unwrap();
    std::fs::create_dir_all(&orphan_publish).unwrap();
    std::fs::write(orphan_publish.join("partial.mkv"), b"junk").unwrap();
    std::fs::create_dir_all(&orphan_trash).unwrap();
    std::fs::write(orphan_trash.join("partial.mkv"), b"junk").unwrap();

    // Unknown job IDs owned by ANOTHER NZBrush instance sharing the NAS mount (must NEVER be touched).
    let foreign_unpack = tv_dir.join(".nzbrush_unpack_NZBrush_nzo_foreign_instance");
    let foreign_publish = cfg
        .complete_dir
        .join(".nzbrush_publish_NZBrush_nzo_foreign_instance");
    let foreign_trash = tv_dir.join(".nzbrush_trash_NZBrush_nzo_foreign_instance.__777_1");
    std::fs::create_dir_all(&foreign_unpack).unwrap();
    std::fs::write(foreign_unpack.join("active.mkv"), b"live-data").unwrap();
    std::fs::create_dir_all(&foreign_publish).unwrap();
    std::fs::write(foreign_publish.join("active.mkv"), b"live-data").unwrap();
    std::fs::create_dir_all(&foreign_trash).unwrap();

    // Busy job staging directories owned by this instance (claim closure rejects -> preserved).
    let busy_unpack = cfg.complete_dir.join(".nzbrush_unpack_NZBrush_nzo_busy");
    let busy_publish = tv_dir.join(".nzbrush_publish_NZBrush_nzo_busy");
    std::fs::create_dir_all(&busy_unpack).unwrap();
    std::fs::create_dir_all(&busy_publish).unwrap();

    // Regular file and unrelated hidden dir (must be preserved).
    let reg_file = cfg
        .complete_dir
        .join(".nzbrush_unpack_NZBrush_nzo_old1_file");
    std::fs::write(&reg_file, b"keep-user-file").unwrap();
    let other_hidden = cfg.complete_dir.join(".other_hidden");
    std::fs::create_dir_all(&other_hidden).unwrap();

    // Outside allowed_root_dirs (must never be touched even if ID is known).
    let outside_orphan = outside_dir.join(".nzbrush_unpack_NZBrush_nzo_old1");
    std::fs::create_dir_all(&outside_orphan).unwrap();

    // Symlink named like a known orphan staging dir pointing to external dir (must never be followed/removed).
    #[cfg(unix)]
    let ext_target = {
        let ext = tmp.path().join("external_user_data");
        std::fs::create_dir_all(&ext).unwrap();
        std::fs::write(ext.join("precious.txt"), b"do-not-delete").unwrap();
        std::os::unix::fs::symlink(&ext, tv_dir.join(".nzbrush_unpack_NZBrush_nzo_sym")).unwrap();
        ext
    };

    let mut known: HashMap<String, String> = HashMap::new();
    for id in [
        "NZBrush_nzo_old1",
        "NZBrush_nzo_old2",
        "NZBrush_nzo_busy",
        "NZBrush_nzo_sym",
    ] {
        known.insert(nzbrush_core::nzb::sanitize_filename(id), id.to_string());
    }
    let mut busy = HashSet::new();
    busy.insert("NZBrush_nzo_busy".to_string());

    let mut claimed_ids: Vec<String> = Vec::new();
    let swept = sweep_orphaned_target_fs_staging_dirs(&cfg, &known, |raw_id, src, trash| {
        if busy.contains(raw_id) {
            return false;
        }
        let Ok(meta) = std::fs::symlink_metadata(src) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return false;
        }
        claimed_ids.push(raw_id.to_string());
        std::fs::rename(src, trash).is_ok()
    });
    assert_eq!(swept, 3);
    assert_eq!(claimed_ids.len(), 2);
    assert!(!orphan_unpack.exists());
    assert!(!orphan_publish.exists());
    assert!(!orphan_trash.exists());
    // Foreign instance directories must stay 100% untouched.
    assert_eq!(
        std::fs::read(foreign_unpack.join("active.mkv")).unwrap(),
        b"live-data"
    );
    assert_eq!(
        std::fs::read(foreign_publish.join("active.mkv")).unwrap(),
        b"live-data"
    );
    assert!(foreign_trash.is_dir());
    // Busy directories, regular files, unrelated hidden dirs, outside dirs, symlinks preserved.
    assert!(busy_unpack.is_dir());
    assert!(busy_publish.is_dir());
    assert_eq!(std::fs::read(&reg_file).unwrap(), b"keep-user-file");
    assert!(other_hidden.is_dir());
    assert!(outside_orphan.is_dir());
    #[cfg(unix)]
    {
        assert!(tv_dir.join(".nzbrush_unpack_NZBrush_nzo_sym").is_symlink());
        assert_eq!(
            std::fs::read(ext_target.join("precious.txt")).unwrap(),
            b"do-not-delete"
        );
    }

    // Per-job cleanup removes ONLY the specified job's directories (including trash leftovers)
    // and skips symlinks/files.
    let busy_trash = tv_dir.join(".nzbrush_trash_NZBrush_nzo_busy.__123_1");
    std::fs::create_dir_all(&busy_trash).unwrap();
    let cleaned = cleanup_target_fs_staging_dirs_for_job(&cfg, "NZBrush_nzo_busy");
    assert_eq!(cleaned, 3);
    assert!(!busy_unpack.exists());
    assert!(!busy_publish.exists());
    assert!(!busy_trash.exists());
    assert_eq!(
        std::fs::read(foreign_unpack.join("active.mkv")).unwrap(),
        b"live-data"
    );
    #[cfg(unix)]
    {
        assert_eq!(
            cleanup_target_fs_staging_dirs_for_job(&cfg, "NZBrush_nzo_sym"),
            0
        );
        assert_eq!(
            std::fs::read(ext_target.join("precious.txt")).unwrap(),
            b"do-not-delete"
        );
    }
}

#[tokio::test]
async fn vanished_extracted_or_staging_dir_aborts_instead_of_silent_data_loss() {
    use nzbrush_core::archive::create_rar5_volumes;

    let tmp = tempfile::tempdir().unwrap();
    let payload_a: Vec<u8> = (0..(64 * 1024))
        .map(|i| ((i * 37 + 11) & 0xff) as u8)
        .collect();
    let payload_b: Vec<u8> = (0..(64 * 1024))
        .map(|i| ((i * 59 + 23) & 0xff) as u8)
        .collect();

    // Case 1: Deleting an extracted file while unpack is still running MUST abort with
    // `Err(NzbError::Storage(_))` (NEVER silently `Completed`) and keep RAR sources intact.
    {
        let tag = "vanished_mid_unpack_no_silent_loss";
        let nzb_files = ["rel.part1.rar", "rel.part2.rar"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;
        job.pp_level = PostProcessLevel::Delete;
        store.update_job(&job).unwrap();

        let entries_data: Vec<(String, Vec<u8>)> = (0..160)
            .map(|idx| {
                let data = if idx % 2 == 0 {
                    payload_a.clone()
                } else {
                    payload_b.clone()
                };
                (format!("ep_{idx:03}.bin"), data)
            })
            .collect();
        let entry_refs: Vec<(&str, &[u8])> = entries_data
            .iter()
            .map(|(n, d)| (n.as_str(), d.as_slice()))
            .collect();
        create_rar5_volumes(
            &entry_refs,
            &job.work_dir,
            &["rel.part1.rar".to_string(), "rel.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let safe_id = nzbrush_core::nzb::sanitize_filename(&job.nzo_id);
        let target_unpack = cfg.complete_dir.join(format!(".nzbrush_unpack_{safe_id}"));
        let target_publish = cfg.complete_dir.join(format!(".nzbrush_publish_{safe_id}"));
        let final_dest = cfg.complete_dir.join(tag);
        let stop_watcher = Arc::new(AtomicBool::new(false));
        let deleted_mid_unpack = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop_watcher);
        let deleted_c = Arc::clone(&deleted_mid_unpack);
        let watch_target = target_unpack.clone();

        let watcher = std::thread::spawn(move || {
            let ep0 = watch_target.join("ep_000.bin");
            let ep10 = watch_target.join("ep_010.bin");
            let ep_last = watch_target.join("ep_159.bin");
            while !stop_c.load(Ordering::Relaxed) {
                if ep0.is_file()
                    && ep10.is_file()
                    && !ep_last.exists()
                    && !target_publish.exists()
                    && !final_dest.exists()
                    && std::fs::remove_file(&ep0).is_ok()
                {
                    // Confirm removal actually occurred BEFORE extraction reached the last entry.
                    if !ep_last.exists() && !target_publish.exists() && !final_dest.exists() {
                        deleted_c.store(true, Ordering::SeqCst);
                    }
                    break;
                }
                std::thread::yield_now();
            }
        });

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(true, Ordering::SeqCst);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            (payload_a.len() * 160) as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &faults,
            Arc::new(AtomicBool::new(false)),
        )
        .await;

        stop_watcher.store(true, Ordering::Relaxed);
        let _ = watcher.join();

        assert!(
            deleted_mid_unpack.load(Ordering::SeqCst),
            "watcher must observe and delete ep_000.bin strictly mid-unpack"
        );
        assert!(
            matches!(res, Err(NzbError::Storage(_))),
            "deleting an extracted file mid-unpack must abort with Storage error, got {res:?}"
        );
        assert!(
            job.work_dir.join("rel.part1.rar").is_file()
                && job.work_dir.join("rel.part2.rar").is_file(),
            "RAR sources must remain intact in work_dir when extracted file vanishes"
        );
        assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);
    }

    // Case 2: Deleting a staged file inside `.nzbrush_publish_*` before Step 5 publish finishes
    // MUST abort (NEVER silently return Completed with missing output) and keep RAR sources intact.
    {
        let tag = "vanished_mid_publish_no_silent_loss";
        let nzb_files = ["rel.part1.rar", "rel.part2.rar"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;
        job.pp_level = PostProcessLevel::Delete;
        store.update_job(&job).unwrap();

        let entries_data: Vec<(String, Vec<u8>)> = (0..160)
            .map(|idx| {
                let data = if idx % 2 == 0 {
                    payload_a.clone()
                } else {
                    payload_b.clone()
                };
                (format!("pub_{idx:03}.bin"), data)
            })
            .collect();
        let entry_refs: Vec<(&str, &[u8])> = entries_data
            .iter()
            .map(|(n, d)| (n.as_str(), d.as_slice()))
            .collect();
        create_rar5_volumes(
            &entry_refs,
            &job.work_dir,
            &["rel.part1.rar".to_string(), "rel.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let safe_id = nzbrush_core::nzb::sanitize_filename(&job.nzo_id);
        let target_publish = cfg.complete_dir.join(format!(".nzbrush_publish_{safe_id}"));
        let stop_watcher = Arc::new(AtomicBool::new(false));
        let deleted_in_publish = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop_watcher);
        let deleted_c = Arc::clone(&deleted_in_publish);
        let watch_pub = target_publish.clone();

        let watcher = std::thread::spawn(move || {
            let p0 = watch_pub.join("pub_000.bin");
            while !stop_c.load(Ordering::Relaxed) {
                if p0.is_file() && std::fs::remove_file(&p0).is_ok() {
                    deleted_c.store(true, Ordering::SeqCst);
                    break;
                }
                std::thread::yield_now();
            }
        });

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(true, Ordering::SeqCst);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            (payload_a.len() * 160) as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &faults,
            Arc::new(AtomicBool::new(false)),
        )
        .await;

        stop_watcher.store(true, Ordering::Relaxed);
        let _ = watcher.join();

        if deleted_in_publish.load(Ordering::SeqCst) {
            assert!(
                matches!(res, Err(NzbError::Storage(_))),
                "deleting a file inside publish staging must abort with Storage error, got {res:?}"
            );
            assert!(
                job.work_dir.join("rel.part1.rar").is_file()
                    && job.work_dir.join("rel.part2.rar").is_file(),
                "RAR sources must stay intact when publish staging loses a file"
            );
            assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);
        } else {
            match res.unwrap() {
                PostProcResult::Completed { final_files, .. } => {
                    assert_eq!(final_files.len(), 160);
                }
                other => panic!("unexpected result: {other:?}"),
            }
        }
    }
}
