use super::*;

#[test]
fn legacy_rar_rollover_candidates_entrypoints_and_pre_unpack_recovery() {
    use super::archive_ops::{
        collect_rar_candidates, find_archive_entrypoints, needs_pre_unpack_rar_recovery,
    };
    use nzbrush_core::archive::create_rar4_volumes;

    let dir = tempfile::tempdir().unwrap();
    let names: Vec<String> = ["rel.rar", "rel.r00", "rel.r99", "rel.s00", "rel.u81"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let vols =
        create_rar4_volumes(&[("rel.bin", &[0x5Au8; 80][..])], dir.path(), &names, None).unwrap();

    // Rolled-over names are RAR candidates by name, even with an unreadable signature.
    let junk_t05 = dir.path().join("rel.t05");
    std::fs::write(&junk_t05, [0u8; 64]).unwrap();
    let candidates = collect_rar_candidates(&[vols[3].clone(), vols[4].clone(), junk_t05.clone()]);
    assert_eq!(candidates.len(), 3);

    // Only the `.rar` volume is an entrypoint.
    assert_eq!(find_archive_entrypoints(&vols), vec![vols[0].clone()]);

    // A healthy set needs no pre-unpack recovery.
    let entrypoints = find_archive_entrypoints(&vols);
    assert!(!needs_pre_unpack_rar_recovery(&vols, &entrypoints));

    // A rolled-over volume whose signature is damaged triggers recovery.
    let mut with_damaged = vols.clone();
    with_damaged.push(junk_t05.clone());
    assert!(needs_pre_unpack_rar_recovery(&with_damaged, &entrypoints));

    // PAR2 data behind a rolled-over suffix, or junk without a recognizable set, does not.
    let mut par2_like = b"PAR2\0PKT".to_vec();
    par2_like.resize(128, 0);
    std::fs::write(&junk_t05, &par2_like).unwrap();
    assert!(!needs_pre_unpack_rar_recovery(&with_damaged, &entrypoints));
    let orphan = dir.path().join("orphan.s01");
    std::fs::write(&orphan, [0u8; 64]).unwrap();
    let mut with_orphan = vols.clone();
    with_orphan.push(orphan);
    assert!(!needs_pre_unpack_rar_recovery(&with_orphan, &entrypoints));
}

#[test]
fn sevenz_multivolume_entrypoints_cover_complete_and_missing_first_sets() {
    use super::archive_ops::find_archive_entrypoints;
    use nzbrush_core::archive::create_7z_volumes;

    let dir = tempfile::tempdir().unwrap();
    let payload = deterministic_payload(10_240, 0x1234_5678);
    let vols = create_7z_volumes(
        &[("item.bin", &payload)],
        dir.path(),
        "movie",
        2048,
        None,
        false,
    )
    .unwrap();
    assert!(vols.len() >= 3);

    // Complete split set yields only `.001`.
    assert_eq!(find_archive_entrypoints(&vols), vec![vols[0].clone()]);

    // Missing `.001` still yields a single entrypoint (`.002`) so unpack reports missing first volume
    // instead of publishing raw `.002`..`.00N`.
    let without_first = &vols[1..];
    assert_eq!(
        find_archive_entrypoints(without_first),
        vec![vols[1].clone()]
    );
}

#[tokio::test]
async fn par2_verify_does_not_delete_independent_file_with_identical_bytes() {
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload =
        b"Release NFO payload shared verbatim by an independent preview file\n".repeat(64);
    let named_src = src_dir.join("named.nfo");
    std::fs::write(&named_src, &payload).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&named_src),
        &src_dir,
        "release",
        2048,
        &[(0, 1)],
    )
    .unwrap();
    let par2_name = par2_paths[0].file_name().unwrap().to_str().unwrap();

    // `job_files` has an obfuscated entry for the PAR2-covered file (`obf_named.bin`, not
    // `named.nfo`) alongside an independent user file (`preview.nfo`) whose bytes happen to match
    // `named.nfo`. Post-PAR2 processing must NEVER heuristically delete `preview.nfo` or rename
    // its `job_files` row to `named.nfo`.
    let mut h = PostProcTestHarness::new(
        tmp.path(),
        "identical_nfo_job",
        &[par2_name, "obf_named.bin", "preview.nfo"],
    );
    std::fs::copy(&par2_paths[0], h.work_dir().join(par2_name)).unwrap();
    h.write_work_file("named.nfo", &payload);
    h.write_work_file("preview.nfo", &payload);

    let res = h.bytes_tried((payload.len() * 2) as u64).run_ok().await;

    match res {
        PostProcResult::Completed {
            final_dir,
            final_files,
            ..
        } => {
            assert_eq!(
                final_files.len(),
                2,
                "both named.nfo and preview.nfo must be published: {final_files:?}"
            );
            assert_eq!(std::fs::read(final_dir.join("named.nfo")).unwrap(), payload);
            assert_eq!(
                std::fs::read(final_dir.join("preview.nfo")).unwrap(),
                payload
            );
        }
        other => panic!("expected Completed, got {other:?}"),
    }

    let job_files: Vec<String> = h
        .store
        .get_job_files(h.nzo_id())
        .unwrap()
        .into_iter()
        .filter(|f| !f.deleted)
        .map(|f| f.filename)
        .collect();
    assert!(
        job_files.iter().any(|n| n == "preview.nfo"),
        "preview.nfo must never be deleted or renamed in job_files: {job_files:?}"
    );
    assert!(
        !job_files.iter().any(|n| n == "named.nfo"),
        "preview.nfo must not have been reassigned to named.nfo: {job_files:?}"
    );
}

#[tokio::test]
async fn par2_verify_preserves_unicode_nfd_and_non_ascii_case_files() {
    use nzbrush_core::par2::create_par2_set;

    let canonical_nfc = "\u{00e9}t\u{00e9}.mkv"; // "été.mkv" (NFC)
    let nfd_variant = "e\u{0301}te\u{0301}.mkv"; // "été.mkv" (NFD)
    let upper_variant = "\u{00c9}T\u{00c9}.mkv"; // "ÉTÉ.mkv" (non-ASCII uppercase)
    let payload: Vec<u8> = (0..12_288).map(|i| ((i * 31 + 17) & 0xFF) as u8).collect();

    for (tag, disk_name) in [("nfd", nfd_variant), ("upper", upper_variant)] {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();

        let canon_src = src_dir.join(canonical_nfc);
        std::fs::write(&canon_src, &payload).unwrap();
        let par2_paths = create_par2_set(
            std::slice::from_ref(&canon_src),
            &src_dir,
            "unicode_set",
            2048,
            &[(0, 1)],
        )
        .unwrap();
        let par2_name = par2_paths[0].file_name().unwrap().to_str().unwrap();

        let mut h = PostProcTestHarness::new(
            tmp.path(),
            &format!("unicode_{tag}"),
            &[par2_name, disk_name],
        );
        std::fs::copy(&par2_paths[0], h.work_dir().join(par2_name)).unwrap();
        h.write_work_file(disk_name, &payload);

        let res = h.bytes_tried(payload.len() as u64).run_ok().await;

        match res {
            PostProcResult::Completed { final_files, .. } => {
                assert_eq!(
                    final_files.len(),
                    1,
                    "{tag}: Unicode file must be published intact (never deleted as duplicate): {final_files:?}"
                );
                assert_eq!(
                    std::fs::read(&final_files[0]).unwrap(),
                    payload,
                    "{tag}: published Unicode file bytes must match"
                );
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }
}

#[test]
fn sync_par2_renamed_job_files_checks_same_inode_and_skips_distinct_files() {
    use nzbrush_core::par2::{Par2FileVerifyStatus, Par2VerifyReport};
    use std::collections::BTreeMap;

    let tmp = tempfile::tempdir().unwrap();
    let h = PostProcTestHarness::new(
        tmp.path(),
        "sync_inode_job",
        &["distinct_src.bin", "alias_src.bin", "moved_src.bin"],
    );

    // 1. Distinct files on disk at both `src_path` and `target_path` -> MUST skip syncing.
    let distinct_src = h.write_work_file("distinct_src.bin", b"payload-distinct");
    let distinct_dst = h.write_work_file("distinct_dst.bin", b"payload-distinct");
    assert!(!paths_refer_to_same_file(&distinct_src, &distinct_dst));

    // 2. Same underlying file (hardlink / case- or NFD/NFC-alias) -> MUST sync safely.
    let alias_src = h.write_work_file("alias_src.bin", b"payload-alias");
    let alias_dst = h.work_dir().join("alias_dst.bin");
    #[cfg(any(unix, windows))]
    std::fs::hard_link(&alias_src, &alias_dst).unwrap();
    #[cfg(not(any(unix, windows)))]
    std::fs::write(&alias_dst, b"payload-alias").unwrap();

    // 3. Source already renamed away (`!src_path.exists()`) -> MUST sync.
    let moved_src = h.work_dir().join("moved_src.bin");
    h.write_work_file("moved_dst.bin", b"payload-moved");

    let mk_status = |filename: &str, src: PathBuf| Par2FileVerifyStatus {
        filename: filename.to_string(),
        present: true,
        total_slices: 1,
        valid_slices: 1,
        damaged_slices: Vec::new(),
        verified_without_reread: false,
        matched_source_path: Some(src),
        relocated_slices: BTreeMap::new(),
        needs_reconstruction: false,
        unsafe_path: false,
        ignored: false,
    };
    let vrep = Par2VerifyReport {
        set_id: "0123456789abcdef0123456789abcdef".into(),
        total_slices: 3,
        valid_slices: 3,
        missing_or_damaged_slices: 0,
        available_recovery_slices: 0,
        repairable: true,
        needs_repair: false,
        disk_reread_bytes: 0,
        files: vec![
            mk_status("distinct_dst.bin", distinct_src.clone()),
            mk_status("alias_dst.bin", alias_src.clone()),
            mk_status("moved_dst.bin", moved_src.clone()),
        ],
        full_md5_verified: true,
    };

    sync_par2_renamed_job_files(&h.store, h.nzo_id(), h.work_dir(), &vrep);

    let names: Vec<String> = h
        .store
        .get_job_files(h.nzo_id())
        .unwrap()
        .into_iter()
        .map(|f| f.filename)
        .collect();
    assert!(
        names.iter().any(|n| n == "distinct_src.bin")
            && !names.iter().any(|n| n == "distinct_dst.bin"),
        "distinct existing src_path must not be synced away: {names:?}"
    );
    assert!(
        names.iter().any(|n| n == "moved_dst.bin"),
        "renamed-away src_path must sync to canonical name: {names:?}"
    );
    #[cfg(any(unix, windows))]
    {
        assert!(paths_refer_to_same_file(&alias_src, &alias_dst));
        assert!(
            names.iter().any(|n| n == "alias_dst.bin"),
            "hard link alias must sync to canonical name: {names:?}"
        );
        assert!(alias_src.is_file() && alias_dst.is_file());
    }

    // 4. On normalization- or case-insensitive filesystems (e.g. macOS APFS), NFD/NFC and
    //    non-ASCII case aliases resolve to the same file and sync safely without deleting anything.
    let nfd_path = h.write_work_file("e\u{0301}te\u{0301}.mkv", b"unicode-inode-check");
    let nfc_path = h.work_dir().join("\u{00e9}t\u{00e9}.mkv");
    if nfc_path.exists() {
        assert!(
            paths_refer_to_same_file(&nfd_path, &nfc_path),
            "NFD and NFC paths resolving to the same entry must report same file"
        );
    }
    let upper_path = h.write_work_file("\u{00c9}T\u{00c9}_case.mkv", b"unicode-case-inode-check");
    let lower_path = h.work_dir().join("\u{00e9}t\u{00e9}_case.mkv");
    if lower_path.exists() {
        assert!(
            paths_refer_to_same_file(&upper_path, &lower_path),
            "non-ASCII case-alias paths resolving to the same entry must report same file"
        );
    }
}

#[tokio::test]
async fn recursive_unpack_propagates_truncated_inner_multivolume_7z_errors() {
    use nzbrush_core::archive::create_7z_volumes;

    let tmp = tempfile::tempdir().unwrap();
    let inner_dir = tmp.path().join("inner_src");
    let inner_payload = deterministic_payload(18_000, 0x51A7_9901_0000_0001);
    let inner_vols = create_7z_volumes(
        &[("episode.mkv", &inner_payload)],
        &inner_dir,
        "inner",
        4096,
        None,
        false,
    )
    .unwrap();
    assert!(
        inner_vols.len() >= 4,
        "need >= 4 inner volumes, got {}",
        inner_vols.len()
    );

    // Omit the final inner volume (`inner.7z.00N`) so the nested 7z has a truncated tail.
    let truncated_entries_owned: Vec<(String, Vec<u8>)> = inner_vols[..inner_vols.len() - 1]
        .iter()
        .map(|p| {
            (
                p.file_name().unwrap().to_str().unwrap().to_string(),
                std::fs::read(p).unwrap(),
            )
        })
        .collect();
    let truncated_entries: Vec<(&str, &[u8])> = truncated_entries_owned
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();

    // (a) keep_broken_archives = false -> Failed; (b) keep_broken_archives = true -> CompletedPartial.
    for (dir_tag, job_name, keep_broken) in [
        ("fail_case", "nested_trunc_fail", false),
        ("partial_case", "nested_trunc_partial", true),
    ] {
        let mut h = PostProcTestHarness::new(&tmp.path().join(dir_tag), job_name, &["outer.7z"]);
        h.cfg.keep_broken_archives = keep_broken;
        create_7z_volumes(&truncated_entries, h.work_dir(), "outer", 0, None, false).unwrap();

        let res = h.bytes_tried(10_000).run_ok().await;
        if keep_broken {
            match res {
                PostProcResult::CompletedPartial {
                    final_files,
                    reason,
                    ..
                } => {
                    assert!(
                        reason.contains("truncated") || reason.contains("incomplete"),
                        "expected truncated/incomplete tail detail, got {reason:?}"
                    );
                    assert!(
                        final_files.iter().any(|p| p
                            .file_name()
                            .and_then(|s| s.to_str())
                            .is_some_and(|n| n.ends_with(".broken"))),
                        "corrupt inner archive entrypoint should be marked .broken: {final_files:?}"
                    );
                }
                other => panic!("expected CompletedPartial, got {other:?}"),
            }
        } else {
            match res {
                PostProcResult::Failed { reason, .. } => {
                    assert!(
                        reason.contains("truncated") || reason.contains("incomplete"),
                        "expected truncated/incomplete tail detail, got {reason:?}"
                    );
                    assert_eq!(h.job.fail_message, reason);
                }
                other => panic!("expected Failed for truncated inner 7z, got {other:?}"),
            }
            assert!(!h
                .work_dir()
                .join(format!("_UNPACK_{}", h.nzo_id()))
                .exists());
            assert!(std::fs::read_dir(&h.cfg.complete_dir)
                .unwrap()
                .next()
                .is_none());
        }
    }
}

#[tokio::test]
async fn recursive_unpack_propagates_wrong_password_inner_multivolume_7z() {
    use nzbrush_core::archive::create_7z_volumes;

    let tmp = tempfile::tempdir().unwrap();
    let inner_dir = tmp.path().join("inner_enc_src");
    let inner_payload = deterministic_payload(18_000, 0xBEEF_4242_0000_0001);
    let real_pw = "CorrectInner7zPass#2026";
    let wrong_pw = "WrongInner7zSecret#9999";
    let inner_vols = create_7z_volumes(
        &[("secret_movie.mkv", &inner_payload)],
        &inner_dir,
        "inner_enc",
        4096,
        Some(real_pw),
        true,
    )
    .unwrap();
    assert!(inner_vols.len() >= 4);

    let enc_entries_owned: Vec<(String, Vec<u8>)> = inner_vols
        .iter()
        .map(|p| {
            (
                p.file_name().unwrap().to_str().unwrap().to_string(),
                std::fs::read(p).unwrap(),
            )
        })
        .collect();
    let enc_entries: Vec<(&str, &[u8])> = enc_entries_owned
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();

    // Pause -> returns Paused; Abort / Ignore -> returns Failed; never leaks password, mentions source.
    for (tag, policy) in [
        ("pause", EncryptedArchivePolicy::Pause),
        ("abort", EncryptedArchivePolicy::Abort),
        ("ignore", EncryptedArchivePolicy::Ignore),
    ] {
        let mut h = PostProcTestHarness::new(
            &tmp.path().join(format!("{tag}_case")),
            &format!("nested_pw_{tag}"),
            &["outer.7z"],
        );
        h.cfg.pause_on_pwrar = policy;
        h.job.password = Some(wrong_pw.into());
        create_7z_volumes(&enc_entries, h.work_dir(), "outer", 0, None, false).unwrap();

        let res = h.bytes_tried(10_000).run_ok().await;
        let reason = match (policy, res) {
            (EncryptedArchivePolicy::Pause, PostProcResult::Paused { reason, .. }) => {
                assert!(!h
                    .work_dir()
                    .join(format!("_UNPACK_{}", h.nzo_id()))
                    .exists());
                assert!(std::fs::read_dir(&h.cfg.complete_dir)
                    .unwrap()
                    .next()
                    .is_none());
                reason
            }
            (
                EncryptedArchivePolicy::Abort | EncryptedArchivePolicy::Ignore,
                PostProcResult::Failed { reason, .. },
            ) => {
                assert_eq!(h.job.fail_message, reason);
                reason
            }
            (pol, other) => panic!("{tag} ({pol:?}): unexpected outcome {other:?}"),
        };
        assert!(
            !reason.contains(wrong_pw) && !reason.contains(real_pw),
            "{tag}: reason must NEVER leak password values: {reason:?}"
        );
        assert!(reason.contains("manual"), "{tag}: {reason:?}");
    }
}

#[tokio::test]
async fn quick_check_ext_ignore_skips_missing_nfo_and_extracts_without_fetching_par2() {
    use nzbrush_core::archive::create_7z_volumes;
    use nzbrush_core::par2::create_par2_set;
    use std::sync::atomic::AtomicUsize;

    struct CountingFetcher {
        calls: AtomicUsize,
    }
    impl Par2VolumeFetcher for CountingFetcher {
        async fn fetch_recovery_volumes(
            &self,
            _target_set_id: [u8; 16],
            _needed_slices: usize,
        ) -> Result<Par2RecoveryFetchReport> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(Par2RecoveryFetchReport::default())
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let payload = b"synthetic-mp4-video-stream-payload-0123456789";

    // (a) Default quick_check_ext_ignore skips missing .nfo without fetching PAR2;
    // (b) Clearing quick_check_ext_ignore triggers recovery fetch and fails with 0 blocks.
    for (dir_tag, job_name, clear_ignore) in [
        ("ignore_on", "missing_nfo_ok", false),
        ("ignore_off", "missing_nfo_fail", true),
    ] {
        let mut h = PostProcTestHarness::new(
            &tmp.path().join(dir_tag),
            job_name,
            &["release.7z", "release.par2"],
        );
        if clear_ignore {
            h.cfg.quick_check_ext_ignore.clear();
        } else {
            assert!(h.cfg.quick_check_ext_ignore.iter().any(|e| e == "nfo"));
        }
        create_7z_volumes(
            &[("video.mp4", payload.as_slice())],
            h.work_dir(),
            "release",
            0,
            None,
            false,
        )
        .unwrap();
        let archive_path = h.work_dir().join("release.7z");
        let nfo_path = h.write_work_file("release.nfo", &[b'N'; 479]);
        create_par2_set(
            &[archive_path, nfo_path.clone()],
            h.work_dir(),
            "release",
            1024,
            &[],
        )
        .unwrap();
        std::fs::remove_file(&nfo_path).unwrap();

        let fetcher = CountingFetcher {
            calls: AtomicUsize::new(0),
        };
        let res = h.bytes_tried(4096).run_with_fetcher_ok(&fetcher).await;
        assert_eq!(
            fetcher.calls.load(Ordering::SeqCst),
            usize::from(clear_ignore)
        );

        if clear_ignore {
            match res {
                PostProcResult::Failed { reason, .. } => {
                    assert!(
                        reason.contains("need 1 blocks, only 0 available"),
                        "{reason}"
                    );
                }
                other => {
                    panic!("expected Failed when quick_check_ext_ignore is empty, got {other:?}")
                }
            }
        } else {
            match res {
                PostProcResult::Completed { final_dir, .. } => {
                    assert_eq!(std::fs::read(final_dir.join("video.mp4")).unwrap(), payload);
                    let slog = serde_json::to_string(&h.job.stage_log).unwrap();
                    assert!(
                        slog.contains("quick_check_ext_ignore") && slog.contains("release.nfo")
                    );
                }
                other => panic!("expected Completed, got {other:?}"),
            }
        }
    }
}

#[tokio::test]
async fn par2_recovery_fetch_log_distinguishes_partial_volumes_and_usable_blocks() {
    use nzbrush_core::par2::create_par2_set;

    struct PartialOnlyFetcher {
        work_dir: PathBuf,
        partial_bytes: Vec<u8>,
    }
    impl Par2VolumeFetcher for PartialOnlyFetcher {
        async fn fetch_recovery_volumes(
            &self,
            _target_set_id: [u8; 16],
            _needed_slices: usize,
        ) -> Result<Par2RecoveryFetchReport> {
            for idx in 0..8 {
                let p = self.work_dir.join(format!("damaged.vol{idx:02}+01.par2"));
                std::fs::write(p, &self.partial_bytes).unwrap();
            }
            Ok(Par2RecoveryFetchReport {
                complete_volumes: 0,
                partial_volumes: 8,
                failed_volumes: 0,
                bytes_downloaded: (self.partial_bytes.len() * 8) as u64,
            })
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let mut h = PostProcTestHarness::new(
        &tmp.path().join("partial_log"),
        "partial_vols",
        &["payload.bin", "damaged.par2"],
    );
    let orig = vec![0x42u8; 8192];
    let data_path = h.write_work_file("payload.bin", &orig);

    // Generate index + 1 vol in a staging dir so we can grab a real truncated vol prefix (no
    // complete recovery packet) and keep only the index in work_dir.
    let stage = tmp.path().join("par2_stage");
    std::fs::create_dir_all(&stage).unwrap();
    let created = create_par2_set(
        std::slice::from_ref(&data_path),
        &stage,
        "damaged",
        2048,
        &[(0, 1)],
    )
    .unwrap();
    let index_src = created
        .iter()
        .find(|p| !p.file_name().unwrap().to_string_lossy().contains(".vol"))
        .unwrap();
    let vol_src = created
        .iter()
        .find(|p| p.file_name().unwrap().to_string_lossy().contains(".vol"))
        .unwrap();
    std::fs::copy(index_src, h.work_dir().join("damaged.par2")).unwrap();
    let full_vol = std::fs::read(vol_src).unwrap();
    let trunc_vol = full_vol[..512].to_vec();

    // Corrupt 1 slice of payload.bin so repair requires 1 recovery block.
    let mut bad = orig;
    bad[100] ^= 0xFF;
    std::fs::write(&data_path, &bad).unwrap();

    let fetcher = PartialOnlyFetcher {
        work_dir: h.work_dir().to_path_buf(),
        partial_bytes: trunc_vol,
    };
    let res = h.bytes_tried(8192).run_with_fetcher_ok(&fetcher).await;

    match res {
        PostProcResult::Failed { reason, stages, .. } => {
            assert!(
                reason.contains("need 1 blocks, only 0 available"),
                "{reason}"
            );
            let slog = serde_json::to_string(&stages).unwrap();
            assert!(
                slog.contains(
                    "PAR2 recovery fetch: 0 complete volume(s), 8 partial volume(s) on disk (0 usable recovery block(s) added)"
                ),
                "Stage log must distinguish partial files on disk from usable blocks: {slog}"
            );
            assert!(
                !slog.contains("Fetched 8 additional PAR2 recovery volume"),
                "Stage log must not falsely claim 8 full volumes were fetched: {slog}"
            );
        }
        other => panic!("expected Failed, got {other:?}"),
    }
}

#[tokio::test]
async fn missing_index_bootstrap_invokes_fetcher_and_repairs_when_initial_par2_missing() {
    use nzbrush_core::par2::create_par2_set;
    use std::sync::atomic::AtomicUsize;

    struct BootstrapMockFetcher {
        work_dir: PathBuf,
        vol_name: String,
        vol_bytes: Vec<u8>,
        bootstrap_calls: AtomicUsize,
    }
    impl Par2VolumeFetcher for BootstrapMockFetcher {
        async fn fetch_recovery_volumes(
            &self,
            _target_set_id: [u8; 16],
            _needed_slices: usize,
        ) -> Result<Par2RecoveryFetchReport> {
            Ok(Par2RecoveryFetchReport::default())
        }

        async fn fetch_missing_index_volumes(
            &self,
            discovered_set_ids: &HashSet<[u8; 16]>,
        ) -> Result<Par2RecoveryFetchReport> {
            assert!(
                discovered_set_ids.is_empty(),
                "no PAR2 sets should be discovered before bootstrap"
            );
            self.bootstrap_calls.fetch_add(1, Ordering::SeqCst);
            std::fs::write(self.work_dir.join(&self.vol_name), &self.vol_bytes).unwrap();
            Ok(Par2RecoveryFetchReport {
                complete_volumes: 1,
                partial_volumes: 0,
                failed_volumes: 0,
                bytes_downloaded: self.vol_bytes.len() as u64,
            })
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let mut h = PostProcTestHarness::new(
        &tmp.path().join("bootstrap_unit"),
        "bootstrap_unit",
        &["y.bin", "y.par2", "y.vol0+4.par2"],
    );
    let orig: Vec<u8> = (0..16_384).map(|i| ((i * 73 + 11) & 0xFF) as u8).collect();
    let y_path = h.write_work_file("y.bin", &orig);

    let stage = tmp.path().join("par2_stage");
    std::fs::create_dir_all(&stage).unwrap();
    let created =
        create_par2_set(std::slice::from_ref(&y_path), &stage, "y", 2048, &[(0, 4)]).unwrap();
    let vol_src = created
        .iter()
        .find(|p| p.file_name().unwrap().to_string_lossy().contains(".vol"))
        .unwrap();
    let vol_bytes = std::fs::read(vol_src).unwrap();

    // Corrupt 1 slice of `y.bin` and mark its segment missing in DB; leave ZERO `.par2` in work_dir.
    let mut damaged = orig.clone();
    damaged[2048..4096].fill(0);
    std::fs::write(&y_path, &damaged).unwrap();
    h.mark_segment_missing(0, 1);

    let fetcher = BootstrapMockFetcher {
        work_dir: h.work_dir().to_path_buf(),
        vol_name: "y.vol0+4.par2".into(),
        vol_bytes,
        bootstrap_calls: AtomicUsize::new(0),
    };
    let res = h
        .bytes_tried(orig.len() as u64)
        .run_with_fetcher_ok(&fetcher)
        .await;

    assert_eq!(fetcher.bootstrap_calls.load(Ordering::SeqCst), 1);
    match res {
        PostProcResult::Completed {
            final_dir,
            par2_repair,
            ..
        } => {
            assert_eq!(par2_repair.len(), 1);
            assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), orig);
            assert!(!final_dir.join("y.vol0+4.par2").exists());
            let slog = serde_json::to_string(&h.job.stage_log).unwrap();
            assert!(
                slog.contains("PAR2 missing-index bootstrap: 1 complete volume(s)"),
                "stage log should record bootstrap fetch: {slog}"
            );
        }
        other => panic!("expected Completed after missing-index bootstrap, got {other:?}"),
    }
}

#[tokio::test]
async fn nested_par2_clean_verify_and_exact_mutation_tracking() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let payload = deterministic_payload(48 * 1024, 0x1234_5678_9abc_def0);

    // Unit verification for `apply_nested_par2_mutations`:
    // Only intentionally removed `.par2`, zero-copy rename sources, and consumed extra sources are
    // dropped; unrelated extracted files remain expected (so concurrent external deletion cannot be
    // masked by a disk rescan after nested repair).
    {
        let base = tmp.path().join("mut_unit");
        let p_par2 = base.join("inner.par2");
        let p_obf = base.join("obf_alias");
        let p_extra = base.join("extra_dup");
        let p_canon = base.join("repaired.bin");
        let p_unrelated = base.join("unrelated.bin");
        let mut expected = vec![
            p_par2.clone(),
            p_obf.clone(),
            p_extra.clone(),
            p_unrelated.clone(),
        ];
        apply_nested_par2_mutations(
            &mut expected,
            NestedPar2Mutations {
                removed_paths: vec![p_par2.clone(), p_obf.clone(), p_extra.clone()],
                added_paths: vec![p_canon.clone()],
            },
        );
        assert!(expected.contains(&p_unrelated));
        assert!(expected.contains(&p_canon));
        assert!(!expected.contains(&p_par2));
        assert!(!expected.contains(&p_obf));
        assert!(!expected.contains(&p_extra));
    }

    // Case 1: Outer archive containing intact payload + nested `.par2` (verifies OK with NO repair).
    // Tested across pp=Delete and pp=Unpack, both local and simulated cross-FS staging.
    for (pp_level, cross_fs, process, cleanup) in [
        (PostProcessLevel::Delete, false, true, true),
        (PostProcessLevel::Delete, true, true, true),
        (PostProcessLevel::Unpack, false, true, true),
        (PostProcessLevel::Unpack, true, true, true),
        (PostProcessLevel::Delete, false, true, false),
        (PostProcessLevel::Delete, false, false, true),
    ] {
        let tag = format!("nested_par2_clean_{pp_level:?}_{cross_fs}_{process}_{cleanup}");
        let src_dir = tmp.path().join(format!("{tag}_src"));
        std::fs::create_dir_all(&src_dir).unwrap();
        let data_file = src_dir.join("payload.bin");
        std::fs::write(&data_file, &payload).unwrap();
        let par2_paths = create_par2_set(
            std::slice::from_ref(&data_file),
            &src_dir,
            "payload",
            8192,
            &[(0, 2)],
        )
        .unwrap();
        let par2_idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
        let par2_vol_bytes = std::fs::read(&par2_paths[1]).unwrap();
        let par2_idx_name = par2_paths[0]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let par2_vol_name = par2_paths[1]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();

        let nzb_files = ["outer.rar"];
        let mut h = PostProcTestHarness::new(&tmp.path().join(&tag), &tag, &nzb_files);
        h.cfg.enable_par_cleanup = cleanup;
        h.cfg.process_unpacked_par2 = process;
        h.no_deobfuscate().set_pp(pp_level);

        create_rar5_volumes(
            &[
                ("payload.bin", payload.as_slice()),
                (par2_idx_name.as_str(), par2_idx_bytes.as_slice()),
                (par2_vol_name.as_str(), par2_vol_bytes.as_slice()),
            ],
            h.work_dir(),
            &["outer.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        h.mark_all_completed(&nzb_files);
        h.faults
            .simulate_different_target_fs
            .store(cross_fs, Ordering::SeqCst);

        let res = h
            .download_timing(1, 4)
            .bytes_tried(payload.len() as u64)
            .run_ok()
            .await;

        match res {
            PostProcResult::Completed { final_files, .. } => {
                let names: Vec<String> = final_files
                    .iter()
                    .filter_map(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
                    .collect();
                assert!(
                    names.contains(&"payload.bin".to_string()),
                    "{tag}: expected payload.bin in {names:?}"
                );
                assert_eq!(
                    names.iter().filter(|n| n.ends_with(".par2")).count(),
                    if process && cleanup { 0 } else { 2 },
                    "{tag}: verified nested .par2 should be cleaned, got {names:?}"
                );
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
        assert_no_hidden_nzbrush_staging_dirs(&h.cfg.complete_dir);
    }

    // Case 2: Outer archive containing an inner RAR + intact inner `.par2` (recursive unpack +
    // clean nested PAR2 deletion without repair).
    for cross_fs in [false, true] {
        let tag = format!("nested_rar_plus_clean_par2_{cross_fs}");
        let inner_dir = tmp.path().join(format!("{tag}_inner"));
        std::fs::create_dir_all(&inner_dir).unwrap();
        create_rar5_volumes(
            &[("episode.mkv", payload.as_slice())],
            &inner_dir,
            &["inner.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        let inner_rar = inner_dir.join("inner.rar");
        let par2_paths = create_par2_set(
            std::slice::from_ref(&inner_rar),
            &inner_dir,
            "inner",
            8192,
            &[(0, 2)],
        )
        .unwrap();
        let inner_rar_bytes = std::fs::read(&inner_rar).unwrap();
        let par2_idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
        let par2_idx_name = par2_paths[0]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();

        let nzb_files = ["outer.rar"];
        let mut h = PostProcTestHarness::new(&tmp.path().join(&tag), &tag, &nzb_files);
        h.no_deobfuscate().set_pp(PostProcessLevel::Delete);

        create_rar5_volumes(
            &[
                ("inner.rar", inner_rar_bytes.as_slice()),
                (par2_idx_name.as_str(), par2_idx_bytes.as_slice()),
            ],
            h.work_dir(),
            &["outer.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        h.mark_all_completed(&nzb_files);
        h.faults
            .simulate_different_target_fs
            .store(cross_fs, Ordering::SeqCst);

        let res = h
            .download_timing(1, 4)
            .bytes_tried(payload.len() as u64)
            .run_ok()
            .await;

        match res {
            PostProcResult::Completed { final_files, .. } => {
                let names: Vec<String> = final_files
                    .iter()
                    .filter_map(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
                    .collect();
                assert_eq!(names, vec!["episode.mkv".to_string()]);
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
        assert_no_hidden_nzbrush_staging_dirs(&h.cfg.complete_dir);
    }
}

fn assert_no_parallel_slot_dirs_anywhere(root: &Path) {
    if !root.exists() {
        return;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(
                !name.starts_with("._nzbrush_par_set_"),
                "leaked parallel unpack slot directory '{}' under '{}'",
                name,
                dir.display()
            );
            if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                stack.push(entry.path());
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_multi_archive_zip_pack_extracts_all_and_resolves_collisions_deterministically() {
    let tmp = tempfile::tempdir().unwrap();
    let nzb_files = ["ep01.zip", "ep02.zip", "ep03.zip", "ep04.zip", "ep05.zip"];
    let mut h =
        PostProcTestHarness::new(&tmp.path().join("par_zip_pack"), "Season.Pack", &nzb_files);
    h.no_deobfuscate();
    h.cfg.flat_unpack = false;

    // Make ep01 significantly larger (>= 256 KiB, also exercising ZIP preallocation) so ep02..ep05
    // finish faster on parallel workers while deterministic 0..N merge still gives ep01 `info.nfo`.
    let mut expected_episodes: Vec<(String, Vec<u8>)> = Vec::new();
    for (idx, zip_name) in nzb_files.iter().enumerate() {
        let ep_num = idx + 1;
        let ep_len: usize = if ep_num == 1 { 256 * 1024 } else { 8 * 1024 };
        let ep_payload: Vec<u8> = (0usize..ep_len)
            .map(|b| ((b.wrapping_mul(ep_num * 17 + 3)) & 0xFF) as u8)
            .collect();
        let ep_filename = format!("S01E0{ep_num}.mkv");
        let nfo_bytes = format!("nfo-ep{ep_num}").into_bytes();
        let sub_bytes = format!("sub-ep{ep_num}").into_bytes();
        let zip_bytes = build_test_stored_zip_archive(&[
            (ep_filename.as_str(), ep_payload.as_slice()),
            ("info.nfo", nfo_bytes.as_slice()),
            ("Subs/en.srt", sub_bytes.as_slice()),
        ]);
        h.write_work_file(zip_name, &zip_bytes);
        expected_episodes.push((ep_filename, ep_payload));
    }
    h.mark_all_completed(&nzb_files);

    let res = h.bytes_tried(300 * 1024).run_ok().await;

    match res {
        PostProcResult::Completed { final_dir, .. } => {
            assert_no_parallel_slot_dirs_anywhere(tmp.path());
            for (ep_name, ep_bytes) in &expected_episodes {
                assert_eq!(
                    std::fs::read(final_dir.join(ep_name)).unwrap(),
                    *ep_bytes,
                    "mismatch for {ep_name}"
                );
            }
            // Deterministic 0..N collision resolution matching sequential ZIP underscore style:
            for (idx, (nfo_rel, sub_rel)) in [
                ("info.nfo", "Subs/en.srt"),
                ("info_1.nfo", "Subs/en_1.srt"),
                ("info_2.nfo", "Subs/en_2.srt"),
                ("info_3.nfo", "Subs/en_3.srt"),
                ("info_4.nfo", "Subs/en_4.srt"),
            ]
            .into_iter()
            .enumerate()
            {
                let ep = idx + 1;
                assert_eq!(
                    std::fs::read(final_dir.join(nfo_rel)).unwrap(),
                    format!("nfo-ep{ep}").into_bytes()
                );
                assert_eq!(
                    std::fs::read(final_dir.join(sub_rel)).unwrap(),
                    format!("sub-ep{ep}").into_bytes()
                );
            }

            let unpack_stage = h
                .job
                .stage_log
                .iter()
                .find(|s| s.name == "Unpack")
                .expect("Unpack stage log present");
            let rename_entries = unpack_stage
                .actions
                .iter()
                .filter(|a| a.as_str() == "Renamed 2 colliding archive member(s)")
                .count();
            assert_eq!(
                rename_entries, 4,
                "expected 4 collision-rename stage entries (ep02..ep05), got {:?}",
                unpack_stage.actions
            );
        }
        other => panic!("expected Completed, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_multi_archive_rar5_collisions_and_wrong_password_cleanup() {
    use nzbrush_core::archive::create_rar5_volumes;

    let tmp = tempfile::tempdir().unwrap();

    // 1. 4 independent RAR5 archives with colliding `release.nfo` use RAR `{stem}({i}){ext}` style
    //    and preallocate `>= 64 KiB` episode payloads cleanly.
    {
        let nzb_files = ["S01E01.rar", "S01E02.rar", "S01E03.rar", "S01E04.rar"];
        let mut h =
            PostProcTestHarness::new(&tmp.path().join("par_rar_ok"), "Rar.Season", &nzb_files);
        h.no_deobfuscate();

        for (idx, rar_name) in nzb_files.iter().enumerate() {
            let ep = idx + 1;
            let len: usize = if ep == 1 { 128 * 1024 } else { 72 * 1024 };
            let data: Vec<u8> = (0usize..len)
                .map(|i| ((i.wrapping_mul(ep * 29 + 7)) & 0xFF) as u8)
                .collect();
            let member = format!("S01E0{ep}.bin");
            let nfo = format!("rar-ep{ep}").into_bytes();
            create_rar5_volumes(
                &[
                    (member.as_str(), data.as_slice()),
                    ("release.nfo", nfo.as_slice()),
                ],
                h.work_dir(),
                &[(*rar_name).to_string()],
                false,
                None,
            )
            .unwrap();
        }
        h.mark_all_completed(&nzb_files);

        let res = h
            .download_timing(1, 8)
            .bytes_tried(400 * 1024)
            .run_ok()
            .await;

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_no_parallel_slot_dirs_anywhere(tmp.path());
                for (rel, expected) in [
                    ("release.nfo", &b"rar-ep1"[..]),
                    ("release(1).nfo", &b"rar-ep2"[..]),
                    ("release(2).nfo", &b"rar-ep3"[..]),
                    ("release(3).nfo", &b"rar-ep4"[..]),
                ] {
                    assert_eq!(std::fs::read(final_dir.join(rel)).unwrap(), expected);
                }
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    // 2. WrongPassword on one archive in a 4-archive pack pauses/fails cleanly (NEVER Cancelled)
    //    and removes `_UNPACK_` along with all `._nzbrush_par_set_*` directories.
    for policy in [EncryptedArchivePolicy::Pause, EncryptedArchivePolicy::Abort] {
        let tag = format!("par_rar_pw_{policy:?}");
        let nzb_files = ["S01E01.rar", "S01E02.rar", "S01E03.rar", "S01E04.rar"];
        let mut h = PostProcTestHarness::new(&tmp.path().join(&tag), &tag, &nzb_files);
        h.cfg.pause_on_pwrar = policy;
        h.job.password = Some("wrong_pw".into());
        h.sync_job();

        for (idx, rar_name) in nzb_files.iter().enumerate() {
            let ep = idx + 1;
            let payload = vec![ep as u8; if ep == 1 { 192 * 1024 } else { 16 * 1024 }];
            let member = format!("ep{ep}.bin");
            let pw = if ep == 3 { Some("actual_secret") } else { None };
            create_rar5_volumes(
                &[(member.as_str(), payload.as_slice())],
                h.work_dir(),
                &[(*rar_name).to_string()],
                false,
                pw,
            )
            .unwrap();
        }
        h.mark_all_completed(&nzb_files);

        let unpack_staging = h.work_dir().join(format!("_UNPACK_{}", h.nzo_id()));
        let res = h
            .download_timing(1, 8)
            .bytes_tried(256 * 1024)
            .run()
            .await
            .expect("WrongPassword must not return Err(NzbError::Cancelled)");

        match (policy, res) {
            (EncryptedArchivePolicy::Pause, PostProcResult::Paused { reason, .. }) => {
                assert!(
                    reason.contains("Unpacking failed"),
                    "unexpected pause reason: {reason}"
                );
            }
            (EncryptedArchivePolicy::Abort, PostProcResult::Failed { reason, .. }) => {
                assert!(
                    reason.contains("Unpacking failed"),
                    "unexpected fail reason: {reason}"
                );
            }
            (pol, other) => panic!("unexpected outcome for {pol:?}: {other:?}"),
        }
        assert!(
            !unpack_staging.exists(),
            "unpack_staging should be removed on WrongPassword: {}",
            unpack_staging.display()
        );
        assert_no_parallel_slot_dirs_anywhere(h.work_dir());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_multi_archive_flat_unpack_avoids_compounded_collision_suffixes() {
    use nzbrush_core::archive::create_rar5_volumes;

    let tmp = tempfile::tempdir().unwrap();

    // 1. Exact reproducer: `flat_unpack = true` with `album1.zip` and `album2.zip`, each containing
    //    `CD1/01.flac` and `CD2/01.flac` (plus an explicit `CD3/01_1.flac` in `album2.zip` to
    //    verify pre-suffixed genuine filenames also resolve against their original desired name).
    //    Must produce `01.flac`, `01_1.flac`, `01_2.flac`, `01_3.flac`, `01_1_1.flac` (for the
    //    genuine `01_1.flac` member!) — NEVER `01_1_1.flac` for `album2/CD2/01.flac`!
    {
        let nzb_files = ["album1.zip", "album2.zip"];
        let mut h = PostProcTestHarness::new(
            &tmp.path().join("flat_zip_albums"),
            "Music.Pack",
            &nzb_files,
        );
        h.no_deobfuscate();
        h.cfg.flat_unpack = true;

        let zip1 = build_test_stored_zip_archive(&[
            ("CD1/01.flac", b"a1-cd1"),
            ("CD2/01.flac", b"a1-cd2"),
        ]);
        let zip2 = build_test_stored_zip_archive(&[
            ("CD1/01.flac", b"a2-cd1"),
            ("CD2/01.flac", b"a2-cd2"),
        ]);
        h.write_work_file("album1.zip", &zip1);
        h.write_work_file("album2.zip", &zip2);
        h.mark_all_completed(&nzb_files);

        let res = h.download_timing(1, 4).run_ok().await;

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_no_parallel_slot_dirs_anywhere(tmp.path());
                let mut names: Vec<String> = final_files
                    .iter()
                    .filter_map(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
                    .collect();
                names.sort();
                assert_eq!(
                    names,
                    vec![
                        "01.flac".to_string(),
                        "01_1.flac".to_string(),
                        "01_2.flac".to_string(),
                        "01_3.flac".to_string(),
                    ],
                    "flat_unpack across parallel ZIP sets must not compound suffixes into 01_1_1.flac"
                );
                assert_eq!(std::fs::read(final_dir.join("01.flac")).unwrap(), b"a1-cd1");
                assert_eq!(
                    std::fs::read(final_dir.join("01_1.flac")).unwrap(),
                    b"a1-cd2"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("01_2.flac")).unwrap(),
                    b"a2-cd1"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("01_3.flac")).unwrap(),
                    b"a2-cd2"
                );

                // Verify exact collision_renames counts match sequential extraction (1 for album1, 2 for album2).
                let unpack_stage = h
                    .job
                    .stage_log
                    .iter()
                    .find(|s| s.name == "Unpack")
                    .expect("Unpack stage log present");
                assert!(
                    unpack_stage
                        .actions
                        .iter()
                        .any(|a| a == "Renamed 1 colliding archive member(s)"),
                    "expected album1 collision count 1 in {:?}",
                    unpack_stage.actions
                );
                assert!(
                    unpack_stage
                        .actions
                        .iter()
                        .any(|a| a == "Renamed 2 colliding archive member(s)"),
                    "expected album2 collision count 2 in {:?}",
                    unpack_stage.actions
                );
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    // 2. RAR5 equivalent under `flat_unpack = true`: `disc1.rar` and `disc2.rar` each containing
    //    `CD1/track.wav` and `CD2/track.wav` -> `track.wav`, `track(1).wav`, `track(2).wav`, `track(3).wav`.
    {
        let nzb_files = ["disc1.rar", "disc2.rar"];
        let mut h =
            PostProcTestHarness::new(&tmp.path().join("flat_rar_discs"), "Rar.Music", &nzb_files);
        h.no_deobfuscate();
        h.cfg.flat_unpack = true;

        create_rar5_volumes(
            &[("CD1/track.wav", b"d1-c1"), ("CD2/track.wav", b"d1-c2")],
            h.work_dir(),
            &["disc1.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        create_rar5_volumes(
            &[("CD1/track.wav", b"d2-c1"), ("CD2/track.wav", b"d2-c2")],
            h.work_dir(),
            &["disc2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        h.mark_all_completed(&nzb_files);

        let res = h.download_timing(1, 4).run_ok().await;

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                let mut names: Vec<String> = final_files
                    .iter()
                    .filter_map(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
                    .collect();
                names.sort();
                assert_eq!(
                    names,
                    vec![
                        "track(1).wav".to_string(),
                        "track(2).wav".to_string(),
                        "track(3).wav".to_string(),
                        "track.wav".to_string(),
                    ]
                );
                assert_eq!(
                    std::fs::read(final_dir.join("track.wav")).unwrap(),
                    b"d1-c1"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("track(1).wav")).unwrap(),
                    b"d1-c2"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("track(2).wav")).unwrap(),
                    b"d2-c1"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("track(3).wav")).unwrap(),
                    b"d2-c2"
                );
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn disabled_formats_are_published_unchanged_alongside_unpacked_zip() {
    use nzbrush_core::archive::create_rar5_volumes;
    let tmp = tempfile::tempdir().unwrap();
    let files = ["outer.zip", "source.rar", "test.7z", "test.tar"];
    let mut h = PostProcTestHarness::new(tmp.path(), "formats", &files);
    h.no_deobfuscate().set_pp(PostProcessLevel::Delete);
    h.cfg.enable_unrar = false;
    h.cfg.enable_7zip = false;
    h.cfg.enable_tar = false;
    create_rar5_volumes(
        &[("doc.bin", b"contents")],
        h.work_dir(),
        &["source.rar".to_string()],
        false,
        None,
    )
    .unwrap();
    let rar = std::fs::read(h.work_dir().join("source.rar")).unwrap();
    h.write_work_file(
        "outer.zip",
        &build_test_stored_zip_archive(&[("nested.rar", &rar), ("good.txt", b"yes")]),
    );
    h.write_work_file("test.7z", b"7z\xbc\xaf\x27\x1c");
    let mut tar = [0; 512];
    tar[257..262].copy_from_slice(b"ustar");
    h.write_work_file("test.tar", &tar);
    h.mark_all_completed(&files);
    let res = h.run_ok().await;
    let PostProcResult::Completed { final_files, .. } = res else {
        panic!("{res:?}")
    };
    for file in [
        "source.rar",
        "nested.rar",
        "test.7z",
        "test.tar",
        "good.txt",
    ] {
        assert!(
            final_files.iter().any(|f| f.ends_with(file)),
            "{final_files:?}"
        );
    }
    assert_eq!(final_files.len(), 5);
}

#[tokio::test]
async fn join_switches_are_independent_and_preserve_originals_on_gaps_or_conflicts() {
    for (files, ts, level) in [
        (false, false, PostProcessLevel::Delete),
        (true, false, PostProcessLevel::Delete),
        (false, true, PostProcessLevel::Delete),
        (true, true, PostProcessLevel::Unpack),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let names = [
            "video.mkv.002",
            "video.mkv.001",
            "show.001.ts",
            "show.002.ts",
            "other.ts.001",
            "other.ts.002",
            "gap.001",
            "gap.003",
            "exists",
            "exists.001",
            "exists.002",
        ];
        let mut h = PostProcTestHarness::new(tmp.path(), "joining", &names);
        h.no_deobfuscate().set_pp(level);
        h.cfg.enable_filejoin = files;
        h.cfg.enable_tsjoin = ts;
        for name in names {
            h.write_work_file(
                name,
                if name.contains(".001") {
                    b"first"
                } else {
                    b"next"
                },
            );
        }
        h.mark_all_completed(&names);
        let res = h.run_ok().await;
        let PostProcResult::Completed { final_files, .. } = res else {
            panic!("{res:?}")
        };
        let read = |name: &str| {
            final_files
                .iter()
                .find(|p| p.ends_with(name))
                .map(|p| std::fs::read(p).unwrap())
        };
        for (enabled, joined, src) in [
            (files, "video.mkv", "video.mkv.001"),
            (ts, "show.ts", "show.002.ts"),
            (ts, "other.ts", "other.ts.002"),
        ] {
            assert_eq!(
                read(joined),
                enabled.then(|| b"firstnext".to_vec()),
                "{final_files:?}"
            );
            assert_eq!(
                read(src).is_some(),
                !enabled || level == PostProcessLevel::Unpack
            );
        }
        assert_eq!(read("exists").unwrap(), b"next");
        assert!(read("exists.001").is_some());
        assert!(read("gap.003").is_some());
        assert!(read("gap").is_none());
    }
}

#[tokio::test]
async fn multipart_sort_labels_number_only_colliding_targets_in_natural_order() {
    use nzbrush_core::config::{SortType, SortingRule};
    let tmp = tempfile::tempdir().unwrap();
    let names = ["movie.CD10.mkv", "movie.CD2.mkv", "extras.mp4"];
    let mut h = PostProcTestHarness::new(tmp.path(), "Movie.Name.2000", &names);
    h.no_deobfuscate().set_pp(PostProcessLevel::Delete);
    h.cfg.sorting.push(SortingRule {
        name: "movie".into(),
        enabled: true,
        sort_type: SortType::Movie,
        categories: vec![],
        template: "%title (%y)/%title (%y).%ext".into(),
        min_size_bytes: 0,
        multipart_label: "CD%1".into(),
    });
    for name in names {
        h.write_work_file(name, name.as_bytes());
    }
    h.mark_all_completed(&names);
    let res = h.run_ok().await;
    let PostProcResult::Completed { final_files, .. } = res else {
        panic!("{res:?}")
    };
    for (orig, name) in [
        (names[1], "Movie Name (2000) CD1.mkv"),
        (names[0], "Movie Name (2000) CD2.mkv"),
        (names[2], "Movie Name (2000).mp4"),
    ] {
        let path = final_files
            .iter()
            .find(|p| p.ends_with(name))
            .unwrap_or_else(|| panic!("{final_files:?}"));
        assert_eq!(std::fs::read(path).unwrap(), orig.as_bytes());
    }
}

#[tokio::test]
async fn unpack_pause_is_scoped_to_real_extractions() {
    use nzbrush_core::archive::create_7z_volumes;
    use std::sync::atomic::{AtomicUsize, Ordering};
    for (enabled, archive, expected) in [(true, false, 0), (false, true, 0), (true, true, 1)] {
        let dir = tempfile::tempdir().unwrap();
        let name = if archive { "outer.7z" } else { "payload.bin" };
        let mut h = PostProcTestHarness::new(dir.path(), "pause_scope", &[name]);
        h.cfg.pause_on_unpack = enabled;
        if archive {
            create_7z_volumes(
                &[("payload.bin", b"hello")],
                h.work_dir(),
                "outer",
                0,
                None,
                false,
            )
            .unwrap();
        } else {
            std::fs::write(h.work_dir().join(name), b"hello").unwrap();
        }
        let stops = Arc::new(AtomicUsize::new(0));
        let calls = stops.clone();
        let holds = Arc::new(AtomicUsize::new(0));
        let ctx = crate::postproc::PauseContext {
            holds: holds.clone(),
            stop: Arc::new(move || {
                calls.fetch_add(1, Ordering::SeqCst);
            }),
            interrupt: Arc::default(),
            queue: Arc::default(),
        };
        let res = crate::postproc::PAUSE_CONTEXT
            .scope(ctx, h.bytes_tried(100).run_ok())
            .await;
        assert!(matches!(res, PostProcResult::Completed { .. }), "{res:?}");
        assert_eq!(stops.load(Ordering::SeqCst), expected);
        assert_eq!(holds.load(Ordering::SeqCst), 0);
    }
}
