use super::*;

fn strip_ifsc_packets_from_par2_bytes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut off = 0usize;
    while off + 64 <= raw.len() {
        if &raw[off..off + 8] != b"PAR2\0PKT" {
            break;
        }
        let pkt_len = u64::from_le_bytes(raw[off + 8..off + 16].try_into().unwrap()) as usize;
        if pkt_len < 64 || off + pkt_len > raw.len() {
            break;
        }
        let pkt_type = &raw[off + 48..off + 64];
        if pkt_type != b"PAR 2.0\0IFSC\0\0\0\0" {
            out.extend_from_slice(&raw[off..off + pkt_len]);
        }
        off += pkt_len;
    }
    out
}

#[tokio::test]
async fn live_user_job_edits_preserved_and_reloaded_across_postproc_stages() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::config::{CategoryConfig, Priority};
    use nzbrush_core::par2::create_par2_set;
    use std::sync::Mutex;

    struct LiveEditDuringPar2Fetcher {
        store: Arc<StateStore>,
        nzo_id: String,
        work_dir: PathBuf,
        held_vol_bytes: Mutex<Option<(String, Vec<u8>)>>,
    }

    impl Par2VolumeFetcher for LiveEditDuringPar2Fetcher {
        async fn fetch_recovery_volumes(
            &self,
            _target_set_id: [u8; 16],
            _needed_slices: usize,
        ) -> Result<Par2RecoveryFetchReport> {
            let Some((vol_name, bytes)) = self.held_vol_bytes.lock().unwrap().take() else {
                return Ok(Par2RecoveryFetchReport::default());
            };
            std::fs::write(self.work_dir.join(vol_name), &bytes).unwrap();

            // Simulate concurrent user edits in SQLite while PAR2 is running and before
            // `JobStatus::Repairing` / `Unpacking` / `Moving` / `RunningScript` transitions!
            let mut fresh = self.store.get_job(&self.nzo_id).unwrap().unwrap();
            fresh.name = "Live.Renamed.Release.2025".into();
            fresh.category = "movies".into();
            fresh.priority = Priority::Force;
            fresh.pp_level = PostProcessLevel::Delete;
            fresh.script = "on_done.sh".into();
            fresh.password = Some("s3cr3t-live-pw".into());
            fresh.queue_order = 777;
            self.store.update_job(&fresh).unwrap();

            Ok(Par2RecoveryFetchReport {
                complete_volumes: 1,
                partial_volumes: 0,
                failed_volumes: 0,
                bytes_downloaded: bytes.len() as u64,
            })
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let nzb_files = ["enc.part1.rar", "enc.part2.rar", "enc.par2"];
    let (mut cfg, store, mut job) =
        make_postproc_test_env(&tmp.path().join("live_edits"), "old_obf_job", &nzb_files);

    let movies_dir = tmp.path().join("live_edits/movies_complete");
    std::fs::create_dir_all(&movies_dir).unwrap();
    cfg.categories.push(CategoryConfig {
        name: "movies".into(),
        dir: movies_dir.to_string_lossy().into_owned(),
        pp: None,
        script: None,
        priority: None,
        order: 0,
        groups: Vec::new(),
    });
    let script_dir = tmp.path().join("live_edits/scripts");
    std::fs::create_dir_all(&script_dir).unwrap();
    cfg.script_dir = Some(script_dir.clone());
    let marker_file = tmp.path().join("live_edits/script_ran.txt");
    let script_path = script_dir.join("on_done.sh");
    std::fs::write(
        &script_path,
        format!(
            "#!/bin/sh\nprintf '%s|%s' \"$NZBRUSH_FINAL_NAME\" \"$NZBRUSH_CAT\" > '{}'\n",
            marker_file.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    // Initial stale job state in worker memory: no password, `pp=Unpack`, `Default` category, `None` script.
    job.pp_level = PostProcessLevel::Unpack;
    job.password = None;
    job.category = "Default".into();
    job.script = "None".into();
    job.priority = Priority::Normal;
    job.queue_order = 1;
    store.update_job(&job).unwrap();

    let payload = vec![0x6Bu8; 24 * 1024];
    let vols = create_rar5_volumes(
        &[("feature.bin", payload.as_slice())],
        &job.work_dir,
        &["enc.part1.rar".into(), "enc.part2.rar".into()],
        false,
        Some("s3cr3t-live-pw"),
    )
    .unwrap();

    let par2_stage = tmp.path().join("par2_stage");
    std::fs::create_dir_all(&par2_stage).unwrap();
    let created = create_par2_set(&vols, &par2_stage, "enc", 2048, &[(0, 2)]).unwrap();
    let idx_path = created
        .iter()
        .find(|p| !p.file_name().unwrap().to_string_lossy().contains(".vol"))
        .unwrap();
    let vol_path = created
        .iter()
        .find(|p| p.file_name().unwrap().to_string_lossy().contains(".vol"))
        .unwrap();
    std::fs::copy(idx_path, job.work_dir.join("enc.par2")).unwrap();
    let vol_name = vol_path.file_name().unwrap().to_string_lossy().into_owned();
    let vol_bytes = std::fs::read(vol_path).unwrap();

    mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

    // Corrupt 1 slice of `enc.part1.rar` so PAR2 must fetch `vol_path` and run `Repairing`.
    let mut damaged_v1 = std::fs::read(&vols[0]).unwrap();
    let mid = damaged_v1.len() / 2;
    damaged_v1[mid] ^= 0xFF;
    std::fs::write(&vols[0], &damaged_v1).unwrap();

    let fetcher = LiveEditDuringPar2Fetcher {
        store: Arc::clone(&store),
        nzo_id: job.nzo_id.clone(),
        work_dir: job.work_dir.clone(),
        held_vol_bytes: Mutex::new(Some((vol_name, vol_bytes))),
    };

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
        &fetcher,
        &FaultInjector::new(),
        Arc::new(AtomicBool::new(false)),
    )
    .await
    .unwrap();

    match res {
        PostProcResult::Completed {
            final_dir,
            script_log,
            ..
        } => {
            assert_eq!(final_dir, movies_dir.join("Live.Renamed.Release.2025"));
            assert_eq!(
                std::fs::read(final_dir.join("feature.bin")).unwrap(),
                payload
            );
            // Live `pp_level = Delete` edit took effect: source RAR volumes were deleted!
            assert!(!final_dir.join("enc.part1.rar").exists());
            assert!(!final_dir.join("enc.part2.rar").exists());
            assert!(script_log.is_some(), "live script edit must execute");
            assert_eq!(
                std::fs::read_to_string(&marker_file).unwrap(),
                "Live.Renamed.Release.2025|movies"
            );
        }
        other => {
            panic!("expected Completed with live password/category/rename/script, got {other:?}")
        }
    }

    let persisted = store.get_job(&job.nzo_id).unwrap().unwrap();
    assert_eq!(persisted.name, "Live.Renamed.Release.2025");
    assert_eq!(persisted.category, "movies");
    assert_eq!(persisted.priority, Priority::Force);
    assert_eq!(persisted.pp_level, PostProcessLevel::Delete);
    assert_eq!(persisted.script, "on_done.sh");
    assert_eq!(persisted.password.as_deref(), Some("s3cr3t-live-pw"));
    assert_eq!(persisted.queue_order, 777);
    assert!(persisted.published);
}

#[tokio::test]
async fn direct_unpack_reuse_falls_back_for_sibling_archives_and_rev_when_par2_repairs_empty() {
    use nzbrush_core::archive::{create_7z_volumes, create_rar5_volumes, DirectUnpacker};
    use nzbrush_core::rar_recovery::create_rar5_rev_volumes;

    let tmp = tempfile::tempdir().unwrap();
    assert!(is_archive_or_volume_path(Path::new("extras.zip.001")));
    assert!(is_archive_or_volume_path(Path::new("extras.zip.1000")));
    assert!(is_archive_or_volume_path(Path::new("extras.zip.1.001")));

    let main_payload = vec![0x33u8; 16 * 1024];
    let extra_payload = b"sibling-archive-extracted-ok";

    // (a) Sibling `.zip`, byte-split `.zip.001..002`, `.7z`, and `.tar` alongside a DirectUnpack
    //     RAR5 set with ZERO PAR2 repairs must fall back to full unpack and extract BOTH sets!
    for kind in ["zip", "split_zip", "sevenz", "tar"] {
        let tag = format!("du_sibling_{kind}");
        let mut nzb_files = vec!["main.part1.rar", "main.part2.rar"];
        match kind {
            "zip" => nzb_files.push("extras.zip"),
            "split_zip" => {
                nzb_files.push("extras.zip.001");
                nzb_files.push("extras.zip.002");
            }
            "sevenz" => nzb_files.push("bonus.7z"),
            "tar" => nzb_files.push("subs.tar"),
            _ => unreachable!(),
        }
        let (cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(&tag), &tag, &nzb_files);

        let main_vols = create_rar5_volumes(
            &[("main.bin", main_payload.as_slice())],
            &job.work_dir,
            &["main.part1.rar".into(), "main.part2.rar".into()],
            false,
            None,
        )
        .unwrap();
        let unpack_staging = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        let mut du = DirectUnpacker::new(unpack_staging.clone(), false);
        for v in &main_vols {
            assert!(du.feed_volume(v).unwrap());
        }
        let du_rep = du.finish().expect("direct unpack report");

        match kind {
            "zip" => {
                let z = build_stored_zip_bytes(&[("extra.txt", extra_payload)]);
                std::fs::write(job.work_dir.join("extras.zip"), z).unwrap();
            }
            "split_zip" => {
                let z = build_stored_zip_bytes(&[("extra.txt", extra_payload)]);
                let split = z.len() / 2;
                std::fs::write(job.work_dir.join("extras.zip.001"), &z[..split]).unwrap();
                std::fs::write(job.work_dir.join("extras.zip.002"), &z[split..]).unwrap();
            }
            "sevenz" => {
                let sz_stage = tmp.path().join(format!("{tag}_7z"));
                std::fs::create_dir_all(&sz_stage).unwrap();
                let vols = create_7z_volumes(
                    &[("extra.txt", extra_payload.as_slice())],
                    &sz_stage,
                    "bonus",
                    1024 * 1024,
                    None,
                    false,
                )
                .unwrap();
                std::fs::copy(&vols[0], job.work_dir.join("bonus.7z")).unwrap();
            }
            "tar" => {
                let t = build_test_tar_archive(&[("extra.txt", extra_payload)], true);
                std::fs::write(job.work_dir.join("subs.tar"), t).unwrap();
            }
            _ => unreachable!(),
        }

        assert_eq!(
            evaluate_direct_unpack_reuse(
                &job.work_dir,
                &unpack_staging,
                &du_rep,
                &[],
                false,
                0,
                &[]
            )
            .unwrap(),
            DirectUnpackReuseDecision::Fallback {
                reason: "unextracted_archive_revealed"
            },
            "{kind} must force DirectUnpack fallback even when par2_repair_reports is empty"
        );

        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);
        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            16_384,
            None,
            Some(du_rep),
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
                used_direct_unpack,
                ..
            } => {
                assert!(
                    !used_direct_unpack,
                    "{kind}: must not reuse partial DirectUnpack"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("main.bin")).unwrap(),
                    main_payload
                );
                assert_eq!(
                    std::fs::read(final_dir.join("extra.txt")).unwrap(),
                    extra_payload
                );
            }
            other => {
                panic!("{kind}: expected Completed with both archives extracted, got {other:?}")
            }
        }
    }

    // (b) Sibling RAR5 + `.rev` set missing `bonus.part1.rar` triggers `pre_unpack_rar_recovery_needed`
    //     even when `par2_repair_reports.is_empty()`, reconstructs `bonus.part1.rar`, and extracts both!
    {
        let tag = "du_sibling_rev_recovery";
        let nzb_files = [
            "main.part1.rar",
            "main.part2.rar",
            "bonus.part2.rar",
            "bonus.part1.rev",
        ];
        let (cfg, store, mut job) = make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        let main_vols = create_rar5_volumes(
            &[("main.bin", main_payload.as_slice())],
            &job.work_dir,
            &["main.part1.rar".into(), "main.part2.rar".into()],
            false,
            None,
        )
        .unwrap();
        let unpack_staging = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        let mut du = DirectUnpacker::new(unpack_staging.clone(), false);
        for v in &main_vols {
            assert!(du.feed_volume(v).unwrap());
        }
        let du_rep = du.finish().expect("direct unpack report");

        let bonus_vols = create_rar5_volumes(
            &[("bonus.txt", extra_payload.as_slice())],
            &job.work_dir,
            &["bonus.part1.rar".into(), "bonus.part2.rar".into()],
            false,
            None,
        )
        .unwrap();
        create_rar5_rev_volumes(&bonus_vols, 1).unwrap();
        std::fs::remove_file(&bonus_vols[0]).unwrap();

        assert_eq!(
            evaluate_direct_unpack_reuse(
                &job.work_dir,
                &unpack_staging,
                &du_rep,
                &[],
                false,
                0,
                &[]
            )
            .unwrap(),
            DirectUnpackReuseDecision::Fallback {
                reason: "unextracted_archive_revealed"
            }
        );

        // Also verify `pre_unpack_rar_recovery_needed` directly when an unextracted `.rar` has a
        // corrupted header signature (not recognized by magic probe) even with 0 PAR2 repairs!
        let corrupt_hdr_dir = tmp.path().join("du_corrupt_rar_hdr");
        std::fs::create_dir_all(&corrupt_hdr_dir).unwrap();
        for v in &main_vols {
            std::fs::copy(v, corrupt_hdr_dir.join(v.file_name().unwrap())).unwrap();
        }
        std::fs::write(corrupt_hdr_dir.join("broken_hdr.rar"), b"not-rar-magic-hdr").unwrap();
        let corrupt_du_rep = ExtractReport {
            source_volumes: vec![
                corrupt_hdr_dir.join("main.part1.rar"),
                corrupt_hdr_dir.join("main.part2.rar"),
            ],
            ..du_rep.clone()
        };
        assert_eq!(
            evaluate_direct_unpack_reuse(
                &corrupt_hdr_dir,
                &unpack_staging,
                &corrupt_du_rep,
                &[],
                false,
                0,
                &[]
            )
            .unwrap(),
            DirectUnpackReuseDecision::Fallback {
                reason: "pre_unpack_rar_recovery_needed"
            }
        );

        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);
        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            16_384,
            None,
            Some(du_rep),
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
                used_direct_unpack,
                ..
            } => {
                assert!(!used_direct_unpack);
                assert_eq!(
                    std::fs::read(final_dir.join("main.bin")).unwrap(),
                    main_payload
                );
                assert_eq!(
                    std::fs::read(final_dir.join("bonus.txt")).unwrap(),
                    extra_payload
                );
            }
            other => panic!("expected Completed after .rev recovery fallback, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn preserved_packages_split_dedup_entrypoints_appledouble_and_publish_boundary() {
    use nzbrush_core::archive::{create_7z_volumes, create_rar5_volumes};

    let tmp = tempfile::tempdir().unwrap();

    // 1. Package preservation across RAR (.cbr), 7z (.cb7), TAR (.cbt), and expanded ZIP formats.
    {
        let pkg_dir = tmp.path().join("pkg_exts");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        let mut all_pkgs = Vec::new();

        let rar_vols = create_rar5_volumes(
            &[("page01.jpg", b"jpeg-bytes".as_slice())],
            &pkg_dir,
            &["comic.cbr".into()],
            false,
            None,
        )
        .unwrap();
        all_pkgs.push(rar_vols[0].clone());

        let sz_vols = create_7z_volumes(
            &[("page01.jpg", b"7z-comic".as_slice())],
            &pkg_dir,
            "comic7z",
            1024 * 1024,
            None,
            false,
        )
        .unwrap();
        let cb7_path = pkg_dir.join("comic.cb7");
        std::fs::rename(&sz_vols[0], &cb7_path).unwrap();
        all_pkgs.push(cb7_path);

        let cbt_path = pkg_dir.join("comic.cbt");
        std::fs::write(
            &cbt_path,
            build_test_tar_archive(&[("page01.jpg", b"tar-comic")], true),
        )
        .unwrap();
        all_pkgs.push(cbt_path);

        let zip_sample = build_stored_zip_bytes(&[("inner.xml", b"<pkg/>")]);
        for ext in [
            "cbz", "epub", "jar", "war", "ear", "apk", "ipa", "aab", "whl", "egg", "xpi", "crx",
            "vsix", "nupkg", "docx", "docm", "dotx", "xlsx", "xlsm", "xltx", "pptx", "pptm",
            "potx", "odt", "ods", "odp", "odg", "ott", "ots", "otp",
        ] {
            let p = pkg_dir.join(format!("deliverable.{ext}"));
            std::fs::write(&p, &zip_sample).unwrap();
            all_pkgs.push(p);
        }

        assert!(
            find_archive_entrypoints_for_job(&all_pkgs, &[], None).is_empty(),
            "none of the preserved deliverable package formats should be selected for unpack"
        );
    }

    // 2. Extensionless EPUB/ODF (`mimetype`) & single obfuscated `.bin` package named via `job.name`
    //    survive unpack and deobfuscate cleanly to intact `.epub` / `.odt` / `.docx`!
    {
        let epub_bytes = build_stored_zip_bytes(&[
            ("mimetype", b"application/epub+zip"),
            ("META-INF/container.xml", b"<container/>"),
        ]);
        let (cfg, store, mut job) = make_postproc_test_env(
            &tmp.path().join("obf_epub_mime"),
            "Great.Novel.2025",
            &["a1b2c3d4e5f60718293a"],
        );
        std::fs::write(job.work_dir.join("a1b2c3d4e5f60718293a"), &epub_bytes).unwrap();
        mark_all_nzb_files_completed(
            &store,
            &job.nzo_id,
            &job.work_dir,
            &["a1b2c3d4e5f60718293a"],
        );
        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            epub_bytes.len() as u64,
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
                    std::fs::read(final_dir.join("Great.Novel.2025.epub")).unwrap(),
                    epub_bytes
                );
            }
            other => panic!("expected intact Great.Novel.2025.epub, got {other:?}"),
        }

        let docx_bytes = build_stored_zip_bytes(&[("[Content_Types].xml", b"<Types/>")]);
        let (cfg2, store2, mut job2) = make_postproc_test_env(
            &tmp.path().join("obf_docx_title"),
            "Quarterly.Report.2025.docx",
            &["f1e2d3c4b5a697887766.bin"],
        );
        std::fs::write(job2.work_dir.join("f1e2d3c4b5a697887766.bin"), &docx_bytes).unwrap();
        mark_all_nzb_files_completed(
            &store2,
            &job2.nzo_id,
            &job2.work_dir,
            &["f1e2d3c4b5a697887766.bin"],
        );
        let res2 = run_post_processing(
            &cfg2,
            &store2,
            &mut job2,
            "alt.binaries.test",
            1,
            10,
            docx_bytes.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();
        match res2 {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(
                    std::fs::read(final_dir.join("Quarterly.Report.2025.docx")).unwrap(),
                    docx_bytes
                );
                assert!(!final_dir.join("Quarterly.Report.2025.docx.bin").exists());
            }
            other => panic!("expected intact Quarterly.Report.2025.docx, got {other:?}"),
        }
    }

    // 3. Dedup-suffixed split `.zip.1.001` and `.7z.1.001` group with primary `.001` and never emit
    //    a broken second standalone entrypoint.
    {
        let split_dir = tmp.path().join("split_dedup_eps");
        std::fs::create_dir_all(&split_dir).unwrap();
        let payload: Vec<u8> = (0..16_384u32)
            .map(|i| {
                let mut x = i.wrapping_mul(0x9E37_79B9) ^ 0xA5A5_5A5A;
                x ^= x >> 16;
                x = x.wrapping_mul(0x85EB_CA6B);
                (x ^ (x >> 13)) as u8
            })
            .collect();
        let zbytes = build_stored_zip_bytes(&[("joined.bin", &payload)]);
        let third = zbytes.len() / 3;
        let z1 = split_dir.join("archive.zip.001");
        let z1_dup = split_dir.join("archive.zip.1.001");
        let z2 = split_dir.join("archive.zip.002");
        let z3 = split_dir.join("archive.zip.003");
        std::fs::write(&z1, &zbytes[..third]).unwrap();
        std::fs::write(&z1_dup, &zbytes[..third]).unwrap();
        std::fs::write(&z2, &zbytes[third..2 * third]).unwrap();
        std::fs::write(&z3, &zbytes[2 * third..]).unwrap();

        let eps_zip = find_archive_entrypoints_for_job(
            &[z1_dup.clone(), z3.clone(), z1.clone(), z2.clone()],
            &[],
            None,
        );
        assert_eq!(eps_zip, vec![z1.clone()]);

        let sz_vols = create_7z_volumes(
            &[("joined7z.bin", payload.as_slice())],
            &split_dir,
            "pack",
            4096,
            None,
            false,
        )
        .unwrap();
        assert!(sz_vols.len() >= 2);
        let sz1_dup = split_dir.join("pack.7z.1.001");
        std::fs::copy(&sz_vols[0], &sz1_dup).unwrap();
        let mut sz_inputs = vec![sz1_dup];
        sz_inputs.extend(sz_vols.iter().rev().cloned());
        let eps_7z = find_archive_entrypoints_for_job(&sz_inputs, &[], None);
        assert_eq!(eps_7z, vec![sz_vols[0].clone()]);
    }

    // 4. AppleDouble `._*` & `__MACOSX` filtering before wrapper unwrapping + publish staging boundary check.
    {
        let staging = tmp.path().join("boundary_staging");
        std::fs::create_dir_all(&staging).unwrap();
        for unsafe_rel in ["../escape.bin", "sub/../../escape.bin", "/etc/passwd", ""] {
            assert!(
                matches!(
                    resolve_safe_publish_staging_dest(&staging, Path::new(unsafe_rel)),
                    Err(NzbError::SecurityBoundary(_))
                ),
                "expected SecurityBoundary for {unsafe_rel:?}"
            );
        }
        assert_eq!(
            resolve_safe_publish_staging_dest(&staging, Path::new("sub/good.bin")).unwrap(),
            staging.join("sub/good.bin")
        );

        let finder_zip = build_stored_zip_bytes(&[
            ("Release.Folder/movie.bin", b"real-video-payload"),
            (
                "Release.Folder/._movie.bin",
                b"\x00\x05\x16\x07\x00\x02\x00\x00appledouble",
            ),
            ("Release.Folder/._legit.txt", b"not-appledouble-keep-me"),
            (
                "__MACOSX/._Release.Folder",
                b"\x00\x05\x16\x07\x00\x02\x00\x00",
            ),
            (
                "__MACOSX/Release.Folder/._movie.bin",
                b"\x00\x05\x16\x07\x00\x02\x00\x00",
            ),
        ]);
        let (mut cfg, store, mut job) = make_postproc_test_env(
            &tmp.path().join("finder_zip"),
            "Finder.Release",
            &["finder.zip"],
        );
        cfg.deobfuscate_final_filenames = false;
        std::fs::write(job.work_dir.join("finder.zip"), &finder_zip).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &["finder.zip"]);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            finder_zip.len() as u64,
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
                // Single wrapper `Release.Folder/` unwrapped cleanly because `__MACOSX` was filtered first!
                assert_eq!(
                    std::fs::read(final_dir.join("movie.bin")).unwrap(),
                    b"real-video-payload"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("._legit.txt")).unwrap(),
                    b"not-appledouble-keep-me"
                );
                assert!(!final_dir.join("__MACOSX").exists());
                assert!(!final_dir.join("._movie.bin").exists());
                assert!(!final_dir.join("Release.Folder").exists());
            }
            other => panic!("expected Completed with unwrapped Finder ZIP, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn par2_ifsc_completeness_iterative_vol_fetch_and_intra_set_case_collision() {
    use nzbrush_core::par2::{create_par2_set, load_par2_files};
    use std::sync::Mutex;

    let tmp = tempfile::tempdir().unwrap();

    // 1. `par2_set_has_complete_index` returns `false` when `IFSC` packets are missing, triggering
    //    `fetch_missing_index_volumes` bootstrap to recover `IFSC` from a `.vol` volume!
    {
        struct IfscBootstrapFetcher {
            work_dir: PathBuf,
            vol_file: Mutex<Option<(String, Vec<u8>)>>,
        }
        impl Par2VolumeFetcher for IfscBootstrapFetcher {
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
                    "index missing IFSC must NOT be reported as complete"
                );
                let Some((name, bytes)) = self.vol_file.lock().unwrap().take() else {
                    return Ok(Par2RecoveryFetchReport::default());
                };
                std::fs::write(self.work_dir.join(name), &bytes).unwrap();
                Ok(Par2RecoveryFetchReport {
                    complete_volumes: 1,
                    partial_volumes: 0,
                    failed_volumes: 0,
                    bytes_downloaded: bytes.len() as u64,
                })
            }
        }

        let (cfg, store, mut job) = make_postproc_test_env(
            &tmp.path().join("ifsc_bootstrap"),
            "ifsc_bootstrap",
            &["data.bin", "data.par2"],
        );
        let orig = vec![0x91u8; 8192];
        let data_path = job.work_dir.join("data.bin");
        std::fs::write(&data_path, &orig).unwrap();

        let par2_stage = tmp.path().join("ifsc_stage");
        std::fs::create_dir_all(&par2_stage).unwrap();
        let created = create_par2_set(
            std::slice::from_ref(&data_path),
            &par2_stage,
            "data",
            2048,
            &[(0, 2)],
        )
        .unwrap();
        let idx_src = created
            .iter()
            .find(|p| !p.file_name().unwrap().to_string_lossy().contains(".vol"))
            .unwrap();
        let vol_src = created
            .iter()
            .find(|p| p.file_name().unwrap().to_string_lossy().contains(".vol"))
            .unwrap();
        let full_sets = load_par2_files(std::slice::from_ref(idx_src)).unwrap();
        assert!(par2_set_has_complete_index(
            full_sets.values().next().unwrap()
        ));

        let stripped_idx = strip_ifsc_packets_from_par2_bytes(&std::fs::read(idx_src).unwrap());
        let dst_idx = job.work_dir.join("data.par2");
        std::fs::write(&dst_idx, &stripped_idx).unwrap();
        let stripped_sets = load_par2_files(std::slice::from_ref(&dst_idx)).unwrap();
        assert!(
            !par2_set_has_complete_index(stripped_sets.values().next().unwrap()),
            "index stripped of IFSC packets must fail par2_set_has_complete_index"
        );

        let mut damaged = orig.clone();
        damaged[128] ^= 0xAA;
        std::fs::write(&data_path, &damaged).unwrap();
        mark_all_nzb_files_completed(
            &store,
            &job.nzo_id,
            &job.work_dir,
            &["data.bin", "data.par2"],
        );

        let fetcher = IfscBootstrapFetcher {
            work_dir: job.work_dir.clone(),
            vol_file: Mutex::new(Some((
                vol_src.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read(vol_src).unwrap(),
            ))),
        };
        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            8192,
            None,
            None,
            None,
            &fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();
        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("data.bin")).unwrap(), orig);
            }
            other => panic!("expected Completed after IFSC bootstrap recovery, got {other:?}"),
        }
    }

    // 2. Iterative `.vol` recovery fetch loop: Round 1 yields only 1 block of 3 needed (partial vol),
    //    Round 2 fetches the second `.vol` yielding the remaining 3 blocks (and reloads IFSC if needed).
    {
        struct MultiRoundFetcher {
            work_dir: PathBuf,
            queue: Mutex<Vec<(String, Vec<u8>, bool)>>,
        }
        impl Par2VolumeFetcher for MultiRoundFetcher {
            async fn fetch_recovery_volumes(
                &self,
                _target_set_id: [u8; 16],
                _needed_slices: usize,
            ) -> Result<Par2RecoveryFetchReport> {
                let mut q = self.queue.lock().unwrap();
                if q.is_empty() {
                    return Ok(Par2RecoveryFetchReport::default());
                }
                let (name, bytes, is_partial) = q.remove(0);
                std::fs::write(self.work_dir.join(name), &bytes).unwrap();
                Ok(Par2RecoveryFetchReport {
                    complete_volumes: usize::from(!is_partial),
                    partial_volumes: usize::from(is_partial),
                    failed_volumes: 0,
                    bytes_downloaded: bytes.len() as u64,
                })
            }
        }

        let (cfg, store, mut job) = make_postproc_test_env(
            &tmp.path().join("iter_vol_fetch"),
            "iter_vol_fetch",
            &["payload.bin", "payload.par2"],
        );
        let orig: Vec<u8> = (0..16_384).map(|i| ((i * 29 + 7) & 0xFF) as u8).collect();
        let data_path = job.work_dir.join("payload.bin");
        std::fs::write(&data_path, &orig).unwrap();

        let par2_stage = tmp.path().join("iter_stage");
        std::fs::create_dir_all(&par2_stage).unwrap();
        let created = create_par2_set(
            std::slice::from_ref(&data_path),
            &par2_stage,
            "payload",
            2048,
            &[(0, 1), (1, 3)],
        )
        .unwrap();
        let idx_src = created
            .iter()
            .find(|p| !p.file_name().unwrap().to_string_lossy().contains(".vol"))
            .unwrap();
        let mut vols: Vec<PathBuf> = created
            .iter()
            .filter(|p| p.file_name().unwrap().to_string_lossy().contains(".vol"))
            .cloned()
            .collect();
        vols.sort();
        // Strip IFSC from initial `.par2` AND disable `fetch_missing_index_volumes` so the
        // `while !vrep.repairable` loop exercises BOTH IFSC metadata reload + multi-round `.vol` fetch!
        let stripped_idx = strip_ifsc_packets_from_par2_bytes(&std::fs::read(idx_src).unwrap());
        std::fs::write(job.work_dir.join("payload.par2"), stripped_idx).unwrap();

        // Corrupt 3 distinct 2048-byte slices so 1 recovery block from Round 1 is NOT enough!
        let mut damaged = orig.clone();
        damaged[100] ^= 0xFF;
        damaged[2048 + 100] ^= 0xFF;
        damaged[4096 + 100] ^= 0xFF;
        std::fs::write(&data_path, &damaged).unwrap();
        mark_all_nzb_files_completed(
            &store,
            &job.nzo_id,
            &job.work_dir,
            &["payload.bin", "payload.par2"],
        );

        let fetcher = MultiRoundFetcher {
            work_dir: job.work_dir.clone(),
            queue: Mutex::new(vec![
                (
                    vols[0].file_name().unwrap().to_string_lossy().into_owned(),
                    std::fs::read(&vols[0]).unwrap(),
                    true,
                ),
                (
                    vols[1].file_name().unwrap().to_string_lossy().into_owned(),
                    std::fs::read(&vols[1]).unwrap(),
                    false,
                ),
            ]),
        };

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
            &fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();
        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("payload.bin")).unwrap(), orig);
                assert!(fetcher.queue.lock().unwrap().is_empty());
            }
            other => panic!("expected Completed after 2-round iterative PAR2 fetch, got {other:?}"),
        }
    }

    // 3. Intra-set case-insensitive PAR2 collisions (`Readme.txt` and `readme.txt` in the SAME `Par2Set`).
    {
        use nzbrush_core::par2::Par2FileDesc;
        let mut set = Par2Set {
            set_id: [0x22; 16],
            slice_size: 2048,
            recovery_file_ids: vec![[1u8; 16], [2u8; 16]],
            non_recovery_file_ids: Vec::new(),
            files: HashMap::new(),
            checksums: HashMap::new(),
            recovery_slices: std::collections::BTreeMap::new(),
            creator: None,
        };
        set.files.insert(
            [1u8; 16],
            Par2FileDesc {
                file_id: [1u8; 16],
                hash_full: [0xAA; 16],
                hash_16k: [0xAA; 16],
                length: 1024,
                filename: "Readme.txt".into(),
            },
        );
        set.files.insert(
            [2u8; 16],
            Par2FileDesc {
                file_id: [2u8; 16],
                hash_full: [0xBB; 16],
                hash_16k: [0xBB; 16],
                length: 1024,
                filename: "readme.txt".into(),
            },
        );
        let mut sets = HashMap::new();
        sets.insert(set.set_id, set);
        let colliding = collect_colliding_par2_targets(tmp.path(), &sets);
        assert!(
            colliding.contains("readme.txt"),
            "intra-set case collision must be detected: {colliding:?}"
        );
    }
}

#[tokio::test]
async fn completeness_gate_vanished_completed_obf_specs_ignored_nfo_split_7z_zip_and_obf_par2() {
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::state::SegmentState;

    let tmp = tempfile::tempdir().unwrap();

    // 1. Vanished `completed` data file (`work_dir` wiped before postproc) MUST fail instead of
    //    publishing 0 files as `Completed`.
    {
        let (cfg, store, mut job) = make_postproc_test_env(
            &tmp.path().join("vanished_work_dir"),
            "vanished_work_dir",
            &["vanished.bin"],
        );
        let fpath = job.work_dir.join("vanished.bin");
        std::fs::write(&fpath, vec![0x77u8; 4096]).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &["vanished.bin"]);
        // Wipe the file from `work_dir` before postproc runs!
        std::fs::remove_file(&fpath).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            4096,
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
                    reason.contains("vanished.bin (missing from work directory)"),
                    "unexpected vanished failure reason: {reason}"
                );
            }
            other => {
                panic!("expected Failed when completed file vanished from work_dir, got {other:?}")
            }
        }
    }

    // 2. `consume_matching_reconstructed_spec` matches obfuscated extensions (`<hex>.part02.rar`,
    //    `b222.bin`, `a.002`) while still rejecting distinct named media sidecars (`cover.jpg`).
    {
        for obf_name in [
            "a1b2c3d4e5f60718.part02.rar",
            "b222.bin",
            "a.002",
            "deadbeef.part02.rar",
        ] {
            let mut specs = vec![("Movie.part02.rar".to_string(), 65_536u64)];
            assert!(
                consume_matching_reconstructed_spec(&mut specs, obf_name, 66_000, 16),
                "expected {obf_name} to match reconstructed spec"
            );
            assert!(specs.is_empty());
        }
        let mut guard_specs = vec![("Movie.part02.rar".to_string(), 65_536u64)];
        assert!(!consume_matching_reconstructed_spec(
            &mut guard_specs,
            "cover.jpg",
            65_536,
            16
        ));
    }

    // 3. `quick_check_ext_ignore` obfuscated companion tracking: missing obfuscated `.nfo`
    //    (`e5f60718.bin` in NZB, `"Movie.nfo"` in PAR2) skipped by PAR2 does NOT fail completeness gate!
    {
        let (mut cfg, store, mut job) = make_postproc_test_env(
            &tmp.path().join("obf_ignored_nfo"),
            "Movie.2025",
            &["a1b2c3d4e5f60718.bin", "e5f60718293a4b5c.bin", "movie.par2"],
        );
        cfg.deobfuscate_final_filenames = false;
        let main_bytes = vec![0x44u8; 8192];
        let nfo_bytes = vec![b'N'; 1024];

        let par2_stage = tmp.path().join("obf_nfo_stage");
        std::fs::create_dir_all(&par2_stage).unwrap();
        let stage_main = par2_stage.join("Movie.mkv");
        let stage_nfo = par2_stage.join("Movie.nfo");
        std::fs::write(&stage_main, &main_bytes).unwrap();
        std::fs::write(&stage_nfo, &nfo_bytes).unwrap();
        let created =
            create_par2_set(&[stage_main, stage_nfo], &par2_stage, "movie", 2048, &[]).unwrap();
        std::fs::copy(&created[0], job.work_dir.join("movie.par2")).unwrap();
        std::fs::write(job.work_dir.join("a1b2c3d4e5f60718.bin"), &main_bytes).unwrap();

        // File 0 (`a1b2c3d4e5f60718.bin`) and File 2 (`movie.par2`) completed; File 1 (`e5f60718293a4b5c.bin` -> `Movie.nfo`) missing!
        store
            .mark_segments_verified_batch(&job.nzo_id, 0, &[(1, 0, 8192, 0)], 8192)
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(8192), None, true)
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        let par2_len = std::fs::metadata(job.work_dir.join("movie.par2"))
            .unwrap()
            .len();
        store
            .mark_segments_verified_batch(&job.nzo_id, 2, &[(1, 0, par2_len, 0)], par2_len)
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 2, Some(par2_len), None, true)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            8192 + par2_len,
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
                    std::fs::read(final_dir.join("Movie.mkv")).unwrap(),
                    main_bytes
                );
            }
            other => panic!("expected Completed when obfuscated .nfo skipped via quick_check_ext_ignore, got {other:?}"),
        }
    }

    // 4. Split `.7z.NNN` and byte-split `.zip.NNN` dedup siblings in `is_absent_multivolume_archive_dedup_sibling`.
    {
        let w = tmp.path().join("split_7z_zip_dedup");
        std::fs::create_dir_all(&w).unwrap();
        let sz_extracted = [
            w.join("pack.7z.001"),
            w.join("pack.7z.1.002"),
            w.join("pack.7z.003"),
        ];
        for p in &sz_extracted {
            std::fs::write(p, b"7z-vol").unwrap();
        }
        let sz_sources: HashSet<PathBuf> = sz_extracted.into_iter().collect();
        assert!(is_absent_multivolume_archive_dedup_sibling(
            &w,
            "pack.7z.002",
            &sz_sources
        ));
        assert!(is_absent_multivolume_archive_dedup_sibling(
            &w,
            "pack.7z.1.003",
            &sz_sources
        ));
        assert!(!is_absent_multivolume_archive_dedup_sibling(
            &w,
            "single.1.7z",
            &sz_sources
        ));

        let zip_extracted = [
            w.join("arch.zip.001"),
            w.join("arch.zip.002"),
            w.join("arch.zip.003"),
        ];
        for p in &zip_extracted {
            std::fs::write(p, b"zip-vol").unwrap();
        }
        let zip_sources: HashSet<PathBuf> = zip_extracted.into_iter().collect();
        assert!(is_absent_multivolume_archive_dedup_sibling(
            &w,
            "arch.zip.1.002",
            &zip_sources
        ));
        // Unextracted 2nd set volume sitting on disk blocks exemption!
        std::fs::write(w.join("arch.zip.1.001"), b"second-set").unwrap();
        assert!(!is_absent_multivolume_archive_dedup_sibling(
            &w,
            "arch.zip.1.002",
            &zip_sources
        ));
    }

    // 5. Verified obfuscated PAR2 set exempts absent `.bin` obfuscated PAR2 index & unneeded absent
    //    obfuscated PAR2 recovery volume while STILL failing any genuinely uncovered incomplete data file!
    {
        let data_bytes = vec![0x63u8; 8192];
        let obf_stage = tmp.path().join("obf_par2_stage");
        std::fs::create_dir_all(&obf_stage).unwrap();
        let stage_data = obf_stage.join("data.bin");
        std::fs::write(&stage_data, &data_bytes).unwrap();
        let created = create_par2_set(
            std::slice::from_ref(&stage_data),
            &obf_stage,
            "obf",
            2048,
            &[(0, 2)],
        )
        .unwrap();
        let vol_src = created
            .iter()
            .find(|p| p.file_name().unwrap().to_string_lossy().contains(".vol"))
            .unwrap();
        let vol_bytes = std::fs::read(vol_src).unwrap();

        // Positive: intact `data.bin` + on-disk obfuscated recovery vol `1122334455667788.bin` +
        // absent obfuscated index `idx_missing.bin` + unneeded absent obfuscated recovery vol
        // `99aabbccddeeff00.bin` -> Completed!
        {
            let nzb_files = [
                "data.bin",
                "1122334455667788.bin",
                "idx_missing.bin",
                "99aabbccddeeff00.bin",
            ];
            let (mut cfg, store, mut job) = make_postproc_test_env(
                &tmp.path().join("obf_par2_pos"),
                "obf_par2_pos",
                &nzb_files,
            );
            cfg.deobfuscate_final_filenames = false;
            std::fs::write(job.work_dir.join("data.bin"), &data_bytes).unwrap();
            std::fs::write(job.work_dir.join("1122334455667788.bin"), &vol_bytes).unwrap();
            store
                .mark_segments_verified_batch(&job.nzo_id, 0, &[(1, 0, 8192, 0)], 8192)
                .unwrap();
            store
                .update_job_file_meta(&job.nzo_id, 0, Some(8192), None, true)
                .unwrap();
            let vlen = vol_bytes.len() as u64;
            store
                .mark_segments_verified_batch(&job.nzo_id, 1, &[(1, 0, vlen, 0)], vlen)
                .unwrap();
            store
                .update_job_file_meta(&job.nzo_id, 1, Some(vlen), None, true)
                .unwrap();
            store
                .mark_segments_state_batch(&job.nzo_id, 2, &[(1, SegmentState::Missing, 1)])
                .unwrap();
            store
                .mark_segments_state_batch(&job.nzo_id, 3, &[(1, SegmentState::Missing, 1)])
                .unwrap();

            let res = run_post_processing(
                &cfg,
                &store,
                &mut job,
                "alt.binaries.test",
                1,
                10,
                8192 + vlen,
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
                        std::fs::read(final_dir.join("data.bin")).unwrap(),
                        data_bytes
                    );
                }
                other => panic!(
                    "expected Completed with absent obfuscated PAR2 index+vol, got {other:?}"
                ),
            }
        }

        // Negative: same verified obfuscated PAR2 set PLUS an uncovered missing data file
        // `uncovered_bonus.mkv` -> MUST FAIL!
        {
            let nzb_files = ["data.bin", "1122334455667788.bin", "uncovered_bonus.mkv"];
            let (cfg, store, mut job) = make_postproc_test_env(
                &tmp.path().join("obf_par2_neg"),
                "obf_par2_neg",
                &nzb_files,
            );
            std::fs::write(job.work_dir.join("data.bin"), &data_bytes).unwrap();
            std::fs::write(job.work_dir.join("1122334455667788.bin"), &vol_bytes).unwrap();
            store
                .mark_segments_verified_batch(&job.nzo_id, 0, &[(1, 0, 8192, 0)], 8192)
                .unwrap();
            store
                .update_job_file_meta(&job.nzo_id, 0, Some(8192), None, true)
                .unwrap();
            let vlen = vol_bytes.len() as u64;
            store
                .mark_segments_verified_batch(&job.nzo_id, 1, &[(1, 0, vlen, 0)], vlen)
                .unwrap();
            store
                .update_job_file_meta(&job.nzo_id, 1, Some(vlen), None, true)
                .unwrap();
            store
                .mark_segments_state_batch(&job.nzo_id, 2, &[(1, SegmentState::Missing, 1)])
                .unwrap();

            let res = run_post_processing(
                &cfg,
                &store,
                &mut job,
                "alt.binaries.test",
                1,
                10,
                8192 + vlen,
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
                        reason.contains("uncovered_bonus.mkv"),
                        "expected uncovered_bonus.mkv in failure: {reason}"
                    );
                }
                other => panic!("expected Failed for uncovered data file, got {other:?}"),
            }
        }
    }
}

#[test]
fn sfv_skips_par2_entries_filters_claimed_recovers_complete_dedup_and_blocks_single_file_double_use(
) {
    let tmp = tempfile::tempdir().unwrap();
    let t1 = b"track-one-audio-bytes";
    let t2 = b"track-two-audio-bytes";
    let c1 = crc32fast::hash(t1);
    let c2 = crc32fast::hash(t2);

    // 1. Skip `.par2` entries inside `.sfv` when `has_non_aux_data_file` is true.
    {
        let d = tmp.path().join("sfv_skip_par2");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("track01.mp3"), t1).unwrap();
        let sfv = d.join("release.sfv");
        std::fs::write(
            &sfv,
            format!(
                "track01.mp3 {c1:08x}\r\nrelease.par2 deadbeef\r\nrelease.vol00+02.PAR2 cafebabe\r\n"
            ),
        )
        .unwrap();
        let rep = verify_sfv_files(&d, &[sfv], &["nfo".into()], true, &HashSet::new()).unwrap();
        assert_eq!(rep.verified_count, 1);
    }

    // 2. Two per-CD SFVs (`cd1.sfv` + `cd2.sfv`) both listing `track01.mp3` with `c1` and `c2`
    //    recover via unclaimed complete dedup sibling `track01.1.mp3` even when `cd2.sfv` runs
    //    first (`resolved_incomplete == false` and `actual != entry.expected`), while a single SFV
    //    with an unclaimed corrupt complete primary still fails strictly!
    {
        let d = tmp.path().join("sfv_complete_dedup");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("track01.mp3"), t1).unwrap();
        std::fs::write(d.join("track01.1.mp3"), t2).unwrap();

        let single_sfv = d.join("single.sfv");
        std::fs::write(&single_sfv, format!("track01.mp3 {c2:08x}\r\n")).unwrap();
        assert!(verify_sfv_files(&d, &[single_sfv], &[], true, &HashSet::new()).is_err());

        let cd1 = d.join("cd1.sfv");
        let cd2 = d.join("cd2.sfv");
        std::fs::write(&cd1, format!("track01.mp3 {c1:08x}\r\n")).unwrap();
        std::fs::write(&cd2, format!("track01.mp3 {c2:08x}\r\n")).unwrap();
        for (idx, order) in [vec![cd1.clone(), cd2.clone()], vec![cd2, cd1]]
            .into_iter()
            .enumerate()
        {
            let rep_multi = verify_sfv_files(&d, &order, &[], true, &HashSet::new()).unwrap();
            assert_eq!(rep_multi.verified_count, 2);
            if idx == 1 {
                assert_eq!(
                    rep_multi.verified_sibling_matches.get("track01.mp3"),
                    Some(&d.join("track01.1.mp3"))
                );
            }
        }
    }

    // 3. One physical file on disk (`x.bin`) MUST NEVER satisfy two distinct entries (`x.bin` and
    //    `CD1\x.bin`) within the SAME `.sfv` file in either order!
    {
        let d = tmp.path().join("sfv_no_single_file_double_use");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("x.bin"), t1).unwrap();
        for (name, body) in [
            (
                "flat_then_sub.sfv",
                format!("x.bin {c1:08x}\r\nCD1\\x.bin {c1:08x}\r\n"),
            ),
            (
                "sub_then_flat.sfv",
                format!("CD1\\x.bin {c1:08x}\r\nx.bin {c1:08x}\r\n"),
            ),
        ] {
            let sfv = d.join(name);
            std::fs::write(&sfv, body).unwrap();
            let err = verify_sfv_files(&d, &[sfv], &[], true, &HashSet::new())
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("SFV target missing"),
                "{name} must reject 1 file satisfying 2 entries, got: {err}"
            );
        }
    }
}
