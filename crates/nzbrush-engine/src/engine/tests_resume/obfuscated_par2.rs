use super::*;

#[test]
fn test_obfuscated_recovery_candidate_and_slice_detection_helpers() {
    use super::checkpoint::{file_has_par2_recovery_slices, may_hide_obfuscated_recovery};
    use nzbrush_core::par2::create_par2_set;

    let make_rec =
        |filename: &str, is_par2: bool, is_par2_recovery: bool, deleted: bool| JobFileRecord {
            nzo_id: "nzo_helper".into(),
            file_index: 0,
            filename: filename.into(),
            subject: String::new(),
            poster: String::new(),
            post_date: 0,
            declared_bytes: 1024,
            actual_total_size: None,
            declared_crc32: None,
            groups: Vec::new(),
            is_par2,
            is_par2_recovery,
            completed: false,
            deleted,
        };

    // Candidates that may hold recovery data
    assert!(may_hide_obfuscated_recovery(&make_rec(
        "set.vol00+04.par2",
        true,
        true,
        false
    )));
    assert!(may_hide_obfuscated_recovery(&make_rec(
        "d4f82b19.par2",
        true,
        false,
        false
    )));
    assert!(may_hide_obfuscated_recovery(&make_rec(
        "release.rev",
        false,
        false,
        false
    )));
    assert!(may_hide_obfuscated_recovery(&make_rec(
        "9a8b7c6d", false, false, false
    )));
    assert!(may_hide_obfuscated_recovery(&make_rec(
        "deadbeef.001",
        false,
        false,
        false
    )));
    assert!(may_hide_obfuscated_recovery(&make_rec(
        "obf.customext",
        false,
        false,
        false
    )));
    assert!(may_hide_obfuscated_recovery(&make_rec(
        "payload.bin",
        false,
        false,
        false
    )));
    assert!(may_hide_obfuscated_recovery(&make_rec(
        "companion.dat",
        false,
        false,
        false
    )));

    // Clearly recognized non-PAR2 data/archive/media/metadata files & deleted entries
    for non_candidate in [
        "movie.part1.rar",
        "movie.rar",
        "movie.r00",
        "movie.s12",
        "archive.7z",
        "archive.7z.001",
        "film.mkv",
        "notes.nfo",
        "subs.srt",
        "bundle.zip",
    ] {
        assert!(
            !may_hide_obfuscated_recovery(&make_rec(non_candidate, false, false, false)),
            "{non_candidate} must not be classified as an obfuscated recovery candidate"
        );
    }
    assert!(!may_hide_obfuscated_recovery(&make_rec(
        "9a8b7c6d", false, false, true
    )));
    assert!(!may_hide_obfuscated_recovery(&make_rec(
        "d4f82b19.par2",
        true,
        false,
        true
    )));

    // Real PAR2 packet scan checks
    let tmp = tempfile::tempdir().unwrap();
    let data_path = tmp.path().join("sample.bin");
    let data = test_deterministic_payload(0x51C0_0001, 16 * 1024);
    std::fs::write(&data_path, &data).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&data_path),
        tmp.path(),
        "sample",
        4096,
        &[(0, 2)],
    )
    .unwrap();
    assert_eq!(par2_paths.len(), 2);

    let obf_rec_par2 = tmp.path().join("d4f82b19.par2");
    std::fs::copy(&par2_paths[1], &obf_rec_par2).unwrap();
    let obf_rec_noext = tmp.path().join("9a8b7c6d");
    std::fs::copy(&par2_paths[1], &obf_rec_noext).unwrap();
    let obf_idx_noext = tmp.path().join("e5f60718");
    std::fs::copy(&par2_paths[0], &obf_idx_noext).unwrap();
    let non_par2_noext = tmp.path().join("a1b2c3d4");
    std::fs::copy(&data_path, &non_par2_noext).unwrap();

    assert!(!file_has_par2_recovery_slices(&par2_paths[0]));
    assert!(file_has_par2_recovery_slices(&par2_paths[1]));
    assert!(file_has_par2_recovery_slices(&obf_rec_par2));
    assert!(file_has_par2_recovery_slices(&obf_rec_noext));
    assert!(!file_has_par2_recovery_slices(&obf_idx_noext));
    assert!(!file_has_par2_recovery_slices(&data_path));
    assert!(!file_has_par2_recovery_slices(&non_par2_noext));
}

#[tokio::test]
async fn test_obfuscated_par2_recovery_volume_name_repairs_missing_article() {
    use nzbrush_core::archive::create_rar4_volumes_real;
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = test_deterministic_payload(0x0BF1_0001, 48 * 1024);
    let vol_names = vec![
        "release.part1.rar".to_string(),
        "release.part2.rar".to_string(),
    ];
    let vol_paths = create_rar4_volumes_real(
        &[("movie.mkv", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let par2_paths = create_par2_set(&vol_paths, &src_dir, "release", 4096, &[(0, 6)]).unwrap();
    assert_eq!(par2_paths.len(), 2);

    let par2_idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let par2_rec_bytes = std::fs::read(&par2_paths[1]).unwrap();
    let vol1_bytes = std::fs::read(&vol_paths[0]).unwrap();
    let vol2_bytes = std::fs::read(&vol_paths[1]).unwrap();

    // Obfuscated `.par2` recovery volume name (NO `.vol` suffix) + obfuscated RAR volume names.
    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
        "obf_par2_ext",
        &[
            ("a7c391e0.par2", par2_idx_bytes.as_slice(), 16 * 1024),
            ("d4f82b19.par2", par2_rec_bytes.as_slice(), 16 * 1024),
            ("7b2e4a91.part1.rar", vol1_bytes.as_slice(), 8192),
            ("91c4e022.part2.rar", vol2_bytes.as_slice(), 8192),
        ],
    );
    // Drop segment 2 of the first archive volume (430 Not Found -> 2 missing PAR2 slices).
    assert!(bodies.remove(&file_mids[2][1]).is_some());

    let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
    let engine = NzbEngine::new(make_obf_par2_test_config(
        &tmp.path().join("data"),
        port,
        false,
    ))
    .unwrap();

    let nzo_id = engine
        .add_nzb_bytes(
            "obf_par2_ext.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("ObfPar2ExtRelease".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    engine.run_until_idle().await.unwrap();

    let done = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        done.status,
        JobStatus::Completed,
        "obfuscated .par2 recovery volume must not abort prematurely: fail_message={:?}, stage_log={:?}",
        done.fail_message,
        done.stage_log
    );
    assert!(done.fail_message.is_empty());
    assert!(done.published);
    let final_dir = done.final_dir.unwrap();
    assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);

    srv.abort();
}

#[tokio::test]
async fn test_fully_obfuscated_extensionless_par2_repairs_missing_article() {
    use nzbrush_core::archive::create_rar4_volumes_real;
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = test_deterministic_payload(0x0BF2_0002, 48 * 1024);
    let vol_names = vec![
        "release.part1.rar".to_string(),
        "release.part2.rar".to_string(),
    ];
    let vol_paths = create_rar4_volumes_real(
        &[("movie.mkv", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let par2_paths = create_par2_set(&vol_paths, &src_dir, "release", 4096, &[(0, 6)]).unwrap();
    assert_eq!(par2_paths.len(), 2);

    let par2_idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let par2_rec_bytes = std::fs::read(&par2_paths[1]).unwrap();
    let vol1_bytes = std::fs::read(&vol_paths[0]).unwrap();
    let vol2_bytes = std::fs::read(&vol_paths[1]).unwrap();

    // Worst-case order: damaged extensionless archive volume FIRST, PAR2 recovery volume LAST,
    // with NO `.par2` and NO `.rar` extension anywhere in the NZB.
    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
        "obf_noext",
        &[
            ("a1b2c3d4", vol1_bytes.as_slice(), 8192),
            ("b2c3d4e5", vol2_bytes.as_slice(), 8192),
            ("e5f60718", par2_idx_bytes.as_slice(), 16 * 1024),
            ("9a8b7c6d", par2_rec_bytes.as_slice(), 16 * 1024),
        ],
    );
    // Drop segment 2 of `a1b2c3d4` (missing article on the very first file downloaded!).
    assert!(bodies.remove(&file_mids[0][1]).is_some());

    let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
    // Serial mode guarantees `a1b2c3d4` finishes with its missing segment BEFORE any PAR2 file starts.
    let engine = NzbEngine::new(make_obf_par2_test_config(
        &tmp.path().join("data"),
        port,
        true,
    ))
    .unwrap();

    let nzo_id = engine
        .add_nzb_bytes(
            "obf_noext.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("FullyObfExtensionlessRelease".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    engine.run_until_idle().await.unwrap();

    let done = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        done.status,
        JobStatus::Completed,
        "extensionless obfuscated release must download remaining files, discover PAR2 by magic, repair and extract: fail_message={:?}, stage_log={:?}",
        done.fail_message,
        done.stage_log
    );
    assert!(done.fail_message.is_empty());
    assert!(done.published);
    let final_dir = done.final_dir.unwrap();
    assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);

    srv.abort();
}

#[tokio::test]
async fn test_multiset_obfuscated_par2_recovery_volumes_repair_missing_article() {
    use nzbrush_core::archive::create_rar4_volumes_real;
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let src_a = tmp.path().join("src_a");
    let src_b = tmp.path().join("src_b");
    std::fs::create_dir_all(&src_a).unwrap();
    std::fs::create_dir_all(&src_b).unwrap();

    let payload_a = test_deterministic_payload(0x0BF3_000A, 48 * 1024);
    let payload_b = test_deterministic_payload(0x0BF3_000B, 48 * 1024);

    let vols_a = create_rar4_volumes_real(
        &[("alpha.mkv", payload_a.as_slice())],
        &src_a,
        &["set_a.part1.rar".to_string(), "set_a.part2.rar".to_string()],
        false,
        None,
    )
    .unwrap();
    let vols_b = create_rar4_volumes_real(
        &[("beta.mkv", payload_b.as_slice())],
        &src_b,
        &["set_b.part1.rar".to_string(), "set_b.part2.rar".to_string()],
        false,
        None,
    )
    .unwrap();

    let par2_a = create_par2_set(&vols_a, &src_a, "set_a", 4096, &[(0, 6)]).unwrap();
    let par2_b = create_par2_set(&vols_b, &src_b, "set_b", 4096, &[(0, 6)]).unwrap();
    assert_eq!(par2_a.len(), 2);
    assert_eq!(par2_b.len(), 2);

    let par2_a_idx = std::fs::read(&par2_a[0]).unwrap();
    let par2_a_rec = std::fs::read(&par2_a[1]).unwrap();
    let par2_b_idx = std::fs::read(&par2_b[0]).unwrap();
    let par2_b_rec = std::fs::read(&par2_b[1]).unwrap();
    let vol_a1 = std::fs::read(&vols_a[0]).unwrap();
    let vol_a2 = std::fs::read(&vols_a[1]).unwrap();
    let vol_b1 = std::fs::read(&vols_b[0]).unwrap();
    let vol_b2 = std::fs::read(&vols_b[1]).unwrap();

    // Two independent obfuscated PAR2 sets (none with `.vol` suffix) + 1 missing article on set A.
    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
        "obf_multiset",
        &[
            ("aa11bb22.par2", par2_a_idx.as_slice(), 16 * 1024),
            ("cc33dd44.par2", par2_a_rec.as_slice(), 16 * 1024),
            ("ee55ff66.par2", par2_b_idx.as_slice(), 16 * 1024),
            ("1122aabb.par2", par2_b_rec.as_slice(), 16 * 1024),
            ("90ab12cd.part1.rar", vol_a1.as_slice(), 8192),
            ("90ab12cd.part2.rar", vol_a2.as_slice(), 8192),
            ("fe34dc56.part1.rar", vol_b1.as_slice(), 8192),
            ("fe34dc56.part2.rar", vol_b2.as_slice(), 8192),
        ],
    );
    // Drop segment 2 of set A's first archive volume.
    assert!(bodies.remove(&file_mids[4][1]).is_some());

    let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
    let engine = NzbEngine::new(make_obf_par2_test_config(
        &tmp.path().join("data"),
        port,
        false,
    ))
    .unwrap();

    let nzo_id = engine
        .add_nzb_bytes(
            "obf_multiset.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("MultiSetObfPar2Release".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    engine.run_until_idle().await.unwrap();

    let done = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        done.status,
        JobStatus::Completed,
        "multi-set obfuscated PAR2 release must repair and complete: fail_message={:?}, stage_log={:?}",
        done.fail_message,
        done.stage_log
    );
    assert!(done.fail_message.is_empty());
    assert!(done.published);
    let final_dir = done.final_dir.unwrap();
    assert_eq!(
        std::fs::read(final_dir.join("alpha.mkv")).unwrap(),
        payload_a
    );
    assert_eq!(
        std::fs::read(final_dir.join("beta.mkv")).unwrap(),
        payload_b
    );

    srv.abort();
}

#[tokio::test]
async fn test_non_obfuscated_index_only_par2_still_fails_fast_on_missing_article() {
    use nzbrush_core::archive::create_rar4_volumes_real;
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = test_deterministic_payload(0x0BF4_0004, 48 * 1024);
    let vol_names = vec!["movie.part1.rar".to_string(), "movie.part2.rar".to_string()];
    let vol_paths = create_rar4_volumes_real(
        &[("movie.mkv", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    // Index-only PAR2 set with ZERO recovery slices.
    let par2_paths = create_par2_set(&vol_paths, &src_dir, "set", 4096, &[]).unwrap();
    assert_eq!(par2_paths.len(), 1);

    let par2_idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let vol1_bytes = std::fs::read(&vol_paths[0]).unwrap();
    let vol2_bytes = std::fs::read(&vol_paths[1]).unwrap();

    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
        "ctrl_index_only",
        &[
            ("set.par2", par2_idx_bytes.as_slice(), 16 * 1024),
            ("movie.part1.rar", vol1_bytes.as_slice(), 8192),
            ("movie.part2.rar", vol2_bytes.as_slice(), 8192),
        ],
    );
    // Drop segment 2 of `movie.part1.rar`.
    assert!(bodies.remove(&file_mids[1][1]).is_some());

    let (port, requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
    // Serial mode ensures `set.par2` completes first (confirmed 0 recovery slices), then
    // `movie.part1.rar` fails fast before any segment of `movie.part2.rar` is ever requested.
    let engine = NzbEngine::new(make_obf_par2_test_config(
        &tmp.path().join("data"),
        port,
        true,
    ))
    .unwrap();

    let nzo_id = engine
        .add_nzb_bytes(
            "ctrl_index_only.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("IndexOnlyNoRecovery".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    engine.run_until_idle().await.unwrap();

    let failed = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(failed.status, JobStatus::Failed);
    assert_eq!(
        failed.fail_message,
        "Download failed - Not on your server(s)"
    );
    let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(hist.status, "Failed");
    assert_eq!(hist.fail_message, "Download failed - Not on your server(s)");

    let reqs = requested.lock().clone();
    for mid in &file_mids[2] {
        assert!(
            !reqs.contains(mid),
            "control job with index-only PAR2 must fail fast before fetching movie.part2.rar ({mid})"
        );
    }

    srv.abort();
}

#[tokio::test]
async fn test_rar5_embedded_rr_repairs_missing_article_without_par2() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::rar_recovery::append_rar5_recovery_record;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = test_deterministic_payload(0x5252_0005, 64 * 1024);

    // Subcase A (always-on, no external CLI): RAR5 archive with embedded RR and ZERO PAR2 files,
    // missing segment 0 (wiping the RAR5 signature). Must NOT fail fast in download phase; PostProc
    // repairs the archive via embedded RR and extracts the exact payload.
    let vol_names = vec!["release.rar".to_string()];
    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    append_rar5_recovery_record(&vols[0], 6).unwrap();
    let rar_bytes = std::fs::read(&vols[0]).unwrap();

    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
        "rr5_no_par2",
        &[("release.rar", rar_bytes.as_slice(), 4096)],
    );
    assert!(file_mids[0].len() >= 10);
    // Drop segment 0 (bytes 0..4096, destroying the RAR5 signature & HEAD_MAIN).
    assert!(bodies.remove(&file_mids[0][0]).is_some());

    let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
    let engine = NzbEngine::new(make_obf_par2_test_config(
        &tmp.path().join("data_a"),
        port,
        true,
    ))
    .unwrap();
    let nzo_id = engine
        .add_nzb_bytes(
            "rr5_no_par2.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("Rar5EmbeddedRrNoPar2".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    engine.run_until_idle().await.unwrap();
    let done = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        done.status,
        JobStatus::Completed,
        "RAR5 with embedded RR must repair and complete without PAR2: fail={}",
        done.fail_message
    );
    let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
    let out_a = PathBuf::from(&hist.storage);
    let file_a = if out_a.is_file() {
        out_a
    } else {
        out_a.join("payload.bin")
    };
    assert_eq!(std::fs::read(&file_a).unwrap(), payload);
    srv.abort();

    // Subcase B (when official `rar` CLI is installed): real `rar -ma5 -m3 -rr15%` `{RB}` archive
    // with ZERO PAR2 files and missing segment 0 (wiping RAR5 signature).
    let rar_bin = ["/opt/homebrew/bin/rar", "/usr/local/bin/rar", "rar"]
        .into_iter()
        .find(|cand| {
            std::process::Command::new(cand)
                .arg("-?")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok()
        });
    if let Some(rar_bin) = rar_bin {
        let src_file = src_dir.join("real_payload.bin");
        let real_arc = src_dir.join("real_rb.rar");
        std::fs::write(&src_file, &payload).unwrap();
        let st = std::process::Command::new(rar_bin)
            .args(["a", "-ma5", "-m3", "-rr15%", "-ep"])
            .arg(&real_arc)
            .arg(&src_file)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(st.success(), "rar CLI failed to create real {{RB}} fixture");
        let real_bytes = std::fs::read(&real_arc).unwrap();

        let (nzb_xml_b, mut bodies_b, mids_b) = build_multi_seg_nzb_fixture(
            "real_rb_no_par2",
            &[("real_rb.rar", real_bytes.as_slice(), 2048)],
        );
        assert!(mids_b[0].len() >= 10);
        // Drop segment 0 (bytes 0..2048, wiping RAR5 signature & headers).
        assert!(bodies_b.remove(&mids_b[0][0]).is_some());

        let (port_b, _reqs_b, srv_b) = spawn_obf_par2_mock_nntp(bodies_b).await;
        let engine_b = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data_b"),
            port_b,
            true,
        ))
        .unwrap();
        let nzo_b = engine_b
            .add_nzb_bytes(
                "real_rb_no_par2.nzb",
                nzb_xml_b.as_bytes(),
                AddJobOptions {
                    name: Some("RealRar5RbNoPar2".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();
        engine_b.run_until_idle().await.unwrap();
        let done_b = engine_b.get_job(&nzo_b).unwrap().unwrap();
        assert_eq!(
            done_b.status,
            JobStatus::Completed,
            "Real RAR5 {{RB}} archive must repair missing segment 0 without PAR2: fail={}",
            done_b.fail_message
        );
        let hist_b = engine_b.store.get_history_item(&nzo_b).unwrap().unwrap();
        let out_b = PathBuf::from(&hist_b.storage);
        let file_b = if out_b.is_file() {
            out_b
        } else {
            out_b.join("real_payload.bin")
        };
        assert_eq!(std::fs::read(&file_b).unwrap(), payload);
        srv_b.abort();
    }
}

#[tokio::test]
async fn test_extensionless_par2_missing_seg0_with_intact_data_completes() {
    use nzbrush_core::archive::create_rar4_volumes_real;
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = test_deterministic_payload(0x0BF6_0001, 48 * 1024);
    let vol_names = vec![
        "release.part1.rar".to_string(),
        "release.part2.rar".to_string(),
    ];
    let vol_paths = create_rar4_volumes_real(
        &[("movie.mkv", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let par2_paths = create_par2_set(&vol_paths, &src_dir, "release", 4096, &[(0, 8)]).unwrap();
    assert_eq!(par2_paths.len(), 2);

    let par2_idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let par2_rec_bytes = std::fs::read(&par2_paths[1]).unwrap();
    let vol1_bytes = std::fs::read(&vol_paths[0]).unwrap();
    let vol2_bytes = std::fs::read(&vol_paths[1]).unwrap();

    // Variant A: extensionless PAR2 recovery volume missing segment 0 while data is 100% intact,
    // across serial/parallel and direct_write on/off modes.
    for (label, serial, direct_write) in [
        ("serial_dw_on", true, true),
        ("parallel_dw_on", false, true),
        ("serial_dw_off", true, false),
    ] {
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            &format!("extless_par2_seg0_intact_{label}"),
            &[
                ("a1b2c3d4", vol1_bytes.as_slice(), 8192),
                ("b2c3d4e5", vol2_bytes.as_slice(), 8192),
                ("e5f60718", par2_idx_bytes.as_slice(), 16 * 1024),
                ("m5n6b7v8", par2_rec_bytes.as_slice(), 8192),
            ],
        );
        assert!(
            file_mids[3].len() >= 3,
            "recovery volume must span multiple segments"
        );
        // Drop ONLY segment 0 of the extensionless PAR2 recovery volume (datadrop=0).
        assert!(bodies.remove(&file_mids[3][0]).is_some());

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg =
            make_obf_par2_test_config(&tmp.path().join(format!("data_{label}")), port, serial);
        cfg.direct_write = direct_write;
        let engine = NzbEngine::new(cfg).unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                &format!("intact_{label}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("ExtlessPar2Seg0Intact_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{label}: intact data + extensionless PAR2 missing seg 0 must complete: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);
        assert!(
            !final_dir.join("m5n6b7v8").exists(),
            "{label}: damaged extensionless PAR2 volume must be cleaned up under Delete PP"
        );
        srv.abort();
    }

    // Variant B: index-only extensionless PAR2 (ZERO recovery slices anywhere in the job!)
    // missing segment 0 while all data volumes are 100% intact must NOT falsely count as
    // `missing_data_segments` and fail the intact download.
    let mut doubled_idx = par2_idx_bytes.clone();
    doubled_idx.extend_from_slice(&par2_idx_bytes);
    let idx_seg_sz = par2_idx_bytes.len();
    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
        "extless_par2_idxonly_seg0_intact",
        &[
            ("a1b2c3d4", vol1_bytes.as_slice(), 8192),
            ("b2c3d4e5", vol2_bytes.as_slice(), 8192),
            ("m5n6b7v8", doubled_idx.as_slice(), idx_seg_sz),
        ],
    );
    assert_eq!(file_mids[2].len(), 2);
    // Drop segment 0 of the index-only extensionless PAR2 (segment 1 holds intact metadata packets
    // with 0 recovery slices).
    assert!(bodies.remove(&file_mids[2][0]).is_some());

    let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
    let engine = NzbEngine::new(make_obf_par2_test_config(
        &tmp.path().join("data_idxonly"),
        port,
        true,
    ))
    .unwrap();
    let nzo_id = engine
        .add_nzb_bytes(
            "idxonly_seg0_intact.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("ExtlessIndexOnlyPar2Seg0Intact".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    engine.run_until_idle().await.unwrap();

    let done = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        done.status,
        JobStatus::Completed,
        "index-only extensionless PAR2 missing seg 0 must not fail a 100% intact download: fail_message={:?}, stage_log={:?}",
        done.fail_message,
        done.stage_log
    );
    assert!(done.fail_message.is_empty());
    assert!(done.published);
    let final_dir = done.final_dir.unwrap();
    assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);
    srv.abort();
}

#[tokio::test]
async fn test_extensionless_par2_missing_seg0_repairs_damaged_data_all_orderings() {
    use nzbrush_core::archive::create_rar4_volumes_real;
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = test_deterministic_payload(0x0BF6_0002, 48 * 1024);
    let vol_names = vec![
        "release.part1.rar".to_string(),
        "release.part2.rar".to_string(),
    ];
    let vol_paths = create_rar4_volumes_real(
        &[("movie.mkv", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    // 8 recovery blocks at 4 KiB slice size -> ~34 KiB recovery volume; at 8 KiB segments,
    // dropping segment 0 wipes <= 2 blocks, leaving >= 5 intact recovery blocks to repair 2
    // damaged data slices from one missing 8 KiB data segment.
    let par2_paths = create_par2_set(&vol_paths, &src_dir, "release", 4096, &[(0, 8)]).unwrap();
    assert_eq!(par2_paths.len(), 2);

    let par2_idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let par2_rec_bytes = std::fs::read(&par2_paths[1]).unwrap();
    let vol1_bytes = std::fs::read(&vol_paths[0]).unwrap();
    let vol2_bytes = std::fs::read(&vol_paths[1]).unwrap();

    #[derive(Clone, Copy)]
    enum OrderingCase {
        RecBeforeExtlessIndex,
        ExtlessIndexBeforeRec,
        NamedIndexBeforeRec,
        NamedIndexBeforeRecDirectWriteOff,
    }

    let cases = [
        (
            "rec_first_serial",
            OrderingCase::RecBeforeExtlessIndex,
            true,
        ),
        (
            "rec_first_parallel",
            OrderingCase::RecBeforeExtlessIndex,
            false,
        ),
        ("rec_last_serial", OrderingCase::ExtlessIndexBeforeRec, true),
        (
            "rec_last_parallel",
            OrderingCase::ExtlessIndexBeforeRec,
            false,
        ),
        ("named_idx_serial", OrderingCase::NamedIndexBeforeRec, true),
        (
            "named_idx_parallel",
            OrderingCase::NamedIndexBeforeRec,
            false,
        ),
        (
            "named_idx_serial_dw_off",
            OrderingCase::NamedIndexBeforeRecDirectWriteOff,
            true,
        ),
    ];

    for (label, ordering, serial) in cases {
        let (files, data_idx, rec_idx) = match ordering {
            OrderingCase::RecBeforeExtlessIndex => (
                [
                    ("m5n6b7v8", par2_rec_bytes.as_slice(), 8192),
                    ("e5f60718", par2_idx_bytes.as_slice(), 16 * 1024),
                    ("a1b2c3d4", vol1_bytes.as_slice(), 8192),
                    ("b2c3d4e5", vol2_bytes.as_slice(), 8192),
                ],
                2,
                0,
            ),
            OrderingCase::ExtlessIndexBeforeRec => (
                [
                    ("a1b2c3d4", vol1_bytes.as_slice(), 8192),
                    ("b2c3d4e5", vol2_bytes.as_slice(), 8192),
                    ("e5f60718", par2_idx_bytes.as_slice(), 16 * 1024),
                    ("m5n6b7v8", par2_rec_bytes.as_slice(), 8192),
                ],
                0,
                3,
            ),
            OrderingCase::NamedIndexBeforeRec | OrderingCase::NamedIndexBeforeRecDirectWriteOff => {
                (
                    [
                        ("m5n6b7v8", par2_rec_bytes.as_slice(), 8192),
                        ("set.par2", par2_idx_bytes.as_slice(), 16 * 1024),
                        ("a1b2c3d4", vol1_bytes.as_slice(), 8192),
                        ("b2c3d4e5", vol2_bytes.as_slice(), 8192),
                    ],
                    2,
                    0,
                )
            }
        };

        let (nzb_xml, mut bodies, file_mids) =
            build_multi_seg_nzb_fixture(&format!("extless_par2_seg0_repair_{label}"), &files);
        assert!(file_mids[rec_idx].len() >= 3);
        assert!(file_mids[data_idx].len() >= 3);
        // Drop segment 0 of the extensionless PAR2 recovery volume AND segment 2 of vol1.
        assert!(bodies.remove(&file_mids[rec_idx][0]).is_some());
        assert!(bodies.remove(&file_mids[data_idx][1]).is_some());

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg =
            make_obf_par2_test_config(&tmp.path().join(format!("data_{label}")), port, serial);
        if matches!(ordering, OrderingCase::NamedIndexBeforeRecDirectWriteOff) {
            cfg.direct_write = false;
        }
        let engine = NzbEngine::new(cfg).unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                &format!("repair_{label}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("ExtlessPar2Seg0Repair_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{label}: extensionless PAR2 recovery volume missing seg 0 must still repair damaged data using remaining recovery blocks: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);
        assert!(
            !final_dir.join("m5n6b7v8").exists(),
            "{label}: damaged extensionless PAR2 volume must be cleaned up under Delete PP"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_extensionless_non_par2_missing_seg0_with_index_only_par2_still_fails() {
    use nzbrush_core::archive::create_rar4_volumes_real;
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = test_deterministic_payload(0x0BF6_0003, 48 * 1024);
    let vol_names = vec![
        "release.part1.rar".to_string(),
        "release.part2.rar".to_string(),
    ];
    let vol_paths = create_rar4_volumes_real(
        &[("movie.mkv", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    // Index-only PAR2 set with ZERO recovery blocks.
    let par2_paths = create_par2_set(&vol_paths, &src_dir, "release", 4096, &[]).unwrap();
    assert_eq!(par2_paths.len(), 1);

    let par2_idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let vol1_bytes = std::fs::read(&vol_paths[0]).unwrap();
    let vol2_bytes = std::fs::read(&vol_paths[1]).unwrap();

    for (label, serial) in [("serial", true), ("parallel", false)] {
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            &format!("ctrl_extless_data_seg0_{label}"),
            &[
                ("set.par2", par2_idx_bytes.as_slice(), 16 * 1024),
                ("a1b2c3d4", vol1_bytes.as_slice(), 8192),
                ("b2c3d4e5", vol2_bytes.as_slice(), 8192),
            ],
        );
        // Drop segment 0 of the extensionless non-PAR2 data volume (leaving zeros at offset 0).
        assert!(bodies.remove(&file_mids[1][0]).is_some());

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join(format!("data_{label}")),
            port,
            serial,
        ))
        .unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                &format!("ctrl_extless_seg0_{label}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("CtrlExtlessNonPar2Seg0_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let failed = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            failed.status,
            JobStatus::Failed,
            "{label}: extensionless non-PAR2 data file missing seg 0 with 0 recovery blocks must fail"
        );
        assert_eq!(
            failed.fail_message,
            "Download failed - Not on your server(s)"
        );
        let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
        assert_eq!(hist.status, "Failed");
        assert_eq!(hist.fail_message, "Download failed - Not on your server(s)");
        srv.abort();
    }
}

#[tokio::test]
async fn test_extensionless_par2_missing_seg0_and_last_completes_and_repairs() {
    use nzbrush_core::archive::create_rar4_volumes_real;
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = test_deterministic_payload(0x0BF7_0001, 48 * 1024);
    let vol_names = vec![
        "release.part1.rar".to_string(),
        "release.part2.rar".to_string(),
    ];
    let vol_paths = create_rar4_volumes_real(
        &[("movie.mkv", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    // 12 recovery blocks at 4 KiB slice size -> ~50 KiB recovery volume (>= 6 segments of 8 KiB),
    // so dropping BOTH segment 0 AND segment last leaves >= 6 intact recovery blocks.
    let par2_paths = create_par2_set(&vol_paths, &src_dir, "release", 4096, &[(0, 12)]).unwrap();
    assert_eq!(par2_paths.len(), 2);

    let par2_idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let par2_rec_bytes = std::fs::read(&par2_paths[1]).unwrap();
    let vol1_bytes = std::fs::read(&vol_paths[0]).unwrap();
    let vol2_bytes = std::fs::read(&vol_paths[1]).unwrap();

    // Part 1: Direct runs across intact data (`datadrop=0`) and damaged data (`datadrop=1`),
    // serial & parallel, and `direct_write` on/off.
    for (label, datadrop, serial, direct_write) in [
        ("du0_dd0_serial_dw_on", false, true, true),
        ("du0_dd0_parallel_dw_on", false, false, true),
        ("du0_dd0_serial_dw_off", false, true, false),
        ("du0_dd1_serial_dw_on", true, true, true),
        ("du0_dd1_parallel_dw_on", true, false, true),
    ] {
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            &format!("extless_par2_s0last_{label}"),
            &[
                ("m5n6b7v8", par2_rec_bytes.as_slice(), 8192),
                ("e5f60718", par2_idx_bytes.as_slice(), 16 * 1024),
                ("a1b2c3d4", vol1_bytes.as_slice(), 8192),
                ("b2c3d4e5", vol2_bytes.as_slice(), 8192),
            ],
        );
        assert!(file_mids[0].len() >= 5);
        assert!(file_mids[2].len() >= 3);
        // Drop BOTH segment 0 AND the final segment of the extensionless PAR2 recovery volume.
        assert!(bodies.remove(&file_mids[0][0]).is_some());
        assert!(bodies.remove(file_mids[0].last().unwrap()).is_some());
        if datadrop {
            assert!(bodies.remove(&file_mids[2][1]).is_some());
        }

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg =
            make_obf_par2_test_config(&tmp.path().join(format!("data_{label}")), port, serial);
        cfg.direct_write = direct_write;
        cfg.direct_unpack = false;
        let engine = NzbEngine::new(cfg).unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                &format!("s0last_{label}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("ExtlessPar2S0Last_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{label}: extensionless PAR2 missing seg 0 + last must complete: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);
        assert!(
            !final_dir.join("m5n6b7v8").exists(),
            "{label}: damaged extensionless PAR2 volume must be cleaned up under Delete PP"
        );
        srv.abort();
    }

    // Part 2: Pause/Resume AND Pause/Restart with `direct_unpack = false` (`du=0`), both when
    // gating mid-download of the seg0+last-damaged extensionless PAR2 (truncated on disk) AND when
    // gating after that PAR2 volume has already been finalized on disk.
    for (label, restart_engine, datadrop, gate_after_par2) in [
        ("pause_resume_dd0", false, false, false),
        ("pause_restart_dd0", true, false, false),
        ("pause_restart_dd1", true, true, false),
        ("pause_restart_after_par2_dd0", true, false, true),
    ] {
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            &format!("extless_par2_s0last_{label}"),
            &[
                ("m5n6b7v8", par2_rec_bytes.as_slice(), 8192),
                ("e5f60718", par2_idx_bytes.as_slice(), 16 * 1024),
                ("a1b2c3d4", vol1_bytes.as_slice(), 8192),
                ("b2c3d4e5", vol2_bytes.as_slice(), 8192),
            ],
        );
        assert!(file_mids[0].len() >= 5);
        // Drop seg 0 AND seg last of extensionless PAR2 recovery volume.
        assert!(bodies.remove(&file_mids[0][0]).is_some());
        assert!(bodies.remove(file_mids[0].last().unwrap()).is_some());
        if datadrop {
            assert!(bodies.remove(&file_mids[2][1]).is_some());
        }
        // Either gate on segment 3 (index 2) of `m5n6b7v8` (leaving it zero-prefixed & truncated
        // mid-packet on disk at pause), or gate on `b2c3d4e5` seg 2 after `m5n6b7v8` is finalized.
        let gate_mid = if gate_after_par2 {
            file_mids[3][1].clone()
        } else {
            file_mids[0][2].clone()
        };
        let gate_hit = Arc::new(AtomicBool::new(false));
        let gate_open = Arc::new(AtomicBool::new(false));

        let (port, srv) = spawn_gated_obf_par2_mock_nntp(
            bodies,
            gate_mid,
            Arc::clone(&gate_hit),
            Arc::clone(&gate_open),
        )
        .await;

        let data_dir = tmp.path().join(format!("data_{label}"));
        let make_cfg = || {
            let mut cfg = make_obf_par2_test_config(&data_dir, port, true);
            cfg.direct_unpack = false;
            cfg.direct_write = true;
            cfg
        };
        let eng = NzbEngine::new(make_cfg()).unwrap();
        let nzo_id = eng
            .add_nzb_bytes(
                &format!("{label}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("ExtlessPar2S0Last_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        let loops = eng.spawn_background_loops();

        let wait_gate = Instant::now() + Duration::from_secs(10);
        while Instant::now() < wait_gate && !gate_hit.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            gate_hit.load(Ordering::Acquire),
            "{label}: download must reach gated segment"
        );

        assert!(eng.pause_job(&nzo_id).unwrap());
        gate_open.store(true, Ordering::Release);

        let wait_pause = Instant::now() + Duration::from_secs(10);
        while Instant::now() < wait_pause {
            if let Ok(Some(j)) = eng.store.get_job(&nzo_id) {
                if j.status == JobStatus::Paused
                    && !eng.active_download_ids.lock().contains(&nzo_id)
                {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let paused_job = eng.store.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            paused_job.status,
            JobStatus::Paused,
            "{label}: job must settle into Paused"
        );

        let done = if restart_engine {
            eng.request_shutdown();
            eng.wait_for_active_flush(Duration::from_secs(5)).await;
            loops.abort_all();
            drop(eng);

            let eng2 = NzbEngine::new(make_cfg()).unwrap();
            assert!(eng2.resume_job(&nzo_id).unwrap());
            eng2.run_until_idle().await.unwrap();
            eng2.get_job(&nzo_id).unwrap().unwrap()
        } else {
            assert!(eng.resume_job(&nzo_id).unwrap());
            let wait_done = Instant::now() + Duration::from_secs(15);
            while Instant::now() < wait_done {
                if let Ok(Some(j)) = eng.get_job(&nzo_id) {
                    if matches!(j.status, JobStatus::Completed | JobStatus::Failed) {
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            let j = eng.get_job(&nzo_id).unwrap().unwrap();
            eng.request_shutdown();
            eng.wait_for_active_flush(Duration::from_secs(5)).await;
            loops.abort_all();
            j
        };

        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{label}: resumed/restarted job with seg0+last-damaged extensionless PAR2 must complete: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);
        assert!(
            !final_dir.join("m5n6b7v8").exists(),
            "{label}: damaged extensionless PAR2 volume must be cleaned up under Delete PP"
        );
        srv.abort();
    }
}
