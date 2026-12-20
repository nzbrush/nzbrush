use super::*;
use crate::engine::tests::BuiltNzbFixture;
use nzbrush_core::archive::{create_rar4_volumes_real, create_rar5_volumes};
use nzbrush_core::par2::create_par2_set;
use nzbrush_core::rar_recovery::append_rar5_recovery_record;

struct Rar4MoviePar2Fixture {
    payload: Vec<u8>,
    vol1: Vec<u8>,
    vol2: Vec<u8>,
    par2_idx: Vec<u8>,
    par2_rec: Option<Vec<u8>>,
}

fn build_rar4_movie_par2_fixture(
    seed: u64,
    stem: &str,
    vol_prefix: &str,
    entry_name: &str,
    recovery_blocks: u32,
) -> Rar4MoviePar2Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = deterministic_payload(seed, 48 * 1024);
    let vol_names = vec![
        format!("{vol_prefix}.part1.rar"),
        format!("{vol_prefix}.part2.rar"),
    ];
    let vol_paths = create_rar4_volumes_real(
        &[(entry_name, payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let single_spec = [(0, recovery_blocks)];
    let specs: &[(u32, u32)] = if recovery_blocks == 0 {
        &[]
    } else {
        &single_spec
    };
    let par2_paths = create_par2_set(&vol_paths, &src_dir, stem, 4096, specs).unwrap();
    assert_eq!(par2_paths.len(), if recovery_blocks == 0 { 1 } else { 2 });

    Rar4MoviePar2Fixture {
        payload,
        vol1: std::fs::read(&vol_paths[0]).unwrap(),
        vol2: std::fs::read(&vol_paths[1]).unwrap(),
        par2_idx: std::fs::read(&par2_paths[0]).unwrap(),
        par2_rec: par2_paths.get(1).map(|p| std::fs::read(p).unwrap()),
    }
}

fn make_par2_engine_with(
    srv: &MockNntpTestServer,
    serial: bool,
    configure: impl FnOnce(&mut Config),
) -> TestEngine {
    let builder = TestEngine::builder().default_pp(PostProcessLevel::Delete);
    let builder = if serial {
        builder.serial_server(srv)
    } else {
        builder.server(srv, 2)
    };
    builder.configure(configure).build()
}

async fn run_par2_delete_fixture(
    nzb_name: &str,
    job_name: &str,
    serial: bool,
    configure: impl FnOnce(&mut Config),
    fixture: BuiltNzbFixture,
) -> (TestEngine, MockNntpTestServer, String, Vec<Vec<String>>) {
    let (nzb_xml, bodies, file_mids) = fixture.into_parts();
    let srv = MockNntpTestServer::spawn(bodies).await;
    let engine = make_par2_engine_with(&srv, serial, configure);
    let nzo_id = engine
        .add_simple_and_run_idle(nzb_name, &nzb_xml, job_name, PostProcessLevel::Delete)
        .await;
    (engine, srv, nzo_id, file_mids)
}

fn assert_not_on_servers_failure(engine: &TestEngine, nzo_id: &str) {
    let failed = engine.assert_failed(nzo_id);
    assert_eq!(
        failed.fail_message,
        "Download failed - Not on your server(s)"
    );
    let hist = engine.assert_history_failed(nzo_id);
    assert_eq!(hist.fail_message, "Download failed - Not on your server(s)");
}

fn assert_movie_published_and_clean(
    engine: &TestEngine,
    nzo_id: &str,
    expected_payload: &[u8],
    absent_files: &[&str],
) {
    let (_done, final_dir) = engine.assert_published(nzo_id);
    assert_eq!(
        std::fs::read(final_dir.join("movie.mkv")).unwrap(),
        expected_payload
    );
    for &absent in absent_files {
        assert!(
            !final_dir.join(absent).exists(),
            "unexpected leftover file {absent} in {}",
            final_dir.display()
        );
    }
}

async fn assert_rar5_rr_repairs_missing_seg0_without_par2(
    tag: &str,
    arc_name: &str,
    arc_bytes: &[u8],
    seg_size: usize,
    job_name: &str,
    expected_entry_name: &str,
    expected_payload: &[u8],
) {
    assert!(arc_bytes.chunks(seg_size).len() >= 10);
    let (engine, _srv, nzo_id, _) = run_par2_delete_fixture(
        &format!("{tag}.nzb"),
        job_name,
        true,
        |_| {},
        NzbFixtureBuilder::new(tag)
            .add_file(NzbFileSpec::new(arc_name, arc_bytes, seg_size).drop_articles(&[0]))
            .build(),
    )
    .await;
    engine.assert_completed(&nzo_id);
    let hist = engine.assert_history_completed(&nzo_id);
    let out_path = PathBuf::from(&hist.storage);
    let file_path = if out_path.is_file() {
        out_path
    } else {
        out_path.join(expected_entry_name)
    };
    assert_eq!(std::fs::read(&file_path).unwrap(), expected_payload);
}

#[test]
fn test_obfuscated_recovery_candidate_and_slice_detection_helpers() {
    use super::checkpoint::{file_has_par2_recovery_slices, may_hide_obfuscated_recovery};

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

    for (candidate, is_par2, is_rec) in [
        ("set.vol00+04.par2", true, true),
        ("d4f82b19.par2", true, false),
        ("release.rev", false, false),
        ("9a8b7c6d", false, false),
        ("deadbeef.001", false, false),
        ("obf.customext", false, false),
        ("payload.bin", false, false),
        ("companion.dat", false, false),
    ] {
        assert!(
            may_hide_obfuscated_recovery(&make_rec(candidate, is_par2, is_rec, false)),
            "{candidate} must be classified as an obfuscated recovery candidate"
        );
    }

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

    let tmp = tempfile::tempdir().unwrap();
    let data_path = tmp.path().join("sample.bin");
    std::fs::write(&data_path, deterministic_payload(0x51C0_0001, 16 * 1024)).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&data_path),
        tmp.path(),
        "sample",
        4096,
        &[(0, 2)],
    )
    .unwrap();
    assert_eq!(par2_paths.len(), 2);

    let copies = [
        (&par2_paths[1], "d4f82b19.par2", true),
        (&par2_paths[1], "9a8b7c6d", true),
        (&par2_paths[0], "e5f60718", false),
        (&data_path, "a1b2c3d4", false),
    ];
    assert!(!file_has_par2_recovery_slices(&par2_paths[0]));
    assert!(file_has_par2_recovery_slices(&par2_paths[1]));
    assert!(!file_has_par2_recovery_slices(&data_path));
    for (src, name, expected) in copies {
        let dst = tmp.path().join(name);
        std::fs::copy(src, &dst).unwrap();
        assert_eq!(file_has_par2_recovery_slices(&dst), expected);
    }
}

#[tokio::test]
async fn test_obfuscated_par2_recovery_volume_name_repairs_missing_article() {
    let fx = build_rar4_movie_par2_fixture(0x0BF1_0001, "release", "release", "movie.mkv", 6);
    let (engine, _srv, nzo_id, _) = run_par2_delete_fixture(
        "obf_par2_ext.nzb",
        "ObfPar2ExtRelease",
        false,
        |_| {},
        NzbFixtureBuilder::new("obf_par2_ext")
            .file("a7c391e0.par2", &fx.par2_idx, 16 * 1024)
            .file("d4f82b19.par2", fx.par2_rec.as_ref().unwrap(), 16 * 1024)
            .add_file(NzbFileSpec::new("7b2e4a91.part1.rar", &fx.vol1, 8192).drop_articles(&[1]))
            .file("91c4e022.part2.rar", &fx.vol2, 8192)
            .build(),
    )
    .await;
    assert_movie_published_and_clean(&engine, &nzo_id, &fx.payload, &[]);
}

#[tokio::test]
async fn test_fully_obfuscated_extensionless_par2_repairs_missing_article() {
    let fx = build_rar4_movie_par2_fixture(0x0BF2_0002, "release", "release", "movie.mkv", 6);
    let (engine, _srv, nzo_id, _) = run_par2_delete_fixture(
        "obf_noext.nzb",
        "FullyObfExtensionlessRelease",
        true,
        |_| {},
        NzbFixtureBuilder::new("obf_noext")
            .add_file(NzbFileSpec::new("a1b2c3d4", &fx.vol1, 8192).drop_articles(&[1]))
            .file("b2c3d4e5", &fx.vol2, 8192)
            .file("e5f60718", &fx.par2_idx, 16 * 1024)
            .file("9a8b7c6d", fx.par2_rec.as_ref().unwrap(), 16 * 1024)
            .build(),
    )
    .await;
    assert_movie_published_and_clean(&engine, &nzo_id, &fx.payload, &[]);
}

#[tokio::test]
async fn test_multiset_obfuscated_par2_recovery_volumes_repair_missing_article() {
    let fx_a = build_rar4_movie_par2_fixture(0x0BF3_000A, "set_a", "set_a", "alpha.mkv", 6);
    let fx_b = build_rar4_movie_par2_fixture(0x0BF3_000B, "set_b", "set_b", "beta.mkv", 6);

    let (engine, _srv, nzo_id, _) = run_par2_delete_fixture(
        "obf_multiset.nzb",
        "MultiSetObfPar2Release",
        false,
        |_| {},
        NzbFixtureBuilder::new("obf_multiset")
            .file("aa11bb22.par2", &fx_a.par2_idx, 16 * 1024)
            .file("cc33dd44.par2", fx_a.par2_rec.as_ref().unwrap(), 16 * 1024)
            .file("ee55ff66.par2", &fx_b.par2_idx, 16 * 1024)
            .file("1122aabb.par2", fx_b.par2_rec.as_ref().unwrap(), 16 * 1024)
            .add_file(NzbFileSpec::new("90ab12cd.part1.rar", &fx_a.vol1, 8192).drop_articles(&[1]))
            .file("90ab12cd.part2.rar", &fx_a.vol2, 8192)
            .file("fe34dc56.part1.rar", &fx_b.vol1, 8192)
            .file("fe34dc56.part2.rar", &fx_b.vol2, 8192)
            .build(),
    )
    .await;

    let (_done, final_dir) = engine.assert_published(&nzo_id);
    assert_eq!(
        std::fs::read(final_dir.join("alpha.mkv")).unwrap(),
        fx_a.payload
    );
    assert_eq!(
        std::fs::read(final_dir.join("beta.mkv")).unwrap(),
        fx_b.payload
    );
}

#[tokio::test]
async fn missing_articles_release_a_ranked_alternative_before_health_pause() {
    let (broken, mut bodies) = NzbFixtureBuilder::new("broken")
        .add_file(NzbFileSpec::new("broken.mkv", &[1u8; 65536], 8192).drop_articles(&[2]))
        .build()
        .into_xml_and_bodies();
    let (good, second) = NzbFixtureBuilder::new("good")
        .file("good.mkv", &[2u8; 65536], 8192)
        .build()
        .into_xml_and_bodies();
    bodies.extend(second);
    let srv = MockNntpTestServer::spawn(bodies).await;
    let engine = make_par2_engine_with(&srv, true, |cfg| cfg.pause_on_missing_data = true);
    let mut ids = Vec::new();
    for (name, xml, score) in [("broken.nzb", broken, 30), ("good.nzb", good, 20)] {
        let opts = crate::engine::AddJobOptions {
            dupe_key: Some("ep".into()),
            dupe_score: score,
            ..Default::default()
        };
        let out = engine
            .add_nzb_bytes(name, xml.as_bytes(), opts)
            .await
            .unwrap();
        ids.push(out.nzo_ids[0].clone());
    }
    engine.run_until_idle().await.unwrap();
    engine.assert_failed(&ids[0]);
    engine.assert_published(&ids[1]);
}

#[tokio::test]
async fn pause_instead_of_failing_missing_articles_allows_retry() {
    let (xml, mut bodies, mids) = NzbFixtureBuilder::new("health_pause")
        .file("movie.mkv", &[7u8; 65536], 8192)
        .build()
        .into_parts();
    let mid = mids[0][2].clone();
    let missing = bodies.remove(&mid).unwrap();
    let srv = MockNntpTestServer::spawn(bodies).await;
    let engine = make_par2_engine_with(&srv, true, |cfg| cfg.pause_on_missing_data = true);
    let id = engine
        .add_simple_and_run_idle(
            "health_pause.nzb",
            &xml,
            "HealthPause",
            PostProcessLevel::Delete,
        )
        .await;
    let paused = engine.job(&id);
    assert_eq!(paused.status, JobStatus::Paused);
    assert!(paused.fail_message.contains("missing articles"));
    assert!(engine.download_health(&id).is_none());
    assert!(engine.resume_job(&id).unwrap());
    assert_eq!(engine.job(&id).status, JobStatus::Queued);
    let backup = MockNntpTestServer::spawn([(mid, missing)].into()).await;
    engine.upsert_server_live(backup.sim_server("backup", 1, 1));
    engine.run_until_idle().await.unwrap();
    let (_, dir) = engine.assert_published(&id);
    let files = std::fs::read_dir(dir)
        .unwrap()
        .map(|f| f.unwrap().path())
        .collect::<Vec<_>>();
    assert_eq!(files.len(), 1, "{files:?}");
    assert_eq!(std::fs::read(&files[0]).unwrap(), vec![7u8; 65536]);
}

#[tokio::test]
async fn test_non_obfuscated_index_only_par2_still_fails_fast_on_missing_article() {
    let fx = build_rar4_movie_par2_fixture(0x0BF4_0004, "set", "movie", "movie.mkv", 0);
    let (engine, srv, nzo_id, file_mids) = run_par2_delete_fixture(
        "ctrl_index_only.nzb",
        "IndexOnlyNoRecovery",
        true,
        |_| {},
        NzbFixtureBuilder::new("ctrl_index_only")
            .file("set.par2", &fx.par2_idx, 16 * 1024)
            .add_file(NzbFileSpec::new("movie.part1.rar", &fx.vol1, 8192).drop_articles(&[1]))
            .file("movie.part2.rar", &fx.vol2, 8192)
            .build(),
    )
    .await;
    assert_not_on_servers_failure(&engine, &nzo_id);

    let reqs = srv.requested_mids();
    for mid in &file_mids[2] {
        assert!(
            !reqs.contains(mid),
            "control job with index-only PAR2 must fail fast before fetching movie.part2.rar ({mid})"
        );
    }
}

#[tokio::test]
async fn test_rar5_embedded_rr_repairs_missing_article_without_par2() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let payload = deterministic_payload(0x5252_0005, 64 * 1024);

    // Subcase A (always-on, no external CLI): RAR5 archive with embedded RR and ZERO PAR2 files.
    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        &src_dir,
        &["release.rar".to_string()],
        false,
        None,
    )
    .unwrap();
    append_rar5_recovery_record(&vols[0], 6).unwrap();
    let rar_bytes = std::fs::read(&vols[0]).unwrap();

    assert_rar5_rr_repairs_missing_seg0_without_par2(
        "rr5_no_par2",
        "release.rar",
        &rar_bytes,
        4096,
        "Rar5EmbeddedRrNoPar2",
        "payload.bin",
        &payload,
    )
    .await;

    // Subcase B (when official `rar` CLI is installed): real `rar -ma5 -m3 -rr15%` `{RB}` archive.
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

        assert_rar5_rr_repairs_missing_seg0_without_par2(
            "real_rb_no_par2",
            "real_rb.rar",
            &real_bytes,
            2048,
            "RealRar5RbNoPar2",
            "real_payload.bin",
            &payload,
        )
        .await;
    }
}

#[tokio::test]
async fn test_extensionless_par2_missing_seg0_with_intact_data_completes() {
    let fx = build_rar4_movie_par2_fixture(0x0BF6_0001, "release", "release", "movie.mkv", 8);
    let par2_rec = fx.par2_rec.as_ref().unwrap();
    assert!(par2_rec.chunks(8192).len() >= 3);

    // Variant A: extensionless PAR2 recovery volume missing segment 0 while data is 100% intact.
    for (label, serial, direct_write) in [
        ("serial_dw_on", true, true),
        ("parallel_dw_on", false, true),
        ("serial_dw_off", true, false),
    ] {
        let (engine, _srv, nzo_id, _) = run_par2_delete_fixture(
            &format!("intact_{label}.nzb"),
            &format!("ExtlessPar2Seg0Intact_{label}"),
            serial,
            |cfg| cfg.direct_write = direct_write,
            NzbFixtureBuilder::new(&format!("extless_par2_seg0_intact_{label}"))
                .file("a1b2c3d4", &fx.vol1, 8192)
                .file("b2c3d4e5", &fx.vol2, 8192)
                .file("e5f60718", &fx.par2_idx, 16 * 1024)
                .add_file(NzbFileSpec::new("m5n6b7v8", par2_rec, 8192).drop_articles(&[0]))
                .build(),
        )
        .await;
        assert_movie_published_and_clean(&engine, &nzo_id, &fx.payload, &["m5n6b7v8"]);
    }

    // Variant B: index-only extensionless PAR2 missing segment 0 while data volumes are intact.
    let mut doubled_idx = fx.par2_idx.clone();
    doubled_idx.extend_from_slice(&fx.par2_idx);
    let idx_seg_sz = fx.par2_idx.len();
    let (engine, _srv, nzo_id, file_mids) = run_par2_delete_fixture(
        "idxonly_seg0_intact.nzb",
        "ExtlessIndexOnlyPar2Seg0Intact",
        true,
        |_| {},
        NzbFixtureBuilder::new("extless_par2_idxonly_seg0_intact")
            .file("a1b2c3d4", &fx.vol1, 8192)
            .file("b2c3d4e5", &fx.vol2, 8192)
            .add_file(NzbFileSpec::new("m5n6b7v8", &doubled_idx, idx_seg_sz).drop_articles(&[0]))
            .build(),
    )
    .await;
    assert_eq!(file_mids[2].len(), 2);
    assert_movie_published_and_clean(&engine, &nzo_id, &fx.payload, &[]);
}

#[tokio::test]
async fn test_extensionless_par2_missing_seg0_repairs_damaged_data_all_orderings() {
    let fx = build_rar4_movie_par2_fixture(0x0BF6_0002, "release", "release", "movie.mkv", 8);
    let par2_rec = fx.par2_rec.as_ref().unwrap();

    #[derive(Clone, Copy)]
    enum OrderingCase {
        RecBeforeExtlessIndex,
        ExtlessIndexBeforeRec,
        NamedIndexBeforeRec,
        NamedIndexBeforeRecDirectWriteOff,
    }

    for (label, ordering, serial) in [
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
    ] {
        let (files, data_idx, rec_idx) = match ordering {
            OrderingCase::RecBeforeExtlessIndex => (
                [
                    ("m5n6b7v8", par2_rec.as_slice(), 8192),
                    ("e5f60718", fx.par2_idx.as_slice(), 16 * 1024),
                    ("a1b2c3d4", fx.vol1.as_slice(), 8192),
                    ("b2c3d4e5", fx.vol2.as_slice(), 8192),
                ],
                2,
                0,
            ),
            OrderingCase::ExtlessIndexBeforeRec => (
                [
                    ("a1b2c3d4", fx.vol1.as_slice(), 8192),
                    ("b2c3d4e5", fx.vol2.as_slice(), 8192),
                    ("e5f60718", fx.par2_idx.as_slice(), 16 * 1024),
                    ("m5n6b7v8", par2_rec.as_slice(), 8192),
                ],
                0,
                3,
            ),
            OrderingCase::NamedIndexBeforeRec | OrderingCase::NamedIndexBeforeRecDirectWriteOff => {
                (
                    [
                        ("m5n6b7v8", par2_rec.as_slice(), 8192),
                        ("set.par2", fx.par2_idx.as_slice(), 16 * 1024),
                        ("a1b2c3d4", fx.vol1.as_slice(), 8192),
                        ("b2c3d4e5", fx.vol2.as_slice(), 8192),
                    ],
                    2,
                    0,
                )
            }
        };

        let (nzb_xml, mut bodies, file_mids) =
            build_yenc_nzb(&format!("extless_par2_seg0_repair_{label}"), &files);
        assert!(file_mids[rec_idx].len() >= 3);
        assert!(file_mids[data_idx].len() >= 3);
        assert!(bodies.remove(&file_mids[rec_idx][0]).is_some());
        assert!(bodies.remove(&file_mids[data_idx][1]).is_some());

        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = make_par2_engine_with(&srv, serial, |cfg| {
            if matches!(ordering, OrderingCase::NamedIndexBeforeRecDirectWriteOff) {
                cfg.direct_write = false;
            }
        });
        let nzo_id = engine
            .add_simple_and_run_idle(
                &format!("repair_{label}.nzb"),
                &nzb_xml,
                &format!("ExtlessPar2Seg0Repair_{label}"),
                PostProcessLevel::Delete,
            )
            .await;
        assert_movie_published_and_clean(&engine, &nzo_id, &fx.payload, &["m5n6b7v8"]);
    }
}

#[tokio::test]
async fn test_extensionless_non_par2_missing_seg0_with_index_only_par2_still_fails() {
    let fx = build_rar4_movie_par2_fixture(0x0BF6_0003, "release", "release", "movie.mkv", 0);

    for (label, serial) in [("serial", true), ("parallel", false)] {
        let (engine, _srv, nzo_id, _) = run_par2_delete_fixture(
            &format!("ctrl_extless_seg0_{label}.nzb"),
            &format!("CtrlExtlessNonPar2Seg0_{label}"),
            serial,
            |_| {},
            NzbFixtureBuilder::new(&format!("ctrl_extless_data_seg0_{label}"))
                .file("set.par2", &fx.par2_idx, 16 * 1024)
                .add_file(NzbFileSpec::new("a1b2c3d4", &fx.vol1, 8192).drop_articles(&[0]))
                .file("b2c3d4e5", &fx.vol2, 8192)
                .build(),
        )
        .await;
        assert_not_on_servers_failure(&engine, &nzo_id);
    }
}

#[tokio::test]
async fn test_extensionless_par2_missing_seg0_and_last_completes_and_repairs() {
    let tmp = tempfile::tempdir().unwrap();
    let fx = build_rar4_movie_par2_fixture(0x0BF7_0001, "release", "release", "movie.mkv", 12);
    let par2_rec = fx.par2_rec.as_ref().unwrap();
    let rec_segs = par2_rec.chunks(8192).len();
    assert!(rec_segs >= 5);
    assert!(fx.vol1.chunks(8192).len() >= 3);
    let rec_last_seg = rec_segs - 1;

    let build_s0last_fixture = |label: &str, datadrop: bool| {
        let data_drops: &[usize] = if datadrop { &[1] } else { &[] };
        NzbFixtureBuilder::new(&format!("extless_par2_s0last_{label}"))
            .add_file(
                NzbFileSpec::new("m5n6b7v8", par2_rec, 8192).drop_articles(&[0, rec_last_seg]),
            )
            .file("e5f60718", &fx.par2_idx, 16 * 1024)
            .add_file(NzbFileSpec::new("a1b2c3d4", &fx.vol1, 8192).drop_articles(data_drops))
            .file("b2c3d4e5", &fx.vol2, 8192)
            .build()
    };

    // Part 1: Direct runs across intact & damaged data, serial & parallel, `direct_write` on/off.
    for (label, datadrop, serial, direct_write) in [
        ("du0_dd0_serial_dw_on", false, true, true),
        ("du0_dd0_parallel_dw_on", false, false, true),
        ("du0_dd0_serial_dw_off", false, true, false),
        ("du0_dd1_serial_dw_on", true, true, true),
        ("du0_dd1_parallel_dw_on", true, false, true),
    ] {
        let (engine, _srv, nzo_id, _) = run_par2_delete_fixture(
            &format!("s0last_{label}.nzb"),
            &format!("ExtlessPar2S0Last_{label}"),
            serial,
            |cfg| {
                cfg.direct_write = direct_write;
                cfg.direct_unpack = false;
            },
            build_s0last_fixture(label, datadrop),
        )
        .await;
        assert_movie_published_and_clean(&engine, &nzo_id, &fx.payload, &["m5n6b7v8"]);
    }

    // Part 2: Pause/Resume AND Pause/Restart with `direct_unpack = false`.
    for (label, restart_engine, datadrop, gate_after_par2) in [
        ("pause_resume_dd0", false, false, false),
        ("pause_restart_dd0", true, false, false),
        ("pause_restart_dd1", true, true, false),
        ("pause_restart_after_par2_dd0", true, false, true),
    ] {
        let (nzb_xml, bodies, file_mids) = build_s0last_fixture(label, datadrop).into_parts();
        let gate_mid = if gate_after_par2 {
            file_mids[3][1].clone()
        } else {
            file_mids[0][2].clone()
        };

        let srv = MockNntpTestServer::builder(bodies)
            .gate_mid(gate_mid.clone())
            .spawn()
            .await;

        let data_dir = tmp.path().join(format!("data_{label}"));
        let make_eng = || {
            TestEngine::at(&data_dir)
                .default_pp(PostProcessLevel::Delete)
                .serial_server(&srv)
                .direct_unpack(false)
                .direct_write(true)
                .build()
        };
        let eng = make_eng();
        let nzo_id = eng
            .add_nzb_simple(
                &format!("{label}.nzb"),
                &nzb_xml,
                &format!("ExtlessPar2S0Last_{label}"),
                PostProcessLevel::Delete,
            )
            .await;

        let loops = eng.spawn_background_loops();
        tokio::time::timeout(Duration::from_secs(10), srv.wait_for_hit(&gate_mid))
            .await
            .unwrap_or_else(|_| panic!("{label}: download must reach gated segment"));

        assert!(eng.pause_job(&nzo_id).unwrap());
        srv.release_all();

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
        assert_eq!(
            eng.store.get_job(&nzo_id).unwrap().unwrap().status,
            JobStatus::Paused,
            "{label}: job must settle into Paused"
        );

        if restart_engine {
            eng.request_shutdown();
            eng.wait_for_active_flush(Duration::from_secs(5)).await;
            loops.abort_all();
            drop(eng);

            let eng2 = make_eng();
            assert!(eng2.resume_job(&nzo_id).unwrap());
            eng2.run_until_idle().await.unwrap();
            assert_movie_published_and_clean(&eng2, &nzo_id, &fx.payload, &["m5n6b7v8"]);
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
            assert_movie_published_and_clean(&eng, &nzo_id, &fx.payload, &["m5n6b7v8"]);
            eng.request_shutdown();
            eng.wait_for_active_flush(Duration::from_secs(5)).await;
            loops.abort_all();
        }
    }
}
