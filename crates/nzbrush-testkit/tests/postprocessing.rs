use nzbrush_core::archive::create_rar4_volumes;
use nzbrush_core::category::{resolve_category, CategoryInputs};
use nzbrush_core::config::{
    CategoryConfig, Config, EncryptedArchivePolicy, PostProcessLevel, Priority, ServerConfig,
    SortType, SortingRule, UnwantedExtAction,
};
use nzbrush_core::nzb::NzbMeta;
use nzbrush_core::par2::create_par2_set;
use nzbrush_core::state::JobStatus;
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use nzbrush_testkit::fixtures::{
    build_nzb_for_files, sevenz_from_dir, sha256_hex, tar_entries, zip_entries,
};
#[cfg(unix)]
use nzbrush_testkit::mock_http::{MockHttpReply, MockHttpServer, MockHttpState};
use nzbrush_testkit::mock_nntp::{MockNntpServer, MockNntpState, ScriptedResponse};
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::Notify;

fn srv_cfg(addr: std::net::SocketAddr) -> ServerConfig {
    ServerConfig {
        name: "local".into(),
        display_name: "Local".into(),
        host: addr.ip().to_string(),
        port: addr.port(),
        connections: 2,
        priority: 0,
        timeout_secs: 5,
        ..ServerConfig::default()
    }
}

#[tokio::test]
async fn streaming_par2_verify_on_demand_fetch_inplace_repair_multiset_and_unicode() {
    let dir = tempdir().unwrap();
    let src_dir = tempdir().unwrap();

    // Two independent PAR2 sets, including a Unicode filename
    let data_a: Vec<u8> = (0..3072).map(|i| ((i * 13 + 7) % 256) as u8).collect();
    let data_b: Vec<u8> = (0..2048).map(|i| ((i * 29 + 3) % 256) as u8).collect();
    let data_c: Vec<u8> = (0..1536).map(|i| ((i * 41 + 11) % 256) as u8).collect();

    let fa = src_dir.path().join("set1_alpha.bin");
    let fb = src_dir.path().join("set1_中文文件.bin");
    let fc = src_dir.path().join("set2_gamma.bin");
    std::fs::write(&fa, &data_a).unwrap();
    std::fs::write(&fb, &data_b).unwrap();
    std::fs::write(&fc, &data_c).unwrap();

    let par2_set1 = create_par2_set(
        &[fa.clone(), fb.clone()],
        src_dir.path(),
        "set1",
        512,
        &[(0, 2), (2, 2)],
    )
    .unwrap();
    let par2_set2 = create_par2_set(
        std::slice::from_ref(&fc),
        src_dir.path(),
        "set2",
        512,
        &[(0, 2)],
    )
    .unwrap();

    // 1. Clean run: recovery volumes MUST NOT be requested over NNTP!
    let mut file_entries: Vec<(String, Vec<u8>)> = vec![
        ("set1_alpha.bin".into(), data_a.clone()),
        ("set1_中文文件.bin".into(), data_b.clone()),
        ("set2_gamma.bin".into(), data_c.clone()),
    ];
    for p in par2_set1.iter().chain(par2_set2.iter()) {
        file_entries.push((
            p.file_name().unwrap().to_string_lossy().into_owned(),
            std::fs::read(p).unwrap(),
        ));
    }
    let refs: Vec<(&str, &[u8])> = file_entries
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let (nzb_xml, articles) = build_nzb_for_files(
        "par2-clean",
        &refs,
        512,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );

    let st = Arc::new(MockNntpState::default());
    st.insert_articles(articles.clone());
    let srv = MockNntpServer::start_plain(st.clone()).await;

    let mut cfg = Config::with_base_dir(dir.path().join("clean"));
    cfg.default_pp = PostProcessLevel::Repair;
    cfg.servers.push(srv_cfg(srv.addr));
    let engine = NzbEngine::new(cfg).unwrap();

    let add = engine
        .add_nzb_bytes("clean.nzb", nzb_xml.as_bytes(), AddJobOptions::default())
        .await
        .unwrap();
    engine.run_until_idle().await.unwrap();

    let hist = engine.get_history_item(&add.nzo_ids[0]).unwrap().unwrap();
    assert_eq!(hist.status, "Completed");
    // Verify streaming verification reported reread=0B in stage log!
    let stage_text = serde_json::to_string(&hist.stage_log).unwrap();
    assert!(
        stage_text.contains("reread=0B"),
        "Expected 0B disk reread with streaming PAR2 verify: {stage_text}"
    );
    assert_eq!(
        sha256_hex(
            &std::fs::read(
                dir.path()
                    .join("clean/complete/par2-clean/set1_中文文件.bin")
            )
            .unwrap()
        ),
        sha256_hex(&data_b)
    );

    // 2. Damaged slice run: drop 1 segment of set1_alpha.bin -> on-demand fetches vol00+02.par2 and repairs in-place!
    let parsed_doc = nzbrush_core::nzb::parse_nzb(nzb_xml.as_bytes(), false)
        .unwrap()
        .document;
    let alpha_file = parsed_doc
        .files
        .iter()
        .find(|f| f.filename == "set1_alpha.bin")
        .unwrap();
    let missing_seg_id = alpha_file.segments[1].message_id.clone();

    let st_dmg = Arc::new(MockNntpState::default());
    st_dmg.insert_articles(articles.clone());
    st_dmg.articles.lock().remove(&missing_seg_id);
    let srv_dmg = MockNntpServer::start_plain(st_dmg.clone()).await;

    let mut cfg2 = Config::with_base_dir(dir.path().join("repair"));
    cfg2.default_pp = PostProcessLevel::Repair;
    cfg2.servers.push(srv_cfg(srv_dmg.addr));
    let engine2 = NzbEngine::new(cfg2).unwrap();

    let add2 = engine2
        .add_nzb_bytes(
            "repair.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("par2-repaired".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    engine2.run_until_idle().await.unwrap();

    let hist2 = engine2.get_history_item(&add2.nzo_ids[0]).unwrap().unwrap();
    assert_eq!(
        hist2.status, "Completed",
        "PAR2 repair should succeed: {:?}",
        hist2.fail_message
    );
    assert_eq!(
        sha256_hex(
            &std::fs::read(
                dir.path()
                    .join("repair/complete/par2-repaired/set1_alpha.bin")
            )
            .unwrap()
        ),
        sha256_hex(&data_a)
    );
    assert_eq!(
        sha256_hex(
            &std::fs::read(
                dir.path()
                    .join("repair/complete/par2-repaired/set2_gamma.bin")
            )
            .unwrap()
        ),
        sha256_hex(&data_c)
    );

    // 3. Unrepairable damage (remove all 6 segments of set1_alpha.bin > 4 recovery slices available) -> Failed with clear reason
    let st_unrep = Arc::new(MockNntpState::default());
    st_unrep.insert_articles(articles);
    for seg in &alpha_file.segments {
        st_unrep.articles.lock().remove(&seg.message_id);
    }
    let srv_unrep = MockNntpServer::start_plain(st_unrep).await;

    let mut cfg3 = Config::with_base_dir(dir.path().join("unrep"));
    cfg3.default_pp = PostProcessLevel::Repair;
    cfg3.servers.push(srv_cfg(srv_unrep.addr));
    let engine3 = NzbEngine::new(cfg3).unwrap();

    let add3 = engine3
        .add_nzb_bytes("unrep.nzb", nzb_xml.as_bytes(), AddJobOptions::default())
        .await
        .unwrap();
    engine3.run_until_idle().await.unwrap();
    let hist3 = engine3.get_history_item(&add3.nzo_ids[0]).unwrap().unwrap();
    assert_eq!(hist3.status, "Failed");
    assert!(hist3.fail_message.contains("PAR2 repair failed"));

    srv.shutdown();
    srv_dmg.shutdown();
    srv_unrep.shutdown();
}

#[tokio::test]
async fn direct_unpack_fallback_passwords_formats_levels_and_cleanup() {
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = b"DirectUnpack-MultiVolume-Payload-Data-0123456789!".repeat(80);
    let control_txt = b"keep this control file";
    let junk_nfo = b"delete this junk nfo";

    // 1. Multi-volume RAR4 with Direct Unpack: block volume 3, observe `_UNPACK_` file written early, then release!
    {
        let work_tmp = tempdir().unwrap();
        let vols = create_rar4_volumes(
            &[("video.mkv", &payload)],
            work_tmp.path(),
            &[
                "rel.part1.rar".into(),
                "rel.part2.rar".into(),
                "rel.part3.rar".into(),
            ],
            None,
        )
        .unwrap();
        let v1 = std::fs::read(&vols[0]).unwrap();
        let v2 = std::fs::read(&vols[1]).unwrap();
        let v3 = std::fs::read(&vols[2]).unwrap();

        let (nzb_xml, articles) = build_nzb_for_files(
            "du-release",
            &[
                ("rel.part1.rar", &v1),
                ("rel.part2.rar", &v2),
                ("rel.part3.rar", &v3),
                ("keep.txt", control_txt),
                ("trash.nfo", junk_nfo),
            ],
            4096,
            NzbMeta::default(),
            "alt.binaries.test",
            1_700_000_000,
        );

        // Find msg_id for rel.part3.rar and gate it behind a barrier
        let parsed = nzbrush_core::nzb::parse_nzb(nzb_xml.as_bytes(), false)
            .unwrap()
            .document;
        let part3_mid = parsed
            .files
            .iter()
            .find(|f| f.filename == "rel.part3.rar")
            .unwrap()
            .segments[0]
            .message_id
            .clone();

        let barrier = Arc::new(Notify::new());
        let st = Arc::new(MockNntpState::default());
        st.insert_articles(articles.clone());
        st.push_script(
            &part3_mid,
            ScriptedResponse::BarrierThen {
                barrier: barrier.clone(),
                inner: Box::new(ScriptedResponse::Body(articles[&part3_mid].clone())),
            },
        );
        let srv = MockNntpServer::start_plain(st).await;

        let mut cfg = Config::with_base_dir(dir.path().join("du_ok"));
        cfg.direct_unpack = true;
        cfg.default_pp = PostProcessLevel::Delete;
        cfg.cleanup_list = vec![".nfo".into()];
        cfg.servers.push(srv_cfg(srv.addr));

        let engine = NzbEngine::new(cfg.clone()).unwrap();
        let add = engine
            .add_nzb_bytes("du.nzb", nzb_xml.as_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();

        // Spawn observer watching for `_UNPACK_<nzo_id>/video.mkv` to appear BEFORE part3 is released!
        let unpack_probe = cfg
            .download_dir
            .join(&nzo_id)
            .join(format!("_UNPACK_{nzo_id}"))
            .join("video.mkv");
        let b_rel = barrier.clone();
        let observed_early = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let obs_clone = observed_early.clone();
        tokio::spawn(async move {
            for _ in 0..200 {
                if unpack_probe.exists() {
                    obs_clone.store(true, std::sync::atomic::Ordering::SeqCst);
                    b_rel.notify_one();
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            b_rel.notify_one();
        });

        engine.run_until_idle().await.unwrap();
        assert!(
            observed_early.load(std::sync::atomic::Ordering::SeqCst),
            "Direct Unpack MUST begin writing _UNPACK_ temp output as soon as volume 1 arrives"
        );

        let out_dir = dir.path().join("du_ok/complete/du-release");
        assert_eq!(std::fs::read(out_dir.join("video.mkv")).unwrap(), payload);
        assert!(out_dir.join("keep.txt").exists(), "Control file retained");
        assert!(
            !out_dir.join("trash.nfo").exists(),
            "Cleanup pattern removed .nfo"
        );
        assert!(
            !out_dir.join("rel.part1.rar").exists(),
            "Level 3 deleted source RARs"
        );

        let hist = engine.get_history_item(&nzo_id).unwrap().unwrap();
        let slog = serde_json::to_string(&hist.stage_log).unwrap();
        assert!(
            slog.contains("Direct Unpack completed"),
            "Stage log: {slog}"
        );
        srv.shutdown();
    }

    // 2. Encrypted RAR: wrong password pauses job (pause_on_pwrar=Pause) -> manual retry with good password succeeds!
    {
        let work_tmp = tempdir().unwrap();
        let vols = create_rar4_volumes(
            &[("secret.bin", &payload)],
            work_tmp.path(),
            &["enc.part1.rar".into(), "enc.part2.rar".into()],
            Some("correct-horse"),
        )
        .unwrap();
        let v1 = std::fs::read(&vols[0]).unwrap();
        let v2 = std::fs::read(&vols[1]).unwrap();
        let (nzb_xml, articles) = build_nzb_for_files(
            "enc-release",
            &[("enc.part1.rar", &v1), ("enc.part2.rar", &v2)],
            4096,
            NzbMeta {
                password: Some("wrong-pw".into()),
                ..Default::default()
            },
            "alt.binaries.test",
            1_700_000_000,
        );
        let st = Arc::new(MockNntpState::default());
        st.insert_articles(articles);
        let srv = MockNntpServer::start_plain(st).await;

        let mut cfg = Config::with_base_dir(dir.path().join("enc_pw"));
        cfg.pause_on_pwrar = EncryptedArchivePolicy::Pause;
        cfg.default_pp = PostProcessLevel::Unpack; // Level 2 keeps archives!
        cfg.servers.push(srv_cfg(srv.addr));

        let engine = NzbEngine::new(cfg).unwrap();
        let add = engine
            .add_nzb_bytes("enc.nzb", nzb_xml.as_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();
        engine.run_until_idle().await.unwrap();

        let paused = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(paused.status, JobStatus::Paused);

        // Supply correct password via retry and complete; a queued job keeps its ID.
        let resumed = engine
            .retry_job(&nzo_id, None, Some("correct-horse".into()))
            .unwrap();
        assert_eq!(resumed.started(), Some(nzo_id.as_str()));
        engine.run_until_idle().await.unwrap();

        let out_dir = dir.path().join("enc_pw/complete/enc-release");
        assert_eq!(std::fs::read(out_dir.join("secret.bin")).unwrap(), payload);
        assert!(
            out_dir.join("enc.part1.rar").exists(),
            "Level 2 (Unpack) must preserve source archive files"
        );
        srv.shutdown();
    }

    // 3. ZIP, TAR, 7z, Recursive nested archive, and unwanted extension check on final file
    {
        let nested_tar = tar_entries(&[("inner.bin", &payload)]);
        let outer_zip = zip_entries(&[("nested.tar", &nested_tar)]);
        let sz_dir = tempdir().unwrap();
        std::fs::write(sz_dir.path().join("seven.bin"), &payload).unwrap();
        let sz_file = dir.path().join("sample.7z");
        sevenz_from_dir(sz_dir.path(), &sz_file);
        let sz_bytes = std::fs::read(&sz_file).unwrap();

        let (nzb_xml, articles) = build_nzb_for_files(
            "multi-format",
            &[("nested.zip", &outer_zip), ("seven.7z", &sz_bytes)],
            8192,
            NzbMeta::default(),
            "alt.binaries.test",
            1_700_000_000,
        );
        let st = Arc::new(MockNntpState::default());
        st.insert_articles(articles);
        let srv = MockNntpServer::start_plain(st).await;

        let mut cfg = Config::with_base_dir(dir.path().join("multi_fmt"));
        cfg.default_pp = PostProcessLevel::Delete;
        cfg.recursive_unpack = true;
        cfg.servers.push(srv_cfg(srv.addr));

        let engine = NzbEngine::new(cfg).unwrap();
        engine
            .add_nzb_bytes("mf.nzb", nzb_xml.as_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        engine.run_until_idle().await.unwrap();

        let out_dir = dir.path().join("multi_fmt/complete/multi-format");
        assert_eq!(std::fs::read(out_dir.join("inner.bin")).unwrap(), payload);
        assert_eq!(std::fs::read(out_dir.join("seven.bin")).unwrap(), payload);

        // unwanted extension detected in final file -> Fail
        let (bad_xml, bad_arts) = build_nzb_for_files(
            "bad-ext",
            &[("malware.exe", b"MZtest")],
            1024,
            NzbMeta::default(),
            "alt.binaries.test",
            1_700_000_000,
        );
        let st2 = Arc::new(MockNntpState::default());
        st2.insert_articles(bad_arts);
        let srv2 = MockNntpServer::start_plain(st2).await;
        let mut cfg2 = Config::with_base_dir(dir.path().join("unwanted"));
        cfg2.default_pp = PostProcessLevel::Delete;
        cfg2.unwanted_extensions = vec!["exe".into()];
        cfg2.unwanted_extensions_mode = UnwantedExtAction::Fail;
        cfg2.servers.push(srv_cfg(srv2.addr));
        let eng2 = NzbEngine::new(cfg2).unwrap();
        let add2 = eng2
            .add_nzb_bytes("bad.nzb", bad_xml.as_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        eng2.run_until_idle().await.unwrap();
        let h2 = eng2.get_history_item(&add2.nzo_ids[0]).unwrap().unwrap();
        assert_eq!(h2.status, "Failed");
        assert!(h2.fail_message.contains("Unwanted extension"));

        srv.shutdown();
        srv2.shutdown();
    }
}

#[tokio::test]
async fn category_conflict_matrix_queue_control_and_sorting() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::with_base_dir(dir.path());
    cfg.categories = vec![
        CategoryConfig::default(),
        CategoryConfig {
            name: "movies".into(),
            order: 1,
            pp: Some(PostProcessLevel::Delete),
            script: Some("movie.sh".into()),
            dir: "movies_out".into(),
            priority: Some(Priority::High),
            groups: vec!["alt.binaries.movies*".into()],
        },
        CategoryConfig {
            name: "tv".into(),
            order: 2,
            pp: Some(PostProcessLevel::Unpack),
            script: Some("tv.sh".into()),
            dir: "tv_out*".into(), // trailing * omits job subdir!
            priority: Some(Priority::Normal),
            groups: vec!["alt.binaries.tv*".into()],
        },
        CategoryConfig {
            name: "books".into(),
            order: 3,
            pp: Some(PostProcessLevel::Download),
            script: None,
            dir: "books_out".into(),
            priority: Some(Priority::Low),
            groups: vec!["alt.binaries.ebooks*".into()],
        },
    ];

    let (nzb_xml, _) = build_nzb_for_files(
        "Sample",
        &[("a.bin", b"data")],
        512,
        NzbMeta {
            category: Some("books".into()),
            ..Default::default()
        },
        "alt.binaries.tv.hd",
        1_700_000_000,
    );
    let nzb_doc = nzbrush_core::nzb::parse_nzb(nzb_xml.as_bytes(), false)
        .unwrap()
        .document;

    // API category ("movies") beats NZB category ("books")
    let c1 = resolve_category(
        &cfg,
        &CategoryInputs {
            explicit_api_cat: Some("movies"),
            nzb: Some(&nzb_doc),
            ..Default::default()
        },
        None,
        None,
        None,
    );
    assert_eq!(c1.category, "movies");
    assert_eq!(c1.pp_level, PostProcessLevel::Delete);
    assert_eq!(c1.priority, Priority::High);

    // RSS accept rule ("tv") beats RSS feed default ("movies") beats NZB ("books")
    let c2 = resolve_category(
        &cfg,
        &CategoryInputs {
            rss_rule_cat: Some("tv"),
            rss_feed_cat: Some("movies"),
            nzb: Some(&nzb_doc),
            ..Default::default()
        },
        None,
        None,
        None,
    );
    assert_eq!(c2.category, "tv");
    assert!(c2.omit_job_subdir, "Trailing `*` must omit job subdir");

    // Watch-dir subdir ("movies") beats `{{books}}` filename prefix beats NZB newsgroup ("tv")
    let c3 = resolve_category(
        &cfg,
        &CategoryInputs {
            watch_subdir_cat: Some("movies"),
            filename: Some("{{books}}item.nzb"),
            nzb: Some(&nzb_doc),
            ..Default::default()
        },
        None,
        None,
        None,
    );
    assert_eq!(c3.category, "movies");

    // Queue control + Force bypasses global pause + Sorting with deobfuscation & MKV magic bytes!
    let mkv_magic_payload = {
        let mut v = vec![0x1A, 0x45, 0xDF, 0xA3];
        v.extend_from_slice(&[0x42; 508]);
        v
    };
    let (sort_xml, sort_arts) = build_nzb_for_files(
        "My.Show.S02E05.Pilot",
        // Obfuscated hex filename with NO extension -> must deobfuscate + recover `.mkv` + apply TV sort rule!
        &[("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4", &mkv_magic_payload)],
        1024,
        NzbMeta::default(),
        "alt.binaries.tv",
        1_700_000_000,
    );

    let st = Arc::new(MockNntpState::default());
    st.insert_articles(sort_arts);
    let srv = MockNntpServer::start_plain(st).await;

    cfg.servers.push(srv_cfg(srv.addr));
    cfg.sorting.push(SortingRule {
        name: "TV".into(),
        enabled: true,
        sort_type: SortType::Tv,
        template: "%sn/Season %0s/%sn - S%0sE%0e%ext".into(),
        categories: vec!["tv".into()],
        min_size_bytes: 0,
        multipart_label: String::new(),
    });

    let engine = NzbEngine::new(cfg).unwrap();
    engine.pause_global(Some("Test pause".into())).await;

    let add_norm = engine
        .add_nzb_bytes(
            "norm.nzb",
            sort_xml.as_bytes(),
            AddJobOptions {
                name: Some("My.Show.S02E05.Pilot".into()),
                category: Some("tv".into()),
                priority: Some(Priority::Normal),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let add_force = engine
        .add_nzb_bytes(
            "force.nzb",
            sort_xml.as_bytes(),
            AddJobOptions {
                name: Some("My.Show.S02E05.Pilot".into()),
                category: Some("tv".into()),
                priority: Some(Priority::Force),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // Only Force job runs while globally paused!
    engine.run_until_idle().await.unwrap();
    assert_eq!(
        engine
            .get_history_item(&add_force.nzo_ids[0])
            .unwrap()
            .unwrap()
            .status,
        "Completed"
    );
    assert!(
        engine.get_job(&add_norm.nzo_ids[0]).unwrap().is_some(),
        "Normal job must remain queued while globally paused"
    );

    // Check TV sorted output directly under tv_out (because dir="tv_out*" omitted job subdir!)
    let sorted_path = dir
        .path()
        .join("complete/tv_out/My Show/Season 02/My Show - S02E05.mkv");
    assert!(
        sorted_path.exists(),
        "Expected deobfuscated + magic-recovered + TV-sorted file at {}",
        sorted_path.display()
    );
    assert_eq!(std::fs::read(&sorted_path).unwrap(), mkv_magic_payload);

    srv.shutdown();
}
/// Legacy RAR sets past `.r99` sort alphabetically as `.r00..r99, .rar, .s00`; posters and
/// indexers often emit NZBs in that order. Download must still feed Direct Unpack in volume
/// order (`.rar` first, `.s00` after `.r99`), otherwise it aborts and falls back.
#[tokio::test]
async fn direct_unpack_legacy_rollover_volumes_from_alphabetical_nzb() {
    const VOLUME_COUNT: usize = 103; // .rar, .r00..r99, .s00, .s01
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..VOLUME_COUNT * 16)
        .map(|i| ((i.wrapping_mul(131) + 17) ^ (i >> 5)) as u8)
        .collect();
    let mut names = vec!["rel.rar".to_string()];
    names.extend((0..100).map(|n| format!("rel.r{n:02}")));
    names.extend(["rel.s00".to_string(), "rel.s01".to_string()]);

    let work_tmp = tempdir().unwrap();
    let vols =
        create_rar4_volumes(&[("video.mkv", &payload)], work_tmp.path(), &names, None).unwrap();
    assert_eq!(vols.len(), VOLUME_COUNT);
    let mut files: Vec<(String, Vec<u8>)> = names
        .iter()
        .zip(&vols)
        .map(|(name, path)| (name.clone(), std::fs::read(path).unwrap()))
        .collect();
    files.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(files[99].0, "rel.r99");
    assert_eq!(files[100].0, "rel.rar");
    let file_refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice()))
        .collect();

    let (nzb_xml, articles) = build_nzb_for_files(
        "du-legacy-rollover",
        &file_refs,
        4096,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );
    let st = Arc::new(MockNntpState::default());
    st.insert_articles(articles);
    let srv = MockNntpServer::start_plain(st).await;

    let mut cfg = Config::with_base_dir(dir.path().join("du_legacy"));
    cfg.direct_unpack = true;
    cfg.default_pp = PostProcessLevel::Delete;
    cfg.servers.push(srv_cfg(srv.addr));

    let engine = NzbEngine::new(cfg).unwrap();
    let add = engine
        .add_nzb_bytes(
            "du-legacy.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();
    engine.run_until_idle().await.unwrap();

    let out_dir = dir.path().join("du_legacy/complete/du-legacy-rollover");
    assert_eq!(std::fs::read(out_dir.join("video.mkv")).unwrap(), payload);
    assert!(
        !out_dir.join("rel.rar").exists(),
        "Level 3 deleted source RARs"
    );
    assert!(
        !out_dir.join("rel.s01").exists(),
        "Level 3 deleted rolled-over RARs"
    );

    let hist = engine.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(hist.status, "Completed");
    let slog = serde_json::to_string(&hist.stage_log).unwrap();
    assert!(
        slog.contains("Direct Unpack completed"),
        "Stage log: {slog}"
    );
    srv.shutdown();
}

/// While a download is still transferring, the queue reports Direct Unpack progress as
/// `current/total` volumes of the job's RAR set; it returns to `null` when the download ends.
#[tokio::test]
async fn direct_unpack_progress_is_reported_while_downloading() {
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..4 * 4096usize)
        .map(|i| ((i.wrapping_mul(197) + 11) ^ (i >> 7)) as u8)
        .collect();
    let names: Vec<String> = (1..=4).map(|n| format!("rel.part{n}.rar")).collect();
    let work_tmp = tempdir().unwrap();
    let vols =
        create_rar4_volumes(&[("video.mkv", &payload)], work_tmp.path(), &names, None).unwrap();
    assert_eq!(vols.len(), 4);
    let files: Vec<(String, Vec<u8>)> = names
        .iter()
        .zip(&vols)
        .map(|(name, path)| (name.clone(), std::fs::read(path).unwrap()))
        .collect();
    let file_refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice()))
        .collect();
    let (nzb_xml, articles) = build_nzb_for_files(
        "du-progress",
        &file_refs,
        4096,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );

    // Hold every article of the last volume until progress has been observed.
    let doc = nzbrush_core::nzb::parse_nzb(nzb_xml.as_bytes(), false)
        .unwrap()
        .document;
    let last = doc
        .files
        .iter()
        .find(|f| f.filename == "rel.part4.rar")
        .expect("last volume in NZB");
    let st = Arc::new(MockNntpState::default());
    let mut gates = Vec::new();
    for seg in &last.segments {
        let gate = Arc::new(Notify::new());
        st.push_script(
            &seg.message_id,
            ScriptedResponse::BarrierThen {
                barrier: gate.clone(),
                inner: Box::new(ScriptedResponse::Body(articles[&seg.message_id].clone())),
            },
        );
        gates.push(gate);
    }
    st.insert_articles(articles);
    let srv = MockNntpServer::start_plain(st).await;

    let mut cfg = Config::with_base_dir(dir.path().join("du_progress"));
    cfg.direct_unpack = true;
    cfg.default_pp = PostProcessLevel::Delete;
    cfg.servers.push(srv_cfg(srv.addr));
    let engine = NzbEngine::new(cfg).unwrap();
    let nzo_id = engine
        .add_nzb_bytes(
            "du-progress.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    assert_eq!(engine.direct_unpack_progress(&nzo_id), None);

    let runner = {
        let engine = engine.clone();
        tokio::spawn(async move { engine.run_until_idle().await.unwrap() })
    };
    let mut seen = None;
    for _ in 0..400 {
        seen = engine.direct_unpack_progress(&nzo_id);
        if seen.as_deref() == Some("03/04") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        seen.as_deref(),
        Some("03/04"),
        "progress while part4 is held"
    );
    assert_eq!(
        engine.get_job(&nzo_id).unwrap().unwrap().status,
        JobStatus::Downloading
    );
    for gate in &gates {
        gate.notify_one();
    }
    runner.await.unwrap();

    assert_eq!(engine.direct_unpack_progress(&nzo_id), None);
    let out_dir = dir.path().join("du_progress/complete/du-progress");
    assert_eq!(std::fs::read(out_dir.join("video.mkv")).unwrap(), payload);
    let hist = engine.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(hist.status, "Completed");
    let slog = serde_json::to_string(&hist.stage_log).unwrap();
    assert!(
        slog.contains("Direct Unpack completed"),
        "Stage log: {slog}"
    );
    srv.shutdown();
}

#[cfg(unix)]
fn write_exec_script(dir: &std::path::Path, name: &str, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dir).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

async fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

/// `cancel_pp` on a running script kills it and ends the attempt as Failed with
/// "Post-processing was aborted"; the published output stays and the row cannot be
/// retried from the server (its working directory is gone).
#[cfg(unix)]
#[tokio::test]
async fn cancel_pp_kills_a_running_script_and_keeps_published_files() {
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..6000usize).map(|i| (i * 7 % 251) as u8).collect();
    let (nzb_xml, articles) = build_nzb_for_files(
        "cancel-script",
        &[("data.bin", payload.as_slice())],
        2048,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );
    let st = Arc::new(MockNntpState::default());
    st.insert_articles(articles);
    let srv = MockNntpServer::start_plain(st).await;

    // An aborted attempt did not fail on its own: its failure URL is never fetched.
    let http_state = Arc::new(MockHttpState::default());
    let http_srv = MockHttpServer::start(http_state.clone()).await;
    http_state.set_sticky(
        "/nzb/replacement",
        MockHttpReply::ok("application/x-nzb", nzb_xml.as_bytes().to_vec()),
    );

    let base = dir.path().join("cancel_script");
    let script_dir = base.join("scripts");
    let mark = dir.path().join("mark");
    write_exec_script(
        &script_dir,
        "slow.sh",
        &format!(
            "#!/bin/sh\ntouch \"{m}.start\"\nsleep 30\ntouch \"{m}.end\"\n",
            m = mark.display()
        ),
    );
    let mut cfg = Config::with_base_dir(&base);
    cfg.script_dir = Some(script_dir);
    cfg.default_pp = PostProcessLevel::Delete;
    cfg.new_nzb_on_failure = true;
    cfg.servers.push(srv_cfg(srv.addr));
    let engine = NzbEngine::new(cfg).unwrap();
    let nzo_id = engine
        .add_nzb_bytes(
            "cancel-script.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                script: Some("slow.sh".into()),
                failure_url: Some(http_srv.url("/nzb/replacement")),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    assert!(
        !engine.cancel_postproc(&nzo_id),
        "a queued download is not PP"
    );

    let runner = {
        let engine = engine.clone();
        tokio::spawn(async move { engine.run_until_idle().await.unwrap() })
    };
    let start = mark.with_extension("start");
    wait_for("script start", || start.exists()).await;
    assert_eq!(
        engine.get_job(&nzo_id).unwrap().unwrap().status,
        JobStatus::RunningScript
    );
    let active = engine.active_postproc_history().unwrap();
    let row = active.iter().find(|r| r.record.nzo_id == nzo_id).unwrap();
    assert!(row.running);
    assert_eq!(row.record.status, "Running");
    assert_eq!(row.action_line, "Running script: slow.sh");
    assert_eq!(row.record.completed, 0, "unfinished: no completion time");
    assert!(row.time_added > 0);
    // Nothing left to pause: the job is not flagged.
    assert!(!engine.pause_job(&nzo_id).unwrap());
    assert!(!engine.get_job(&nzo_id).unwrap().unwrap().paused);
    let t0 = std::time::Instant::now();
    assert!(engine.cancel_postproc(&nzo_id));
    tokio::time::timeout(Duration::from_secs(10), runner)
        .await
        .expect("PP worker stops promptly")
        .unwrap();
    assert!(t0.elapsed() < Duration::from_secs(10));

    let hist = engine.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(hist.status, "Failed");
    assert_eq!(hist.fail_message, "Post-processing was aborted");
    let out = base.join("complete/cancel-script/data.bin");
    assert_eq!(std::fs::read(&out).unwrap(), payload, "published file kept");
    let job = engine.get_job(&nzo_id).unwrap().unwrap();
    assert!(job.published);
    assert_eq!(job.status, JobStatus::Failed);
    assert!(!engine.history_retry_available(&nzo_id));
    let slog = serde_json::to_string(&hist.stage_log).unwrap();
    assert!(slog.contains("aborted by the user"), "Stage log: {slog}");
    assert!(!engine.cancel_postproc(&nzo_id), "a final job is not PP");
    assert!(!mark.with_extension("end").exists(), "script was killed");
    assert!(
        http_state.requests_log.lock().is_empty(),
        "failure URL not fetched after an abort"
    );
    assert_eq!(engine.list_active_jobs().unwrap().len(), 0);

    // A plain retry says why it is refused and changes nothing; a replacement NZB starts a
    // new attempt and takes the published failure's job row with it.
    use nzbrush_engine::engine::RetryOutcome;
    match engine.retry_job(&nzo_id, None, None).unwrap() {
        RetryOutcome::Refused(why) => assert!(why.contains("already published"), "{why}"),
        other => panic!("unexpected {other:?}"),
    }
    assert!(engine.get_job(&nzo_id).unwrap().is_some());
    let outcome = engine
        .retry_with_replacement_nzb(&nzo_id, "again.nzb", nzb_xml.as_bytes(), None)
        .await
        .unwrap();
    let RetryOutcome::Started(new_id) = outcome else {
        panic!("replacement refused: {outcome:?}");
    };
    assert_ne!(new_id, nzo_id);
    assert!(
        engine.get_job(&nzo_id).unwrap().is_none(),
        "old job row removed"
    );
    assert!(engine.get_history_item(&nzo_id).unwrap().is_none());
    let new_job = engine.get_job(&new_id).unwrap().unwrap();
    assert_eq!(new_job.script, "slow.sh");
    assert_eq!(new_job.pp_level, PostProcessLevel::Delete);
    srv.shutdown();
}

/// `cancel_pp` before publishing (here while a PAR2 volume is being fetched) leaves the
/// working directory in place, so the Failed row can still be retried.
#[tokio::test]
async fn cancel_pp_during_par2_fetch_fails_the_attempt_and_keeps_it_retryable() {
    let dir = tempdir().unwrap();
    let src_dir = tempdir().unwrap();
    let data: Vec<u8> = (0..3072).map(|i| ((i * 13 + 7) % 256) as u8).collect();
    let src = src_dir.path().join("alpha.bin");
    std::fs::write(&src, &data).unwrap();
    let par2 = create_par2_set(
        std::slice::from_ref(&src),
        src_dir.path(),
        "alpha",
        512,
        &[(0, 2), (2, 2)],
    )
    .unwrap();
    let mut entries: Vec<(String, Vec<u8>)> = vec![("alpha.bin".into(), data.clone())];
    for p in &par2 {
        entries.push((
            p.file_name().unwrap().to_string_lossy().into_owned(),
            std::fs::read(p).unwrap(),
        ));
    }
    let refs: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let (nzb_xml, articles) = build_nzb_for_files(
        "cancel-par2",
        &refs,
        512,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );
    let doc = nzbrush_core::nzb::parse_nzb(nzb_xml.as_bytes(), false)
        .unwrap()
        .document;
    let alpha = doc
        .files
        .iter()
        .find(|f| f.filename == "alpha.bin")
        .unwrap();
    let missing = alpha.segments[1].message_id.clone();
    let st = Arc::new(MockNntpState::default());
    st.insert_articles(articles.clone());
    st.articles.lock().remove(&missing);
    // Hold every recovery volume article.
    let gate = Arc::new(Notify::new());
    let mut vol_ids = Vec::new();
    for f in doc.files.iter().filter(|f| f.filename.contains(".vol")) {
        for seg in &f.segments {
            st.push_script(
                &seg.message_id,
                ScriptedResponse::BarrierThen {
                    barrier: gate.clone(),
                    inner: Box::new(ScriptedResponse::Body(articles[&seg.message_id].clone())),
                },
            );
            vol_ids.push(seg.message_id.clone());
        }
    }
    let srv = MockNntpServer::start_plain(st.clone()).await;

    let base = dir.path().join("cancel_par2");
    let mut cfg = Config::with_base_dir(&base);
    cfg.default_pp = PostProcessLevel::Repair;
    cfg.servers.push(srv_cfg(srv.addr));
    let engine = NzbEngine::new(cfg).unwrap();
    let nzo_id = engine
        .add_nzb_bytes(
            "cancel-par2.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let runner = {
        let engine = engine.clone();
        tokio::spawn(async move { engine.run_until_idle().await.unwrap() })
    };
    wait_for("a recovery volume request", || {
        vol_ids.iter().any(|id| st.requests_for(id) > 0)
    })
    .await;
    assert!(engine
        .get_job(&nzo_id)
        .unwrap()
        .unwrap()
        .status
        .is_postproc());
    assert!(engine.cancel_postproc(&nzo_id));
    for _ in 0..vol_ids.len() * 2 {
        gate.notify_one();
    }
    tokio::time::timeout(Duration::from_secs(20), runner)
        .await
        .expect("PP worker stops")
        .unwrap();

    let hist = engine.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(hist.status, "Failed");
    assert_eq!(hist.fail_message, "Post-processing was aborted");
    let job = engine.get_job(&nzo_id).unwrap().unwrap();
    assert!(!job.published);
    assert!(
        job.work_dir.exists(),
        "unpublished attempt keeps its working directory"
    );
    assert!(!base.join("complete/cancel-par2").exists());
    assert!(engine.history_retry_available(&nzo_id));
    srv.shutdown();
}

/// While post-processing fetches PAR2 recovery volumes the job is back in the Queue as
/// `Fetching` under the same ID: its remaining work is the selected volume only, the missing
/// data article shows in `mbmissing`, and History does not list the job twice. Both the
/// ordinary and the sabconnect++ endpoint behind a URL base agree.
#[tokio::test]
async fn par2_fetch_is_projected_into_the_queue_as_fetching() {
    let dir = tempdir().unwrap();
    let src_dir = tempdir().unwrap();
    let data: Vec<u8> = (0..3072).map(|i| ((i * 17 + 3) % 256) as u8).collect();
    let src = src_dir.path().join("beta.bin");
    std::fs::write(&src, &data).unwrap();
    let par2 = create_par2_set(
        std::slice::from_ref(&src),
        src_dir.path(),
        "beta",
        512,
        &[(0, 2), (2, 4)],
    )
    .unwrap();
    let mut entries: Vec<(String, Vec<u8>)> = vec![("beta.bin".into(), data.clone())];
    for p in &par2 {
        entries.push((
            p.file_name().unwrap().to_string_lossy().into_owned(),
            std::fs::read(p).unwrap(),
        ));
    }
    let refs: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let (nzb_xml, articles) = build_nzb_for_files(
        "fetch-proj",
        &refs,
        512,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );
    let doc = nzbrush_core::nzb::parse_nzb(nzb_xml.as_bytes(), false)
        .unwrap()
        .document;
    let beta = doc.files.iter().find(|f| f.filename == "beta.bin").unwrap();
    let missing = beta.segments[1].clone();
    let st = Arc::new(MockNntpState::default());
    st.insert_articles(articles.clone());
    st.articles.lock().remove(&missing.message_id);
    let gate = Arc::new(Notify::new());
    let mut vol_ids = Vec::new();
    let mut vol_sizes = Vec::new();
    for f in doc.files.iter().filter(|f| f.filename.contains(".vol")) {
        for seg in &f.segments {
            st.push_script(
                &seg.message_id,
                ScriptedResponse::BarrierThen {
                    barrier: gate.clone(),
                    inner: Box::new(ScriptedResponse::Body(articles[&seg.message_id].clone())),
                },
            );
            vol_ids.push(seg.message_id.clone());
        }
        vol_sizes.push(f.segments.iter().map(|s| s.bytes).sum::<u64>());
    }
    let srv = MockNntpServer::start_plain(st.clone()).await;

    let base = dir.path().join("fetch_proj");
    let mut cfg = Config::with_base_dir(&base);
    cfg.default_pp = PostProcessLevel::Repair;
    cfg.api_key = "fetch_key".into();
    cfg.url_base = "/nzb/".into();
    cfg.servers.push(srv_cfg(srv.addr));
    let engine = NzbEngine::new(cfg).unwrap();
    let (addr, http) = nzbrush_api::spawn_http_server(engine.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let api = format!("http://{addr}/nzb/api");
    let extension = format!("http://{addr}/nzb/sabconnect/api");
    let client = reqwest::Client::new();
    let get = |base: &str, mode: &'static str| {
        let client = client.clone();
        let url = format!("{base}?mode={mode}&output=json&apikey=fetch_key");
        async move {
            client
                .get(url)
                .send()
                .await
                .unwrap()
                .json::<serde_json::Value>()
                .await
                .unwrap()
        }
    };
    let nzo_id = engine
        .add_nzb_bytes(
            "fetch-proj.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let runner = {
        let engine = engine.clone();
        tokio::spawn(async move { engine.run_until_idle().await.unwrap() })
    };
    wait_for("a recovery volume request", || {
        vol_ids.iter().any(|id| st.requests_for(id) > 0)
    })
    .await;

    let manifest: u64 = doc
        .files
        .iter()
        .flat_map(|f| &f.segments)
        .map(|s| s.bytes)
        .sum();
    for base in [&api, &extension] {
        let q = get(base, "queue").await;
        let slots = q["queue"]["slots"].as_array().unwrap();
        assert_eq!(slots.len(), 1, "{q}");
        let slot = &slots[0];
        assert_eq!(slot["nzo_id"], nzo_id.as_str());
        assert_eq!(slot["status"], "Fetching");
        assert_eq!(q["queue"]["status"], "Downloading");
        let total = slot["bytes_total"].as_u64().unwrap();
        let left = slot["bytes_left"].as_u64().unwrap();
        assert!(
            vol_sizes.contains(&left),
            "remaining work is one selected volume: {left} of {vol_sizes:?}"
        );
        assert!(
            left < *vol_sizes.iter().max().unwrap(),
            "smallest volume first"
        );
        assert_eq!(total, manifest, "mb keeps the whole manifest");
        assert_eq!(
            slot["mbmissing"],
            format!("{:.2}", missing.bytes as f64 / 1_048_576.0)
        );
        let h = get(base, "history").await;
        assert!(
            h["history"]["slots"]
                .as_array()
                .unwrap()
                .iter()
                .all(|s| s["nzo_id"] != nzo_id.as_str()),
            "{h}"
        );
        assert_eq!(h["history"]["ppslots"], 0);
    }
    // The Fetching row belongs to the PP worker: a Queue delete is refused and keeps files.
    let work_dir = engine.get_job(&nzo_id).unwrap().unwrap().work_dir;
    let del: serde_json::Value = client
        .get(format!(
            "{api}?mode=queue&name=delete&value={nzo_id}&del_files=1&output=json&apikey=fetch_key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del["status"], false, "{del}");
    assert!(work_dir.exists(), "working directory kept");
    assert!(engine.get_job(&nzo_id).unwrap().is_some());

    for _ in 0..vol_ids.len() * 2 {
        gate.notify_one();
    }
    tokio::time::timeout(Duration::from_secs(20), runner)
        .await
        .expect("PP worker finishes")
        .unwrap();
    assert!(engine.par2_fetch_progress().is_empty());
    let hist = engine.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(hist.status, "Completed", "{}", hist.fail_message);
    let q = get(&api, "queue").await;
    assert_eq!(q["queue"]["noofslots"], 0, "{q}");
    http.abort();
    srv.shutdown();
}

/// With `script_can_fail` off a failing script does not decide the result: the job
/// completes and the script log keeps the exit code.
#[cfg(unix)]
#[tokio::test]
async fn failing_script_without_script_can_fail_completes_and_keeps_exit_code() {
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..3000usize).map(|i| (i * 11 % 241) as u8).collect();
    let (nzb_xml, articles) = build_nzb_for_files(
        "script-exit",
        &[("data.bin", payload.as_slice())],
        2048,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );
    let st = Arc::new(MockNntpState::default());
    st.insert_articles(articles);
    let srv = MockNntpServer::start_plain(st).await;
    let base = dir.path().join("script_exit");
    let script_dir = base.join("scripts");
    write_exec_script(&script_dir, "fail.sh", "#!/bin/sh\necho failing\nexit 3\n");
    let mut cfg = Config::with_base_dir(&base);
    cfg.script_dir = Some(script_dir);
    cfg.script_can_fail = false;
    cfg.default_pp = PostProcessLevel::Delete;
    cfg.servers.push(srv_cfg(srv.addr));
    let engine = NzbEngine::new(cfg).unwrap();
    let nzo_id = engine
        .add_nzb_bytes(
            "script-exit.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                script: Some("fail.sh".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    engine.run_until_idle().await.unwrap();

    let hist = engine.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(hist.status, "Completed");
    let logs = engine.get_script_logs(&nzo_id).unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].exit_code, 3);
    assert!(logs[0].output.contains("failing"));
    let slog = serde_json::to_string(&hist.stage_log).unwrap();
    assert!(slog.contains("exited with code 3"), "Stage log: {slog}");
    srv.shutdown();
}

/// End-to-end reproduction of missing `.nfo` omitted from NZB while protected by PAR2, AND
/// end-to-end reproduction of partial `.vol` recovery volumes (segment 1 present, remaining
/// segments 430) reporting partial volumes vs usable recovery blocks accurately.
#[tokio::test]
async fn par2_quick_check_ext_ignore_and_partial_recovery_volume_reporting_e2e() {
    let dir = tempdir().unwrap();

    // Case 1: Archive intact, 479-byte .nfo protected by PAR2 but omitted from NZB, and recovery
    // volume segments 2..N return 430. Default `quick_check_ext_ignore` skips the missing .nfo
    // with ZERO recovery volume fetches and extracts the archive cleanly.
    {
        let src_dir = dir.path().join("src_missing_nfo");
        std::fs::create_dir_all(&src_dir).unwrap();
        let video_bytes = b"synthetic-mp4-e2e-payload-content-9876543210";
        let zip_bytes = zip_entries(&[("movie.mp4", video_bytes)]);
        let zip_src = src_dir.join("release.zip");
        let nfo_src = src_dir.join("release.nfo");
        std::fs::write(&zip_src, &zip_bytes).unwrap();
        std::fs::write(&nfo_src, vec![b'I'; 479]).unwrap();

        let par2_paths =
            create_par2_set(&[zip_src, nfo_src], &src_dir, "release", 1024, &[(0, 1)]).unwrap();

        // Build NZB with release.zip + .par2 index + .vol00+01.par2 (NO release.nfo!).
        let mut entries: Vec<(String, Vec<u8>)> = vec![("release.zip".into(), zip_bytes)];
        for p in &par2_paths {
            entries.push((
                p.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read(p).unwrap(),
            ));
        }
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let (nzb_xml, articles) = build_nzb_for_files(
            "missing-nfo-e2e",
            &refs,
            512,
            NzbMeta::default(),
            "alt.binaries.test",
            1_700_000_000,
        );
        let doc = nzbrush_core::nzb::parse_nzb(nzb_xml.as_bytes(), false)
            .unwrap()
            .document;
        let st = Arc::new(MockNntpState::default());
        st.insert_articles(articles);
        let mut vol_seg_ids = Vec::new();
        for f in doc.files.iter().filter(|f| f.filename.contains(".vol")) {
            for (idx, seg) in f.segments.iter().enumerate() {
                vol_seg_ids.push(seg.message_id.clone());
                if idx > 0 {
                    st.articles.lock().remove(&seg.message_id);
                }
            }
        }
        let srv = MockNntpServer::start_plain(st.clone()).await;

        let mut cfg = Config::with_base_dir(dir.path().join("run_missing_nfo"));
        cfg.default_pp = PostProcessLevel::Delete;
        cfg.servers.push(srv_cfg(srv.addr));
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "missing-nfo-e2e.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();
        engine.run_until_idle().await.unwrap();

        let hist = engine.get_history_item(&nzo_id).unwrap().unwrap();
        assert_eq!(hist.status, "Completed", "history: {hist:?}");
        for mid in &vol_seg_ids {
            assert_eq!(
                st.requests_for(mid),
                0,
                "recovery segment {mid} must not be requested when only ignored .nfo is missing"
            );
        }
        let storage = std::path::PathBuf::from(&hist.storage);
        let published_video = if storage.is_file() {
            storage
        } else {
            storage.join("movie.mp4")
        };
        assert_eq!(std::fs::read(&published_video).unwrap(), video_bytes);
        let slog = serde_json::to_string(&hist.stage_log).unwrap();
        assert!(
            slog.contains("quick_check_ext_ignore") && slog.contains("release.nfo"),
            "stage log should record ignored .nfo: {slog}"
        );
        srv.shutdown();
    }

    // Case 2: Real data file is damaged, and 2 multi-segment `.vol` recovery volumes have only
    // segment 1 available while segments 2..N return 430. `EnginePar2Fetcher` must distinguish
    // partial volumes on disk from complete volumes and report 0 usable recovery blocks added.
    {
        let src_dir = dir.path().join("src_partial_vol");
        std::fs::create_dir_all(&src_dir).unwrap();
        let data: Vec<u8> = (0..6144).map(|i| ((i * 31 + 7) % 256) as u8).collect();
        let data_src = src_dir.join("archive.bin");
        std::fs::write(&data_src, &data).unwrap();

        // Slice size 2048 -> each recovery packet is >2048B, split across >=5 segments at 512B/seg.
        let par2_paths = create_par2_set(
            std::slice::from_ref(&data_src),
            &src_dir,
            "archive",
            2048,
            &[(0, 1), (1, 1)],
        )
        .unwrap();

        let mut entries: Vec<(String, Vec<u8>)> = vec![("archive.bin".into(), data)];
        for p in &par2_paths {
            entries.push((
                p.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read(p).unwrap(),
            ));
        }
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let (nzb_xml, articles) = build_nzb_for_files(
            "partial-vol-e2e",
            &refs,
            512,
            NzbMeta::default(),
            "alt.binaries.test",
            1_700_000_000,
        );
        let doc = nzbrush_core::nzb::parse_nzb(nzb_xml.as_bytes(), false)
            .unwrap()
            .document;
        let st = Arc::new(MockNntpState::default());
        st.insert_articles(articles);

        // Remove 1 segment from archive.bin (requires 1 PAR2 recovery block).
        let data_file = doc
            .files
            .iter()
            .find(|f| f.filename == "archive.bin")
            .unwrap();
        st.articles.lock().remove(&data_file.segments[2].message_id);

        // Keep ONLY segment 0 of each `.vol` recovery volume; remove segments 1..N (430).
        let mut vol_count = 0usize;
        for f in doc.files.iter().filter(|f| f.filename.contains(".vol")) {
            vol_count += 1;
            assert!(
                f.segments.len() >= 3,
                "expected multi-segment recovery volume, got {} segs",
                f.segments.len()
            );
            for seg in f.segments.iter().skip(1) {
                st.articles.lock().remove(&seg.message_id);
            }
        }
        assert_eq!(vol_count, 2);

        let srv = MockNntpServer::start_plain(st).await;
        let mut cfg = Config::with_base_dir(dir.path().join("run_partial_vol"));
        cfg.default_pp = PostProcessLevel::Repair;
        cfg.servers.push(srv_cfg(srv.addr));
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "partial-vol-e2e.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();
        engine.run_until_idle().await.unwrap();

        let hist = engine.get_history_item(&nzo_id).unwrap().unwrap();
        assert_eq!(hist.status, "Failed", "history: {hist:?}");
        assert!(
            hist.fail_message
                .contains("need 1 blocks, only 0 available"),
            "fail_message: {}",
            hist.fail_message
        );
        let slog = serde_json::to_string(&hist.stage_log).unwrap();
        assert!(
            slog.contains(
                "PAR2 recovery fetch: 0 complete volume(s), 2 partial volume(s) on disk (0 usable recovery block(s) added)"
            ),
            "stage log must report 0 complete / 2 partial / 0 usable blocks: {slog}"
        );
        srv.shutdown();
    }
}
