mod archive_payloads;
#[path = "../common/mod.rs"]
mod common;

use crate::common::{ApiTestServer, EngineTestHarness};
use nzbrush_core::archive::create_rar4_volumes;
use nzbrush_core::category::{resolve_category, CategoryInputs};
use nzbrush_core::config::{
    CategoryConfig, Config, EncryptedArchivePolicy, PostProcessLevel, Priority, SortType,
    SortingRule, UnwantedExtAction,
};
use nzbrush_core::nzb::{parse_nzb, NzbDocument, NzbMeta, NzbSegment};
use nzbrush_core::par2::create_par2_set;
use nzbrush_core::state::JobStatus;
use nzbrush_engine::engine::AddJobOptions;
#[cfg(unix)]
use nzbrush_testkit::fixtures::write_exec_script;
use nzbrush_testkit::fixtures::{
    build_nzb_for_files, build_nzb_from_paths, build_nzb_from_paths_with_meta, build_nzb_simple,
    file_segment_message_ids, published_file_path, sevenz_from_dir, sha256_hex, tar_entries,
    zip_entries,
};
#[cfg(unix)]
use nzbrush_testkit::mock_http::{MockHttpReply, MockHttpServer, MockHttpState};
use nzbrush_testkit::mock_nntp::{MockNntpState, ScriptedResponse};
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::Notify;

struct GatedPar2FetchFixture {
    nzb_xml: String,
    doc: NzbDocument,
    missing_seg: NzbSegment,
    state: Arc<MockNntpState>,
    gate: Arc<Notify>,
    vol_ids: Vec<String>,
    vol_sizes: Vec<u64>,
}

fn build_gated_par2_fetch_fixture(
    job_name: &str,
    data_filename: &str,
    par2_base: &str,
    mul: usize,
    add: usize,
    vol_specs: &[(u32, u32)],
) -> GatedPar2FetchFixture {
    let src_dir = tempdir().unwrap();
    let data: Vec<u8> = (0..3072).map(|i| ((i * mul + add) % 256) as u8).collect();
    let src = src_dir.path().join(data_filename);
    std::fs::write(&src, &data).unwrap();
    let par2 = create_par2_set(
        std::slice::from_ref(&src),
        src_dir.path(),
        par2_base,
        512,
        vol_specs,
    )
    .unwrap();
    let (nzb_xml, articles) =
        build_nzb_from_paths(job_name, std::iter::once(&src).chain(&par2), 512);
    let doc = parse_nzb(nzb_xml.as_bytes(), false).unwrap().document;
    let data_file = doc
        .files
        .iter()
        .find(|f| f.filename == data_filename)
        .unwrap();
    let missing_seg = data_file.segments[1].clone();

    let state = Arc::new(MockNntpState::default());
    state.insert_articles(articles.clone());
    state.articles.lock().remove(&missing_seg.message_id);

    let gate = Arc::new(Notify::new());
    let mut vol_ids = Vec::new();
    let mut vol_sizes = Vec::new();
    for f in doc.files.iter().filter(|f| f.filename.contains(".vol")) {
        for seg in &f.segments {
            state.push_script(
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

    GatedPar2FetchFixture {
        nzb_xml,
        doc,
        missing_seg,
        state,
        gate,
        vol_ids,
        vol_sizes,
    }
}

#[tokio::test]
async fn streaming_par2_verify_on_demand_fetch_inplace_repair_multiset_and_unicode() {
    let dir = tempdir().unwrap();
    let src_dir = tempdir().unwrap();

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
    let all_paths: Vec<_> = [fa, fb, fc]
        .into_iter()
        .chain(par2_set1)
        .chain(par2_set2)
        .collect();
    let (nzb_xml, articles) = build_nzb_from_paths("par2-clean", &all_paths, 512);

    let h1 = EngineTestHarness::builder()
        .base_dir(dir.path().join("clean"))
        .articles(articles.clone())
        .pp(PostProcessLevel::Repair)
        .build()
        .await;
    let (id1, _) = h1.run_nzb("clean.nzb", &nzb_xml).await;

    let hist = h1.history(&id1);
    assert_eq!(hist.status, "Completed");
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

    // 2. Damaged slice run: drop 1 segment of set1_alpha.bin -> on-demand fetches vol00+02.par2 and repairs
    let alpha_mids = file_segment_message_ids(&nzb_xml, "set1_alpha.bin");
    let mut dmg_articles = articles.clone();
    dmg_articles.remove(&alpha_mids[1]);

    let h2 = EngineTestHarness::builder()
        .base_dir(dir.path().join("repair"))
        .articles(dmg_articles)
        .pp(PostProcessLevel::Repair)
        .build()
        .await;
    let (id2, _) = h2
        .run_nzb_with_opts(
            "repair.nzb",
            &nzb_xml,
            AddJobOptions {
                name: Some("par2-repaired".into()),
                ..Default::default()
            },
        )
        .await;

    let hist2 = h2.history(&id2);
    assert_eq!(
        hist2.status, "Completed",
        "PAR2 repair should succeed: {:?}",
        hist2.fail_message
    );
    for (rel, expected) in [("set1_alpha.bin", &data_a), ("set2_gamma.bin", &data_c)] {
        assert_eq!(
            sha256_hex(
                &std::fs::read(dir.path().join("repair/complete/par2-repaired").join(rel)).unwrap()
            ),
            sha256_hex(expected)
        );
    }

    // 3. Unrepairable damage -> Failed with clear reason
    let mut unrep_articles = articles;
    for mid in &alpha_mids {
        unrep_articles.remove(mid);
    }
    let h3 = EngineTestHarness::builder()
        .base_dir(dir.path().join("unrep"))
        .articles(unrep_articles)
        .pp(PostProcessLevel::Repair)
        .build()
        .await;
    let (id3, _) = h3.run_nzb("unrep.nzb", &nzb_xml).await;
    let hist3 = h3.history(&id3);
    assert_eq!(hist3.status, "Failed");
    assert!(hist3.fail_message.contains("PAR2 repair failed"));

    h1.shutdown();
    h2.shutdown();
    h3.shutdown();
}

#[tokio::test]
async fn direct_unpack_fallback_passwords_formats_levels_and_cleanup() {
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = b"DirectUnpack-MultiVolume-Payload-Data-0123456789!".repeat(80);
    let control_txt = b"keep this control file";
    let junk_nfo = b"delete this junk nfo";

    // 1. Multi-volume RAR4 with Direct Unpack: block volume 3, observe `_UNPACK_` written early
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
        let keep_path = work_tmp.path().join("keep.txt");
        let trash_path = work_tmp.path().join("trash.nfo");
        std::fs::write(&keep_path, control_txt).unwrap();
        std::fs::write(&trash_path, junk_nfo).unwrap();
        let (nzb_xml, articles) = build_nzb_from_paths(
            "du-release",
            vols.iter().chain([&keep_path, &trash_path]),
            4096,
        );

        let part3_mid = file_segment_message_ids(&nzb_xml, "rel.part3.rar").remove(0);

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
        let h = EngineTestHarness::builder()
            .base_dir(dir.path().join("du_ok"))
            .with_state(st)
            .pp(PostProcessLevel::Delete)
            .configure(|cfg| {
                cfg.direct_unpack = true;
                cfg.cleanup_list = vec![".nfo".into()];
            })
            .build()
            .await;

        let nzo_id = h.add_nzb("du.nzb", &nzb_xml).await.nzo_ids.remove(0);

        let unpack_probe = h
            .engine
            .config_snapshot()
            .download_dir
            .join(&nzo_id)
            .join(format!("_UNPACK_{nzo_id}"))
            .join("video.mkv");
        let b_rel = barrier.clone();
        let observed_early = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let obs_clone = observed_early.clone();
        tokio::spawn(async move {
            let wait = nzbrush_test_support::Poll::within(std::time::Duration::from_millis(1000));
            while !wait.expired() {
                if unpack_probe.exists() {
                    obs_clone.store(true, std::sync::atomic::Ordering::SeqCst);
                    b_rel.notify_one();
                    return;
                }
                wait.retry().await;
            }
            b_rel.notify_one();
        });

        h.run_until_idle().await;
        assert!(
            observed_early.load(std::sync::atomic::Ordering::SeqCst),
            "Direct Unpack MUST begin writing _UNPACK_ temp output as soon as volume 1 arrives"
        );

        let out_dir = dir.path().join("du_ok/complete/du-release");
        assert_eq!(std::fs::read(out_dir.join("video.mkv")).unwrap(), payload);
        assert!(out_dir.join("keep.txt").exists(), "Control file retained");
        assert!(!out_dir.join("trash.nfo").exists());
        assert!(!out_dir.join("rel.part1.rar").exists());

        let slog = serde_json::to_string(&h.history(&nzo_id).stage_log).unwrap();
        assert!(
            slog.contains("Direct Unpack completed"),
            "Stage log: {slog}"
        );
        h.shutdown();
    }

    // 2. Encrypted RAR: wrong password pauses job -> manual retry with good password succeeds
    {
        let work_tmp = tempdir().unwrap();
        let vols = create_rar4_volumes(
            &[("secret.bin", &payload)],
            work_tmp.path(),
            &["enc.part1.rar".into(), "enc.part2.rar".into()],
            Some("correct-horse"),
        )
        .unwrap();
        let (nzb_xml, articles) = build_nzb_from_paths_with_meta(
            "enc-release",
            &vols,
            4096,
            NzbMeta {
                password: Some("wrong-pw".into()),
                ..Default::default()
            },
            "alt.binaries.test",
            1_700_000_000,
        );
        let h = EngineTestHarness::builder()
            .base_dir(dir.path().join("enc_pw"))
            .articles(articles)
            .pp(PostProcessLevel::Unpack)
            .configure(|cfg| cfg.pause_on_pwrar = EncryptedArchivePolicy::Pause)
            .build()
            .await;

        let (nzo_id, paused) = h.run_nzb("enc.nzb", &nzb_xml).await;
        assert_eq!(paused.status, JobStatus::Paused);

        let resumed = h
            .engine
            .retry_job(&nzo_id, None, Some("correct-horse".into()))
            .unwrap();
        assert_eq!(resumed.started(), Some(nzo_id.as_str()));
        h.run_until_idle().await;

        let out_dir = dir.path().join("enc_pw/complete/enc-release");
        assert_eq!(std::fs::read(out_dir.join("secret.bin")).unwrap(), payload);
        assert!(out_dir.join("enc.part1.rar").exists());
        h.shutdown();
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

        let (nzb_xml, articles) = build_nzb_simple(
            "multi-format",
            &[("nested.zip", &outer_zip), ("seven.7z", &sz_bytes)],
            8192,
        );
        let h = EngineTestHarness::builder()
            .base_dir(dir.path().join("multi_fmt"))
            .articles(articles)
            .pp(PostProcessLevel::Delete)
            .configure(|cfg| cfg.recursive_unpack = true)
            .build()
            .await;
        h.run_nzb("mf.nzb", &nzb_xml).await;

        let out_dir = dir.path().join("multi_fmt/complete/multi-format");
        assert_eq!(std::fs::read(out_dir.join("inner.bin")).unwrap(), payload);
        assert_eq!(std::fs::read(out_dir.join("seven.bin")).unwrap(), payload);

        let (bad_xml, bad_arts) = build_nzb_simple("bad-ext", &[("malware.exe", b"MZtest")], 1024);
        let h2 = EngineTestHarness::builder()
            .base_dir(dir.path().join("unwanted"))
            .articles(bad_arts)
            .pp(PostProcessLevel::Delete)
            .configure(|cfg| {
                cfg.unwanted_extensions = vec!["exe".into()];
                cfg.unwanted_extensions_mode = UnwantedExtAction::Fail;
            })
            .build()
            .await;
        let (id2, _) = h2.run_nzb("bad.nzb", &bad_xml).await;
        let hist2 = h2.history(&id2);
        assert_eq!(hist2.status, "Failed");
        assert!(hist2.fail_message.contains("Unwanted extension"));

        h.shutdown();
        h2.shutdown();
    }
}

#[tokio::test]
async fn category_conflict_matrix_queue_control_and_sorting() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::with_base_dir(dir.path());
    cfg.categories = vec![
        CategoryConfig::default(),
        CategoryConfig {
            aliases: Vec::new(),
            name: "movies".into(),
            order: 1,
            pp: Some(PostProcessLevel::Delete),
            script: Some("movie.sh".into()),
            dir: "movies_out".into(),
            priority: Some(Priority::High),
            groups: vec!["alt.binaries.movies*".into()],
        },
        CategoryConfig {
            aliases: Vec::new(),
            name: "tv".into(),
            order: 2,
            pp: Some(PostProcessLevel::Unpack),
            script: Some("tv.sh".into()),
            dir: "tv_out*".into(),
            priority: Some(Priority::Normal),
            groups: vec!["alt.binaries.tv*".into()],
        },
        CategoryConfig {
            aliases: Vec::new(),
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
    let nzb_doc = parse_nzb(nzb_xml.as_bytes(), false).unwrap().document;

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

    let mut mkv_magic_payload = vec![0x1A, 0x45, 0xDF, 0xA3];
    mkv_magic_payload.extend_from_slice(&[0x42; 508]);
    let (sort_xml, sort_arts) = build_nzb_for_files(
        "My.Show.S02E05.Pilot",
        &[("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4", &mkv_magic_payload)],
        1024,
        NzbMeta::default(),
        "alt.binaries.tv",
        1_700_000_000,
    );

    let categories = cfg.categories;
    let h = EngineTestHarness::builder()
        .base_dir(dir.path())
        .articles(sort_arts)
        .configure(move |c| {
            c.categories = categories;
            c.sorting.push(SortingRule {
                name: "TV".into(),
                enabled: true,
                sort_type: SortType::Tv,
                template: "%sn/Season %0s/%sn - S%0sE%0e%ext".into(),
                categories: vec!["tv".into()],
                min_size_bytes: 0,
                multipart_label: String::new(),
            });
        })
        .build()
        .await;
    h.engine.pause_global(Some("Test pause".into())).await;

    let mut ids = Vec::new();
    for (fname, prio) in [
        ("norm.nzb", Priority::Normal),
        ("force.nzb", Priority::Force),
    ] {
        let out = h
            .add_nzb_with_opts(
                fname,
                &sort_xml,
                AddJobOptions {
                    name: Some("My.Show.S02E05.Pilot".into()),
                    category: Some("tv".into()),
                    priority: Some(prio),
                    ..Default::default()
                },
            )
            .await;
        ids.push(out.nzo_ids[0].clone());
    }

    h.run_until_idle().await;
    assert_eq!(h.history(&ids[1]).status, "Completed");
    assert!(
        h.engine.get_job(&ids[0]).unwrap().is_some(),
        "Normal job must remain queued while globally paused"
    );

    let sorted_path = dir
        .path()
        .join("complete/tv_out/My Show/Season 02/My Show - S02E05.mkv");
    assert!(
        sorted_path.exists(),
        "Expected deobfuscated + magic-recovered + TV-sorted file at {}",
        sorted_path.display()
    );
    assert_eq!(std::fs::read(&sorted_path).unwrap(), mkv_magic_payload);

    h.shutdown();
}

#[tokio::test]
async fn direct_unpack_legacy_rollover_volumes_from_alphabetical_nzb() {
    const VOLUME_COUNT: usize = 103;
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..VOLUME_COUNT * 16)
        .map(|i| ((i.wrapping_mul(131) + 17) ^ (i >> 5)) as u8)
        .collect();
    let mut names = vec!["rel.rar".to_string()];
    names.extend((0..100).map(|n| format!("rel.r{n:02}")));
    names.extend(["rel.s00".to_string(), "rel.s01".to_string()]);

    let work_tmp = tempdir().unwrap();
    let mut vols =
        create_rar4_volumes(&[("video.mkv", &payload)], work_tmp.path(), &names, None).unwrap();
    assert_eq!(vols.len(), VOLUME_COUNT);
    vols.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    assert_eq!(vols[99].file_name().unwrap(), "rel.r99");
    assert_eq!(vols[100].file_name().unwrap(), "rel.rar");

    let (nzb_xml, articles) = build_nzb_from_paths("du-legacy-rollover", &vols, 4096);
    let h = EngineTestHarness::builder()
        .base_dir(dir.path().join("du_legacy"))
        .articles(articles)
        .pp(PostProcessLevel::Delete)
        .configure(|cfg| cfg.direct_unpack = true)
        .build()
        .await;

    let (nzo_id, _) = h.run_nzb("du-legacy.nzb", &nzb_xml).await;

    let out_dir = dir.path().join("du_legacy/complete/du-legacy-rollover");
    assert_eq!(std::fs::read(out_dir.join("video.mkv")).unwrap(), payload);
    assert!(!out_dir.join("rel.rar").exists());
    assert!(!out_dir.join("rel.s01").exists());

    let hist = h.history(&nzo_id);
    assert_eq!(hist.status, "Completed");
    let slog = serde_json::to_string(&hist.stage_log).unwrap();
    assert!(
        slog.contains("Direct Unpack completed"),
        "Stage log: {slog}"
    );
    h.shutdown();
}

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
    let (nzb_xml, articles) = build_nzb_from_paths("du-progress", &vols, 4096);

    let last_mids = file_segment_message_ids(&nzb_xml, "rel.part4.rar");
    assert!(!last_mids.is_empty(), "last volume in NZB");
    let st = Arc::new(MockNntpState::default());
    let mut gates = Vec::new();
    for mid in &last_mids {
        let gate = Arc::new(Notify::new());
        st.push_script(
            mid,
            ScriptedResponse::BarrierThen {
                barrier: gate.clone(),
                inner: Box::new(ScriptedResponse::Body(articles[mid].clone())),
            },
        );
        gates.push(gate);
    }
    st.insert_articles(articles);

    let h = EngineTestHarness::builder()
        .base_dir(dir.path().join("du_progress"))
        .with_state(st)
        .pp(PostProcessLevel::Delete)
        .configure(|cfg| cfg.direct_unpack = true)
        .build()
        .await;
    let nzo_id = h
        .add_nzb("du-progress.nzb", &nzb_xml)
        .await
        .nzo_ids
        .remove(0);
    assert_eq!(h.engine.direct_unpack_progress(&nzo_id), None);

    let runner = {
        let engine = h.engine.clone();
        tokio::spawn(async move { engine.run_until_idle().await.unwrap() })
    };
    let mut seen = None;
    let wait = nzbrush_test_support::Poll::within(std::time::Duration::from_millis(4000));
    while !wait.expired() {
        seen = h.engine.direct_unpack_progress(&nzo_id);
        if seen.as_deref() == Some("03/04") {
            break;
        }
        wait.retry().await;
    }
    assert_eq!(seen.as_deref(), Some("03/04"));
    assert_eq!(h.job(&nzo_id).status, JobStatus::Downloading);
    for gate in &gates {
        gate.notify_one();
    }
    runner.await.unwrap();

    assert_eq!(h.engine.direct_unpack_progress(&nzo_id), None);
    let out_dir = dir.path().join("du_progress/complete/du-progress");
    assert_eq!(std::fs::read(out_dir.join("video.mkv")).unwrap(), payload);
    let hist = h.history(&nzo_id);
    assert_eq!(hist.status, "Completed");
    let slog = serde_json::to_string(&hist.stage_log).unwrap();
    assert!(
        slog.contains("Direct Unpack completed"),
        "Stage log: {slog}"
    );
    h.shutdown();
}

async fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let wait = nzbrush_test_support::Poll::within(std::time::Duration::from_millis(10000));
    while !wait.expired() {
        if cond() {
            return;
        }
        wait.retry().await;
    }
    panic!("timed out waiting for {what}");
}

#[cfg(unix)]
#[tokio::test]
async fn cancel_pp_kills_a_running_script_and_keeps_published_files() {
    use nzbrush_engine::engine::RetryOutcome;

    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..6000usize).map(|i| (i * 7 % 251) as u8).collect();
    let (nzb_xml, articles) =
        build_nzb_simple("cancel-script", &[("data.bin", payload.as_slice())], 2048);

    let http_state = Arc::new(MockHttpState::default());
    let http_srv = MockHttpServer::start(http_state.clone()).await;
    http_state.set_sticky(
        "/nzb/replacement",
        MockHttpReply::ok("application/x-nzb", nzb_xml.as_bytes().to_vec()),
    );

    let base = dir.path().join("cancel_script");
    let script_dir = base.join("scripts");
    std::fs::create_dir_all(&script_dir).unwrap();
    let mark = dir.path().join("mark");
    write_exec_script(
        &script_dir,
        "slow.sh",
        &format!(
            "#!/bin/sh\ntouch \"{m}.start\"\nsleep 30\ntouch \"{m}.end\"\n",
            m = mark.display()
        ),
    );
    let h = EngineTestHarness::builder()
        .base_dir(&base)
        .articles(articles)
        .pp(PostProcessLevel::Delete)
        .configure(|cfg| {
            cfg.script_dir = Some(script_dir);
            cfg.new_nzb_on_failure = true;
        })
        .build()
        .await;
    let engine = &h.engine;
    let nzo_id = h
        .add_nzb_with_opts(
            "cancel-script.nzb",
            &nzb_xml,
            AddJobOptions {
                script: Some("slow.sh".into()),
                failure_url: Some(http_srv.url("/nzb/replacement")),
                ..Default::default()
            },
        )
        .await
        .nzo_ids
        .remove(0);
    assert!(!engine.cancel_postproc(&nzo_id));

    let runner = {
        let engine = engine.clone();
        tokio::spawn(async move { engine.run_until_idle().await.unwrap() })
    };
    let start = mark.with_extension("start");
    wait_for("script start", || start.exists()).await;
    assert_eq!(h.job(&nzo_id).status, JobStatus::RunningScript);
    let active = engine.active_postproc_history().unwrap();
    let row = active.iter().find(|r| r.record.nzo_id == nzo_id).unwrap();
    assert!(row.running);
    assert_eq!(row.record.status, "Running");
    assert_eq!(row.action_line, "Running script: slow.sh");
    assert_eq!(row.record.completed, 0);
    assert!(row.time_added > 0);
    assert!(!engine.pause_job(&nzo_id).unwrap());
    assert!(!h.job(&nzo_id).paused);
    let t0 = nzbrush_test_support::Stopwatch::start();

    assert!(engine.cancel_postproc(&nzo_id));
    tokio::time::timeout(Duration::from_secs(10), runner)
        .await
        .expect("PP worker stops promptly")
        .unwrap();
    assert!(t0.elapsed() < Duration::from_secs(10));

    let hist = h.history(&nzo_id);
    assert_eq!(hist.status, "Failed");
    assert_eq!(hist.fail_message, "Post-processing was aborted");
    assert_eq!(
        std::fs::read(base.join("complete/cancel-script/data.bin")).unwrap(),
        payload
    );
    let job = h.job(&nzo_id);
    assert!(job.published);
    assert_eq!(job.status, JobStatus::Failed);
    assert!(!engine.history_retry_available(&nzo_id));
    let slog = serde_json::to_string(&hist.stage_log).unwrap();
    assert!(slog.contains("aborted by the user"), "Stage log: {slog}");
    assert!(!engine.cancel_postproc(&nzo_id));
    assert!(!mark.with_extension("end").exists());
    assert!(http_state.requests_log.lock().is_empty());
    assert_eq!(engine.list_active_jobs().unwrap().len(), 0);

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
    assert!(engine.get_job(&nzo_id).unwrap().is_none());
    assert!(engine.get_history_item(&nzo_id).unwrap().is_none());
    let new_job = h.job(&new_id);
    assert_eq!(new_job.script, "slow.sh");
    assert_eq!(new_job.pp_level, PostProcessLevel::Delete);
    h.shutdown();
}

#[tokio::test]
async fn cancel_pp_during_par2_fetch_fails_the_attempt_and_keeps_it_retryable() {
    let dir = tempdir().unwrap();
    let fx = build_gated_par2_fetch_fixture(
        "cancel-par2",
        "alpha.bin",
        "alpha",
        13,
        7,
        &[(0, 2), (2, 2)],
    );

    let base = dir.path().join("cancel_par2");
    let h = EngineTestHarness::builder()
        .base_dir(&base)
        .with_state(fx.state.clone())
        .pp(PostProcessLevel::Repair)
        .build()
        .await;
    let nzo_id = h
        .add_nzb("cancel-par2.nzb", &fx.nzb_xml)
        .await
        .nzo_ids
        .remove(0);
    let runner = {
        let engine = h.engine.clone();
        tokio::spawn(async move { engine.run_until_idle().await.unwrap() })
    };
    wait_for("a recovery volume request", || {
        fx.vol_ids.iter().any(|id| fx.state.requests_for(id) > 0)
    })
    .await;
    assert!(h.job(&nzo_id).status.is_postproc());
    assert!(h.engine.cancel_postproc(&nzo_id));
    for _ in 0..fx.vol_ids.len() * 2 {
        fx.gate.notify_one();
    }
    tokio::time::timeout(Duration::from_secs(20), runner)
        .await
        .expect("PP worker stops")
        .unwrap();

    let hist = h.history(&nzo_id);
    assert_eq!(hist.status, "Failed");
    assert_eq!(hist.fail_message, "Post-processing was aborted");
    let job = h.job(&nzo_id);
    assert!(!job.published);
    assert!(job.work_dir.exists());
    assert!(!base.join("complete/cancel-par2").exists());
    assert!(h.engine.history_retry_available(&nzo_id));
    h.shutdown();
}

#[tokio::test]
async fn par2_fetch_is_projected_into_the_queue_as_fetching() {
    let dir = tempdir().unwrap();
    let fx =
        build_gated_par2_fetch_fixture("fetch-proj", "beta.bin", "beta", 17, 3, &[(0, 2), (2, 4)]);

    let base = dir.path().join("fetch_proj");
    let h = EngineTestHarness::builder()
        .base_dir(&base)
        .with_state(fx.state.clone())
        .pp(PostProcessLevel::Repair)
        .configure(|cfg| {
            cfg.api_key = "fetch_key".into();
            cfg.url_base = "/nzb/".into();
        })
        .build()
        .await;
    let engine = &h.engine;
    let api_srv = ApiTestServer::spawn_at_path(engine.clone(), "/nzb/api", "fetch_key").await;
    let ext_base = format!("http://{}/nzb/sabconnect/api", api_srv.addr);

    let get_mode = |endpoint: &str, mode: &'static str| {
        let client = api_srv.client.clone();
        let url = format!("{endpoint}?mode={mode}&output=json&apikey=fetch_key");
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
    let nzo_id = h
        .add_nzb("fetch-proj.nzb", &fx.nzb_xml)
        .await
        .nzo_ids
        .remove(0);
    let runner = {
        let engine = engine.clone();
        tokio::spawn(async move { engine.run_until_idle().await.unwrap() })
    };
    wait_for("a recovery volume request", || {
        fx.vol_ids.iter().any(|id| fx.state.requests_for(id) > 0)
    })
    .await;

    let manifest: u64 = fx
        .doc
        .files
        .iter()
        .flat_map(|f| &f.segments)
        .map(|s| s.bytes)
        .sum();
    for endpoint in [&api_srv.base_url, &ext_base] {
        let q = get_mode(endpoint, "queue").await;
        let slots = q["queue"]["slots"].as_array().unwrap();
        assert_eq!(slots.len(), 1, "{q}");
        let slot = &slots[0];
        assert_eq!(slot["nzo_id"], nzo_id.as_str());
        assert_eq!(slot["status"], "Fetching");
        assert_eq!(q["queue"]["status"], "Downloading");
        let total = slot["bytes_total"].as_u64().unwrap();
        let left = slot["bytes_left"].as_u64().unwrap();
        assert!(
            fx.vol_sizes.contains(&left),
            "remaining work is one selected volume: {left} of {:?}",
            fx.vol_sizes
        );
        assert!(left < *fx.vol_sizes.iter().max().unwrap());
        assert_eq!(total, manifest);
        assert_eq!(
            slot["mbmissing"].as_str().unwrap().parse::<f64>().unwrap() * 1_048_576.0,
            fx.missing_seg.bytes as f64
        );
        let hist = get_mode(endpoint, "history").await;
        assert!(
            hist["history"]["slots"]
                .as_array()
                .unwrap()
                .iter()
                .all(|s| s["nzo_id"] != nzo_id.as_str()),
            "{hist}"
        );
        assert_eq!(hist["history"]["ppslots"], 0);
    }

    let work_dir = h.job(&nzo_id).work_dir;
    let del = api_srv
        .get_json(&format!(
            "mode=queue&name=delete&value={nzo_id}&del_files=1&output=json"
        ))
        .await;
    assert_eq!(del["status"], false, "{del}");
    assert!(work_dir.exists());
    assert!(engine.get_job(&nzo_id).unwrap().is_some());

    for _ in 0..fx.vol_ids.len() * 2 {
        fx.gate.notify_one();
    }
    tokio::time::timeout(Duration::from_secs(20), runner)
        .await
        .expect("PP worker finishes")
        .unwrap();
    assert!(engine.par2_fetch_progress().is_empty());
    let hist = h.history(&nzo_id);
    assert_eq!(hist.status, "Completed", "{}", hist.fail_message);
    let q = get_mode(&api_srv.base_url, "queue").await;
    assert_eq!(q["queue"]["noofslots"], 0, "{q}");
    api_srv.shutdown();
    h.shutdown();
}

#[cfg(unix)]
#[tokio::test]
async fn failing_script_without_script_can_fail_completes_and_keeps_exit_code() {
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..3000usize).map(|i| (i * 11 % 241) as u8).collect();
    let (nzb_xml, articles) =
        build_nzb_simple("script-exit", &[("data.bin", payload.as_slice())], 2048);
    let base = dir.path().join("script_exit");
    let script_dir = base.join("scripts");
    std::fs::create_dir_all(&script_dir).unwrap();
    write_exec_script(&script_dir, "fail.sh", "#!/bin/sh\necho failing\nexit 3\n");
    let h = EngineTestHarness::builder()
        .base_dir(&base)
        .articles(articles)
        .pp(PostProcessLevel::Delete)
        .configure(|cfg| {
            cfg.script_dir = Some(script_dir);
            cfg.script_can_fail = false;
        })
        .build()
        .await;
    let (nzo_id, _) = h
        .run_nzb_with_opts(
            "script-exit.nzb",
            &nzb_xml,
            AddJobOptions {
                script: Some("fail.sh".into()),
                ..Default::default()
            },
        )
        .await;

    let hist = h.history(&nzo_id);
    assert_eq!(hist.status, "Completed");
    let logs = h.engine.get_script_logs(&nzo_id).unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].exit_code, 3);
    assert!(logs[0].output.contains("failing"));
    let slog = serde_json::to_string(&hist.stage_log).unwrap();
    assert!(slog.contains("exited with code 3"), "Stage log: {slog}");
    h.shutdown();
}

#[tokio::test]
async fn par2_quick_check_ext_ignore_and_partial_recovery_volume_reporting_e2e() {
    let dir = tempdir().unwrap();

    // Case 1: Archive intact, 479-byte .nfo protected by PAR2 but omitted from NZB
    {
        let src_dir = dir.path().join("src_missing_nfo");
        std::fs::create_dir_all(&src_dir).unwrap();
        let video_bytes = b"synthetic-mp4-e2e-payload-content-9876543210";
        let zip_bytes = zip_entries(&[("movie.mp4", video_bytes)]);
        let zip_src = src_dir.join("release.zip");
        let nfo_src = src_dir.join("release.nfo");
        std::fs::write(&zip_src, &zip_bytes).unwrap();
        std::fs::write(&nfo_src, vec![b'I'; 479]).unwrap();

        let par2_paths = create_par2_set(
            &[zip_src.clone(), nfo_src],
            &src_dir,
            "release",
            1024,
            &[(0, 1)],
        )
        .unwrap();

        let (nzb_xml, articles) = build_nzb_from_paths(
            "missing-nfo-e2e",
            std::iter::once(&zip_src).chain(&par2_paths),
            512,
        );
        let doc = parse_nzb(nzb_xml.as_bytes(), false).unwrap().document;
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

        let h = EngineTestHarness::builder()
            .base_dir(dir.path().join("run_missing_nfo"))
            .with_state(st.clone())
            .pp(PostProcessLevel::Delete)
            .build()
            .await;
        let (nzo_id, _) = h.run_nzb("missing-nfo-e2e.nzb", &nzb_xml).await;

        let hist = h.history(&nzo_id);
        assert_eq!(hist.status, "Completed", "history: {hist:?}");
        for mid in &vol_seg_ids {
            assert_eq!(st.requests_for(mid), 0);
        }
        let published_video = published_file_path(&hist.storage, "movie.mp4");
        assert_eq!(std::fs::read(&published_video).unwrap(), video_bytes);
        let slog = serde_json::to_string(&hist.stage_log).unwrap();
        assert!(
            slog.contains("quick_check_ext_ignore") && slog.contains("release.nfo"),
            "stage log should record ignored .nfo: {slog}"
        );
        h.shutdown();
    }

    // Case 2: Real data file is damaged, and 2 multi-segment `.vol` recovery volumes have only seg 0
    {
        let src_dir = dir.path().join("src_partial_vol");
        std::fs::create_dir_all(&src_dir).unwrap();
        let data: Vec<u8> = (0..6144).map(|i| ((i * 31 + 7) % 256) as u8).collect();
        let data_src = src_dir.join("archive.bin");
        std::fs::write(&data_src, &data).unwrap();

        let par2_paths = create_par2_set(
            std::slice::from_ref(&data_src),
            &src_dir,
            "archive",
            2048,
            &[(0, 1), (1, 1)],
        )
        .unwrap();

        let (nzb_xml, articles) = build_nzb_from_paths(
            "partial-vol-e2e",
            std::iter::once(&data_src).chain(&par2_paths),
            512,
        );
        let doc = parse_nzb(nzb_xml.as_bytes(), false).unwrap().document;
        let st = Arc::new(MockNntpState::default());
        st.insert_articles(articles);

        let data_mids = file_segment_message_ids(&nzb_xml, "archive.bin");
        st.articles.lock().remove(&data_mids[2]);

        let mut vol_count = 0usize;
        for f in doc.files.iter().filter(|f| f.filename.contains(".vol")) {
            vol_count += 1;
            assert!(f.segments.len() >= 3);
            for seg in f.segments.iter().skip(1) {
                st.articles.lock().remove(&seg.message_id);
            }
        }
        assert_eq!(vol_count, 2);

        let h = EngineTestHarness::builder()
            .base_dir(dir.path().join("run_partial_vol"))
            .with_state(st)
            .pp(PostProcessLevel::Repair)
            .build()
            .await;
        let (nzo_id, _) = h.run_nzb("partial-vol-e2e.nzb", &nzb_xml).await;

        let hist = h.history(&nzo_id);
        assert_eq!(hist.status, "Failed", "history: {hist:?}");
        assert!(hist
            .fail_message
            .contains("need 1 blocks, only 0 available"));
        let slog = serde_json::to_string(&hist.stage_log).unwrap();
        assert!(
            slog.contains(
                "PAR2 recovery fetch: 0 complete volume(s), 2 partial volume(s) on disk (0 usable recovery block(s) added)"
            ),
            "stage log must report 0 complete / 2 partial / 0 usable blocks: {slog}"
        );
        h.shutdown();
    }
}
