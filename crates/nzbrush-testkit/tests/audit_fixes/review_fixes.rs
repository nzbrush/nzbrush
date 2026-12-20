use crate::common::{ApiTestServer, EngineTestHarness};
use jiff::Timestamp;
use nzbrush_core::config::{
    Config, EncryptedArchivePolicy, NotificationChannel, NotificationChannelKind, NotifyEvent,
    PostProcessLevel, RssFeedConfig, ScheduleAction, ScheduleItem,
};
use nzbrush_core::migrate::import_legacy_queue_json;
use nzbrush_core::rar::{create_rar4_volumes_real, create_rar5_volumes};
use nzbrush_core::rar4_lz::decode_rar4_unicode_name;
use nzbrush_core::schedule::local_timezone;
use nzbrush_core::state::{JobStatus, StateStore};
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use nzbrush_testkit::fixtures::{
    build_nzb_from_paths, build_nzb_simple, build_three_part_fixture, sha256_hex, THREE_PART_SHA256,
};
use nzbrush_testkit::mock_http::{MockHttpReply, MockHttpServer, MockHttpState};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

#[tokio::test]
async fn test_inflight_limit_1_with_2_connections_no_deadlock() {
    let fix = build_three_part_fixture();
    let h = EngineTestHarness::builder()
        .server_name("srv1")
        .connections(2)
        .articles(fix.articles.clone())
        .articles_per_request(1)
        .configure(|cfg| cfg.max_inflight_articles = 1)
        .build()
        .await;

    let nzo_id = h
        .add_named_nzb(
            "three.nzb",
            &fix.nzb_xml,
            "three_part_inflight1",
            PostProcessLevel::Delete,
        )
        .await;

    tokio::time::timeout(Duration::from_secs(5), h.engine.run_until_idle())
        .await
        .expect("Download must NOT deadlock when max_inflight_articles=1 and connections=2!")
        .unwrap();

    assert_eq!(h.state.bodies_completed.load(Ordering::SeqCst), 3);
    h.assert_completed_file_sha(&nzo_id, "payload.bin", THREE_PART_SHA256);
}

#[tokio::test]
async fn test_real_rar_unicode_multivol_crc_rar29_and_streaming_du() {
    let tmp = TempDir::new().unwrap();
    let stage = tmp.path().join("stage");
    std::fs::create_dir_all(&stage).unwrap();

    let payload: Vec<u8> = (0..1000u32)
        .flat_map(|i| format!("Real-RAR-Compat-Line-{i:04}-Unicode-多卷-Payload\n").into_bytes())
        .collect();
    let expected_sha = sha256_hex(&payload);

    let r5_vols = create_rar5_volumes(
        &[("影片_测试_äöü.txt", &payload)],
        &stage.join("r5_uni"),
        &["uni.part01.rar".into(), "uni.part02.rar".into()],
        true,
        None,
    )
    .unwrap();
    let (r5_xml, r5_art) = build_nzb_from_paths("r5_uni_job", &r5_vols, 16384);

    let r4_vols = create_rar4_volumes_real(
        &[("legacy_v29.txt", &payload)],
        &stage.join("r4_v29"),
        &["old.part1.rar".into(), "old.part2.rar".into()],
        true,
        Some("LegacyPass29!"),
    )
    .unwrap();
    let (r4_xml, r4_art) = build_nzb_from_paths("r4_v29_job", &r4_vols, 16384);

    let h = EngineTestHarness::builder()
        .base_dir(tmp.path().join("rar_data"))
        .server_name("srv1")
        .connections(2)
        .articles(r5_art)
        .articles(r4_art)
        .configure(|cfg| {
            cfg.direct_unpack = true;
            cfg.pause_on_pwrar = EncryptedArchivePolicy::Pause;
        })
        .build()
        .await;

    let id5 = h
        .add_named_nzb(
            "r5_uni.nzb",
            &r5_xml,
            "r5_uni_release",
            PostProcessLevel::Delete,
        )
        .await;
    let id4 = h
        .add_nzb_with_opts(
            "r4_v29.nzb",
            &r4_xml,
            AddJobOptions {
                name: Some("r4_v29_release".into()),
                password: Some("LegacyPass29!".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .nzo_ids
        .remove(0);

    h.run_until_idle().await;

    h.assert_completed_file_sha(&id5, "影片_测试_äöü.txt", &expected_sha);
    h.assert_completed_file_sha(&id4, "legacy_v29.txt", &expected_sha);

    let raw_rar4_unicode = b"cafe\x00\x00\x01caf\xE9";
    assert_eq!(decode_rar4_unicode_name(raw_rar4_unicode, true), "café");
}

#[tokio::test]
async fn test_api_move_nzf_bulk_directions_speedlimit_percent_and_restart() {
    let tmp = TempDir::new().unwrap();
    let d = vec![0x42u8; 4096];
    let (xml, _art) = build_nzb_simple(
        "four_files",
        &[
            ("f0.bin", &d),
            ("f1.bin", &d),
            ("f2.bin", &d),
            ("f3.bin", &d),
        ],
        4096,
    );

    let mut cfg = Config::with_base_dir(tmp.path().join("api_p1"));
    cfg.api_key = "k_p1".into();
    let engine = NzbEngine::new(cfg).unwrap();
    engine.pause_global(None).await;

    let nzo_id = engine
        .add_nzb_bytes(
            "four.nzb",
            xml.as_bytes(),
            AddJobOptions {
                name: Some("FourFiles".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids
        .remove(0);

    let api = ApiTestServer::spawn(engine.clone(), "k_p1").await;

    let get_names = || async {
        let res = api
            .get_json(&format!("mode=get_files&value={nzo_id}"))
            .await;
        res["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["filename"].as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };

    assert_eq!(
        get_names().await,
        vec!["f0.bin", "f1.bin", "f2.bin", "f3.bin"]
    );

    for (dir_params, target_idx, expected) in [
        (
            "name=up&size=2",
            3usize,
            ["f0.bin", "f3.bin", "f1.bin", "f2.bin"],
        ),
        (
            "name=down&size=1",
            0usize,
            ["f3.bin", "f0.bin", "f1.bin", "f2.bin"],
        ),
        (
            "name=bottom",
            3usize,
            ["f0.bin", "f1.bin", "f2.bin", "f3.bin"],
        ),
        ("name=top", 2usize, ["f2.bin", "f0.bin", "f1.bin", "f3.bin"]),
    ] {
        let fid = format!("{nzo_id}_{target_idx}");
        let resp = api
            .get_json(&format!(
                "mode=move_nzf_bulk&{dir_params}&value={nzo_id}&value2={fid}"
            ))
            .await;
        assert_eq!(resp["status"], true);
        assert_eq!(get_names().await, expected);
    }

    let r_max = api
        .get_json("mode=config&name=bandwidth_max&value=10M")
        .await;
    assert_eq!(r_max["status"], true);
    assert_eq!(r_max["bandwidth_max"], 10 * 1024 * 1024);

    let r_pct = api.get_json("mode=config&name=speedlimit&value=30").await;
    assert_eq!(r_pct["status"], true);
    let expected_30pct = (10u64 * 1024 * 1024 * 30) / 100;
    assert_eq!(r_pct["speedlimit_abs"], expected_30pct);
    assert_eq!(r_pct["speedlimit_percent"], 30);
    assert_eq!(engine.config_snapshot().bandwidth_limit_bps, expected_30pct);

    let q_res = api.get_json("mode=queue").await;
    assert_eq!(q_res["queue"]["speedlimit"], "30");
    assert_eq!(q_res["queue"]["speedlimit_abs"], expected_30pct.to_string());

    let restart_eng = engine.clone();
    let waiter = tokio::spawn(async move {
        restart_eng.wait_for_restart().await;
    });
    assert_eq!(api.get_json("mode=restart").await["status"], true);
    tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("mode=restart must notify daemon wait_for_restart()")
        .unwrap();

    api.shutdown();
}

#[tokio::test]
async fn test_configurable_script_env_prefixes() {
    let tmp = TempDir::new().unwrap();
    let script_dir = tmp.path().join("scripts");
    std::fs::create_dir_all(&script_dir).unwrap();
    let out_file = tmp.path().join("env_dump.txt");
    let script_path = script_dir.join("dump_env.sh");
    std::fs::write(
        &script_path,
        format!(
            "#!/bin/sh\nprintf 'NZ=%s\\nCUSTOM_DIR=%s\\nCUSTOM_STATUS=%s\\nCUSTOM_FILES=%s\\nCUSTOM_GROUP=%s\\nCUSTOM_REPAIR=%s\\nCUSTOM_UNPACK=%s\\n' \"$NZBRUSH_COMPLETE_DIR\" \"$LEGACY_COMPLETE_DIR\" \"$LEGACY_STATUS\" \"$LEGACY_FILES\" \"$LEGACY_GROUP\" \"$LEGACY_REPAIR\" \"$LEGACY_UNPACK\" > \"{}\"\nexit 0\n",
            out_file.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let fix = build_three_part_fixture();
    let h = EngineTestHarness::builder()
        .base_dir(tmp.path().join("script_data"))
        .server_name("srv1")
        .connections(2)
        .articles(fix.articles.clone())
        .configure(|cfg| {
            cfg.script_dir = Some(script_dir);
            cfg.script_env_prefixes = vec!["NZBRUSH_".into(), "LEGACY_".into()];
        })
        .build()
        .await;
    h.run_nzb_with_opts(
        "s.nzb",
        &fix.nzb_xml,
        AddJobOptions {
            name: Some("PrefixJob".into()),
            script: Some("dump_env.sh".into()),
            pp: Some(PostProcessLevel::Delete),
            ..Default::default()
        },
    )
    .await;

    let dumped = std::fs::read_to_string(&out_file).unwrap();
    for needle in [
        "CUSTOM_DIR=",
        "PrefixJob",
        "CUSTOM_STATUS=Running",
        "CUSTOM_REPAIR=1",
        "CUSTOM_UNPACK=1",
        "CUSTOM_GROUP=alt.binaries.test",
    ] {
        assert!(dumped.contains(needle), "missing '{needle}' in: {dumped}");
    }
    let files_line = dumped
        .lines()
        .find_map(|l| l.strip_prefix("CUSTOM_FILES="))
        .expect("CUSTOM_FILES missing");
    let parsed_files: Vec<String> = serde_json::from_str(files_line).unwrap();
    assert_eq!(parsed_files, vec!["payload.bin".to_string()]);
}

#[tokio::test]
async fn test_rss_schedule_gating_apprise_and_queue_partial_migration() {
    let tmp = TempDir::new().unwrap();
    let http_state = Arc::new(MockHttpState::default());
    let rss_xml = r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>F</title></channel></rss>"#;
    http_state.set_sticky(
        "/rss/gated",
        MockHttpReply::ok("application/rss+xml", rss_xml.as_bytes().to_vec()),
    );
    let http_srv = MockHttpServer::start(http_state.clone()).await;

    let other_hour = (local_timezone().to_datetime(Timestamp::now()).hour() as u8 + 6) % 24;
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.rss_rate_secs = Some(1);
    cfg.rss_feeds.push(RssFeedConfig {
        name: "gated_feed".into(),
        uri: http_srv.url("/rss/gated"),
        uris: Vec::new(),
        enabled: true,
        dupe_by_media: false,
        dupe_score: 0,
        poll_minutes: 0,
        download_initial: false,
        category_source: Default::default(),
        is_cart: false,
        category: None,
        pp: None,
        script: None,
        priority: None,
        cert_verification: true,
        feed_script: None,
        allow_duplicates: false,
        filters: vec![],
    });
    cfg.schedules.push(ScheduleItem {
        id: "sched_rss_owner".into(),
        enabled: true,
        days: vec![],
        hour: other_hour,
        minute: 0,
        action: ScheduleAction::ReadRss,
        priority: 1,
    });
    cfg.notifications.push(NotificationChannel {
        name: "apprise_post".into(),
        enabled: true,
        kind: NotificationChannelKind::Apprise {
            urls: vec![format!("post://127.0.0.1:{}/webhook", http_srv.addr.port())],
        },
        events: vec![NotifyEvent::Complete],
        categories: vec![],
    });

    let engine = NzbEngine::new(cfg.clone()).unwrap();
    let loops = engine.spawn_background_loops();

    assert!(
        !nzbrush_test_support::until(Duration::from_millis(2200), || http_state
            .requests_log
            .lock()
            .iter()
            .any(|p| p.starts_with("/rss/gated")))
        .await
    );
    assert_eq!(
        http_state
            .requests_log
            .lock()
            .iter()
            .filter(|p| p.starts_with("/rss/gated"))
            .count(),
        0
    );

    engine.update_config(|c| c.schedules[0].enabled = false);
    let mut polled = false;
    let wait = nzbrush_test_support::Poll::within(std::time::Duration::from_millis(3000));
    while !wait.expired() {
        wait.retry().await;
        if http_state
            .requests_log
            .lock()
            .iter()
            .any(|p| p.starts_with("/rss/gated"))
        {
            polled = true;
            break;
        }
    }
    loops.abort_all();
    assert!(polled);

    engine
        .notifier
        .dispatch(
            &cfg,
            NotifyEvent::Complete,
            "PostSchemeTest",
            "Hello",
            None,
            None,
        )
        .await;
    assert_eq!(http_state.webhooks_received.lock().len(), 1);
    http_srv.shutdown();

    let leg_dl = tmp.path().join("legacy_incomplete");
    let job_leg_dir = leg_dl.join("leg_nzo_42");
    std::fs::create_dir_all(&job_leg_dir).unwrap();
    let fix = build_three_part_fixture();
    std::fs::write(job_leg_dir.join("three.nzb"), &fix.nzb_xml).unwrap();
    std::fs::write(job_leg_dir.join("payload.bin"), &fix.payload[..700]).unwrap();

    let new_dl = tmp.path().join("new_incomplete");
    let store = StateStore::open(tmp.path().join("mig_q.db")).unwrap();
    let queue_json = r#"{
      "queue": {
        "slots": [
          {
            "nzo_id": "leg_nzo_42",
            "filename": "MigratedPartialJob",
            "cat": "tv",
            "status": "Paused",
            "pp": 3
          }
        ]
      }
    }"#;
    assert_eq!(
        import_legacy_queue_json(&store, &new_dl, queue_json, Some(&leg_dl)).unwrap(),
        1
    );
    let migrated_job = store.get_job("leg_nzo_42").unwrap().unwrap();
    assert_eq!(migrated_job.name, "MigratedPartialJob");
    assert_eq!(migrated_job.status, JobStatus::Paused);
    assert!(migrated_job.work_dir.join("payload.bin").exists());
    assert_eq!(store.get_job_files("leg_nzo_42").unwrap().len(), 1);
}
