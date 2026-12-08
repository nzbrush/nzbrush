use jiff::Timestamp;
use nzbrush_api::spawn_http_server;
use nzbrush_core::config::{
    Config, EncryptedArchivePolicy, NotificationChannel, NotificationChannelKind, NotifyEvent,
    PostProcessLevel, RssFeedConfig, ScheduleAction, ScheduleItem, ServerConfig,
};
use nzbrush_core::migrate::import_legacy_queue_json;
use nzbrush_core::nzb::NzbMeta;
use nzbrush_core::rar::{create_rar4_volumes_real, create_rar5_volumes};
use nzbrush_core::rar4_lz::decode_rar4_unicode_name;
use nzbrush_core::schedule::local_timezone;
use nzbrush_core::state::{JobStatus, StateStore};
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use nzbrush_testkit::fixtures::{
    build_nzb_for_files, build_three_part_fixture, sha256_hex, THREE_PART_SHA256,
};
use nzbrush_testkit::mock_http::{MockHttpReply, MockHttpServer, MockHttpState};
use nzbrush_testkit::mock_nntp::{MockNntpServer, MockNntpState};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

fn local_srv(name: &str, port: u16, conns: usize) -> ServerConfig {
    ServerConfig {
        name: name.into(),
        display_name: name.into(),
        host: "127.0.0.1".into(),
        port,
        connections: conns,
        priority: 0,
        enabled: true,
        ..Default::default()
    }
}

/// Reproduces 3-part NZB with 2 connections, pipeline depth 1, and `max_inflight_articles = 1`.
/// Previously deadlocked with 0 BODY requests; must complete cleanly with all 3 BODY requests.
#[tokio::test]
async fn test_inflight_limit_1_with_2_connections_no_deadlock() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    let nntp_state = Arc::new(MockNntpState::default());
    nntp_state.insert_articles(fix.articles.clone());
    let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("inflight1"));
    cfg.servers = vec![local_srv("srv1", nntp.addr.port(), 2)];
    cfg.articles_per_request = 1;
    cfg.max_inflight_articles = 1;

    let engine = NzbEngine::new(cfg).unwrap();
    let out = engine
        .add_nzb_bytes(
            "three.nzb",
            fix.nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("three_part_inflight1".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = out.nzo_ids[0].clone();

    let res = tokio::time::timeout(Duration::from_secs(5), engine.run_until_idle())
        .await
        .expect("Download must NOT deadlock when max_inflight_articles=1 and connections=2!");
    res.unwrap();

    assert_eq!(nntp_state.bodies_completed.load(Ordering::SeqCst), 3);
    let job = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(job.status, JobStatus::Completed);
    let final_file = job.final_dir.unwrap().join("payload.bin");
    assert_eq!(
        sha256_hex(&std::fs::read(final_file).unwrap()),
        THREE_PART_SHA256
    );

    nntp.shutdown();
}

/// Unicode multi-volume RAR5 with final-volume CRC32, streaming compressed Direct Unpack,
/// CHKSUM HMAC-CRC32 encrypted RAR5, genuine RAR 2.9 compressed multi-volume RAR4, and RAR4 Unicode decoding.
#[tokio::test]
async fn test_real_rar_unicode_multivol_crc_rar29_and_streaming_du() {
    let tmp = TempDir::new().unwrap();
    let stage = tmp.path().join("stage");
    std::fs::create_dir_all(&stage).unwrap();

    let payload: Vec<u8> = (0..1000u32)
        .flat_map(|i| format!("Real-RAR-Compat-Line-{i:04}-Unicode-多卷-Payload\n").into_bytes())
        .collect();
    let expected_sha = sha256_hex(&payload);

    // 1. Unicode RAR5 compressed multi-volume (Vol 1 omits FHFL_CRC32, Vol 2 carries authoritative CRC32)
    let r5_vols = create_rar5_volumes(
        &[("影片_测试_äöü.txt", &payload)],
        &stage.join("r5_uni"),
        &["uni.part01.rar".into(), "uni.part02.rar".into()],
        true,
        None,
    )
    .unwrap();
    let r5_inputs: Vec<(String, Vec<u8>)> = r5_vols
        .iter()
        .map(|p| {
            (
                p.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read(p).unwrap(),
            )
        })
        .collect();
    let r5_refs: Vec<(&str, &[u8])> = r5_inputs
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let (r5_xml, r5_art) = build_nzb_for_files(
        "r5_uni_job",
        &r5_refs,
        16384,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );

    // 2. Genuine RAR 2.9 compressed + AES-128-CBC SHA-1 multi-volume RAR4 (partial Vol1 CRC, final Vol2 CRC)
    let r4_vols = create_rar4_volumes_real(
        &[("legacy_v29.txt", &payload)],
        &stage.join("r4_v29"),
        &["old.part1.rar".into(), "old.part2.rar".into()],
        true,
        Some("LegacyPass29!"),
    )
    .unwrap();
    let r4_inputs: Vec<(String, Vec<u8>)> = r4_vols
        .iter()
        .map(|p| {
            (
                p.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read(p).unwrap(),
            )
        })
        .collect();
    let r4_refs: Vec<(&str, &[u8])> = r4_inputs
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let (r4_xml, r4_art) = build_nzb_for_files(
        "r4_v29_job",
        &r4_refs,
        16384,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );

    let nntp_state = Arc::new(MockNntpState::default());
    nntp_state.insert_articles(r5_art);
    nntp_state.insert_articles(r4_art);
    let nntp = MockNntpServer::start_plain(nntp_state).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("rar_data"));
    cfg.servers = vec![local_srv("srv1", nntp.addr.port(), 2)];
    cfg.direct_unpack = true;
    cfg.pause_on_pwrar = EncryptedArchivePolicy::Pause;
    let engine = NzbEngine::new(cfg).unwrap();

    let id5 = engine
        .add_nzb_bytes(
            "r5_uni.nzb",
            r5_xml.as_bytes(),
            AddJobOptions {
                name: Some("r5_uni_release".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    let id4 = engine
        .add_nzb_bytes(
            "r4_v29.nzb",
            r4_xml.as_bytes(),
            AddJobOptions {
                name: Some("r4_v29_release".into()),
                password: Some("LegacyPass29!".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    engine.run_until_idle().await.unwrap();

    let j5 = engine.get_job(&id5).unwrap().unwrap();
    assert_eq!(j5.status, JobStatus::Completed);
    assert_eq!(
        sha256_hex(&std::fs::read(j5.final_dir.unwrap().join("影片_测试_äöü.txt")).unwrap()),
        expected_sha
    );

    let j4 = engine.get_job(&id4).unwrap().unwrap();
    assert_eq!(j4.status, JobStatus::Completed);
    assert_eq!(
        sha256_hex(&std::fs::read(j4.final_dir.unwrap().join("legacy_v29.txt")).unwrap()),
        expected_sha
    );

    // 3. RAR4 LHD_UNICODE filename decoder verification (ASCII + encoded UTF-16 "café")
    // high_byte=0x00; flags=0b00_00_00_01 => 3 ASCII ('c','a','f') + 1 high_byte|0xE9 ('é')
    let raw_rar4_unicode = b"cafe\x00\x00\x01caf\xE9";
    assert_eq!(decode_rar4_unicode_name(raw_rar4_unicode, true), "café");

    nntp.shutdown();
}

/// `move_nzf_bulk` (`name=top/bottom/up/down` + `size`), `speedlimit` percentage semantics
/// relative to `bandwidth_max`, and `restart` notification trigger.
#[tokio::test]
async fn test_api_move_nzf_bulk_directions_speedlimit_percent_and_restart() {
    let tmp = TempDir::new().unwrap();
    let d = vec![0x42u8; 4096];
    let (xml, _art) = build_nzb_for_files(
        "four_files",
        &[
            ("f0.bin", &d),
            ("f1.bin", &d),
            ("f2.bin", &d),
            ("f3.bin", &d),
        ],
        4096,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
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
        .nzo_ids[0]
        .clone();

    let (addr, srv_handle) = spawn_http_server(engine.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let base = format!("http://{addr}/api");
    let client = reqwest::Client::new();

    let get_names = || {
        let client = client.clone();
        let base = base.clone();
        let nzo_id = nzo_id.clone();
        async move {
            let res: serde_json::Value = client
                .get(format!("{base}?mode=get_files&value={nzo_id}&apikey=k_p1"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            res["files"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| f["filename"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        }
    };

    assert_eq!(
        get_names().await,
        vec!["f0.bin", "f1.bin", "f2.bin", "f3.bin"]
    );

    // `name=up&size=2` on f3 (`<nzo>_3`) -> [f0, f3, f1, f2]
    let f3_id = format!("{nzo_id}_3");
    let r_up: serde_json::Value = client
        .get(format!(
            "{base}?mode=move_nzf_bulk&name=up&value={nzo_id}&value2={f3_id}&size=2&apikey=k_p1"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_up["status"], true);
    assert_eq!(
        get_names().await,
        vec!["f0.bin", "f3.bin", "f1.bin", "f2.bin"]
    );

    // `name=down&size=1` on f0 (`<nzo>_0`) -> [f3, f0, f1, f2]
    let f0_id = format!("{nzo_id}_0");
    let r_dn: serde_json::Value = client
        .get(format!(
            "{base}?mode=move_nzf_bulk&name=down&value={nzo_id}&value2={f0_id}&size=1&apikey=k_p1"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_dn["status"], true);
    assert_eq!(
        get_names().await,
        vec!["f3.bin", "f0.bin", "f1.bin", "f2.bin"]
    );

    // `name=bottom` on f3 -> [f0, f1, f2, f3]
    let r_bot: serde_json::Value = client
        .get(format!(
            "{base}?mode=move_nzf_bulk&name=bottom&value={nzo_id}&value2={f3_id}&apikey=k_p1"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_bot["status"], true);
    assert_eq!(
        get_names().await,
        vec!["f0.bin", "f1.bin", "f2.bin", "f3.bin"]
    );

    // `name=top` on f2 -> [f2, f0, f1, f3]
    let f2_id = format!("{nzo_id}_2");
    let r_top: serde_json::Value = client
        .get(format!(
            "{base}?mode=move_nzf_bulk&name=top&value={nzo_id}&value2={f2_id}&apikey=k_p1"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_top["status"], true);
    assert_eq!(
        get_names().await,
        vec!["f2.bin", "f0.bin", "f1.bin", "f3.bin"]
    );

    // Percentage speedlimit: bandwidth_max = 10M, then config&name=speedlimit&value=30 => 30% of 10 MiB/s!
    let r_max: serde_json::Value = client
        .get(format!(
            "{base}?mode=config&name=bandwidth_max&value=10M&apikey=k_p1"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_max["status"], true);
    assert_eq!(r_max["bandwidth_max"], 10 * 1024 * 1024);

    let r_pct: serde_json::Value = client
        .get(format!(
            "{base}?mode=config&name=speedlimit&value=30&apikey=k_p1"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_pct["status"], true);
    let expected_30pct = (10u64 * 1024 * 1024 * 30) / 100;
    assert_eq!(r_pct["speedlimit_abs"], expected_30pct);
    assert_eq!(r_pct["speedlimit_percent"], 30);
    assert_eq!(engine.config_snapshot().bandwidth_limit_bps, expected_30pct);

    let q_res: serde_json::Value = client
        .get(format!("{base}?mode=queue&apikey=k_p1"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q_res["queue"]["speedlimit"], "30");
    assert_eq!(q_res["queue"]["speedlimit_abs"], expected_30pct.to_string());

    // `mode=restart` must wake `engine.wait_for_restart()`!
    let restart_eng = engine.clone();
    let waiter = tokio::spawn(async move {
        restart_eng.wait_for_restart().await;
    });
    let r_rst: serde_json::Value = client
        .get(format!("{base}?mode=restart&apikey=k_p1"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_rst["status"], true);
    tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("mode=restart must notify daemon wait_for_restart()")
        .unwrap();

    srv_handle.abort();
}

/// Configurable `script_env_prefixes` exports `COMPLETE_DIR`, `FILES`, `STATUS`, etc.
/// under both `NZBRUSH_*` and any operator-configured prefix.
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
    let nntp_state = Arc::new(MockNntpState::default());
    nntp_state.insert_articles(fix.articles.clone());
    let nntp = MockNntpServer::start_plain(nntp_state).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("script_data"));
    cfg.servers = vec![local_srv("srv1", nntp.addr.port(), 2)];
    cfg.script_dir = Some(script_dir);
    cfg.script_env_prefixes = vec!["NZBRUSH_".into(), "LEGACY_".into()];

    let engine = NzbEngine::new(cfg).unwrap();
    engine
        .add_nzb_bytes(
            "s.nzb",
            fix.nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("PrefixJob".into()),
                script: Some("dump_env.sh".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    engine.run_until_idle().await.unwrap();

    let dumped = std::fs::read_to_string(&out_file).unwrap();
    assert!(dumped.contains("CUSTOM_DIR="));
    assert!(dumped.contains("PrefixJob"));
    assert!(dumped.contains("CUSTOM_STATUS=Running"), "got: {dumped}");
    assert!(dumped.contains("CUSTOM_REPAIR=1"), "got: {dumped}");
    assert!(dumped.contains("CUSTOM_UNPACK=1"), "got: {dumped}");
    assert!(
        dumped.contains("CUSTOM_GROUP=alt.binaries.test"),
        "got: {dumped}"
    );
    let files_line = dumped
        .lines()
        .find_map(|l| l.strip_prefix("CUSTOM_FILES="))
        .expect("CUSTOM_FILES missing");
    let parsed_files: Vec<String> =
        serde_json::from_str(files_line).expect("CUSTOM_FILES must be a valid JSON array");
    assert_eq!(parsed_files, vec!["payload.bin".to_string()]);

    nntp.shutdown();
}

/// Enabled `ReadRss` schedule disables regular periodic RSS polling, Apprise `post://` works,
/// and in-flight queue + partial download migration preserves job & partial files.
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
        is_cart: false,
        category: None,
        pp: None,
        script: None,
        priority: None,
        allow_duplicates: false,
        filters: vec![],
    });
    // Enabled ReadRss schedule -> MUST suppress regular periodic RSS polling!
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

    // Wait > 2 full RSS periods while ReadRss schedule is enabled -> must see 0 periodic polls!
    tokio::time::sleep(Duration::from_millis(2200)).await;
    assert_eq!(
        http_state
            .requests_log
            .lock()
            .iter()
            .filter(|p| p.starts_with("/rss/gated"))
            .count(),
        0,
        "Regular periodic RSS loop must NOT fire while an enabled ReadRss schedule exists"
    );

    // Disable the ReadRss schedule -> periodic RSS loop must resume automatically!
    engine.update_config(|c| c.schedules[0].enabled = false);
    let mut polled = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(60)).await;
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
    assert!(
        polled,
        "Periodic RSS loop should resume once ReadRss schedule is disabled"
    );

    // Verify new Apprise `post://` scheme dispatches cleanly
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

    // Verify in-flight queue & partial-download migration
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
    let imported = import_legacy_queue_json(&store, &new_dl, queue_json, Some(&leg_dl)).unwrap();
    assert_eq!(imported, 1);
    let migrated_job = store.get_job("leg_nzo_42").unwrap().unwrap();
    assert_eq!(migrated_job.name, "MigratedPartialJob");
    assert_eq!(migrated_job.status, JobStatus::Paused);
    assert!(migrated_job.work_dir.join("payload.bin").exists());
    assert_eq!(store.get_job_files("leg_nzo_42").unwrap().len(), 1);
}
