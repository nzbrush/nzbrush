use crate::common::{assert_job_completed_file_sha, EngineTestHarness};
use jiff::Timestamp;
use nzbrush_core::config::{
    Config, EncryptedArchivePolicy, NotificationChannel, NotificationChannelKind, NotifyEvent,
    PostProcessLevel, RssFeedConfig, ScheduleAction, ScheduleItem, SmtpTlsMode, TlsVerifyLevel,
};
use nzbrush_core::migrate::{import_legacy_history_json, import_legacy_ini};
use nzbrush_core::rar::{create_rar4_volumes_real, create_rar5_volumes};
use nzbrush_core::schedule::local_timezone;
use nzbrush_core::state::{JobStatus, StateStore};
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use nzbrush_nntp::client::NntpConnection;
use nzbrush_testkit::fixtures::{
    build_nzb_from_paths, build_nzb_simple, deterministic_bytes, named_server_cfg, sha256_hex,
};
use nzbrush_testkit::mock_http::{MockHttpReply, MockHttpServer, MockHttpState};
use nzbrush_testkit::mock_nntp::{generate_test_tls_certs, MockNntpServer, MockNntpState};
use nzbrush_testkit::mock_smtp::{MockSmtpServer, MockSmtpState};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tempfile::TempDir;

#[tokio::test]
async fn test_rar5_compressed_crypto_and_direct_unpack() {
    let tmp = TempDir::new().unwrap();
    let stage = tmp.path().join("stage");
    std::fs::create_dir_all(&stage).unwrap();

    let payload_a: Vec<u8> = (0..400u32)
        .flat_map(|i| format!("RAR5-LZ77-HUFFMAN-CRYPTO-RECORD-{i:04}-PATTERN-DATA\n").into_bytes())
        .collect();
    let payload_b = deterministic_bytes(8192, 77);
    let expected_a_sha = sha256_hex(&payload_a);
    let expected_b_sha = sha256_hex(&payload_b);

    // 1A. Compressed + AES-256-CBC/PBKDF2 multi-volume RAR5
    let rar5_enc_vols = create_rar5_volumes(
        &[("movie.mkv", &payload_a), ("subs.srt", &payload_b)],
        &stage.join("rar5_enc"),
        &["release.part1.rar".into(), "release.part2.rar".into()],
        true,
        Some("CorrectRar5Pass!"),
    )
    .unwrap();
    let (enc_xml, enc_articles) = build_nzb_from_paths("rar5_enc_job", &rar5_enc_vols, 8192);

    let h_enc = EngineTestHarness::builder()
        .articles(enc_articles)
        .server_name("srv1")
        .configure(|cfg| {
            cfg.direct_unpack = false;
            cfg.pause_on_pwrar = EncryptedArchivePolicy::Pause;
        })
        .build()
        .await;

    let (nzo_id, paused_job) = h_enc
        .run_nzb_with_opts(
            "rar5_enc.nzb",
            &enc_xml,
            AddJobOptions {
                name: Some("rar5_enc_release".into()),
                password: Some("WrongPass".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(paused_job.status, JobStatus::Paused);

    h_enc
        .engine
        .change_job_options(&nzo_id, None, None, None, Some("CorrectRar5Pass!".into()))
        .unwrap();
    h_enc.engine.resume_job(&nzo_id).unwrap();
    h_enc.run_until_idle().await;
    let done_job = h_enc.job(&nzo_id);
    assert_job_completed_file_sha(&done_job, "movie.mkv", &expected_a_sha);
    assert_job_completed_file_sha(&done_job, "subs.srt", &expected_b_sha);

    // 1B. Unencrypted compressed RAR5 Direct Unpack
    let rar5_du_vols = create_rar5_volumes(
        &[("ep1.bin", &payload_a), ("ep2.bin", &payload_b)],
        &stage.join("rar5_du"),
        &["show.part1.rar".into(), "show.part2.rar".into()],
        true,
        None,
    )
    .unwrap();
    let (du_xml, du_articles) = build_nzb_from_paths("rar5_du_job", &rar5_du_vols, 65536);

    let h_du = EngineTestHarness::builder()
        .articles(du_articles)
        .server_name("srv1")
        .configure(|cfg| cfg.direct_unpack = true)
        .build()
        .await;
    let (_, du_done) = h_du
        .run_named_nzb(
            "rar5_du.nzb",
            &du_xml,
            "rar5_du_release",
            PostProcessLevel::Delete,
        )
        .await;
    assert!(
        du_done.stage_log.iter().any(|s| {
            s.name.to_ascii_lowercase().contains("unpack")
                && s.actions
                    .iter()
                    .any(|a| a.to_ascii_lowercase().contains("direct"))
        }),
        "expected Direct Unpack stage entry in {:?}",
        du_done.stage_log
    );
    assert_job_completed_file_sha(&du_done, "ep1.bin", &expected_a_sha);
    assert_job_completed_file_sha(&du_done, "ep2.bin", &expected_b_sha);

    // 1C. Compressed + Real AES-128-CBC/SHA-1 RAR4 multi-volume
    let rar4_vols = create_rar4_volumes_real(
        &[("doc.txt", &payload_a)],
        &stage.join("rar4_enc"),
        &["pack.part1.rar".into(), "pack.part2.rar".into()],
        true,
        Some("Rar4Secret#99"),
    )
    .unwrap();
    let (r4_xml, r4_articles) = build_nzb_from_paths("rar4_enc_job", &rar4_vols, 16384);
    h_du.state.insert_articles(r4_articles);

    let (_, r4_done) = h_du
        .run_nzb_with_opts(
            "rar4_enc.nzb",
            &r4_xml,
            AddJobOptions {
                name: Some("rar4_enc_release".into()),
                password: Some("Rar4Secret#99".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await;
    assert_job_completed_file_sha(&r4_done, "doc.txt", &expected_a_sha);
}

#[tokio::test]
async fn test_daemon_periodic_rss_and_schedule_loops() {
    let http_state = Arc::new(MockHttpState::default());
    let rss_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>AutoFeed</title>
  <item>
    <title>Episode.S01E01.1080p</title>
    <guid>auto-guid-1</guid>
    <link>http://127.0.0.1/none.nzb</link>
  </item>
</channel></rss>"#;
    http_state.set_sticky(
        "/rss/auto",
        MockHttpReply::ok("application/rss+xml", rss_xml.as_bytes().to_vec()),
    );
    let http_srv = MockHttpServer::start(http_state.clone()).await;
    let rss_url = http_srv.url("/rss/auto");

    let now = local_timezone().to_datetime(Timestamp::now());
    let weekday_num = now.weekday().to_monday_one_offset() as u8;

    let h = EngineTestHarness::builder()
        .no_primary_server()
        .configure(move |cfg| {
            cfg.rss_rate_secs = Some(1);
            cfg.schedule_poll_ms = 50;
            cfg.rss_feeds.push(RssFeedConfig {
                name: "auto_feed".into(),
                uri: rss_url,
                uris: Vec::new(),
                enabled: true,
                dupe_by_media: false,
                dupe_score: 0,
                poll_minutes: 0,
                download_initial: false,
                category_source: Default::default(),
                is_cart: false,
                category: Some("tv".into()),
                pp: None,
                script: None,
                priority: None,
                cert_verification: true,
                feed_script: None,
                allow_duplicates: false,
                filters: vec![],
            });
            cfg.bandwidth_limit_bps = 500_000;
        })
        .build()
        .await;
    assert_eq!(h.engine.config_snapshot().bandwidth_limit_bps, 500_000);

    h.engine.update_config(|c| {
        c.schedules.push(ScheduleItem {
            id: "live_speed_cap".into(),
            enabled: true,
            days: vec![weekday_num],
            hour: now.hour() as u8,
            minute: now.minute() as u8,
            action: ScheduleAction::SpeedLimit { bps: 123_456 },
            priority: 10,
        });
    });

    let loops = h.engine.spawn_background_loops();

    let mut rss_hit = false;
    let mut sched_fired = false;
    let wait = nzbrush_test_support::Poll::within(std::time::Duration::from_millis(3500));
    while !wait.expired() {
        wait.retry().await;
        if http_state
            .requests_log
            .lock()
            .iter()
            .any(|p| p.starts_with("/rss/auto"))
        {
            rss_hit = true;
        }
        if h.engine.config_snapshot().bandwidth_limit_bps == 123_456 {
            sched_fired = true;
        }
        if rss_hit && sched_fired {
            break;
        }
    }

    loops.abort_all();
    assert!(rss_hit);
    assert!(sched_fired);
}

#[tokio::test]
async fn test_api_delete_nzf_move_bulk_sort_speedlimit_and_live_metrics() {
    let f1 = deterministic_bytes(32 * 1024, 1);
    let f2 = deterministic_bytes(32 * 1024, 2);
    let f3 = deterministic_bytes(32 * 1024, 3);
    let (alpha_xml, alpha_art) = build_nzb_simple(
        "alpha",
        &[
            ("a_first.bin", &f1),
            ("b_second.bin", &f2),
            ("c_third.bin", &f3),
        ],
        8192,
    );
    let (charlie_xml, charlie_art) = build_nzb_simple("charlie", &[("c.bin", &f1)], 8192);
    let (bravo_xml, bravo_art) = build_nzb_simple("bravo", &[("b.bin", &f1)], 8192);

    let h = EngineTestHarness::builder()
        .articles(alpha_art)
        .articles(charlie_art)
        .articles(bravo_art)
        .server_name("srv1")
        .configure(|cfg| cfg.api_key = "test_full_key".into())
        .build()
        .await;
    h.engine.pause_global(None).await;
    let api = h.spawn_api("test_full_key").await;

    let mut job_ids = Vec::new();
    for (fname, xml, name) in [
        ("charlie.nzb", &charlie_xml, "Charlie"),
        ("alpha.nzb", &alpha_xml, "Alpha"),
        ("bravo.nzb", &bravo_xml, "Bravo"),
    ] {
        job_ids.push(
            h.add_nzb_with_opts(
                fname,
                xml,
                AddJobOptions {
                    name: Some(name.into()),
                    ..Default::default()
                },
            )
            .await
            .nzo_ids
            .remove(0),
        );
    }
    let (id_a, id_b) = (&job_ids[1], &job_ids[2]);

    // 1. get_files -> delete_nzf using exact `nzf_id`
    let files_res = api.get_json(&format!("mode=get_files&value={id_a}")).await;
    let files = files_res["files"].as_array().unwrap();
    assert_eq!(files.len(), 3);
    let second_nzf_id = files[1]["nzf_id"].as_str().unwrap().to_string();
    let third_nzf_id = files[2]["nzf_id"].as_str().unwrap().to_string();

    let del_res = api
        .get_json(&format!(
            "mode=queue&name=delete_nzf&value={id_a}&value2={second_nzf_id}"
        ))
        .await;
    assert_eq!(del_res["status"], true);

    let files_after = api.get_json(&format!("mode=get_files&value={id_a}")).await;
    let rem = files_after["files"].as_array().unwrap();
    assert_eq!(rem.len(), 2);
    assert!(rem
        .iter()
        .all(|f| f["nzf_id"].as_str() != Some(&second_nzf_id)));

    // 2. move_nzf_bulk -> move `c_third.bin` to position 0
    let move_resp = api
        .client
        .get(api.api_url(&format!(
            "mode=move_nzf_bulk&value={id_a}&nzf_ids={third_nzf_id}&pos=0"
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(move_resp.status(), 200);
    let move_json: serde_json::Value = move_resp.json().await.unwrap();
    assert_eq!(move_json["status"], true);
    let files_reordered = api.get_json(&format!("mode=get_files&value={id_a}")).await;
    assert_eq!(
        files_reordered["files"][0]["filename"].as_str(),
        Some("c_third.bin")
    );

    // 3. queue&name=sort -> asc and desc reorder queue slots
    for (dir_param, expected_names) in [
        ("asc", ["Alpha", "Bravo", "Charlie"]),
        ("desc", ["Charlie", "Bravo", "Alpha"]),
    ] {
        let sort_res = api
            .get_json(&format!("mode=queue&name=sort&sort=name&dir={dir_param}"))
            .await;
        assert_eq!(sort_res["status"], true);
        let q = api.get_json("mode=queue").await;
        let names: Vec<&str> = q["queue"]["slots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["filename"].as_str().unwrap())
            .collect();
        assert_eq!(names, expected_names);
    }

    // 4. queue&name=speedlimit -> updates speedlimit and returns status:true
    let sl_res = api.get_json("mode=queue&name=speedlimit&value=2M").await;
    assert_eq!(sl_res["status"], true);
    assert_eq!(sl_res["speedlimit"], 2 * 1024 * 1024);
    assert_eq!(
        h.engine.config_snapshot().bandwidth_limit_bps,
        2 * 1024 * 1024
    );

    // 5. Live download speed & ETA: resume and download Charlie while Alpha/Bravo remain queued
    h.engine.set_speed_limit(0);
    h.engine.resume_global().await;
    h.engine.pause_job(id_a).unwrap();
    h.engine.pause_job(id_b).unwrap();
    h.engine.process_next_job().await.unwrap();

    let q_live = api.get_json("mode=queue").await;
    let kbps: f64 = q_live["queue"]["kbpersec"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(kbps > 0.0, "got {kbps}");
    assert_ne!(q_live["queue"]["timeleft"].as_str().unwrap(), "0:00:00");

    api.shutdown();
}

#[tokio::test]
async fn test_concurrency_zero_reread_expiry_and_tls_levels() {
    let tmp = TempDir::new().unwrap();
    let script_dir = tmp.path().join("scripts");
    std::fs::create_dir_all(&script_dir).unwrap();
    let marker_started = tmp.path().join("pp_started.marker");
    let marker_finished = tmp.path().join("pp_finished.marker");

    let slow_script = script_dir.join("slow_pp.sh");
    std::fs::write(
        &slow_script,
        format!(
            "#!/bin/sh\ntouch \"{}\"\nsleep 0.7\ntouch \"{}\"\nexit 0\n",
            marker_started.display(),
            marker_finished.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&slow_script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let data1 = deterministic_bytes(24 * 1024, 11);
    let data2 = deterministic_bytes(24 * 1024, 22);
    let (xml1, art1) = build_nzb_simple("job1_slow_pp", &[("f1.bin", &data1)], 8192);
    let (xml2, art2) = build_nzb_simple("job2_fast_dl", &[("f2.bin", &data2)], 8192);

    let h = EngineTestHarness::builder()
        .articles(art1)
        .articles(art2)
        .server_name("expiring_srv")
        .primary_server_cfg(|s| s.expire_date = Some("2020-01-01".into()))
        .direct_write(true)
        .configure(move |cfg| {
            cfg.script_dir = Some(script_dir);
            cfg.max_inflight_articles = 4;
            cfg.max_open_file_handles = 4;
        })
        .build()
        .await;

    let alerts = h.engine.check_and_notify_server_expiries().await;
    assert!(alerts
        .iter()
        .any(|m| m.contains("expiring_srv") && m.contains("expired")));
    assert!(!h.engine.diagnostics().expiry_warnings.is_empty());

    let j1 = h
        .add_nzb_with_opts(
            "j1.nzb",
            &xml1,
            AddJobOptions {
                name: Some("Job1SlowPP".into()),
                script: Some("slow_pp.sh".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .nzo_ids
        .remove(0);
    let j2 = h
        .add_named_nzb(
            "j2.nzb",
            &xml2,
            "Job2ConcurrentDL",
            PostProcessLevel::Delete,
        )
        .await;

    let loops = h.engine.spawn_background_loops();

    let mut job2_downloaded_while_job1_in_pp = false;
    let wait = nzbrush_test_support::Poll::within(std::time::Duration::from_millis(2500));
    while !wait.expired() {
        wait.retry().await;
        if marker_started.exists()
            && !marker_finished.exists()
            && h.engine
                .get_job(&j2)
                .unwrap()
                .is_some_and(|r| matches!(r.status, JobStatus::Verifying | JobStatus::Completed))
        {
            job2_downloaded_while_job1_in_pp = true;
        }
        if h.job(&j1).status == JobStatus::Completed && h.job(&j2).status == JobStatus::Completed {
            break;
        }
    }
    loops.abort_all();

    assert!(job2_downloaded_while_job1_in_pp);
    assert_eq!(h.engine.diagnostics().disk_bytes_read, 0);

    // Distinct TLS Verify Levels (Minimal vs Medium) and ssl_ciphers validation
    let wrong_host_certs = generate_test_tls_certs(&["wrong-host.example"]);
    let tls_srv =
        MockNntpServer::start_tls(Arc::new(MockNntpState::default()), &wrong_host_certs).await;

    for (level, ca_pem, expect_ok) in [
        (
            TlsVerifyLevel::Medium,
            Some(wrong_host_certs.ca_pem.clone()),
            false,
        ),
        (
            TlsVerifyLevel::Minimal,
            Some(wrong_host_certs.ca_pem.clone()),
            true,
        ),
        (TlsVerifyLevel::Minimal, None, false),
    ] {
        let mut s = named_server_cfg("tls_verify", tls_srv.addr.port(), 1, 0);
        s.ssl = true;
        s.ssl_verify = level;
        s.custom_ca_pem = ca_pem;
        assert_eq!(
            NntpConnection::connect(&s, &Default::default())
                .await
                .is_ok(),
            expect_ok
        );
    }
    tls_srv.shutdown();

    let good_certs = generate_test_tls_certs(&["127.0.0.1", "localhost"]);
    let tls_srv2 = MockNntpServer::start_tls(Arc::new(MockNntpState::default()), &good_certs).await;

    for (ciphers, expect_ok) in [
        ("TLS_AES_256_GCM_SHA384", true),
        ("BOGUS_UNSUPPORTED_CIPHER_SUITE", false),
    ] {
        let mut s = named_server_cfg("tls_ciphers", tls_srv2.addr.port(), 1, 0);
        s.ssl = true;
        s.ssl_verify = TlsVerifyLevel::Strict;
        s.custom_ca_pem = Some(good_certs.ca_pem.clone());
        s.ssl_ciphers = ciphers.into();
        assert_eq!(
            NntpConnection::connect(&s, &Default::default())
                .await
                .is_ok(),
            expect_ok
        );
    }
}

#[tokio::test]
async fn test_smtp_tls_apprise_and_desktop_notifications() {
    let tmp = TempDir::new().unwrap();
    let certs1 = generate_test_tls_certs(&["127.0.0.1", "localhost"]);
    let certs2 = generate_test_tls_certs(&["127.0.0.1", "localhost"]);

    let st_starttls = Arc::new(MockSmtpState::default());
    let smtp_starttls = MockSmtpServer::start_starttls(st_starttls.clone(), &certs1).await;

    let st_implicit = Arc::new(MockSmtpState::default());
    let smtp_implicit = MockSmtpServer::start_implicit_tls(st_implicit.clone(), &certs2).await;

    let http_state = Arc::new(MockHttpState::default());
    let http_srv = MockHttpServer::start(http_state.clone()).await;

    let smtp_chan = |name: &str,
                     port: u16,
                     user: &str,
                     pass: &str,
                     to: &str,
                     tmpl: &str,
                     tls_mode: SmtpTlsMode,
                     ca_pem: String| NotificationChannel {
        name: name.into(),
        enabled: true,
        kind: NotificationChannelKind::Smtp {
            host: "127.0.0.1".into(),
            port,
            username: user.into(),
            password: pass.into(),
            from: "nzbrush@local".into(),
            to: vec![to.into()],
            template: Some(tmpl.into()),
            tls_mode,
            custom_ca_pem: Some(ca_pem),
        },
        events: vec![NotifyEvent::Complete],
        categories: vec![],
    };

    let mut cfg = Config::with_base_dir(tmp.path().join("notify_data"));
    cfg.notifications = vec![
        smtp_chan(
            "smtp_starttls",
            smtp_starttls.addr.port(),
            "u",
            "p",
            "admin@local",
            "STARTTLS:{title}",
            SmtpTlsMode::StartTls,
            certs1.ca_pem,
        ),
        smtp_chan(
            "smtp_implicit",
            smtp_implicit.addr.port(),
            "",
            "",
            "ops@local",
            "IMPLICIT:{title}",
            SmtpTlsMode::ImplicitTls,
            certs2.ca_pem,
        ),
        NotificationChannel {
            name: "apprise_multi".into(),
            enabled: true,
            kind: NotificationChannelKind::Apprise {
                urls: vec![
                    format!("json://127.0.0.1:{}/webhook", http_srv.addr.port()),
                    "json://127.0.0.1:1/unreachable".into(),
                ],
            },
            events: vec![NotifyEvent::Complete],
            categories: vec![],
        },
    ];

    let engine = NzbEngine::new(cfg.clone()).unwrap();
    let recs = engine
        .notifier
        .dispatch(
            &cfg,
            NotifyEvent::Complete,
            "BuildFinished",
            "All good",
            Some("tv"),
            Some("nzo_test_1"),
        )
        .await;

    for (chan, st) in [
        ("smtp_starttls", &st_starttls),
        ("smtp_implicit", &st_implicit),
    ] {
        assert_eq!(st.tls_handshakes.load(Ordering::SeqCst), 1);
        assert!(st.emails.lock()[0].used_tls);
        assert!(recs.iter().any(|r| r.channel == chan && r.success));
    }
    assert_eq!(http_state.webhooks_received.lock().len(), 1);
    assert_eq!(
        http_state.webhooks_received.lock()[0]["title"],
        "BuildFinished"
    );
}

#[tokio::test]
async fn test_webui_live_management_and_full_migration() {
    let h = EngineTestHarness::builder()
        .no_primary_server()
        .configure(|cfg| cfg.api_key = "ui_secret".into())
        .build()
        .await;
    let api = h.spawn_api("ui_secret").await;

    let mut html = api.get_path("/").await.text().await.unwrap();
    // Controls live in external, versioned bundles. Inspect what the page
    // actually loads rather than expecting script strings in the HTML.
    for asset in ["views-main.js", "views-config.js"] {
        let prefix = format!("/ui/js/{asset}?v=");
        let url = html.split('"').find(|s| s.starts_with(&prefix)).unwrap();
        let script = api
            .get_path(url)
            .await
            .error_for_status()
            .unwrap()
            .text()
            .await
            .unwrap();
        html.push_str(&script);
    }
    for needle in [
        "mode=addfile",
        "mode=addurl",
        "mode=search_indexers",
        "mode=set_server",
        "mode=set_category",
        "mode=move_nzf_bulk",
        "speedlimit",
        "stat-speed",
        "stat-eta",
    ] {
        assert!(
            html.contains(needle),
            "Web UI missing expected control '{needle}'"
        );
    }

    assert_eq!(
        api.get_json(
            "mode=set_server&name=new_prov&host=news.example.test&port=563&connections=12&ssl=1&ssl_verify=3&expire_date=2027-06-01"
        )
        .await["status"],
        true
    );
    assert_eq!(
        api.get_json("mode=set_category&name=anime&dir=AnimeDir&pp=3&groups=alt.binaries.anime")
            .await["status"],
        true
    );

    let cfg_res = api.get_json("mode=get_config").await;
    assert!(cfg_res["config"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["name"] == "new_prov"
            && s["ssl_verify"] == 3
            && s["expire_date"] == "2027-06-01"));
    assert!(cfg_res["config"]["categories"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["name"] == "anime" && c["dir"] == "AnimeDir"));

    assert_eq!(
        api.get_json("mode=del_category&name=anime").await["status"],
        true
    );
    assert_eq!(
        api.get_json("mode=del_server&name=new_prov").await["status"],
        true
    );
    api.shutdown();

    let legacy_ini = r#"
[misc]
api_key = migrated_api
nzb_key = migrated_nzb
download_dir = incomplete
complete_dir = complete
bandwidth_max = 10M
rss_rate = 15
email_endjob = 1
email_server = smtp.example.local:587
email_from = bot@example.local
email_to = ops@example.local, dev@example.local
email_account = smtpuser
email_pwd = smtppass
schedules = 0 22 * speedlimit 500K, 30 7 12345 resume

[servers]
[[primary.news.local]]
name = primary.news.local
host = primary.news.local
port = 563
connections = 10
ssl = 1
ssl_verify = 3
ssl_ciphers = TLS_AES_256_GCM_SHA384
expire_date = 2028-12-31
enable = 1

[categories]
[[movies]]
name = movies
dir = Movies
pp = 3
priority = 1

[rss]
[[TVFeed]]
uri = https://indexer.local/rss?t=5000
cat = tv
enable = 1
filter0 = tv, 3, -100, Default, A, *1080p*, 1, 100M, 5G

[apprise]
apprise_enable = 1
apprise_urls = json://127.0.0.1:9000/hook, ntfy://ntfy.local/alerts

[nscript]
nscript_enable = 1
nscript_script = notify_hook.sh
"#;
    let (migrated_cfg, report) =
        import_legacy_ini(legacy_ini, h.dir.path().join("mig_data")).unwrap();
    assert_eq!(migrated_cfg.api_key, "migrated_api");
    assert_eq!(migrated_cfg.rss_rate_mins, 15);
    assert_eq!(report.imported_servers.len(), 1);
    assert_eq!(migrated_cfg.servers[0].ssl_verify, TlsVerifyLevel::Strict);
    assert_eq!(
        migrated_cfg.servers[0].expire_date.as_deref(),
        Some("2028-12-31")
    );
    assert_eq!(report.imported_rss_feeds.len(), 1);
    assert_eq!(migrated_cfg.rss_feeds[0].name, "TVFeed");
    assert_eq!(migrated_cfg.rss_feeds[0].filters.len(), 1);
    assert_eq!(report.imported_schedules, 2);
    assert!(report.imported_notifications.len() >= 3);

    let hist_store = StateStore::open(h.dir.path().join("mig_hist.db")).unwrap();
    let legacy_history_json = r#"{
      "history": {
        "slots": [
          {
            "nzo_id": "legacy_nzo_001",
            "name": "Migrated.Movie.2025",
            "nzb_name": "Migrated.Movie.2025.nzb",
            "category": "movies",
            "status": "Completed",
            "bytes": 104857600,
            "storage": "/data/Movies/Migrated.Movie.2025",
            "completed": 1735689600,
            "download_time": 42,
            "postproc_time": 8
          },
          {
            "nzo_id": "legacy_nzo_002",
            "name": "Failed.Release",
            "category": "tv",
            "status": "Failed",
            "fail_message": "Missing articles",
            "bytes": 2048
          }
        ]
      }
    }"#;
    assert_eq!(
        import_legacy_history_json(&hist_store, legacy_history_json).unwrap(),
        2
    );
    let stored = hist_store.list_history(false, false, None, None).unwrap();
    assert_eq!(stored.len(), 2);
    assert!(stored
        .iter()
        .any(|h| h.nzo_id == "legacy_nzo_001" && h.status == "Completed"));
    assert!(stored
        .iter()
        .any(|h| h.nzo_id == "legacy_nzo_002" && h.status == "Failed"));
}
