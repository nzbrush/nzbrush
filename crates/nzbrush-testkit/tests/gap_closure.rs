mod common;

use common::EngineTestHarness;
use jiff::Timestamp;
use nzbrush_api::spawn_http_server;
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
use std::time::Duration;
use tempfile::TempDir;

/// Pure-Rust compressed + AES-256-CBC/PBKDF2 RAR5, compressed + AES-128-CBC/SHA-1 RAR4,
/// wrong-password pause -> right-password resume, and RAR5 Direct Unpack!
#[tokio::test]
async fn test_rar5_compressed_crypto_and_direct_unpack() {
    let tmp = TempDir::new().unwrap();
    let stage = tmp.path().join("stage");
    std::fs::create_dir_all(&stage).unwrap();

    let mut payload_a = Vec::new();
    for i in 0..400u32 {
        payload_a.extend_from_slice(
            format!("RAR5-LZ77-HUFFMAN-CRYPTO-RECORD-{i:04}-PATTERN-DATA\n").as_bytes(),
        );
    }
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

    // Submit with WRONG password first -> must pause without silent corruption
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

    // Update password to the real one & resume -> must unpack exact SHA-256 payloads!
    h_enc
        .engine
        .change_job_options(&nzo_id, None, None, None, Some("CorrectRar5Pass!".into()))
        .unwrap();
    h_enc.engine.resume_job(&nzo_id).unwrap();
    h_enc.run_until_idle().await;
    let done_job = h_enc.job(&nzo_id);
    assert_eq!(done_job.status, JobStatus::Completed);
    let final_dir = done_job.final_dir.unwrap();
    assert_eq!(
        sha256_hex(&std::fs::read(final_dir.join("movie.mkv")).unwrap()),
        expected_a_sha
    );
    assert_eq!(
        sha256_hex(&std::fs::read(final_dir.join("subs.srt")).unwrap()),
        expected_b_sha
    );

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
        .run_nzb_with_opts(
            "rar5_du.nzb",
            &du_xml,
            AddJobOptions {
                name: Some("rar5_du_release".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(du_done.status, JobStatus::Completed);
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
    let du_final = du_done.final_dir.unwrap();
    assert_eq!(
        sha256_hex(&std::fs::read(du_final.join("ep1.bin")).unwrap()),
        expected_a_sha
    );
    assert_eq!(
        sha256_hex(&std::fs::read(du_final.join("ep2.bin")).unwrap()),
        expected_b_sha
    );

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
    assert_eq!(r4_done.status, JobStatus::Completed);
    assert_eq!(
        sha256_hex(&std::fs::read(r4_done.final_dir.unwrap().join("doc.txt")).unwrap()),
        expected_a_sha
    );
}

/// Live daemon periodic RSS polling (no manual `rss_now`) AND automatic Schedule ticker firing!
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
                is_cart: false,
                category: Some("tv".into()),
                pp: None,
                script: None,
                priority: None,
                allow_duplicates: false,
                filters: vec![],
            });
            cfg.bandwidth_limit_bps = 500_000;
        })
        .build()
        .await;
    assert_eq!(h.engine.config_snapshot().bandwidth_limit_bps, 500_000);

    // Add schedule AFTER startup so startup recomputation did NOT already apply it;
    // the background schedule loop must fire it automatically!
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
    for _ in 0..70 {
        tokio::time::sleep(Duration::from_millis(50)).await;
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

    assert!(
        rss_hit,
        "Background RSS loop must poll mock feed automatically without manual rss_now"
    );
    assert!(
        sched_fired,
        "Background schedule ticker must fire due schedule and update bandwidth_limit_bps automatically"
    );
}

/// HTTP API contract fixes (`delete_nzf` with `nzf_id`, `move_nzf_bulk`, `queue&name=sort`,
/// `queue&name=speedlimit`, and real live `kbpersec` / `timeleft`).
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

    let nntp_state = Arc::new(MockNntpState::default());
    nntp_state.insert_articles(alpha_art);
    nntp_state.insert_articles(charlie_art);
    nntp_state.insert_articles(bravo_art);

    let h = EngineTestHarness::builder()
        .with_state(nntp_state)
        .server_name("srv1")
        .configure(|cfg| cfg.api_key = "test_full_key".into())
        .build()
        .await;
    h.engine.pause_global(None).await;

    let (addr, srv_handle) = spawn_http_server(Arc::clone(&h.engine), "127.0.0.1:0")
        .await
        .unwrap();
    let base = format!("http://{addr}/api");
    let client = reqwest::Client::new();

    // Enqueue Charlie, Alpha, Bravo
    h.add_nzb_with_opts(
        "charlie.nzb",
        &charlie_xml,
        AddJobOptions {
            name: Some("Charlie".into()),
            ..Default::default()
        },
    )
    .await;
    let id_a = h
        .add_nzb_with_opts(
            "alpha.nzb",
            &alpha_xml,
            AddJobOptions {
                name: Some("Alpha".into()),
                ..Default::default()
            },
        )
        .await
        .nzo_ids[0]
        .clone();
    let id_b = h
        .add_nzb_with_opts(
            "bravo.nzb",
            &bravo_xml,
            AddJobOptions {
                name: Some("Bravo".into()),
                ..Default::default()
            },
        )
        .await
        .nzo_ids[0]
        .clone();

    // 1. get_files -> delete_nzf using exact `nzf_id` returned by `get_files`!
    let files_res: serde_json::Value = client
        .get(format!("{base}?mode=get_files&value={id_a}&apikey=test_full_key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let files = files_res["files"].as_array().unwrap();
    assert_eq!(files.len(), 3);
    let second_nzf_id = files[1]["nzf_id"].as_str().unwrap().to_string();
    let third_nzf_id = files[2]["nzf_id"].as_str().unwrap().to_string();

    let del_res: serde_json::Value = client
        .get(format!(
            "{base}?mode=queue&name=delete_nzf&value={id_a}&value2={second_nzf_id}&apikey=test_full_key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_res["status"], true, "delete_nzf with nzf_id must succeed");

    let files_after: serde_json::Value = client
        .get(format!("{base}?mode=get_files&value={id_a}&apikey=test_full_key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rem = files_after["files"].as_array().unwrap();
    assert_eq!(rem.len(), 2);
    assert!(rem.iter().all(|f| f["nzf_id"].as_str() != Some(&second_nzf_id)));

    // 2. move_nzf_bulk -> move `c_third.bin` to position 0 (must return 200 + status:true)
    let move_resp = client
        .get(format!(
            "{base}?mode=move_nzf_bulk&value={id_a}&nzf_ids={third_nzf_id}&pos=0&apikey=test_full_key"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(move_resp.status(), 200);
    let move_json: serde_json::Value = move_resp.json().await.unwrap();
    assert_eq!(move_json["status"], true);
    let files_reordered: serde_json::Value = client
        .get(format!("{base}?mode=get_files&value={id_a}&apikey=test_full_key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(files_reordered["files"][0]["filename"].as_str(), Some("c_third.bin"));

    // 3. queue&name=sort -> asc and desc actually reorder queue slots!
    let sort_asc: serde_json::Value = client
        .get(format!(
            "{base}?mode=queue&name=sort&sort=name&dir=asc&apikey=test_full_key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sort_asc["status"], true);

    let q_asc: serde_json::Value = client
        .get(format!("{base}?mode=queue&apikey=test_full_key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let names_asc: Vec<&str> = q_asc["queue"]["slots"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["filename"].as_str().unwrap())
        .collect();
    assert_eq!(names_asc, vec!["Alpha", "Bravo", "Charlie"]);

    let sort_desc: serde_json::Value = client
        .get(format!(
            "{base}?mode=queue&name=sort&sort=name&dir=desc&apikey=test_full_key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sort_desc["status"], true);

    let q_desc: serde_json::Value = client
        .get(format!("{base}?mode=queue&apikey=test_full_key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let names_desc: Vec<&str> = q_desc["queue"]["slots"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["filename"].as_str().unwrap())
        .collect();
    assert_eq!(names_desc, vec!["Charlie", "Bravo", "Alpha"]);

    // 4. queue&name=speedlimit -> actually updates speedlimit and returns status:true
    let sl_res: serde_json::Value = client
        .get(format!(
            "{base}?mode=queue&name=speedlimit&value=2M&apikey=test_full_key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sl_res["status"], true);
    assert_eq!(sl_res["speedlimit"], 2 * 1024 * 1024);
    assert_eq!(h.engine.config_snapshot().bandwidth_limit_bps, 2 * 1024 * 1024);

    // 5. Live download speed & ETA: resume and download Charlie while Alpha/Bravo remain queued
    h.engine.set_speed_limit(0);
    h.engine.resume_global().await;
    h.engine.pause_job(&id_a).unwrap();
    h.engine.pause_job(&id_b).unwrap();
    h.engine.process_next_job().await.unwrap();

    let q_live: serde_json::Value = client
        .get(format!("{base}?mode=queue&apikey=test_full_key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let kbps: f64 = q_live["queue"]["kbpersec"].as_str().unwrap().parse().unwrap();
    assert!(
        kbps > 0.0,
        "Live kbpersec should be > 0 after downloading Charlie, got {kbps}"
    );
    assert_ne!(
        q_live["queue"]["timeleft"].as_str().unwrap(),
        "0:00:00",
        "Queue timeleft should be dynamically computed for remaining jobs"
    );

    srv_handle.abort();
}

/// Concurrent Download while Post-Processing runs, Zero-Reread CRC32-combine,
/// Provider Expiry Alert, and Distinct TLS Verify Levels (Minimal vs Medium) + ssl_ciphers.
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

    let nntp_state = Arc::new(MockNntpState::default());
    nntp_state.insert_articles(art1);
    nntp_state.insert_articles(art2);

    let h = EngineTestHarness::builder()
        .with_state(nntp_state)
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
    assert!(
        alerts
            .iter()
            .any(|m| m.contains("expiring_srv") && m.contains("expired")),
        "Expected expiry alert, got {alerts:?}"
    );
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
        .nzo_ids[0]
        .clone();
    let j2 = h
        .add_nzb_with_opts(
            "j2.nzb",
            &xml2,
            AddJobOptions {
                name: Some("Job2ConcurrentDL".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .nzo_ids[0]
        .clone();

    let loops = h.engine.spawn_background_loops();

    let mut job2_downloaded_while_job1_in_pp = false;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        if marker_started.exists() && !marker_finished.exists() {
            if let Some(j2_rec) = h.engine.get_job(&j2).unwrap() {
                if j2_rec.status == JobStatus::Verifying || j2_rec.status == JobStatus::Completed {
                    job2_downloaded_while_job1_in_pp = true;
                }
            }
        }
        let s1 = h.job(&j1).status;
        let s2 = h.job(&j2).status;
        if s1 == JobStatus::Completed && s2 == JobStatus::Completed {
            break;
        }
    }
    loops.abort_all();

    assert!(
        job2_downloaded_while_job1_in_pp,
        "Job 2 must finish downloading concurrently while Job 1 is still in post-processing!"
    );
    assert_eq!(
        h.engine.diagnostics().disk_bytes_read,
        0,
        "Expected 0 disk bytes re-read on finalize via GF(2) CRC32-combine!"
    );

    // Distinct TLS Verify Levels (Minimal vs Medium) and ssl_ciphers validation
    let wrong_host_certs = generate_test_tls_certs(&["wrong-host.example"]);
    let tls_srv =
        MockNntpServer::start_tls(Arc::new(MockNntpState::default()), &wrong_host_certs).await;

    let mut s_med = named_server_cfg("tls_med", tls_srv.addr.port(), 1, 0);
    s_med.ssl = true;
    s_med.ssl_verify = TlsVerifyLevel::Medium;
    s_med.custom_ca_pem = Some(wrong_host_certs.ca_pem.clone());
    assert!(
        NntpConnection::connect(&s_med, &Default::default()).await.is_err(),
        "TlsVerifyLevel::Medium must reject hostname mismatch"
    );

    let mut s_min_ok = s_med.clone();
    s_min_ok.ssl_verify = TlsVerifyLevel::Minimal;
    assert!(
        NntpConnection::connect(&s_min_ok, &Default::default()).await.is_ok(),
        "TlsVerifyLevel::Minimal with trusted CA should accept valid chain despite hostname mismatch"
    );

    let mut s_min_bad = s_min_ok.clone();
    s_min_bad.custom_ca_pem = None;
    assert!(
        NntpConnection::connect(&s_min_bad, &Default::default()).await.is_err(),
        "TlsVerifyLevel::Minimal without trusted CA must still reject untrusted certs"
    );
    tls_srv.shutdown();

    let good_certs = generate_test_tls_certs(&["127.0.0.1", "localhost"]);
    let tls_srv2 = MockNntpServer::start_tls(Arc::new(MockNntpState::default()), &good_certs).await;

    let mut s_cipher_ok = named_server_cfg("tls_c_ok", tls_srv2.addr.port(), 1, 0);
    s_cipher_ok.ssl = true;
    s_cipher_ok.ssl_verify = TlsVerifyLevel::Strict;
    s_cipher_ok.custom_ca_pem = Some(good_certs.ca_pem.clone());
    s_cipher_ok.ssl_ciphers = "TLS_AES_256_GCM_SHA384".into();
    assert!(
        NntpConnection::connect(&s_cipher_ok, &Default::default()).await.is_ok(),
        "Valid ssl_ciphers should connect cleanly"
    );

    let mut s_cipher_bad = s_cipher_ok.clone();
    s_cipher_bad.ssl_ciphers = "BOGUS_UNSUPPORTED_CIPHER_SUITE".into();
    assert!(
        NntpConnection::connect(&s_cipher_bad, &Default::default()).await.is_err(),
        "Unsupported ssl_ciphers must fail explicitly"
    );
}

/// SMTP STARTTLS, SMTP Implicit TLS, Apprise multi-URL dispatcher with failure isolation.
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

    let mut cfg = Config::with_base_dir(tmp.path().join("notify_data"));
    cfg.notifications = vec![
        NotificationChannel {
            name: "smtp_starttls".into(),
            enabled: true,
            kind: NotificationChannelKind::Smtp {
                host: "127.0.0.1".into(),
                port: smtp_starttls.addr.port(),
                username: "u".into(),
                password: "p".into(),
                from: "nzbrush@local".into(),
                to: vec!["admin@local".into()],
                template: Some("STARTTLS:{title}".into()),
                tls_mode: SmtpTlsMode::StartTls,
                custom_ca_pem: Some(certs1.ca_pem),
            },
            events: vec![NotifyEvent::Complete],
            categories: vec![],
        },
        NotificationChannel {
            name: "smtp_implicit".into(),
            enabled: true,
            kind: NotificationChannelKind::Smtp {
                host: "127.0.0.1".into(),
                port: smtp_implicit.addr.port(),
                username: String::new(),
                password: String::new(),
                from: "nzbrush@local".into(),
                to: vec!["ops@local".into()],
                template: Some("IMPLICIT:{title}".into()),
                tls_mode: SmtpTlsMode::ImplicitTls,
                custom_ca_pem: Some(certs2.ca_pem),
            },
            events: vec![NotifyEvent::Complete],
            categories: vec![],
        },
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

    assert_eq!(st_starttls.tls_handshakes.load(Ordering::SeqCst), 1);
    assert_eq!(st_implicit.tls_handshakes.load(Ordering::SeqCst), 1);
    assert!(st_starttls.emails.lock()[0].used_tls);
    assert!(st_implicit.emails.lock()[0].used_tls);
    assert!(
        recs.iter().any(|r| r.channel == "smtp_starttls" && r.success),
        "STARTTLS record: {recs:?}"
    );
    assert!(
        recs.iter().any(|r| r.channel == "smtp_implicit" && r.success),
        "ImplicitTLS record: {recs:?}"
    );
    assert_eq!(http_state.webhooks_received.lock().len(), 1);
    assert_eq!(http_state.webhooks_received.lock()[0]["title"], "BuildFinished");
}

/// Upgraded Web UI controls, Live Server & Category management APIs,
/// and Full INI (RSS + schedules + notifications) + History JSON Migration.
#[tokio::test]
async fn test_webui_live_management_and_full_migration() {
    let h = EngineTestHarness::builder()
        .no_primary_server()
        .configure(|cfg| cfg.api_key = "ui_secret".into())
        .build()
        .await;
    let (addr, srv_handle) = spawn_http_server(Arc::clone(&h.engine), "127.0.0.1:0")
        .await
        .unwrap();
    let client = reqwest::Client::new();

    // 1. Web UI contains interactive Upload, URL, Indexer Search, Providers & Categories controls
    let html = client
        .get(format!("http://{addr}/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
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
        assert!(html.contains(needle), "Web UI missing expected control '{needle}'");
    }

    // 2. Live set_server / set_category / get_config / del_category / del_server roundtrip
    let api = format!("http://{addr}/api");
    let r1: serde_json::Value = client
        .get(format!(
            "{api}?mode=set_server&name=new_prov&host=news.example.test&port=563&connections=12&ssl=1&ssl_verify=3&expire_date=2027-06-01&apikey=ui_secret"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r1["status"], true);

    let r2: serde_json::Value = client
        .get(format!(
            "{api}?mode=set_category&name=anime&dir=AnimeDir&pp=3&groups=alt.binaries.anime&apikey=ui_secret"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r2["status"], true);

    let cfg_res: serde_json::Value = client
        .get(format!("{api}?mode=get_config&apikey=ui_secret"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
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

    let del_cat: serde_json::Value = client
        .get(format!("{api}?mode=del_category&name=anime&apikey=ui_secret"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_cat["status"], true);

    let del_srv: serde_json::Value = client
        .get(format!("{api}?mode=del_server&name=new_prov&apikey=ui_secret"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_srv["status"], true);

    srv_handle.abort();

    // 3. Full legacy INI migration (RSS + Schedules + Notifications) + History JSON migration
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
    assert_eq!(migrated_cfg.servers[0].expire_date.as_deref(), Some("2028-12-31"));
    assert_eq!(report.imported_rss_feeds.len(), 1);
    assert_eq!(migrated_cfg.rss_feeds[0].name, "TVFeed");
    assert_eq!(migrated_cfg.rss_feeds[0].filters.len(), 1);
    assert_eq!(report.imported_schedules, 2);
    assert!(
        report.imported_notifications.len() >= 3,
        "Expected SMTP + Apprise + Script notification channels imported, got {:?}",
        report.imported_notifications
    );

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
    let count = import_legacy_history_json(&hist_store, legacy_history_json).unwrap();
    assert_eq!(count, 2);
    let stored = hist_store.list_history(false, false, None, None).unwrap();
    assert_eq!(stored.len(), 2);
    assert!(stored
        .iter()
        .any(|h| h.nzo_id == "legacy_nzo_001" && h.status == "Completed"));
    assert!(stored
        .iter()
        .any(|h| h.nzo_id == "legacy_nzo_002" && h.status == "Failed"));
}
