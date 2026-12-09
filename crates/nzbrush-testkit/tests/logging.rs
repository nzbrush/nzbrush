use jiff::tz::Offset;
use jiff::{SignedDuration, Timestamp};
use nzbrush_core::archive::create_rar4_volumes;
use nzbrush_core::config::{
    CategoryConfig, Config, LogFormat, LoggingConfig, PostProcessLevel, ServerConfig,
};
use nzbrush_core::logging::{init_global_logging, ConsoleSink, LogQuery, LOG_FILE_NAME};
use nzbrush_core::nzb::NzbMeta;
use nzbrush_core::par2::create_par2_set;
use nzbrush_core::state::JobStatus;
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use nzbrush_testkit::fixtures::{build_nzb_for_files, zip_entries};
use nzbrush_testkit::mock_nntp::{MockNntpServer, MockNntpState};
use std::sync::Arc;
use tempfile::tempdir;

fn local_server(name: &str, addr: std::net::SocketAddr) -> ServerConfig {
    ServerConfig {
        name: name.into(),
        display_name: name.into(),
        host: addr.ip().to_string(),
        port: addr.port(),
        connections: 2,
        priority: 0,
        timeout_secs: 5,
        ..ServerConfig::default()
    }
}

/// End-to-end verification of Phase 1 unified logging:
/// 1. Happy-path job emits complete `nzo_id`-scoped logs (ingest, download + per-server stats,
///    PAR2 verify, RAR unpack, publish, Completed) + persistent `Download` stage in `stage_log`
///    + rotating `nzbrush.log` on disk with zero password/secret leaks.
/// 2. Broken job with partial PAR2 recovery volume (segment 1 ok, trailing segments 430) can be
///    fully root-caused from `nzo_id`-scoped logs alone without inspecting SQLite or the `.nzb`.
/// 3. Runtime `set_log_level` hot-reloads tracing filters and `apply_logging_config` switches
///    on-disk output to JSON live.
#[tokio::test]
async fn test_e2e_unified_logging_diagnosis_rotation_and_hot_reload() {
    let dir = tempdir().unwrap();
    let src_dir = tempdir().unwrap();

    // ── Prepare Scenario A: intact multi-volume RAR4 + PAR2 set ──
    let payload: Vec<u8> = (0..12_288).map(|i| ((i * 31 + 17) % 256) as u8).collect();
    let rar_vols = create_rar4_volumes(
        &[("episode.mkv", &payload)],
        src_dir.path(),
        &["show.part01.rar".into(), "show.part02.rar".into()],
        None,
    )
    .unwrap();
    let par2_files = create_par2_set(&rar_vols, src_dir.path(), "show", 1024, &[(0, 2)]).unwrap();

    let mut ok_entries: Vec<(String, Vec<u8>)> = Vec::new();
    for p in rar_vols.iter().chain(par2_files.iter()) {
        ok_entries.push((
            p.file_name().unwrap().to_string_lossy().into_owned(),
            std::fs::read(p).unwrap(),
        ));
    }
    let ok_refs: Vec<(&str, &[u8])> = ok_entries
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let (ok_xml, ok_articles) = build_nzb_for_files(
        "show_release",
        &ok_refs,
        2048,
        NzbMeta {
            category: Some("tv".into()),
            ..NzbMeta::default()
        },
        "alt.binaries.tv",
        1_700_000_000,
    );

    // ── Prepare Scenario B: damaged RAR + PAR2 recovery volume missing trailing segments (430) ──
    let fail_src = tempdir().unwrap();
    let fail_payload: Vec<u8> = (0..16_384).map(|i| ((i * 19 + 5) % 256) as u8).collect();
    let fail_rar = create_rar4_volumes(
        &[("movie.mkv", &fail_payload)],
        fail_src.path(),
        &["broken.part01.rar".into(), "broken.part02.rar".into()],
        None,
    )
    .unwrap();
    let fail_par2 = create_par2_set(&fail_rar, fail_src.path(), "broken", 1024, &[(0, 4)]).unwrap();

    let mut fail_entries: Vec<(String, Vec<u8>)> = Vec::new();
    for p in fail_rar.iter().chain(fail_par2.iter()) {
        fail_entries.push((
            p.file_name().unwrap().to_string_lossy().into_owned(),
            std::fs::read(p).unwrap(),
        ));
    }
    let fail_refs: Vec<(&str, &[u8])> = fail_entries
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    // Use 1024-byte segments so recovery vol has multiple segments; drop 1 segment from part02.rar
    // AND drop segments 2..N of the recovery volume so segment 1 lands on disk (partial volume, 0 usable slices).
    let (fail_xml, mut fail_articles) = build_nzb_for_files(
        "broken_release",
        &fail_refs,
        1024,
        NzbMeta::default(),
        "alt.binaries.movies",
        1_700_000_000,
    );
    let parsed_fail = nzbrush_core::nzb::parse_nzb(fail_xml.as_bytes(), false).unwrap();
    let mut dropped_data_seg = false;
    let mut vol_name_expected = String::new();
    for f in &parsed_fail.document.files {
        let lower = f.filename.to_ascii_lowercase();
        if lower == "broken.part02.rar" && !dropped_data_seg {
            if let Some(seg) = f.segments.first() {
                fail_articles.remove(&seg.message_id);
                dropped_data_seg = true;
            }
        } else if lower.contains(".vol") && lower.ends_with(".par2") {
            vol_name_expected = f.filename.clone();
            // Keep segment 1, drop all trailing segments -> simulates partial volume with 430s!
            for seg in f.segments.iter().skip(1) {
                fail_articles.remove(&seg.message_id);
            }
        }
    }
    assert!(dropped_data_seg);
    assert!(!vol_name_expected.is_empty());

    let nntp_state = Arc::new(MockNntpState::default());
    nntp_state.insert_articles(ok_articles);
    nntp_state.insert_articles(fail_articles);
    let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

    let mut cfg = Config::with_base_dir(dir.path().join("data"));
    cfg.servers = vec![local_server("srv1", nntp.addr)];
    cfg.categories.push(CategoryConfig {
        name: "tv".into(),
        ..CategoryConfig::default()
    });
    cfg.direct_unpack = false;
    cfg.fail_hopeless_jobs = false;
    cfg.logging = LoggingConfig {
        log_level: 2, // DEBUG
        log_to_file: true,
        log_dir: None,
        max_log_size: LoggingConfig::MIN_MAX_LOG_SIZE,
        log_backups: 3,
        log_format: LogFormat::Text,
        api_logging: false,
    };

    let logging_rt = init_global_logging(
        &cfg.logging,
        cfg.effective_log_dir(),
        ConsoleSink::None,
        None,
    );
    let engine = NzbEngine::new(cfg.clone()).unwrap();
    engine.attach_logging_runtime(logging_rt.clone());

    // ── Scenario A: Run intact job (include a dummy password to prove it NEVER leaks) ──
    let secret_pw = "SuperSecretJobPass98765";
    let add_ok = engine
        .add_nzb_bytes(
            "show_release.nzb",
            ok_xml.as_bytes(),
            AddJobOptions {
                name: Some("Show.S01E01".into()),
                password: Some(secret_pw.into()),
                pp: Some(PostProcessLevel::Delete),
                source_kind: "upload".into(),
                source_origin: "show_release.nzb".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(add_ok.accepted);
    let ok_id = add_ok.nzo_ids[0].clone();
    engine.run_until_idle().await.unwrap();

    let ok_job = engine.get_job(&ok_id).unwrap().unwrap();
    assert_eq!(ok_job.status, JobStatus::Completed);
    let ok_hist = engine.get_history_item(&ok_id).unwrap().unwrap();

    // Persistent `Download` stage must be recorded in history `stage_log`.
    let dl_stage = ok_hist
        .stage_log
        .iter()
        .find(|s| s.name == "Download")
        .expect("expected Download stage in history stage_log");
    let dl_stage_text = dl_stage.actions.join("\n");
    assert!(
        dl_stage_text.contains("segments ok") && dl_stage_text.contains("srv1"),
        "Download stage_log missing summary/server breakdown: {dl_stage_text}"
    );

    // Per-nzo_id ring must contain full lifecycle without touching SQLite or .nzb.
    let ok_logs = engine.query_logs(&LogQuery {
        max_level: 2,
        limit: 500,
        nzo_id: Some(ok_id.clone()),
        ..Default::default()
    });
    let ok_joined: String = ok_logs
        .iter()
        .map(|e| format!("[{}:{}] {}", e.level_name, e.component, e.message))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        ok_logs.iter().any(|e| e.component == "ingest"
            && e.message.contains("category=tv")
            && e.message.contains("category_source=")
            && e.message.contains("par2_index_files=1")),
        "missing ingest inventory/category log:\n{ok_joined}"
    );
    assert!(
        ok_logs.iter().any(|e| e.component == "download"
            && e.message.contains("Download phase completed")
            && e.message.contains("srv1:ok=")),
        "missing download completion + per-server log:\n{ok_joined}"
    );
    assert!(
        ok_logs.iter().any(|e| e.component == "par2"),
        "missing par2 verification log:\n{ok_joined}"
    );
    assert!(
        ok_logs.iter().any(|e| e.component == "unpack"),
        "missing unpack log:\n{ok_joined}"
    );
    assert!(
        ok_logs
            .iter()
            .any(|e| e.component == "pipeline" && e.message.contains("outcome=Completed")),
        "missing pipeline Completed log:\n{ok_joined}"
    );
    assert!(
        !ok_joined.contains(secret_pw),
        "job password leaked into runtime log ring!"
    );

    // ── Scenario B: Run broken job with partial PAR2 recovery volume ──
    let add_fail = engine
        .add_nzb_bytes(
            "broken_release.nzb",
            fail_xml.as_bytes(),
            AddJobOptions {
                name: Some("Broken.Movie".into()),
                pp: Some(PostProcessLevel::Delete),
                source_kind: "upload".into(),
                source_origin: "broken_release.nzb".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let fail_id = add_fail.nzo_ids[0].clone();
    engine.run_until_idle().await.unwrap();

    let fail_job = engine.get_job(&fail_id).unwrap().unwrap();
    assert_eq!(fail_job.status, JobStatus::Failed);

    let fail_logs = engine.query_logs(&LogQuery {
        max_level: 2,
        limit: 500,
        nzo_id: Some(fail_id.clone()),
        ..Default::default()
    });
    let fail_joined: String = fail_logs
        .iter()
        .map(|e| format!("[{}:{}] {}", e.level_name, e.component, e.message))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        fail_logs
            .iter()
            .any(|e| e.component == "download" && e.message.contains("broken.part02.rar")),
        "missing incomplete filename in download logs:\n{fail_joined}"
    );
    assert!(
        fail_logs.iter().any(|e| e.component == "par2"
            && e.message.contains("broken.part02.rar")
            && e.message.contains("damaged")),
        "missing damaged filename in PAR2 verify logs:\n{fail_joined}"
    );
    assert!(
        fail_logs.iter().any(|e| e.component == "par2"
            && e.message.contains(&vol_name_expected)
            && e.message.contains("segments_missing=")
            && e.message.contains("usable_slices=0")),
        "missing partial PAR2 recovery volume diagnosis log:\n{fail_joined}"
    );
    assert!(
        fail_logs
            .iter()
            .any(|e| e.component == "pipeline" && e.message.contains("outcome=Failed")),
        "missing pipeline Failed summary:\n{fail_joined}"
    );

    // ── Scenario C: File persistence, live level hot-reload, JSON format switch ──
    logging_rt.flush();
    let log_file = cfg.effective_log_dir().join(LOG_FILE_NAME);
    assert!(
        log_file.is_file(),
        "expected rotating log file at {}",
        log_file.display()
    );
    let text_contents = std::fs::read_to_string(&log_file).unwrap();
    assert!(text_contents.contains(&format!("nzo_id={ok_id}")));
    assert!(text_contents.contains(&format!("nzo_id={fail_id}")));
    assert!(
        !text_contents.contains(secret_pw),
        "job password leaked into rotating log file!"
    );

    // Hot-reload level to 0 (WARNING): INFO/DEBUG must be suppressed while WARN still lands.
    engine.set_log_level(0);
    engine.record_log(1, "test", "suppressed-info-at-level-0");
    engine.record_log(0, "test", "visible-warn-at-level-0");
    let lvl0_logs = engine.query_logs(&LogQuery {
        max_level: 3,
        limit: 50,
        component: Some("test".into()),
        ..Default::default()
    });
    assert!(
        !lvl0_logs
            .iter()
            .any(|e| e.message.contains("suppressed-info-at-level-0")),
        "INFO event should be filtered when log_level=0"
    );
    assert!(
        lvl0_logs
            .iter()
            .any(|e| e.message.contains("visible-warn-at-level-0")),
        "WARN event must pass when log_level=0"
    );

    // Switch live to JSON format + level 2 (DEBUG), flush, and verify valid JSON line on disk.
    engine.update_config(|c| {
        c.logging.log_level = 2;
        c.logging.log_format = LogFormat::Json;
    });
    engine.apply_logging_config();
    engine.record_log(2, "test", "json-format-live-switch");
    logging_rt.flush();
    let updated_contents = std::fs::read_to_string(&log_file).unwrap();
    let json_line = updated_contents
        .lines()
        .rev()
        .find(|l| l.contains("json-format-live-switch"))
        .expect("expected live JSON log line in nzbrush.log");
    let parsed_json: serde_json::Value = serde_json::from_str(json_line).unwrap();
    assert_eq!(parsed_json["level"], "DEBUG");
    assert_eq!(parsed_json["component"], "test");
    assert_eq!(parsed_json["message"], "json-format-live-switch");

    // ── Scenario D: Audit regressions (P1-1 braced password leaks & P1-2 expiry poll spam) ──
    engine.update_config(|c| {
        c.logging.log_format = LogFormat::Text;
        c.logging.log_level = 2;
    });
    engine.apply_logging_config();

    // P1-1: Invalid NZB with `{{password}}` in filename + ZIP container holding `{{password}}` NZB
    let _ = engine
        .add_nzb_bytes(
            "Movie.2026{{TopSecretPw42}}.nzb",
            b"<not-valid-nzb",
            AddJobOptions {
                source_kind: "upload".into(),
                source_origin: "Movie.2026{{TopSecretPw42}}.nzb".into(),
                ..Default::default()
            },
        )
        .await;
    let bad_zip = zip_entries(&[("Show{{ZipInnerPw77}}.nzb", b"<invalid-zip-nzb")]);
    let _ = engine
        .add_nzb_bytes(
            "bundle{{BundlePw99}}.zip",
            &bad_zip,
            AddJobOptions {
                source_kind: "upload".into(),
                source_origin: "bundle{{BundlePw99}}.zip".into(),
                ..Default::default()
            },
        )
        .await;

    logging_rt.flush();
    let all_ring_entries = engine.query_logs(&LogQuery {
        max_level: 3,
        limit: 500,
        ..Default::default()
    });
    for secret in ["TopSecretPw42", "ZipInnerPw77", "BundlePw99"] {
        assert!(
            all_ring_entries.iter().all(|e| !e.message.contains(secret)),
            "braced password '{secret}' leaked into LogRing!"
        );
    }
    let disk_after_d = std::fs::read_to_string(&log_file).unwrap();
    for secret in ["TopSecretPw42", "ZipInnerPw77", "BundlePw99"] {
        assert!(
            !disk_after_d.contains(secret),
            "braced password '{secret}' leaked into nzbrush.log!"
        );
    }

    // P1-2: Expiring server must NOT emit WARN spam on repeated `diagnostics()` / queue polling
    let tomorrow_dt = Offset::UTC.to_datetime(Timestamp::now() + SignedDuration::from_hours(24));
    let tomorrow_str = format!(
        "{:04}-{:02}-{:02}",
        tomorrow_dt.year(),
        tomorrow_dt.month(),
        tomorrow_dt.day()
    );
    let mut expiring_srv = local_server("expiring_srv", nntp.addr);
    expiring_srv.expire_date = Some(tomorrow_str);
    engine.upsert_server(expiring_srv);

    for _ in 0..10 {
        let diag = engine.diagnostics();
        assert!(
            diag.expiry_warnings
                .iter()
                .any(|w| w.contains("expiring_srv")),
            "diagnostics() must still surface expiry_warnings in its return value"
        );
    }
    let expiry_log_warns = engine.query_logs(&LogQuery {
        max_level: 0,
        limit: 200,
        search: Some("expiring_srv".into()),
        ..Default::default()
    });
    assert!(
        expiry_log_warns.is_empty(),
        "repeated diagnostics() polling must NOT spam WARN logs for expiring servers: {expiry_log_warns:?}"
    );

    // ── Scenario E: P3-1 (log_level=0 nzo_id inheritance), P3-5 (bounded JSON truncation),
    //    and Bug #1 (`{{cat}}Title{{pw}}.nzb` parsing & log redaction) ──

    // E(a): P3-1 — At log_level=0 (WARN), `nzo_id`-scoped WARN entries from
    // `download`, `par2`, and `pipeline` must still be captured for a failing job.
    let (lvl0_xml, mut lvl0_articles) = build_nzb_for_files(
        "broken_lvl0_release",
        &fail_refs,
        1024,
        NzbMeta::default(),
        "alt.binaries.movies",
        1_700_000_001,
    );
    let parsed_lvl0 = nzbrush_core::nzb::parse_nzb(lvl0_xml.as_bytes(), false).unwrap();
    let mut dropped_lvl0_seg = false;
    for f in &parsed_lvl0.document.files {
        let lower = f.filename.to_ascii_lowercase();
        if lower == "broken.part02.rar" && !dropped_lvl0_seg {
            if let Some(seg) = f.segments.first() {
                lvl0_articles.remove(&seg.message_id);
                dropped_lvl0_seg = true;
            }
        } else if lower.contains(".vol") && lower.ends_with(".par2") {
            for seg in f.segments.iter().skip(1) {
                lvl0_articles.remove(&seg.message_id);
            }
        }
    }
    assert!(dropped_lvl0_seg);
    nntp_state.insert_articles(lvl0_articles);

    engine.set_log_level(0);
    let add_lvl0 = engine
        .add_nzb_bytes(
            "broken_lvl0_release.nzb",
            lvl0_xml.as_bytes(),
            AddJobOptions {
                name: Some("Broken.Lvl0.Movie".into()),
                pp: Some(PostProcessLevel::Delete),
                source_kind: "upload".into(),
                source_origin: "broken_lvl0_release.nzb".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(add_lvl0.accepted);
    let lvl0_job_id = add_lvl0.nzo_ids[0].clone();
    engine.run_until_idle().await.unwrap();
    assert_eq!(
        engine.get_job(&lvl0_job_id).unwrap().unwrap().status,
        JobStatus::Failed
    );

    let lvl0_job_logs = engine.query_logs(&LogQuery {
        max_level: 0,
        limit: 100,
        nzo_id: Some(lvl0_job_id.clone()),
        ..Default::default()
    });
    let lvl0_joined: String = lvl0_job_logs
        .iter()
        .map(|e| format!("[{}:{}] {}", e.level_name, e.component, e.message))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        lvl0_job_logs
            .iter()
            .all(|e| e.level == 0 && e.nzo_id.as_deref() == Some(lvl0_job_id.as_str())),
        "expected only level-0 nzo_id-scoped entries:\n{lvl0_joined}"
    );
    assert!(
        lvl0_job_logs
            .iter()
            .any(|e| e.component == "download" && e.level_name == "WARNING"),
        "missing nzo_id-scoped download WARN at log_level=0:\n{lvl0_joined}"
    );
    assert!(
        lvl0_job_logs
            .iter()
            .any(|e| e.component == "par2" && e.level_name == "WARNING"),
        "missing nzo_id-scoped par2 WARN at log_level=0:\n{lvl0_joined}"
    );
    assert!(
        lvl0_job_logs.iter().any(|e| e.component == "pipeline"
            && e.level_name == "WARNING"
            && e.message.contains("outcome=Failed")),
        "missing nzo_id-scoped pipeline WARN at log_level=0:\n{lvl0_joined}"
    );

    // E(b): P3-5 — Oversized JSON log line must remain valid JSON with `"truncated": true`
    // and strictly fit within `max_log_size` on disk.
    engine.update_config(|c| {
        c.logging.log_level = 1;
        c.logging.log_format = LogFormat::Json;
        c.logging.max_log_size = LoggingConfig::MIN_MAX_LOG_SIZE;
    });
    engine.apply_logging_config();
    let trunc_marker = "json-bounded-truncation-70kib:";
    let huge_msg = format!("{trunc_marker}{}", "A".repeat(70 * 1024));
    engine.record_log(1, "test", &huge_msg);
    logging_rt.flush();

    let json_disk = std::fs::read_to_string(&log_file).unwrap();
    let trunc_line = json_disk
        .lines()
        .rev()
        .find(|l| l.contains(trunc_marker))
        .expect("expected truncated JSON line in nzbrush.log");
    let trunc_json: serde_json::Value =
        serde_json::from_str(trunc_line).expect("truncated JSON log line must remain valid JSON");
    assert_eq!(
        trunc_json["truncated"],
        serde_json::Value::Bool(true),
        "expected truncated=true in oversized JSON log line"
    );
    assert_eq!(trunc_json["component"], "test");
    assert!(
        trunc_line.len() < LoggingConfig::MIN_MAX_LOG_SIZE as usize,
        "truncated JSON line (+ newline) exceeded max_log_size {}: got {} bytes",
        LoggingConfig::MIN_MAX_LOG_SIZE,
        trunc_line.len() + 1
    );

    // E(c): Bug #1 — `{{tv}}Episode.S01E01{{RealPass123}}.nzb` must resolve category=`tv`,
    // password=`RealPass123`, clean job name without either brace tag, and preserve `{{tv}}`
    // while redacting `RealPass123` in both `LogRing` and `nzbrush.log`.
    engine.update_config(|c| {
        c.logging.log_level = 2;
        c.logging.log_format = LogFormat::Text;
    });
    engine.apply_logging_config();

    let ep_payload = b"episode-s01e01-payload-bytes";
    let (ep_raw_xml, _ep_articles) = build_nzb_for_files(
        "unused_title",
        &[("episode.bin", ep_payload.as_slice())],
        1024,
        NzbMeta::default(),
        "alt.binaries.tv",
        1_700_000_002,
    );
    let mut ep_doc = nzbrush_core::nzb::parse_nzb(ep_raw_xml.as_bytes(), false)
        .unwrap()
        .document;
    ep_doc.meta = NzbMeta::default();
    let ep_xml = ep_doc.to_xml();

    let ep_filename = "{{tv}}Episode.S01E01{{RealPass123}}.nzb";
    let add_ep = engine
        .add_nzb_bytes(
            ep_filename,
            ep_xml.as_bytes(),
            AddJobOptions {
                source_kind: "upload".into(),
                source_origin: ep_filename.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(add_ep.accepted);
    let ep_id = add_ep.nzo_ids[0].clone();

    let ep_job = engine.get_job(&ep_id).unwrap().unwrap();
    assert_eq!(ep_job.category, "tv");
    assert_eq!(ep_job.password.as_deref(), Some("RealPass123"));
    assert_eq!(ep_job.name, "Episode.S01E01");
    assert!(!ep_job.name.contains("{{tv}}"));
    assert!(!ep_job.name.contains("RealPass123"));

    logging_rt.flush();
    let ep_logs = engine.query_logs(&LogQuery {
        max_level: 3,
        limit: 100,
        nzo_id: Some(ep_id.clone()),
        ..Default::default()
    });
    let ep_joined: String = ep_logs
        .iter()
        .map(|e| format!("[{}:{}] {}", e.level_name, e.component, e.message))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        ep_logs
            .iter()
            .any(|e| e.component == "ingest" && e.message.contains("{{tv}}")),
        "expected leading {{{{tv}}}} category prefix to be preserved in LogRing:\n{ep_joined}"
    );
    assert!(
        ep_logs.iter().all(|e| !e.message.contains("RealPass123")),
        "password 'RealPass123' leaked into job LogRing:\n{ep_joined}"
    );
    let all_ring_after_e = engine.query_logs(&LogQuery {
        max_level: 3,
        limit: 500,
        ..Default::default()
    });
    assert!(
        all_ring_after_e
            .iter()
            .all(|e| !e.message.contains("RealPass123")),
        "password 'RealPass123' leaked into global LogRing!"
    );

    let disk_after_e = std::fs::read_to_string(&log_file).unwrap();
    let ep_nzo_needle = format!("nzo_id={ep_id}");
    assert!(
        disk_after_e
            .lines()
            .any(|line| line.contains(&ep_nzo_needle) && line.contains("{{tv}}")),
        "expected a single nzbrush.log line containing both {ep_nzo_needle} and {{{{tv}}}}"
    );
    assert!(
        !disk_after_e.contains("RealPass123"),
        "password 'RealPass123' leaked into nzbrush.log!"
    );
}
