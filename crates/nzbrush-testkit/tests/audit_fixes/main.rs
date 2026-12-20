#[path = "../common/mod.rs"]
mod common;
mod gap_closure;
mod review_fixes;

use common::{await_engine_history, ApiTestServer, EngineTestHarness};
use jiff::Timestamp;
use nzbrush_core::archive::{extract_archive_set, ExtractOutcome, PasswordCandidate};
use nzbrush_core::config::{Config, PostProcessLevel, Priority, ProxyConfig};
use nzbrush_core::migrate::import_legacy_queue_json_detailed;
use nzbrush_core::nzb::{NzbDocument, NzbMeta};
use nzbrush_core::par2::create_par2_set;
use nzbrush_core::rar::{
    create_rar4_volumes_real, rar4_derive_aes128_key_iv, rar4_derive_aes128_key_iv_ex,
};
use nzbrush_core::state::{JobRecord, JobSource, JobStatus, StateStore};
use nzbrush_core::yenc::encode_yenc;
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use nzbrush_nntp::pool::ProviderPool;
use nzbrush_testkit::fixtures::{
    build_nzb_from_paths, build_nzb_simple, build_three_part_fixture, corrupt_yenc_payload_crc,
    deterministic_bytes, file_segment_message_ids, gzip_bytes, named_server_cfg,
    published_file_path, sha256_hex, write_rar4_encrypted_header_archive,
};
use nzbrush_testkit::mock_nntp::{MockNntpServer, MockNntpState, ScriptedResponse};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::sync::Notify;

fn pw_candidate(pw: &str) -> [PasswordCandidate; 1] {
    [PasswordCandidate {
        value: pw.to_string(),
        source: "test".into(),
    }]
}

fn assert_encrypted_archive_wrong_and_right_pw(
    archive_path: &PathBuf,
    tmp_dir: &Path,
    tag: &str,
    wrong_pw: &str,
    right_pw: &str,
    expected_files: &[(&str, &[u8])],
) {
    let bad_out = tmp_dir.join(format!("bad_{tag}"));
    let bad_res = extract_archive_set(
        archive_path,
        std::slice::from_ref(archive_path),
        &bad_out,
        false,
        &pw_candidate(wrong_pw),
    )
    .unwrap();
    assert!(
        matches!(bad_res, ExtractOutcome::WrongPassword { encrypted: true }),
        "expected WrongPassword for {tag}, got {bad_res:?}"
    );

    let ok_out = tmp_dir.join(format!("ok_{tag}"));
    match extract_archive_set(
        archive_path,
        std::slice::from_ref(archive_path),
        &ok_out,
        false,
        &pw_candidate(right_pw),
    )
    .unwrap()
    {
        ExtractOutcome::Success(rep) => {
            assert!(rep.encrypted);
            for &(fname, expected) in expected_files {
                assert_eq!(std::fs::read(ok_out.join(fname)).unwrap(), expected);
            }
        }
        other => panic!("Expected {tag} success, got {other:?}"),
    }
}

async fn run_babel_corrupt_backup_case(
    src_dir: &Path,
    articles_per_request: usize,
    par2_base: &str,
    job_name: &str,
    seed1: u64,
    seed2: u64,
    assert_backup_stats: bool,
) {
    std::fs::create_dir_all(src_dir).unwrap();

    let seg_size = 2048usize;
    let part1 = deterministic_bytes(44 * seg_size, seed1);
    let part2 = deterministic_bytes(44 * seg_size, seed2);
    let expected_sha1 = sha256_hex(&part1);
    let expected_sha2 = sha256_hex(&part2);

    let p1_path = src_dir.join("part1.bin");
    let p2_path = src_dir.join("part2.bin");
    std::fs::write(&p1_path, &part1).unwrap();
    std::fs::write(&p2_path, &part2).unwrap();

    let par2_paths = create_par2_set(
        &[p1_path.clone(), p2_path.clone()],
        src_dir,
        par2_base,
        seg_size as u64,
        &[(0, 2)],
    )
    .unwrap();
    let (nzb_xml, articles) = build_nzb_from_paths(
        job_name,
        [p1_path, p2_path].into_iter().chain(par2_paths),
        seg_size,
    );

    let part1_mids = file_segment_message_ids(&nzb_xml, "part1.bin");
    let part2_mids = file_segment_message_ids(&nzb_xml, "part2.bin");
    assert!(
        part1_mids.len() + part2_mids.len() >= 80,
        "must have >= 80 data segments to saturate primary"
    );
    let bad_mid = part1_mids[4].clone();

    let primary_st = Arc::new(MockNntpState::default());
    primary_st.insert_articles(articles);
    primary_st.articles.lock().remove(&bad_mid);
    primary_st.rtt_ms.store(2, Ordering::Relaxed);

    let mid_st = Arc::new(MockNntpState::default());
    let backup_st = Arc::new(MockNntpState::default());
    backup_st
        .articles
        .lock()
        .insert(bad_mid.clone(), b"\r\n".to_vec());

    let h = EngineTestHarness::builder()
        .with_state(Arc::clone(&primary_st))
        .server_name("primary")
        .articles_per_request(articles_per_request)
        .pp(PostProcessLevel::Delete)
        .add_plain_server(Arc::clone(&mid_st), |s| {
            s.name = "mid".into();
            s.display_name = "mid".into();
            s.priority = 1;
        })
        .add_plain_server(Arc::clone(&backup_st), |s| s.priority = 5)
        .build()
        .await;

    let nzo_id = h
        .add_nzb_with_opts(
            &format!("{par2_base}.nzb"),
            &nzb_xml,
            AddJobOptions {
                name: Some(job_name.into()),
                ..Default::default()
            },
        )
        .await
        .nzo_ids
        .remove(0);

    tokio::time::timeout(Duration::from_secs(20), h.engine.run_until_idle())
        .await
        .expect("saturated primary stream must not deadlock on corrupt backup body")
        .unwrap();

    let hist = h.history(&nzo_id);
    assert_eq!(
        hist.status, "Completed",
        "PAR2 repair must recover single corrupt backup segment: {:?}",
        hist.fail_message
    );
    for (fname, expected_sha) in [("part1.bin", &expected_sha1), ("part2.bin", &expected_sha2)] {
        assert_eq!(
            sha256_hex(&std::fs::read(published_file_path(&hist.storage, fname)).unwrap()),
            *expected_sha
        );
    }

    assert_eq!(primary_st.requests_for(&bad_mid), 1);
    assert_eq!(mid_st.requests_for(&bad_mid), 1);
    assert_eq!(backup_st.requests_for(&bad_mid), 1);
    assert_eq!(mid_st.requested_ids.lock().len(), 1);
    assert_eq!(backup_st.requested_ids.lock().len(), 1);

    if assert_backup_stats {
        let backup_stats = h
            .engine
            .server_stats()
            .into_iter()
            .find(|s| s.server_name == "backup")
            .expect("backup server_stats must exist");
        assert!(
            backup_stats.articles_failed >= 1,
            "backup must record corrupt inline body as failed article: {backup_stats:?}"
        );
        assert_eq!(
            backup_stats.articles_success, 0,
            "backup must not record corrupt inline body as successful article: {backup_stats:?}"
        );
    }
}

#[tokio::test]
async fn test_queue_migration_nested_admin_nzb_gz_and_empty_job_guard() {
    let tmp = TempDir::new().unwrap();
    let leg_incomplete = tmp.path().join("legacy_incomplete");
    let nntp_state = Arc::new(MockNntpState::default());

    let files1: Vec<(String, Vec<u8>)> = (0..4)
        .map(|i| (format!("alpha_{i}.bin"), vec![(i as u8 + 1) * 17; 1024]))
        .collect();
    let files2: Vec<(String, Vec<u8>)> = (0..3)
        .map(|i| (format!("beta_{i}.bin"), vec![(i as u8 + 5) * 23; 1024]))
        .collect();

    for (job_dir_name, files) in [("LegacyJobOne", &files1), ("LegacyJobTwo", &files2)] {
        let refs: Vec<(&str, &[u8])> = files
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let (nzb_xml, articles) = build_nzb_simple(job_dir_name, &refs, 512);
        let admin = leg_incomplete.join(job_dir_name).join("__ADMIN__");
        std::fs::create_dir_all(&admin).unwrap();
        std::fs::write(
            admin.join(format!("{job_dir_name}.nzb.gz")),
            gzip_bytes(nzb_xml.as_bytes()),
        )
        .unwrap();
        nntp_state.insert_articles(articles);
    }

    std::fs::create_dir_all(leg_incomplete.join("MissingNzbJob")).unwrap();

    let queue_json = r#"{
      "queue": {
        "slots": [
          { "nzo_id": "leg_nzo_1", "filename": "LegacyJobOne", "status": "Queued", "pp": 3 },
          { "nzo_id": "leg_nzo_2", "filename": "LegacyJobTwo", "status": "Queued", "pp": 3 },
          { "nzo_id": "leg_nzo_3", "filename": "MissingNzbJob", "status": "Queued", "pp": 3 }
        ]
      }
    }"#;

    let nntp = MockNntpServer::start_plain(nntp_state).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("nzb_data"));
    cfg.servers = vec![named_server_cfg("srv1", nntp.addr.port(), 2, 0)];
    cfg.ensure_dirs().unwrap();

    let store = StateStore::open(cfg.admin_dir.join("nzbrush_state.db")).unwrap();
    let (jobs_imported, files_imported, warnings) = import_legacy_queue_json_detailed(
        &store,
        &cfg.download_dir,
        queue_json,
        Some(&leg_incomplete),
    )
    .unwrap();
    assert_eq!(jobs_imported, 2);
    assert_eq!(files_imported, 7);
    assert_eq!(warnings.len(), 1);
    assert!(store.get_job("leg_nzo_3").unwrap().is_none());
    assert_eq!(store.get_job_files("leg_nzo_1").unwrap().len(), 4);
    assert_eq!(store.get_job_files("leg_nzo_2").unwrap().len(), 3);

    let hollow = JobRecord {
        nzo_id: "hollow_0".into(),
        name: "HollowJob".into(),
        source: JobSource {
            kind: "test".into(),
            origin: "test".into(),
            original_filename: None,
        },
        category: "*".into(),
        priority: Priority::Normal,
        pp_level: PostProcessLevel::Delete,
        script: "None".into(),
        password: None,
        status: JobStatus::Queued,
        paused: false,
        fail_message: String::new(),
        recovered_incomplete: false,
        recovered_files: 0,
        recovered_segments: 0,
        warnings: vec![],
        content_hash: "hollow".into(),
        failure_url: None,
        work_dir: cfg.download_dir.join("hollow_0"),
        final_dir: None,
        queue_order: 99,
        created_at: Timestamp::now().as_second(),
        completed_at: None,
        bytes_total: 0,
        bytes_downloaded: 0,
        post_date: None,
        retry_count: 0,
        pre_check_done: false,
        duplicate_of: None,
        published: false,
        stage_log: vec![],
    };
    let empty_doc = NzbDocument {
        meta: NzbMeta::default(),
        files: Vec::new(),
        content_hash: "hollow".into(),
    };
    store.insert_job(&hollow, &empty_doc).unwrap();
    drop(store);

    let engine = NzbEngine::new(cfg).unwrap();
    engine.run_until_idle().await.unwrap();

    for (nzo_id, files) in [("leg_nzo_1", &files1), ("leg_nzo_2", &files2)] {
        let hist = engine.get_history_item(nzo_id).unwrap().unwrap();
        assert_eq!(hist.status, "Completed");
        for (fname, expected) in files {
            let actual = std::fs::read(Path::new(&hist.storage).join(fname)).unwrap();
            assert_eq!(sha256_hex(&actual), sha256_hex(expected));
        }
    }

    let h_hollow = engine.get_history_item("hollow_0").unwrap().unwrap();
    assert_eq!(h_hollow.status, "Failed");
}

#[tokio::test]
async fn test_corrupt_crc_primary_provider_fails_over_to_backup() {
    let payload: Vec<u8> = (0..(16 * 1024))
        .map(|i| ((i * 73 + 19) & 0xFF) as u8)
        .collect();
    let expected_hash = sha256_hex(&payload);
    let full_crc = crc32fast::hash(&payload);
    let seg1_good = encode_yenc(
        &payload[0..8192],
        "payload16k.bin",
        128,
        Some((1, 2, 1, 8192, 16384, None)),
    );
    let seg2_good = encode_yenc(
        &payload[8192..16384],
        "payload16k.bin",
        128,
        Some((2, 2, 8193, 16384, 16384, Some(full_crc))),
    );
    let seg1_bad = corrupt_yenc_payload_crc(&seg1_good);

    let nzb_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="tester" date="1700000000" subject="Test [1/1] - &quot;payload16k.bin&quot; yEnc (1/2)">
    <groups><group>alt.binaries.test</group></groups>
    <segments>
      <segment bytes="8192" number="1">crc_seg1@nzbrush.invalid</segment>
      <segment bytes="8192" number="2">crc_seg2@nzbrush.invalid</segment>
    </segments>
  </file>
</nzb>"#;

    let primary_st = Arc::new(MockNntpState::default());
    primary_st.insert_articles(HashMap::from([
        ("crc_seg1@nzbrush.invalid".to_string(), seg1_bad),
        ("crc_seg2@nzbrush.invalid".to_string(), seg2_good.clone()),
    ]));
    let backup_st = Arc::new(MockNntpState::default());
    backup_st.insert_articles(HashMap::from([
        ("crc_seg1@nzbrush.invalid".to_string(), seg1_good),
        ("crc_seg2@nzbrush.invalid".to_string(), seg2_good),
    ]));

    let h = EngineTestHarness::builder()
        .with_state(primary_st)
        .server_name("primary")
        .add_plain_server(Arc::clone(&backup_st), |_| {})
        .build()
        .await;
    let (nzo_id, _) = h
        .run_nzb_with_opts(
            "crc16k.nzb",
            nzb_xml,
            AddJobOptions {
                name: Some("CrcFailoverJob".into()),
                ..Default::default()
            },
        )
        .await;

    let hist = h.history(&nzo_id);
    assert_eq!(hist.status, "Completed");
    let final_bytes = std::fs::read(published_file_path(&hist.storage, "payload16k.bin")).unwrap();
    assert_eq!(final_bytes.len(), 16 * 1024);
    assert_eq!(sha256_hex(&final_bytes), expected_hash);
    assert_eq!(backup_st.requests_for("crc_seg1@nzbrush.invalid"), 1);
    assert_eq!(backup_st.requests_for("crc_seg2@nzbrush.invalid"), 0);
}

#[tokio::test]
async fn test_global_pause_stops_mid_download_after_inflight_article() {
    let files: Vec<(String, Vec<u8>)> = (0..6)
        .map(|i| (format!("part_{i}.bin"), vec![(i as u8 + 1) * 31; 1024]))
        .collect();
    let files_ref: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let (nzb_xml, articles) = build_nzb_simple("PauseMidJob", &files_ref, 2048);

    let nntp_st = Arc::new(MockNntpState::default());
    nntp_st.insert_articles(articles.clone());

    let first_msg_id = file_segment_message_ids(&nzb_xml, "part_0.bin").remove(0);
    let first_body = articles.get(&first_msg_id).unwrap().clone();
    let gate = Arc::new(Notify::new());
    nntp_st.push_script(
        &first_msg_id,
        ScriptedResponse::BarrierThen {
            barrier: gate.clone(),
            inner: Box::new(ScriptedResponse::Body(first_body)),
        },
    );

    let h = EngineTestHarness::builder()
        .with_state(Arc::clone(&nntp_st))
        .server_name("srv1")
        .connections(1)
        .articles_per_request(1)
        .configure(|cfg| {
            cfg.api_key = "k_pause".into();
            cfg.max_inflight_articles = 1;
        })
        .build()
        .await;
    let api = h.spawn_api("k_pause").await;
    let loops = h.engine.spawn_background_loops();

    let nzo_id = h
        .add_nzb_with_opts(
            "six.nzb",
            &nzb_xml,
            AddJobOptions {
                name: Some("PauseMidJob".into()),
                ..Default::default()
            },
        )
        .await
        .nzo_ids
        .remove(0);

    let mut arrived = false;
    let wait = nzbrush_test_support::Poll::within(std::time::Duration::from_millis(2000));
    while !wait.expired() {
        if nntp_st.requested_ids.lock().len() == 1 {
            arrived = true;
            break;
        }
        wait.retry().await;
    }
    assert!(arrived, "First BODY request should reach server");

    assert_eq!(api.get_json("mode=pause").await["status"], true);
    gate.notify_one();

    assert!(
        !nzbrush_test_support::until(Duration::from_millis(500), || nntp_st
            .requested_ids
            .lock()
            .len()
            != 1)
        .await
    );
    let count_while_paused = nntp_st.requested_ids.lock().len();
    assert_eq!(
        count_while_paused, 1,
        "Global pause must stop before dispatching remaining 5 articles; got {count_while_paused} requests"
    );

    assert_eq!(api.get_json("mode=resume").await["status"], true);

    let hist = await_engine_history(&h.engine, &nzo_id, Duration::from_secs(5)).await;
    assert_eq!(hist.status, "Completed", "Job should finish after resume");
    for (fname, expected) in &files {
        let actual = std::fs::read(Path::new(&hist.storage).join(fname)).unwrap();
        assert_eq!(sha256_hex(&actual), sha256_hex(expected));
    }
    assert_eq!(nntp_st.requested_ids.lock().len(), 6);

    loops.abort_all();
    api.shutdown();
}

#[test]
fn test_encrypted_archives_rar4_long_pw_hp_7z_aes256_and_zip_aes256() {
    let tmp = TempDir::new().unwrap();
    let sample_a: &[u8] =
        b"Archive payload alpha: repeated text repeated text repeated text 1234567890!";
    let sample_b: &[u8] = b"Archive payload beta: 0123456789abcdef0123456789abcdef";

    let pw16 = "p".repeat(16);
    let pw64 = "A1b2C3d4E5f6G7h8".repeat(4);
    let pw128 = format!("{}Z", "K9m8N7p6".repeat(15) + "1234567");
    let salt = [1u8, 2, 3, 4, 5, 6, 7, 8];
    assert_eq!(
        rar4_derive_aes128_key_iv_ex(&pw16, Some(&salt), true),
        rar4_derive_aes128_key_iv_ex(&pw16, Some(&salt), false),
        "Passwords < 28 chars must match between rar350_mode=true and false"
    );
    assert_ne!(
        rar4_derive_aes128_key_iv_ex(&pw64, Some(&salt), true),
        rar4_derive_aes128_key_iv_ex(&pw64, Some(&salt), false),
        "64-char password must exercise sha1_process_rar29 in-place transform"
    );
    assert_eq!(
        rar4_derive_aes128_key_iv(&pw128, Some(&salt)),
        rar4_derive_aes128_key_iv(&pw128[..127], Some(&salt)),
        "RAR4 KDF must truncate passwords at MAXPASSWORD=127 UTF-16 code units"
    );

    // RAR4 compressed + encrypted with 64-char password (no -hp)
    let rar4_64_dir = tmp.path().join("rar4_64");
    let vols_64 = create_rar4_volumes_real(
        &[("a.txt", sample_a), ("b.txt", sample_b)],
        &rar4_64_dir,
        &["test_64.rar".into()],
        true,
        Some(&pw64),
    )
    .unwrap();
    let out_64 = tmp.path().join("out_64");
    match extract_archive_set(&vols_64[0], &vols_64, &out_64, false, &pw_candidate(&pw64)).unwrap()
    {
        ExtractOutcome::Success(_) => {
            assert_eq!(std::fs::read(out_64.join("a.txt")).unwrap(), sample_a);
            assert_eq!(std::fs::read(out_64.join("b.txt")).unwrap(), sample_b);
        }
        other => panic!("Expected RAR4 64-char success, got {other:?}"),
    }

    // RAR4 `-hp` encrypted headers with 16-, 64-, and 128-char passwords
    for (tag, pw, rar350, enc_ver) in [
        ("hp16", pw16.as_str(), false, 36u8),
        ("hp64_rar3", pw64.as_str(), true, 29u8),
        ("hp64_rar4", pw64.as_str(), false, 36u8),
        ("hp128_rar4", pw128.as_str(), true, 36u8),
    ] {
        let p = tmp.path().join(format!("{tag}.rar"));
        write_rar4_encrypted_header_archive(
            &p,
            &[("f1.bin", sample_a), ("f2.bin", sample_b)],
            pw,
            rar350,
            enc_ver,
        );
        assert_encrypted_archive_wrong_and_right_pw(
            &p,
            tmp.path(),
            tag,
            "wrong-pw",
            pw,
            &[("f1.bin", sample_a), ("f2.bin", sample_b)],
        );
    }

    // Real 7z AES256SHA256 encrypted archive
    let sz_path = tmp.path().join("enc_aes256.7z");
    {
        let mut sz = sevenz_rust::SevenZWriter::create(&sz_path).unwrap();
        sz.set_content_methods(vec![
            sevenz_rust::AesEncoderOptions::new(sevenz_rust::Password::from("secret-7z-pw")).into(),
            sevenz_rust::SevenZMethod::LZMA2.into(),
        ]);
        let mut entry = sevenz_rust::SevenZArchiveEntry::default();
        entry.name = "hello7z.txt".into();
        entry.has_stream = true;
        sz.push_archive_entry(entry, Some(std::io::Cursor::new(sample_a)))
            .unwrap();
        sz.finish().unwrap();
    }
    assert_encrypted_archive_wrong_and_right_pw(
        &sz_path,
        tmp.path(),
        "7z",
        "wrong-7z",
        "secret-7z-pw",
        &[("hello7z.txt", sample_a)],
    );

    // Real AES-256 ZIP archive
    let zip_path = tmp.path().join("enc_aes256.zip");
    {
        let f = std::fs::File::create(&zip_path).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .with_aes_encryption(zip::AesMode::Aes256, "secret-zip-pw");
        zw.start_file("hellozip.txt", opts).unwrap();
        zw.write_all(sample_b).unwrap();
        zw.finish().unwrap();
    }
    assert_encrypted_archive_wrong_and_right_pw(
        &zip_path,
        tmp.path(),
        "zip",
        "wrong-zip",
        "secret-zip-pw",
        &[("hellozip.txt", sample_b)],
    );
}

#[tokio::test]
async fn test_runtime_config_persists_across_restart() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("nzbrush.toml");
    let mut cfg = Config::with_base_dir(tmp.path().join("persist_data"));
    cfg.api_key = "k_persist".into();
    cfg.save_toml(&cfg_path).unwrap();

    let engine =
        NzbEngine::with_config_path(Config::load_toml(&cfg_path).unwrap(), cfg_path.clone())
            .unwrap();
    let api = ApiTestServer::spawn(engine.clone(), "k_persist").await;

    let r_srv = api
        .get_json("mode=set_server&name=newprov&host=127.0.0.1&port=1199&connections=6")
        .await;
    assert_eq!(r_srv["status"], true);

    let r_max = api
        .get_json("mode=set_config&keyword=bandwidth_max&value=10M")
        .await;
    assert_eq!(r_max["status"], true);

    let r_lim = api.get_json("mode=config&name=speedlimit&value=30").await;
    assert_eq!(r_lim["status"], true);
    assert_eq!(r_lim["speedlimit_abs"], 3_145_728);

    drop(api);
    drop(engine);

    let reloaded_cfg = Config::load_toml(&cfg_path).unwrap();
    assert!(
        reloaded_cfg
            .servers
            .iter()
            .any(|s| s.name == "newprov" && s.port == 1199),
        "Added provider must survive restart"
    );
    assert_eq!(reloaded_cfg.bandwidth_max_bps, 10 * 1024 * 1024);
    assert_eq!(reloaded_cfg.speedlimit_percent, None);
    assert_eq!(reloaded_cfg.bandwidth_limit_bps, 0);

    let restarted = NzbEngine::new(reloaded_cfg).unwrap();
    assert_eq!(
        restarted.diagnostics().bandwidth_limit_bps,
        10 * 1024 * 1024
    );
    assert!(restarted
        .server_stats()
        .iter()
        .any(|s| s.server_name == "newprov"));
}

#[tokio::test]
async fn test_queue_switch_by_id_move_nzf_bulk_get_files_and_rolling_stats() {
    let h = EngineTestHarness::builder()
        .no_primary_server()
        .configure(|cfg| cfg.api_key = "k_p2".into())
        .build()
        .await;
    h.engine.pause_global(None).await;
    let api = h.spawn_api("k_p2").await;

    let fix_a = build_three_part_fixture();
    let (nzb_b_xml, _) = build_nzb_simple(
        "JobB",
        &[
            ("file0.bin", &[1u8; 4096]),
            ("file1.bin", &[2u8; 4096]),
            ("file2.bin", &[3u8; 4096]),
        ],
        4096,
    );

    let id1 = h
        .add_nzb_with_opts(
            "a.nzb",
            &fix_a.nzb_xml,
            AddJobOptions {
                name: Some("JobA".into()),
                ..Default::default()
            },
        )
        .await
        .nzo_ids
        .remove(0);
    let id2 = h
        .add_nzb_with_opts(
            "b.nzb",
            &nzb_b_xml,
            AddJobOptions {
                name: Some("JobB".into()),
                ..Default::default()
            },
        )
        .await
        .nzo_ids
        .remove(0);

    let sw_resp = api
        .client
        .get(api.api_url(&format!("mode=switch&value={id2}&value2={id1}")))
        .send()
        .await
        .unwrap();
    assert_eq!(sw_resp.status(), 200);
    let sw_json: serde_json::Value = sw_resp.json().await.unwrap();
    assert_eq!(sw_json["status"], true);
    assert_eq!(sw_json["result"]["position"], 0);
    assert_eq!(sw_json["result"]["priority"], 0);

    let active = h.engine.list_active_jobs().unwrap();
    assert_eq!(active[0].nzo_id, id2);
    assert_eq!(active[1].nzo_id, id1);

    let gf_json = api.get_json(&format!("mode=get_files&value={id2}")).await;
    let flist = gf_json["files"].as_array().unwrap();
    assert_eq!(flist.len(), 3);
    for f in flist {
        assert!(
            f.get("age").and_then(|v| v.as_str()).is_some(),
            "missing age: {f}"
        );
        assert!(
            f.get("mbleft").and_then(|v| v.as_str()).is_some(),
            "missing mbleft: {f}"
        );
    }

    let last_nzf = flist[2]["nzf_id"].as_str().unwrap().to_string();
    let mv_json = api
        .get_json(&format!(
            "mode=move_nzf_bulk&name=top&value={id2}&nzf_ids={last_nzf}"
        ))
        .await;
    assert_eq!(mv_json["status"], true);
    assert_eq!(
        mv_json["nzf_ids"].as_array().unwrap()[0].as_str().unwrap(),
        last_nzf
    );
    api.shutdown();

    let pool = ProviderPool::new(
        vec![named_server_cfg("meter", 1199, 1, 0)],
        ProxyConfig::default(),
        1,
        1,
        0,
        &[],
    );
    let day1: Timestamp = "2026-03-02T10:00:00Z".parse().unwrap();
    let day2: Timestamp = "2026-03-03T10:00:00Z".parse().unwrap();
    let next_week: Timestamp = "2026-03-10T10:00:00Z".parse().unwrap();
    let next_month: Timestamp = "2026-04-01T10:00:00Z".parse().unwrap();

    for (record_bytes, ts, expected_tuple) in [
        (Some(1000u64), day1, (1000, 1000, 1000, 1000)),
        (None, day2, (1000, 0, 1000, 1000)),
        (Some(500), day2, (1500, 500, 1500, 1500)),
        (None, next_week, (1500, 0, 0, 1500)),
        (None, next_month, (1500, 0, 0, 0)),
    ] {
        if let Some(bytes) = record_bytes {
            pool.record_server_bytes_at("meter", bytes, ts);
        }
        let s = &pool.all_stats_at(ts)[0];
        assert_eq!(
            (s.bytes_total, s.bytes_day, s.bytes_week, s.bytes_month),
            expected_tuple
        );
    }
}

#[tokio::test]
async fn test_backup_corrupt_body_does_not_deadlock_saturated_primary_stream() {
    let tmp = TempDir::new().unwrap();
    run_babel_corrupt_backup_case(
        &tmp.path().join("src"),
        2,
        "babel",
        "BabelCorruptBackupInline",
        0x1111_2222_3333_4444,
        0x5555_6666_7777_8888,
        true,
    )
    .await;
}

#[tokio::test]
async fn test_backup_corrupt_body_non_inline_decode_does_not_deadlock_saturated_primary() {
    let tmp = TempDir::new().unwrap();

    // Part A: 3-server saturated-primary with corrupt backup body and non-inline decode + PAR2.
    run_babel_corrupt_backup_case(
        &tmp.path().join("src_a"),
        1,
        "babel_noninline",
        "BabelCorruptBackupNonInline",
        0x2222_3333_4444_5555,
        0x6666_7777_8888_9999,
        false,
    )
    .await;

    // Part B: Corrupt yEnc on the VERY LAST segment with `articles_per_request = 1`.
    let payload = deterministic_bytes(4 * 2048, 0xAAAA_BBBB_CCCC_DDDD);
    let expected_sha = sha256_hex(&payload);
    let (nzb_xml, articles) = build_nzb_simple(
        "LastSegFailoverNonInline",
        &[("last_seg.bin", &payload)],
        2048,
    );
    let mids = file_segment_message_ids(&nzb_xml, "last_seg.bin");
    assert_eq!(mids.len(), 4);
    let last_mid = mids.last().unwrap().clone();
    let corrupt_last = corrupt_yenc_payload_crc(articles.get(&last_mid).unwrap());

    let primary_st = Arc::new(MockNntpState::default());
    primary_st.insert_articles(articles.clone());
    primary_st.push_script(
        &last_mid,
        ScriptedResponse::DelayThen {
            delay: Duration::from_millis(30),
            inner: Box::new(ScriptedResponse::Body(corrupt_last)),
        },
    );

    let backup_st = Arc::new(MockNntpState::default());
    backup_st.insert_articles(articles);

    let h = EngineTestHarness::builder()
        .with_state(Arc::clone(&primary_st))
        .server_name("primary")
        .connections(1)
        .articles_per_request(1)
        .add_plain_server(Arc::clone(&backup_st), |s| s.connections = 1)
        .build()
        .await;

    let nzo_id = h
        .add_nzb_with_opts(
            "last_seg_noninline.nzb",
            &nzb_xml,
            AddJobOptions {
                name: Some("LastSegFailoverNonInline".into()),
                ..Default::default()
            },
        )
        .await
        .nzo_ids
        .remove(0);

    tokio::time::timeout(Duration::from_secs(20), h.engine.run_until_idle())
        .await
        .expect("last-segment non-inline failover must complete without deadlocking")
        .unwrap();

    let hist = h.history(&nzo_id);
    assert_eq!(
        hist.status, "Completed",
        "last-segment corrupt yEnc must fail over to backup cleanly: {:?}",
        hist.fail_message
    );
    let final_bytes = std::fs::read(published_file_path(&hist.storage, "last_seg.bin")).unwrap();
    assert_eq!(sha256_hex(&final_bytes), expected_sha);

    assert_eq!(primary_st.requests_for(&last_mid), 1);
    assert_eq!(backup_st.requests_for(&last_mid), 1);
    assert_eq!(backup_st.requested_ids.lock().len(), 1);
}

#[tokio::test]
async fn test_par2_recovery_corrupt_backup_does_not_deadlock() {
    let tmp = TempDir::new().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let seg_size = 512usize;
    let slice_size = 540 * seg_size;
    let payload = deterministic_bytes(2 * slice_size, 0x1357_2468_9ACE_BDF0);
    let expected_sha = sha256_hex(&payload);
    let payload_path = src_dir.join("payload.bin");
    std::fs::write(&payload_path, &payload).unwrap();

    let par2_paths = create_par2_set(
        std::slice::from_ref(&payload_path),
        &src_dir,
        "par2corrupt",
        slice_size as u64,
        &[(0, 1), (1, 2)],
    )
    .unwrap();
    let vol0_name = par2_paths[1]
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let vol1_name = par2_paths[2]
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let (nzb_xml, articles) = build_nzb_from_paths(
        "Par2RecoveryCorruptBackup",
        std::iter::once(payload_path).chain(par2_paths),
        seg_size,
    );

    let payload_mids = file_segment_message_ids(&nzb_xml, "payload.bin");
    let vol0_mids = file_segment_message_ids(&nzb_xml, &vol0_name);
    let vol1_mids = file_segment_message_ids(&nzb_xml, &vol1_name);
    assert!(
        vol0_mids.len() >= 530,
        "PAR2 recovery volume must have >= 530 segments to exceed res_tx cap (512), got {}",
        vol0_mids.len()
    );

    let missing_data_mid = payload_mids[2].clone();
    let bad_par2_mid = vol0_mids[0].clone();
    let slow_par2_mid = vol0_mids[1].clone();
    let slow_par2_body = articles.get(&slow_par2_mid).unwrap().clone();

    let primary_st = Arc::new(MockNntpState::default());
    primary_st.insert_articles(articles);
    primary_st.articles.lock().remove(&missing_data_mid);
    primary_st.articles.lock().remove(&bad_par2_mid);
    primary_st.push_script(
        &slow_par2_mid,
        ScriptedResponse::DelayThen {
            delay: Duration::from_millis(30),
            inner: Box::new(ScriptedResponse::Body(slow_par2_body)),
        },
    );

    let backup_st = Arc::new(MockNntpState::default());
    backup_st
        .articles
        .lock()
        .insert(bad_par2_mid.clone(), b"\r\n".to_vec());

    let h = EngineTestHarness::builder()
        .with_state(Arc::clone(&primary_st))
        .server_name("primary")
        .connections(1)
        .articles_per_request(2)
        .pp(PostProcessLevel::Delete)
        .add_plain_server(Arc::clone(&backup_st), |s| s.connections = 1)
        .build()
        .await;

    let nzo_id = h
        .add_nzb_with_opts(
            "par2_corrupt_backup.nzb",
            &nzb_xml,
            AddJobOptions {
                name: Some("Par2RecoveryCorruptBackup".into()),
                ..Default::default()
            },
        )
        .await
        .nzo_ids
        .remove(0);

    tokio::time::timeout(Duration::from_secs(20), h.engine.run_until_idle())
        .await
        .expect("PAR2 recovery fetch must not deadlock when backup returns corrupt body")
        .unwrap();

    let hist = h.history(&nzo_id);
    assert_eq!(
        hist.status, "Completed",
        "Job must finish PAR2 repair via second recovery volume: {:?}",
        hist.fail_message
    );
    assert_eq!(
        sha256_hex(&std::fs::read(published_file_path(&hist.storage, "payload.bin")).unwrap()),
        expected_sha
    );

    assert_eq!(primary_st.requests_for(&bad_par2_mid), 1);
    assert_eq!(backup_st.requests_for(&bad_par2_mid), 1);
    assert!(primary_st.requests_for(&vol1_mids[0]) >= 1);

    let backup_stats = h
        .engine
        .server_stats()
        .into_iter()
        .find(|s| s.server_name == "backup")
        .expect("backup server_stats must exist");
    assert!(backup_stats.articles_failed >= 1);
    assert_eq!(backup_stats.articles_success, 0);
}

#[tokio::test]
async fn test_corrupt_crc_primary_saturated_fails_over_without_deadlock() {
    let seg_size = 1024usize;
    let payload = deterministic_bytes(60 * seg_size, 0xDEAD_BEEF_CAFE_BABE);
    let expected_sha = sha256_hex(&payload);
    let (nzb_xml, articles) = build_nzb_simple(
        "CorruptCrcPrimarySaturated",
        &[("saturated_crc.bin", &payload)],
        seg_size,
    );

    let mids = file_segment_message_ids(&nzb_xml, "saturated_crc.bin");
    assert!(mids.len() >= 50);
    let bad_mid = mids[2].clone();
    let corrupt_seg3 = corrupt_yenc_payload_crc(articles.get(&bad_mid).unwrap());

    let primary_st = Arc::new(MockNntpState::default());
    primary_st.insert_articles(articles.clone());
    primary_st
        .articles
        .lock()
        .insert(bad_mid.clone(), corrupt_seg3);
    primary_st.rtt_ms.store(1, Ordering::Relaxed);

    let backup_st = Arc::new(MockNntpState::default());
    backup_st.insert_articles(articles);

    let h = EngineTestHarness::builder()
        .with_state(Arc::clone(&primary_st))
        .server_name("primary")
        .connections(1)
        .articles_per_request(2)
        .add_plain_server(Arc::clone(&backup_st), |s| s.connections = 1)
        .build()
        .await;

    let nzo_id = h
        .add_nzb_with_opts(
            "saturated_crc.nzb",
            &nzb_xml,
            AddJobOptions {
                name: Some("CorruptCrcPrimarySaturated".into()),
                ..Default::default()
            },
        )
        .await
        .nzo_ids
        .remove(0);

    tokio::time::timeout(Duration::from_secs(20), h.engine.run_until_idle())
        .await
        .expect("corrupt CRC on saturated primary must fail over without deadlocking")
        .unwrap();

    let hist = h.history(&nzo_id);
    assert_eq!(
        hist.status, "Completed",
        "backup must repair corrupt segment 3: {:?}",
        hist.fail_message
    );
    let final_bytes =
        std::fs::read(published_file_path(&hist.storage, "saturated_crc.bin")).unwrap();
    assert_eq!(sha256_hex(&final_bytes), expected_sha);

    assert_eq!(primary_st.requests_for(&bad_mid), 1);
    assert_eq!(backup_st.requests_for(&bad_mid), 1);
    assert_eq!(backup_st.requested_ids.lock().len(), 1);

    let stats = h.engine.server_stats();
    let primary_stats = stats
        .iter()
        .find(|s| s.server_name == "primary")
        .expect("primary stats must exist");
    let backup_stats = stats
        .iter()
        .find(|s| s.server_name == "backup")
        .expect("backup stats must exist");
    assert_eq!(primary_stats.articles_failed, 1);
    assert_eq!(primary_stats.articles_success, (mids.len() - 1) as u64);
    assert_eq!(backup_stats.articles_success, 1);
    assert_eq!(backup_stats.articles_failed, 0);
}

#[tokio::test]
async fn test_provider_auth_death_during_inflight_disconnect_does_not_hang_download() {
    let seg_size = 2048usize;
    let payload = deterministic_bytes(6 * seg_size, 0x4155_5448_DEAD_C0DE);
    let expected_sha = sha256_hex(&payload);

    let warmup_payload = deterministic_bytes(512, 0x0011_2233_4455_6677);
    let (warmup_nzb, warmup_articles) =
        build_nzb_simple("AuthWarmup", &[("warmup.bin", &warmup_payload)], seg_size);
    let (nzb_xml, articles) = build_nzb_simple(
        "AuthDeathInflightDisconnect",
        &[("auth_race.bin", &payload)],
        seg_size,
    );
    let mids = file_segment_message_ids(&nzb_xml, "auth_race.bin");
    assert_eq!(mids.len(), 6);

    let primary_st = Arc::new(MockNntpState::default());
    *primary_st.auth.lock() = Some(("u".into(), "p".into()));
    primary_st.insert_articles(warmup_articles);

    let backup_st = Arc::new(MockNntpState::default());
    backup_st.insert_articles(articles.clone());

    let h = EngineTestHarness::builder()
        .with_state(Arc::clone(&primary_st))
        .server_name("primary")
        .connections(2)
        .primary_server_cfg(|s| {
            s.username = "u".into();
            s.password = "p".into();
        })
        .add_plain_server(Arc::clone(&backup_st), |_| {})
        .articles_per_request(2)
        .configure(|cfg| {
            cfg.max_art_tries = 3;
            cfg.disconnect_on_empty_queue = false;
        })
        .build()
        .await;

    let warmup_id = h
        .add_nzb_with_opts(
            "warmup.nzb",
            &warmup_nzb,
            AddJobOptions {
                name: Some("AuthWarmup".into()),
                ..Default::default()
            },
        )
        .await
        .nzo_ids
        .remove(0);
    tokio::time::timeout(Duration::from_secs(10), h.engine.run_until_idle())
        .await
        .expect("warmup job must complete")
        .unwrap();
    assert_eq!(h.history(&warmup_id).status, "Completed");
    assert_eq!(primary_st.sessions_opened.load(Ordering::SeqCst), 1);
    assert_eq!(backup_st.requested_ids.lock().len(), 0);
    primary_st.requested_ids.lock().clear();

    *primary_st.auth_error_always.lock() = Some("481 Authentication rejected".into());
    let barrier = Arc::new(Notify::new());
    for mid in &mids {
        let body = articles.get(mid).unwrap().clone();
        primary_st.push_script(
            mid,
            ScriptedResponse::BarrierThen {
                barrier: Arc::clone(&barrier),
                inner: Box::new(ScriptedResponse::DisconnectMidBody {
                    body,
                    cut_after_bytes: 32,
                }),
            },
        );
    }

    let nzo_id = h
        .add_nzb_with_opts(
            "auth_race.nzb",
            &nzb_xml,
            AddJobOptions {
                name: Some("AuthDeathInflightDisconnect".into()),
                ..Default::default()
            },
        )
        .await
        .nzo_ids
        .remove(0);

    let run_engine = Arc::clone(&h.engine);
    let run_handle = tokio::spawn(async move { run_engine.run_until_idle().await });

    let mut ready = false;
    let wait = nzbrush_test_support::Poll::within(std::time::Duration::from_millis(5000));
    while !wait.expired() {
        if backup_st.requested_ids.lock().len() >= 4 && !primary_st.requested_ids.lock().is_empty()
        {
            ready = true;
            break;
        }
        wait.retry().await;
    }
    assert!(
        ready,
        "expected conn 2 auth failure to route >= 4 segments to backup while conn 1 has >= 1 BODY waiting on barrier (backup={}, primary={})",
        backup_st.requested_ids.lock().len(),
        primary_st.requested_ids.lock().len()
    );

    tokio::task::yield_now().await;
    barrier.notify_waiters();

    tokio::time::timeout(Duration::from_secs(15), run_handle)
        .await
        .expect("download must not hang when in-flight conn disconnects after provider auth death")
        .expect("run_until_idle task must not panic")
        .unwrap();

    let hist = h.history(&nzo_id);
    assert_eq!(hist.status, "Completed", "{:?}", hist.fail_message);
    let final_bytes = std::fs::read(published_file_path(&hist.storage, "auth_race.bin")).unwrap();
    assert_eq!(sha256_hex(&final_bytes), expected_sha);

    assert_eq!(backup_st.requested_ids.lock().len(), 6);
    for mid in &mids {
        assert_eq!(backup_st.requests_for(mid), 1);
    }
}

#[tokio::test]
async fn test_same_tier_providers_low_max_inflight_articles_does_not_hang_or_false_430() {
    for max_inflight in [2usize, 1usize] {
        let seg_size = 2048usize;
        let payload =
            deterministic_bytes(6 * seg_size, 0x5A3E_71E2_0000_0000 ^ (max_inflight as u64));
        let expected_sha = sha256_hex(&payload);

        let (nzb_xml, articles) = build_nzb_simple(
            &format!("SameTierLowInflight_{max_inflight}"),
            &[("same_tier.bin", &payload)],
            seg_size,
        );
        let mids = file_segment_message_ids(&nzb_xml, "same_tier.bin");
        assert_eq!(mids.len(), 6);
        let missing_mid = mids[0].clone();

        let prov_a_st = Arc::new(MockNntpState::default());
        prov_a_st.insert_articles(articles.clone());
        prov_a_st.articles.lock().remove(&missing_mid);

        let prov_b_st = Arc::new(MockNntpState::default());
        prov_b_st.insert_articles(articles);

        let h = EngineTestHarness::builder()
            .with_state(Arc::clone(&prov_a_st))
            .server_name("prov_a")
            .articles_per_request(2)
            .add_plain_server(Arc::clone(&prov_b_st), |s| {
                s.name = "prov_b".into();
                s.display_name = "prov_b".into();
                s.priority = 0;
            })
            .configure(move |cfg| {
                cfg.max_inflight_articles = max_inflight;
                cfg.direct_unpack = false;
            })
            .build()
            .await;

        let nzo_id = h
            .add_nzb_with_opts(
                &format!("same_tier_{max_inflight}.nzb"),
                &nzb_xml,
                AddJobOptions {
                    name: Some(format!("SameTierLowInflight_{max_inflight}")),
                    ..Default::default()
                },
            )
            .await
            .nzo_ids
            .remove(0);

        tokio::time::timeout(Duration::from_secs(15), h.engine.run_until_idle())
            .await
            .unwrap_or_else(|_| {
                panic!("max_inflight={max_inflight}: same-tier failover hung past 15s timeout")
            })
            .unwrap();

        let hist = h.history(&nzo_id);
        assert_eq!(hist.status, "Completed", "{:?}", hist.fail_message);
        let final_bytes =
            std::fs::read(published_file_path(&hist.storage, "same_tier.bin")).unwrap();
        assert_eq!(sha256_hex(&final_bytes), expected_sha);
        assert!(prov_b_st.requests_for(&missing_mid) >= 1);
    }
}
