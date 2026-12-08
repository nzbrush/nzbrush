use flate2::write::GzEncoder;
use flate2::Compression;
use jiff::Timestamp;
use nzbrush_api::spawn_http_server;
use nzbrush_core::archive::{extract_archive_set, ExtractOutcome, PasswordCandidate};
use nzbrush_core::config::{Config, PostProcessLevel, ProxyConfig, ServerConfig};
use nzbrush_core::migrate::import_legacy_queue_json_detailed;
use nzbrush_core::nzb::{NzbDocument, NzbMeta};
use nzbrush_core::rar::{
    aes_cbc_encrypt, create_rar4_volumes_real, rar4_derive_aes128_key_iv,
    rar4_derive_aes128_key_iv_ex,
};
use nzbrush_core::state::{JobRecord, JobSource, JobStatus, StateStore};
use nzbrush_core::yenc::encode_yenc;
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use nzbrush_nntp::pool::ProviderPool;
use nzbrush_testkit::fixtures::{build_nzb_for_files, build_three_part_fixture, sha256_hex};
use nzbrush_testkit::mock_nntp::{MockNntpServer, MockNntpState, ScriptedResponse};
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::sync::Notify;

fn local_srv(name: &str, port: u16, priority: u8, connections: usize) -> ServerConfig {
    ServerConfig {
        name: name.into(),
        display_name: name.into(),
        host: "127.0.0.1".into(),
        port,
        connections,
        priority,
        enabled: true,
        timeout_secs: 10,
        ..Default::default()
    }
}

/// Build a real RAR4 archive with `-hp` encrypted headers (`MHD_PASSWORD | MHD_ENCRYPTVER`)
/// and encrypted file payloads using `rar4_derive_aes128_key_iv_ex` for a given `rar350_mode`.
fn write_rar4_encrypted_header_archive(
    dest: &Path,
    files: &[(&str, &[u8])],
    password: &str,
    rar350_mode: bool,
    encrypt_ver: u8,
) {
    let mut out = Vec::new();
    out.extend_from_slice(b"Rar!\x1a\x07\x00");

    // MAIN_HEAD (0x73) with MHD_PASSWORD (0x0080) | MHD_ENCRYPTVER (0x0200), size = 14
    let mut main_hdr = Vec::with_capacity(14);
    main_hdr.extend_from_slice(&[0u8; 2]); // crc placeholder
    main_hdr.push(0x73);
    main_hdr.extend_from_slice(&(0x0080u16 | 0x0200u16).to_le_bytes());
    main_hdr.extend_from_slice(&14u16.to_le_bytes());
    main_hdr.extend_from_slice(&[0u8; 6]); // reserved
    main_hdr.push(encrypt_ver);
    let mcrc = (crc32fast::hash(&main_hdr[2..]) & 0xFFFF) as u16;
    main_hdr[0..2].copy_from_slice(&mcrc.to_le_bytes());
    out.extend_from_slice(&main_hdr);

    for (idx, &(fname, raw)) in files.iter().enumerate() {
        let mut file_salt = [0u8; 8];
        for (i, b) in file_salt.iter_mut().enumerate() {
            *b = ((idx * 31 + i * 19 + 7) & 0xFF) as u8;
        }
        let (fkey, fiv) = rar4_derive_aes128_key_iv_ex(password, Some(&file_salt), rar350_mode);
        let enc_data = aes_cbc_encrypt(&fkey, &fiv, raw);

        let nb = fname.as_bytes();
        let head_size = (32 + nb.len() + 8) as u16;
        let flags: u16 = 0x8000 | 0x0004 | 0x0400; // LHD_LONG_BLOCK | LHD_PASSWORD | LHD_SALT
        let mut fhdr = Vec::with_capacity(head_size as usize);
        fhdr.extend_from_slice(&[0, 0]);
        fhdr.push(0x74);
        fhdr.extend_from_slice(&flags.to_le_bytes());
        fhdr.extend_from_slice(&head_size.to_le_bytes());
        fhdr.extend_from_slice(&(enc_data.len() as u32).to_le_bytes());
        fhdr.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        fhdr.push(3);
        fhdr.extend_from_slice(&crc32fast::hash(raw).to_le_bytes());
        fhdr.extend_from_slice(&0u32.to_le_bytes());
        fhdr.push(29);
        fhdr.push(0x30);
        fhdr.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        fhdr.extend_from_slice(&0o100644u32.to_le_bytes());
        fhdr.extend_from_slice(nb);
        fhdr.extend_from_slice(&file_salt);
        let fcrc = (crc32fast::hash(&fhdr[2..]) & 0xFFFF) as u16;
        fhdr[0..2].copy_from_slice(&fcrc.to_le_bytes());

        let mut hdr_salt = [0u8; 8];
        for (i, b) in hdr_salt.iter_mut().enumerate() {
            *b = ((idx * 43 + i * 13 + 3) & 0xFF) as u8;
        }
        let (hkey, hiv) = rar4_derive_aes128_key_iv_ex(password, Some(&hdr_salt), rar350_mode);
        let enc_hdr = aes_cbc_encrypt(&hkey, &hiv, &fhdr);

        out.extend_from_slice(&hdr_salt);
        out.extend_from_slice(&enc_hdr);
        out.extend_from_slice(&enc_data);
    }

    // Encrypted ENDARC (0x7B)
    let mut ehdr = vec![0u8, 0, 0x7B, 0, 0, 7, 0];
    let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
    ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
    let end_salt = [0xA1u8, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x17, 0x28];
    let (ekey, eiv) = rar4_derive_aes128_key_iv_ex(password, Some(&end_salt), rar350_mode);
    out.extend_from_slice(&end_salt);
    out.extend_from_slice(&aes_cbc_encrypt(&ekey, &eiv, &ehdr));

    std::fs::write(dest, out).unwrap();
}

/// Legacy queue migration discovers nested `<job>/__ADMIN__/*.nzb.gz`, imports all files,
/// skips slots missing an NZB (never creating hollow 0-file jobs), and engine fails any 0-file job.
#[tokio::test]
async fn test_queue_migration_nested_admin_nzb_gz_and_empty_job_guard() {
    let tmp = TempDir::new().unwrap();
    let leg_incomplete = tmp.path().join("legacy_incomplete");

    // Job 1: 4 files stored in `<job>/__ADMIN__/job1.nzb.gz`
    let files1: Vec<(String, Vec<u8>)> = (0..4)
        .map(|i| (format!("alpha_{i}.bin"), vec![(i as u8 + 1) * 17; 1024]))
        .collect();
    let files1_ref: Vec<(&str, &[u8])> = files1
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let (nzb1_xml, articles1) = build_nzb_for_files(
        "LegacyJobOne",
        &files1_ref,
        512,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );
    let admin1 = leg_incomplete.join("LegacyJobOne").join("__ADMIN__");
    std::fs::create_dir_all(&admin1).unwrap();
    {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(nzb1_xml.as_bytes()).unwrap();
        std::fs::write(admin1.join("LegacyJobOne.nzb.gz"), gz.finish().unwrap()).unwrap();
    }

    // Job 2: 3 files stored in `<job>/__ADMIN__/job2.nzb.gz`
    let files2: Vec<(String, Vec<u8>)> = (0..3)
        .map(|i| (format!("beta_{i}.bin"), vec![(i as u8 + 5) * 23; 1024]))
        .collect();
    let files2_ref: Vec<(&str, &[u8])> = files2
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let (nzb2_xml, articles2) = build_nzb_for_files(
        "LegacyJobTwo",
        &files2_ref,
        512,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );
    let admin2 = leg_incomplete.join("LegacyJobTwo").join("__ADMIN__");
    std::fs::create_dir_all(&admin2).unwrap();
    {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(nzb2_xml.as_bytes()).unwrap();
        std::fs::write(admin2.join("LegacyJobTwo.nzb.gz"), gz.finish().unwrap()).unwrap();
    }

    // Job 3: directory exists with NO `.nzb` or `.nzb.gz` -> must be skipped, NOT falsely completed!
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

    let nntp_state = Arc::new(MockNntpState::default());
    nntp_state.insert_articles(articles1);
    nntp_state.insert_articles(articles2);
    let nntp = MockNntpServer::start_plain(nntp_state).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("nzb_data"));
    cfg.servers = vec![local_srv("srv1", nntp.addr.port(), 0, 2)];
    cfg.ensure_dirs().unwrap();

    let store = StateStore::open(cfg.admin_dir.join("nzbrush_state.db")).unwrap();
    let (jobs_imported, files_imported, warnings) = import_legacy_queue_json_detailed(
        &store,
        &cfg.download_dir,
        queue_json,
        Some(&leg_incomplete),
    )
    .unwrap();
    assert_eq!(
        jobs_imported, 2,
        "Only the 2 jobs with valid NZBs must be imported"
    );
    assert_eq!(
        files_imported, 7,
        "All 7 files across both jobs must be imported"
    );
    assert_eq!(warnings.len(), 1, "Missing-NZB job must produce a warning");
    assert!(store.get_job("leg_nzo_3").unwrap().is_none());
    assert_eq!(store.get_job_files("leg_nzo_1").unwrap().len(), 4);
    assert_eq!(store.get_job_files("leg_nzo_2").unwrap().len(), 3);

    // Also insert a synthetic hollow 0-file job directly in DB to verify engine defense-in-depth
    let hollow = JobRecord {
        nzo_id: "hollow_0".into(),
        name: "HollowJob".into(),
        source: JobSource {
            kind: "test".into(),
            origin: "test".into(),
            original_filename: None,
        },
        category: "*".into(),
        priority: nzbrush_core::config::Priority::Normal,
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

    let engine = NzbEngine::new(cfg.clone()).unwrap();
    engine.run_until_idle().await.unwrap();

    // Verify all 7 files of the 2 migrated jobs completed with exact SHA-256 hashes
    let h1 = engine.get_history_item("leg_nzo_1").unwrap().unwrap();
    assert_eq!(h1.status, "Completed");
    for (fname, expected) in &files1 {
        let actual = std::fs::read(Path::new(&h1.storage).join(fname)).unwrap();
        assert_eq!(sha256_hex(&actual), sha256_hex(expected));
    }

    let h2 = engine.get_history_item("leg_nzo_2").unwrap().unwrap();
    assert_eq!(h2.status, "Completed");
    for (fname, expected) in &files2 {
        let actual = std::fs::read(Path::new(&h2.storage).join(fname)).unwrap();
        assert_eq!(sha256_hex(&actual), sha256_hex(expected));
    }

    // Hollow 0-file job must FAIL, never falsely complete!
    let h_hollow = engine.get_history_item("hollow_0").unwrap().unwrap();
    assert_eq!(h_hollow.status, "Failed");

    nntp.shutdown();
}

/// Two articles, no PAR2. Primary provider returns bad pcrc32 on article 1;
/// backup provider holds intact copy. NZBrush must request ONLY article 1 from backup
/// and complete with exact 16 KiB SHA-256.
#[tokio::test]
async fn test_corrupt_crc_primary_provider_fails_over_to_backup() {
    let tmp = TempDir::new().unwrap();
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

    // Corrupt a payload byte on seg1 served by primary provider so pcrc32 check fails
    let mut seg1_bad = seg1_good.clone();
    if let Some(pos) = seg1_bad.windows(6).position(|w| w == b"=ypart") {
        if let Some(nl) = seg1_bad[pos..].iter().position(|&b| b == b'\n') {
            let body_byte = pos + nl + 5;
            if body_byte < seg1_bad.len() {
                seg1_bad[body_byte] ^= 0x55;
            }
        }
    }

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
    let primary_srv = MockNntpServer::start_plain(primary_st.clone()).await;

    let backup_st = Arc::new(MockNntpState::default());
    backup_st.insert_articles(HashMap::from([
        ("crc_seg1@nzbrush.invalid".to_string(), seg1_good),
        ("crc_seg2@nzbrush.invalid".to_string(), seg2_good),
    ]));
    let backup_srv = MockNntpServer::start_plain(backup_st.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("crc_failover"));
    cfg.servers = vec![
        local_srv("primary", primary_srv.addr.port(), 0, 2),
        local_srv("backup", backup_srv.addr.port(), 1, 2),
    ];

    let engine = NzbEngine::new(cfg).unwrap();
    let add = engine
        .add_nzb_bytes(
            "crc16k.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("CrcFailoverJob".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = &add.nzo_ids[0];
    engine.run_until_idle().await.unwrap();

    let hist = engine.get_history_item(nzo_id).unwrap().unwrap();
    assert_eq!(
        hist.status, "Completed",
        "Backup provider must repair bad CRC segment"
    );
    let final_path = if Path::new(&hist.storage).is_file() {
        std::path::PathBuf::from(&hist.storage)
    } else {
        Path::new(&hist.path).join("payload16k.bin")
    };
    let final_bytes = std::fs::read(&final_path).unwrap();
    assert_eq!(final_bytes.len(), 16 * 1024);
    assert_eq!(sha256_hex(&final_bytes), expected_hash);

    // Backup provider MUST have been asked ONLY for segment 1 (never segment 2!)
    assert_eq!(backup_st.requests_for("crc_seg1@nzbrush.invalid"), 1);
    assert_eq!(backup_st.requests_for("crc_seg2@nzbrush.invalid"), 0);

    primary_srv.shutdown();
    backup_srv.shutdown();
}

/// 6 files, 1 connection, pipeline depth 1. Pause globally while BODY #1 is in flight;
/// after releasing BODY #1, server must receive 0 additional BODY requests until resumed!
#[tokio::test]
async fn test_global_pause_stops_mid_download_after_inflight_article() {
    let tmp = TempDir::new().unwrap();
    let files: Vec<(String, Vec<u8>)> = (0..6)
        .map(|i| (format!("part_{i}.bin"), vec![(i as u8 + 1) * 31; 1024]))
        .collect();
    let files_ref: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let (nzb_xml, articles) = build_nzb_for_files(
        "PauseMidJob",
        &files_ref,
        2048,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );

    let nntp_st = Arc::new(MockNntpState::default());
    nntp_st.insert_articles(articles.clone());

    // Gate file 0's sole segment on a barrier so we can pause while BODY #1 is in flight
    let parsed_doc = nzbrush_core::nzb::parse_nzb(nzb_xml.as_bytes(), false)
        .unwrap()
        .document;
    let first_msg_id = parsed_doc.files[0].segments[0].message_id.clone();
    let first_body = articles.get(&first_msg_id).unwrap().clone();
    let gate = Arc::new(Notify::new());
    nntp_st.push_script(
        &first_msg_id,
        ScriptedResponse::BarrierThen {
            barrier: gate.clone(),
            inner: Box::new(ScriptedResponse::Body(first_body)),
        },
    );
    let nntp = MockNntpServer::start_plain(nntp_st.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("pause_data"));
    cfg.api_key = "k_pause".into();
    cfg.articles_per_request = 1;
    cfg.max_inflight_articles = 1;
    cfg.servers = vec![local_srv("srv1", nntp.addr.port(), 0, 1)];

    let engine = NzbEngine::new(cfg).unwrap();
    let (addr, srv_h) = spawn_http_server(engine.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let base = format!("http://{addr}/api");
    let loops = engine.spawn_background_loops();

    let add = engine
        .add_nzb_bytes(
            "six.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("PauseMidJob".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    // Wait until BODY #1 has actually arrived at NNTP server
    let mut arrived = false;
    for _ in 0..100 {
        if nntp_st.requested_ids.lock().len() == 1 {
            arrived = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(arrived, "First BODY request should reach server");

    // Issue global pause via HTTP API BEFORE releasing BODY #1
    let client = reqwest::Client::new();
    let pause_resp: serde_json::Value = client
        .get(format!("{base}?mode=pause&apikey=k_pause"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pause_resp["status"], true);

    // Release BODY #1 response
    gate.notify_one();

    // Wait 500ms while paused -> server MUST still have received ONLY 1 BODY request!
    tokio::time::sleep(Duration::from_millis(500)).await;
    let count_while_paused = nntp_st.requested_ids.lock().len();
    assert_eq!(
        count_while_paused, 1,
        "Global pause must stop before dispatching remaining 5 articles; got {count_while_paused} requests"
    );

    // Resume via HTTP API -> remaining 5 files must download and complete cleanly!
    let res_resp: serde_json::Value = client
        .get(format!("{base}?mode=resume&apikey=k_pause"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(res_resp["status"], true);

    let mut completed = false;
    for _ in 0..150 {
        if let Some(h) = engine.get_history_item(&nzo_id).unwrap() {
            if h.status == "Completed" {
                for (fname, expected) in &files {
                    let actual = std::fs::read(Path::new(&h.storage).join(fname)).unwrap();
                    assert_eq!(sha256_hex(&actual), sha256_hex(expected));
                }
                completed = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(completed, "Job should finish after resume");
    assert_eq!(nntp_st.requested_ids.lock().len(), 6);

    loops.abort_all();
    srv_h.abort();
    nntp.shutdown();
}

/// Encrypted archives:
/// - RAR4 64-char password (`sha1_process_rar29` active vs clean SHA-1)
/// - RAR4 `-hp` encrypted headers with 16-, 64-, and 128-char passwords (`MAXPASSWORD=127` cap!)
/// - Real 7z AES256SHA256 encrypted archive
/// - Real AES-256 ZIP archive
#[test]
fn test_encrypted_archives_rar4_long_pw_hp_7z_aes256_and_zip_aes256() {
    let tmp = TempDir::new().unwrap();
    let sample_a = b"Archive payload alpha: repeated text repeated text repeated text 1234567890!";
    let sample_b = b"Archive payload beta: 0123456789abcdef0123456789abcdef";

    // 1. Verify `sha1_process_rar29` (rar350_mode=true) diverges from clean SHA-1 on 64-char passwords
    //    and matches 127-char truncation on 128-char passwords!
    let pw16 = "p".repeat(16);
    let pw64 = "A1b2C3d4E5f6G7h8".repeat(4); // 64 chars
    let pw128 = format!("{}Z", "K9m8N7p6".repeat(15) + "1234567"); // 128 chars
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

    // 2. RAR4 compressed + encrypted with 64-char password (no -hp)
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
    match extract_archive_set(
        &vols_64[0],
        &vols_64,
        &out_64,
        false,
        &[PasswordCandidate {
            value: pw64.clone(),
            source: "test".into(),
        }],
    )
    .unwrap()
    {
        ExtractOutcome::Success(_) => {
            assert_eq!(std::fs::read(out_64.join("a.txt")).unwrap(), sample_a);
            assert_eq!(std::fs::read(out_64.join("b.txt")).unwrap(), sample_b);
        }
        other => panic!("Expected RAR4 64-char success, got {other:?}"),
    }

    // 3. RAR4 `-hp` encrypted headers with 16-, 64-, and 128-char passwords (both rar350_mode=true & false)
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
        // Wrong password must fail cleanly
        let bad_out = tmp.path().join(format!("bad_{tag}"));
        let bad_res = extract_archive_set(
            &p,
            std::slice::from_ref(&p),
            &bad_out,
            false,
            &[PasswordCandidate {
                value: "wrong-pw".into(),
                source: "test".into(),
            }],
        )
        .unwrap();
        assert!(matches!(
            bad_res,
            ExtractOutcome::WrongPassword { encrypted: true }
        ));

        // Right password must extract exact bytes
        let ok_out = tmp.path().join(format!("ok_{tag}"));
        match extract_archive_set(
            &p,
            std::slice::from_ref(&p),
            &ok_out,
            false,
            &[PasswordCandidate {
                value: pw.to_string(),
                source: "test".into(),
            }],
        )
        .unwrap()
        {
            ExtractOutcome::Success(rep) => {
                assert!(rep.encrypted);
                assert_eq!(std::fs::read(ok_out.join("f1.bin")).unwrap(), sample_a);
                assert_eq!(std::fs::read(ok_out.join("f2.bin")).unwrap(), sample_b);
            }
            other => panic!("Expected {tag} success, got {other:?}"),
        }
    }

    // 4. Real 7z AES256SHA256 encrypted archive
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
    let out_7z_bad = tmp.path().join("out_7z_bad");
    assert!(matches!(
        extract_archive_set(
            &sz_path,
            std::slice::from_ref(&sz_path),
            &out_7z_bad,
            false,
            &[PasswordCandidate {
                value: "wrong-7z".into(),
                source: "test".into(),
            }],
        )
        .unwrap(),
        ExtractOutcome::WrongPassword { encrypted: true }
    ));
    let out_7z_ok = tmp.path().join("out_7z_ok");
    match extract_archive_set(
        &sz_path,
        std::slice::from_ref(&sz_path),
        &out_7z_ok,
        false,
        &[PasswordCandidate {
            value: "secret-7z-pw".into(),
            source: "test".into(),
        }],
    )
    .unwrap()
    {
        ExtractOutcome::Success(rep) => {
            assert!(rep.encrypted);
            assert_eq!(
                std::fs::read(out_7z_ok.join("hello7z.txt")).unwrap(),
                sample_a
            );
        }
        other => panic!("Expected 7z AES256SHA256 success, got {other:?}"),
    }

    // 5. Real AES-256 ZIP archive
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
    let out_zip_bad = tmp.path().join("out_zip_bad");
    assert!(matches!(
        extract_archive_set(
            &zip_path,
            std::slice::from_ref(&zip_path),
            &out_zip_bad,
            false,
            &[PasswordCandidate {
                value: "wrong-zip".into(),
                source: "test".into(),
            }],
        )
        .unwrap(),
        ExtractOutcome::WrongPassword { encrypted: true }
    ));
    let out_zip_ok = tmp.path().join("out_zip_ok");
    match extract_archive_set(
        &zip_path,
        std::slice::from_ref(&zip_path),
        &out_zip_ok,
        false,
        &[PasswordCandidate {
            value: "secret-zip-pw".into(),
            source: "test".into(),
        }],
    )
    .unwrap()
    {
        ExtractOutcome::Success(rep) => {
            assert!(rep.encrypted);
            assert_eq!(
                std::fs::read(out_zip_ok.join("hellozip.txt")).unwrap(),
                sample_b
            );
        }
        other => panic!("Expected AES-256 ZIP success, got {other:?}"),
    }
}

/// Runtime API mutations (adding a provider + setting speedlimit) persist to TOML
/// and survive a full engine restart reload.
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
    let (addr, srv_h) = spawn_http_server(engine.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let base = format!("http://{addr}/api");
    let client = reqwest::Client::new();

    // Add provider via API
    let r_srv: serde_json::Value = client
        .get(format!(
            "{base}?mode=set_server&name=newprov&host=127.0.0.1&port=1199&connections=6&apikey=k_persist"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_srv["status"], true);

    // Configure bandwidth_max=10M and speedlimit=30 (30% = 3145728 B/s)
    let r_max: serde_json::Value = client
        .get(format!(
            "{base}?mode=set_config&keyword=bandwidth_max&value=10M&apikey=k_persist"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_max["status"], true);

    let r_lim: serde_json::Value = client
        .get(format!(
            "{base}?mode=config&name=speedlimit&value=30&apikey=k_persist"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_lim["status"], true);
    assert_eq!(r_lim["speedlimit_abs"], 3_145_728);

    srv_h.abort();
    drop(engine);

    // Simulate restart: reload Config from disk into a fresh NzbEngine!
    let reloaded_cfg = Config::load_toml(&cfg_path).unwrap();
    assert!(
        reloaded_cfg
            .servers
            .iter()
            .any(|s| s.name == "newprov" && s.port == 1199),
        "Added provider must survive restart"
    );
    assert_eq!(reloaded_cfg.bandwidth_max_bps, 10 * 1024 * 1024);
    assert_eq!(
        reloaded_cfg.speedlimit_percent, None,
        "Transient speedlimit percentage must reset across restart while bandwidth_max persists"
    );
    assert_eq!(reloaded_cfg.bandwidth_limit_bps, 0);

    let restarted = NzbEngine::new(reloaded_cfg).unwrap();
    assert_eq!(
        restarted.diagnostics().bandwidth_limit_bps,
        10 * 1024 * 1024,
        "Restarted engine must enforce 100% of persisted bandwidth_max_bps"
    );
    assert!(restarted
        .server_stats()
        .iter()
        .any(|s| s.server_name == "newprov"));
}

/// Queue switch, bulk file reorder, and rolling stats:
/// - `switch` accepts two `nzo_id`s and returns HTTP 200 with `{position, priority}`
/// - `move_nzf_bulk` returns `nzf_ids` in response
/// - `get_files` includes `age` and `mbleft`
/// - Provider rolling day/week/month byte counters roll over across UTC period boundaries
#[tokio::test]
async fn test_queue_switch_by_id_move_nzf_bulk_get_files_and_rolling_stats() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("api"));
    cfg.api_key = "k_p2".into();
    let engine = NzbEngine::new(cfg).unwrap();
    engine.pause_global(None).await;

    let (addr, srv_h) = spawn_http_server(engine.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let base = format!("http://{addr}/api");
    let client = reqwest::Client::new();

    let fix_a = build_three_part_fixture();
    let files_b: Vec<(String, Vec<u8>)> = vec![
        ("file0.bin".into(), vec![1u8; 4096]),
        ("file1.bin".into(), vec![2u8; 4096]),
        ("file2.bin".into(), vec![3u8; 4096]),
    ];
    let files_b_ref: Vec<(&str, &[u8])> = files_b
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let (nzb_b_xml, _) = build_nzb_for_files(
        "JobB",
        &files_b_ref,
        4096,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );

    let id1 = engine
        .add_nzb_bytes(
            "a.nzb",
            fix_a.nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("JobA".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids
        .remove(0);
    let id2 = engine
        .add_nzb_bytes(
            "b.nzb",
            nzb_b_xml.as_bytes(),
            AddJobOptions {
                name: Some("JobB".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids
        .remove(0);

    // 1. `switch` using two real `nzo_id`s -> HTTP 200 + position & priority
    let sw_resp = client
        .get(format!(
            "{base}?mode=switch&value={id2}&value2={id1}&apikey=k_p2"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(sw_resp.status(), 200);
    let sw_json: serde_json::Value = sw_resp.json().await.unwrap();
    assert_eq!(sw_json["status"], true);
    assert_eq!(sw_json["result"]["position"], 0);
    assert_eq!(sw_json["result"]["priority"], 0);

    let active = engine.list_active_jobs().unwrap();
    assert_eq!(active[0].nzo_id, id2);
    assert_eq!(active[1].nzo_id, id1);

    // 2. `get_files` includes `age` and `mbleft`
    let gf_json: serde_json::Value = client
        .get(format!("{base}?mode=get_files&value={id2}&apikey=k_p2"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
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

    // 3. `move_nzf_bulk` returns `nzf_ids` reflecting new file order
    let last_nzf = flist[2]["nzf_id"].as_str().unwrap().to_string();
    let mv_json: serde_json::Value = client
        .get(format!(
            "{base}?mode=move_nzf_bulk&name=top&value={id2}&nzf_ids={last_nzf}&apikey=k_p2"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mv_json["status"], true);
    let moved_ids = mv_json["nzf_ids"]
        .as_array()
        .expect("move_nzf_bulk must return nzf_ids array");
    assert_eq!(moved_ids[0].as_str().unwrap(), last_nzf);

    srv_h.abort();

    // 4. Rolling UTC day/week/month provider traffic counters
    let pool = ProviderPool::new(
        vec![local_srv("meter", 1199, 0, 1)],
        ProxyConfig::default(),
        1,
        1,
        0,
        &[],
    );
    let day1: Timestamp = "2026-03-02T10:00:00Z".parse().unwrap(); // Monday
    let day2: Timestamp = "2026-03-03T10:00:00Z".parse().unwrap(); // Tuesday (same week & month)
    let next_week: Timestamp = "2026-03-10T10:00:00Z".parse().unwrap(); // Next week, same month
    let next_month: Timestamp = "2026-04-01T10:00:00Z".parse().unwrap(); // Next month

    pool.record_server_bytes_at("meter", 1000, day1);
    let s1 = &pool.all_stats_at(day1)[0];
    assert_eq!(
        (s1.bytes_total, s1.bytes_day, s1.bytes_week, s1.bytes_month),
        (1000, 1000, 1000, 1000)
    );

    let s2 = &pool.all_stats_at(day2)[0];
    assert_eq!(
        (s2.bytes_total, s2.bytes_day, s2.bytes_week, s2.bytes_month),
        (1000, 0, 1000, 1000)
    );

    pool.record_server_bytes_at("meter", 500, day2);
    let s3 = &pool.all_stats_at(next_week)[0];
    assert_eq!(
        (s3.bytes_total, s3.bytes_day, s3.bytes_week, s3.bytes_month),
        (1500, 0, 0, 1500)
    );

    let s4 = &pool.all_stats_at(next_month)[0];
    assert_eq!(
        (s4.bytes_total, s4.bytes_day, s4.bytes_week, s4.bytes_month),
        (1500, 0, 0, 0)
    );
}
