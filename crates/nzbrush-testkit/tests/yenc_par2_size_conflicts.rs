use nzbrush_core::config::{Config, PostProcessLevel, ServerConfig};
use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
use nzbrush_core::par2::{create_par2_set, load_par2_files, verify_par2_set};
use nzbrush_core::state::{JobStatus, SegmentState};
use nzbrush_core::yenc::encode_yenc;
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use nzbrush_testkit::fixtures::sha256_hex;
use nzbrush_testkit::mock_nntp::{MockNntpServer, MockNntpState, ScriptedResponse};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::Notify;

fn make_server_cfg(
    name: &str,
    addr: std::net::SocketAddr,
    prio: u8,
    conns: usize,
) -> ServerConfig {
    ServerConfig {
        name: name.into(),
        display_name: name.into(),
        host: addr.ip().to_string(),
        port: addr.port(),
        connections: conns,
        priority: prio,
        timeout_secs: 10,
        ..ServerConfig::default()
    }
}

fn deterministic_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut s = seed ^ 0x9E37_79B9_7F4A_7C15;
    let (chunks, tail) = out.as_chunks_mut::<8>();
    for chunk in chunks {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        *chunk = s.to_le_bytes();
    }
    if !tail.is_empty() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        let rem = s.to_le_bytes();
        tail.copy_from_slice(&rem[..tail.len()]);
    }
    out
}

/// Fast yEnc encoder for printable ASCII payloads (`0x00..0x3F` shifted by +42 => `42..105`,
/// zero special bytes `[0, 10, 13, 32, 46, 61]`, zero escapes) used by the 250 MB 326-segment test
/// so debug-profile encoding finishes in < 100 ms while still producing 100% compliant yEnc frames.
fn encode_yenc_fast_clean(
    clean_data: &[u8],
    ybegin_name: &str,
    part: u32,
    total_parts: u32,
    begin_1based: u64,
    end_1based: u64,
    declared_ybegin_size: u64,
) -> Vec<u8> {
    let line_len = 128usize;
    let num_lines = clean_data.len().div_ceil(line_len);
    let mut out = Vec::with_capacity(clean_data.len() + num_lines * 2 + 256);
    out.extend_from_slice(
        format!(
            "=ybegin part={part} total={total_parts} line={line_len} size={declared_ybegin_size} name={ybegin_name}\r\n=ypart begin={begin_1based} end={end_1based}\r\n"
        )
        .as_bytes(),
    );
    for line in clean_data.chunks(line_len) {
        let start_pos = out.len();
        out.resize(start_pos + line.len(), 0);
        for (dst, &src) in out[start_pos..start_pos + line.len()].iter_mut().zip(line) {
            debug_assert!(src < 64 && src + 42 != b'=' && src + 42 != b'.');
            *dst = src + 42;
        }
        out.extend_from_slice(b"\r\n");
    }
    let part_crc = crc32fast::hash(clean_data);
    out.extend_from_slice(
        format!(
            "=yend size={} part={part} pcrc32={part_crc:08x}\r\n",
            clean_data.len()
        )
        .as_bytes(),
    );
    out
}

struct SixSegFixture {
    payload: Vec<u8>,
    expected_sha256: String,
    par2_index_bytes: Vec<u8>,
    seg_ranges: Vec<(usize, usize)>,
    normal_articles: HashMap<String, Vec<u8>>,
    obfuscated_articles: HashMap<String, Vec<u8>>,
}

fn build_4mib_6seg_fixture() -> SixSegFixture {
    const TOTAL_LEN: usize = 4 * 1024 * 1024; // 4,194,304 bytes
    let payload = deterministic_bytes(TOTAL_LEN, 0x2026_1207);
    let expected_sha256 = sha256_hex(&payload);

    // Build matching index-only PAR2 (0 recovery blocks; slice_size = 262,144 => 16 slices)
    let tmp = tempdir().unwrap();
    let src_path = tmp.path().join("volume.r41");
    std::fs::write(&src_path, &payload).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&src_path),
        tmp.path(),
        "volume",
        262_144,
        &[],
    )
    .unwrap();
    assert_eq!(par2_paths.len(), 1, "index-only PAR2 must emit 1 .par2 file");
    let par2_index_bytes = std::fs::read(&par2_paths[0]).unwrap();

    // 6 segments partitioning 4,194,304 bytes (5 x 700,000 + 1 x 694,304)
    let seg_sizes = [700_000usize, 700_000, 700_000, 700_000, 700_000, 694_304];
    assert_eq!(seg_sizes.iter().sum::<usize>(), TOTAL_LEN);

    // Obfuscated per-segment metadata: distinct names, distinct `total`, and bogus `=ybegin size`
    // values such that segments 2..=6 all have `=ypart end > =ybegin size`.
    let bogus_totals: [(u32, u64, &str); 6] = [
        (19, 1_111_111, "a91f00c2.tmp"),
        (42, 850_432, "b73e19d4.bin"),
        (7, 1_234_567, "c54d28e1.dat"),
        (88, 612_009, "d18a77f3.raw"),
        (13, 945_320, "e02b65a8.oct"),
        (51, 533_100, "f89c34b7.part"),
    ];

    let mut normal_articles = HashMap::new();
    let mut obfuscated_articles = HashMap::new();
    let mut seg_ranges = Vec::with_capacity(6);
    let whole_crc = crc32fast::hash(&payload);

    let mut offset = 0usize;
    for (idx, &sz) in seg_sizes.iter().enumerate() {
        let part_num = (idx + 1) as u32;
        let begin_1 = (offset + 1) as u64;
        let end_1 = (offset + sz) as u64;
        let chunk = &payload[offset..offset + sz];
        seg_ranges.push((offset, offset + sz));

        let mid = format!("vol-seg-{part_num}@test.invalid");
        let fcrc = (part_num == 6).then_some(whole_crc);
        let norm = encode_yenc(
            chunk,
            "volume.r41",
            128,
            Some((part_num, 6, begin_1, end_1, TOTAL_LEN as u64, fcrc)),
        );
        normal_articles.insert(mid.clone(), norm);

        let (bogus_total_parts, bogus_total_size, bogus_name) = bogus_totals[idx];
        let obf = encode_yenc(
            chunk,
            bogus_name,
            128,
            Some((
                part_num,
                bogus_total_parts,
                begin_1,
                end_1,
                bogus_total_size,
                None,
            )),
        );
        obfuscated_articles.insert(mid, obf);
        offset += sz;
    }

    let par2_art = encode_yenc(&par2_index_bytes, "volume.par2", 128, None);
    normal_articles.insert("vol-index-par2@test.invalid".into(), par2_art.clone());
    obfuscated_articles.insert("vol-index-par2@test.invalid".into(), par2_art);

    SixSegFixture {
        payload,
        expected_sha256,
        par2_index_bytes,
        seg_ranges,
        normal_articles,
        obfuscated_articles,
    }
}

fn build_6seg_nzb_xml(
    title: &str,
    data_filename: &str,
    articles: &HashMap<String, Vec<u8>>,
    include_par2_as: Option<&str>,
) -> String {
    let mut files = Vec::new();
    let mut data_segs = Vec::with_capacity(6);
    for part_num in 1..=6u32 {
        let mid = format!("vol-seg-{part_num}@test.invalid");
        data_segs.push(NzbSegment {
            number: part_num,
            bytes: articles[&mid].len() as u64,
            message_id: mid,
        });
    }
    files.push(NzbFile {
        poster: "poster@test.invalid".into(),
        date: 1_700_000_000,
        subject: format!(r#""{data_filename}" yEnc (1/6)"#),
        filename: data_filename.into(),
        groups: vec!["alt.binaries.test".into()],
        segments: data_segs,
    });

    if let Some(par2_fname) = include_par2_as {
        let mid = "vol-index-par2@test.invalid".to_string();
        files.push(NzbFile {
            poster: "poster@test.invalid".into(),
            date: 1_700_000_000,
            subject: format!(r#""{par2_fname}" yEnc (1/1)"#),
            filename: par2_fname.into(),
            groups: vec!["alt.binaries.test".into()],
            segments: vec![NzbSegment {
                number: 1,
                bytes: articles[&mid].len() as u64,
                message_id: mid,
            }],
        });
    }

    NzbDocument {
        meta: NzbMeta {
            title: Some(title.into()),
            ..Default::default()
        },
        files,
        content_hash: String::new(),
    }
    .to_xml()
}

fn find_published_file(dir: &Path, name: &str) -> Option<PathBuf> {
    if !dir.exists() {
        return None;
    }
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let p = entry.path();
        if p.is_file() && p.file_name().and_then(|s| s.to_str()) == Some(name) {
            return Some(p);
        }
        if p.is_dir() {
            if let Some(found) = find_published_file(&p, name) {
                return Some(found);
            }
        }
    }
    None
}

#[tokio::test]
async fn matrix_4mib_6seg_normal_and_obfuscated_with_and_without_par2_index() {
    let fx = build_4mib_6seg_fixture();

    // Case 1: Normal headers + PAR2 index -> Completed, exact SHA-256
    // Case 2: Obfuscated headers + PAR2 index + Direct Write ON -> Completed, exact SHA-256, repair skipped
    // Case 3: Obfuscated headers + PAR2 index + Direct Write OFF -> Completed, exact SHA-256, repair skipped
    for (label, use_obfuscated, direct_write) in [
        ("normal_with_par2", false, true),
        ("obfuscated_with_par2_dw_on", true, true),
        ("obfuscated_with_par2_dw_off", true, false),
    ] {
        let dir = tempdir().unwrap();
        let state = Arc::new(MockNntpState::default());
        let arts = if use_obfuscated {
            fx.obfuscated_articles.clone()
        } else {
            fx.normal_articles.clone()
        };
        state.insert_articles(arts.clone());
        let srv = MockNntpServer::start_plain(state).await;

        let mut cfg = Config::with_base_dir(dir.path());
        cfg.direct_write = direct_write;
        cfg.default_pp = PostProcessLevel::Repair;
        cfg.servers.push(make_server_cfg("primary", srv.addr, 0, 4));

        let nzb_xml = build_6seg_nzb_xml(label, "volume.r41", &arts, Some("volume.par2"));
        let engine = NzbEngine::new(cfg).unwrap();
        let added = engine
            .add_nzb_bytes(
                &format!("{label}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        let nzo_id = added.nzo_ids[0].clone();
        engine.run_until_idle().await.unwrap();

        let job = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            job.status,
            JobStatus::Completed,
            "{label} failed: {}",
            job.fail_message
        );

        // Verify repair was skipped (`16/16 slices valid` and zero `Repaired` actions in stage log)
        let repair_stage = job
            .stage_log
            .iter()
            .find(|s| s.name == "Repair")
            .expect("expected Repair/Verify stage log entry");
        assert!(
            repair_stage
                .actions
                .iter()
                .any(|a| a.contains("16/16 slices valid")),
            "{label}: expected 16/16 valid slices, got {:?}",
            repair_stage.actions
        );
        assert!(
            !repair_stage
                .actions
                .iter()
                .any(|a| a.contains("Repaired ") || a.contains("Reconstructed")),
            "{label}: expected repair to be skipped, got {:?}",
            repair_stage.actions
        );

        let pub_file = find_published_file(&dir.path().join("complete"), "volume.r41")
            .unwrap_or_else(|| panic!("{label}: volume.r41 not found in complete dir"));
        let actual = std::fs::read(&pub_file).unwrap();
        assert_eq!(actual.len(), fx.payload.len(), "{label}: length mismatch");
        assert_eq!(
            sha256_hex(&actual),
            fx.expected_sha256,
            "{label}: SHA-256 mismatch"
        );
        srv.shutdown();
    }

    // Case 4: Same obfuscated headers + NO PAR2 index (both Direct Write ON and OFF) -> Job MUST FAIL
    for direct_write in [true, false] {
        let dir = tempdir().unwrap();
        let state = Arc::new(MockNntpState::default());
        state.insert_articles(fx.obfuscated_articles.clone());
        let srv = MockNntpServer::start_plain(state).await;

        let mut cfg = Config::with_base_dir(dir.path());
        cfg.direct_write = direct_write;
        cfg.default_pp = PostProcessLevel::Repair;
        cfg.servers.push(make_server_cfg("primary", srv.addr, 0, 4));

        let nzb_xml =
            build_6seg_nzb_xml("obf_no_par2", "volume.r41", &fx.obfuscated_articles, None);
        let engine = NzbEngine::new(cfg).unwrap();
        let added = engine
            .add_nzb_bytes(
                "obf_no_par2.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        let nzo_id = added.nzo_ids[0].clone();
        engine.run_until_idle().await.unwrap();

        let job = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            job.status,
            JobStatus::Failed,
            "obfuscated headers without PAR2 must fail (direct_write={direct_write})"
        );
        srv.shutdown();
    }
}

#[tokio::test]
async fn legacy_poisoned_checkpoint_resume_keeps_seg1_without_double_counting_bytes() {
    let fx = build_4mib_6seg_fixture();

    for direct_write in [true, false] {
        let dir = tempdir().unwrap();
        let state = Arc::new(MockNntpState::default());
        state.insert_articles(fx.obfuscated_articles.clone());
        let srv = MockNntpServer::start_plain(state.clone()).await;

        let mut cfg = Config::with_base_dir(dir.path());
        cfg.direct_write = direct_write;
        cfg.default_pp = PostProcessLevel::Repair;
        cfg.servers.push(make_server_cfg("primary", srv.addr, 0, 2));

        let nzb_xml = build_6seg_nzb_xml(
            "legacy_checkpoint",
            "volume.r41",
            &fx.obfuscated_articles,
            Some("volume.par2"),
        );

        let nzo_id = {
            let engine = NzbEngine::new(cfg.clone()).unwrap();
            engine.pause_global(None).await;
            let added = engine
                .add_nzb_bytes(
                    "legacy_checkpoint.nzb",
                    nzb_xml.as_bytes(),
                    AddJobOptions::default(),
                )
                .await
                .unwrap();
            let id = added.nzo_ids[0].clone();

            // Simulate legacy broken checkpoint:
            // - Valid in-bounds segment 1 persisted on disk (700,000 B at [0..700_000))
            // - Stale out-of-bounds segment 6 persisted on disk (800,000 B at [3_500_000..4_300_000),
            //   exceeding true PAR2 length 4,194,304 -> must be invalidated & re-fetched without
            //   double-counting `bytes_downloaded`!)
            // - Poisoned `actual_total_size = 1_111_111` from segment 1's bogus `=ybegin size`.
            let mut job = engine.get_job(&id).unwrap().unwrap();
            std::fs::create_dir_all(&job.work_dir).unwrap();
            let seg1_bytes = &fx.payload[fx.seg_ranges[0].0..fx.seg_ranges[0].1];
            let bogus_seg6 = vec![0xEEu8; 800_000];
            let mut disk_init = vec![0u8; 4_300_000];
            disk_init[0..seg1_bytes.len()].copy_from_slice(seg1_bytes);
            disk_init[3_500_000..4_300_000].copy_from_slice(&bogus_seg6);
            std::fs::write(job.work_dir.join("volume.r41"), &disk_init).unwrap();
            let files = engine.get_job_files(&id).unwrap();
            let data_file = files.iter().find(|f| f.filename == "volume.r41").unwrap();

            engine
                .mark_segments_verified_batch(
                    &id,
                    data_file.file_index,
                    &[
                        (
                            1,
                            0,
                            seg1_bytes.len() as u64,
                            crc32fast::hash(seg1_bytes),
                        ),
                        (
                            6,
                            3_500_000,
                            bogus_seg6.len() as u64,
                            crc32fast::hash(&bogus_seg6),
                        ),
                    ],
                    (seg1_bytes.len() + bogus_seg6.len()) as u64,
                )
                .unwrap();
            engine
                .update_job_file_meta(&id, data_file.file_index, Some(1_111_111), None, false)
                .unwrap();

            job = engine.get_job(&id).unwrap().unwrap();
            assert_eq!(job.bytes_downloaded, 1_500_000);
            job.paused = true;
            job.status = JobStatus::Paused;
            job.fail_message =
                "Conflicting total file size across segments: 1111111 vs 850432".into();
            engine.update_job_record(&job).unwrap();
            id
        };

        // Gate segments 3..=6 so we can pause after `.par2` + segment 2 finish, then restart a
        // third NzbEngine instance to verify repeated resume idempotency!
        let tail_gate = Arc::new(Notify::new());
        for seg_n in 3..=6 {
            let mid = format!("vol-seg-{seg_n}@test.invalid");
            state.push_script(
                &mid,
                ScriptedResponse::BarrierThen {
                    barrier: tail_gate.clone(),
                    inner: Box::new(ScriptedResponse::Body(fx.obfuscated_articles[&mid].clone())),
                },
            );
        }

        // Resume #1: reconciles PAR2 boundary (4,194,304), keeps seg 1, invalidates out-of-bounds seg 6
        // (healing `bytes_downloaded` from 1,500,000 -> 700,000), downloads `.par2` + seg 2, then pauses!
        {
            let mut cfg_r1 = cfg.clone();
            cfg_r1.articles_per_request = 1;
            cfg_r1.servers[0].connections = 1;
            let engine2 = NzbEngine::new(cfg_r1).unwrap();
            engine2.resume_job(&nzo_id).unwrap();

            let eng_pause = engine2.clone();
            let id_pause = nzo_id.clone();
            let st_poll = state.clone();
            let gate_rel = tail_gate.clone();
            tokio::spawn(async move {
                for _ in 0..300 {
                    // 2 bodies completed = `volume.par2` + `vol-seg-2`
                    if st_poll.bodies_completed.load(Ordering::SeqCst) >= 2 {
                        let _ = eng_pause.pause_job(&id_pause);
                        gate_rel.notify_waiters();
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                let _ = eng_pause.pause_job(&id_pause);
                gate_rel.notify_waiters();
            });

            engine2.run_until_idle().await.unwrap();
            engine2.request_shutdown();
            engine2
                .wait_for_active_flush(Duration::from_secs(2))
                .await;
        }

        let mid_job_check = {
            let engine_check = NzbEngine::new(cfg.clone()).unwrap();
            let j = engine_check.get_job(&nzo_id).unwrap().unwrap();
            let f_mid = engine_check.get_job_files(&nzo_id).unwrap();
            let d_mid = f_mid.iter().find(|f| f.filename == "volume.r41").unwrap();
            assert_eq!(
                d_mid.actual_total_size,
                Some(fx.payload.len() as u64),
                "authoritative PAR2 size must replace poisoned actual_total_size on first resume (direct_write={direct_write})"
            );
            j.bytes_downloaded
        };
        assert!(
            mid_job_check >= 1_400_000 && mid_job_check < fx.payload.len() as u64,
            "unexpected mid-resume bytes_downloaded={mid_job_check} (direct_write={direct_write})"
        );

        // Resume #2 on a third fresh NzbEngine instance: completes segments 3..=6 (including re-fetching
        // valid segment 6!) with zero duplicate byte accumulation.
        let engine3 = NzbEngine::new(cfg).unwrap();
        engine3.resume_job(&nzo_id).unwrap();
        engine3.run_until_idle().await.unwrap();

        let job_done = engine3.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            job_done.status,
            JobStatus::Completed,
            "resumed job failed (direct_write={direct_write}): {}",
            job_done.fail_message
        );

        // Segment 1 must NEVER have been re-downloaded across either resume; out-of-bounds segment 6
        // MUST have been invalidated and re-downloaded; `bytes_downloaded` must equal exact payload + par2.
        let requested = state.requested_ids.lock().clone();
        assert!(
            !requested.iter().any(|id| id.contains("vol-seg-1@")),
            "segment 1 was already verified on disk and must not be re-fetched (direct_write={direct_write}): {requested:?}"
        );
        assert!(
            requested.iter().any(|id| id.contains("vol-seg-6@")),
            "out-of-bounds persisted segment 6 must be invalidated and re-fetched (direct_write={direct_write}): {requested:?}"
        );
        assert_eq!(
            requested
                .iter()
                .filter(|id| id.contains("vol-seg-2@"))
                .count(),
            1,
            "segment 2 fetched in Resume #1 must not be re-fetched in Resume #2 (direct_write={direct_write}): {requested:?}"
        );
        let expected_downloaded = (fx.payload.len() + fx.par2_index_bytes.len()) as u64;
        assert_eq!(
            job_done.bytes_downloaded, expected_downloaded,
            "bytes_downloaded must not double-count retained or invalidated segments (direct_write={direct_write})"
        );

        let files_after = engine3.get_job_files(&nzo_id).unwrap();
        let data_after = files_after
            .iter()
            .find(|f| f.filename == "volume.r41")
            .unwrap();
        assert_eq!(data_after.actual_total_size, Some(fx.payload.len() as u64));

        let pub_file = find_published_file(&dir.path().join("complete"), "volume.r41").unwrap();
        let actual = std::fs::read(&pub_file).unwrap();
        assert_eq!(actual.len(), fx.payload.len());
        assert_eq!(sha256_hex(&actual), fx.expected_sha256);
        srv.shutdown();
    }
}

#[tokio::test]
async fn out_of_order_and_late_par2_arrival_direct_write_on_and_off() {
    let fx = build_4mib_6seg_fixture();

    // Test both Direct Write ON (small cache limit forces segments 3..6 to flush to disk before
    // late PAR2 arrives) and Direct Write OFF (segments 3..6 sit in article cache before late PAR2).
    // Uses an obfuscated PAR2 filename (`idx_blob.bin`) and obfuscated data filename (`data_blob.bin`)
    // so both files start together, segments 3..6 complete FIRST, then PAR2 arrives, then segments 1..2!
    for direct_write in [true, false] {
        let dir = tempdir().unwrap();
        let state = Arc::new(MockNntpState::default());
        state.insert_articles(fx.obfuscated_articles.clone());

        let par2_gate = Arc::new(Notify::new());
        let head_gate = Arc::new(Notify::new());

        state.push_script(
            "vol-index-par2@test.invalid",
            ScriptedResponse::BarrierThen {
                barrier: par2_gate.clone(),
                inner: Box::new(ScriptedResponse::Body(
                    fx.obfuscated_articles["vol-index-par2@test.invalid"].clone(),
                )),
            },
        );
        for head_seg in ["vol-seg-1@test.invalid", "vol-seg-2@test.invalid"] {
            state.push_script(
                head_seg,
                ScriptedResponse::BarrierThen {
                    barrier: head_gate.clone(),
                    inner: Box::new(ScriptedResponse::Body(
                        fx.obfuscated_articles[head_seg].clone(),
                    )),
                },
            );
        }

        let srv = MockNntpServer::start_plain(state.clone()).await;
        let mut cfg = Config::with_base_dir(dir.path());
        cfg.direct_write = direct_write;
        // 512 KiB cache limit ensures 4 x 700 KiB middle/tail segments spill/flush to disk before PAR2 arrives
        cfg.article_cache_limit_bytes = 512 * 1024;
        cfg.articles_per_request = 1;
        cfg.default_pp = PostProcessLevel::Repair;
        cfg.servers.push(make_server_cfg("primary", srv.addr, 0, 6));

        let nzb_xml = build_6seg_nzb_xml(
            "late_par2_ooo",
            "data_blob.bin",
            &fx.obfuscated_articles,
            Some("idx_blob.bin"),
        );

        let engine = NzbEngine::new(cfg).unwrap();
        let added = engine
            .add_nzb_bytes(
                "late_par2_ooo.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        let nzo_id = added.nzo_ids[0].clone();

        // Wait until middle/tail segments 3, 4, 5, 6 (4 bodies) have completed, then release PAR2,
        // and after PAR2 completes (5 bodies), release segments 1 and 2!
        let st_poll = state.clone();
        tokio::spawn(async move {
            for _ in 0..300 {
                if st_poll.bodies_completed.load(Ordering::SeqCst) >= 4 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            par2_gate.notify_waiters();
            for _ in 0..300 {
                if st_poll.bodies_completed.load(Ordering::SeqCst) >= 5 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            head_gate.notify_waiters();
        });

        engine.run_until_idle().await.unwrap();

        let job = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            job.status,
            JobStatus::Completed,
            "late PAR2 job failed (direct_write={direct_write}): {}",
            job.fail_message
        );
        let repair_stage = job
            .stage_log
            .iter()
            .find(|s| s.name == "Repair")
            .expect("expected Repair stage entry");
        assert!(
            repair_stage
                .actions
                .iter()
                .any(|a| a.contains("16/16 slices valid")),
            "expected 16/16 verified slices (direct_write={direct_write}), got {:?}",
            repair_stage.actions
        );

        let pub_file = find_published_file(&dir.path().join("complete"), "volume.r41")
            .unwrap_or_else(|| {
                panic!("canonical volume.r41 not published (direct_write={direct_write})")
            });
        let actual = std::fs::read(&pub_file).unwrap();
        assert_eq!(actual.len(), fx.payload.len());
        assert_eq!(sha256_hex(&actual), fx.expected_sha256);
        srv.shutdown();
    }
}

#[tokio::test]
async fn counterexamples_bad_crc_len_mismatch_past_par2_end_and_conflicting_overlaps() {
    let fx = build_4mib_6seg_fixture();

    // Build 4 counterexample article sets (modifying segment 6 or segment 2) against index-only PAR2:
    // 1. Corrupt segment `pcrc32`
    let mut bad_crc_arts = fx.obfuscated_articles.clone();
    {
        let raw = bad_crc_arts.get_mut("vol-seg-6@test.invalid").unwrap();
        let pos = raw
            .windows(7)
            .position(|w| w == b"pcrc32=")
            .expect("pcrc32=")
            + 7;
        raw[pos] = if raw[pos] == b'0' { b'1' } else { b'0' };
    }

    // 2. Decoded byte count != `=ypart` declared range length
    let mut bad_len_arts = fx.obfuscated_articles.clone();
    {
        let short_chunk = &fx.payload[fx.seg_ranges[5].0..fx.seg_ranges[5].1 - 16];
        let mut raw = encode_yenc(
            short_chunk,
            "badlen.bin",
            128,
            Some((
                6,
                6,
                (fx.seg_ranges[5].0 + 1) as u64,
                (fx.seg_ranges[5].1 - 16) as u64,
                999_999,
                None,
            )),
        );
        // Rewrite `=ypart end=` to claim the full 694,304-byte range while payload is 16 bytes short
        let s = String::from_utf8_lossy(&raw).replace(
            &format!("end={}", fx.seg_ranges[5].1 - 16),
            &format!("end={}", fx.seg_ranges[5].1),
        );
        raw = s.into_bytes();
        bad_len_arts.insert("vol-seg-6@test.invalid".into(), raw);
    }

    // 3. Segment `=ypart end` exceeds authoritative PAR2 boundary (`4,194,304` + 128 bytes)
    let mut past_par2_arts = fx.obfuscated_articles.clone();
    {
        let mut over_chunk = fx.payload[fx.seg_ranges[5].0..fx.seg_ranges[5].1].to_vec();
        over_chunk.extend_from_slice(&[0x5Au8; 128]);
        let raw = encode_yenc(
            &over_chunk,
            "past_end.bin",
            128,
            Some((
                6,
                6,
                (fx.seg_ranges[5].0 + 1) as u64,
                (fx.seg_ranges[5].1 + 128) as u64,
                5_000_000,
                None,
            )),
        );
        past_par2_arts.insert("vol-seg-6@test.invalid".into(), raw);
    }

    // 4. Conflicting overlapping segment: segment 2 claims `[350_001 .. 1_050_000]` overlapping
    //    segment 1 `[1 .. 700_000]` with different valid-CRC bytes
    let mut overlap_arts = fx.obfuscated_articles.clone();
    {
        let conflicting = vec![0xCCu8; 700_000];
        let raw = encode_yenc(
            &conflicting,
            "overlap.bin",
            128,
            Some((2, 6, 350_001, 1_050_000, 999_999, None)),
        );
        overlap_arts.insert("vol-seg-2@test.invalid".into(), raw);
    }

    for direct_write in [true, false] {
        for (case_name, bad_seg_num, arts) in [
            ("bad_part_crc", 6u32, bad_crc_arts.clone()),
            ("ypart_length_mismatch", 6u32, bad_len_arts.clone()),
            ("exceeds_par2_boundary", 6u32, past_par2_arts.clone()),
            ("conflicting_overlap", 2u32, overlap_arts.clone()),
        ] {
            let dir = tempdir().unwrap();
            let state = Arc::new(MockNntpState::default());
            state.insert_articles(arts.clone());
            let srv = MockNntpServer::start_plain(state).await;

            let mut cfg = Config::with_base_dir(dir.path());
            cfg.direct_write = direct_write;
            // Single connection guarantees deterministic ordering for the overlap test (seg 1 before seg 2)
            cfg.servers.push(make_server_cfg("primary", srv.addr, 0, 1));
            cfg.default_pp = PostProcessLevel::Repair;

            let nzb_xml = build_6seg_nzb_xml(case_name, "volume.r41", &arts, Some("volume.par2"));
            let engine = NzbEngine::new(cfg).unwrap();
            let added = engine
                .add_nzb_bytes(
                    &format!("{case_name}.nzb"),
                    nzb_xml.as_bytes(),
                    AddJobOptions::default(),
                )
                .await
                .unwrap();
            let nzo_id = added.nzo_ids[0].clone();
            engine.run_until_idle().await.unwrap();

            let job = engine.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(
                job.status,
                JobStatus::Failed,
                "{case_name} (direct_write={direct_write}): job must fail instead of falsely reporting verified"
            );

            let files = engine.get_job_files(&nzo_id).unwrap();
            let data_file = files.iter().find(|f| f.filename == "volume.r41").unwrap();
            assert!(
                !data_file.completed,
                "{case_name} (direct_write={direct_write}): volume.r41 must NOT be marked completed/verified"
            );
            let segs = engine
                .get_file_segments(&nzo_id, data_file.file_index)
                .unwrap();
            let bad_seg = segs.iter().find(|s| s.seg_number == bad_seg_num).unwrap();
            assert_eq!(
                bad_seg.state,
                SegmentState::Failed,
                "{case_name} (direct_write={direct_write}): bad segment #{bad_seg_num} must be tracked as Failed"
            );
            srv.shutdown();
        }

        // Also verify bad-segment failover when primary returns an article exceeding PAR2 boundary
        // (`past_par2_arts`) while a backup server holds the genuine in-bounds segment 6!
        let dir = tempdir().unwrap();
        let st_primary = Arc::new(MockNntpState::default());
        st_primary.insert_articles(past_par2_arts.clone());
        let srv_primary = MockNntpServer::start_plain(st_primary).await;

        let st_backup = Arc::new(MockNntpState::default());
        st_backup.insert_articles(fx.obfuscated_articles.clone());
        let srv_backup = MockNntpServer::start_plain(st_backup).await;

        let mut cfg = Config::with_base_dir(dir.path());
        cfg.direct_write = direct_write;
        cfg.default_pp = PostProcessLevel::Repair;
        cfg.servers
            .push(make_server_cfg("primary", srv_primary.addr, 0, 2));
        cfg.servers
            .push(make_server_cfg("backup", srv_backup.addr, 1, 2));

        let nzb_xml = build_6seg_nzb_xml(
            "failover_past_par2",
            "volume.r41",
            &fx.obfuscated_articles,
            Some("volume.par2"),
        );
        let engine = NzbEngine::new(cfg).unwrap();
        let added = engine
            .add_nzb_bytes(
                "failover_past_par2.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        let nzo_id = added.nzo_ids[0].clone();
        engine.run_until_idle().await.unwrap();

        let job = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            job.status,
            JobStatus::Completed,
            "failover failed (direct_write={direct_write}): {}",
            job.fail_message
        );
        let pub_file = find_published_file(&dir.path().join("complete"), "volume.r41").unwrap();
        assert_eq!(
            sha256_hex(&std::fs::read(pub_file).unwrap()),
            fx.expected_sha256
        );
        srv_primary.shutdown();
        srv_backup.shutdown();
    }
}

#[tokio::test]
async fn field_reproduction_326_segments_250mb_volume_resumed_from_seg1() {
    // Exact geometry of the 326-segment 250,000,000-byte volume `rune-control.resonant.r41`:
    // - Seg 1:   declared size = 14,114,633, ypart 1..=768,000
    // - Seg 2:   declared size =  9,317,362, ypart 768,001..=1,536,000
    // - Seg 3..325: 768,000 bytes each, distinct obfuscated names & bogus sizes
    // - Seg 326: declared size =  5,711,964, ypart 249,600,001..=250,000,000 (400,000 bytes)
    // - PAR2 File Description length = 250,000,000 bytes, slice_size = 15,360,000 (20 segs / slice)
    const VOL_NAME: &str = "rune-control.resonant.r41";
    const TOTAL_SIZE: usize = 250_000_000;
    const STD_SEG_LEN: usize = 768_000;
    const LAST_SEG_LEN: usize = 400_000;
    const NUM_SEGS: usize = 326;
    const PAR2_SLICE_SIZE: u64 = 15_360_000;

    assert_eq!(325 * STD_SEG_LEN + LAST_SEG_LEN, TOTAL_SIZE);

    // Build deterministic 250,000,000-byte payload restricted to `0..64` so fast yEnc encoding runs
    // in < 100 ms in debug builds while every segment & slice has distinct cryptographic hashes.
    let mut payload = deterministic_bytes(TOTAL_SIZE, 0x3260_2500);
    for b in &mut payload {
        *b &= 0x3F;
        if *b + 42 == b'.' || *b + 42 == b'=' {
            *b = 7;
        }
    }

    let tmp_par2 = tempdir().unwrap();
    let src_vol = tmp_par2.path().join(VOL_NAME);
    std::fs::write(&src_vol, &payload).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&src_vol),
        tmp_par2.path(),
        "rune-control.resonant",
        PAR2_SLICE_SIZE,
        &[],
    )
    .unwrap();
    let par2_index_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let par2_sets = load_par2_files(&par2_paths).unwrap();
    let par2_set = par2_sets.values().next().unwrap();
    drop(src_vol);
    drop(tmp_par2);

    let mut articles: HashMap<String, Vec<u8>> = HashMap::with_capacity(NUM_SEGS + 1);
    let mut nzb_segs: Vec<NzbSegment> = Vec::with_capacity(NUM_SEGS);

    for seg_idx in 0..NUM_SEGS {
        let seg_num = (seg_idx + 1) as u32;
        let start = seg_idx * STD_SEG_LEN;
        let len = if seg_num == 326 {
            LAST_SEG_LEN
        } else {
            STD_SEG_LEN
        };
        let begin_1 = (start + 1) as u64;
        let end_1 = (start + len) as u64;
        let bogus_size: u64 = match seg_num {
            1 => 14_114_633,
            2 => 9_317_362,
            326 => 5_711_964,
            n => 4_100_000 + ((n as u64 * 791_947) % 19_000_000),
        };
        let obf_name = format!(
            "obf_{seg_num:03}_{:08x}.bin",
            seg_num.wrapping_mul(0x9E37_79B1)
        );
        let mid = format!("r41-seg-{seg_num:03}@test.invalid");
        let raw_yenc = encode_yenc_fast_clean(
            &payload[start..start + len],
            &obf_name,
            seg_num,
            50 + (seg_num % 97),
            begin_1,
            end_1,
            bogus_size,
        );
        nzb_segs.push(NzbSegment {
            number: seg_num,
            bytes: raw_yenc.len() as u64,
            message_id: mid.clone(),
        });
        articles.insert(mid, raw_yenc);
    }

    let par2_mid = "r41-index-par2@test.invalid".to_string();
    let par2_yenc = encode_yenc(
        &par2_index_bytes,
        "rune-control.resonant.par2",
        128,
        None,
    );
    let par2_wire_len = par2_yenc.len() as u64;
    articles.insert(par2_mid.clone(), par2_yenc);

    let nzb_xml = NzbDocument {
        meta: NzbMeta {
            title: Some("CONTROL.Resonant-RUNE".into()),
            ..Default::default()
        },
        files: vec![
            NzbFile {
                poster: "poster@test.invalid".into(),
                date: 1_700_000_000,
                subject: r#""rune-control.resonant.par2" yEnc (1/1)"#.into(),
                filename: "rune-control.resonant.par2".into(),
                groups: vec!["alt.binaries.games".into()],
                segments: vec![NzbSegment {
                    number: 1,
                    bytes: par2_wire_len,
                    message_id: par2_mid,
                }],
            },
            NzbFile {
                poster: "poster@test.invalid".into(),
                date: 1_700_000_000,
                subject: format!(r#""{VOL_NAME}" yEnc (1/326)"#),
                filename: VOL_NAME.into(),
                groups: vec!["alt.binaries.games".into()],
                segments: nzb_segs,
            },
        ],
        content_hash: String::new(),
    }
    .to_xml();

    let dir = tempdir().unwrap();
    let state = Arc::new(MockNntpState::default());
    state.insert_articles(articles);
    let srv = MockNntpServer::start_plain(state.clone()).await;

    let mut cfg = Config::with_base_dir(dir.path());
    cfg.direct_write = true;
    cfg.default_pp = PostProcessLevel::Repair;
    cfg.servers.push(make_server_cfg("primary", srv.addr, 0, 8));

    // Seed the exact broken checkpoint left after segment 1 (`1..768,000`) was saved with
    // `actual_total_size = 14,114,633` and the job paused on segment 2's conflicting total size.
    let engine = NzbEngine::new(cfg.clone()).unwrap();
    engine.pause_global(None).await;
    let added = engine
        .add_nzb_bytes("rune.nzb", nzb_xml.as_bytes(), AddJobOptions::default())
        .await
        .unwrap();
    let nzo_id = added.nzo_ids[0].clone();

    {
        let mut job = engine.get_job(&nzo_id).unwrap().unwrap();
        std::fs::create_dir_all(&job.work_dir).unwrap();
        let seg1 = &payload[0..STD_SEG_LEN];
        std::fs::write(job.work_dir.join(VOL_NAME), seg1).unwrap();
        std::fs::write(
            job.work_dir.join("rune-control.resonant.par2"),
            &par2_index_bytes,
        )
        .unwrap();

        let files = engine.get_job_files(&nzo_id).unwrap();
        let par2_f = files
            .iter()
            .find(|f| f.filename == "rune-control.resonant.par2")
            .unwrap();
        let vol_f = files.iter().find(|f| f.filename == VOL_NAME).unwrap();

        engine
            .update_job_file_meta(
                &nzo_id,
                par2_f.file_index,
                Some(par2_index_bytes.len() as u64),
                Some(crc32fast::hash(&par2_index_bytes)),
                true,
            )
            .unwrap();
        engine
            .mark_segments_verified_batch(
                &nzo_id,
                vol_f.file_index,
                &[(1, 0, STD_SEG_LEN as u64, crc32fast::hash(seg1))],
                STD_SEG_LEN as u64,
            )
            .unwrap();
        engine
            .update_job_file_meta(&nzo_id, vol_f.file_index, Some(14_114_633), None, false)
            .unwrap();

        job = engine.get_job(&nzo_id).unwrap().unwrap();
        job.paused = true;
        job.status = JobStatus::Paused;
        job.fail_message =
            "Conflicting total file size across segments: 14114633 vs 9317362".into();
        engine.update_job_record(&job).unwrap();
    }
    drop(engine);

    // Resume on a fresh engine instance
    let engine_resumed = NzbEngine::new(cfg).unwrap();
    engine_resumed.resume_job(&nzo_id).unwrap();
    let resumed = engine_resumed.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(resumed.status, JobStatus::Queued);
    assert!(resumed.fail_message.is_empty());
    engine_resumed.run_until_idle().await.unwrap();

    let job_done = engine_resumed.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        job_done.status,
        JobStatus::Completed,
        "326-segment 250 MB resume failed: {}",
        job_done.fail_message
    );
    assert!(
        !state
            .requested_ids
            .lock()
            .iter()
            .any(|id| id.contains("r41-seg-001@")),
        "in-bounds segment 1 must be reused from checkpoint without re-fetching"
    );
    assert_eq!(job_done.bytes_downloaded, TOTAL_SIZE as u64);

    let pub_vol = find_published_file(&dir.path().join("complete"), VOL_NAME)
        .expect("published rune-control.resonant.r41 not found");
    let pub_dir = pub_vol.parent().unwrap();
    assert_eq!(std::fs::metadata(&pub_vol).unwrap().len(), TOTAL_SIZE as u64);

    // Run independent full PAR2 verification over the final 250,000,000-byte output volume
    let vrep = verify_par2_set(par2_set, pub_dir, None).unwrap();
    assert!(!vrep.needs_repair, "PAR2 verify failed: {vrep:?}");
    assert_eq!(vrep.total_slices, 17);
    assert_eq!(vrep.valid_slices, 17);
    assert_eq!(std::fs::read(&pub_vol).unwrap(), payload);
    srv.shutdown();
}

#[tokio::test]
async fn review_followups_benign_overlap_unprotected_companion_and_quota() {
    let fx = build_4mib_6seg_fixture();

    // 1a. Complete valid `[0..4 MiB)` coverage + rejected conflicting duplicate segment #7
    //     overlapping `[0..700_000)` with index-only PAR2 (`has_par2_recovery == false`,
    //     `pp = Repair`) -> post-processing PAR2 verifies 16/16 on-disk slices and COMPLETES!
    // 1b. Corrupted segment #1 `[0..700_000)` (valid yEnc CRC32, non-PAR2 bytes; retains first
    //     16 KiB so `hash_16k` still binds!) + valid segments 2..6 + conflicting duplicate #7
    //     with index-only PAR2 -> post-processing PAR2 verification catches damaged slice and FAILS!
    for (corrupt_first_seg, expect_status) in [
        (false, JobStatus::Completed),
        (true, JobStatus::Failed),
    ] {
        let mut arts = fx.obfuscated_articles.clone();
        if corrupt_first_seg {
            let mut bad_seg1 = fx.payload[fx.seg_ranges[0].0..fx.seg_ranges[0].1].to_vec();
            bad_seg1[32_768..65_536].fill(0x7E);
            arts.insert(
                "vol-seg-1@test.invalid".into(),
                encode_yenc(
                    &bad_seg1,
                    "corrupt_seg1.bin",
                    128,
                    Some((1, 7, 1, bad_seg1.len() as u64, 1_111_111, None)),
                ),
            );
        }
        let rogue_dup = vec![0xAAu8; 700_000];
        let rogue_raw = encode_yenc(
            &rogue_dup,
            "rogue_dup.bin",
            128,
            Some((7, 7, 1, 700_000, 999_999, None)),
        );
        arts.insert("vol-seg-7@test.invalid".into(), rogue_raw);

        let mut data_segs = Vec::with_capacity(7);
        for part_num in 1..=7u32 {
            let mid = format!("vol-seg-{part_num}@test.invalid");
            data_segs.push(NzbSegment {
                number: part_num,
                bytes: arts[&mid].len() as u64,
                message_id: mid,
            });
        }
        let nzb_xml = NzbDocument {
            meta: NzbMeta {
                title: Some("dup_overlap_par2".into()),
                ..Default::default()
            },
            files: vec![
                NzbFile {
                    poster: "poster@test.invalid".into(),
                    date: 1_700_000_000,
                    subject: r#""volume.r41" yEnc (1/7)"#.into(),
                    filename: "volume.r41".into(),
                    groups: vec!["alt.binaries.test".into()],
                    segments: data_segs,
                },
                NzbFile {
                    poster: "poster@test.invalid".into(),
                    date: 1_700_000_000,
                    subject: r#""volume.par2" yEnc (1/1)"#.into(),
                    filename: "volume.par2".into(),
                    groups: vec!["alt.binaries.test".into()],
                    segments: vec![NzbSegment {
                        number: 1,
                        bytes: arts["vol-index-par2@test.invalid"].len() as u64,
                        message_id: "vol-index-par2@test.invalid".into(),
                    }],
                },
            ],
            content_hash: String::new(),
        }
        .to_xml();

        let dir = tempdir().unwrap();
        let state = Arc::new(MockNntpState::default());
        state.insert_articles(arts);
        let srv = MockNntpServer::start_plain(state).await;

        let mut cfg = Config::with_base_dir(dir.path());
        cfg.direct_write = true;
        cfg.default_pp = PostProcessLevel::Repair;
        cfg.servers.push(make_server_cfg("primary", srv.addr, 0, 1));

        let engine = NzbEngine::new(cfg).unwrap();
        let added = engine
            .add_nzb_bytes("dup_overlap.nzb", nzb_xml.as_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        let nzo_id = added.nzo_ids[0].clone();
        engine.run_until_idle().await.unwrap();

        let job = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            job.status, expect_status,
            "corrupt_first_seg={corrupt_first_seg}: unexpected status {:?} ({})",
            job.status, job.fail_message
        );
        if !corrupt_first_seg {
            let pub_file = find_published_file(&dir.path().join("complete"), "volume.r41").unwrap();
            assert_eq!(
                sha256_hex(&std::fs::read(pub_file).unwrap()),
                fx.expected_sha256
            );
        }
        srv.shutdown();
    }

    // 2. Per-file unprotected size-conflicted companion file (`companion.dat`) MUST fail the job
    //    even when PAR2-protected `volume.r41` has a missing segment AND `.vol00+02.par2` recovery
    //    blocks (`missing_data_segments > 0 && has_par2_recovery == true`)!
    let tmp_rec = tempdir().unwrap();
    let src_vol = tmp_rec.path().join("volume.r41");
    std::fs::write(&src_vol, &fx.payload).unwrap();
    let rec_paths = create_par2_set(
        std::slice::from_ref(&src_vol),
        tmp_rec.path(),
        "volume",
        262_144,
        &[(0, 4)],
    )
    .unwrap();
    let rec_vol_bytes = std::fs::read(
        rec_paths
            .iter()
            .find(|p| p.to_string_lossy().contains("vol00+04"))
            .unwrap(),
    )
    .unwrap();
    drop(tmp_rec);

    {
        let mut arts = fx.obfuscated_articles.clone();
        // Remove segment 6 of `volume.r41` so `missing_data_segments > 0`
        arts.remove("vol-seg-6@test.invalid");
        let rec_raw = encode_yenc(&rec_vol_bytes, "volume.vol00+04.par2", 128, None);
        arts.insert("vol-rec-par2@test.invalid".into(), rec_raw.clone());

        // Companion unprotected file with two segments carrying conflicting `=ybegin size` headers
        let comp1 = deterministic_bytes(40_000, 0xA11);
        let comp2 = deterministic_bytes(40_000, 0xB22);
        let comp1_raw = encode_yenc(&comp1, "comp1.bin", 128, Some((1, 2, 1, 40_000, 190_000, None)));
        let comp2_raw = encode_yenc(
            &comp2,
            "comp2.bin",
            128,
            Some((2, 2, 40_001, 80_000, 120_000, None)),
        );
        arts.insert("comp-1@test.invalid".into(), comp1_raw.clone());
        arts.insert("comp-2@test.invalid".into(), comp2_raw.clone());

        let mut vol_segs = Vec::with_capacity(6);
        for part_num in 1..=6u32 {
            let mid = format!("vol-seg-{part_num}@test.invalid");
            vol_segs.push(NzbSegment {
                number: part_num,
                bytes: fx.obfuscated_articles[&mid].len() as u64,
                message_id: mid,
            });
        }

        let nzb_xml = NzbDocument {
            meta: NzbMeta {
                title: Some("unprotected_companion".into()),
                ..Default::default()
            },
            files: vec![
                NzbFile {
                    poster: "poster@test.invalid".into(),
                    date: 1_700_000_000,
                    subject: r#""volume.par2" yEnc (1/1)"#.into(),
                    filename: "volume.par2".into(),
                    groups: vec!["alt.binaries.test".into()],
                    segments: vec![NzbSegment {
                        number: 1,
                        bytes: fx.obfuscated_articles["vol-index-par2@test.invalid"].len() as u64,
                        message_id: "vol-index-par2@test.invalid".into(),
                    }],
                },
                NzbFile {
                    poster: "poster@test.invalid".into(),
                    date: 1_700_000_000,
                    subject: r#""volume.r41" yEnc (1/6)"#.into(),
                    filename: "volume.r41".into(),
                    groups: vec!["alt.binaries.test".into()],
                    segments: vol_segs,
                },
                NzbFile {
                    poster: "poster@test.invalid".into(),
                    date: 1_700_000_000,
                    subject: r#""companion.dat" yEnc (1/2)"#.into(),
                    filename: "companion.dat".into(),
                    groups: vec!["alt.binaries.test".into()],
                    segments: vec![
                        NzbSegment {
                            number: 1,
                            bytes: comp1_raw.len() as u64,
                            message_id: "comp-1@test.invalid".into(),
                        },
                        NzbSegment {
                            number: 2,
                            bytes: comp2_raw.len() as u64,
                            message_id: "comp-2@test.invalid".into(),
                        },
                    ],
                },
                NzbFile {
                    poster: "poster@test.invalid".into(),
                    date: 1_700_000_000,
                    subject: r#""volume.vol00+04.par2" yEnc (1/1)"#.into(),
                    filename: "volume.vol00+04.par2".into(),
                    groups: vec!["alt.binaries.test".into()],
                    segments: vec![NzbSegment {
                        number: 1,
                        bytes: rec_raw.len() as u64,
                        message_id: "vol-rec-par2@test.invalid".into(),
                    }],
                },
            ],
            content_hash: String::new(),
        }
        .to_xml();

        let dir = tempdir().unwrap();
        let state = Arc::new(MockNntpState::default());
        state.insert_articles(arts);
        let srv = MockNntpServer::start_plain(state).await;

        let mut cfg = Config::with_base_dir(dir.path());
        cfg.direct_write = true;
        cfg.default_pp = PostProcessLevel::Repair;
        cfg.servers.push(make_server_cfg("primary", srv.addr, 0, 1));

        let engine = NzbEngine::new(cfg).unwrap();
        let added = engine
            .add_nzb_bytes(
                "unprotected_companion.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        let nzo_id = added.nzo_ids[0].clone();
        engine.run_until_idle().await.unwrap();

        let job = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            job.status,
            JobStatus::Failed,
            "unprotected size-conflicted companion.dat must fail job instead of slipping into postproc"
        );
        srv.shutdown();
    }

    // 3. Quota accounting on late-PAR2 eviction: evicting a 300,000-byte out-of-bounds segment
    //    rolls back `job1.bytes_downloaded`, while `quota_bytes_used` retains those 300,000 wire
    //    bytes so a subsequent 100,000-byte job on the same engine hits `Paused` by quota!
    {
        let mut arts = fx.obfuscated_articles.clone();
        let oob_tail = vec![0x5Bu8; 300_000];
        let oob_raw = encode_yenc(
            &oob_tail,
            "oob_tail.bin",
            128,
            Some((
                7,
                7,
                (fx.payload.len() + 1) as u64,
                (fx.payload.len() + 300_000) as u64,
                9_000_000,
                None,
            )),
        );
        arts.insert("vol-seg-7@test.invalid".into(), oob_raw.clone());
        let rec_raw = encode_yenc(&rec_vol_bytes, "volume.vol00+04.par2", 128, None);
        arts.insert("vol-rec-par2@test.invalid".into(), rec_raw.clone());

        let job2_payload = deterministic_bytes(100_000, 0x7777);
        let job2_raw = encode_yenc(&job2_payload, "probe.bin", 128, None);
        arts.insert("job2-seg-1@test.invalid".into(), job2_raw.clone());

        let mut data_segs = Vec::with_capacity(7);
        for part_num in 1..=7u32 {
            let mid = format!("vol-seg-{part_num}@test.invalid");
            data_segs.push(NzbSegment {
                number: part_num,
                bytes: arts[&mid].len() as u64,
                message_id: mid,
            });
        }
        // Use obfuscated `"idx_blob.bin"` AFTER `"volume.r41"` on 1 connection so segment 7 is
        // accepted BEFORE late PAR2 arrives and triggers `apply_authoritative_size` eviction!
        let job1_xml = NzbDocument {
            meta: NzbMeta {
                title: Some("quota_evict_job1".into()),
                ..Default::default()
            },
            files: vec![
                NzbFile {
                    poster: "poster@test.invalid".into(),
                    date: 1_700_000_000,
                    subject: r#""volume.r41" yEnc (1/7)"#.into(),
                    filename: "volume.r41".into(),
                    groups: vec!["alt.binaries.test".into()],
                    segments: data_segs,
                },
                NzbFile {
                    poster: "poster@test.invalid".into(),
                    date: 1_700_000_000,
                    subject: r#""idx_blob.bin" yEnc (1/1)"#.into(),
                    filename: "idx_blob.bin".into(),
                    groups: vec!["alt.binaries.test".into()],
                    segments: vec![NzbSegment {
                        number: 1,
                        bytes: fx.obfuscated_articles["vol-index-par2@test.invalid"].len() as u64,
                        message_id: "vol-index-par2@test.invalid".into(),
                    }],
                },
                NzbFile {
                    poster: "poster@test.invalid".into(),
                    date: 1_700_000_000,
                    subject: r#""volume.vol00+04.par2" yEnc (1/1)"#.into(),
                    filename: "volume.vol00+04.par2".into(),
                    groups: vec!["alt.binaries.test".into()],
                    segments: vec![NzbSegment {
                        number: 1,
                        bytes: rec_raw.len() as u64,
                        message_id: "vol-rec-par2@test.invalid".into(),
                    }],
                },
            ],
            content_hash: String::new(),
        }
        .to_xml();

        let job2_xml = NzbDocument {
            meta: NzbMeta {
                title: Some("quota_probe_job2".into()),
                ..Default::default()
            },
            files: vec![NzbFile {
                poster: "poster@test.invalid".into(),
                date: 1_700_000_000,
                subject: r#""probe.bin" yEnc (1/1)"#.into(),
                filename: "probe.bin".into(),
                groups: vec!["alt.binaries.test".into()],
                segments: vec![NzbSegment {
                    number: 1,
                    bytes: job2_raw.len() as u64,
                    message_id: "job2-seg-1@test.invalid".into(),
                }],
            }],
            content_hash: String::new(),
        }
        .to_xml();

        let valid_job1_bytes = (fx.payload.len() + fx.par2_index_bytes.len()) as u64;
        // Quota sits +350,000 B above `valid_job1_bytes`:
        // - Job 1 transfers `valid_job1_bytes + 300,000` -> completes under quota!
        // - Job 2 transfers `100,000` -> total `valid_job1_bytes + 400,000 >= quota` ONLY if
        //   evicted 300,000 B were NOT mistakenly refunded from `quota_bytes_used`!
        let dir = tempdir().unwrap();
        let state = Arc::new(MockNntpState::default());
        state.insert_articles(arts);
        let srv = MockNntpServer::start_plain(state).await;

        let mut cfg = Config::with_base_dir(dir.path());
        cfg.direct_write = true;
        cfg.default_pp = PostProcessLevel::Repair;
        cfg.quota_size_bytes = valid_job1_bytes + 350_000;
        cfg.servers.push(make_server_cfg("primary", srv.addr, 0, 1));

        let engine = NzbEngine::new(cfg).unwrap();
        let a1 = engine
            .add_nzb_bytes("quota1.nzb", job1_xml.as_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        let id1 = a1.nzo_ids[0].clone();
        engine.run_until_idle().await.unwrap();

        let j1 = engine.get_job(&id1).unwrap().unwrap();
        assert_eq!(j1.status, JobStatus::Completed, "job1 failed: {}", j1.fail_message);
        assert_eq!(
            j1.bytes_downloaded, valid_job1_bytes,
            "evicted out-of-bounds segment must be rolled back from job.bytes_downloaded"
        );

        let a2 = engine
            .add_nzb_bytes("quota2.nzb", job2_xml.as_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        let id2 = a2.nzo_ids[0].clone();
        engine.run_until_idle().await.unwrap();

        let j2 = engine.get_job(&id2).unwrap().unwrap();
        assert!(
            engine.is_global_paused(),
            "evicted wire bytes must remain counted in quota_bytes_used so global quota pause triggers"
        );
        assert_eq!(
            j2.status,
            JobStatus::Queued,
            "job2 must be halted in Queued state by global quota pause instead of completing"
        );
        srv.shutdown();
    }
}
