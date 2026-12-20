use crate::common::{make_nzb_file, nzb_doc_xml, EngineTestHarness};
use nzbrush_core::config::{Config, PostProcessLevel};
use nzbrush_core::nzb::{NzbFile, NzbSegment};
use nzbrush_core::par2::{create_par2_set, load_par2_files, verify_par2_set};
use nzbrush_core::state::{JobStatus, SegmentState};
use nzbrush_core::yenc::encode_yenc;
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use nzbrush_testkit::fixtures::{
    deterministic_bytes, find_published_file, named_server_cfg, sha256_hex,
};
use nzbrush_testkit::mock_nntp::{MockNntpServer, MockNntpState, ScriptedResponse};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::Notify;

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
    const TOTAL_LEN: usize = 4 * 1024 * 1024;
    let payload = deterministic_bytes(TOTAL_LEN, 0x2026_1207);
    let expected_sha256 = sha256_hex(&payload);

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
    assert_eq!(par2_paths.len(), 1);
    let par2_index_bytes = std::fs::read(&par2_paths[0]).unwrap();

    let seg_sizes = [700_000usize, 700_000, 700_000, 700_000, 700_000, 694_304];
    assert_eq!(seg_sizes.iter().sum::<usize>(), TOTAL_LEN);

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
        normal_articles.insert(
            mid.clone(),
            encode_yenc(
                chunk,
                "volume.r41",
                128,
                Some((part_num, 6, begin_1, end_1, TOTAL_LEN as u64, fcrc)),
            ),
        );

        let (bogus_total_parts, bogus_total_size, bogus_name) = bogus_totals[idx];
        obfuscated_articles.insert(
            mid,
            encode_yenc(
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
            ),
        );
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

fn build_vol_data_file(
    data_filename: &str,
    part_count: u32,
    size_lookup: &HashMap<String, Vec<u8>>,
) -> NzbFile {
    let segs = (1..=part_count)
        .map(|part_num| {
            let mid = format!("vol-seg-{part_num}@test.invalid");
            NzbSegment {
                number: part_num,
                bytes: size_lookup[&mid].len() as u64,
                message_id: mid,
            }
        })
        .collect();
    make_nzb_file(
        "poster@test.invalid",
        data_filename,
        "alt.binaries.test",
        segs,
    )
}

fn single_seg_test_file(filename: &str, mid: &str, wire_bytes: usize) -> NzbFile {
    make_nzb_file(
        "poster@test.invalid",
        filename,
        "alt.binaries.test",
        vec![NzbSegment {
            number: 1,
            bytes: wire_bytes as u64,
            message_id: mid.into(),
        }],
    )
}

fn build_6seg_nzb_xml(
    title: &str,
    data_filename: &str,
    articles: &HashMap<String, Vec<u8>>,
    include_par2_as: Option<&str>,
) -> String {
    let mut files = vec![build_vol_data_file(data_filename, 6, articles)];
    if let Some(par2_fname) = include_par2_as {
        let mid = "vol-index-par2@test.invalid";
        files.push(single_seg_test_file(par2_fname, mid, articles[mid].len()));
    }
    nzb_doc_xml(title, files)
}

fn assert_published_volume_r41(complete_dir: &Path, fx: &SixSegFixture, ctx: &str) {
    let pub_file = find_published_file(complete_dir, "volume.r41")
        .unwrap_or_else(|| panic!("{ctx}: volume.r41 not found in complete dir"));
    let actual = std::fs::read(&pub_file).unwrap();
    assert_eq!(actual.len(), fx.payload.len(), "{ctx}: length mismatch");
    assert_eq!(
        sha256_hex(&actual),
        fx.expected_sha256,
        "{ctx}: SHA-256 mismatch"
    );
}

#[tokio::test]
async fn matrix_4mib_6seg_normal_and_obfuscated_with_and_without_par2_index() {
    let fx = build_4mib_6seg_fixture();

    for (label, use_obfuscated, direct_write) in [
        ("normal_with_par2", false, true),
        ("obfuscated_with_par2_dw_on", true, true),
        ("obfuscated_with_par2_dw_off", true, false),
    ] {
        let arts = if use_obfuscated {
            fx.obfuscated_articles.clone()
        } else {
            fx.normal_articles.clone()
        };
        let nzb_xml = build_6seg_nzb_xml(label, "volume.r41", &arts, Some("volume.par2"));
        let h = EngineTestHarness::builder()
            .articles(arts)
            .server_name("primary")
            .connections(4)
            .direct_write(direct_write)
            .pp(PostProcessLevel::Repair)
            .build()
            .await;
        let (_, job) = h.run_nzb(&format!("{label}.nzb"), &nzb_xml).await;

        assert_eq!(
            job.status,
            JobStatus::Completed,
            "{label} failed: {}",
            job.fail_message
        );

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

        assert_published_volume_r41(&h.complete_dir(), &fx, label);
        h.shutdown();
    }

    for direct_write in [true, false] {
        let nzb_xml =
            build_6seg_nzb_xml("obf_no_par2", "volume.r41", &fx.obfuscated_articles, None);
        let h = EngineTestHarness::builder()
            .articles(fx.obfuscated_articles.clone())
            .server_name("primary")
            .connections(4)
            .direct_write(direct_write)
            .pp(PostProcessLevel::Repair)
            .build()
            .await;
        let (_, job) = h.run_nzb("obf_no_par2.nzb", &nzb_xml).await;
        assert_eq!(
            job.status,
            JobStatus::Failed,
            "obfuscated headers without PAR2 must fail (direct_write={direct_write})"
        );
        h.shutdown();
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
        cfg.servers
            .push(named_server_cfg("primary", srv.addr.port(), 2, 0));

        let nzb_xml = build_6seg_nzb_xml(
            "legacy_checkpoint",
            "volume.r41",
            &fx.obfuscated_articles,
            Some("volume.par2"),
        );

        let nzo_id = {
            let engine = NzbEngine::new(cfg.clone()).unwrap();
            engine.pause_global(None).await;
            let id = engine
                .add_nzb_bytes(
                    "legacy_checkpoint.nzb",
                    nzb_xml.as_bytes(),
                    AddJobOptions::default(),
                )
                .await
                .unwrap()
                .nzo_ids
                .remove(0);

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
                        (1, 0, seg1_bytes.len() as u64, crc32fast::hash(seg1_bytes)),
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
                let wait =
                    nzbrush_test_support::Poll::within(std::time::Duration::from_millis(3000));
                while !wait.expired() {
                    if st_poll.bodies_completed.load(Ordering::SeqCst) >= 2 {
                        let _ = eng_pause.pause_job(&id_pause);
                        gate_rel.notify_waiters();
                        return;
                    }
                    wait.retry().await;
                }
                let _ = eng_pause.pause_job(&id_pause);
                gate_rel.notify_waiters();
            });

            engine2.run_until_idle().await.unwrap();
            engine2.request_shutdown();
            engine2.wait_for_active_flush(Duration::from_secs(2)).await;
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

        assert_published_volume_r41(&dir.path().join("complete"), &fx, "legacy_checkpoint");
        srv.shutdown();
    }
}

#[tokio::test]
async fn out_of_order_and_late_par2_arrival_direct_write_on_and_off() {
    let fx = build_4mib_6seg_fixture();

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

        let nzb_xml = build_6seg_nzb_xml(
            "late_par2_ooo",
            "data_blob.bin",
            &fx.obfuscated_articles,
            Some("idx_blob.bin"),
        );

        let h = EngineTestHarness::builder()
            .base_dir(dir.path())
            .with_state(state.clone())
            .server_name("primary")
            .connections(6)
            .direct_write(direct_write)
            .articles_per_request(1)
            .pp(PostProcessLevel::Repair)
            .configure(|cfg| cfg.article_cache_limit_bytes = 512 * 1024)
            .build()
            .await;
        let nzo_id = h
            .add_nzb("late_par2_ooo.nzb", &nzb_xml)
            .await
            .nzo_ids
            .remove(0);

        let st_poll = state.clone();
        tokio::spawn(async move {
            let wait = nzbrush_test_support::Poll::within(std::time::Duration::from_millis(3000));
            while !wait.expired() {
                if st_poll.bodies_completed.load(Ordering::SeqCst) >= 4 {
                    break;
                }
                wait.retry().await;
            }
            par2_gate.notify_waiters();
            let wait = nzbrush_test_support::Poll::within(std::time::Duration::from_millis(3000));
            while !wait.expired() {
                if st_poll.bodies_completed.load(Ordering::SeqCst) >= 5 {
                    break;
                }
                wait.retry().await;
            }
            head_gate.notify_waiters();
        });

        h.run_until_idle().await;

        let job = h.job(&nzo_id);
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

        assert_published_volume_r41(
            &h.complete_dir(),
            &fx,
            &format!("late_par2_ooo(dw={direct_write})"),
        );
        h.shutdown();
    }
}

#[tokio::test]
async fn counterexamples_bad_crc_len_mismatch_past_par2_end_and_conflicting_overlaps() {
    let fx = build_4mib_6seg_fixture();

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

    let mut bad_len_arts = fx.obfuscated_articles.clone();
    {
        let short_chunk = &fx.payload[fx.seg_ranges[5].0..fx.seg_ranges[5].1 - 16];
        let raw = encode_yenc(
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
        let s = String::from_utf8_lossy(&raw).replace(
            &format!("end={}", fx.seg_ranges[5].1 - 16),
            &format!("end={}", fx.seg_ranges[5].1),
        );
        bad_len_arts.insert("vol-seg-6@test.invalid".into(), s.into_bytes());
    }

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
            let nzb_xml = build_6seg_nzb_xml(case_name, "volume.r41", &arts, Some("volume.par2"));
            let h = EngineTestHarness::builder()
                .articles(arts)
                .server_name("primary")
                .connections(1)
                .direct_write(direct_write)
                .pp(PostProcessLevel::Repair)
                .build()
                .await;
            let (nzo_id, job) = h.run_nzb(&format!("{case_name}.nzb"), &nzb_xml).await;

            assert_eq!(
                job.status,
                JobStatus::Failed,
                "{case_name} (direct_write={direct_write}): job must fail instead of falsely reporting verified"
            );

            let files = h.engine.get_job_files(&nzo_id).unwrap();
            let data_file = files.iter().find(|f| f.filename == "volume.r41").unwrap();
            assert!(!data_file.completed);
            let segs = h
                .engine
                .get_file_segments(&nzo_id, data_file.file_index)
                .unwrap();
            let bad_seg = segs.iter().find(|s| s.seg_number == bad_seg_num).unwrap();
            assert_eq!(bad_seg.state, SegmentState::Failed);
            h.shutdown();
        }

        let st_backup = Arc::new(MockNntpState::default());
        st_backup.insert_articles(fx.obfuscated_articles.clone());
        let nzb_xml = build_6seg_nzb_xml(
            "failover_past_par2",
            "volume.r41",
            &fx.obfuscated_articles,
            Some("volume.par2"),
        );
        let h = EngineTestHarness::builder()
            .articles(past_par2_arts.clone())
            .server_name("primary")
            .connections(2)
            .add_plain_server(st_backup, |_| {})
            .direct_write(direct_write)
            .pp(PostProcessLevel::Repair)
            .build()
            .await;
        let (_, job) = h.run_nzb("failover_past_par2.nzb", &nzb_xml).await;
        assert_eq!(
            job.status,
            JobStatus::Completed,
            "failover failed (direct_write={direct_write}): {}",
            job.fail_message
        );
        assert_published_volume_r41(&h.complete_dir(), &fx, "failover_past_par2");
        h.shutdown();
    }
}

#[tokio::test]
async fn field_reproduction_326_segments_250mb_volume_resumed_from_seg1() {
    const VOL_NAME: &str = "rune-control.resonant.r41";
    const TOTAL_SIZE: usize = 250_000_000;
    const STD_SEG_LEN: usize = 768_000;
    const LAST_SEG_LEN: usize = 400_000;
    const NUM_SEGS: usize = 326;
    const PAR2_SLICE_SIZE: u64 = 15_360_000;

    assert_eq!(325 * STD_SEG_LEN + LAST_SEG_LEN, TOTAL_SIZE);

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
            (start + 1) as u64,
            (start + len) as u64,
            bogus_size,
        );
        nzb_segs.push(NzbSegment {
            number: seg_num,
            bytes: raw_yenc.len() as u64,
            message_id: mid.clone(),
        });
        articles.insert(mid, raw_yenc);
    }

    let par2_mid = "r41-index-par2@test.invalid";
    let par2_yenc = encode_yenc(&par2_index_bytes, "rune-control.resonant.par2", 128, None);
    let par2_wire_len = par2_yenc.len() as u64;
    articles.insert(par2_mid.into(), par2_yenc);

    let nzb_xml = nzb_doc_xml(
        "CONTROL.Resonant-RUNE",
        vec![
            make_nzb_file(
                "poster@test.invalid",
                "rune-control.resonant.par2",
                "alt.binaries.games",
                vec![NzbSegment {
                    number: 1,
                    bytes: par2_wire_len,
                    message_id: par2_mid.into(),
                }],
            ),
            make_nzb_file(
                "poster@test.invalid",
                VOL_NAME,
                "alt.binaries.games",
                nzb_segs,
            ),
        ],
    );

    let dir = tempdir().unwrap();
    let state = Arc::new(MockNntpState::default());
    state.insert_articles(articles);
    let srv = MockNntpServer::start_plain(state.clone()).await;

    let mut cfg = Config::with_base_dir(dir.path());
    cfg.direct_write = true;
    cfg.default_pp = PostProcessLevel::Repair;
    cfg.servers
        .push(named_server_cfg("primary", srv.addr.port(), 8, 0));

    let engine = NzbEngine::new(cfg.clone()).unwrap();
    engine.pause_global(None).await;
    let nzo_id = engine
        .add_nzb_bytes("rune.nzb", nzb_xml.as_bytes(), AddJobOptions::default())
        .await
        .unwrap()
        .nzo_ids
        .remove(0);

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
    assert_eq!(
        std::fs::metadata(&pub_vol).unwrap().len(),
        TOTAL_SIZE as u64
    );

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
    let par2_idx_wire = fx.obfuscated_articles["vol-index-par2@test.invalid"].len();

    // 1. Conflicting duplicate segment #7 overlapping [0..700_000) with index-only PAR2
    for (corrupt_first_seg, expect_status) in
        [(false, JobStatus::Completed), (true, JobStatus::Failed)]
    {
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
        let rogue_raw = encode_yenc(
            &vec![0xAAu8; 700_000],
            "rogue_dup.bin",
            128,
            Some((7, 7, 1, 700_000, 999_999, None)),
        );
        arts.insert("vol-seg-7@test.invalid".into(), rogue_raw);

        let nzb_xml = nzb_doc_xml(
            "dup_overlap_par2",
            vec![
                build_vol_data_file("volume.r41", 7, &arts),
                single_seg_test_file("volume.par2", "vol-index-par2@test.invalid", par2_idx_wire),
            ],
        );

        let h = EngineTestHarness::builder()
            .articles(arts)
            .server_name("primary")
            .connections(1)
            .direct_write(true)
            .pp(PostProcessLevel::Repair)
            .build()
            .await;
        let (_, job) = h.run_nzb("dup_overlap.nzb", &nzb_xml).await;

        assert_eq!(
            job.status, expect_status,
            "corrupt_first_seg={corrupt_first_seg}: unexpected status {:?} ({})",
            job.status, job.fail_message
        );
        if !corrupt_first_seg {
            assert_published_volume_r41(&h.complete_dir(), &fx, "dup_overlap_par2");
        }
        h.shutdown();
    }

    // 2. Per-file unprotected size-conflicted companion file MUST fail the job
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
    let rec_raw = encode_yenc(&rec_vol_bytes, "volume.vol00+04.par2", 128, None);

    {
        let mut arts = fx.obfuscated_articles.clone();
        arts.remove("vol-seg-6@test.invalid");
        arts.insert("vol-rec-par2@test.invalid".into(), rec_raw.clone());

        let comp1_raw = encode_yenc(
            &deterministic_bytes(40_000, 0xA11),
            "comp1.bin",
            128,
            Some((1, 2, 1, 40_000, 190_000, None)),
        );
        let comp2_raw = encode_yenc(
            &deterministic_bytes(40_000, 0xB22),
            "comp2.bin",
            128,
            Some((2, 2, 40_001, 80_000, 120_000, None)),
        );
        arts.insert("comp-1@test.invalid".into(), comp1_raw.clone());
        arts.insert("comp-2@test.invalid".into(), comp2_raw.clone());

        let nzb_xml = nzb_doc_xml(
            "unprotected_companion",
            vec![
                single_seg_test_file("volume.par2", "vol-index-par2@test.invalid", par2_idx_wire),
                build_vol_data_file("volume.r41", 6, &fx.obfuscated_articles),
                make_nzb_file(
                    "poster@test.invalid",
                    "companion.dat",
                    "alt.binaries.test",
                    vec![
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
                ),
                single_seg_test_file(
                    "volume.vol00+04.par2",
                    "vol-rec-par2@test.invalid",
                    rec_raw.len(),
                ),
            ],
        );

        let h = EngineTestHarness::builder()
            .articles(arts)
            .server_name("primary")
            .connections(1)
            .direct_write(true)
            .pp(PostProcessLevel::Repair)
            .build()
            .await;
        let (_, job) = h.run_nzb("unprotected_companion.nzb", &nzb_xml).await;
        assert_eq!(
            job.status,
            JobStatus::Failed,
            "unprotected size-conflicted companion.dat must fail job instead of slipping into postproc"
        );
        h.shutdown();
    }

    // 3. Quota accounting on late-PAR2 eviction
    {
        let mut arts = fx.obfuscated_articles.clone();
        let oob_raw = encode_yenc(
            &vec![0x5Bu8; 300_000],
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
        arts.insert("vol-seg-7@test.invalid".into(), oob_raw);
        arts.insert("vol-rec-par2@test.invalid".into(), rec_raw.clone());

        let job2_raw = encode_yenc(
            &deterministic_bytes(100_000, 0x7777),
            "probe.bin",
            128,
            None,
        );
        arts.insert("job2-seg-1@test.invalid".into(), job2_raw.clone());

        let job1_xml = nzb_doc_xml(
            "quota_evict_job1",
            vec![
                build_vol_data_file("volume.r41", 7, &arts),
                single_seg_test_file("idx_blob.bin", "vol-index-par2@test.invalid", par2_idx_wire),
                single_seg_test_file(
                    "volume.vol00+04.par2",
                    "vol-rec-par2@test.invalid",
                    rec_raw.len(),
                ),
            ],
        );
        let job2_xml = nzb_doc_xml(
            "quota_probe_job2",
            vec![single_seg_test_file(
                "probe.bin",
                "job2-seg-1@test.invalid",
                job2_raw.len(),
            )],
        );

        let valid_job1_bytes = (fx.payload.len() + fx.par2_index_bytes.len()) as u64;
        let h = EngineTestHarness::builder()
            .articles(arts)
            .server_name("primary")
            .connections(1)
            .direct_write(true)
            .pp(PostProcessLevel::Repair)
            .configure(move |cfg| {
                cfg.quota_period = nzbrush_core::config::QuotaPeriod::Day;
                cfg.quota_size_bytes = valid_job1_bytes + 350_000;
            })
            .build()
            .await;
        let (_, j1) = h.run_nzb("quota1.nzb", &job1_xml).await;
        assert_eq!(
            j1.status,
            JobStatus::Completed,
            "job1 failed: {}",
            j1.fail_message
        );
        assert_eq!(j1.bytes_downloaded, valid_job1_bytes);

        let (_, j2) = h.run_nzb("quota2.nzb", &job2_xml).await;
        assert!(h.engine.is_global_paused());
        assert_eq!(j2.status, JobStatus::Queued);
        h.shutdown();
    }
}
