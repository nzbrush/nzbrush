use super::*;
use crate::engine::download::take_job_disk_io_test_snapshot;
use nzbrush_core::config::StorageIoProfile;
use nzbrush_core::storage::{register_path_write_delay, sha256_hex, ResolvedStorageProfile};
use nzbrush_core::yenc::encode_yenc;
use nzbrush_nntp::protocol::dot_stuff_body;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Notify;

type BuiltNzb = (String, HashMap<String, Vec<u8>>, Vec<Vec<String>>);

fn deterministic_payload(len: usize, seed: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(41).wrapping_add(i >> 7).wrapping_add(seed)) & 0xFF) as u8)
        .collect()
}

fn build_test_nzb(tag: &str, files: &[(&str, &[u8], usize)]) -> BuiltNzb {
    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut mids_by_file: Vec<Vec<String>> = Vec::with_capacity(files.len());
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n",
    );

    for (fidx, (fname, data, seg_size)) in files.iter().enumerate() {
        let chunk_sz = (*seg_size).max(1);
        let chunks: Vec<&[u8]> = if data.is_empty() {
            vec![&[]]
        } else {
            data.chunks(chunk_sz).collect()
        };
        let total_parts = chunks.len();
        let total_len = data.len() as u64;
        let mut mids = Vec::with_capacity(total_parts);
        xml.push_str(&format!(
            "  <file poster=\"t@t\" date=\"1700000000\" subject=\"&quot;{fname}&quot; yEnc (1/{total_parts})\">\n\
             \x20   <groups><group>alt.binaries.test</group></groups>\n\
             \x20   <segments>\n"
        ));
        let mut offset = 1u64;
        for (pidx, part_bytes) in chunks.into_iter().enumerate() {
            let part_no = (pidx + 1) as u32;
            let plen = part_bytes.len() as u64;
            let end = offset + plen.saturating_sub(1);
            let mid = format!("{tag}-f{fidx}-s{part_no}@test.local");
            let wire_key = format!("<{mid}>");
            let encoded = encode_yenc(
                part_bytes,
                fname,
                128,
                Some((
                    part_no,
                    total_parts as u32,
                    offset,
                    end,
                    total_len,
                    Some(crc32fast::hash(part_bytes)),
                )),
            );
            bodies.insert(wire_key.clone(), encoded);
            mids.push(wire_key);
            xml.push_str(&format!(
                "      <segment bytes=\"{plen}\" number=\"{part_no}\">{mid}</segment>\n"
            ));
            offset += plen;
        }
        xml.push_str("    </segments>\n  </file>\n");
        mids_by_file.push(mids);
    }
    xml.push_str("</nzb>\n");
    (xml, bodies, mids_by_file)
}

#[derive(Default)]
struct GatedNntpControl {
    gated_mids: Mutex<HashSet<String>>,
    gate_opened: Notify,
    hit_notify: Notify,
    req_counts: Mutex<HashMap<String, usize>>,
}

impl GatedNntpControl {
    fn gate(&self, mids: impl IntoIterator<Item = String>) {
        let mut set = self.gated_mids.lock();
        for m in mids {
            set.insert(m);
        }
    }

    fn release_all(&self) {
        self.gated_mids.lock().clear();
        self.gate_opened.notify_waiters();
    }

    fn count_for(&self, mid: &str) -> usize {
        self.req_counts.lock().get(mid).copied().unwrap_or(0)
    }
}

async fn spawn_gated_nntp_server(
    bodies: HashMap<String, Vec<u8>>,
    ctrl: Arc<GatedNntpControl>,
) -> (u16, tokio::task::JoinHandle<()>) {
    let bodies = Arc::new(bodies);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let bmap = Arc::clone(&bodies);
            let c = Arc::clone(&ctrl);
            tokio::spawn(async move {
                let (r, mut w) = sock.into_split();
                let mut reader = BufReader::new(r);
                let _ = w.write_all(b"200 sim ready\r\n").await;
                let mut line = String::new();
                while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let cmd = line.trim();
                    if cmd.eq_ignore_ascii_case("QUIT") {
                        let _ = w.write_all(b"205 bye\r\n").await;
                        break;
                    }
                    if let Some(mid) = cmd
                        .strip_prefix("BODY ")
                        .or_else(|| cmd.strip_prefix("body "))
                    {
                        let mid = mid.trim().to_string();
                        {
                            let mut counts = c.req_counts.lock();
                            *counts.entry(mid.clone()).or_insert(0) += 1;
                        }
                        c.hit_notify.notify_waiters();
                        loop {
                            let notified = c.gate_opened.notified();
                            if !c.gated_mids.lock().contains(&mid) {
                                break;
                            }
                            notified.await;
                        }
                        if let Some(raw) = bmap.get(&mid) {
                            let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                            resp.extend_from_slice(&dot_stuff_body(raw));
                            let _ = w.write_all(&resp).await;
                        } else {
                            let _ = w.write_all(b"430 missing\r\n").await;
                        }
                        let _ = w.flush().await;
                    } else if cmd.starts_with("GROUP ") || cmd.starts_with("group ") {
                        let _ = w.write_all(b"211 1 1 1 alt.binaries.test\r\n").await;
                        let _ = w.flush().await;
                    }
                    line.clear();
                }
            });
        }
    });
    (port, srv)
}

fn make_sim_cfg(base_dir: &Path, port: u16, connections: usize) -> Config {
    let mut cfg = Config::with_base_dir(base_dir);
    cfg.direct_write = true;
    cfg.direct_unpack = false;
    cfg.default_pp = PostProcessLevel::Download;
    cfg.servers = vec![ServerConfig {
        name: "async_disk_sim".into(),
        display_name: "async_disk_sim".into(),
        host: "127.0.0.1".into(),
        port,
        connections,
        priority: 0,
        enabled: true,
        timeout_secs: 10,
        ..Default::default()
    }];
    cfg
}

fn resolve_published_file(hist: &HistoryRecord, filename: &str) -> PathBuf {
    let p = Path::new(&hist.storage);
    if p.is_file() {
        p.to_path_buf()
    } else {
        p.join(filename)
    }
}

#[tokio::test]
async fn crash_consistency_decoded_in_ram_is_never_marked_sqlite_verified_until_flushed() {
    let tmp = tempfile::tempdir().unwrap();

    // Case A: Segments buffered in FileAssembler RAM (< 4 MiB SSD flush threshold) across DB tick.
    {
        let payload = deterministic_payload(1024 * 1024, 11); // 4 x 256 KiB = 1 MiB
        let expected_sha = sha256_hex(&payload);
        let (xml, bodies, mids) =
            build_test_nzb("ram_inv", &[("payload.bin", &payload, 256 * 1024)]);

        let ctrl = Arc::new(GatedNntpControl::default());
        // Gate segments 3 & 4 so segments 1 & 2 (512 KiB < 4 MiB flush threshold) sit in RAM.
        ctrl.gate([mids[0][2].clone(), mids[0][3].clone()]);
        let (port, srv) = spawn_gated_nntp_server(bodies, Arc::clone(&ctrl)).await;

        let mut cfg = make_sim_cfg(&tmp.path().join("case_a"), port, 1);
        cfg.articles_per_request = 1;
        cfg.storage_io_profile = StorageIoProfile::Ssd;
        let engine = NzbEngine::new(cfg).unwrap();
        let add = engine
            .add_nzb_bytes("ram_inv.nzb", xml.as_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();

        let eng_bg = Arc::clone(&engine);
        let run_handle = tokio::spawn(async move { eng_bg.run_until_idle().await });

        // Wait until segments 1 & 2 (512 KiB) are decoded and buffered in FileAssembler RAM
        // (and connection 1 has moved on to request gated segment 3).
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let cached = engine
                .limiter
                .metrics
                .current_cache_bytes
                .load(Ordering::SeqCst);
            if cached >= 512 * 1024 && ctrl.count_for(&mids[0][2]) >= 1 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for segments 1..2 in RAM (cached={cached})"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Let at least one 250ms DB flush tick fire while segments 1..2 are buffered only in RAM.
        tokio::time::sleep(Duration::from_millis(350)).await;

        let segs_mid = engine.store.get_file_segments(&nzo_id, 0).unwrap();
        let verified_mid = segs_mid
            .iter()
            .filter(|s| s.state == SegmentState::Verified)
            .count();
        assert_eq!(
            verified_mid, 0,
            "buffered-in-RAM segments (< flush_bytes) MUST NOT be committed as Verified in SQLite"
        );
        assert_eq!(
            engine.get_job(&nzo_id).unwrap().unwrap().bytes_downloaded,
            0,
            "SQLite durable bytes_downloaded must stay 0 while segments sit only in RAM"
        );
        let work_dir = engine.get_job(&nzo_id).unwrap().unwrap().work_dir;
        assert!(
            !work_dir.join("payload.bin").exists(),
            "file must not be written before 4 MiB flush threshold or file end"
        );

        // Release remaining segments -> file flushes & finalizes -> all 4 segments Verified & SHA matches!
        ctrl.release_all();
        run_handle.await.unwrap().unwrap();

        let segs_done = engine.store.get_file_segments(&nzo_id, 0).unwrap();
        assert!(
            segs_done.iter().all(|s| s.state == SegmentState::Verified),
            "all segments must be Verified in SQLite once physically flushed and finalized"
        );
        let hist = engine.get_history_item(&nzo_id).unwrap().unwrap();
        assert_eq!(hist.status, "Completed");
        let out_bytes = std::fs::read(resolve_published_file(&hist, "payload.bin")).unwrap();
        assert_eq!(sha256_hex(&out_bytes), expected_sha);
        srv.abort();
    }

    // Case B: Batch popped from FileAssembler and actively in-flight inside slow DiskWriter across DB tick.
    {
        let payload = deterministic_payload(1024 * 1024, 29); // 4 x 256 KiB = 1 MiB
        let expected_sha = sha256_hex(&payload);
        let (xml, bodies, mids) =
            build_test_nzb("inflight_inv", &[("inflight.bin", &payload, 256 * 1024)]);

        let ctrl = Arc::new(GatedNntpControl::default());
        ctrl.gate([mids[0][2].clone(), mids[0][3].clone()]);
        let (port, srv) = spawn_gated_nntp_server(bodies, Arc::clone(&ctrl)).await;

        let mut cfg = make_sim_cfg(&tmp.path().join("case_b"), port, 1);
        cfg.articles_per_request = 1;
        // Set cache limit to 512 KiB so segments 1 & 2 IMMEDIATELY pop into DiskWriter!
        cfg.article_cache_limit_bytes = 512 * 1024;
        let _delay_guard =
            register_path_write_delay(cfg.download_dir.clone(), Duration::from_millis(600));

        let engine = NzbEngine::new(cfg).unwrap();
        let add = engine
            .add_nzb_bytes("inflight_inv.nzb", xml.as_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();

        let eng_bg = Arc::clone(&engine);
        let run_handle = tokio::spawn(async move { eng_bg.run_until_idle().await });

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let cached = engine
                .limiter
                .metrics
                .current_cache_bytes
                .load(Ordering::SeqCst);
            if cached >= 512 * 1024 && ctrl.count_for(&mids[0][2]) >= 1 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for segments 1..2 in DiskWriter (cached={cached})"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Wait 300ms (past the 250ms DB tick, but before the 600ms DiskWriter batch finishes!).
        tokio::time::sleep(Duration::from_millis(300)).await;
        let segs_inflight = engine.store.get_file_segments(&nzo_id, 0).unwrap();
        assert_eq!(
            segs_inflight
                .iter()
                .filter(|s| s.state == SegmentState::Verified)
                .count(),
            0,
            "in-flight DiskWriter batch MUST NOT mark SQLite Verified before physical write completes"
        );

        // Wait for the 500ms write + next DB tick so Batch 1 commits even before segments 3..4 release!
        let flush_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let verified_cnt = engine
                .store
                .get_file_segments(&nzo_id, 0)
                .unwrap()
                .iter()
                .filter(|s| s.state == SegmentState::Verified)
                .count();
            if verified_cnt == 2 {
                break;
            }
            assert!(
                Instant::now() < flush_deadline,
                "expected segments 1..2 to commit Verified after DiskWriter finished Batch 1"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        drop(_delay_guard);
        ctrl.release_all();
        run_handle.await.unwrap().unwrap();

        let hist = engine.get_history_item(&nzo_id).unwrap().unwrap();
        assert_eq!(hist.status, "Completed");
        let out_bytes = std::fs::read(resolve_published_file(&hist, "inflight.bin")).unwrap();
        assert_eq!(sha256_hex(&out_bytes), expected_sha);
        srv.abort();
    }
}

#[tokio::test]
async fn slow_disk_writer_enforces_byte_cap_and_downstream_backpressure_without_blocking() {
    let tmp = tempfile::tempdir().unwrap();
    let payload = deterministic_payload(48 * 1024 * 1024, 43); // 48 MiB (48 x 1 MiB segments)
    let expected_sha = sha256_hex(&payload);
    let (xml, bodies, _) = build_test_nzb("slow_bp", &[("big_stream.bin", &payload, 1024 * 1024)]);

    let ctrl = Arc::new(GatedNntpControl::default());
    let (port, srv) = spawn_gated_nntp_server(bodies, ctrl).await;

    let mut cfg = make_sim_cfg(&tmp.path().join("slow_bp"), port, 8);
    cfg.storage_io_profile = StorageIoProfile::Ssd;
    // 4 MiB flush batch, 32 MiB queue cap (`bp_high = 24 MiB`, `bp_low = 16 MiB`).
    cfg.article_cache_limit_bytes = 4 * 1024 * 1024;
    let _delay_guard =
        register_path_write_delay(cfg.download_dir.clone(), Duration::from_millis(70));

    let engine = NzbEngine::new(cfg).unwrap();
    let add = engine
        .add_nzb_bytes("slow_bp.nzb", xml.as_bytes(), AddJobOptions::default())
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    let observed_pool_bp = Arc::new(AtomicBool::new(false));
    let stop_poller = Arc::new(AtomicBool::new(false));
    let eng_poll = Arc::clone(&engine);
    let obs_clone = Arc::clone(&observed_pool_bp);
    let stop_clone = Arc::clone(&stop_poller);
    let poller = tokio::spawn(async move {
        while !stop_clone.load(Ordering::Acquire) {
            if eng_poll.pool.is_downstream_backpressured() {
                obs_clone.store(true, Ordering::Release);
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });

    engine.run_until_idle().await.unwrap();
    stop_poller.store(true, Ordering::Release);
    let _ = poller.await;

    assert!(
        !engine.pool.is_downstream_backpressured(),
        "downstream backpressure MUST be reset to false on download completion"
    );

    let snap = take_job_disk_io_test_snapshot(&nzo_id).expect("expected disk I/O snapshot");
    assert!(
        snap.peak_queued_bytes >= 24 * 1024 * 1024,
        "stream_loop must continue receiving NNTP segments concurrently while DiskWriter writes (peak_queued_bytes={})",
        snap.peak_queued_bytes
    );
    assert!(
        snap.peak_queued_bytes <= 36 * 1024 * 1024,
        "disk_writer_queued_bytes must enforce the 32 MiB byte cap (peak_queued_bytes={})",
        snap.peak_queued_bytes
    );
    assert!(
        snap.saw_downstream_backpressure && observed_pool_bp.load(Ordering::Acquire),
        "high disk backlog must trigger pool.set_downstream_backpressure(true)"
    );

    let hist = engine.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(hist.status, "Completed");
    let out_bytes = std::fs::read(resolve_published_file(&hist, "big_stream.bin")).unwrap();
    assert_eq!(sha256_hex(&out_bytes), expected_sha);
    srv.abort();
}

#[tokio::test]
async fn disk_full_in_disk_writer_pauses_cleanly_preserving_flushed_batches_and_resumes() {
    let tmp = tempfile::tempdir().unwrap();
    let payload = deterministic_payload(2 * 1024 * 1024, 67); // 8 x 256 KiB = 2 MiB
    let expected_sha = sha256_hex(&payload);
    let (xml, bodies, mids) =
        build_test_nzb("enospc_mid", &[("resume_enospc.bin", &payload, 256 * 1024)]);

    let ctrl = Arc::new(GatedNntpControl::default());
    // Gate segments 3..8 so Batch 1 (segments 1 & 2 = 512 KiB) flushes cleanly first!
    ctrl.gate(mids[0][2..].iter().cloned());
    let (port, srv) = spawn_gated_nntp_server(bodies, Arc::clone(&ctrl)).await;

    let mut cfg = make_sim_cfg(&tmp.path().join("enospc"), port, 2);
    cfg.article_cache_limit_bytes = 512 * 1024;
    let engine = NzbEngine::new(cfg).unwrap();

    let add = engine
        .add_nzb_bytes("enospc.nzb", xml.as_bytes(), AddJobOptions::default())
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    let eng_bg = Arc::clone(&engine);
    let dl_task = tokio::spawn(async move { eng_bg.download_next_job().await });

    // Wait until Batch 1 (segments 1 & 2) is physically flushed and committed Verified in SQLite.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let verified_cnt = engine
            .store
            .get_file_segments(&nzo_id, 0)
            .unwrap()
            .iter()
            .filter(|s| s.state == SegmentState::Verified)
            .count();
        if verified_cnt == 2 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for Batch 1 flush"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Inject ENOSPC / DiskFull mid-job for Batch 2 and release remaining segments!
    engine.faults.disk_full_temp.store(true, Ordering::SeqCst);
    ctrl.release_all();
    dl_task.await.unwrap().unwrap();

    let paused_job = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(paused_job.status, JobStatus::Paused);
    assert!(paused_job.paused);
    assert!(
        paused_job
            .fail_message
            .to_ascii_lowercase()
            .contains("disk full"),
        "unexpected fail_message: {}",
        paused_job.fail_message
    );
    assert!(!engine.pool.is_downstream_backpressured());
    assert_eq!(
        engine
            .limiter
            .metrics
            .current_cache_bytes
            .load(Ordering::SeqCst),
        0
    );

    // Batch 1 (segments 1 & 2) MUST remain Verified, while unwritten segments 3..8 MUST NOT be Verified!
    let segs_after_err = engine.store.get_file_segments(&nzo_id, 0).unwrap();
    for s in &segs_after_err {
        if s.seg_number <= 2 {
            assert_eq!(s.state, SegmentState::Verified);
        } else {
            assert_ne!(
                s.state,
                SegmentState::Verified,
                "segment #{} failed to write due to DiskFull and must NOT be marked Verified",
                s.seg_number
            );
        }
    }
    assert_eq!(paused_job.bytes_downloaded, 512 * 1024);

    // Restore disk space, resume, and verify exact completion without re-downloading segments 1..2!
    engine.faults.reset_all();
    engine.resume_job_async(&nzo_id).await.unwrap();
    engine.run_until_idle().await.unwrap();

    assert_eq!(
        ctrl.count_for(&mids[0][0]),
        1,
        "segment 1 must not be re-fetched"
    );
    assert_eq!(
        ctrl.count_for(&mids[0][1]),
        1,
        "segment 2 must not be re-fetched"
    );

    let hist = engine.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(hist.status, "Completed");
    let out_bytes = std::fs::read(resolve_published_file(&hist, "resume_enospc.bin")).unwrap();
    assert_eq!(sha256_hex(&out_bytes), expected_sha);
    srv.abort();
}

#[tokio::test]
async fn pause_drains_inflight_disk_batches_and_cancel_closes_all_handles_before_returning() {
    let tmp = tempfile::tempdir().unwrap();

    // Part 1: Pause mid-download while batches are queued in slow DiskWriter -> 0 lost segments!
    {
        let payload = deterministic_payload(2 * 1024 * 1024, 83); // 8 x 256 KiB = 2 MiB
        let expected_sha = sha256_hex(&payload);
        let (xml, bodies, mids) =
            build_test_nzb("pause_drain", &[("pause_movie.bin", &payload, 256 * 1024)]);

        let ctrl = Arc::new(GatedNntpControl::default());
        // Gate segments 6..8 so segments 1..5 (2 queued 512 KiB batches + 1 buffered 256 KiB segment) arrive!
        ctrl.gate(mids[0][5..].iter().cloned());
        let (port, srv) = spawn_gated_nntp_server(bodies, Arc::clone(&ctrl)).await;

        let mut cfg = make_sim_cfg(&tmp.path().join("pause_case"), port, 1);
        cfg.articles_per_request = 1;
        cfg.article_cache_limit_bytes = 512 * 1024;
        let _delay_guard =
            register_path_write_delay(cfg.download_dir.clone(), Duration::from_millis(120));

        let engine = NzbEngine::new(cfg).unwrap();
        let add = engine
            .add_nzb_bytes("pause_drain.nzb", xml.as_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();

        let eng_bg = Arc::clone(&engine);
        let dl_task = tokio::spawn(async move { eng_bg.download_next_job().await });

        // Once the single non-pipelined NNTP connection requests gated segment #6 (`mids[0][5]`),
        // segments #1..#5 have been delivered; give `stream_loop` a brief moment to accept #5
        // while `DiskWriter` is still busy inside its 2 x 120ms = 240ms batch writes!
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if ctrl.count_for(&mids[0][5]) >= 1 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for segments 1..5"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Pause mid-flight while DiskWriter still has queued batches AND FileAssembler has seg 5 in RAM!
        engine.pause_job(&nzo_id).unwrap();
        ctrl.release_all();
        dl_task.await.unwrap().unwrap();

        let paused = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(paused.status, JobStatus::Paused);
        let segs_paused = engine.store.get_file_segments(&nzo_id, 0).unwrap();
        for (seg_idx, seg) in segs_paused.iter().enumerate().take(5) {
            assert_eq!(
                seg.state,
                SegmentState::Verified,
                "segment #{} received before Pause must be drained to disk and Verified",
                seg_idx + 1
            );
        }

        // Resume and verify segments 1..5 are NEVER re-requested from NNTP (zero segments lost!).
        drop(_delay_guard);
        engine.resume_job_async(&nzo_id).await.unwrap();
        engine.run_until_idle().await.unwrap();

        for (seg_idx, mid) in mids[0].iter().enumerate().take(5) {
            assert_eq!(
                ctrl.count_for(mid),
                1,
                "segment #{} was already verified before pause and must not be re-fetched",
                seg_idx + 1
            );
        }
        let hist = engine.get_history_item(&nzo_id).unwrap().unwrap();
        assert_eq!(hist.status, "Completed");
        let out_bytes = std::fs::read(resolve_published_file(&hist, "pause_movie.bin")).unwrap();
        assert_eq!(sha256_hex(&out_bytes), expected_sha);
        srv.abort();
    }

    // Part 2: Cancel & delete mid-download while DiskWriter is actively busy -> all handles closed
    // before cancellation completes and `work_dir` deletes cleanly!
    {
        let f1 = deterministic_payload(2 * 1024 * 1024, 1);
        let f2 = deterministic_payload(2 * 1024 * 1024, 2);
        let (xml, bodies, mids) = build_test_nzb(
            "cancel_busy",
            &[
                ("part1.bin", &f1, 256 * 1024),
                ("part2.bin", &f2, 256 * 1024),
            ],
        );
        let ctrl = Arc::new(GatedNntpControl::default());
        // Gate the final segment of file 2 so the job stays mid-download until we cancel.
        ctrl.gate([mids[1][7].clone()]);
        let (port, srv) = spawn_gated_nntp_server(bodies, Arc::clone(&ctrl)).await;

        let mut cfg = make_sim_cfg(&tmp.path().join("cancel_case"), port, 4);
        cfg.article_cache_limit_bytes = 512 * 1024;
        let _delay_guard =
            register_path_write_delay(cfg.download_dir.clone(), Duration::from_millis(120));

        let engine = NzbEngine::new(cfg).unwrap();
        let add = engine
            .add_nzb_bytes("cancel_busy.nzb", xml.as_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();
        let work_dir = engine.get_job(&nzo_id).unwrap().unwrap().work_dir;

        let eng_bg = Arc::clone(&engine);
        let dl_task = tokio::spawn(async move { eng_bg.download_next_job().await });

        // Wait until at least 1 batch has written (open file handle exists on DiskWriter) and
        // several more batches are queued behind the 120ms delay!
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if engine
                .limiter
                .metrics
                .total_write_ops
                .load(Ordering::Relaxed)
                >= 1
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for DiskWriter activity"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        assert!(
            engine.delete_job(&nzo_id, true).unwrap(),
            "delete_job must succeed mid-download"
        );
        ctrl.release_all();
        dl_task.await.unwrap().unwrap();

        // Remove work_dir again defensively / verify it does not exist and zero late writes recreated it!
        assert!(
            !work_dir.exists(),
            "work_dir must be completely deleted with no open-handle or late-write race"
        );
        assert_eq!(
            engine
                .limiter
                .metrics
                .current_cache_bytes
                .load(Ordering::SeqCst),
            0,
            "all aborted DiskWriteBatch buffers must be released from StorageMetrics"
        );
        assert!(!engine.pool.is_downstream_backpressured());
        srv.abort();
    }
}

#[tokio::test]
async fn hdd_vs_ssd_storage_io_profile_caps_active_files_and_adapts_flush_batches() {
    let tmp = tempfile::tempdir().unwrap();

    // Part A: 10-file NZB (10 x 2 MiB = 20 segments total) with high NNTP pipeline capacity
    // (`connections = 16, articles_per_request = 4` -> `ready_queue_cap = 128 > 20`):
    // - HDD MUST cap active files to `<= 6` (`== 6`)!
    // - SSD MUST admit all `10` files concurrently (`> 6`)!
    let multi_payloads: Vec<(String, Vec<u8>, String)> = (0..10)
        .map(|i| {
            let name = format!("vol_{i:02}.dat");
            let data = deterministic_payload(2 * 1024 * 1024, 100 + i);
            let sha = sha256_hex(&data);
            (name, data, sha)
        })
        .collect();
    let multi_refs: Vec<(&str, &[u8], usize)> = multi_payloads
        .iter()
        .map(|(n, d, _)| (n.as_str(), d.as_slice(), 1024 * 1024))
        .collect();
    let (multi_xml, multi_bodies, _) = build_test_nzb("profile_multi", &multi_refs);

    let ctrl_multi = Arc::new(GatedNntpControl::default());
    let (port_multi, srv_multi) = spawn_gated_nntp_server(multi_bodies, ctrl_multi).await;

    let run_multi = |subdir: &str, profile: StorageIoProfile| {
        let root = tmp.path().join(subdir);
        let xml_bytes = multi_xml.as_bytes().to_vec();
        let expected: Vec<(String, String)> = multi_payloads
            .iter()
            .map(|(n, _, sha)| (n.clone(), sha.clone()))
            .collect();
        async move {
            let mut cfg = make_sim_cfg(&root, port_multi, 16);
            cfg.articles_per_request = 4;
            cfg.storage_io_profile = profile;
            cfg.article_cache_limit_bytes = 64 * 1024 * 1024;
            cfg.max_open_file_handles = 64;

            let engine = NzbEngine::new(cfg).unwrap();
            let add = engine
                .add_nzb_bytes("profile_multi.nzb", &xml_bytes, AddJobOptions::default())
                .await
                .unwrap();
            let nzo_id = add.nzo_ids[0].clone();
            engine.run_until_idle().await.unwrap();

            let hist = engine.get_history_item(&nzo_id).unwrap().unwrap();
            assert_eq!(hist.status, "Completed");
            let out_dir = Path::new(&hist.storage);
            for (fname, expected_sha) in &expected {
                let bytes = std::fs::read(out_dir.join(fname)).unwrap();
                assert_eq!(&sha256_hex(&bytes), expected_sha, "SHA mismatch on {fname}");
            }
            take_job_disk_io_test_snapshot(&nzo_id).expect("expected disk I/O snapshot")
        }
    };

    let multi_hdd = run_multi("multi_hdd", StorageIoProfile::Hdd).await;
    let multi_ssd = run_multi("multi_ssd", StorageIoProfile::Ssd).await;
    srv_multi.abort();

    assert_eq!(multi_hdd.initial_profile, ResolvedStorageProfile::Hdd);
    assert_eq!(multi_hdd.final_profile, ResolvedStorageProfile::Hdd);
    assert!(
        multi_hdd.peak_active_files <= 6,
        "HDD profile must cap active files to <= 6, got {}",
        multi_hdd.peak_active_files
    );
    assert_eq!(multi_ssd.initial_profile, ResolvedStorageProfile::Ssd);
    assert_eq!(multi_ssd.final_profile, ResolvedStorageProfile::Ssd);
    assert_eq!(
        multi_ssd.peak_active_files, 10,
        "SSD profile must admit all 10 files concurrently"
    );

    // Part B: 25 MiB sequential file (`25 x 1 MiB` segments in strict order via `connections = 1`):
    // - HDD MUST coalesce writes into exact `12 MiB` flush batches (`12 + 12 + 1 MiB` = 3 batches)!
    // - SSD MUST flush writes in exact `4 MiB` batches (`6 x 4 MiB + 1 MiB` = 7 batches)!
    let seq_payload = deterministic_payload(25 * 1024 * 1024, 211);
    let seq_sha = sha256_hex(&seq_payload);
    let (seq_xml, seq_bodies, _) =
        build_test_nzb("profile_seq", &[("seq25m.bin", &seq_payload, 1024 * 1024)]);
    let ctrl_seq = Arc::new(GatedNntpControl::default());
    let (port_seq, srv_seq) = spawn_gated_nntp_server(seq_bodies, ctrl_seq).await;

    let run_seq = |subdir: &str, profile: StorageIoProfile| {
        let root = tmp.path().join(subdir);
        let xml_bytes = seq_xml.as_bytes().to_vec();
        let expected_sha = seq_sha.clone();
        async move {
            let mut cfg = make_sim_cfg(&root, port_seq, 1);
            // `articles_per_request = 2` enables inline yEnc decoding on the single connection so
            // segments arrive in strict 1..=25 FIFO order without spawn_blocking reordering.
            cfg.articles_per_request = 2;
            cfg.storage_io_profile = profile;
            cfg.article_cache_limit_bytes = 64 * 1024 * 1024;

            let engine = NzbEngine::new(cfg).unwrap();
            let add = engine
                .add_nzb_bytes("profile_seq.nzb", &xml_bytes, AddJobOptions::default())
                .await
                .unwrap();
            let nzo_id = add.nzo_ids[0].clone();
            engine.run_until_idle().await.unwrap();

            let hist = engine.get_history_item(&nzo_id).unwrap().unwrap();
            assert_eq!(hist.status, "Completed");
            let out_bytes = std::fs::read(resolve_published_file(&hist, "seq25m.bin")).unwrap();
            assert_eq!(sha256_hex(&out_bytes), expected_sha);
            take_job_disk_io_test_snapshot(&nzo_id).expect("expected disk I/O snapshot")
        }
    };

    let seq_hdd = run_seq("seq_hdd", StorageIoProfile::Hdd).await;
    let seq_ssd = run_seq("seq_ssd", StorageIoProfile::Ssd).await;
    srv_seq.abort();

    assert_eq!(
        seq_hdd.max_batch_bytes,
        12 * 1024 * 1024,
        "HDD profile must coalesce sequential writes into 12 MiB batches"
    );
    assert_eq!(
        seq_hdd.batch_count, 3,
        "25 MiB on HDD = 12 + 12 + 1 MiB (3 batches)"
    );
    assert_eq!(
        seq_ssd.max_batch_bytes,
        4 * 1024 * 1024,
        "SSD profile must flush sequential writes in 4 MiB batches"
    );
    assert_eq!(
        seq_ssd.batch_count, 7,
        "25 MiB on SSD = 6 x 4 + 1 MiB (7 batches)"
    );
}

#[tokio::test]
async fn direct_write_false_holds_out_of_order_segments_in_ram_with_zero_sparse_writes_and_direct_write_true_spills(
) {
    let tmp = tempfile::tempdir().unwrap();
    // Exact Codex P2-01 reproduction geometry:
    // 36 MiB file (72 x 512 KiB segments), 6 NNTP connections, `articles_per_request = 2`,
    // `article_cache_limit_bytes = 134_217_728` (128 MiB), segment 1 held back on a gate while
    // segments 2..=72 (35.5 MiB > 24 MiB SSD spill threshold, < 128 MiB cache limit) arrive.
    let seg_size = 512 * 1024;
    let num_segs = 72usize;
    let payload = deterministic_payload(seg_size * num_segs, 151); // 36 MiB
    let expected_sha = sha256_hex(&payload);
    let (xml, bodies, mids) = build_test_nzb("p2_01_seq", &[("movie.bin", &payload, seg_size)]);
    assert_eq!(mids[0].len(), num_segs);

    // 1. `direct_write = false`: zero bytes / zero sparse holes on disk before segment 1 arrives!
    {
        let ctrl = Arc::new(GatedNntpControl::default());
        ctrl.gate([mids[0][0].clone()]);
        let (port, srv) = spawn_gated_nntp_server(bodies.clone(), Arc::clone(&ctrl)).await;

        let mut cfg = make_sim_cfg(&tmp.path().join("dw_false"), port, 6);
        cfg.direct_write = false;
        cfg.articles_per_request = 2;
        cfg.article_cache_limit_bytes = 134_217_728; // 128 MiB
        cfg.storage_io_profile = StorageIoProfile::Ssd;

        let engine = NzbEngine::new(cfg).unwrap();
        let add = engine
            .add_nzb_bytes("p2_01_false.nzb", xml.as_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();
        let work_dir = engine.get_job(&nzo_id).unwrap().unwrap().work_dir;

        let eng_bg = Arc::clone(&engine);
        let run_handle = tokio::spawn(async move { eng_bg.run_until_idle().await });

        // Wait until all segments not queued behind gated segment 1 on its pipelined socket
        // (`72 - articles_per_request = 70` segments = 35.0 MiB > 24 MiB SSD spill threshold)
        // have been decoded and buffered inside `FileAssembler` RAM while segment 1 remains gated.
        let expected_buffered = (num_segs - 2) * seg_size; // 35.0 MiB
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let cached = engine
                .limiter
                .metrics
                .current_cache_bytes
                .load(Ordering::SeqCst);
            if ctrl.count_for(&mids[0][0]) >= 1 && cached >= expected_buffered {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for segments 2..=72 in RAM (cached={cached}, expected={expected_buffered})"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Settle briefly to verify no async DiskWriter spill batch was enqueued.
        tokio::time::sleep(Duration::from_millis(60)).await;

        let target_on_disk = work_dir.join("movie.bin");
        let on_disk_len = std::fs::metadata(&target_on_disk)
            .map(|m| m.len())
            .unwrap_or(0);
        assert_eq!(
            on_disk_len, 0,
            "direct_write=false MUST NOT write sparse out-of-order bytes before segment 1 arrives (found {on_disk_len} bytes on disk)"
        );
        if let Ok(entries) = std::fs::read_dir(&work_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.file_name().and_then(|s| s.to_str()) == Some("__nzbrush_job.nzb") {
                    continue;
                }
                if p.is_file() {
                    let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    assert_eq!(
                        len,
                        0,
                        "unexpected non-empty file '{}' ({len} bytes) in work_dir before segment 1 arrived",
                        p.display()
                    );
                }
            }
        }
        assert_eq!(
            engine
                .limiter
                .metrics
                .total_bytes_written
                .load(Ordering::Relaxed),
            0,
            "zero disk write bytes may execute before segment 1 arrives when direct_write=false"
        );
        assert_eq!(
            engine
                .limiter
                .metrics
                .total_write_ops
                .load(Ordering::Relaxed),
            0,
            "zero disk write ops may execute before segment 1 arrives when direct_write=false"
        );

        // Release segment 1 -> contiguous 36 MiB flushes sequentially from offset 0 and completes!
        ctrl.release_all();
        run_handle.await.unwrap().unwrap();

        let hist = engine.get_history_item(&nzo_id).unwrap().unwrap();
        assert_eq!(hist.status, "Completed");
        let out_bytes = std::fs::read(resolve_published_file(&hist, "movie.bin")).unwrap();
        assert_eq!(sha256_hex(&out_bytes), expected_sha);
        srv.abort();
    }

    // 2. Control (`direct_write = true`): out-of-order segments DO spill past the 24 MiB SSD
    //    spill threshold before segment 1 arrives, then finalize cleanly once segment 1 releases.
    {
        let ctrl = Arc::new(GatedNntpControl::default());
        ctrl.gate([mids[0][0].clone()]);
        let (port, srv) = spawn_gated_nntp_server(bodies, Arc::clone(&ctrl)).await;

        let mut cfg = make_sim_cfg(&tmp.path().join("dw_true"), port, 6);
        cfg.direct_write = true;
        cfg.articles_per_request = 2;
        cfg.article_cache_limit_bytes = 134_217_728; // 128 MiB
        cfg.storage_io_profile = StorageIoProfile::Ssd;

        let engine = NzbEngine::new(cfg).unwrap();
        let add = engine
            .add_nzb_bytes("p2_01_true.nzb", xml.as_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();
        let work_dir = engine.get_job(&nzo_id).unwrap().unwrap().work_dir;

        let eng_bg = Arc::clone(&engine);
        let run_handle = tokio::spawn(async move { eng_bg.run_until_idle().await });

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let written = engine
                .limiter
                .metrics
                .total_bytes_written
                .load(Ordering::Relaxed);
            if written >= 24 * 1024 * 1024 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "expected direct_write=true control to spill >= 24 MiB before segment 1 released (written={written})"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let target_len = std::fs::metadata(work_dir.join("movie.bin"))
            .expect("direct_write=true spill must create target file")
            .len();
        assert!(
            target_len >= 24 * 1024 * 1024,
            "direct_write=true target file must reflect spilled out-of-order offset, got {target_len}"
        );

        ctrl.release_all();
        run_handle.await.unwrap().unwrap();

        let hist = engine.get_history_item(&nzo_id).unwrap().unwrap();
        assert_eq!(hist.status, "Completed");
        let out_bytes = std::fs::read(resolve_published_file(&hist, "movie.bin")).unwrap();
        assert_eq!(sha256_hex(&out_bytes), expected_sha);
        srv.abort();
    }
}
