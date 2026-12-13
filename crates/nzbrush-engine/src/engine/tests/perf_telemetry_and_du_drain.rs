use super::*;
use crate::engine::download::DirectUnpackSession;
use nzbrush_core::archive::{create_rar4_volumes_real, DirectUnpacker};
use nzbrush_core::par2::create_par2_set;
use std::sync::{Condvar, Mutex as StdMutex};
use tracing::instrument::WithSubscriber;

struct Gate {
    pair: (StdMutex<(bool, bool)>, Condvar),
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            pair: (StdMutex::new((false, false)), Condvar::new()),
        })
    }

    fn arrive_and_wait(&self) {
        let (lock, cvar) = &self.pair;
        let mut st = lock.lock().unwrap();
        st.0 = true;
        cvar.notify_all();
        while !st.1 {
            st = cvar.wait(st).unwrap();
        }
    }

    fn has_arrived(&self) -> bool {
        self.pair.0.lock().unwrap().0
    }

    fn release(&self) {
        let (lock, cvar) = &self.pair;
        let mut st = lock.lock().unwrap();
        st.1 = true;
        cvar.notify_all();
    }
}

fn build_perf_engine(srv: &MockNntpTestServer, direct_unpack: bool) -> TestEngine {
    TestEngine::builder()
        .direct_unpack(direct_unpack)
        .direct_write(true)
        .server(srv, 4)
        .build()
}

fn create_rar4_volumes_on_disk(
    dir: &Path,
    prefix: &str,
    vol_count: usize,
    entry: (&str, &[u8]),
    password: Option<&str>,
) -> (Vec<String>, Vec<PathBuf>) {
    std::fs::create_dir_all(dir).unwrap();
    let vol_names: Vec<String> = (1..=vol_count)
        .map(|i| format!("{prefix}.part{i}.rar"))
        .collect();
    let vol_paths = create_rar4_volumes_real(&[entry], dir, &vol_names, true, password).unwrap();
    (vol_names, vol_paths)
}

fn make_rar4_and_par2_blobs(
    prefix: &str,
    vol_count: usize,
    entry: (&str, &[u8]),
    password: Option<&str>,
    par2_blocks: Option<u32>,
) -> Vec<(String, Vec<u8>)> {
    let tmp = tempfile::tempdir().unwrap();
    let (vol_names, vol_paths) =
        create_rar4_volumes_on_disk(tmp.path(), prefix, vol_count, entry, password);
    let mut blobs: Vec<(String, Vec<u8>)> = vol_names
        .into_iter()
        .zip(vol_paths.iter())
        .map(|(name, path)| (name, std::fs::read(path).unwrap()))
        .collect();
    if let Some(blocks) = par2_blocks {
        let par2_paths =
            create_par2_set(&vol_paths, tmp.path(), prefix, 4096, &[(0, blocks)]).unwrap();
        blobs.push((
            format!("{prefix}.par2"),
            std::fs::read(&par2_paths[0]).unwrap(),
        ));
        blobs.push((
            format!("{prefix}.vol0+{blocks}.par2"),
            std::fs::read(&par2_paths[1]).unwrap(),
        ));
    }
    blobs
}

fn nzb_from_blobs(tag: &str, blobs: &[(String, Vec<u8>)], seg_size: usize) -> BuiltYencNzb {
    let refs: Vec<(&str, &[u8], usize)> = blobs
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice(), seg_size))
        .collect();
    build_yenc_nzb(tag, &refs)
}

async fn wait_for_du_drain_gate(eng: &NzbEngine, nzo_id: &str, gate: &Gate, msg: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !(gate.has_arrived() && eng.local_unpack_jobs().contains(nzo_id)) {
        assert!(Instant::now() < deadline, "{msg}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn find_any_unpack_temp_dirs(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                if name.starts_with("_UNPACK_") {
                    found.push(p.clone());
                }
            }
            if p.is_dir() {
                stack.push(p);
            }
        }
    }
    found
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_unpack_session_tracks_live_backlog_peaks_and_throughput_stats() {
    let tmp = tempfile::tempdir().unwrap();
    let payload = deterministic_payload(17, 192 * 1024);
    let (vol_names, vol_paths) = create_rar4_volumes_on_disk(
        &tmp.path().join("vols"),
        "arc",
        3,
        ("movie.bin", &payload),
        Some("du-stats-pw"),
    );
    let sizes: Vec<u64> = vol_paths
        .iter()
        .map(|p| std::fs::metadata(p).unwrap().len())
        .collect();
    let total_vol_bytes: u64 = sizes.iter().sum();

    let gate0 = Gate::new();
    let gate0_worker = Arc::clone(&gate0);
    let unpack_dir = tmp.path().join("_UNPACK_stats");
    let du =
        DirectUnpacker::with_password_strings(unpack_dir, false, vec!["du-stats-pw".to_string()]);
    let mut session = DirectUnpackSession::new_for_test("nzo-stats", Some(du), true, 3);
    session.install_engine_test_hooks(
        "nzo-stats",
        Some(Arc::new(move |_, idx| {
            if idx == 0 {
                gate0_worker.arrive_and_wait();
            }
        })),
        None,
        Arc::new(Mutex::new(Vec::new())),
    );

    for i in 0..3 {
        session.record_completed_volume_with_size(
            i,
            &vol_names[i],
            Some(vol_paths[i].clone()),
            Some(sizes[i]),
        );
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    while !gate0.has_arrived() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for vol 0 gate"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // While volume 0 is executing before `on_dequeue_volume`, all 3 enqueued volumes remain in
    // the live backlog counter.
    let (live_vols, live_bytes) = session.queued_backlog();
    assert_eq!(live_vols, 3);
    assert_eq!(live_bytes, total_vol_bytes);

    gate0.release();
    let local_unpack_ids = Mutex::new(HashSet::new());
    let fin = session
        .finish_and_commit(&local_unpack_ids, "nzo-stats")
        .await;

    assert_eq!(session.queued_backlog(), (0, 0));
    assert!(fin.was_started && !fin.was_aborted);
    assert_eq!(fin.stats.queued_peak_vols, 3);
    assert_eq!(fin.stats.queued_peak_bytes, total_vol_bytes);
    assert_eq!(fin.stats.unpacked_bytes, payload.len() as u64);
    assert!(fin.stats.direct_unpack_ms() >= 1);
    assert!(fin.stats.bytes_per_sec() > 0);
}

#[tokio::test]
async fn e2e_perf_telemetry_persists_all_ms_metrics_and_emits_structured_completion_log() {
    let payload = deterministic_payload(41, 256 * 1024);
    let blobs = make_rar4_and_par2_blobs(
        "show",
        4,
        ("show.bin", &payload),
        Some("perf-pass"),
        Some(12),
    );
    let (nzb_a, bodies_a, _) = nzb_from_blobs("job_a", &blobs, 16384);
    let (nzb_b, mut bodies_b, mids_b) = nzb_from_blobs("job_b", &blobs, 8192);

    // Damage one segment of `show.part2.rar` in Job B so postproc fetches `show.vol0+12.par2`,
    // repairs via PAR2, and runs regular postproc unpack.
    assert!(bodies_b.remove(&mids_b[1][0]).is_some());
    let delays = HashMap::from([(mids_b[5][0].clone(), Duration::from_millis(75))]);

    let mut all_bodies = bodies_a;
    all_bodies.extend(bodies_b);
    let srv = MockNntpTestServer::builder(all_bodies)
        .mid_delays(delays)
        .spawn()
        .await;

    let subscriber = CapturingTracingSubscriber::new();
    let _guard = subscriber.set_default();
    tracing::callsite::rebuild_interest_cache();

    // ── Job A: Healthy DirectUnpack + zero-reread Streaming PAR2 ──────────────
    let eng_a = build_perf_engine(&srv, true);
    *eng_a.direct_unpack_after_volume_hook.lock() = Some(Arc::new(|_, idx| {
        if idx == 0 {
            std::thread::sleep(Duration::from_millis(30));
        }
    }));
    let id_a = eng_a
        .add_nzb(
            "show{{perf-pass}}.nzb",
            &nzb_a,
            AddJobOptions {
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await;
    eng_a
        .run_until_idle()
        .with_subscriber(subscriber.clone())
        .await
        .unwrap();

    let hist_a = eng_a.assert_history_completed(&id_a);
    let perf_a = hist_a.perf_telemetry.clone().expect("perf_telemetry A");
    assert!(perf_a.last_article_received_ms.is_some());
    assert!(perf_a.time_to_complete_ms.unwrap() >= 1);
    assert!(perf_a.time_to_complete_wall_ms.unwrap() >= perf_a.time_to_complete_ms.unwrap());
    assert_eq!(perf_a.supplemental_par2_download_ms, 0);
    assert!(perf_a.direct_unpack_ms >= 1);
    assert!(perf_a.direct_unpack_bytes_per_sec > 0);
    assert!(perf_a.direct_unpack_queued_peak_vols >= 2);
    assert!(perf_a.direct_unpack_queued_peak_bytes > 0);
    assert!(perf_a.par2_verify_ms >= 1);
    assert_eq!(perf_a.par2_reread_bytes, 0);
    assert!(perf_a.unpack_ms <= 50);
    assert!(perf_a.publish_ms >= 1);
    assert_eq!(
        perf_a.publish_method.as_deref(),
        Some("direct_unpack_dir_rename")
    );
    assert!(perf_a.disk_write_wait_ms >= 1);
    assert!(perf_a.db_commit_ms >= 1);
    assert!(perf_a.postproc_total_ms >= 1);

    // Re-open StateStore from disk to confirm full SQLite `perf_json` persistence round-trip.
    let reopened = StateStore::open(eng_a.base_dir().join("admin/nzbrush_state.db")).unwrap();
    let disk_hist_a = reopened.get_history_item(&id_a).unwrap().unwrap();
    assert_eq!(disk_hist_a.perf_telemetry.as_ref(), Some(&perf_a));

    // ── Job B: Supplemental PAR2 download + PAR2 repair + regular unpack_ms ──
    let eng_b = build_perf_engine(&srv, false);
    let id_b = eng_b
        .add_nzb(
            "show_repair{{perf-pass}}.nzb",
            &nzb_b,
            AddJobOptions {
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await;
    eng_b
        .run_until_idle()
        .with_subscriber(subscriber.clone())
        .await
        .unwrap();

    let hist_b = eng_b.assert_history_completed(&id_b);
    assert_eq!(std::fs::read(&hist_b.storage).unwrap(), payload);
    let perf_b = hist_b.perf_telemetry.expect("perf_telemetry B");
    assert!(
        perf_b.supplemental_par2_download_ms >= 60,
        "expected supplemental_par2_download_ms >= 60, got {:?}",
        perf_b
    );
    let ttc_local = perf_b.time_to_complete_ms.unwrap();
    let ttc_wall = perf_b.time_to_complete_wall_ms.unwrap();
    assert!(
        ttc_wall >= ttc_local + 55,
        "time_to_complete_ms ({ttc_local}) must subtract supplemental PAR2 fetch ({}) from wall ({ttc_wall})",
        perf_b.supplemental_par2_download_ms
    );
    assert!(perf_b.par2_verify_ms >= 1);
    assert!(perf_b.par2_reread_bytes > 0);
    assert!(perf_b.par2_repair_ms >= 1);
    assert!(perf_b.unpack_ms >= 1);
    assert!(perf_b.publish_ms >= 1);
    assert!(perf_b.publish_method.is_some());

    // Verify structured `Post-processing completed` tracing fields were emitted for both jobs.
    let events = subscriber.events_matching("Post-processing completed");
    assert_eq!(
        events.len(),
        2,
        "expected 2 completion log events, got {events:?}"
    );
    for ev in &events {
        for required_key in [
            "last_request_finished_ms",
            "network_drain_ms",
            "time_to_complete_ms",
            "direct_unpack_ms",
            "direct_unpack_drain_ms",
            "par2_verify_ms",
            "par2_reread_bytes",
            "unpack_ms",
            "publish_ms",
            "publish_method",
        ] {
            assert!(
                ev.contains_key(required_key),
                "missing structured tracing key {required_key} in {ev:?}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_pause_during_direct_unpack_final_drain_stops_as_paused_and_resumes_losslessly() {
    let payload = deterministic_payload(73, 256 * 1024);
    let blobs = make_rar4_and_par2_blobs(
        "show",
        4,
        ("episode.bin", &payload),
        Some("drain-pause-pw"),
        Some(8),
    );
    let (nzb, bodies, _) = nzb_from_blobs("du_drain_pause", &blobs, 32768);
    let srv = MockNntpTestServer::spawn(bodies).await;

    let eng = build_perf_engine(&srv, true);
    // Note: `show.par2` (primary PAR2 index) is scheduled at `order_idx == 0`, so `show.part1.rar`
    // is `order_idx == 1`, leaving `show.part2.rar`..`show.part4.rar` (`2..=4`) queued behind it.
    let gate_after_part1 = Gate::new();
    let gate_worker = Arc::clone(&gate_after_part1);
    *eng.direct_unpack_after_volume_hook.lock() = Some(Arc::new(move |_, idx| {
        if idx == 1 {
            gate_worker.arrive_and_wait();
        }
    }));

    let nzo_id = eng
        .add_nzb(
            "show{{drain-pause-pw}}.nzb",
            &nzb,
            AddJobOptions {
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await;

    let eng_dl = Arc::<NzbEngine>::clone(&eng);
    let dl_task = tokio::spawn(async move { eng_dl.download_next_job().await.unwrap() });

    wait_for_du_drain_gate(
        &eng,
        &nzo_id,
        &gate_after_part1,
        "timed out waiting for final DirectUnpack drain",
    )
    .await;

    assert!(eng.pause_job(&nzo_id).unwrap());
    tokio::time::sleep(Duration::from_millis(5)).await;
    gate_after_part1.release();

    assert!(dl_task.await.unwrap());

    // Job MUST remain cleanly `Paused` (never overwritten by `Completed` or `Verifying`),
    // and queued volumes 2..=4 must NOT have been unpacked after pause!
    let paused_job = eng.job(&nzo_id);
    assert_eq!(paused_job.status, JobStatus::Paused);
    assert!(paused_job.paused);
    assert!(eng.get_history_item(&nzo_id).unwrap().is_none());
    assert!(eng.paused_direct_unpack_cache.lock().contains_key(&nzo_id));
    let fed_before_resume: Vec<usize> = eng
        .direct_unpack_fed_log
        .lock()
        .iter()
        .map(|(_, idx)| *idx)
        .collect();
    assert_eq!(fed_before_resume, vec![1]);

    // Resume and run to completion: `part1.rar` (`1`) must NOT be re-unpacked, PAR2 must not
    // re-read disk, and the extracted payload must match byte-for-byte.
    *eng.direct_unpack_after_volume_hook.lock() = None;
    assert!(eng.resume_job(&nzo_id).unwrap());
    eng.run_until_idle().await.unwrap();

    let fed_total: Vec<usize> = eng
        .direct_unpack_fed_log
        .lock()
        .iter()
        .map(|(_, idx)| *idx)
        .collect();
    assert_eq!(fed_total, vec![1, 2, 3, 4]);

    let hist = eng.assert_history_completed(&nzo_id);
    assert_eq!(std::fs::read(&hist.storage).unwrap(), payload);
    let perf = hist.perf_telemetry.expect("perf_telemetry on resumed job");
    assert_eq!(perf.par2_reread_bytes, 0);
    assert!(perf.direct_unpack_ms >= 1);
    assert!(perf.direct_unpack_queued_peak_vols >= 3);
    assert!(perf.time_to_complete_ms.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_pause_right_as_last_direct_unpack_volume_finishes_still_honors_pause() {
    let payload = deterministic_payload(91, 160 * 1024);
    let blobs =
        make_rar4_and_par2_blobs("last", 3, ("clip.bin", &payload), Some("last-vol-pw"), None);
    let (nzb, bodies, _) = nzb_from_blobs("du_last_vol_pause", &blobs, 32768);
    let srv = MockNntpTestServer::spawn(bodies).await;

    let eng = build_perf_engine(&srv, true);
    let gate_last = Gate::new();
    let gate_worker = Arc::clone(&gate_last);
    *eng.direct_unpack_after_volume_hook.lock() = Some(Arc::new(move |_, idx| {
        if idx == 2 {
            gate_worker.arrive_and_wait();
        }
    }));

    let nzo_id = eng
        .add_nzb("last{{last-vol-pw}}.nzb", &nzb, AddJobOptions::default())
        .await;

    let eng_dl = Arc::<NzbEngine>::clone(&eng);
    let dl_task = tokio::spawn(async move { eng_dl.download_next_job().await.unwrap() });

    wait_for_du_drain_gate(
        &eng,
        &nzo_id,
        &gate_last,
        "timed out waiting for last volume drain",
    )
    .await;

    // Pause right as the last volume finished `feed_volume` before `DrainBarrier` completes.
    assert!(eng.pause_job(&nzo_id).unwrap());
    gate_last.release();
    assert!(dl_task.await.unwrap());

    let paused_job = eng.job(&nzo_id);
    assert_eq!(paused_job.status, JobStatus::Paused);
    assert!(paused_job.paused);
    assert!(eng.get_history_item(&nzo_id).unwrap().is_none());

    *eng.direct_unpack_after_volume_hook.lock() = None;
    assert!(eng.resume_job(&nzo_id).unwrap());
    eng.run_until_idle().await.unwrap();

    // Resuming commits the preserved unpacker without re-feeding any of volumes 0..=2.
    let fed_total: Vec<usize> = eng
        .direct_unpack_fed_log
        .lock()
        .iter()
        .map(|(_, idx)| *idx)
        .collect();
    assert_eq!(fed_total, vec![0, 1, 2]);
    let hist = eng.assert_history_completed(&nzo_id);
    assert_eq!(std::fs::read(&hist.storage).unwrap(), payload);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_cancel_during_direct_unpack_final_drain_cleans_up_unpack_and_work_dirs() {
    let payload = deterministic_payload(109, 256 * 1024);
    let blobs = make_rar4_and_par2_blobs(
        "cancel",
        4,
        ("cancel.bin", &payload),
        Some("drain-cancel-pw"),
        None,
    );
    let (nzb, bodies, _) = nzb_from_blobs("du_drain_cancel", &blobs, 32768);
    let srv = MockNntpTestServer::spawn(bodies).await;

    let eng = build_perf_engine(&srv, true);

    for del_files in [true, false] {
        eng.direct_unpack_fed_log.lock().clear();
        let gate_vol0 = Gate::new();
        let gate_worker = Arc::clone(&gate_vol0);
        *eng.direct_unpack_after_volume_hook.lock() = Some(Arc::new(move |_, idx| {
            if idx == 0 {
                gate_worker.arrive_and_wait();
            }
        }));

        let nzo_id = eng
            .add_nzb(
                "cancel{{drain-cancel-pw}}.nzb",
                &nzb,
                AddJobOptions::default(),
            )
            .await;
        let work_dir = eng.job(&nzo_id).work_dir;

        let eng_dl = Arc::<NzbEngine>::clone(&eng);
        let dl_task = tokio::spawn(async move { eng_dl.download_next_job().await.unwrap() });

        wait_for_du_drain_gate(
            &eng,
            &nzo_id,
            &gate_vol0,
            &format!("timed out waiting for final drain (del_files={del_files})"),
        )
        .await;

        assert!(eng.delete_job(&nzo_id, del_files).unwrap());
        tokio::time::sleep(Duration::from_millis(5)).await;
        gate_vol0.release();
        assert!(dl_task.await.unwrap());
        eng.await_direct_unpack_worker_exit(&nzo_id).await;

        assert!(eng.get_job(&nzo_id).unwrap().is_none());
        assert!(eng.get_history_item(&nzo_id).unwrap().is_none());
        assert!(!eng.paused_direct_unpack_cache.lock().contains_key(&nzo_id));

        let fed: Vec<usize> = eng
            .direct_unpack_fed_log
            .lock()
            .iter()
            .map(|(_, idx)| *idx)
            .collect();
        assert_eq!(fed, vec![0], "queued volumes 1..=3 must abort immediately");

        let lingering_unpack = find_any_unpack_temp_dirs(eng.base_dir());
        assert!(
            lingering_unpack.is_empty(),
            "zero _UNPACK_ temp dirs may linger (del_files={del_files}): {lingering_unpack:?}"
        );
        if del_files {
            assert!(
                !work_dir.exists(),
                "work_dir must be completely deleted when del_files=true: {}",
                work_dir.display()
            );
        }
    }
}

#[tokio::test]
async fn e2e_trailing_failed_ignorable_nfo_request_separates_network_drain_from_last_article_received(
) {
    let movie_bytes = deterministic_payload(33, 64 * 1024); // 2 x 32 KiB valid segments
    let nfo_placeholder = b"release info companion".to_vec();

    let (nzb, mut bodies, mids) = build_yenc_nzb(
        "p3_04_trail",
        &[
            ("movie.mkv", &movie_bytes, 32 * 1024),
            ("info.nfo", &nfo_placeholder, 32 * 1024),
        ],
    );
    assert_eq!(mids[0].len(), 2);
    assert_eq!(mids[1].len(), 1);
    // Remove `info.nfo` from server bodies so NNTP returns `430` after a 380ms delay.
    let nfo_mid = mids[1][0].clone();
    assert!(bodies.remove(&nfo_mid).is_some());
    let delays = HashMap::from([(nfo_mid, Duration::from_millis(380))]);

    let srv = MockNntpTestServer::builder(bodies)
        .mid_delays(delays)
        .spawn()
        .await;

    let subscriber = CapturingTracingSubscriber::new();
    let _guard = subscriber.set_default();
    tracing::callsite::rebuild_interest_cache();

    let eng = TestEngine::builder()
        .direct_unpack(true)
        .direct_write(true)
        .server(&srv, 4)
        .configure(|cfg| cfg.quick_check_ext_ignore = vec!["nfo".to_string()])
        .build();

    let nzo_id = eng
        .add_nzb(
            "movie_with_missing_nfo.nzb",
            &nzb,
            AddJobOptions {
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await;

    eng.run_until_idle()
        .with_subscriber(subscriber.clone())
        .await
        .unwrap();

    let hist = eng.assert_history_completed(&nzo_id);
    assert_eq!(
        read_published_single_file(&hist.storage, "mkv"),
        movie_bytes
    );

    let perf = hist.perf_telemetry.expect("perf_telemetry");
    let last_art_ms = perf
        .last_article_received_ms
        .expect("last_article_received_ms");
    let last_req_ms = perf
        .last_request_finished_ms
        .expect("last_request_finished_ms");
    let ttc_local = perf.time_to_complete_ms.expect("time_to_complete_ms");
    let ttc_wall = perf
        .time_to_complete_wall_ms
        .expect("time_to_complete_wall_ms");

    assert!(
        last_art_ms < 150,
        "last_article_received_ms ({last_art_ms}) must reflect last valid 222 article, not trailing 430 (perf={perf:?})"
    );
    assert!(
        last_req_ms >= 350,
        "last_request_finished_ms ({last_req_ms}) must capture trailing 380ms 430 completion (perf={perf:?})"
    );
    assert_eq!(
        perf.network_drain_ms,
        last_req_ms.saturating_sub(last_art_ms)
    );
    assert!(
        perf.network_drain_ms >= 200,
        "network_drain_ms ({}) must expose trailing failed-request wait >= 200ms (perf={perf:?})",
        perf.network_drain_ms
    );
    assert!(
        perf.download_drain_ms < 150,
        "download_drain_ms ({}) must exclude network_drain_ms (perf={perf:?})",
        perf.download_drain_ms
    );
    assert!(
        ttc_wall >= 200,
        "time_to_complete_wall_ms ({ttc_wall}) must preserve full wall wait after last valid article (perf={perf:?})"
    );
    assert!(
        ttc_local < 200,
        "time_to_complete_ms ({ttc_local}) must reflect local processing excluding network_drain_ms (perf={perf:?})"
    );

    let events = subscriber.events_matching("Post-processing completed");
    assert_eq!(events.len(), 1);
    assert!(events[0].contains_key("last_request_finished_ms"));
    assert!(events[0].contains_key("network_drain_ms"));
}

#[tokio::test]
async fn e2e_plain_mkv_records_zero_direct_unpack_backlog_while_obfuscated_rar_unpacks_and_counts_backlog(
) {
    // 1. Codex P3-05 reproduction: plain 1 MiB `movie.mkv` (no RAR archives) with `direct_unpack = true`
    //    MUST record `direct_unpack_queued_peak_vols == 0` and `direct_unpack_queued_peak_bytes == 0`!
    let plain_mkv = deterministic_payload(57, 1024 * 1024); // 1 MiB
    let (nzb_plain, bodies_plain, _) =
        build_yenc_nzb("p3_05_plain", &[("movie.mkv", &plain_mkv, 64 * 1024)]);

    // 2. Obfuscated RAR4 volumes (`8f9e1a2b`, `7c6d5e4f` with RAR4 magic headers and no `.rar` extension)
    //    MUST be recognized from their RAR4 magic in RAM, counted in `direct_unpack_queued_peak_*`,
    //    and unpacked directly by `DirectUnpacker`!
    let rar_payload = deterministic_payload(89, 320 * 1024);
    let rar_blobs = make_rar4_and_par2_blobs(
        "obfsrc",
        2,
        ("unpacked_feature.mkv", &rar_payload),
        None,
        None,
    );
    let obf_v0 = &rar_blobs[0].1;
    let obf_v1 = &rar_blobs[1].1;
    assert!(obf_v0.starts_with(b"Rar!\x1a\x07\x00"));
    assert!(obf_v1.starts_with(b"Rar!\x1a\x07\x00"));

    let (nzb_obf, bodies_obf, _) = build_yenc_nzb(
        "p3_05_obf",
        &[
            ("8f9e1a2b", obf_v0, 32 * 1024),
            ("7c6d5e4f", obf_v1, 32 * 1024),
        ],
    );

    let mut all_bodies = bodies_plain;
    all_bodies.extend(bodies_obf);
    let srv = MockNntpTestServer::spawn(all_bodies).await;

    // Run Case 1: Plain `movie.mkv`
    {
        let eng = build_perf_engine(&srv, true);
        let id = eng
            .add_and_run_idle(
                "plain_movie.nzb",
                &nzb_plain,
                AddJobOptions {
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await;

        let hist = eng.assert_history_completed(&id);
        assert_eq!(read_published_single_file(&hist.storage, "mkv"), plain_mkv);
        let perf = hist.perf_telemetry.expect("plain perf_telemetry");
        assert_eq!(
            perf.direct_unpack_queued_peak_vols, 0,
            "plain non-RAR file must not count toward direct_unpack_queued_peak_vols (perf={perf:?})"
        );
        assert_eq!(
            perf.direct_unpack_queued_peak_bytes, 0,
            "plain non-RAR file must not count toward direct_unpack_queued_peak_bytes (perf={perf:?})"
        );
        assert_eq!(perf.direct_unpack_ms, 0);
    }

    // Run Case 2: Obfuscated RAR volumes (`8f9e1a2b`, `7c6d5e4f`)
    {
        let eng = build_perf_engine(&srv, true);
        let id = eng
            .add_and_run_idle(
                "obfuscated_rar.nzb",
                &nzb_obf,
                AddJobOptions {
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await;

        let hist = eng.assert_history_completed(&id);
        assert_eq!(
            read_published_single_file(&hist.storage, "mkv"),
            rar_payload
        );
        let perf = hist.perf_telemetry.expect("obf perf_telemetry");
        assert_eq!(
            perf.publish_method.as_deref(),
            Some("direct_unpack_dir_rename"),
            "obfuscated RAR volumes must be extracted by DirectUnpacker during download (perf={perf:?})"
        );
        assert!(
            perf.direct_unpack_queued_peak_vols >= 1,
            "obfuscated RAR volumes must record direct_unpack_queued_peak_vols >= 1 (perf={perf:?})"
        );
        assert!(
            perf.direct_unpack_queued_peak_bytes >= obf_v0.len().min(obf_v1.len()) as u64,
            "obfuscated RAR volumes must record direct_unpack_queued_peak_bytes > 0 (perf={perf:?})"
        );
    }
}
