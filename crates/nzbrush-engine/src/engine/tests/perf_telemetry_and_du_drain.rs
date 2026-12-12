use super::*;
use crate::engine::download::{DirectUnpackSession, DirectUnpackTracker};
use nzbrush_core::archive::{create_rar4_volumes_real, DirectUnpacker};
use nzbrush_core::par2::create_par2_set;
use nzbrush_core::yenc::encode_yenc;
use nzbrush_nntp::protocol::dot_stuff_body;
use std::sync::{Condvar, Mutex as StdMutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

type NzbFixture = (String, HashMap<String, Vec<u8>>, Vec<Vec<String>>);

fn make_payload(len: usize, seed: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(37).wrapping_add(i >> 6).wrapping_add(seed)) & 0xFF) as u8)
        .collect()
}

fn build_nzb_and_bodies(tag: &str, files: &[(&str, &[u8], usize)]) -> NzbFixture {
    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut file_mids: Vec<Vec<String>> = Vec::with_capacity(files.len());
    let mut nzb = String::from(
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
        nzb.push_str(&format!(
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
            nzb.push_str(&format!(
                "      <segment bytes=\"{plen}\" number=\"{part_no}\">{mid}</segment>\n"
            ));
            offset += plen;
        }
        nzb.push_str("    </segments>\n  </file>\n");
        file_mids.push(mids);
    }
    nzb.push_str("</nzb>\n");
    (nzb, bodies, file_mids)
}

async fn spawn_mock_nntp_with_delays(
    bodies: HashMap<String, Vec<u8>>,
    delays: HashMap<String, Duration>,
) -> (u16, tokio::task::JoinHandle<()>) {
    let bodies = Arc::new(bodies);
    let delays = Arc::new(delays);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let bmap = Arc::clone(&bodies);
            let dmap = Arc::clone(&delays);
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
                        let mid = mid.trim();
                        if let Some(delay) = dmap.get(mid).copied() {
                            tokio::time::sleep(delay).await;
                        }
                        if let Some(raw) = bmap.get(mid) {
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

fn make_engine_cfg(base_dir: &Path, port: u16, direct_unpack: bool) -> Config {
    let mut cfg = Config::with_base_dir(base_dir);
    cfg.direct_unpack = direct_unpack;
    cfg.direct_write = true;
    cfg.servers = vec![ServerConfig {
        name: "perf_sim".into(),
        display_name: "perf_sim".into(),
        host: "127.0.0.1".into(),
        port,
        connections: 4,
        priority: 0,
        enabled: true,
        timeout_secs: 10,
        ..Default::default()
    }];
    cfg
}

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

#[derive(Default)]
struct CompletionEventVisitor {
    message: Option<String>,
    fields: HashMap<String, String>,
}

impl tracing::field::Visit for CompletionEventVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let rendered = format!("{value:?}");
        if field.name() == "message" {
            self.message = Some(rendered.trim_matches('"').to_string());
        }
        self.fields.insert(field.name().to_string(), rendered);
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_string());
        }
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }
}

#[derive(Clone)]
struct CaptureCompletionSubscriber {
    next_id: Arc<AtomicU64>,
    events: Arc<Mutex<Vec<HashMap<String, String>>>>,
}

impl tracing::Subscriber for CaptureCompletionSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::TRACE)
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut visitor = CompletionEventVisitor::default();
        event.record(&mut visitor);
        if visitor
            .message
            .as_deref()
            .is_some_and(|m| m.contains("Post-processing completed"))
        {
            self.events.lock().push(visitor.fields);
        }
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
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
    let src_dir = tmp.path().join("vols");
    std::fs::create_dir_all(&src_dir).unwrap();
    let payload = make_payload(192 * 1024, 17);
    let vol_names = vec![
        "arc.part1.rar".to_string(),
        "arc.part2.rar".to_string(),
        "arc.part3.rar".to_string(),
    ];
    let vol_paths = create_rar4_volumes_real(
        &[("movie.bin", payload.as_slice())],
        &src_dir,
        &vol_names,
        true,
        Some("du-stats-pw"),
    )
    .unwrap();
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
    let tracker = DirectUnpackTracker::new(true, 3);
    let mut session =
        DirectUnpackSession::new("nzo-stats", Some(du), tracker, 0, BTreeMap::new(), None);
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
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = make_payload(256 * 1024, 41);
    let vol_names = vec![
        "show.part1.rar".to_string(),
        "show.part2.rar".to_string(),
        "show.part3.rar".to_string(),
        "show.part4.rar".to_string(),
    ];
    let vol_paths = create_rar4_volumes_real(
        &[("show.bin", payload.as_slice())],
        &src_dir,
        &vol_names,
        true,
        Some("perf-pass"),
    )
    .unwrap();
    let par2_paths = create_par2_set(&vol_paths, &src_dir, "show", 4096, &[(0, 12)]).unwrap();

    let v0 = std::fs::read(&vol_paths[0]).unwrap();
    let v1 = std::fs::read(&vol_paths[1]).unwrap();
    let v2 = std::fs::read(&vol_paths[2]).unwrap();
    let v3 = std::fs::read(&vol_paths[3]).unwrap();
    let p_idx = std::fs::read(&par2_paths[0]).unwrap();
    let p_rec = std::fs::read(&par2_paths[1]).unwrap();

    let (nzb_a, bodies_a, _) = build_nzb_and_bodies(
        "job_a",
        &[
            ("show.part1.rar", &v0, 16384),
            ("show.part2.rar", &v1, 16384),
            ("show.part3.rar", &v2, 16384),
            ("show.part4.rar", &v3, 16384),
            ("show.par2", &p_idx, 16384),
            ("show.vol0+12.par2", &p_rec, 16384),
        ],
    );

    let (nzb_b, mut bodies_b, mids_b) = build_nzb_and_bodies(
        "job_b",
        &[
            ("show.part1.rar", &v0, 8192),
            ("show.part2.rar", &v1, 8192),
            ("show.part3.rar", &v2, 8192),
            ("show.part4.rar", &v3, 8192),
            ("show.par2", &p_idx, 8192),
            ("show.vol0+12.par2", &p_rec, 8192),
        ],
    );
    // Damage one segment of `show.part2.rar` in Job B so postproc fetches `show.vol0+12.par2`,
    // repairs via PAR2, and runs regular postproc unpack.
    assert!(bodies_b.remove(&mids_b[1][0]).is_some());
    let mut delays = HashMap::new();
    delays.insert(mids_b[5][0].clone(), Duration::from_millis(75));

    let mut all_bodies = bodies_a;
    all_bodies.extend(bodies_b);
    let (port, srv) = spawn_mock_nntp_with_delays(all_bodies, delays).await;

    use tracing::instrument::WithSubscriber;

    let captured_events: Arc<Mutex<Vec<HashMap<String, String>>>> =
        Arc::new(Mutex::new(Vec::new()));
    let subscriber = CaptureCompletionSubscriber {
        next_id: Arc::new(AtomicU64::new(1)),
        events: Arc::clone(&captured_events),
    };
    let _guard = tracing::subscriber::set_default(subscriber.clone());

    // ── Job A: Healthy DirectUnpack + zero-reread Streaming PAR2 ──────────────
    let data_a = tmp.path().join("data_a");
    let eng_a = NzbEngine::new(make_engine_cfg(&data_a, port, true)).unwrap();
    *eng_a.direct_unpack_after_volume_hook.lock() = Some(Arc::new(|_, idx| {
        if idx == 0 {
            std::thread::sleep(Duration::from_millis(30));
        }
    }));
    let id_a = eng_a
        .add_nzb_bytes(
            "show{{perf-pass}}.nzb",
            nzb_a.as_bytes(),
            AddJobOptions {
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    eng_a
        .run_until_idle()
        .with_subscriber(subscriber.clone())
        .await
        .unwrap();

    let hist_a = eng_a.get_history_item(&id_a).unwrap().expect("history A");
    assert_eq!(hist_a.status, "Completed");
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
    let reopened = StateStore::open(data_a.join("admin/nzbrush_state.db")).unwrap();
    let disk_hist_a = reopened.get_history_item(&id_a).unwrap().unwrap();
    assert_eq!(disk_hist_a.perf_telemetry.as_ref(), Some(&perf_a));

    // ── Job B: Supplemental PAR2 download + PAR2 repair + regular unpack_ms ──
    let data_b = tmp.path().join("data_b");
    let eng_b = NzbEngine::new(make_engine_cfg(&data_b, port, false)).unwrap();
    let id_b = eng_b
        .add_nzb_bytes(
            "show_repair{{perf-pass}}.nzb",
            nzb_b.as_bytes(),
            AddJobOptions {
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    eng_b
        .run_until_idle()
        .with_subscriber(subscriber.clone())
        .await
        .unwrap();

    let hist_b = eng_b.get_history_item(&id_b).unwrap().expect("history B");
    assert_eq!(hist_b.status, "Completed");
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
    let events = captured_events.lock().clone();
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

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_pause_during_direct_unpack_final_drain_stops_as_paused_and_resumes_losslessly() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = make_payload(256 * 1024, 73);
    let vol_names = vec![
        "show.part1.rar".to_string(),
        "show.part2.rar".to_string(),
        "show.part3.rar".to_string(),
        "show.part4.rar".to_string(),
    ];
    let vol_paths = create_rar4_volumes_real(
        &[("episode.bin", payload.as_slice())],
        &src_dir,
        &vol_names,
        true,
        Some("drain-pause-pw"),
    )
    .unwrap();
    let par2_paths = create_par2_set(&vol_paths, &src_dir, "show", 4096, &[(0, 8)]).unwrap();

    let v0 = std::fs::read(&vol_paths[0]).unwrap();
    let v1 = std::fs::read(&vol_paths[1]).unwrap();
    let v2 = std::fs::read(&vol_paths[2]).unwrap();
    let v3 = std::fs::read(&vol_paths[3]).unwrap();
    let p_idx = std::fs::read(&par2_paths[0]).unwrap();
    let p_rec = std::fs::read(&par2_paths[1]).unwrap();

    let (nzb, bodies, _) = build_nzb_and_bodies(
        "du_drain_pause",
        &[
            ("show.part1.rar", &v0, 32768),
            ("show.part2.rar", &v1, 32768),
            ("show.part3.rar", &v2, 32768),
            ("show.part4.rar", &v3, 32768),
            ("show.par2", &p_idx, 32768),
            ("show.vol0+8.par2", &p_rec, 32768),
        ],
    );
    let (port, srv) = spawn_mock_nntp_with_delays(bodies, HashMap::new()).await;

    let eng = NzbEngine::new(make_engine_cfg(&tmp.path().join("data"), port, true)).unwrap();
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
        .add_nzb_bytes(
            "show{{drain-pause-pw}}.nzb",
            nzb.as_bytes(),
            AddJobOptions {
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    let eng_dl = Arc::clone(&eng);
    let dl_task = tokio::spawn(async move { eng_dl.download_next_job().await.unwrap() });

    // Wait until NNTP download has reached 100% and entered `finish_and_commit_interruptible`
    // (`local_unpack_jobs` contains `nzo_id`) while the DU worker is still parked after `part1.rar`
    // with `part2.rar`..`part4.rar` queued in the backlog.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !(gate_after_part1.has_arrived() && eng.local_unpack_jobs().contains(&nzo_id)) {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for final DirectUnpack drain"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert!(eng.pause_job(&nzo_id).unwrap());
    // Let `finish_and_commit_interruptible` wake on `drain_interrupt_notify` and set
    // `stop_immediately = true` before releasing the active volume gate.
    tokio::time::sleep(Duration::from_millis(5)).await;
    gate_after_part1.release();

    assert!(dl_task.await.unwrap());

    // Job MUST remain cleanly `Paused` (never overwritten by `Completed` or `Verifying`),
    // and queued volumes 2..=4 must NOT have been unpacked after pause!
    let paused_job = eng.get_job(&nzo_id).unwrap().expect("job still in queue");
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

    let hist = eng
        .get_history_item(&nzo_id)
        .unwrap()
        .expect("completed history");
    assert_eq!(hist.status, "Completed");
    assert_eq!(std::fs::read(&hist.storage).unwrap(), payload);
    let perf = hist.perf_telemetry.expect("perf_telemetry on resumed job");
    assert_eq!(perf.par2_reread_bytes, 0);
    assert!(perf.direct_unpack_ms >= 1);
    assert!(perf.direct_unpack_queued_peak_vols >= 3);
    assert!(perf.time_to_complete_ms.is_some());

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_pause_right_as_last_direct_unpack_volume_finishes_still_honors_pause() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = make_payload(160 * 1024, 91);
    let vol_names = vec![
        "last.part1.rar".to_string(),
        "last.part2.rar".to_string(),
        "last.part3.rar".to_string(),
    ];
    let vol_paths = create_rar4_volumes_real(
        &[("clip.bin", payload.as_slice())],
        &src_dir,
        &vol_names,
        true,
        Some("last-vol-pw"),
    )
    .unwrap();
    let v0 = std::fs::read(&vol_paths[0]).unwrap();
    let v1 = std::fs::read(&vol_paths[1]).unwrap();
    let v2 = std::fs::read(&vol_paths[2]).unwrap();

    let (nzb, bodies, _) = build_nzb_and_bodies(
        "du_last_vol_pause",
        &[
            ("last.part1.rar", &v0, 32768),
            ("last.part2.rar", &v1, 32768),
            ("last.part3.rar", &v2, 32768),
        ],
    );
    let (port, srv) = spawn_mock_nntp_with_delays(bodies, HashMap::new()).await;

    let eng = NzbEngine::new(make_engine_cfg(&tmp.path().join("data"), port, true)).unwrap();
    let gate_last = Gate::new();
    let gate_worker = Arc::clone(&gate_last);
    *eng.direct_unpack_after_volume_hook.lock() = Some(Arc::new(move |_, idx| {
        if idx == 2 {
            gate_worker.arrive_and_wait();
        }
    }));

    let nzo_id = eng
        .add_nzb_bytes(
            "last{{last-vol-pw}}.nzb",
            nzb.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    let eng_dl = Arc::clone(&eng);
    let dl_task = tokio::spawn(async move { eng_dl.download_next_job().await.unwrap() });

    let deadline = Instant::now() + Duration::from_secs(10);
    while !(gate_last.has_arrived() && eng.local_unpack_jobs().contains(&nzo_id)) {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for last volume drain"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Pause right as the last volume finished `feed_volume` before `DrainBarrier` completes.
    assert!(eng.pause_job(&nzo_id).unwrap());
    gate_last.release();
    assert!(dl_task.await.unwrap());

    let paused_job = eng.get_job(&nzo_id).unwrap().expect("job stays paused");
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
    let hist = eng.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(hist.status, "Completed");
    assert_eq!(std::fs::read(&hist.storage).unwrap(), payload);

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_cancel_during_direct_unpack_final_drain_cleans_up_unpack_and_work_dirs() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = make_payload(256 * 1024, 109);
    let vol_names = vec![
        "cancel.part1.rar".to_string(),
        "cancel.part2.rar".to_string(),
        "cancel.part3.rar".to_string(),
        "cancel.part4.rar".to_string(),
    ];
    let vol_paths = create_rar4_volumes_real(
        &[("cancel.bin", payload.as_slice())],
        &src_dir,
        &vol_names,
        true,
        Some("drain-cancel-pw"),
    )
    .unwrap();
    let v0 = std::fs::read(&vol_paths[0]).unwrap();
    let v1 = std::fs::read(&vol_paths[1]).unwrap();
    let v2 = std::fs::read(&vol_paths[2]).unwrap();
    let v3 = std::fs::read(&vol_paths[3]).unwrap();

    let (nzb, bodies, _) = build_nzb_and_bodies(
        "du_drain_cancel",
        &[
            ("cancel.part1.rar", &v0, 32768),
            ("cancel.part2.rar", &v1, 32768),
            ("cancel.part3.rar", &v2, 32768),
            ("cancel.part4.rar", &v3, 32768),
        ],
    );
    let (port, srv) = spawn_mock_nntp_with_delays(bodies, HashMap::new()).await;

    let data_dir = tmp.path().join("data");
    let eng = NzbEngine::new(make_engine_cfg(&data_dir, port, true)).unwrap();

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
            .add_nzb_bytes(
                "cancel{{drain-cancel-pw}}.nzb",
                nzb.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();
        let work_dir = eng.get_job(&nzo_id).unwrap().unwrap().work_dir;

        let eng_dl = Arc::clone(&eng);
        let dl_task = tokio::spawn(async move { eng_dl.download_next_job().await.unwrap() });

        let deadline = Instant::now() + Duration::from_secs(10);
        while !(gate_vol0.has_arrived() && eng.local_unpack_jobs().contains(&nzo_id)) {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for final drain (del_files={del_files})"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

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

        let lingering_unpack = find_any_unpack_temp_dirs(&data_dir);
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

    srv.abort();
}

#[tokio::test]
async fn e2e_trailing_failed_ignorable_nfo_request_separates_network_drain_from_last_article_received(
) {
    use tracing::instrument::WithSubscriber;

    let tmp = tempfile::tempdir().unwrap();
    let movie_bytes = make_payload(64 * 1024, 33); // 2 x 32 KiB valid segments
    let nfo_placeholder = b"release info companion".to_vec();

    let (nzb, mut bodies, mids) = build_nzb_and_bodies(
        "p3_04_trail",
        &[
            ("movie.mkv", &movie_bytes, 32 * 1024),
            ("info.nfo", &nfo_placeholder, 32 * 1024),
        ],
    );
    assert_eq!(mids[0].len(), 2);
    assert_eq!(mids[1].len(), 1);
    // Remove `info.nfo` from server bodies so NNTP returns `430 missing` after a 380ms delay.
    let nfo_mid = mids[1][0].clone();
    assert!(bodies.remove(&nfo_mid).is_some());
    let mut delays = HashMap::new();
    delays.insert(nfo_mid, Duration::from_millis(380));

    let (port, srv) = spawn_mock_nntp_with_delays(bodies, delays).await;

    let captured_events: Arc<Mutex<Vec<HashMap<String, String>>>> =
        Arc::new(Mutex::new(Vec::new()));
    let subscriber = CaptureCompletionSubscriber {
        next_id: Arc::new(AtomicU64::new(1)),
        events: Arc::clone(&captured_events),
    };
    let _guard = tracing::subscriber::set_default(subscriber.clone());

    let data_dir = tmp.path().join("data");
    let mut cfg = make_engine_cfg(&data_dir, port, true);
    cfg.quick_check_ext_ignore = vec!["nfo".to_string()];
    let eng = NzbEngine::new(cfg).unwrap();

    let nzo_id = eng
        .add_nzb_bytes(
            "movie_with_missing_nfo.nzb",
            nzb.as_bytes(),
            AddJobOptions {
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    eng.run_until_idle()
        .with_subscriber(subscriber)
        .await
        .unwrap();

    let hist = eng.get_history_item(&nzo_id).unwrap().expect("history");
    assert_eq!(hist.status, "Completed");
    let out_movie = if Path::new(&hist.storage).is_file() {
        PathBuf::from(&hist.storage)
    } else {
        Path::new(&hist.storage).join("movie.mkv")
    };
    assert_eq!(std::fs::read(&out_movie).unwrap(), movie_bytes);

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

    let events = captured_events.lock().clone();
    assert_eq!(events.len(), 1);
    assert!(events[0].contains_key("last_request_finished_ms"));
    assert!(events[0].contains_key("network_drain_ms"));

    srv.abort();
}

#[tokio::test]
async fn e2e_plain_mkv_records_zero_direct_unpack_backlog_while_obfuscated_rar_unpacks_and_counts_backlog(
) {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Codex P3-05 reproduction: plain 1 MiB `movie.mkv` (no RAR archives) with `direct_unpack = true`
    //    MUST record `direct_unpack_queued_peak_vols == 0` and `direct_unpack_queued_peak_bytes == 0`!
    let plain_mkv = make_payload(1024 * 1024, 57); // 1 MiB
    let (nzb_plain, bodies_plain, _) =
        build_nzb_and_bodies("p3_05_plain", &[("movie.mkv", &plain_mkv, 64 * 1024)]);

    // 2. Obfuscated RAR4 volumes (`8f9e1a2b`, `7c6d5e4f` with RAR4 magic headers and no `.rar` extension)
    //    MUST be recognized from their RAR4 magic in RAM, counted in `direct_unpack_queued_peak_*`,
    //    and unpacked directly by `DirectUnpacker`!
    let rar_src_dir = tmp.path().join("obf_rar_src");
    std::fs::create_dir_all(&rar_src_dir).unwrap();
    let rar_payload = make_payload(320 * 1024, 89);
    let tmp_rar_names = vec![
        "obfsrc.part1.rar".to_string(),
        "obfsrc.part2.rar".to_string(),
    ];
    let rar_paths = create_rar4_volumes_real(
        &[("unpacked_feature.mkv", rar_payload.as_slice())],
        &rar_src_dir,
        &tmp_rar_names,
        true,
        None,
    )
    .unwrap();
    let obf_v0 = std::fs::read(&rar_paths[0]).unwrap();
    let obf_v1 = std::fs::read(&rar_paths[1]).unwrap();
    assert!(obf_v0.starts_with(b"Rar!\x1a\x07\x00"));
    assert!(obf_v1.starts_with(b"Rar!\x1a\x07\x00"));

    let (nzb_obf, bodies_obf, _) = build_nzb_and_bodies(
        "p3_05_obf",
        &[
            ("8f9e1a2b", &obf_v0, 32 * 1024),
            ("7c6d5e4f", &obf_v1, 32 * 1024),
        ],
    );

    let mut all_bodies = bodies_plain;
    all_bodies.extend(bodies_obf);
    let (port, srv) = spawn_mock_nntp_with_delays(all_bodies, HashMap::new()).await;

    // Run Case 1: Plain `movie.mkv`
    {
        let eng =
            NzbEngine::new(make_engine_cfg(&tmp.path().join("data_plain"), port, true)).unwrap();
        let id = eng
            .add_nzb_bytes(
                "plain_movie.nzb",
                nzb_plain.as_bytes(),
                AddJobOptions {
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();
        eng.run_until_idle().await.unwrap();

        let hist = eng.get_history_item(&id).unwrap().expect("plain history");
        assert_eq!(hist.status, "Completed");
        let out_file = if Path::new(&hist.storage).is_file() {
            PathBuf::from(&hist.storage)
        } else {
            Path::new(&hist.storage).join("movie.mkv")
        };
        assert_eq!(std::fs::read(&out_file).unwrap(), plain_mkv);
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
        let eng =
            NzbEngine::new(make_engine_cfg(&tmp.path().join("data_obf"), port, true)).unwrap();
        let id = eng
            .add_nzb_bytes(
                "obfuscated_rar.nzb",
                nzb_obf.as_bytes(),
                AddJobOptions {
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();
        eng.run_until_idle().await.unwrap();

        let hist = eng.get_history_item(&id).unwrap().expect("obf history");
        assert_eq!(hist.status, "Completed");
        let out_file = if Path::new(&hist.storage).is_file() {
            PathBuf::from(&hist.storage)
        } else {
            Path::new(&hist.storage).join("unpacked_feature.mkv")
        };
        assert_eq!(std::fs::read(&out_file).unwrap(), rar_payload);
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

    srv.abort();
}
