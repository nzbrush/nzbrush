use super::*;

#[test]
fn direct_unpack_progress_formats_known_and_unknown_set_sizes() {
    assert_eq!(format_direct_unpack_progress(0, Some(12)), None);
    assert_eq!(
        format_direct_unpack_progress(3, Some(12)).as_deref(),
        Some("03/12")
    );
    assert_eq!(
        format_direct_unpack_progress(7, Some(120)).as_deref(),
        Some("007/120")
    );
    assert_eq!(
        format_direct_unpack_progress(5, None).as_deref(),
        Some("05")
    );
    // A count past the known total (rename or late volume) falls back to the current volume.
    assert_eq!(
        format_direct_unpack_progress(13, Some(12)).as_deref(),
        Some("13")
    );

    let one = [
        "a.part1.rar",
        "a.part2.rar",
        "a.par2",
        "A.part3.rar",
        "a.nfo",
    ];
    assert_eq!(single_rar_set_volume_count(one.into_iter()), Some(3));
    let legacy = ["b.rar", "b.r00", "b.r01"];
    assert_eq!(single_rar_set_volume_count(legacy.into_iter()), Some(3));
    let two = ["a.part1.rar", "b.part1.rar"];
    assert_eq!(single_rar_set_volume_count(two.into_iter()), None);
    assert_eq!(single_rar_set_volume_count(["x.mkv"].into_iter()), None);
}

#[test]
fn compute_download_pipeline_limits_scales_and_clamps_safely() {
    use download::{
        compute_download_pipeline_limits, DownloadPipelineLimits, INFLIGHT_BYTE_BUDGET,
    };

    const MIB: usize = 1024 * 1024;
    const GIB: usize = 1024 * MIB;

    // Single in-flight article preserves 32 MiB byte budget and small channel caps (no deadlock risk).
    assert_eq!(
        compute_download_pipeline_limits(1, 2, 1, 64 * MIB),
        DownloadPipelineLimits {
            work_cap: 4,
            result_cap: 4,
            inflight_byte_budget: INFLIGHT_BYTE_BUDGET,
            ready_queue_cap: 8,
        }
    );
    assert_eq!(
        compute_download_pipeline_limits(1, 1, 1, 256 * MIB),
        DownloadPipelineLimits {
            work_cap: 4,
            result_cap: 4,
            inflight_byte_budget: INFLIGHT_BYTE_BUDGET,
            ready_queue_cap: 8,
        }
    );

    // High-connection production pool (60 conns, depth 2, 256 max inflight, 64 MiB cache).
    assert_eq!(
        compute_download_pipeline_limits(60, 2, 256, 64 * MIB),
        DownloadPipelineLimits {
            work_cap: 120,
            result_cap: 120,
            inflight_byte_budget: 64 * MIB,
            ready_queue_cap: 240,
        }
    );

    // Extreme config clamps safely so channel depth and in-flight RAM stay bounded.
    assert_eq!(
        compute_download_pipeline_limits(200, 8, 2048, GIB),
        DownloadPipelineLimits {
            work_cap: 256,
            result_cap: 128,
            inflight_byte_budget: 128 * MIB,
            ready_queue_cap: 512,
        }
    );

    // Tiny article cache retains backward-compatible 32 MiB minimum byte budget.
    assert_eq!(
        compute_download_pipeline_limits(60, 2, 256, 2 * MIB),
        DownloadPipelineLimits {
            work_cap: 120,
            result_cap: 120,
            inflight_byte_budget: 32 * MIB,
            ready_queue_cap: 240,
        }
    );

    // Degenerate/overflowing inputs clamp cleanly without panicking.
    assert_eq!(
        compute_download_pipeline_limits(0, 0, 0, 0),
        DownloadPipelineLimits {
            work_cap: 4,
            result_cap: 4,
            inflight_byte_budget: 32 * MIB,
            ready_queue_cap: 8,
        }
    );
    assert_eq!(
        compute_download_pipeline_limits(usize::MAX, 8, usize::MAX, usize::MAX),
        DownloadPipelineLimits {
            work_cap: 256,
            result_cap: 128,
            inflight_byte_budget: 128 * MIB,
            ready_queue_cap: 512,
        }
    );
}

#[tokio::test]
async fn high_concurrency_download_and_single_inflight_complete_with_telemetry() {
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    struct EventFieldCollector(BTreeMap<String, String>);

    impl tracing::field::Visit for EventFieldCollector {
        fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
            self.0.insert(field.name().to_string(), value.to_string());
        }

        fn record_f64(&mut self, field: &tracing::field::Field, value: f64) {
            self.0.insert(field.name().to_string(), value.to_string());
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.insert(field.name().to_string(), value.to_string());
        }

        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0
                .insert(field.name().to_string(), format!("{value:?}"));
        }
    }

    struct CaptureSubscriber {
        events: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
    }

    impl tracing::Subscriber for CaptureSubscriber {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let mut collector = EventFieldCollector(BTreeMap::new());
            event.record(&mut collector);
            self.events.lock().push(collector.0);
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    struct MultifileNzbFixture {
        nzb_xml: String,
        bodies: HashMap<String, Vec<u8>>,
        expected_files: Vec<(String, Vec<u8>)>,
    }

    fn build_multifile_nzb(
        prefix: &str,
        num_files: usize,
        parts_per_file: usize,
        part_len: usize,
    ) -> MultifileNzbFixture {
        let mut bodies = HashMap::new();
        let mut expected_files = Vec::with_capacity(num_files);
        let mut files_xml = String::new();

        for fidx in 0..num_files {
            let fname = format!("{prefix}_{fidx:02}.bin");
            let full_len = parts_per_file * part_len;
            let full_data: Vec<u8> = (0..full_len)
                .map(|i| (((i * 31) ^ (fidx * 97) ^ 0x5A) & 0xFF) as u8)
                .collect();
            let file_crc = crc32fast::hash(&full_data);
            let mut seg_xml = String::new();

            for p in 0..parts_per_file {
                let start = p * part_len;
                let end = start + part_len;
                let mid = format!("{prefix}_f{fidx}_p{p}@engine.test");
                let yenc = encode_yenc(
                    &full_data[start..end],
                    &fname,
                    128,
                    Some((
                        (p + 1) as u32,
                        parts_per_file as u32,
                        (start + 1) as u64,
                        end as u64,
                        full_len as u64,
                        if p + 1 == parts_per_file {
                            Some(file_crc)
                        } else {
                            None
                        },
                    )),
                );
                bodies.insert(format!("<{mid}>"), yenc);
                seg_xml.push_str(&format!(
                    "      <segment bytes=\"{part_len}\" number=\"{}\">{mid}</segment>\n",
                    p + 1
                ));
            }

            files_xml.push_str(&format!(
                "  <file poster=\"t\" date=\"1700000000\" subject=\"{prefix} [{}/{}] - &quot;{fname}&quot; yEnc (1/{parts_per_file})\">\n\
                 \x20   <groups><group>alt.binaries.test</group></groups>\n\
                 \x20   <segments>\n{seg_xml}    </segments>\n\
                 \x20 </file>\n",
                fidx + 1,
                num_files
            ));
            expected_files.push((fname, full_data));
        }

        let nzb_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{files_xml}</nzb>"
        );
        MultifileNzbFixture {
            nzb_xml,
            bodies,
            expected_files,
        }
    }

    async fn spawn_mock_nntp(
        bodies: HashMap<String, Vec<u8>>,
        delay_ms: u64,
    ) -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let conns_accepted = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_bodies = Arc::new(bodies);
        let handle = tokio::spawn({
            let conns_accepted = Arc::clone(&conns_accepted);
            async move {
                loop {
                    let Ok((socket, _)) = listener.accept().await else {
                        break;
                    };
                    conns_accepted.fetch_add(1, Ordering::SeqCst);
                    let srv_bodies = Arc::clone(&srv_bodies);
                    tokio::spawn(async move {
                        let (r, mut w) = socket.into_split();
                        let _ = w.write_all(b"200 Ready\r\n").await;
                        let mut br = BufReader::new(r);
                        let mut line = String::new();
                        loop {
                            line.clear();
                            let Ok(n) = br.read_line(&mut line).await else {
                                break;
                            };
                            if n == 0 {
                                break;
                            }
                            let cmd = line.trim();
                            if cmd.starts_with("QUIT") {
                                let _ = w.write_all(b"205 Bye\r\n").await;
                                break;
                            } else if cmd.starts_with("GROUP ") {
                                if w.write_all(b"211 0 0 0 alt.binaries.test\r\n")
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                                let _ = w.flush().await;
                            } else if let Some(mid) = cmd.strip_prefix("BODY ") {
                                let mid = mid.trim().to_string();
                                if delay_ms > 0 {
                                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                                }
                                if let Some(body) = srv_bodies.get(&mid) {
                                    let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                    resp.extend_from_slice(&dot_stuff_body(body));
                                    if w.write_all(&resp).await.is_err() {
                                        break;
                                    }
                                    let _ = w.flush().await;
                                } else {
                                    let _ = w.write_all(b"430 Missing\r\n").await;
                                    let _ = w.flush().await;
                                }
                            }
                        }
                    });
                }
            }
        });
        (port, conns_accepted, handle)
    }

    // ── Subcase 1: High-concurrency pool (16 conns, depth 2, 120 segments across 6 files) ──
    let MultifileNzbFixture {
        nzb_xml: nzb_hi,
        bodies: bodies_hi,
        expected_files: expected_hi,
    } = build_multifile_nzb("hi", 6, 20, 4096);
    let (port_hi, conns_hi, srv_hi) = spawn_mock_nntp(bodies_hi, 2).await;

    let tmp_hi = tempfile::tempdir().unwrap();
    let mut cfg_hi = Config::with_base_dir(tmp_hi.path().join("data"));
    cfg_hi.articles_per_request = 2;
    cfg_hi.max_inflight_articles = 256;
    cfg_hi.article_cache_limit_bytes = 64 * 1024 * 1024;
    cfg_hi.servers = vec![ServerConfig {
        name: "s_hi".into(),
        host: "127.0.0.1".into(),
        port: port_hi,
        connections: 16,
        articles_per_request: Some(2),
        ..Default::default()
    }];
    let engine_hi = NzbEngine::new(cfg_hi).unwrap();

    let add_hi = engine_hi
        .add_nzb_bytes(
            "hi120.nzb",
            nzb_hi.as_bytes(),
            AddJobOptions {
                name: Some("HighConcurrency120".into()),
                pp: Some(PostProcessLevel::Download),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_hi = add_hi.nzo_ids[0].clone();

    // Keep a second live `Dispatch` registered in `tracing-core`'s global `DISPATCHERS` list while
    // our scoped subscriber is active so `has_just_one` stays `false` and concurrent test threads
    // running with `NoSubscriber` cannot cache `Interest::never()` on newly registered callsites.
    let multi_dispatch_anchor = tracing::Dispatch::new(CaptureSubscriber {
        events: Arc::new(Mutex::new(Vec::new())),
    });
    let _anchor_guard = tracing::dispatcher::set_default(&multi_dispatch_anchor);

    let events_hi = Arc::new(Mutex::new(Vec::new()));
    {
        let _sub_guard = tracing::subscriber::set_default(CaptureSubscriber {
            events: Arc::clone(&events_hi),
        });
        tracing::callsite::rebuild_interest_cache();
        tokio::time::timeout(Duration::from_secs(30), engine_hi.run_until_idle())
            .await
            .expect("high-concurrency download must complete without deadlock")
            .unwrap();
    }

    let hist_hi = engine_hi.store.get_history_item(&nzo_hi).unwrap().unwrap();
    assert_eq!(hist_hi.status, "Completed");
    let out_hi = PathBuf::from(&hist_hi.path);
    for (fname, expected) in &expected_hi {
        assert_eq!(
            &std::fs::read(out_hi.join(fname)).unwrap(),
            expected,
            "byte mismatch for {fname}"
        );
    }
    assert!(
        conns_hi.load(Ordering::SeqCst) >= 4,
        "16-connection pool with 120 segments should fan out across multiple connections, got {}",
        conns_hi.load(Ordering::SeqCst)
    );

    let captured_hi = events_hi.lock().clone();
    let completed_hi = captured_hi
        .iter()
        .find(|e| {
            e.get("component").map(String::as_str) == Some("download")
                && e.get("message")
                    .is_some_and(|m| m.contains("Download phase completed"))
        })
        .cloned()
        .unwrap_or_else(|| {
            panic!(
                "missing 'Download phase completed' telemetry event; captured {} events: {:?}",
                captured_hi.len(),
                captured_hi
            )
        });
    assert_eq!(
        completed_hi.get("effective_max_conns").map(String::as_str),
        Some("16")
    );
    assert_eq!(
        completed_hi.get("effective_depth").map(String::as_str),
        Some("2")
    );
    assert_eq!(completed_hi.get("work_cap").map(String::as_str), Some("32"));
    assert_eq!(
        completed_hi.get("result_cap").map(String::as_str),
        Some("32")
    );
    assert_eq!(
        completed_hi.get("inflight_byte_budget").map(String::as_str),
        Some(&(64 * 1024 * 1024).to_string()[..])
    );
    let peak_segs_hi: usize = completed_hi
        .get("peak_inflight_segs")
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        peak_segs_hi > 1 && peak_segs_hi <= 120,
        "expected peak_inflight_segs in 2..=120, got {peak_segs_hi}"
    );
    let peak_bytes_hi: usize = completed_hi
        .get("peak_inflight_bytes")
        .unwrap()
        .parse()
        .unwrap();
    assert!(peak_bytes_hi > 0, "expected peak_inflight_bytes > 0");
    assert_eq!(
        completed_hi.get("decoded_inline_segs").map(String::as_str),
        Some("120")
    );
    assert_eq!(
        completed_hi
            .get("decoded_blocking_segs")
            .map(String::as_str),
        Some("0")
    );
    for key in [
        "select_wait_ms",
        "write_seg_ms",
        "db_flush_ms",
        "file_finalize_ms",
        "budget_throttle_hits",
        "work_chan_full_hits",
    ] {
        assert!(
            completed_hi.contains_key(key),
            "missing telemetry field '{key}' in {completed_hi:?}"
        );
    }
    srv_hi.abort();

    // ── Subcase 2: max_inflight_articles = 1 completes cleanly without deadlock ──
    let MultifileNzbFixture {
        nzb_xml: nzb_one,
        bodies: bodies_one,
        expected_files: expected_one,
    } = build_multifile_nzb("one", 2, 10, 4096);
    let (port_one, _conns_one, srv_one) = spawn_mock_nntp(bodies_one, 0).await;

    let tmp_one = tempfile::tempdir().unwrap();
    let mut cfg_one = Config::with_base_dir(tmp_one.path().join("data"));
    cfg_one.articles_per_request = 1;
    cfg_one.max_inflight_articles = 1;
    cfg_one.article_cache_limit_bytes = 64 * 1024 * 1024;
    cfg_one.servers = vec![ServerConfig {
        name: "s_one".into(),
        host: "127.0.0.1".into(),
        port: port_one,
        connections: 16,
        articles_per_request: Some(1),
        ..Default::default()
    }];
    let engine_one = NzbEngine::new(cfg_one).unwrap();

    let add_one = engine_one
        .add_nzb_bytes(
            "one20.nzb",
            nzb_one.as_bytes(),
            AddJobOptions {
                name: Some("SingleInflight20".into()),
                pp: Some(PostProcessLevel::Download),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_one = add_one.nzo_ids[0].clone();

    let events_one = Arc::new(Mutex::new(Vec::new()));
    {
        let _sub_guard = tracing::subscriber::set_default(CaptureSubscriber {
            events: Arc::clone(&events_one),
        });
        tracing::callsite::rebuild_interest_cache();
        tokio::time::timeout(Duration::from_secs(15), engine_one.run_until_idle())
            .await
            .expect("max_inflight_articles=1 download must complete without deadlock")
            .unwrap();
    }

    let hist_one = engine_one
        .store
        .get_history_item(&nzo_one)
        .unwrap()
        .unwrap();
    assert_eq!(hist_one.status, "Completed");
    let out_one = PathBuf::from(&hist_one.path);
    for (fname, expected) in &expected_one {
        assert_eq!(
            &std::fs::read(out_one.join(fname)).unwrap(),
            expected,
            "byte mismatch for {fname}"
        );
    }

    let captured_one = events_one.lock().clone();
    let completed_one = captured_one
        .iter()
        .find(|e| {
            e.get("component").map(String::as_str) == Some("download")
                && e.get("message")
                    .is_some_and(|m| m.contains("Download phase completed"))
        })
        .cloned()
        .unwrap_or_else(|| {
            panic!(
                "missing 'Download phase completed' telemetry event for max_inflight=1; captured {} events: {:?}",
                captured_one.len(),
                captured_one
            )
        });
    assert_eq!(
        completed_one.get("effective_max_conns").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        completed_one.get("effective_depth").map(String::as_str),
        Some("1")
    );
    assert_eq!(completed_one.get("work_cap").map(String::as_str), Some("4"));
    assert_eq!(
        completed_one.get("result_cap").map(String::as_str),
        Some("4")
    );
    assert_eq!(
        completed_one
            .get("inflight_byte_budget")
            .map(String::as_str),
        Some(&(32 * 1024 * 1024).to_string()[..])
    );
    assert_eq!(
        completed_one.get("peak_inflight_segs").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        completed_one.get("decoded_inline_segs").map(String::as_str),
        Some("0")
    );
    assert_eq!(
        completed_one
            .get("decoded_blocking_segs")
            .map(String::as_str),
        Some("20")
    );
    srv_one.abort();
}

#[tokio::test]
async fn queue_repair_target_fs_sweep_isolates_foreign_instances_and_busy_jobs() {
    let tmp = tempfile::tempdir().unwrap();
    let shared_complete = tmp.path().join("shared_nas_complete");
    std::fs::create_dir_all(&shared_complete).unwrap();

    let mut cfg_a = Config::with_base_dir(tmp.path().join("instance_a"));
    cfg_a.complete_dir = shared_complete.clone();
    cfg_a.allowed_root_dirs.push(shared_complete.clone());
    let eng_a = NzbEngine::new(cfg_a).unwrap();

    let mut cfg_b = Config::with_base_dir(tmp.path().join("instance_b"));
    cfg_b.complete_dir = shared_complete.clone();
    cfg_b.allowed_root_dirs.push(shared_complete.clone());
    let eng_b = NzbEngine::new(cfg_b).unwrap();

    // Create a job in Instance A's StateStore and a staging dir on the shared NAS mount.
    let nzb = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p" date="1700000000" subject="sample.bin (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="100" number="1">seg1@test</segment></segments>
  </file>
</nzb>"#;
    let nzo_a = eng_a
        .add_nzb_bytes("shared_job_a.nzb", nzb, AddJobOptions::default())
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let safe_a = nzbrush_core::nzb::sanitize_filename(&nzo_a);
    let unpack_a = shared_complete.join(format!(".nzbrush_unpack_{safe_a}"));
    let publish_a = shared_complete.join(format!(".nzbrush_publish_{safe_a}"));
    std::fs::create_dir_all(&unpack_a).unwrap();
    std::fs::write(unpack_a.join("movie.mkv"), b"instance-a-live").unwrap();
    std::fs::create_dir_all(&publish_a).unwrap();
    std::fs::write(publish_a.join("movie.mkv"), b"instance-a-live").unwrap();

    // 1. Instance B sharing the same complete_dir runs queue_repair() -> MUST NOT touch Instance A's dirs!
    eng_b.queue_repair().unwrap();
    assert_eq!(
        std::fs::read(unpack_a.join("movie.mkv")).unwrap(),
        b"instance-a-live",
        "foreign instance B must never sweep instance A's unpack staging dir"
    );
    assert_eq!(
        std::fs::read(publish_a.join("movie.mkv")).unwrap(),
        b"instance-a-live",
        "foreign instance B must never sweep instance A's publish staging dir"
    );

    // 2. While Instance A's job is actively in PostProc, Instance A's queue_repair() MUST NOT touch it!
    eng_a.active_postproc_ids.lock().insert(nzo_a.clone());
    eng_a.queue_repair().unwrap();
    assert!(
        unpack_a.is_dir() && publish_a.is_dir(),
        "queue_repair must protect jobs in active_postproc_ids"
    );
    eng_a.active_postproc_ids.lock().remove(&nzo_a);

    // 3. Once Instance A's job is NOT busy (simulating restart after hard crash), Instance A's
    //    queue_repair() sweeps both orphaned staging dirs cleanly!
    eng_a.queue_repair().unwrap();
    assert!(!unpack_a.exists());
    assert!(!publish_a.exists());

    // 4. `sweep_target_fs_staging_for_job` (used by `delete_job` and `delete_history_item_detailed`)
    //    uses the same lock-guarded atomic trash-rename closure: protected when busy, cleaned when idle.
    std::fs::create_dir_all(&unpack_a).unwrap();
    std::fs::write(unpack_a.join("movie.mkv"), b"history-del").unwrap();
    let cfg_a_snap = eng_a.config_snapshot();
    eng_a.active_postproc_ids.lock().insert(nzo_a.clone());
    assert_eq!(
        eng_a.sweep_target_fs_staging_for_job(&cfg_a_snap, &nzo_a),
        0
    );
    assert!(unpack_a.is_dir());
    eng_a.active_postproc_ids.lock().remove(&nzo_a);
    assert_eq!(
        eng_a.sweep_target_fs_staging_for_job(&cfg_a_snap, &nzo_a),
        1
    );
    assert!(!unpack_a.exists());
}

#[derive(Clone, Copy)]
enum PreCheckStatMode {
    Ok223,
    DropConnection,
    Reply(&'static str),
    Missing430,
}

async fn spawn_pipeline_mock_nntp(
    bodies: HashMap<String, Vec<u8>>,
    stat_mode: PreCheckStatMode,
) -> (
    u16,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let stat_calls = Arc::new(AtomicUsize::new(0));
    let body_calls = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_bodies = Arc::new(bodies);
    let handle = tokio::spawn({
        let stat_calls = Arc::clone(&stat_calls);
        let body_calls = Arc::clone(&body_calls);
        async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let srv_bodies = Arc::clone(&srv_bodies);
                let stat_calls = Arc::clone(&stat_calls);
                let body_calls = Arc::clone(&body_calls);
                tokio::spawn(async move {
                    let (r, mut w) = socket.into_split();
                    if w.write_all(b"200 Ready\r\n").await.is_err() {
                        return;
                    }
                    let _ = w.flush().await;
                    let mut br = BufReader::new(r);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        let Ok(n) = br.read_line(&mut line).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let cmd = line.trim();
                        if cmd.starts_with("QUIT") {
                            let _ = w.write_all(b"205 Bye\r\n").await;
                            break;
                        } else if cmd.starts_with("GROUP ") {
                            if w.write_all(b"211 0 0 0 alt.binaries.test\r\n")
                                .await
                                .is_err()
                            {
                                break;
                            }
                            let _ = w.flush().await;
                        } else if let Some(mid) = cmd.strip_prefix("STAT ") {
                            stat_calls.fetch_add(1, Ordering::SeqCst);
                            let mid = mid.trim();
                            match stat_mode {
                                PreCheckStatMode::DropConnection => {
                                    // Abruptly close TCP connection before sending any reply.
                                    break;
                                }
                                PreCheckStatMode::Reply(resp) => {
                                    let _ = w.write_all(resp.as_bytes()).await;
                                    let _ = w.flush().await;
                                    break;
                                }
                                PreCheckStatMode::Missing430 => {
                                    if w.write_all(b"430 Missing\r\n").await.is_err() {
                                        break;
                                    }
                                    let _ = w.flush().await;
                                }
                                PreCheckStatMode::Ok223 => {
                                    let resp = if srv_bodies.contains_key(mid) {
                                        format!("223 0 {mid}\r\n")
                                    } else {
                                        "430 Missing\r\n".to_string()
                                    };
                                    if w.write_all(resp.as_bytes()).await.is_err() {
                                        break;
                                    }
                                    let _ = w.flush().await;
                                }
                            }
                        } else if let Some(mid) = cmd.strip_prefix("BODY ") {
                            body_calls.fetch_add(1, Ordering::SeqCst);
                            let mid = mid.trim();
                            if let Some(body) = srv_bodies.get(mid) {
                                let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                resp.extend_from_slice(&dot_stuff_body(body));
                                if w.write_all(&resp).await.is_err() {
                                    break;
                                }
                                let _ = w.flush().await;
                            } else {
                                if w.write_all(b"430 Missing\r\n").await.is_err() {
                                    break;
                                }
                                let _ = w.flush().await;
                            }
                        }
                    }
                });
            }
        }
    });
    (port, stat_calls, body_calls, handle)
}

fn build_single_file_yenc_nzb(
    prefix: &str,
    filename: &str,
    payload: &[u8],
) -> (String, HashMap<String, Vec<u8>>) {
    use nzbrush_core::yenc::encode_yenc;

    let mid = format!("{prefix}_seg1@engine.test");
    let yenc = encode_yenc(payload, filename, 128, None);
    let mut bodies = HashMap::new();
    bodies.insert(format!("<{mid}>"), yenc);
    let nzb_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
         \x20 <file poster=\"t\" date=\"1700000000\" subject=\"{prefix} [1/1] - &quot;{filename}&quot; yEnc (1/1)\">\n\
         \x20   <groups><group>alt.binaries.test</group></groups>\n\
         \x20   <segments>\n\
         \x20     <segment bytes=\"{}\" number=\"1\">{mid}</segment>\n\
         \x20   </segments>\n\
         \x20 </file>\n\
         </nzb>",
        payload.len()
    );
    (nzb_xml, bodies)
}

#[tokio::test]
async fn download_storage_io_error_pauses_job_and_recovers_on_resume() {
    let payload = b"storage-io-error-recovery-payload-0123456789".to_vec();
    let (nzb_xml, bodies) = build_single_file_yenc_nzb("ioerr", "sample.bin", &payload);
    let (port, _stat_calls, _body_calls, srv) =
        spawn_pipeline_mock_nntp(bodies, PreCheckStatMode::Ok223).await;

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.servers = vec![ServerConfig {
        name: "s_io".into(),
        host: "127.0.0.1".into(),
        port,
        connections: 2,
        ..Default::default()
    }];
    let engine = NzbEngine::new(cfg).unwrap();

    let add = engine
        .add_nzb_bytes(
            "ioerr.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("StorageIoErrJob".into()),
                pp: Some(PostProcessLevel::Download),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    // Replace job.work_dir with a blocking regular file so `create_dir_all(&job.work_dir)`
    // inside `prepare_download_phase` fails deterministically (even if tests run as root).
    let work_dir = engine.store.get_job(&nzo_id).unwrap().unwrap().work_dir;
    std::fs::remove_dir_all(&work_dir).unwrap();
    std::fs::write(&work_dir, b"blocking-regular-file").unwrap();

    assert!(
        engine.download_next_job().await.unwrap(),
        "download_next_job must handle recoverable I/O errors cleanly and return Ok(true)"
    );

    let persisted = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        persisted.status,
        JobStatus::Paused,
        "job must transition to Paused instead of remaining stuck in Downloading"
    );
    assert!(persisted.paused, "paused flag must be persisted as true");
    assert!(
        !persisted.fail_message.is_empty(),
        "fail_message must explain the recoverable I/O error"
    );
    assert!(
        !engine.active_download_ids.lock().contains(&nzo_id),
        "active_download_ids must release nzo_id on download error"
    );
    assert!(
        !engine.download_next_job().await.unwrap(),
        "paused job must not be re-selected until resumed"
    );

    // Clear the filesystem obstruction and resume the job; it must queue and complete cleanly.
    std::fs::remove_file(&work_dir).unwrap();
    assert!(
        engine.resume_job(&nzo_id).unwrap(),
        "resume_job must succeed for a Paused job"
    );
    let resumed = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(resumed.status, JobStatus::Queued);
    assert!(!resumed.paused);

    engine.run_until_idle().await.unwrap();

    let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(hist.status, "Completed");
    assert_eq!(
        std::fs::read(PathBuf::from(&hist.path).join("sample.bin")).unwrap(),
        payload
    );

    srv.abort();
}

#[tokio::test]
async fn pre_check_defers_on_stat_transport_error_and_still_fails_on_genuine_430() {
    let payload = b"pre-check-defer-vs-430-payload-9876543210".to_vec();

    // 1) Transport disconnect and transient protocol error on STAT must defer to main download
    //    (without marking pre_check_done or failing a no-PAR2 job).
    for (label, mode) in [
        ("drop_on_stat", PreCheckStatMode::DropConnection),
        (
            "503_on_stat",
            PreCheckStatMode::Reply("503 Server busy\r\n"),
        ),
    ] {
        let (nzb_xml, bodies) = build_single_file_yenc_nzb(label, "payload.bin", &payload);
        let (port, stat_calls, body_calls, srv) = spawn_pipeline_mock_nntp(bodies, mode).await;

        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.pre_check = true;
        cfg.servers = vec![ServerConfig {
            name: format!("s_{label}"),
            host: "127.0.0.1".into(),
            port,
            connections: 2,
            ..Default::default()
        }];
        let engine = NzbEngine::new(cfg).unwrap();

        let add = engine
            .add_nzb_bytes(
                &format!("{label}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("PreCheck_{label}")),
                    pp: Some(PostProcessLevel::Download),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();

        engine.run_until_idle().await.unwrap();

        assert!(
            stat_calls.load(Ordering::SeqCst) >= 1,
            "{label}: pre-check must issue STAT"
        );
        assert!(
            body_calls.load(Ordering::SeqCst) >= 1,
            "{label}: deferred pre-check must proceed to main BODY download"
        );
        let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            job.status,
            JobStatus::Completed,
            "{label}: job must complete cleanly after STAT error deferral (fail={})",
            job.fail_message
        );
        assert!(
            !job.pre_check_done,
            "{label}: deferred pre-check must not set pre_check_done=true"
        );
        let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
        assert_eq!(hist.status, "Completed");
        assert_eq!(
            std::fs::read(PathBuf::from(&hist.path).join("payload.bin")).unwrap(),
            payload
        );

        srv.abort();
    }

    // 2) Genuine 430 on all sampled non-recovery files of a no-PAR2 job must still fail early.
    let (nzb_xml, bodies) = build_single_file_yenc_nzb("missing430", "missing.bin", &payload);
    let (port, stat_calls, body_calls, srv) =
        spawn_pipeline_mock_nntp(bodies, PreCheckStatMode::Missing430).await;

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.pre_check = true;
    cfg.servers = vec![ServerConfig {
        name: "s_430".into(),
        host: "127.0.0.1".into(),
        port,
        connections: 2,
        ..Default::default()
    }];
    let engine = NzbEngine::new(cfg).unwrap();

    let add = engine
        .add_nzb_bytes(
            "missing430.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("PreCheck_Missing430".into()),
                pp: Some(PostProcessLevel::Download),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    engine.run_until_idle().await.unwrap();

    assert_eq!(stat_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        body_calls.load(Ordering::SeqCst),
        0,
        "genuine 430 pre-check failure must abort before fetching BODY"
    );
    let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(job.status, JobStatus::Failed);
    assert!(job.pre_check_done);
    let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(hist.status, "Failed");
    assert!(
        hist.fail_message.contains("Pre-check"),
        "expected Pre-check failure message, got {:?}",
        hist.fail_message
    );

    srv.abort();
}
