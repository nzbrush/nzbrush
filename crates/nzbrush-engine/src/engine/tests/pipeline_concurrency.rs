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

#[tokio::test]
async fn pre_check_required_server_quota_502_pauses_globally_without_touching_backup() {
    let payload = b"required-precheck-502-payload-0123456789".to_vec();

    // Test both without a backup server and with a healthy backup server.
    for with_backup in [false, true] {
        let label = if with_backup {
            "req_502_with_backup"
        } else {
            "req_502_solo"
        };
        let (nzb_xml, bodies) = build_single_file_yenc_nzb(label, "req.bin", &payload);
        let (primary_port, primary_stat, primary_body, primary_srv) = spawn_pipeline_mock_nntp(
            bodies.clone(),
            PreCheckStatMode::Reply("502 Download quota limit exceeded\r\n"),
        )
        .await;

        let mut servers = vec![ServerConfig {
            name: "req_primary".into(),
            host: "127.0.0.1".into(),
            port: primary_port,
            priority: 0,
            connections: 1,
            required: true,
            ..Default::default()
        }];

        let backup = if with_backup {
            let (bport, bstat, bbody, bsrv) =
                spawn_pipeline_mock_nntp(bodies, PreCheckStatMode::Ok223).await;
            servers.push(ServerConfig {
                name: "backup_fill".into(),
                host: "127.0.0.1".into(),
                port: bport,
                priority: 1,
                connections: 1,
                required: false,
                ..Default::default()
            });
            Some((bstat, bbody, bsrv))
        } else {
            None
        };

        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.pre_check = true;
        cfg.servers = servers;
        let engine = NzbEngine::new(cfg).unwrap();

        let add = engine
            .add_nzb_bytes(
                &format!("{label}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("ReqPreCheck_{label}")),
                    pp: Some(PostProcessLevel::Download),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();

        engine.run_until_idle().await.unwrap();

        assert!(
            engine.is_global_paused(),
            "{label}: required server 502 during pre-check must pause global queue"
        );
        let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            job.status,
            JobStatus::Queued,
            "{label}: job must remain Queued when required server fails pre-check"
        );
        assert!(
            !job.pre_check_done,
            "{label}: pre_check_done must stay false when required server fails pre-check"
        );
        assert_eq!(primary_stat.load(Ordering::SeqCst), 1);
        assert_eq!(
            primary_body.load(Ordering::SeqCst),
            0,
            "{label}: must not proceed to BODY download after required pre-check failure"
        );
        if let Some((bstat, bbody, bsrv)) = backup {
            assert_eq!(
                bstat.load(Ordering::SeqCst),
                0,
                "{label}: backup server must receive 0 STAT requests"
            );
            assert_eq!(
                bbody.load(Ordering::SeqCst),
                0,
                "{label}: backup server must receive 0 BODY requests"
            );
            bsrv.abort();
        }
        primary_srv.abort();
    }
}

#[tokio::test]
async fn pre_check_required_server_transient_stat_drop_defers_without_pause_or_backup() {
    let payload = b"required-precheck-transient-drop-payload-9876543210".to_vec();
    let (nzb_xml, bodies) = build_single_file_yenc_nzb("req_stat_drop", "req_drop.bin", &payload);

    let (primary_port, primary_stat, primary_body, primary_srv) =
        spawn_pipeline_mock_nntp(bodies.clone(), PreCheckStatMode::DropConnection).await;
    let (backup_port, backup_stat, backup_body, backup_srv) =
        spawn_pipeline_mock_nntp(bodies, PreCheckStatMode::Ok223).await;

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.pre_check = true;
    cfg.servers = vec![
        ServerConfig {
            name: "req_primary".into(),
            host: "127.0.0.1".into(),
            port: primary_port,
            priority: 0,
            connections: 1,
            required: true,
            ..Default::default()
        },
        ServerConfig {
            name: "backup_fill".into(),
            host: "127.0.0.1".into(),
            port: backup_port,
            priority: 1,
            connections: 1,
            required: false,
            ..Default::default()
        },
    ];
    let engine = NzbEngine::new(cfg).unwrap();

    let add = engine
        .add_nzb_bytes(
            "req_stat_drop.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("ReqPreCheck_TransientDrop".into()),
                pp: Some(PostProcessLevel::Download),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    engine.run_until_idle().await.unwrap();

    assert!(
        !engine.is_global_paused(),
        "transient STAT connection drop on required primary must NOT trigger global pause"
    );
    assert_eq!(primary_stat.load(Ordering::SeqCst), 1);
    assert_eq!(
        primary_body.load(Ordering::SeqCst),
        1,
        "deferred pre-check must proceed to primary BODY download"
    );
    assert_eq!(
        backup_stat.load(Ordering::SeqCst),
        0,
        "backup server must receive 0 STAT requests"
    );
    assert_eq!(
        backup_body.load(Ordering::SeqCst),
        0,
        "backup server must receive 0 BODY requests"
    );
    let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        job.status,
        JobStatus::Completed,
        "job must complete cleanly after transient STAT drop deferral (fail={})",
        job.fail_message
    );
    assert!(
        !job.pre_check_done,
        "deferred pre-check must not mark pre_check_done=true"
    );
    let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(hist.status, "Completed");
    assert_eq!(
        std::fs::read(PathBuf::from(&hist.path).join("req_drop.bin")).unwrap(),
        payload
    );

    primary_srv.abort();
    backup_srv.abort();
}

#[tokio::test]
async fn provider_quota_reset_baseline_persists_and_manual_resume_recovers_remote_502() {
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    // Part A: Single server with local quota_bytes = 1000.
    // Job 1 (~1100B) completes -> Job 2 fails with 0 NNTP requests -> engine.reset_quota() ->
    // Job 3 downloads and completes while lifetime bytes_total increases and quota_baseline_bytes persists.
    {
        let payload = vec![b'Q'; 1100];
        let (nzb1, bodies1) = build_single_file_yenc_nzb("qjob1", "file1.bin", &payload);
        let (nzb2, bodies2) = build_single_file_yenc_nzb("qjob2", "file2.bin", &payload);
        let (nzb3, bodies3) = build_single_file_yenc_nzb("qjob3", "file3.bin", &payload);
        let mut all_bodies = HashMap::new();
        all_bodies.extend(bodies1);
        all_bodies.extend(bodies2);
        all_bodies.extend(bodies3);

        let (port, _stat_calls, body_calls, srv) =
            spawn_pipeline_mock_nntp(all_bodies, PreCheckStatMode::Ok223).await;

        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let mut cfg = Config::with_base_dir(data_dir.clone());
        cfg.pre_check = false;
        cfg.servers = vec![ServerConfig {
            name: "quota_srv".into(),
            host: "127.0.0.1".into(),
            port,
            connections: 1,
            quota_bytes: 1000,
            ..Default::default()
        }];
        let engine = NzbEngine::new(cfg.clone()).unwrap();

        // Job 1 downloads and completes, exceeding quota_bytes (1000).
        let j1 = engine
            .add_nzb_bytes(
                "q1.nzb",
                nzb1.as_bytes(),
                AddJobOptions {
                    name: Some("QuotaJob1".into()),
                    pp: Some(PostProcessLevel::Download),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();
        engine.run_until_idle().await.unwrap();
        assert_eq!(
            engine.store.get_history_item(&j1).unwrap().unwrap().status,
            "Completed"
        );
        assert_eq!(body_calls.load(Ordering::SeqCst), 1);

        let stats_after_j1 = engine.store.list_server_stats().unwrap();
        let s1 = stats_after_j1
            .iter()
            .find(|s| s.server_name == "quota_srv")
            .unwrap();
        let total_after_j1 = s1.bytes_total;
        assert!(total_after_j1 >= 1000);
        assert_eq!(s1.quota_baseline_bytes, 0);

        // Job 2 must fail with 0 NNTP requests because local quota is exhausted.
        let j2 = engine
            .add_nzb_bytes(
                "q2.nzb",
                nzb2.as_bytes(),
                AddJobOptions {
                    name: Some("QuotaJob2".into()),
                    pp: Some(PostProcessLevel::Download),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();
        engine.run_until_idle().await.unwrap();
        assert_eq!(
            engine.store.get_history_item(&j2).unwrap().unwrap().status,
            "Failed"
        );
        assert_eq!(
            body_calls.load(Ordering::SeqCst),
            1,
            "second job must fail with 0 additional NNTP BODY requests when local quota is exceeded"
        );

        // Reset quota: persists quota_baseline_bytes = bytes_total without wiping lifetime bytes_total.
        engine.reset_quota();
        let stats_after_reset = engine.store.list_server_stats().unwrap();
        let s_reset = stats_after_reset
            .iter()
            .find(|s| s.server_name == "quota_srv")
            .unwrap();
        assert_eq!(s_reset.bytes_total, total_after_j1);
        assert_eq!(s_reset.quota_baseline_bytes, total_after_j1);

        // Re-instantiate engine from the same SQLite DB to verify quota_baseline_bytes survives restart!
        drop(engine);
        let engine2 = NzbEngine::new(cfg).unwrap();
        let j3 = engine2
            .add_nzb_bytes(
                "q3.nzb",
                nzb3.as_bytes(),
                AddJobOptions {
                    name: Some("QuotaJob3".into()),
                    pp: Some(PostProcessLevel::Download),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();
        engine2.run_until_idle().await.unwrap();
        let h3 = engine2.store.get_history_item(&j3).unwrap().unwrap();
        assert_eq!(h3.status, "Completed");
        assert_eq!(body_calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            std::fs::read(PathBuf::from(&h3.path).join("file3.bin")).unwrap(),
            payload
        );

        let stats_after_j3 = engine2.store.list_server_stats().unwrap();
        let s3 = stats_after_j3
            .iter()
            .find(|s| s.server_name == "quota_srv")
            .unwrap();
        assert!(
            s3.bytes_total > total_after_j1,
            "lifetime bytes_total must increase rather than being wiped"
        );
        assert_eq!(s3.quota_baseline_bytes, total_after_j1);

        srv.abort();
    }

    // Part B: Remote 502 quota exhaustion pauses queue; after remote server recovers,
    //         manual `engine.resume_global().await` clears remote quota lock and job completes!
    {
        let payload = b"remote-502-recovery-payload-0123456789".to_vec();
        let (nzb_xml, bodies) = build_single_file_yenc_nzb("rem502", "recovered.bin", &payload);
        let fail_502 = Arc::new(AtomicBool::new(true));
        let fail_502_srv = Arc::clone(&fail_502);
        let srv_bodies = Arc::new(bodies);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let fail = Arc::clone(&fail_502_srv);
                let bodies = Arc::clone(&srv_bodies);
                tokio::spawn(async move {
                    let (r, mut w) = socket.into_split();
                    let _ = w.write_all(b"200 Ready\r\n").await;
                    let _ = w.flush().await;
                    let mut br = BufReader::new(r);
                    let mut line = String::new();
                    while br.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let cmd = line.trim().to_string();
                        line.clear();
                        if cmd.starts_with("QUIT") {
                            let _ = w.write_all(b"205 Bye\r\n").await;
                            break;
                        } else if let Some(mid) = cmd.strip_prefix("BODY ") {
                            let mid = mid.trim();
                            if fail.load(Ordering::SeqCst) {
                                let _ = w.write_all(b"502 Download quota limit exceeded\r\n").await;
                                let _ = w.flush().await;
                                break;
                            } else if let Some(body) = bodies.get(mid) {
                                let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                resp.extend_from_slice(&dot_stuff_body(body));
                                let _ = w.write_all(&resp).await;
                                let _ = w.flush().await;
                            } else {
                                let _ = w.write_all(b"430 Missing\r\n").await;
                                let _ = w.flush().await;
                            }
                        }
                    }
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.pre_check = false;
        cfg.servers = vec![ServerConfig {
            name: "remote_req".into(),
            host: "127.0.0.1".into(),
            port,
            connections: 1,
            required: true,
            ..Default::default()
        }];
        let engine = NzbEngine::new(cfg).unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                "rem502.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("Remote502Job".into()),
                    pp: Some(PostProcessLevel::Download),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        assert!(engine.is_global_paused());
        assert_eq!(
            engine.store.get_job(&nzo_id).unwrap().unwrap().status,
            JobStatus::Queued
        );

        // Remote server recovers -> manual resume allows controlled probe -> job completes!
        fail_502.store(false, Ordering::SeqCst);
        engine.resume_global().await;
        engine.run_until_idle().await.unwrap();

        let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
        assert_eq!(hist.status, "Completed");
        assert_eq!(
            std::fs::read(PathBuf::from(&hist.path).join("recovered.bin")).unwrap(),
            payload
        );

        srv.abort();
    }
}

#[tokio::test]
async fn propagation_delay_uses_newest_valid_non_future_file_date_and_respects_force() {
    use nzbrush_core::yenc::encode_yenc;

    fn build_two_file_nzb(
        prefix: &str,
        date1: i64,
        date2: i64,
        payload1: &[u8],
        payload2: &[u8],
    ) -> (String, HashMap<String, Vec<u8>>) {
        let mid1 = format!("{prefix}_f1@engine.test");
        let mid2 = format!("{prefix}_f2@engine.test");
        let mut bodies = HashMap::new();
        bodies.insert(format!("<{mid1}>"), encode_yenc(payload1, "f1.bin", 128, None));
        bodies.insert(format!("<{mid2}>"), encode_yenc(payload2, "f2.bin", 128, None));
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
             \x20 <file poster=\"t\" date=\"{date1}\" subject=\"{prefix} [1/2] - &quot;f1.bin&quot; yEnc (1/1)\">\n\
             \x20   <groups><group>alt.binaries.test</group></groups>\n\
             \x20   <segments><segment bytes=\"{}\" number=\"1\">{mid1}</segment></segments>\n\
             \x20 </file>\n\
             \x20 <file poster=\"t\" date=\"{date2}\" subject=\"{prefix} [2/2] - &quot;f2.bin&quot; yEnc (1/1)\">\n\
             \x20   <groups><group>alt.binaries.test</group></groups>\n\
             \x20   <segments><segment bytes=\"{}\" number=\"1\">{mid2}</segment></segments>\n\
             \x20 </file>\n\
             </nzb>",
            payload1.len(),
            payload2.len(),
        );
        (xml, bodies)
    }

    let now = Timestamp::now().as_second();
    let two_hours_ago = now - 2 * 3600;
    let two_mins_ago = now - 120;
    let bogus_future = now + 86_400 * 30;
    let p1 = b"propagation-file-1-payload".to_vec();
    let p2 = b"propagation-file-2-payload".to_vec();

    // 1. File 1 posted 2h ago, File 2 posted 2m ago with propagation_delay_mins = 60:
    //    job.post_date still shows oldest (2h ago), but download is deferred with 0 NNTP requests!
    {
        let (nzb_xml, bodies) =
            build_two_file_nzb("prop_recent", two_hours_ago, two_mins_ago, &p1, &p2);
        let (port, stat_calls, body_calls, srv) =
            spawn_pipeline_mock_nntp(bodies, PreCheckStatMode::Ok223).await;

        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.propagation_delay_mins = 60;
        cfg.servers = vec![ServerConfig {
            name: "prop_srv".into(),
            host: "127.0.0.1".into(),
            port,
            connections: 1,
            ..Default::default()
        }];
        let engine = NzbEngine::new(cfg).unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                "prop_recent.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("PropRecent".into()),
                    pp: Some(PostProcessLevel::Download),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        let job = engine.store.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            job.post_date,
            Some(two_hours_ago),
            "job.post_date must preserve oldest_post_date for UI display"
        );
        assert!(
            !engine.download_next_job().await.unwrap(),
            "job with newest file posted 2m ago must be deferred under 60m propagation delay"
        );
        assert_eq!(
            engine.store.get_job(&nzo_id).unwrap().unwrap().status,
            JobStatus::Queued
        );
        assert_eq!(stat_calls.load(Ordering::SeqCst), 0);
        assert_eq!(body_calls.load(Ordering::SeqCst), 0);

        // Priority::Force must bypass propagation delay and complete immediately!
        engine.change_job_priority(&nzo_id, Priority::Force).unwrap();
        engine.run_until_idle().await.unwrap();
        let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
        assert_eq!(hist.status, "Completed");
        assert_eq!(body_calls.load(Ordering::SeqCst), 2);

        srv.abort();
    }

    // 2. File 1 posted 2h ago, File 2 has bogus future timestamp (+30d):
    //    must ignore the bogus future timestamp and download normally (not stalled forever)!
    {
        let (nzb_xml, bodies) =
            build_two_file_nzb("prop_future", two_hours_ago, bogus_future, &p1, &p2);
        let (port, _stat_calls, body_calls, srv) =
            spawn_pipeline_mock_nntp(bodies, PreCheckStatMode::Ok223).await;

        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.propagation_delay_mins = 60;
        cfg.servers = vec![ServerConfig {
            name: "prop_future_srv".into(),
            host: "127.0.0.1".into(),
            port,
            connections: 1,
            ..Default::default()
        }];
        let engine = NzbEngine::new(cfg).unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                "prop_future.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("PropFuture".into()),
                    pp: Some(PostProcessLevel::Download),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
        assert_eq!(
            hist.status, "Completed",
            "bogus +30d future timestamp must not stall job under propagation_delay_mins"
        );
        assert_eq!(body_calls.load(Ordering::SeqCst), 2);

        srv.abort();
    }
}

#[tokio::test]
async fn pre_check_required_server_connection_limit_502_defers_and_recovers_without_backup() {
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    // Build a 3-segment single-file NZB so we can verify primary serves ALL 3 BODY requests.
    let part_len = 64usize;
    let total_parts = 3usize;
    let full_len = part_len * total_parts;
    let payload: Vec<u8> = (0..full_len)
        .map(|i| (((i * 29) ^ 0xA5) & 0xFF) as u8)
        .collect();
    let file_crc = crc32fast::hash(&payload);
    let fname = "req_limit_recover.bin";
    let mut bodies = HashMap::new();
    let mut seg_xml = String::new();
    for p in 0..total_parts {
        let start = p * part_len;
        let end = start + part_len;
        let mid = format!("req_p101_seg{}@engine.test", p + 1);
        let yenc = encode_yenc(
            &payload[start..end],
            fname,
            128,
            Some((
                (p + 1) as u32,
                total_parts as u32,
                (start + 1) as u64,
                end as u64,
                full_len as u64,
                if p + 1 == total_parts {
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
    let nzb_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
         \x20 <file poster=\"t\" date=\"1700000000\" subject=\"req_p101 [1/1] - &quot;{fname}&quot; yEnc (1/{total_parts})\">\n\
         \x20   <groups><group>alt.binaries.test</group></groups>\n\
         \x20   <segments>\n{seg_xml}    </segments>\n\
         \x20 </file>\n\
         </nzb>"
    );

    // Required primary rejects the first connection's STAT with `502 Too many connections`,
    // then serves STAT + all 3 BODY commands cleanly on subsequent connections.
    let primary_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary_port = primary_listener.local_addr().unwrap().port();
    let primary_conns = Arc::new(AtomicUsize::new(0));
    let primary_stat = Arc::new(AtomicUsize::new(0));
    let primary_body = Arc::new(AtomicUsize::new(0));
    let primary_srv = tokio::spawn({
        let bodies = Arc::new(bodies.clone());
        let conns = Arc::clone(&primary_conns);
        let stat_calls = Arc::clone(&primary_stat);
        let body_calls = Arc::clone(&primary_body);
        async move {
            while let Ok((socket, _)) = primary_listener.accept().await {
                let conn_idx = conns.fetch_add(1, Ordering::SeqCst);
                let bodies = Arc::clone(&bodies);
                let stat_calls = Arc::clone(&stat_calls);
                let body_calls = Arc::clone(&body_calls);
                tokio::spawn(async move {
                    let (r, mut w) = socket.into_split();
                    if w.write_all(b"200 Primary Ready\r\n").await.is_err() {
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
                        } else if cmd.starts_with("AUTHINFO USER ") {
                            let _ = w.write_all(b"381 Pass required\r\n").await;
                            let _ = w.flush().await;
                        } else if cmd.starts_with("AUTHINFO PASS ") {
                            if conn_idx == 0 {
                                let _ = w.write_all(b"502 Too many connections\r\n").await;
                                let _ = w.flush().await;
                                break;
                            }
                            let _ = w.write_all(b"281 Auth ok\r\n").await;
                            let _ = w.flush().await;
                        } else if cmd.starts_with("GROUP ") {
                            let _ = w.write_all(b"211 0 0 0 alt.binaries.test\r\n").await;
                            let _ = w.flush().await;
                        } else if let Some(mid) = cmd.strip_prefix("STAT ") {
                            stat_calls.fetch_add(1, Ordering::SeqCst);
                            let mid = mid.trim();
                            let resp = if bodies.contains_key(mid) {
                                format!("223 0 {mid}\r\n")
                            } else {
                                "430 Missing\r\n".to_string()
                            };
                            if w.write_all(resp.as_bytes()).await.is_err() {
                                break;
                            }
                            let _ = w.flush().await;
                        } else if let Some(mid) = cmd.strip_prefix("BODY ") {
                            body_calls.fetch_add(1, Ordering::SeqCst);
                            let mid = mid.trim();
                            if let Some(body) = bodies.get(mid) {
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

    let (backup_port, backup_stat, backup_body, backup_srv) =
        spawn_pipeline_mock_nntp(bodies, PreCheckStatMode::Ok223).await;

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.pre_check = true;
    cfg.servers = vec![
        ServerConfig {
            name: "req_primary".into(),
            host: "127.0.0.1".into(),
            port: primary_port,
            username: "u".into(),
            password: "p".into(),
            priority: 0,
            connections: 2,
            required: true,
            ..Default::default()
        },
        ServerConfig {
            name: "backup_block".into(),
            host: "127.0.0.1".into(),
            port: backup_port,
            priority: 1,
            connections: 2,
            required: false,
            ..Default::default()
        },
    ];
    let engine = NzbEngine::new(cfg).unwrap();
    engine
        .pool
        .set_connection_limit_backoff_base(Duration::from_millis(100));

    let add = engine
        .add_nzb_bytes(
            "req_p101.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("ReqPreCheck_Limit502".into()),
                pp: Some(PostProcessLevel::Download),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    // 1. First download_next_job(): required primary hits `502 Too many connections` during
    //    pre-check auth -> defers via timed auto-retry global pause (`Queued`, 0 backup requests).
    assert!(engine.download_next_job().await.unwrap());
    assert!(
        engine.is_global_paused(),
        "required primary 502 connection limit during pre-check must apply timed global pause"
    );
    assert!(
        !engine.provider_auth_paused.load(Ordering::SeqCst),
        "502 connection limit must NOT trigger permanent manual auth pause"
    );
    let job_mid = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(job_mid.status, JobStatus::Queued);
    assert!(!job_mid.paused);
    assert!(
        !job_mid.pre_check_done,
        "deferred pre-check must not mark pre_check_done=true"
    );
    assert_eq!(primary_body.load(Ordering::SeqCst), 0);
    assert_eq!(backup_stat.load(Ordering::SeqCst), 0);
    assert_eq!(backup_body.load(Ordering::SeqCst), 0);

    // While timed pause is active, download_next_job() must not touch backup either.
    assert!(!engine.download_next_job().await.unwrap());
    assert_eq!(backup_stat.load(Ordering::SeqCst), 0);
    assert_eq!(backup_body.load(Ordering::SeqCst), 0);

    // 2. Sleep past timed auto-retry expiry, auto-resume, and complete download + postproc.
    tokio::time::sleep(Duration::from_millis(1150)).await;
    assert!(
        engine.check_timed_pause_expiry(),
        "timed provider limit pause must auto-resume after expiry"
    );
    assert!(!engine.is_global_paused());

    assert!(engine.download_next_job().await.unwrap());
    engine.postproc_next_job().await.unwrap();

    let job_done = engine.store.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        job_done.status,
        JobStatus::Completed,
        "job must complete cleanly after required backoff expires (fail={})",
        job_done.fail_message
    );
    assert!(job_done.pre_check_done);
    assert_eq!(
        primary_body.load(Ordering::SeqCst),
        3,
        "required primary must serve all 3 BODY requests"
    );
    assert!(
        primary_stat.load(Ordering::SeqCst) >= 1,
        "required primary must pass pre-check STAT after recovery"
    );
    assert_eq!(
        backup_stat.load(Ordering::SeqCst),
        0,
        "backup server must receive 0 STAT requests"
    );
    assert_eq!(
        backup_body.load(Ordering::SeqCst),
        0,
        "backup server must receive 0 BODY requests"
    );
    let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(hist.status, "Completed");
    assert_eq!(
        std::fs::read(PathBuf::from(&hist.path).join(fname)).unwrap(),
        payload
    );

    primary_srv.abort();
    backup_srv.abort();
}

#[tokio::test]
async fn propagation_delay_cache_invalidation_epoch_restore_and_error_fallback() {
    let now = Timestamp::now().as_second();
    let (two_hours_ago, two_mins_ago) = (now - 2 * 3600, now - 120);
    let nzb_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
         \x20 <file poster=\"t\" date=\"{two_hours_ago}\" subject=\"pc [1/2] - &quot;old.bin&quot; yEnc (1/1)\">\n\
         \x20   <groups><group>alt.binaries.test</group></groups>\n\
         \x20   <segments><segment bytes=\"32\" number=\"1\">pc_f1@engine.test</segment></segments>\n\
         \x20 </file>\n\
         \x20 <file poster=\"t\" date=\"{two_mins_ago}\" subject=\"pc [2/2] - &quot;new.bin&quot; yEnc (1/1)\">\n\
         \x20   <groups><group>alt.binaries.test</group></groups>\n\
         \x20   <segments><segment bytes=\"32\" number=\"1\">pc_f2@engine.test</segment></segments>\n\
         \x20 </file>\n\
         </nzb>"
    );

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.propagation_delay_mins = 60;
    let engine = NzbEngine::new(cfg).unwrap();
    let nzo_id = engine
        .add_nzb_bytes(
            "prop_cache.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("PropCache".into()),
                pp: Some(PostProcessLevel::Download),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let has_cached = || engine.propagation_post_date_cache.lock().contains_key(&nzo_id);
    let epoch = || engine.propagation_post_date_epoch.load(Ordering::Acquire);
    let pick_id = || {
        engine
            .select_next_downloadable_job()
            .unwrap()
            .map(|j| j.nzo_id)
    };
    let backup_path = tmp.path().join("before_delete.db");
    engine.backup_state_db(&backup_path).unwrap();

    // 1. Newest file (2m ago) defers the job and populates propagation_post_date_cache.
    assert!(pick_id().is_none() && has_cached());

    // 2. delete_job_file bumps epoch, invalidates cache, and immediately allows scheduling.
    let epoch0 = epoch();
    assert!(engine.delete_job_file(&nzo_id, 1).unwrap());
    assert!(epoch() > epoch0 && !has_cached());
    assert_eq!(pick_id().as_deref(), Some(nzo_id.as_str()));

    // 3. restore_state_db bumps epoch and clears both cache and warned set.
    engine
        .propagation_post_date_warned
        .lock()
        .insert("stale_warn".into());
    let epoch1 = epoch();
    engine.restore_state_db(&backup_path).unwrap();
    assert!(epoch() > epoch1);
    assert!(engine.propagation_post_date_cache.lock().is_empty());
    assert!(engine.propagation_post_date_warned.lock().is_empty());
    assert!(pick_id().is_none());

    // 4. Epoch prevents concurrent stale backfill when delete_job_file races after get_job_files.
    engine.propagation_post_date_cache.lock().clear();
    let (eng_hook, fired) = (Arc::clone(&engine), Arc::new(AtomicBool::new(false)));
    let fired_hook = Arc::clone(&fired);
    *engine.propagation_post_date_post_query_hook.lock() = Some(Arc::new(move |id: &str| {
        if !fired_hook.swap(true, Ordering::AcqRel) {
            assert!(eng_hook.delete_job_file(id, 1).unwrap());
        }
    }));
    assert!(pick_id().is_none() && fired.load(Ordering::Acquire) && !has_cached());
    *engine.propagation_post_date_post_query_hook.lock() = None;
    assert_eq!(pick_id().as_deref(), Some(nzo_id.as_str()));

    // 5. Persistent get_job_files error falls back to job.post_date and throttles warnings.
    engine.restore_state_db(&backup_path).unwrap();
    engine
        .propagation_post_date_fail_query
        .store(true, Ordering::Release);
    assert_eq!(pick_id().as_deref(), Some(nzo_id.as_str()));
    assert!(engine.propagation_post_date_warned.lock().contains(&nzo_id) && !has_cached());
    assert_eq!(pick_id().as_deref(), Some(nzo_id.as_str()));
    assert_eq!(engine.propagation_post_date_warned.lock().len(), 1);

    // Recovery clears warned entry so future failures warn once again and fresh dates apply.
    engine
        .propagation_post_date_fail_query
        .store(false, Ordering::Release);
    assert!(pick_id().is_none());
    assert!(!engine.propagation_post_date_warned.lock().contains(&nzo_id));
}
