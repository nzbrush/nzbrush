//! Release benchmark and lightweight regression probes. See docs/BENCHMARKS.md.
//!
//! Local only (excluded from the default CI matrix):
//! NZB_BENCH_CASES=high-bdp,disk-pressure,missing-articles NZB_BENCH_ROUNDS=3
//! NZB_BENCH_OUT=/tmp/new-file.json cargo test --locked --release -p nzbrush-testkit
//! --test network_bench -- --ignored --nocapture --exact network_matrix
//! Elapsed time covers engine claim through publication. Fixture setup and SHA-256
//! verification are outside the timer. Disk delay is queue time before each batch,
//! not a synthetic increase in the measured write syscall duration.
mod common;

use common::{assert_job_completed_file_sha, EngineTestHarness};
use nzbrush_core::{
    archive::create_rar4_volumes_real, config::PostProcessLevel, nzb::NzbMeta,
    par2::create_par2_set, storage::register_path_write_delay,
};
use nzbrush_nntp::protocol::dot_stuff_body;
use nzbrush_testkit::fixtures::{
    build_nzb_for_files, build_nzb_from_paths_with_meta, deterministic_bytes,
    file_segment_message_ids, named_server_cfg, sha256_hex,
};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicUsize, Ordering::Relaxed},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinSet,
    time::{timeout, Instant},
};

#[derive(Default)]
struct Origin {
    bodies: HashMap<String, Vec<u8>>,
    missing: HashSet<String>,
    delayed: Option<String>,
    delayed_hits: AtomicUsize,
    peak_depth: AtomicUsize,
    pending_bodies: AtomicUsize,
    peak_bodies: AtomicUsize,
    backup_hits: AtomicUsize,
    missing_hits: AtomicUsize,
    link: Option<parking_lot::Mutex<nzbrush_test_support::Pacer>>,
    connections: AtomicUsize,
    link_bps: usize,
    rtt: u64,
    slow: bool,
    jitter: bool,
}

// Measure propagation from command ARRIVAL. A single writer preserves FIFO,
// but the reader keeps timestamping later BODYs while earlier ones are pending.
async fn serve(socket: TcpStream, src: Arc<Origin>, backup: bool) -> std::io::Result<()> {
    let index = src.connections.fetch_add(1, Relaxed);
    socket.set_nodelay(true)?;
    let (read, mut write) = socket.into_split();
    write.write_all(b"200 local benchmark\r\n").await?;
    let mut lines = BufReader::new(read).lines();
    let (tx, mut rx) = mpsc::channel::<(Instant, String)>(128);
    let pending = AtomicUsize::new(0);
    let reader = async {
        let mut seq = 0;
        while let Some(cmd) = lines.next_line().await? {
            let mut arrival = nzbrush_test_support::Pacer::start();

            let mut delay = 0;
            if let Some(mid) = cmd.strip_prefix("BODY ") {
                let mid = mid.trim_matches(['<', '>']);
                delay = if src.jitter {
                    100 + (index as u64 * 337 + seq * 769) % 1401
                } else if src.slow && index.is_multiple_of(20) {
                    1400
                } else {
                    src.rtt
                };
                seq += 1;
                if src.delayed.as_deref() == Some(mid)
                    && src.delayed_hits.fetch_add(1, Relaxed) == 0
                {
                    delay = 10_000;
                }
                src.peak_bodies
                    .fetch_max(src.pending_bodies.fetch_add(1, Relaxed) + 1, Relaxed);
                src.peak_depth
                    .fetch_max(pending.fetch_add(1, Relaxed) + 1, Relaxed);
            }
            if tx
                .send((arrival.reserve(Duration::from_millis(delay)), cmd))
                .await
                .is_err()
            {
                break;
            }
        }
        drop(tx);
        Ok::<(), std::io::Error>(())
    };
    let writer = async {
        while let Some((due, cmd)) = rx.recv().await {
            nzbrush_test_support::Pacer::deliver_at(due).await;
            if let Some(mid) = cmd.strip_prefix("BODY ") {
                let mid = mid.trim_matches(['<', '>']);
                if backup {
                    src.backup_hits.fetch_add(1, Relaxed);
                }
                if !backup && src.missing.contains(mid) {
                    src.missing_hits.fetch_add(1, Relaxed);
                    write.write_all(b"430 missing\r\n").await?;
                } else if let Some(body) = src.bodies.get(mid) {
                    write
                        .write_all(format!("222 0 <{mid}>\r\n").as_bytes())
                        .await?;
                    if let Some(link) = &src.link {
                        // All sockets share one serialization clock. Reserve wire
                        // time for the yEnc body only after its RTT deadline.
                        // Never hold the clock lock over an await or a socket write.
                        let due = {
                            let mut next = link.lock();
                            next.reserve(Duration::from_secs_f64(
                                body.len() as f64 / src.link_bps as f64,
                            ))
                        };
                        nzbrush_test_support::Pacer::deliver_at(due).await;
                    }
                    write.write_all(body).await?;
                } else {
                    write.write_all(b"430 unknown\r\n").await?;
                }
                src.pending_bodies.fetch_sub(1, Relaxed);
                pending.fetch_sub(1, Relaxed);
            } else if cmd.starts_with("GROUP ") {
                write.write_all(b"211 1 1 1 alt.test\r\n").await?;
            } else if cmd == "QUIT" {
                break;
            } else {
                write.write_all(b"500 unsupported\r\n").await?;
            }
        }
        Ok::<(), std::io::Error>(())
    };
    tokio::select! {r=reader=>r, w=writer=>w}
}

async fn listen(tasks: &mut JoinSet<()>, src: Arc<Origin>, backup: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tasks.spawn(async move {
        let mut clients = JoinSet::new();
        loop {
            tokio::select! {
                peer=listener.accept()=> {
                    let (stream,_)=peer.unwrap();
                    clients.spawn(serve(stream,src.clone(),backup));
                }
                Some(result)=clients.join_next(), if !clients.is_empty()=>{let _=result.unwrap();}
            }
        }
    });
    port
}

const MIB: usize = 1 << 20;
const LINK_BPS: usize = 40 * MIB;
const LOCAL_CASES: &[&str] = &["high-bdp", "disk-pressure", "missing-articles"];

struct Workload {
    xml: String,
    expected: Vec<(String, String)>,
}

fn fixture(case: &str, full: bool, index: usize, src: &mut Origin) -> (Workload, usize) {
    let title = format!("job{index}");
    let small = case == "small-files";
    let count = if case == "disk-pressure" {
        24
    } else if small {
        if full {
            5000
        } else {
            24
        }
    } else {
        1
    };
    let size = match case {
        "inflight" => 512 * MIB,
        "high-bdp" => 64 * MIB,
        "disk-pressure" => MIB,
        "missing-articles" => 16 * MIB,
        "small-files" => 4096,
        "repair" | "rar" | "slow-disk" | "concurrent" if full => 64 * MIB,
        _ if full => 1024 * MIB,
        _ => 2 * MIB,
    };
    let part = if LOCAL_CASES.contains(&case) {
        256 * 1024
    } else if full {
        768 * 1024
    } else {
        32 * 1024
    };
    let data: Vec<_> = (0..count)
        .map(|i| {
            (
                format!("data{index}-{i}.bin"),
                deterministic_bytes(size, (1 + index * count + i) as u64),
            )
        })
        .collect();
    let files: Vec<_> = data
        .iter()
        .map(|(name, b)| (name.as_str(), b.as_slice()))
        .collect();
    let (xml, articles) = if case == "rar" || case == "repair" {
        let dir = tempfile::tempdir().unwrap();
        let paths = if case == "rar" {
            let names = (1..=if full { 100 } else { 4 })
                .map(|i| format!("archive.part{i:03}.rar"))
                .collect::<Vec<_>>();
            create_rar4_volumes_real(&files, dir.path(), &names, false, None).unwrap()
        } else {
            let path = dir.path().join(files[0].0);
            std::fs::write(&path, files[0].1).unwrap();
            let mut paths = create_par2_set(
                std::slice::from_ref(&path),
                dir.path(),
                "repair",
                part as u64,
                &[(0, 2)],
            )
            .unwrap();
            paths.push(path);
            paths
        };
        build_nzb_from_paths_with_meta(
            &title,
            paths,
            part,
            NzbMeta::default(),
            "alt.test",
            1_700_000_000,
        )
    } else {
        build_nzb_for_files(
            &title,
            &files,
            part,
            NzbMeta::default(),
            "alt.test",
            1_700_000_000,
        )
    };
    if matches!(case, "tail" | "repair" | "backup" | "missing-articles") {
        let ids = file_segment_message_ids(&xml, files[0].0);
        assert!(!ids.is_empty());
        match case {
            "tail" => src.delayed = ids.last().cloned(),
            "repair" => {
                src.missing.insert(ids[0].clone());
            }
            "missing-articles" => src.missing.extend(ids.into_iter().skip(3).step_by(8)),
            _ => src.missing.extend(ids.into_iter().step_by(100)),
        }
    }
    let expected = data
        .into_iter()
        .map(|(name, b)| (name, sha256_hex(&b)))
        .collect();
    for (id, body) in articles {
        src.bodies.insert(id, dot_stuff_body(&body));
    }
    (Workload { xml, expected }, count * size)
}

const CASES: &[&str] = &[
    "serial",
    "pipeline",
    "wan",
    "jitter",
    "slow-sockets",
    "tail",
    "backup",
    "slow-disk",
    "small-files",
    "rar",
    "repair",
    "concurrent",
    "repair-overlap",
];

async fn run(case: &str, full: bool, inflight: Option<usize>) -> Value {
    let single = matches!(case, "serial" | "pipeline");
    let local = LOCAL_CASES.contains(&case);
    let disk = case == "disk-pressure";
    let high_bdp = case == "high-bdp" || inflight.is_some();
    let link_bps = if inflight.is_some() {
        105 * MIB
    } else {
        LINK_BPS
    };
    let rtt = if inflight.is_some() {
        350
    } else if high_bdp {
        200
    } else if case == "missing-articles" {
        50
    } else if single {
        10
    } else if full {
        280
    } else {
        5
    };
    let mut src = Origin {
        rtt,
        link_bps,
        link: high_bdp.then(|| parking_lot::Mutex::new(nzbrush_test_support::Pacer::start())),

        slow: case == "slow-sockets",
        jitter: case == "jitter",
        ..Default::default()
    };
    let mut jobs = Vec::new();
    let mut bytes = 0;
    let job_count = match case {
        "concurrent" => 3,
        "repair-overlap" => 2,
        _ => 1,
    };
    for i in 0..job_count {
        let profile = match (case, i) {
            ("repair-overlap", 0) => "repair",
            ("repair-overlap", _) => "concurrent",
            _ => case,
        };
        let (fixture, n) = fixture(profile, full && !single, i, &mut src);
        jobs.push(fixture);
        bytes += n;
    }
    let src = Arc::new(src);
    let mut tasks = JoinSet::new();
    let primary = listen(&mut tasks, src.clone(), false).await;
    let backup = if matches!(case, "backup" | "missing-articles") {
        Some(listen(&mut tasks, src.clone(), true).await)
    } else {
        None
    };
    let depth = if case == "serial" { 1 } else { 4 };
    let connections = if single {
        1
    } else if full {
        52
    } else {
        4
    };
    let concurrent = case == "concurrent";
    let h = EngineTestHarness::builder()
        .no_primary_server()
        .pp(match case {
            "rar" => PostProcessLevel::Delete,
            "repair" | "repair-overlap" => PostProcessLevel::Repair,
            _ => PostProcessLevel::Download,
        })
        .articles_per_request(depth)
        .direct_write(true)
        .configure(move |cfg| {
            let mut server = named_server_cfg("primary", primary, connections, 0);
            server.timeout_secs = 30;
            server.adaptive_pipeline = !single;
            server.articles_per_request = Some(depth);
            cfg.servers.push(server);
            if let Some(port) = backup {
                cfg.servers.push(named_server_cfg("backup", port, 2, 1));
            }
            if concurrent {
                cfg.max_concurrent_downloads = job_count;
            }
            cfg.direct_unpack = true;
            cfg.max_inflight_articles = if let Some(limit) = inflight {
                limit
            } else if local {
                128
            } else if full {
                256
            } else {
                16
            };
            if local || inflight.is_some() {
                use nzbrush_core::config::StorageIoProfile;
                cfg.storage_io_profile = if disk {
                    StorageIoProfile::Hdd
                } else {
                    StorageIoProfile::Ssd
                };
            }
            cfg.article_cache_limit_bytes = if local {
                if disk {
                    4 * MIB
                } else {
                    32 * MIB
                }
            } else if full {
                32 * MIB
            } else {
                MIB
            };
        })
        .build()
        .await;
    let write_delay_ms = match case {
        "disk-pressure" => 90,
        "slow-disk" => 220,
        _ => 0,
    };
    let _slow = (write_delay_ms != 0).then(|| {
        register_path_write_delay(h.base_path().into(), Duration::from_millis(write_delay_ms))
    });
    let mut ids = Vec::new();
    for (i, w) in jobs.iter().enumerate() {
        ids.push(h.add_nzb(&format!("job{i}.nzb"), &w.xml).await.nzo_ids[0].clone());
    }
    let start = nzbrush_test_support::Stopwatch::start();

    if case == "repair-overlap" {
        assert!(Box::pin(h.engine.download_next_job()).await.unwrap());
        let (pp, download) = tokio::join!(
            Box::pin(h.engine.postproc_next_job()),
            Box::pin(h.engine.download_next_job())
        );
        assert!(pp.unwrap() && download.unwrap());
    } else if concurrent {
        let (a, b, c) = tokio::join!(
            Box::pin(h.engine.download_next_job()),
            Box::pin(h.engine.download_next_job()),
            Box::pin(h.engine.download_next_job())
        );
        assert!(a.unwrap() && b.unwrap() && c.unwrap());
    }
    h.run_until_idle().await;
    let elapsed = start.elapsed().as_secs_f64();
    let diag = h.engine.diagnostics();
    let mut perf = Vec::new();
    for (id, w) in ids.iter().zip(jobs) {
        let job = h.job(id);
        for (name, hash) in w.expected {
            assert_job_completed_file_sha(&job, &name, &hash);
        }
        perf.push(h.history(id).perf_telemetry);
    }
    h.shutdown();
    tasks.shutdown().await;
    let peak = src.peak_depth.load(Relaxed);
    if inflight.is_some() {
        // Fail the sweep on abandoned requests rather than reporting stale
        // pending commands as concurrent BODY traffic.
        assert_eq!(src.pending_bodies.load(Relaxed), 0);
    }
    let hits = src.backup_hits.load(Relaxed);
    let misses = src.missing_hits.load(Relaxed);
    if high_bdp {
        assert!(elapsed >= bytes as f64 / link_bps as f64);
    }
    if disk {
        assert!(diag.disk_write_ops > 0);
        assert!(elapsed >= (write_delay_ms * 24) as f64 / 1000.);
    }
    if case == "missing-articles" {
        assert_eq!(src.missing.len(), 8);
        assert!(
            misses >= 8 && hits >= 8,
            "missing primary or backup activity"
        );
    }
    // The low control has fewer requests than sockets, so overlap is
    // expected across connections, not necessarily within one connection.
    if inflight.is_some_and(|limit| limit <= connections) {
        assert!(
            src.peak_bodies.load(Relaxed) > 1,
            "no concurrent BODY requests"
        );
    } else if high_bdp || case == "pipeline" {
        assert!(peak > 1, "RTTs did not overlap");
    }
    if case == "backup" {
        assert!(hits >= src.missing.len());
    }
    if case == "tail" {
        assert!(src.delayed_hits.load(Relaxed) >= 2, "tail not hedged");
    }
    json!({"elapsed_ms":elapsed*1000.0,"mib_s":bytes as f64/MIB as f64/elapsed,"payload_bytes":bytes,
        "peak_cache_bytes":diag.peak_cache_bytes,"disk_bytes_read":diag.disk_bytes_read,
        "disk_bytes_written":diag.disk_bytes_written,"disk_write_ops":diag.disk_write_ops,
        "rtt_ms":rtt,"connections":connections,"peak_socket_depth":peak,"peak_pending_bodies":src.peak_bodies.load(Relaxed),"backup_requests":hits,
        "link_bytes_per_sec":if high_bdp { link_bps } else { 0 },
        "write_delay_ms":write_delay_ms,"primary_430":misses,
        "tail_requests":src.delayed_hits.load(Relaxed),"jobs":perf})
}

async fn timed(case: &str, full: bool) -> Value {
    timeout(
        Duration::from_secs(if full { 900 } else { 60 }),
        run(case, full, None),
    )
    .await
    .unwrap_or_else(|_| panic!("{case} did not complete"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn network_smoke() {
    for case in ["pipeline", "backup", "concurrent"] {
        println!("{case} {}", timed(case, false).await);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "manual release matrix"]
async fn network_matrix() {
    let full = std::env::var("NZB_BENCH_FULL").as_deref() == Ok("1");
    let rounds = std::env::var("NZB_BENCH_ROUNDS")
        .map(|s| s.parse::<usize>().unwrap())
        .unwrap_or(1);
    assert!((1..=31).contains(&rounds));
    let cases = std::env::var("NZB_BENCH_CASES").unwrap_or_else(|_| CASES.join(","));
    let mut report = json!({"full":full,"rounds":rounds,"cases":{}});
    let baseline = std::env::var_os("NZB_BENCH_BASE").map(|path| {
        let v: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(v["full"], full);
        v
    });
    let mut selected = cases
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .peekable();
    assert!(
        selected.peek().is_some(),
        "NZB_BENCH_CASES has no case names"
    );
    for case in selected {
        if LOCAL_CASES.contains(&case) {
            assert!(
                !full,
                "local comparison scenarios have fixed sizes, unset NZB_BENCH_FULL"
            );
        } else {
            assert!(CASES.contains(&case), "unknown case {case}");
        }
        let mut runs = Vec::new();
        for _ in 0..rounds {
            runs.push(timed(case, full).await);
        }
        runs.sort_by(|a, b| {
            a["elapsed_ms"]
                .as_f64()
                .unwrap()
                .total_cmp(&b["elapsed_ms"].as_f64().unwrap())
        });
        let median = &runs[rounds / 2];
        println!(
            "{case}: {} ms, {} MiB/s",
            median["elapsed_ms"], median["mib_s"]
        );
        let mut delta = json!({});
        if let Some(base) = &baseline {
            let old = &base["cases"][case]["median"];
            assert_eq!(
                old["payload_bytes"], median["payload_bytes"],
                "incompatible baseline for {case}"
            );
            for k in [
                "elapsed_ms",
                "mib_s",
                "peak_cache_bytes",
                "disk_bytes_read",
                "disk_bytes_written",
                "disk_write_ops",
            ] {
                let n = old[k].as_f64().unwrap();
                if n > 0.0 {
                    delta[k] = json!((median[k].as_f64().unwrap() / n - 1.0) * 100.0);
                }
            }
            println!("{case} percent changes: {delta}");
        }
        report["cases"][case] = json!({"median":median,"runs":runs,"delta_pct":delta});
    }
    if let Some(path) = std::env::var_os("NZB_BENCH_OUT") {
        let file = std::fs::File::create_new(path).unwrap();
        serde_json::to_writer_pretty(file, &report).unwrap();
    }
}

/// Manual paired measurement. Keep the same fixture and alternate the first
/// limit in each pair to reduce warm-up and ordering bias.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "manual release inflight sweep, 512 MiB per run"]
async fn inflight_sweep() {
    // BDP ~49 articles at 350 ms and 105 MiB/s. 32 is a window-limited
    // control. 256 vs 512 measures headroom on this link, not a universal cap.
    let sample = |limit| timeout(Duration::from_secs(180), run("inflight", true, Some(limit)));
    sample(256).await.unwrap();
    for limit in [32, 256, 512, 512, 256, 256, 512, 512, 256, 32] {
        let row = sample(limit).await.unwrap();
        println!(
            "limit={limit} mib_s={} peak_cache_bytes={} peak_socket_depth={} peak_pending_bodies={}",
            row["mib_s"], row["peak_cache_bytes"], row["peak_socket_depth"],row["peak_pending_bodies"]
        );
    }
}
