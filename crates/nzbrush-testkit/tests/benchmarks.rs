mod common;

use common::EngineTestHarness;
use nzbrush_core::config::PostProcessLevel;
use nzbrush_core::nzb::NzbMeta;
use nzbrush_core::par2::create_par2_set;
use nzbrush_testkit::fixtures::{
    build_nzb_for_files, build_nzb_from_paths_with_meta, file_segment_message_ids, sha256_hex,
};
use nzbrush_testkit::mock_nntp::MockNntpState;
use std::sync::Arc;
use tempfile::tempdir;

#[derive(Debug)]
struct BenchResult {
    scenario: &'static str,
    payload_bytes: usize,
    elapsed_ms: f64,
    effective_mb_per_sec: f64,
    peak_cache_bytes: usize,
    disk_bytes_written: u64,
    disk_write_ops: u64,
    disk_bytes_read: u64,
    retries: u64,
}

#[allow(clippy::too_many_arguments)]
async fn run_bench_scenario(
    scenario: &'static str,
    payload: &[u8],
    seg_size: usize,
    pipeline_depth: usize,
    connections: usize,
    direct_write: bool,
    rtt_ms: usize,
    with_par2_damage: bool,
) -> BenchResult {
    let src_dir = tempdir().unwrap();
    let data_path = src_dir.path().join("bench.bin");
    std::fs::write(&data_path, payload).unwrap();

    let (nzb_xml, articles) = if with_par2_damage {
        let par2_paths = create_par2_set(
            std::slice::from_ref(&data_path),
            src_dir.path(),
            "bench",
            65_536,
            &[(0, 2)],
        )
        .unwrap();
        build_nzb_from_paths_with_meta(
            "bench-job",
            std::iter::once(&data_path).chain(&par2_paths),
            seg_size,
            NzbMeta::default(),
            "alt.binaries.bench",
            1_700_000_000,
        )
    } else {
        build_nzb_for_files(
            "bench-job",
            &[("bench.bin", payload)],
            seg_size,
            NzbMeta::default(),
            "alt.binaries.bench",
            1_700_000_000,
        )
    };

    let st = Arc::new(MockNntpState::default());
    st.insert_articles(articles);
    st.rtt_ms.store(rtt_ms, std::sync::atomic::Ordering::SeqCst);

    if with_par2_damage {
        let first_mid = &file_segment_message_ids(&nzb_xml, "bench.bin")[0];
        st.articles.lock().remove(first_mid);
    }

    let pp = if with_par2_damage {
        PostProcessLevel::Repair
    } else {
        PostProcessLevel::Download
    };
    let h = EngineTestHarness::builder()
        .with_state(st)
        .server_name("bench")
        .connections(connections)
        .primary_server_cfg(|srv| srv.timeout_secs = 15)
        .articles_per_request(pipeline_depth)
        .direct_write(direct_write)
        .pp(pp)
        .configure(|cfg| cfg.article_cache_limit_bytes = 2 * 1024 * 1024)
        .build()
        .await;

    h.add_nzb("bench.nzb", &nzb_xml).await;

    let t0 = nzbrush_test_support::Stopwatch::start();

    h.run_until_idle().await;
    let elapsed = t0.elapsed();

    // Verify correctness BEFORE recording benchmark metrics (requirement!)
    let published = h.complete_dir().join("bench-job/bench.bin");
    let got = std::fs::read(&published).unwrap();
    assert_eq!(sha256_hex(&got), sha256_hex(payload));

    let diag = h.engine.diagnostics();
    h.shutdown();

    let secs = elapsed.as_secs_f64().max(0.0001);
    BenchResult {
        scenario,
        payload_bytes: payload.len(),
        elapsed_ms: secs * 1000.0,
        effective_mb_per_sec: (payload.len() as f64 / 1_048_576.0) / secs,
        peak_cache_bytes: diag.peak_cache_bytes,
        disk_bytes_written: diag.disk_bytes_written,
        disk_write_ops: diag.disk_write_ops,
        disk_bytes_read: diag.disk_bytes_read,
        retries: diag.total_retries,
    }
}

#[tokio::test]
async fn performance_and_resource_bounds_suite() {
    let payload_2mb: Vec<u8> = (0usize..(2 * 1024 * 1024))
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xFF) as u8)
        .collect();
    let payload_512k = &payload_2mb[..(512 * 1024)];

    let r_direct = run_bench_scenario(
        "2MiB_DirectWrite_P4_C4_0msRTT",
        &payload_2mb,
        65_536,
        4,
        4,
        true,
        0,
        false,
    )
    .await;

    let r_seq = run_bench_scenario(
        "2MiB_Sequential_P4_C4_0msRTT",
        &payload_2mb,
        65_536,
        4,
        4,
        false,
        0,
        false,
    )
    .await;

    // Make the injected delay dominate local filesystem noise and alternate
    // run order so that a single slow process scheduling interval cannot decide CI.
    let mut serial = Vec::new();
    let mut piped = Vec::new();
    for order in [[1, 4], [4, 1], [1, 4]] {
        for depth in order {
            let (name, results) = if depth == 1 {
                ("512KiB_RTT30ms_P1_C1", &mut serial)
            } else {
                ("512KiB_RTT30ms_P4_C4", &mut piped)
            };
            results.push(
                run_bench_scenario(name, payload_512k, 65_536, depth, depth, true, 30, false).await,
            );
        }
    }
    let median = |mut runs: Vec<BenchResult>| {
        runs.sort_by(|a, b| a.elapsed_ms.total_cmp(&b.elapsed_ms));
        runs.swap_remove(1)
    };
    let r_rtt_serial = median(serial);
    let r_rtt_pipe = median(piped);

    let r_par2 = run_bench_scenario(
        "512KiB_PAR2_DamagedRepair_InPlace",
        payload_512k,
        65_536,
        2,
        2,
        true,
        0,
        true,
    )
    .await;

    for r in [&r_direct, &r_seq, &r_rtt_serial, &r_rtt_pipe, &r_par2] {
        println!(
            "BENCH {:35} | {:>7} B | {:>7.2} ms | {:>7.2} MiB/s | peak_cache={:>8} B | disk_w={:>8} B ({} ops) | disk_r={:>8} B | retries={}",
            r.scenario,
            r.payload_bytes,
            r.elapsed_ms,
            r.effective_mb_per_sec,
            r.peak_cache_bytes,
            r.disk_bytes_written,
            r.disk_write_ops,
            r.disk_bytes_read,
            r.retries,
        );
    }

    // Quality assertions:
    // 1. Pipelined + multi-connection beats serial under RTT!
    assert!(
        r_rtt_pipe.elapsed_ms < r_rtt_serial.elapsed_ms,
        "Pipelined/concurrent ({:.1}ms) should beat serial ({:.1}ms) under RTT",
        r_rtt_pipe.elapsed_ms,
        r_rtt_serial.elapsed_ms
    );
    // 2. Cache peak stays bounded near configured limit (2 MiB + single article slack)
    assert!(r_direct.peak_cache_bytes <= 3 * 1024 * 1024);
    // 3. Zero unintended retries on healthy runs
    assert_eq!(r_direct.retries, 0);
}
