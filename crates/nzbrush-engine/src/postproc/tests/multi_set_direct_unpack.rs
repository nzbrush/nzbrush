use super::*;
use crate::engine::{AddJobOptions, NzbEngine};
use nzbrush_core::archive::{create_rar5_volumes, DirectUnpacker};
use nzbrush_core::config::ServerConfig;
use nzbrush_core::par2::create_par2_set;
use nzbrush_core::sorting::collect_files_recursive;
use nzbrush_core::state::HistoryRecord;
use nzbrush_core::yenc::encode_yenc;
use nzbrush_nntp::protocol::dot_stuff_body;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

fn make_deterministic_payload(len: usize, seed: u64) -> Vec<u8> {
    let mut s = seed ^ 0x9E37_79B9_7F4A_7C15;
    (0..len)
        .map(|_| {
            s = s
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (s >> 33) as u8
        })
        .collect()
}

/// Pure FIPS 180-4 SHA-256 digest for exact payload equivalence verification.
fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (st, add) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *st = st.wrapping_add(add);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn snapshot_dir_sha256(root: &Path) -> BTreeMap<String, [u8; 32]> {
    let mut out = BTreeMap::new();
    for p in collect_files_recursive(root).unwrap() {
        let rel = p
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        out.insert(rel, sha256_bytes(&std::fs::read(&p).unwrap()));
    }
    out
}

/// Build multi-segment yEnc articles and an NZB XML document for a list of on-disk files.
fn build_nzb_and_yenc_articles(
    tag: &str,
    files: &[(String, PathBuf)],
    max_seg_bytes: usize,
    missing_mids: &HashSet<String>,
) -> (String, HashMap<String, Vec<u8>>) {
    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut nzb = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n",
    );
    for (fidx, (fname, fpath)) in files.iter().enumerate() {
        let data = std::fs::read(fpath).unwrap();
        let total_len = data.len().max(1);
        let seg_size = max_seg_bytes.max(1024);
        let chunks: Vec<&[u8]> = if data.is_empty() {
            vec![&[]]
        } else {
            data.chunks(seg_size).collect()
        };
        let total_parts = chunks.len() as u32;
        nzb.push_str(&format!(
            "  <file poster=\"test@nzbrush\" date=\"1700000000\" subject=\"{tag} - &quot;{fname}&quot; yEnc (1/{total_parts})\">\n    <groups><group>alt.binaries.test</group></groups>\n    <segments>\n"
        ));
        let mut offset = 0usize;
        for (pidx, chunk) in chunks.iter().enumerate() {
            let part_no = (pidx + 1) as u32;
            let mid = format!("{tag}-f{fidx}-p{part_no}@multiset.test");
            let bracket_mid = format!("<{mid}>");
            let begin_1 = (offset + 1) as u64;
            let end_1 = (offset + chunk.len()) as u64;
            let encoded = encode_yenc(
                chunk,
                fname,
                128,
                Some((
                    part_no,
                    total_parts,
                    begin_1,
                    end_1,
                    total_len as u64,
                    Some(crc32fast::hash(chunk)),
                )),
            );
            if !missing_mids.contains(&bracket_mid) && !missing_mids.contains(&mid) {
                bodies.insert(bracket_mid, encoded);
            }
            nzb.push_str(&format!(
                "      <segment bytes=\"{}\" number=\"{part_no}\">{mid}</segment>\n",
                chunk.len().max(1)
            ));
            offset += chunk.len();
        }
        nzb.push_str("    </segments>\n  </file>\n");
    }
    nzb.push_str("</nzb>\n");
    (nzb, bodies)
}

async fn spawn_mock_nntp_server(
    bodies: Arc<HashMap<String, Vec<u8>>>,
    gated_mid: Option<(String, Arc<AtomicBool>)>,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            let bmap = Arc::clone(&bodies);
            let gate_cfg = gated_mid.clone();
            tokio::spawn(async move {
                let (r, mut w) = sock.into_split();
                let mut reader = BufReader::new(r);
                let _ = w.write_all(b"200 mock nntp ready\r\n").await;
                let mut line = String::new();
                loop {
                    line.clear();
                    let Ok(n) = reader.read_line(&mut line).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let cmd = line.trim();
                    if cmd.eq_ignore_ascii_case("QUIT") {
                        let _ = w.write_all(b"205 bye\r\n").await;
                        break;
                    }
                    if cmd.eq_ignore_ascii_case("CAPABILITIES") {
                        let _ = w
                            .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\n.\r\n")
                            .await;
                        let _ = w.flush().await;
                        continue;
                    }
                    if let Some(rest) = cmd
                        .strip_prefix("GROUP ")
                        .or_else(|| cmd.strip_prefix("group "))
                    {
                        let grp = rest.trim();
                        let _ = w.write_all(format!("211 1 1 1 {grp}\r\n").as_bytes()).await;
                        let _ = w.flush().await;
                        continue;
                    }
                    if let Some(mid_raw) = cmd
                        .strip_prefix("BODY ")
                        .or_else(|| cmd.strip_prefix("body "))
                        .or_else(|| cmd.strip_prefix("ARTICLE "))
                        .or_else(|| cmd.strip_prefix("article "))
                    {
                        let mid = mid_raw.trim();
                        if let Some((ref target_mid, ref gate)) = gate_cfg {
                            if mid == target_mid {
                                while !gate.load(Ordering::Acquire) {
                                    tokio::time::sleep(Duration::from_millis(10)).await;
                                }
                            }
                        }
                        if let Some(raw) = bmap.get(mid) {
                            let code = if cmd.len() >= 7
                                && cmd.as_bytes()[..7].eq_ignore_ascii_case(b"ARTICLE")
                            {
                                "220"
                            } else {
                                "222"
                            };
                            let mut resp = format!("{code} 0 {mid}\r\n").into_bytes();
                            if code == "220" {
                                resp.extend_from_slice(
                                    format!("Message-ID: {mid}\r\n\r\n").as_bytes(),
                                );
                            }
                            resp.extend_from_slice(&dot_stuff_body(raw));
                            let _ = w.write_all(&resp).await;
                            let _ = w.flush().await;
                        } else {
                            let _ = w.write_all(b"430 No such article\r\n").await;
                            let _ = w.flush().await;
                        }
                    } else {
                        let _ = w.write_all(b"500 Unknown command\r\n").await;
                        let _ = w.flush().await;
                    }
                }
            });
        }
    });
    (port, handle)
}

async fn await_job_history(eng: &NzbEngine, nzo_id: &str, timeout_secs: u64) -> HistoryRecord {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    while Instant::now() < deadline {
        let hist = eng.list_history(false, false, None, None).unwrap();
        if let Some(h) = hist.into_iter().find(|h| h.nzo_id == nzo_id) {
            return h;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let job_state = eng.get_job(nzo_id).ok().flatten();
    panic!("timed out waiting for job {nzo_id} in history; active state: {job_state:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clean_multi_set_season_pack_full_reuse_e2e() {
    assert_eq!(
        sha256_bytes(b"abc"),
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ]
    );
    let tmp = tempfile::tempdir().unwrap();
    let build_dir = tmp.path().join("build");
    std::fs::create_dir_all(&build_dir).unwrap();

    let ep1 = make_deterministic_payload(96 * 1024, 101);
    let ep2 = make_deterministic_payload(104 * 1024, 202);
    let ep3 = make_deterministic_payload(88 * 1024, 303);

    let set1 = create_rar5_volumes(
        &[("Show.S01E01.mkv", ep1.as_slice())],
        &build_dir,
        &["S01E01.part1.rar".into(), "S01E01.part2.rar".into()],
        true,
        Some("season-pw-2026"),
    )
    .unwrap();
    let set2 = create_rar5_volumes(
        &[("Show.S01E02.mkv", ep2.as_slice())],
        &build_dir,
        &["S01E02.part1.rar".into(), "S01E02.part2.rar".into()],
        true,
        Some("season-pw-2026"),
    )
    .unwrap();
    let set3 = create_rar5_volumes(
        &[("Show.S01E03.mkv", ep3.as_slice())],
        &build_dir,
        &["S01E03.part1.rar".into(), "S01E03.part2.rar".into()],
        true,
        Some("season-pw-2026"),
    )
    .unwrap();

    let mut all_files = Vec::new();
    for p in set1.into_iter().chain(set2).chain(set3) {
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        all_files.push((name, p));
    }
    let (nzb, bodies) =
        build_nzb_and_yenc_articles("season_full", &all_files, 32 * 1024, &HashSet::new());
    let (port, srv) = spawn_mock_nntp_server(Arc::new(bodies), None).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.direct_unpack = true;
    cfg.direct_write = true;
    cfg.deobfuscate_final_filenames = false;
    cfg.servers = vec![ServerConfig {
        name: "sim".into(),
        display_name: "sim".into(),
        host: "127.0.0.1".into(),
        port,
        connections: 4,
        priority: 0,
        enabled: true,
        timeout_secs: 10,
        ..Default::default()
    }];

    let eng = NzbEngine::new(cfg).unwrap();
    let loops = eng.spawn_background_loops();
    let add = eng
        .add_nzb_bytes(
            "Show.S01.nzb",
            nzb.as_bytes(),
            AddJobOptions {
                name: Some("Show.S01".into()),
                password: Some("season-pw-2026".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();
    let hist = await_job_history(&eng, &nzo_id, 20).await;
    assert_eq!(
        hist.status, "Completed",
        "fail_message={}",
        hist.fail_message
    );

    // Verify all 6 volumes across all 3 independent RAR sets were fed during download!
    let fed_orders: Vec<usize> = eng
        .direct_unpack_fed_log
        .lock()
        .iter()
        .filter(|(id, _)| id == &nzo_id)
        .map(|(_, ord)| *ord)
        .collect();
    assert_eq!(fed_orders, vec![0, 1, 2, 3, 4, 5]);

    // Verify postproc took `FullReuse` (zero re-extraction, near-zero `unpack_ms`, fast dir rename).
    let unpack_stage = hist
        .stage_log
        .iter()
        .find(|s| s.name == "Unpack")
        .expect("Unpack stage log");
    assert!(
        unpack_stage
            .actions
            .iter()
            .any(|a| a.contains("Direct Unpack completed (3 file(s) extracted)")),
        "expected FullReuse Direct Unpack action, got: {:?}",
        unpack_stage.actions
    );
    assert!(
        !unpack_stage
            .actions
            .iter()
            .any(|a| a.starts_with("Unpacked ")),
        "FullReuse must not re-extract any archive set in postproc: {:?}",
        unpack_stage.actions
    );
    let perf = hist.perf_telemetry.as_ref().expect("perf_telemetry");
    assert!(
        perf.unpack_ms <= 50,
        "expected near-zero unpack_ms on FullReuse, got {} ms",
        perf.unpack_ms
    );
    assert_eq!(
        perf.publish_method.as_deref(),
        Some("direct_unpack_dir_rename")
    );

    let final_dir = PathBuf::from(&hist.storage);
    let actual_hashes = snapshot_dir_sha256(&final_dir);
    let expected_hashes = BTreeMap::from([
        ("Show.S01E01.mkv".to_string(), sha256_bytes(&ep1)),
        ("Show.S01E02.mkv".to_string(), sha256_bytes(&ep2)),
        ("Show.S01E03.mkv".to_string(), sha256_bytes(&ep3)),
    ]);
    assert_eq!(actual_hashes, expected_hashes);

    loops.abort_all();
    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partial_set_failure_plus_par2_repair_partial_reuse_e2e() {
    let tmp = tempfile::tempdir().unwrap();

    // Test both Set B damaged (Set A reused) AND Set A damaged (file-scoped abort on Set A, Set B reused)!
    for (case_tag, broken_vol_name, expected_reused_ep) in [
        ("set_b_repaired", "S01E02.part2.rar", "S01E01.part1.rar"),
        ("set_a_repaired", "S01E01.part2.rar", "S01E02.part1.rar"),
    ] {
        let build_dir = tmp.path().join(format!("build_{case_tag}"));
        std::fs::create_dir_all(&build_dir).unwrap();

        let ep1 = make_deterministic_payload(80 * 1024, 411);
        let ep2 = make_deterministic_payload(84 * 1024, 522);

        let set1 = create_rar5_volumes(
            &[("Show.S01E01.mkv", ep1.as_slice())],
            &build_dir,
            &["S01E01.part1.rar".into(), "S01E01.part2.rar".into()],
            true,
            None,
        )
        .unwrap();
        let set2 = create_rar5_volumes(
            &[("Show.S01E02.mkv", ep2.as_slice())],
            &build_dir,
            &["S01E02.part1.rar".into(), "S01E02.part2.rar".into()],
            true,
            None,
        )
        .unwrap();

        let mut protected_vols = Vec::new();
        protected_vols.extend(set1.iter().cloned());
        protected_vols.extend(set2.iter().cloned());
        let par2_files =
            create_par2_set(&protected_vols, &build_dir, "season", 4096, &[(0, 6)]).unwrap();

        let mut nzb_entries: Vec<(String, PathBuf)> = Vec::new();
        let mut broken_fidx = None;
        for p in protected_vols.into_iter().chain(par2_files) {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            if name == broken_vol_name {
                broken_fidx = Some(nzb_entries.len());
            }
            nzb_entries.push((name, p));
        }
        let broken_idx = broken_fidx.expect("broken volume index");
        let missing_mid = format!("<{case_tag}-f{broken_idx}-p2@multiset.test>");
        let mut missing_set = HashSet::new();
        missing_set.insert(missing_mid);

        let (nzb, bodies) =
            build_nzb_and_yenc_articles(case_tag, &nzb_entries, 16 * 1024, &missing_set);
        let (port, srv) = spawn_mock_nntp_server(Arc::new(bodies), None).await;

        let mut cfg = Config::with_base_dir(tmp.path().join(format!("data_{case_tag}")));
        cfg.direct_unpack = true;
        cfg.direct_write = true;
        cfg.deobfuscate_final_filenames = false;
        cfg.servers = vec![ServerConfig {
            name: "sim".into(),
            display_name: "sim".into(),
            host: "127.0.0.1".into(),
            port,
            connections: 2,
            priority: 0,
            enabled: true,
            timeout_secs: 10,
            ..Default::default()
        }];

        let eng = NzbEngine::new(cfg).unwrap();
        let loops = eng.spawn_background_loops();
        let add = eng
            .add_nzb_bytes(
                &format!("{case_tag}.nzb"),
                nzb.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Show.{case_tag}")),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();
        let hist = await_job_history(&eng, &nzo_id, 20).await;
        assert_eq!(
            hist.status, "Completed",
            "{case_tag} failed: {}",
            hist.fail_message
        );

        let repair_stage = hist
            .stage_log
            .iter()
            .find(|s| s.name == "Repair")
            .expect("Repair stage log");
        assert!(
            repair_stage
                .actions
                .iter()
                .any(|a| a.contains("Repaired") || a.contains("repaired")),
            "{case_tag}: expected PAR2 repair action, got: {:?}",
            repair_stage.actions
        );

        let unpack_stage = hist
            .stage_log
            .iter()
            .find(|s| s.name == "Unpack")
            .expect("Unpack stage log");
        let expected_reuse_msg =
            format!("Direct Unpack reused for {expected_reused_ep}: 1 file(s)");
        assert!(
            unpack_stage
                .actions
                .iter()
                .any(|a| a.contains(&expected_reuse_msg)),
            "{case_tag}: expected PartialReuse for {expected_reused_ep}, got: {:?}",
            unpack_stage.actions
        );
        let fresh_unpacked_count = unpack_stage
            .actions
            .iter()
            .filter(|a| a.starts_with("Unpacked "))
            .count();
        assert_eq!(
            fresh_unpacked_count, 1,
            "{case_tag}: expected ONLY the 1 repaired set to be unpacked in postproc, got: {:?}",
            unpack_stage.actions
        );

        let final_dir = PathBuf::from(&hist.storage);
        let actual_hashes = snapshot_dir_sha256(&final_dir);
        let expected_hashes = BTreeMap::from([
            ("Show.S01E01.mkv".to_string(), sha256_bytes(&ep1)),
            ("Show.S01E02.mkv".to_string(), sha256_bytes(&ep2)),
        ]);
        assert_eq!(actual_hashes, expected_hashes, "{case_tag}");

        loops.abort_all();
        srv.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn par2_silent_repair_of_already_direct_unpacked_set_invalidates_only_repaired_set() {
    let tmp = tempfile::tempdir().unwrap();
    let nzb_files = [
        "S01E01.part1.rar",
        "S01E01.part2.rar",
        "S01E02.part1.rar",
        "S01E02.part2.rar",
        "season.par2",
        "season.vol00+04.par2",
    ];
    let (mut cfg, store, mut job) = make_postproc_test_env(
        &tmp.path().join("silent_invalidation"),
        "silent_inv",
        &nzb_files,
    );
    cfg.deobfuscate_final_filenames = false;

    let ep1 = make_deterministic_payload(64 * 1024, 701);
    let ep2 = make_deterministic_payload(72 * 1024, 802);

    let set_a = create_rar5_volumes(
        &[("ep1.mkv", ep1.as_slice())],
        &job.work_dir,
        &["S01E01.part1.rar".into(), "S01E01.part2.rar".into()],
        false,
        None,
    )
    .unwrap();
    let set_b = create_rar5_volumes(
        &[("ep2.mkv", ep2.as_slice())],
        &job.work_dir,
        &["S01E02.part1.rar".into(), "S01E02.part2.rar".into()],
        false,
        None,
    )
    .unwrap();

    let mut all_rar_vols = Vec::new();
    all_rar_vols.extend(set_a.iter().cloned());
    all_rar_vols.extend(set_b.iter().cloned());
    create_par2_set(&all_rar_vols, &job.work_dir, "season", 4096, &[(0, 4)]).unwrap();

    // Simulate DirectUnpacker having unpacked BOTH Set A (inline slot 0) and Set B (`.du_set_1`)
    // before postproc PAR2 discovers & silently repairs damage on Set A's volume 2!
    let unpack_staging = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
    let mut du = DirectUnpacker::new(unpack_staging.clone(), false);
    for v in &all_rar_vols {
        assert!(du.feed_volume(v).unwrap());
    }
    let du_rep = du
        .finish_preserving_set_slots()
        .expect("multi-set DirectUnpacker must commit slots");

    // Overwrite Set A's staged output with stale garbage to prove invalidation deletes & re-extracts
    // Set A, while recording Set B's staged file inode to prove Set B is reused in O(1) without
    // re-extracting!
    let staged_ep1 = unpack_staging.join("ep1.mkv");
    let staged_ep2 = unpack_staging.join(".du_set_1").join("ep2.mkv");
    assert!(staged_ep1.is_file() && staged_ep2.is_file());
    std::fs::write(&staged_ep1, b"STALE-PRE-REPAIR-SET-A-PAYLOAD").unwrap();
    #[cfg(unix)]
    let set_b_staged_ino = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&staged_ep2).unwrap().ino()
    };

    // Corrupt 1 slice in `S01E01.part2.rar` (Set A) while leaving Set B 100% untouched.
    let mut dmg = std::fs::read(&set_a[1]).unwrap();
    let dmg_end = 8192.min(dmg.len());
    for b in &mut dmg[4096..dmg_end] {
        *b ^= 0xAA;
    }
    std::fs::write(&set_a[1], &dmg).unwrap();
    mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

    let res = run_post_processing(
        &cfg,
        &store,
        &mut job,
        "alt.binaries.test",
        1,
        10,
        (ep1.len() + ep2.len()) as u64,
        None,
        Some(du_rep),
        None,
        &NoopPar2Fetcher,
        &FaultInjector::new(),
        Arc::new(AtomicBool::new(false)),
    )
    .await
    .unwrap();

    match res {
        PostProcResult::Completed {
            final_dir,
            par2_repair,
            used_direct_unpack,
            ..
        } => {
            assert!(
                used_direct_unpack,
                "untouched Set B must still be reused via PartialReuse"
            );
            assert_eq!(par2_repair.len(), 1);
            assert!(par2_repair[0].repaired_slices > 0);
            assert_eq!(
                par2_repair[0].repaired_files,
                vec!["S01E01.part2.rar".to_string()]
            );

            let unpack_stage = job
                .stage_log
                .iter()
                .find(|s| s.name == "Unpack")
                .expect("Unpack stage");
            assert!(
                unpack_stage
                    .actions
                    .iter()
                    .any(|a| a.contains("Direct Unpack reused for S01E02.part1.rar: 1 file(s)")),
                "Set B must be reused: {:?}",
                unpack_stage.actions
            );
            assert_eq!(
                unpack_stage
                    .actions
                    .iter()
                    .filter(|a| a.starts_with("Unpacked "))
                    .count(),
                1,
                "Set A must be freshly re-extracted after PAR2 repair: {:?}",
                unpack_stage.actions
            );

            assert_eq!(
                sha256_bytes(&std::fs::read(final_dir.join("ep1.mkv")).unwrap()),
                sha256_bytes(&ep1),
                "repaired Set A must publish freshly extracted bytes, never stale DirectUnpack slot"
            );
            assert_eq!(
                sha256_bytes(&std::fs::read(final_dir.join("ep2.mkv")).unwrap()),
                sha256_bytes(&ep2)
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let final_ep2_ino = std::fs::metadata(final_dir.join("ep2.mkv")).unwrap().ino();
                assert_eq!(
                    final_ep2_ino, set_b_staged_ino,
                    "reused Set B file must preserve its original DirectUnpack inode without re-extraction"
                );
            }
        }
        other => panic!("expected Completed, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_set_filename_collision_equivalence_direct_unpack_on_vs_off() {
    let tmp = tempfile::tempdir().unwrap();

    // Subtest 1: Set A (intact), Set B (damaged -> repaired by PAR2!), and Set C (intact) all
    // contain `sub/readme.nfo` under `flat_unpack = true` (`PartialReuse`).
    // Subtest 2: Reverse NZB arrival order (`Z_Set` downloaded before `A_Set` and `M_Set`, all
    // intact -> `FullReuse`) where all 3 contain `sub/readme.nfo` under `flat_unpack = true`.
    for (scenario, stems, damage_middle_set) in [
        (
            "partial_reuse_collision",
            ["S01E01", "S01E02", "S01E03"],
            true,
        ),
        (
            "reverse_order_full_reuse_collision",
            ["Z_Third", "M_Second", "A_First"],
            false,
        ),
    ] {
        let build_dir = tmp.path().join(format!("build_{scenario}"));
        std::fs::create_dir_all(&build_dir).unwrap();

        let nfo_0 = format!("release-notes-from-{}-0", stems[0]).into_bytes();
        let nfo_1 = format!("release-notes-from-{}-1-longer", stems[1]).into_bytes();
        let nfo_2 = format!("release-notes-from-{}-2-longest", stems[2]).into_bytes();
        let ep_0 = make_deterministic_payload(68 * 1024, 901);
        let ep_1 = make_deterministic_payload(74 * 1024, 902);
        let ep_2 = make_deterministic_payload(66 * 1024, 903);

        let set0 = create_rar5_volumes(
            &[
                ("sub_a/readme.nfo", nfo_0.as_slice()),
                (&format!("{}.bin", stems[0]), ep_0.as_slice()),
            ],
            &build_dir,
            &[
                format!("{}.part1.rar", stems[0]),
                format!("{}.part2.rar", stems[0]),
            ],
            true,
            None,
        )
        .unwrap();
        let set1 = create_rar5_volumes(
            &[
                ("sub_b/readme.nfo", nfo_1.as_slice()),
                (&format!("{}.bin", stems[1]), ep_1.as_slice()),
            ],
            &build_dir,
            &[
                format!("{}.part1.rar", stems[1]),
                format!("{}.part2.rar", stems[1]),
            ],
            true,
            None,
        )
        .unwrap();
        let set2 = create_rar5_volumes(
            &[
                ("sub_c/readme.nfo", nfo_2.as_slice()),
                (&format!("{}.bin", stems[2]), ep_2.as_slice()),
            ],
            &build_dir,
            &[
                format!("{}.part1.rar", stems[2]),
                format!("{}.part2.rar", stems[2]),
            ],
            true,
            None,
        )
        .unwrap();

        let mut rar_vols = Vec::new();
        rar_vols.extend(set0);
        rar_vols.extend(set1);
        rar_vols.extend(set2);
        let par2_files = create_par2_set(&rar_vols, &build_dir, "pack", 4096, &[(0, 6)]).unwrap();

        let broken_name = format!("{}.part2.rar", stems[1]);
        let mut entries = Vec::new();
        let mut broken_idx = None;
        for p in rar_vols.into_iter().chain(par2_files) {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            if damage_middle_set && name == broken_name {
                broken_idx = Some(entries.len());
            }
            entries.push((name, p));
        }
        let mut missing_set = HashSet::new();
        if let Some(bidx) = broken_idx {
            missing_set.insert(format!("<{scenario}-f{bidx}-p2@multiset.test>"));
        }

        let (nzb, bodies) =
            build_nzb_and_yenc_articles(scenario, &entries, 16 * 1024, &missing_set);
        let bodies_arc = Arc::new(bodies);

        let mut snapshots = Vec::new();
        for direct_unpack in [false, true] {
            let (port, srv) = spawn_mock_nntp_server(Arc::clone(&bodies_arc), None).await;
            let run_dir = tmp
                .path()
                .join(format!("run_{scenario}_du_{direct_unpack}"));
            let mut cfg = Config::with_base_dir(&run_dir);
            cfg.direct_unpack = direct_unpack;
            cfg.direct_write = true;
            cfg.flat_unpack = true;
            cfg.deobfuscate_final_filenames = false;
            cfg.servers = vec![ServerConfig {
                name: "sim".into(),
                display_name: "sim".into(),
                host: "127.0.0.1".into(),
                port,
                connections: 2,
                priority: 0,
                enabled: true,
                timeout_secs: 10,
                ..Default::default()
            }];

            let eng = NzbEngine::new(cfg).unwrap();
            let loops = eng.spawn_background_loops();
            let add = eng
                .add_nzb_bytes(
                    &format!("{scenario}.nzb"),
                    nzb.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("Collision.{scenario}")),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let hist = await_job_history(&eng, &add.nzo_ids[0], 20).await;
            assert_eq!(
                hist.status, "Completed",
                "{scenario} (du={direct_unpack}) failed: {}",
                hist.fail_message
            );
            let final_dir = PathBuf::from(&hist.storage);
            snapshots.push(snapshot_dir_sha256(&final_dir));
            loops.abort_all();
            srv.abort();
        }

        let off_snap = &snapshots[0];
        let on_snap = &snapshots[1];
        assert_eq!(
            on_snap, off_snap,
            "{scenario}: DirectUnpack ON output filenames and SHA-256 digests MUST match DirectUnpack OFF byte-for-byte"
        );
        assert!(off_snap.contains_key("readme.nfo"));
        assert!(off_snap.contains_key("readme(1).nfo"));
        assert!(off_snap.contains_key("readme(2).nfo"));
        assert_eq!(off_snap.len(), 6);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pause_and_resume_mid_season_pack_full_reuse_e2e() {
    let tmp = tempfile::tempdir().unwrap();
    let build_dir = tmp.path().join("build_pause");
    std::fs::create_dir_all(&build_dir).unwrap();

    let ep1 = make_deterministic_payload(96 * 1024, 1111);
    let ep2 = make_deterministic_payload(192 * 1024, 2222);
    let ep3 = make_deterministic_payload(92 * 1024, 3333);

    let set_a = create_rar5_volumes(
        &[("Show.S01E01.mkv", ep1.as_slice())],
        &build_dir,
        &["S01E01.part1.rar".into(), "S01E01.part2.rar".into()],
        false,
        None,
    )
    .unwrap();
    let set_b = create_rar5_volumes(
        &[("Show.S01E02.mkv", ep2.as_slice())],
        &build_dir,
        &[
            "S01E02.part1.rar".into(),
            "S01E02.part2.rar".into(),
            "S01E02.part3.rar".into(),
        ],
        false,
        None,
    )
    .unwrap();
    let set_c = create_rar5_volumes(
        &[("Show.S01E03.mkv", ep3.as_slice())],
        &build_dir,
        &["S01E03.part1.rar".into(), "S01E03.part2.rar".into()],
        false,
        None,
    )
    .unwrap();

    let mut entries = Vec::new();
    let mut set_b_vol2_idx = None;
    for p in set_a.into_iter().chain(set_b).chain(set_c) {
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if name == "S01E02.part2.rar" {
            set_b_vol2_idx = Some(entries.len());
        }
        entries.push((name, p));
    }
    let gated_fidx = set_b_vol2_idx.expect("S01E02.part2.rar index");
    let gated_mid = format!("<pause_pack-f{gated_fidx}-p1@multiset.test>");
    let gate_open = Arc::new(AtomicBool::new(false));

    // 1 segment per volume so gating `S01E02.part2.rar` deterministically pauses right after Set A
    // completed and Set B unpacked volume 1 of 3!
    let (nzb, bodies) =
        build_nzb_and_yenc_articles("pause_pack", &entries, 512 * 1024, &HashSet::new());
    let (port, srv) =
        spawn_mock_nntp_server(Arc::new(bodies), Some((gated_mid, Arc::clone(&gate_open)))).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("data_pause"));
    cfg.direct_unpack = true;
    cfg.direct_write = true;
    cfg.deobfuscate_final_filenames = false;
    cfg.articles_per_request = 1;
    cfg.servers = vec![ServerConfig {
        name: "sim".into(),
        display_name: "sim".into(),
        host: "127.0.0.1".into(),
        port,
        connections: 1,
        priority: 0,
        enabled: true,
        timeout_secs: 10,
        ..Default::default()
    }];

    let eng = NzbEngine::new(cfg).unwrap();
    let add = eng
        .add_nzb_bytes(
            "SeasonPause.nzb",
            nzb.as_bytes(),
            AddJobOptions {
                name: Some("Show.Season.Pause".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();
    let job_rec = eng.get_job(&nzo_id).unwrap().unwrap();
    let unpack_dir = job_rec.work_dir.join(format!("_UNPACK_{nzo_id}"));
    let staged_ep1 = unpack_dir.join("Show.S01E01.mkv");
    let staged_ep2_slot = unpack_dir.join(".du_set_1").join("Show.S01E02.mkv");

    let loops = eng.spawn_background_loops();

    // Wait until Set A has finished unpacking AND Set B has unpacked volume 1 of 3 into `.du_set_1/`.
    let wait_du = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_du {
        let ep1_ready = std::fs::metadata(&staged_ep1)
            .map(|m| m.len() == ep1.len() as u64)
            .unwrap_or(false);
        let ep2_partial = std::fs::metadata(&staged_ep2_slot)
            .map(|m| m.len() > 0 && m.len() < ep2.len() as u64)
            .unwrap_or(false);
        if ep1_ready && ep2_partial {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(
        std::fs::metadata(&staged_ep1).map(|m| m.len()).unwrap_or(0),
        ep1.len() as u64,
        "Set A must be 100% unpacked before pause"
    );
    let ep2_paused_len = std::fs::metadata(&staged_ep2_slot)
        .map(|m| m.len())
        .unwrap_or(0);
    assert!(
        ep2_paused_len > 0 && ep2_paused_len < ep2.len() as u64,
        "Set B must have partial volume 1 unpacked in .du_set_1 before pause (got {ep2_paused_len})"
    );

    assert!(eng.pause_job(&nzo_id).unwrap());
    gate_open.store(true, Ordering::Release);

    let wait_paused = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_paused {
        if let Ok(Some(j)) = eng.get_job(&nzo_id) {
            if j.status == JobStatus::Paused
                && j.recovered_segments >= 3
                && eng.direct_unpack_progress(&nzo_id).is_none()
            {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        staged_ep1.is_file() && staged_ep2_slot.is_file(),
        "paused multi-set DirectUnpacker must retain completed Set A and partial Set B (.du_set_1) on disk"
    );

    // Resume and verify FullReuse + exact SHA-256 across all 3 episodes without re-feeding prior volumes!
    assert!(eng.resume_job(&nzo_id).unwrap());
    let hist = await_job_history(&eng, &nzo_id, 20).await;
    assert_eq!(
        hist.status, "Completed",
        "fail_message={}",
        hist.fail_message
    );

    let fed_orders: Vec<usize> = eng
        .direct_unpack_fed_log
        .lock()
        .iter()
        .filter(|(id, _)| id == &nzo_id)
        .map(|(_, ord)| *ord)
        .collect();
    assert_eq!(
        fed_orders,
        vec![0, 1, 2, 3, 4, 5, 6],
        "each volume across pause->resume must be fed exactly once"
    );

    let unpack_stage = hist
        .stage_log
        .iter()
        .find(|s| s.name == "Unpack")
        .expect("Unpack stage");
    assert!(
        unpack_stage
            .actions
            .iter()
            .any(|a| a.contains("Direct Unpack completed (3 file(s) extracted)")),
        "resumed multi-set job must take FullReuse: {:?}",
        unpack_stage.actions
    );
    let perf = hist.perf_telemetry.as_ref().expect("perf_telemetry");
    assert_eq!(
        perf.publish_method.as_deref(),
        Some("direct_unpack_dir_rename")
    );

    let final_dir = PathBuf::from(&hist.storage);
    let actual_hashes = snapshot_dir_sha256(&final_dir);
    let expected_hashes = BTreeMap::from([
        ("Show.S01E01.mkv".to_string(), sha256_bytes(&ep1)),
        ("Show.S01E02.mkv".to_string(), sha256_bytes(&ep2)),
        ("Show.S01E03.mkv".to_string(), sha256_bytes(&ep3)),
    ]);
    assert_eq!(actual_hashes, expected_hashes);

    loops.abort_all();
    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_rar_and_zip_plus_intra_and_cross_set_collision_equivalence() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Mixed RAR5 + Subs.zip: Set A unpacks during download via DirectUnpacker, `Subs.zip`
    //    unpacks in postproc via `PartialReuse` without re-extracting Set A!
    {
        let build_dir = tmp.path().join("build_mixed_zip");
        std::fs::create_dir_all(&build_dir).unwrap();
        let ep1 = make_deterministic_payload(72 * 1024, 5151);
        let srt = b"1\n00:00:01,000 --> 00:00:03,000\nHello multi-set Direct Unpack!\n";

        let set_a = create_rar5_volumes(
            &[("Show.S01E01.mkv", ep1.as_slice())],
            &build_dir,
            &["S01E01.part1.rar".into(), "S01E01.part2.rar".into()],
            false,
            None,
        )
        .unwrap();
        let zip_path = build_dir.join("Subs.zip");
        std::fs::write(
            &zip_path,
            build_stored_zip_bytes(&[("Show.S01E01.srt", srt)]),
        )
        .unwrap();

        let entries = vec![
            ("S01E01.part1.rar".to_string(), set_a[0].clone()),
            ("S01E01.part2.rar".to_string(), set_a[1].clone()),
            ("Subs.zip".to_string(), zip_path),
        ];
        let (nzb, bodies) =
            build_nzb_and_yenc_articles("mixed_zip", &entries, 32 * 1024, &HashSet::new());
        let (port, srv) = spawn_mock_nntp_server(Arc::new(bodies), None).await;

        let mut cfg = Config::with_base_dir(tmp.path().join("data_mixed_zip"));
        cfg.direct_unpack = true;
        cfg.direct_write = true;
        cfg.deobfuscate_final_filenames = false;
        cfg.servers = vec![ServerConfig {
            name: "sim".into(),
            display_name: "sim".into(),
            host: "127.0.0.1".into(),
            port,
            connections: 2,
            priority: 0,
            enabled: true,
            timeout_secs: 10,
            ..Default::default()
        }];

        let eng = NzbEngine::new(cfg).unwrap();
        let loops = eng.spawn_background_loops();
        let add = eng
            .add_nzb_bytes(
                "MixedZip.nzb",
                nzb.as_bytes(),
                AddJobOptions {
                    name: Some("Show.MixedZip".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let hist = await_job_history(&eng, &add.nzo_ids[0], 20).await;
        assert_eq!(
            hist.status, "Completed",
            "fail_message={}",
            hist.fail_message
        );

        let unpack_stage = hist
            .stage_log
            .iter()
            .find(|s| s.name == "Unpack")
            .expect("Unpack stage");
        assert!(
            unpack_stage
                .actions
                .iter()
                .any(|a| a.contains("Direct Unpack reused for S01E01.part1.rar: 1 file(s)")),
            "RAR set must be reused alongside Subs.zip: {:?}",
            unpack_stage.actions
        );
        assert!(
            unpack_stage
                .actions
                .iter()
                .any(|a| a.contains("Unpacked Zip: 1 file(s)")),
            "Subs.zip must be extracted in postproc: {:?}",
            unpack_stage.actions
        );

        let final_dir = PathBuf::from(&hist.storage);
        let actual_hashes = snapshot_dir_sha256(&final_dir);
        let expected_hashes = BTreeMap::from([
            ("Show.S01E01.mkv".to_string(), sha256_bytes(&ep1)),
            ("Show.S01E01.srt".to_string(), sha256_bytes(srt)),
        ]);
        assert_eq!(actual_hashes, expected_hashes);

        loops.abort_all();
        srv.abort();
    }

    // 2. Intra-set + cross-set collision under `flat_unpack = true` where Set B was downloaded
    //    FIRST (`Z_Disc.part1..2.rar` with `cd1/track.bin` + `cd2/track.bin`) and Set A was
    //    downloaded SECOND (`A_Disc.part1..2.rar` with `cd0/track.bin`): `desired_targets` MUST
    //    yield `track.bin`, `track(1).bin`, `track(2).bin` (never `track(1)(1).bin`!) matching
    //    `DirectUnpack OFF` byte-for-byte!
    {
        let build_dir = tmp.path().join("build_intra_cross");
        std::fs::create_dir_all(&build_dir).unwrap();
        let t_z1 = make_deterministic_payload(36 * 1024, 6101);
        let t_z2 = make_deterministic_payload(38 * 1024, 6102);
        let t_a0 = make_deterministic_payload(40 * 1024, 6103);

        let set_z = create_rar5_volumes(
            &[
                ("cd1/track.bin", t_z1.as_slice()),
                ("cd2/track.bin", t_z2.as_slice()),
            ],
            &build_dir,
            &["Z_Disc.part1.rar".into(), "Z_Disc.part2.rar".into()],
            false,
            None,
        )
        .unwrap();
        let set_a = create_rar5_volumes(
            &[("cd0/track.bin", t_a0.as_slice())],
            &build_dir,
            &["A_Disc.part1.rar".into(), "A_Disc.part2.rar".into()],
            false,
            None,
        )
        .unwrap();

        let entries = vec![
            ("Z_Disc.part1.rar".to_string(), set_z[0].clone()),
            ("Z_Disc.part2.rar".to_string(), set_z[1].clone()),
            ("A_Disc.part1.rar".to_string(), set_a[0].clone()),
            ("A_Disc.part2.rar".to_string(), set_a[1].clone()),
        ];
        let (nzb, bodies) =
            build_nzb_and_yenc_articles("intra_cross", &entries, 32 * 1024, &HashSet::new());
        let bodies_arc = Arc::new(bodies);

        let mut snaps = Vec::new();
        for direct_unpack in [false, true] {
            let (port, srv) = spawn_mock_nntp_server(Arc::clone(&bodies_arc), None).await;
            let mut cfg = Config::with_base_dir(
                tmp.path()
                    .join(format!("run_intra_cross_du_{direct_unpack}")),
            );
            cfg.direct_unpack = direct_unpack;
            cfg.direct_write = true;
            cfg.flat_unpack = true;
            cfg.deobfuscate_final_filenames = false;
            cfg.servers = vec![ServerConfig {
                name: "sim".into(),
                display_name: "sim".into(),
                host: "127.0.0.1".into(),
                port,
                connections: 2,
                priority: 0,
                enabled: true,
                timeout_secs: 10,
                ..Default::default()
            }];
            let eng = NzbEngine::new(cfg).unwrap();
            let loops = eng.spawn_background_loops();
            let add = eng
                .add_nzb_bytes(
                    "IntraCross.nzb",
                    nzb.as_bytes(),
                    AddJobOptions {
                        name: Some("Album.IntraCross".into()),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let hist = await_job_history(&eng, &add.nzo_ids[0], 20).await;
            assert_eq!(hist.status, "Completed");
            snaps.push(snapshot_dir_sha256(&PathBuf::from(&hist.storage)));
            loops.abort_all();
            srv.abort();
        }
        assert_eq!(snaps[1], snaps[0]);
        assert!(snaps[0].contains_key("track.bin"));
        assert!(snaps[0].contains_key("track(1).bin"));
        assert!(snaps[0].contains_key("track(2).bin"));
        assert!(!snaps[0].contains_key("track(1)(1).bin"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn codex_p3_03_multiset_metadata_bound_to_extract_report_on_delete_job_and_sfv_failure() {
    use super::du_reuse::{
        evaluate_direct_unpack_reuse_for_job_with_sets, DirectUnpackReuseDecision,
    };
    use nzbrush_core::archive::{ArchiveFormat, ExtractReport};

    let tmp = tempfile::tempdir().unwrap();
    let build_dir = tmp.path().join("build");
    std::fs::create_dir_all(&build_dir).unwrap();

    let ep1 = make_deterministic_payload(64 * 1024, 501);
    let ep2 = make_deterministic_payload(64 * 1024, 502);
    let ep3 = make_deterministic_payload(64 * 1024, 503);

    let set1 = create_rar5_volumes(
        &[("Show.S01E01.mkv", ep1.as_slice())],
        &build_dir,
        &["S01E01.part1.rar".into(), "S01E01.part2.rar".into()],
        true,
        None,
    )
    .unwrap();
    let set2 = create_rar5_volumes(
        &[("Show.S01E02.mkv", ep2.as_slice())],
        &build_dir,
        &["S01E02.part1.rar".into(), "S01E02.part2.rar".into()],
        true,
        None,
    )
    .unwrap();
    let set3 = create_rar5_volumes(
        &[("Show.S01E03.mkv", ep3.as_slice())],
        &build_dir,
        &["S01E03.part1.rar".into(), "S01E03.part2.rar".into()],
        true,
        None,
    )
    .unwrap();

    let mut base_files: Vec<(String, PathBuf)> = Vec::new();
    for p in set1.iter().chain(&set2).chain(&set3) {
        base_files.push((
            p.file_name().unwrap().to_string_lossy().into_owned(),
            p.clone(),
        ));
    }

    // Direct ownership check: `DirectUnpacker::finish_preserving_set_slots()` attaches
    // `DirectUnpackMultiSetMeta` and `NestedPar2Cache` directly to `ExtractReport`; dropping
    // `ExtractReport` frees both immediately with zero global static retention.
    {
        let du_dir = tmp.path().join("_UNPACK_direct_ownership_check");
        let mut du = DirectUnpacker::new(du_dir.clone(), false);
        for (_, vp) in &base_files {
            assert!(du.feed_volume(vp).unwrap());
        }
        let report = du
            .finish_preserving_set_slots()
            .expect("3-set DirectUnpacker report");
        let meta = report
            .direct_unpack_multiset
            .as_ref()
            .expect("DirectUnpackMultiSetMeta owned directly by ExtractReport");
        assert_eq!(meta.completed_sets.len(), 3);
        assert_eq!(meta.unpack_dir, du_dir);
        let weak_cache = Arc::downgrade(
            report
                .nested_par2_cache
                .as_ref()
                .expect("NestedPar2Cache owned by ExtractReport"),
        );
        assert!(weak_cache.upgrade().is_some());
        drop(report);
        assert!(
            weak_cache.upgrade().is_none(),
            "dropping ExtractReport must free NestedPar2Cache and multi-set state immediately"
        );
        std::fs::remove_dir_all(&du_dir).unwrap();
    }

    // Case 1: 3-set RAR DirectUnpack job finishes download while postproc is paused, then is
    // deleted via `delete_job(..., true)` BEFORE postproc ever runs.
    {
        let (nzb, bodies) =
            build_nzb_and_yenc_articles("p303_del", &base_files, 32 * 1024, &HashSet::new());
        let (port, srv) = spawn_mock_nntp_server(Arc::new(bodies), None).await;

        let mut cfg = Config::with_base_dir(tmp.path().join("data_del"));
        cfg.direct_unpack = true;
        cfg.direct_write = true;
        cfg.servers = vec![ServerConfig {
            name: "sim".into(),
            display_name: "sim".into(),
            host: "127.0.0.1".into(),
            port,
            connections: 2,
            priority: 0,
            enabled: true,
            timeout_secs: 10,
            ..Default::default()
        }];

        let eng = NzbEngine::new(cfg).unwrap();
        eng.pause_pp();
        let add = eng
            .add_nzb_bytes("SeasonDel.nzb", nzb.as_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();
        assert!(eng.download_next_job().await.unwrap());

        let fed_orders: Vec<usize> = eng
            .direct_unpack_fed_log
            .lock()
            .iter()
            .filter(|(id, _)| id == &nzo_id)
            .map(|(_, ord)| *ord)
            .collect();
        assert_eq!(fed_orders, vec![0, 1, 2, 3, 4, 5]);

        let job = eng.get_job(&nzo_id).unwrap().expect("queued for postproc");
        let work_dir = job.work_dir.clone();
        let unpack_dir = work_dir.join(format!("_UNPACK_{nzo_id}"));
        assert!(unpack_dir.is_dir());
        assert!(unpack_dir.join(".du_set_1").is_dir());
        assert!(unpack_dir.join(".du_set_2").is_dir());

        // Delete job while queued for postproc: cleans up work_dir + _UNPACK_ slot dirs and drops
        // PendingPostProcData -> ExtractReport -> DirectUnpackMultiSetMeta with zero global leak.
        assert!(eng.delete_job(&nzo_id, true).unwrap());
        assert!(eng.get_job(&nzo_id).unwrap().is_none());
        assert!(
            !unpack_dir.exists() && !work_dir.exists(),
            "delete_job(del_files=true) must clean up work_dir and _UNPACK_ slot dirs"
        );

        // Regression guard against the eliminated global `DIRECT_UNPACK_MULTISET_REGISTRY`: a bare
        // `ExtractReport` (`direct_unpack_multiset: None`) evaluated at the exact same `unpack_dir`
        // must NOT observe any leaked multi-set metadata from the deleted job!
        std::fs::create_dir_all(&unpack_dir).unwrap();
        let dummy_ef = unpack_dir.join("only.bin");
        std::fs::write(&dummy_ef, b"x").unwrap();
        let dummy_src = work_dir.join("S01E01.part1.rar");
        std::fs::write(&dummy_src, std::fs::read(&set1[0]).unwrap()).unwrap();
        std::fs::write(
            work_dir.join("S01E01.part2.rar"),
            std::fs::read(&set1[1]).unwrap(),
        )
        .unwrap();
        let mut bare_rep = ExtractReport {
            format: ArchiveFormat::Rar5,
            extracted_files: vec![dummy_ef],
            corrupt_files: Vec::new(),
            collision_renames: 0,
            source_volumes: vec![dummy_src, work_dir.join("S01E01.part2.rar")],
            used_password_source: None,
            encrypted: false,
            direct_unpack_multiset: None,
            nested_par2_cache: None,
        };
        let dec = evaluate_direct_unpack_reuse_for_job_with_sets(
            &work_dir,
            &unpack_dir,
            &mut bare_rep,
            &[],
            false,
            &HashSet::new(),
            0,
            &[],
            None,
        )
        .unwrap();
        assert!(
            matches!(dec, DirectUnpackReuseDecision::Reuse { .. }),
            "must evaluate bare single-report path without leaked 3-set global metadata, got {dec:?}"
        );
        std::fs::remove_dir_all(&work_dir).unwrap();
        srv.abort();
    }

    // Case 2: 3-set RAR DirectUnpack job fails Step 1 SFV verification before reaching
    // `run_unpack_stage` / `du_reuse.rs`.
    {
        let bad_sfv_path = build_dir.join("release.sfv");
        std::fs::write(&bad_sfv_path, b"S01E01.part1.rar deadbeef\r\n").unwrap();
        let mut sfv_files = base_files.clone();
        sfv_files.push(("release.sfv".to_string(), bad_sfv_path));

        let (nzb, bodies) =
            build_nzb_and_yenc_articles("p303_sfv", &sfv_files, 32 * 1024, &HashSet::new());
        let (port, srv) = spawn_mock_nntp_server(Arc::new(bodies), None).await;

        let mut cfg = Config::with_base_dir(tmp.path().join("data_sfv"));
        cfg.direct_unpack = true;
        cfg.direct_write = true;
        cfg.sfv_check = true;
        cfg.servers = vec![ServerConfig {
            name: "sim".into(),
            display_name: "sim".into(),
            host: "127.0.0.1".into(),
            port,
            connections: 2,
            priority: 0,
            enabled: true,
            timeout_secs: 10,
            ..Default::default()
        }];

        let eng = NzbEngine::new(cfg).unwrap();
        eng.pause_pp();
        let add = eng
            .add_nzb_bytes(
                "SeasonSfvFail.nzb",
                nzb.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();
        assert!(eng.download_next_job().await.unwrap());

        let work_dir = eng.get_job(&nzo_id).unwrap().unwrap().work_dir;
        let unpack_dir = work_dir.join(format!("_UNPACK_{nzo_id}"));
        assert!(unpack_dir.join(".du_set_1").is_dir());
        assert!(unpack_dir.join(".du_set_2").is_dir());

        // Resume postproc: Step 1 SFV check fails before reaching `run_unpack_stage`.
        eng.resume_pp();
        let loops = eng.spawn_background_loops();
        let hist = await_job_history(&eng, &nzo_id, 20).await;
        loops.abort_all();
        srv.abort();

        assert_eq!(hist.status, "Failed");
        assert!(
            hist.fail_message.to_ascii_lowercase().contains("sfv"),
            "expected SFV failure message, got: {}",
            hist.fail_message
        );

        let del_rep = eng.delete_history_item_detailed(&nzo_id, true).unwrap();
        assert!(del_rep.record_removed);
        assert!(del_rep.files_deleted);
        assert!(
            !unpack_dir.exists() && !work_dir.exists(),
            "delete_history_item_detailed(del_files=true) must remove failed work_dir and _UNPACK_ slot dirs"
        );
    }
}
