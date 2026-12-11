use super::pipeline::{parse_par2_volume_slice_count, select_recovery_volume_batch};
use super::*;
use nzbrush_core::config::ServerConfig;

#[test]
fn test_engine_startup_cleans_stale_upload_tmp() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config::with_base_dir(dir.path());
    cfg.ensure_dirs().unwrap();
    let stale_dir = cfg.admin_dir.join("upload_tmp");
    std::fs::create_dir_all(&stale_dir).unwrap();
    let stale_file = stale_dir.join("stale_upload.nzb.tmp");
    std::fs::write(&stale_file, b"leftover").unwrap();
    assert!(stale_file.exists());

    let _eng = NzbEngine::new(cfg).unwrap();
    assert!(
        !stale_dir.exists(),
        "stale admin_dir/upload_tmp should be removed on startup"
    );
}

#[tokio::test]
async fn par2_restart_graceful_zero_reread_and_crash_single_pass_reconcile() {
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    // Helper that builds an unaligned PAR2 job (data 36 KiB, 6 segments x 6 KiB, slice 10 KiB)
    // and runs either:
    // - `graceful = true`: clean shutdown at segment 3 -> restart -> 0 data disk reads & reread=0B
    // - `graceful = false, tamper_seg2 = false`: simulated crash -> 1-pass reconcile & reread=0B
    // - `graceful = false, tamper_seg2 = true`: crash with tampered seg2 (matching yEnc CRC) ->
    //   detects bad slice, fetches recovery volume on demand, repairs to exact original bytes
    async fn run_case(graceful: bool, tamper_seg2: bool) {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();

        let seg_len = 6144usize;
        let num_segs = 6usize;
        let full_data: Vec<u8> = (0..(seg_len * num_segs))
            .map(|i| ((i * 73 + 29) & 0xFF) as u8)
            .collect();
        let orig_path = src_dir.join("unaligned.bin");
        std::fs::write(&orig_path, &full_data).unwrap();

        // Unaligned slice size (10 KiB vs 6 KiB segments -> every slice spans multiple segments)
        let par2_paths = create_par2_set(
            std::slice::from_ref(&orig_path),
            &src_dir,
            "unaligned",
            10_240,
            &[(0, 2)],
        )
        .unwrap();

        let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
        let mut nzb_files_xml = String::new();

        // Include .par2 index and recovery volume in NZB
        for (idx, p) in par2_paths.iter().enumerate() {
            let pdata = std::fs::read(p).unwrap();
            let pname = p.file_name().unwrap().to_str().unwrap();
            let mid = format!("par2_{idx}@u5.test");
            let yenc = encode_yenc(
                &pdata,
                pname,
                128,
                Some((
                    1,
                    1,
                    1,
                    pdata.len() as u64,
                    pdata.len() as u64,
                    Some(crc32fast::hash(&pdata)),
                )),
            );
            bodies.insert(format!("<{mid}>"), yenc);
            nzb_files_xml.push_str(&format!(
                "  <file poster=\"t@u5.test\" date=\"1700000000\" subject=\"u5 - &quot;{pname}&quot; yEnc (1/1)\">\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
                 </file>\n",
                pdata.len()
            ));
        }

        // Build 6 segments for unaligned.bin (optionally tampering segment 2 with matching yEnc CRC)
        let mut wire_data = full_data.clone();
        if tamper_seg2 {
            for b in &mut wire_data[seg_len..seg_len + 64] {
                *b ^= 0x5A;
            }
        }
        let wire_crc = crc32fast::hash(&wire_data);
        let mut data_seg_xml = String::new();
        for s in 0..num_segs {
            let start = s * seg_len;
            let end = start + seg_len;
            let mid = format!("dataseg{s}@u5.test");
            let yenc = encode_yenc(
                &wire_data[start..end],
                "unaligned.bin",
                128,
                Some((
                    (s + 1) as u32,
                    num_segs as u32,
                    (start + 1) as u64,
                    end as u64,
                    wire_data.len() as u64,
                    if s + 1 == num_segs {
                        Some(wire_crc)
                    } else {
                        None
                    },
                )),
            );
            bodies.insert(format!("<{mid}>"), yenc);
            data_seg_xml.push_str(&format!(
                "      <segment bytes=\"{seg_len}\" number=\"{}\">{mid}</segment>\n",
                s + 1
            ));
        }
        nzb_files_xml.push_str(&format!(
            "  <file poster=\"t@u5.test\" date=\"1700000000\" subject=\"u5 - &quot;unaligned.bin&quot; yEnc (1/{num_segs})\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments>\n{data_seg_xml}    </segments>\n  </file>\n"
        ));
        let nzb_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{nzb_files_xml}</nzb>"
        );

        let arrived = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let hold_mid = Arc::new(Mutex::new(Some("<dataseg3@u5.test>".to_string())));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_bodies = Arc::new(bodies);
        let srv = tokio::spawn({
            let arrived = Arc::clone(&arrived);
            let release = Arc::clone(&release);
            let hold_mid = Arc::clone(&hold_mid);
            let srv_bodies = Arc::clone(&srv_bodies);
            async move {
                loop {
                    let Ok((socket, _)) = listener.accept().await else {
                        break;
                    };
                    let arrived = Arc::clone(&arrived);
                    let release = Arc::clone(&release);
                    let hold_mid = Arc::clone(&hold_mid);
                    let srv_bodies = Arc::clone(&srv_bodies);
                    tokio::spawn(async move {
                        let (r, mut w) = socket.into_split();
                        let mut br = BufReader::new(r);
                        let _ = w.write_all(b"200 ready\r\n").await;
                        let mut line = String::new();
                        loop {
                            line.clear();
                            let Ok(n) = br.read_line(&mut line).await else {
                                break;
                            };
                            if n == 0 {
                                break;
                            }
                            let trimmed = line.trim();
                            let upper = trimmed.to_ascii_uppercase();
                            if upper == "QUIT" {
                                let _ = w.write_all(b"205 bye\r\n").await;
                                break;
                            } else if upper.starts_with("GROUP ") {
                                let _ = w.write_all(b"211 1 1 1 alt.binaries.test\r\n").await;
                            } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                                let mid =
                                    trimmed.split_whitespace().nth(1).unwrap_or("").to_string();
                                let should_hold = hold_mid.lock().as_deref() == Some(mid.as_str());
                                if should_hold {
                                    arrived.notify_one();
                                    release.notified().await;
                                }
                                if let Some(raw) = srv_bodies.get(&mid) {
                                    let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                    resp.extend_from_slice(&dot_stuff_body(raw));
                                    let _ = w.write_all(&resp).await;
                                    let _ = w.flush().await;
                                } else {
                                    let _ = w.write_all(b"430 no such article\r\n").await;
                                    let _ = w.flush().await;
                                }
                            } else {
                                let _ = w.write_all(b"500 unknown\r\n").await;
                            }
                        }
                    });
                }
            }
        });

        let data_dir = tmp.path().join("data");
        let make_cfg = || {
            let mut cfg = Config::with_base_dir(&data_dir);
            cfg.articles_per_request = 1;
            cfg.max_inflight_articles = 1;
            cfg.direct_write = true;
            cfg.par2_streaming_verify = true;
            cfg.par2_full_md5_verify = false;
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
            cfg
        };

        // Phase 1: start engine 1, download segments 0..=2, hold at segment 3, then shut down.
        let nzo_id = {
            let eng1 = NzbEngine::new(make_cfg()).unwrap();
            let add = eng1
                .add_nzb_bytes("u5.nzb", nzb_xml.as_bytes(), AddJobOptions::default())
                .await
                .unwrap();
            let nzo_id = add.nzo_ids[0].clone();
            let dl_task = tokio::spawn({
                let eng1 = Arc::clone(&eng1);
                async move {
                    let _ = eng1.process_next_job().await;
                }
            });

            tokio::time::timeout(Duration::from_secs(5), arrived.notified())
                .await
                .expect("engine 1 must reach segment 3");

            eng1.request_shutdown();
            *hold_mid.lock() = None;
            release.notify_waiters();
            dl_task.await.unwrap();
            if !graceful {
                // Simulate SIGKILL by removing clean-shutdown checkpoint records while leaving
                // the persisted partial file and SQLite verified segment rows intact.
                eng1.store.clear_clean_restart_state(&nzo_id).unwrap();
            }
            nzo_id
        };

        // Phase 2: fresh engine restarts on the same state directory and finishes the job.
        let eng2 = NzbEngine::new(make_cfg()).unwrap();
        let processed = eng2.run_until_idle().await.unwrap();
        assert!(
            processed > 0,
            "restarted engine must complete the queued job"
        );

        let hist = eng2.store.list_history(false, false, None, None).unwrap();
        let rec = hist
            .iter()
            .find(|h| h.nzo_id == nzo_id)
            .expect("job must enter history");
        assert_eq!(rec.status, "Completed");

        let delivered = std::fs::read(&rec.storage).unwrap();
        assert_eq!(
            delivered, full_data,
            "delivered file must match original bytes"
        );

        let par2_actions: Vec<&str> = rec
            .stage_log
            .iter()
            .flat_map(|s| s.actions.iter().map(String::as_str))
            .collect();
        assert!(
            par2_actions.iter().any(|a| a.contains("reread=0B")),
            "PAR2 verification after restart must have reread=0B; stage_log={par2_actions:?}"
        );

        let bytes_read = eng2
            .limiter
            .metrics
            .total_bytes_read
            .load(Ordering::Relaxed);
        if graceful {
            assert_eq!(
                bytes_read, 0,
                "graceful restart must perform zero FileAssembler/reconcile disk reads"
            );
        } else if !tamper_seg2 {
            // Single reconcile pass over segments 0..=3 (at most 4 * seg_len), zero second pass.
            assert!(
                bytes_read > 0 && bytes_read <= (4 * seg_len) as u64,
                "crash restart should read persisted segments once during reconcile; got {bytes_read}"
            );
        } else {
            assert!(
                par2_actions.iter().any(|a| a.contains("Repaired")),
                "tampered segment after crash restart must trigger PAR2 repair; stage_log={par2_actions:?}"
            );
        }

        eng2.request_shutdown();
        srv.abort();
    }

    run_case(true, false).await;
    run_case(false, false).await;
    run_case(false, true).await;
}

#[tokio::test]
async fn pending_postproc_graceful_shutdown_zero_reread_and_tamper_detection() {
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    async fn run_pp_case(tamper_while_stopped: bool) {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();

        let seg_len = 6144usize;
        let num_segs = 6usize;
        let full_data: Vec<u8> = (0..(seg_len * num_segs))
            .map(|i| ((i * 41 + 19) & 0xFF) as u8)
            .collect();
        let orig_path = src_dir.join("ppwait.bin");
        std::fs::write(&orig_path, &full_data).unwrap();

        let par2_paths = create_par2_set(
            std::slice::from_ref(&orig_path),
            &src_dir,
            "ppwait",
            10_240,
            &[(0, 2)],
        )
        .unwrap();

        let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
        let mut nzb_files_xml = String::new();
        for (idx, p) in par2_paths.iter().enumerate() {
            let pdata = std::fs::read(p).unwrap();
            let pname = p.file_name().unwrap().to_str().unwrap();
            let mid = format!("pp_par2_{idx}@u6.test");
            let yenc = encode_yenc(
                &pdata,
                pname,
                128,
                Some((
                    1,
                    1,
                    1,
                    pdata.len() as u64,
                    pdata.len() as u64,
                    Some(crc32fast::hash(&pdata)),
                )),
            );
            bodies.insert(format!("<{mid}>"), yenc);
            nzb_files_xml.push_str(&format!(
                "  <file poster=\"t@u6.test\" date=\"1700000000\" subject=\"u6 - &quot;{pname}&quot; yEnc (1/1)\">\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
                 </file>\n",
                pdata.len()
            ));
        }
        let file_crc = crc32fast::hash(&full_data);
        let mut data_seg_xml = String::new();
        for s in 0..num_segs {
            let start = s * seg_len;
            let end = start + seg_len;
            let mid = format!("pp_data_{s}@u6.test");
            let yenc = encode_yenc(
                &full_data[start..end],
                "ppwait.bin",
                128,
                Some((
                    (s + 1) as u32,
                    num_segs as u32,
                    (start + 1) as u64,
                    end as u64,
                    full_data.len() as u64,
                    if s + 1 == num_segs {
                        Some(file_crc)
                    } else {
                        None
                    },
                )),
            );
            bodies.insert(format!("<{mid}>"), yenc);
            data_seg_xml.push_str(&format!(
                "      <segment bytes=\"{seg_len}\" number=\"{}\">{mid}</segment>\n",
                s + 1
            ));
        }
        nzb_files_xml.push_str(&format!(
            "  <file poster=\"t@u6.test\" date=\"1700000000\" subject=\"u6 - &quot;ppwait.bin&quot; yEnc (1/{num_segs})\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments>\n{data_seg_xml}    </segments>\n  </file>\n"
        ));
        let nzb_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{nzb_files_xml}</nzb>"
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_bodies = Arc::new(bodies);
        let srv = tokio::spawn({
            let srv_bodies = Arc::clone(&srv_bodies);
            async move {
                loop {
                    let Ok((socket, _)) = listener.accept().await else {
                        break;
                    };
                    let srv_bodies = Arc::clone(&srv_bodies);
                    tokio::spawn(async move {
                        let (r, mut w) = socket.into_split();
                        let mut br = BufReader::new(r);
                        let _ = w.write_all(b"200 ready\r\n").await;
                        let mut line = String::new();
                        loop {
                            line.clear();
                            let Ok(n) = br.read_line(&mut line).await else {
                                break;
                            };
                            if n == 0 {
                                break;
                            }
                            let trimmed = line.trim();
                            let upper = trimmed.to_ascii_uppercase();
                            if upper == "QUIT" {
                                let _ = w.write_all(b"205 bye\r\n").await;
                                break;
                            } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                                let mid = trimmed.split_whitespace().nth(1).unwrap_or("");
                                if let Some(raw) = srv_bodies.get(mid) {
                                    let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                    resp.extend_from_slice(&dot_stuff_body(raw));
                                    let _ = w.write_all(&resp).await;
                                    let _ = w.flush().await;
                                } else {
                                    let _ = w.write_all(b"430 missing\r\n").await;
                                    let _ = w.flush().await;
                                }
                            }
                        }
                    });
                }
            }
        });

        let data_dir = tmp.path().join("data");
        let make_cfg = || {
            let mut cfg = Config::with_base_dir(&data_dir);
            cfg.direct_write = true;
            cfg.par2_streaming_verify = true;
            cfg.par2_full_md5_verify = false;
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
            cfg
        };

        // Phase 1: pause post-processing, download entire job into `pending_postproc`, then shut down cleanly.
        let (nzo_id, work_dir) = {
            let eng1 = NzbEngine::new(make_cfg()).unwrap();
            eng1.pause_pp();
            let add = eng1
                .add_nzb_bytes("u6.nzb", nzb_xml.as_bytes(), AddJobOptions::default())
                .await
                .unwrap();
            let nzo_id = add.nzo_ids[0].clone();
            assert!(eng1.download_next_job().await.unwrap());
            let job = eng1.store.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(job.status, JobStatus::Verifying);
            let work_dir = job.work_dir.clone();

            eng1.request_shutdown();
            eng1.wait_for_active_flush(Duration::from_secs(2)).await;
            (nzo_id, work_dir)
        };

        if tamper_while_stopped {
            // Corrupt bytes in the completed file while stopped; restart must detect mismatch and repair.
            let target = work_dir.join("ppwait.bin");
            let mut bytes = std::fs::read(&target).unwrap();
            for b in &mut bytes[1200..1232] {
                *b ^= 0xFF;
            }
            std::fs::write(&target, &bytes).unwrap();
        }

        // Phase 2: restart fresh engine; startup repair leaves the job waiting for
        // post-processing, whose worker restores the saved PAR2 state, and finish.
        let eng2 = NzbEngine::new(make_cfg()).unwrap();
        let rep = eng2.queue_repair().unwrap();
        assert_eq!(rep.resumed_postproc_ids, vec![nzo_id.clone()]);
        assert_eq!(
            eng2.store.get_job(&nzo_id).unwrap().unwrap().status,
            JobStatus::Verifying
        );
        assert!(eng2.run_until_idle().await.unwrap() > 0);

        let hist = eng2.store.list_history(false, false, None, None).unwrap();
        let rec = hist
            .iter()
            .find(|h| h.nzo_id == nzo_id)
            .expect("job must enter history");
        assert_eq!(rec.status, "Completed");
        assert_eq!(std::fs::read(&rec.storage).unwrap(), full_data);

        let par2_actions: Vec<&str> = rec
            .stage_log
            .iter()
            .flat_map(|s| s.actions.iter().map(String::as_str))
            .collect();
        if !tamper_while_stopped {
            assert!(
                par2_actions.iter().any(|a| a.contains("reread=0B")),
                "clean pending_postproc restart must verify with reread=0B; stage_log={par2_actions:?}"
            );
        } else {
            assert!(
                par2_actions.iter().any(|a| a.contains("Repaired")),
                "tampered file while stopped must trigger PAR2 repair; stage_log={par2_actions:?}"
            );
        }

        eng2.request_shutdown();
        srv.abort();
    }

    run_pp_case(false).await;
    run_pp_case(true).await;
}

#[cfg(unix)]
#[tokio::test]
async fn shutdown_during_postproc_script_does_not_redownload_or_duplicate_publish() {
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    let scripts_dir = tmp.path().join("scripts");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::create_dir_all(&scripts_dir).unwrap();

    let marker = tmp.path().join("busy.marker");
    let script_path = scripts_dir.join("busy.sh");
    std::fs::write(
        &script_path,
        format!("#!/bin/sh\ntouch '{}'\nsleep 15\n", marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    let full_data: Vec<u8> = (0..24_576).map(|i| ((i * 37 + 11) & 0xFF) as u8).collect();
    let orig_path = src_dir.join("ppbusy.bin");
    std::fs::write(&orig_path, &full_data).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&orig_path),
        &src_dir,
        "ppbusy",
        8192,
        &[(0, 1)],
    )
    .unwrap();

    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut nzb_files_xml = String::new();
    for (idx, p) in par2_paths.iter().enumerate() {
        let pdata = std::fs::read(p).unwrap();
        let pname = p.file_name().unwrap().to_str().unwrap();
        let mid = format!("ppb_par2_{idx}@u7.test");
        let yenc = encode_yenc(
            &pdata,
            pname,
            128,
            Some((
                1,
                1,
                1,
                pdata.len() as u64,
                pdata.len() as u64,
                Some(crc32fast::hash(&pdata)),
            )),
        );
        bodies.insert(format!("<{mid}>"), yenc);
        nzb_files_xml.push_str(&format!(
            "  <file poster=\"t@u7.test\" date=\"1700000000\" subject=\"u7 - &quot;{pname}&quot; yEnc (1/1)\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
             </file>\n",
            pdata.len()
        ));
    }
    let mid_data = "ppb_data_0@u7.test";
    let yenc_data = encode_yenc(
        &full_data,
        "ppbusy.bin",
        128,
        Some((
            1,
            1,
            1,
            full_data.len() as u64,
            full_data.len() as u64,
            Some(crc32fast::hash(&full_data)),
        )),
    );
    bodies.insert(format!("<{mid_data}>"), yenc_data);
    nzb_files_xml.push_str(&format!(
        "  <file poster=\"t@u7.test\" date=\"1700000000\" subject=\"u7 - &quot;ppbusy.bin&quot; yEnc (1/1)\">\n\
         <groups><group>alt.binaries.test</group></groups>\n\
         <segments><segment bytes=\"{}\" number=\"1\">{mid_data}</segment></segments>\n\
         </file>\n",
        full_data.len()
    ));
    let nzb_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{nzb_files_xml}</nzb>"
    );

    let body_requests = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_bodies = Arc::new(bodies);
    let srv = tokio::spawn({
        let srv_bodies = Arc::clone(&srv_bodies);
        let body_requests = Arc::clone(&body_requests);
        async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let srv_bodies = Arc::clone(&srv_bodies);
                let body_requests = Arc::clone(&body_requests);
                tokio::spawn(async move {
                    let (r, mut w) = socket.into_split();
                    let mut br = BufReader::new(r);
                    let _ = w.write_all(b"200 ready\r\n").await;
                    let mut line = String::new();
                    loop {
                        line.clear();
                        let Ok(n) = br.read_line(&mut line).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let trimmed = line.trim();
                        let upper = trimmed.to_ascii_uppercase();
                        if upper == "QUIT" {
                            let _ = w.write_all(b"205 bye\r\n").await;
                            break;
                        } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                            body_requests.fetch_add(1, Ordering::SeqCst);
                            let mid = trimmed.split_whitespace().nth(1).unwrap_or("");
                            if let Some(raw) = srv_bodies.get(mid) {
                                let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                resp.extend_from_slice(&dot_stuff_body(raw));
                                let _ = w.write_all(&resp).await;
                                let _ = w.flush().await;
                            } else {
                                let _ = w.write_all(b"430 missing\r\n").await;
                                let _ = w.flush().await;
                            }
                        }
                    }
                });
            }
        }
    });

    let data_dir = tmp.path().join("data");
    let make_cfg = || {
        let mut cfg = Config::with_base_dir(&data_dir);
        cfg.script_dir = Some(scripts_dir.clone());
        cfg.direct_write = true;
        cfg.par2_streaming_verify = true;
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
        cfg
    };

    // Phase 1: run job with slow script; interrupt & abort worker while script is running.
    let nzo_id = {
        let eng1 = NzbEngine::new(make_cfg()).unwrap();
        let add = eng1
            .add_nzb_bytes(
                "ppbusy_job.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    script: Some("busy.sh".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();
        let worker = tokio::spawn({
            let eng1 = Arc::clone(&eng1);
            async move {
                let _ = eng1.process_next_job().await;
            }
        });

        // Wait until post-processing script has started (file already published + DB persisted).
        let deadline = Instant::now() + Duration::from_secs(5);
        while !marker.exists() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(marker.exists(), "post-processing script must start");

        let mid_job = eng1.store.get_job(&nzo_id).unwrap().unwrap();
        assert!(
            mid_job.published,
            "published flag must be persisted before script runs"
        );
        assert_eq!(mid_job.status, JobStatus::RunningScript);

        eng1.request_shutdown();
        worker.abort();
        let _ = worker.await;
        nzo_id
    };

    let requests_before_restart = body_requests.load(Ordering::SeqCst);
    assert!(requests_before_restart > 0);

    // Phase 2: fresh engine restarts, runs queue_repair, and must finalize without re-downloading.
    let eng2 = NzbEngine::new(make_cfg()).unwrap();
    let rep = eng2.queue_repair().unwrap();
    assert_eq!(rep.finalized_published_jobs, 1);
    assert_eq!(eng2.run_until_idle().await.unwrap(), 0);
    assert_eq!(
        body_requests.load(Ordering::SeqCst),
        requests_before_restart,
        "restart after publish must issue zero NNTP re-download requests"
    );

    let hist = eng2.store.list_history(false, false, None, None).unwrap();
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].nzo_id, nzo_id);
    assert_eq!(hist[0].status, "Completed");
    assert_eq!(std::fs::read(&hist[0].storage).unwrap(), full_data);

    let complete_dir = data_dir.join("complete");
    let entries: Vec<String> = std::fs::read_dir(&complete_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        entries.len(),
        1,
        "complete directory must contain exactly one published copy, got: {entries:?}"
    );

    eng2.request_shutdown();
    srv.abort();
}

#[test]
fn test_parse_and_select_recovery_volume_batch() {
    assert_eq!(parse_par2_volume_slice_count("set.vol00+01.par2"), Some(1));
    assert_eq!(
        parse_par2_volume_slice_count("set.VOL031+064.PAR2"),
        Some(64)
    );
    assert_eq!(parse_par2_volume_slice_count("set.vol31-63.par2"), Some(32));
    assert_eq!(
        parse_par2_volume_slice_count("set.VOL0000-0001.PAR2"),
        Some(1)
    );
    assert_eq!(parse_par2_volume_slice_count("set.vol31-31.par2"), None);
    assert_eq!(parse_par2_volume_slice_count("set.vol63-31.par2"), None);
    assert_eq!(parse_par2_volume_slice_count("set.par2"), None);
    assert_eq!(parse_par2_volume_slice_count("obfuscated_01.par2"), None);

    let make_vol = |idx: usize, name: &str, bytes: u64| JobFileRecord {
        nzo_id: "j1".into(),
        file_index: idx,
        subject: name.into(),
        filename: name.into(),
        poster: String::new(),
        post_date: 0,
        groups: vec![],
        declared_bytes: bytes,
        actual_total_size: None,
        declared_crc32: None,
        is_par2: true,
        is_par2_recovery: true,
        completed: false,
        deleted: false,
    };

    // Power-of-2 set (+ syntax): 100 slices -> exact 64 + 32 + 4 = 100 in 3 files.
    let mut vols = vec![
        make_vol(0, "a.vol00+01.par2", 1_000),
        make_vol(1, "a.vol01+02.par2", 2_000),
        make_vol(2, "a.vol03+04.par2", 4_000),
        make_vol(3, "a.vol07+08.par2", 8_000),
        make_vol(4, "a.vol15+16.par2", 16_000),
        make_vol(5, "a.vol31+32.par2", 32_000),
        make_vol(6, "a.vol63+64.par2", 64_000),
        make_vol(7, "a.vol127+128.par2", 128_000),
    ];
    let picked = select_recovery_volume_batch(&mut vols, 100);
    let picked_names: Vec<&str> = picked.iter().map(|v| v.filename.as_str()).collect();
    assert_eq!(
        picked_names,
        vec!["a.vol03+04.par2", "a.vol31+32.par2", "a.vol63+64.par2"]
    );

    // Equivalent half-open range set (- syntax): 100 slices -> exact 64 + 32 + 4 = 100 in 3 files.
    let mut range_vols = vec![
        make_vol(0, "a.vol00-01.par2", 1_000),
        make_vol(1, "a.vol01-03.par2", 2_000),
        make_vol(2, "a.vol03-07.par2", 4_000),
        make_vol(3, "a.vol07-15.par2", 8_000),
        make_vol(4, "a.vol15-31.par2", 16_000),
        make_vol(5, "a.vol31-63.par2", 32_000),
        make_vol(6, "a.vol63-127.par2", 64_000),
        make_vol(7, "a.vol127-255.par2", 128_000),
    ];
    let picked_range = select_recovery_volume_batch(&mut range_vols, 100);
    let picked_range_names: Vec<&str> = picked_range.iter().map(|v| v.filename.as_str()).collect();
    assert_eq!(
        picked_range_names,
        vec!["a.vol03-07.par2", "a.vol31-63.par2", "a.vol63-127.par2"]
    );
    assert_eq!(vols.len(), 5);

    // Unknown filenames fall back to 1 smallest volume at a time.
    let mut unknown = vec![
        make_vol(0, "obf_big.par2", 50_000),
        make_vol(1, "obf_small.par2", 10_000),
    ];
    let picked_u = select_recovery_volume_batch(&mut unknown, 5);
    assert_eq!(picked_u.len(), 1);
    assert_eq!(picked_u[0].filename, "obf_small.par2");
    assert_eq!(unknown.len(), 1);
}

#[tokio::test]
async fn test_recovery_job_completes_before_large_concurrent_download() {
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // Job A: 64 KiB file split across 8 x 8 KiB segments (segment 3 returns 430 -> needs PAR2 recovery).
    let data_a: Vec<u8> = (0..65_536).map(|i| ((i * 31 + 17) & 0xFF) as u8).collect();
    let path_a = src_dir.join("payload_a.bin");
    std::fs::write(&path_a, &data_a).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&path_a),
        &src_dir,
        "payload_a",
        8192,
        &[(0, 1), (1, 2)],
    )
    .unwrap();

    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut nzb_a_files = String::new();

    for (idx, p) in par2_paths.iter().enumerate() {
        let pdata = std::fs::read(p).unwrap();
        let pname = p.file_name().unwrap().to_str().unwrap();
        let mid = format!("joba_par2_{idx}@prio.test");
        let yenc = encode_yenc(
            &pdata,
            pname,
            128,
            Some((
                1,
                1,
                1,
                pdata.len() as u64,
                pdata.len() as u64,
                Some(crc32fast::hash(&pdata)),
            )),
        );
        bodies.insert(format!("<{mid}>"), yenc);
        nzb_a_files.push_str(&format!(
            "  <file poster=\"t@prio.test\" date=\"1700000000\" subject=\"joba - &quot;{pname}&quot; yEnc (1/1)\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
             </file>\n",
            pdata.len()
        ));
    }

    let mut segs_a_xml = String::new();
    let seg_size_a = 8192usize;
    let total_segs_a = data_a.len() / seg_size_a;
    for s in 0..total_segs_a {
        let start = s * seg_size_a;
        let end = start + seg_size_a;
        let mid = format!("joba_seg_{s}@prio.test");
        if s != 3 {
            let yenc = encode_yenc(
                &data_a[start..end],
                "payload_a.bin",
                128,
                Some((
                    (s + 1) as u32,
                    total_segs_a as u32,
                    (start + 1) as u64,
                    end as u64,
                    data_a.len() as u64,
                    Some(crc32fast::hash(&data_a)),
                )),
            );
            bodies.insert(format!("<{mid}>"), yenc);
        }
        segs_a_xml.push_str(&format!(
            "      <segment bytes=\"{seg_size_a}\" number=\"{}\">{mid}</segment>\n",
            s + 1
        ));
    }
    nzb_a_files.push_str(&format!(
        "  <file poster=\"t@prio.test\" date=\"1700000000\" subject=\"joba - &quot;payload_a.bin&quot; yEnc (1/{total_segs_a})\">\n\
         <groups><group>alt.binaries.test</group></groups>\n\
         <segments>\n{segs_a_xml}    </segments>\n\
         </file>\n"
    ));
    let nzb_a_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{nzb_a_files}</nzb>"
    );

    // Job B: 80 segments (no PAR2) so downloading B takes noticeably longer than A's repair.
    let seg_size_b = 4096usize;
    let total_segs_b = 80usize;
    let data_b: Vec<u8> = (0..seg_size_b * total_segs_b)
        .map(|i| ((i * 19 + 5) & 0xFF) as u8)
        .collect();
    let mut segs_b_xml = String::new();
    for s in 0..total_segs_b {
        let start = s * seg_size_b;
        let end = start + seg_size_b;
        let mid = format!("jobb_seg_{s}@prio.test");
        let yenc = encode_yenc(
            &data_b[start..end],
            "payload_b.bin",
            128,
            Some((
                (s + 1) as u32,
                total_segs_b as u32,
                (start + 1) as u64,
                end as u64,
                data_b.len() as u64,
                Some(crc32fast::hash(&data_b)),
            )),
        );
        bodies.insert(format!("<{mid}>"), yenc);
        segs_b_xml.push_str(&format!(
            "      <segment bytes=\"{seg_size_b}\" number=\"{}\">{mid}</segment>\n",
            s + 1
        ));
    }
    let nzb_b_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
         <file poster=\"t@prio.test\" date=\"1700000000\" subject=\"jobb - &quot;payload_b.bin&quot; yEnc (1/{total_segs_b})\">\n\
         <groups><group>alt.binaries.test</group></groups>\n\
         <segments>\n{segs_b_xml}    </segments>\n\
         </file>\n\
         </nzb>"
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_bodies = Arc::new(bodies);
    let srv = tokio::spawn({
        let srv_bodies = Arc::clone(&srv_bodies);
        async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let _ = socket.set_nodelay(true);
                let srv_bodies = Arc::clone(&srv_bodies);
                tokio::spawn(async move {
                    let (r, mut w) = socket.into_split();
                    let mut br = BufReader::new(r);
                    let _ = w.write_all(b"200 ready\r\n").await;
                    let mut line = String::new();
                    loop {
                        line.clear();
                        let Ok(n) = br.read_line(&mut line).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let trimmed = line.trim();
                        let upper = trimmed.to_ascii_uppercase();
                        if upper == "QUIT" {
                            let _ = w.write_all(b"205 bye\r\n").await;
                            break;
                        } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            let mid = trimmed.split_whitespace().nth(1).unwrap_or("");
                            if let Some(raw) = srv_bodies.get(mid) {
                                let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                resp.extend_from_slice(&dot_stuff_body(raw));
                                let _ = w.write_all(&resp).await;
                                let _ = w.flush().await;
                            } else {
                                let _ = w.write_all(b"430 missing\r\n").await;
                                let _ = w.flush().await;
                            }
                        }
                    }
                });
            }
        }
    });

    let data_dir = tmp.path().join("data");
    let mut cfg = Config::with_base_dir(&data_dir);
    cfg.direct_write = true;
    cfg.par2_streaming_verify = true;
    cfg.servers = vec![ServerConfig {
        name: "prio_sim".into(),
        display_name: "prio_sim".into(),
        host: "127.0.0.1".into(),
        port,
        connections: 2,
        priority: 0,
        enabled: true,
        timeout_secs: 10,
        ..Default::default()
    }];
    cfg.articles_per_request = 1;

    let eng = NzbEngine::new(cfg).unwrap();
    let add_a = eng
        .add_nzb_bytes(
            "repair_a.nzb",
            nzb_a_xml.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap();
    let nzo_a = add_a.nzo_ids[0].clone();
    let add_b = eng
        .add_nzb_bytes("big_b.nzb", nzb_b_xml.as_bytes(), AddJobOptions::default())
        .await
        .unwrap();
    let nzo_b = add_b.nzo_ids[0].clone();

    let loops = eng.spawn_background_loops();
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut done_a: Option<Instant> = None;
    let mut done_b: Option<Instant> = None;
    while (done_a.is_none() || done_b.is_none()) && Instant::now() < deadline {
        let hist = eng.store.list_history(false, false, None, None).unwrap();
        for h in &hist {
            if h.nzo_id == nzo_a && done_a.is_none() {
                done_a = Some(Instant::now());
            }
            if h.nzo_id == nzo_b && done_b.is_none() {
                done_b = Some(Instant::now());
            }
        }
        if done_a.is_none() || done_b.is_none() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }

    eng.request_shutdown();
    eng.wait_for_active_flush(Duration::from_secs(5)).await;
    loops.abort_all();
    srv.abort();

    let ta = done_a.expect("repair job A must complete");
    let tb = done_b.expect("large job B must complete");
    assert!(
        ta < tb,
        "repair job A must preempt B for recovery volumes and complete BEFORE B finishes"
    );

    let hist = eng.store.list_history(false, false, None, None).unwrap();
    let ha = hist.iter().find(|h| h.nzo_id == nzo_a).unwrap();
    let hb = hist.iter().find(|h| h.nzo_id == nzo_b).unwrap();
    assert_eq!(ha.status, "Completed");
    assert_eq!(hb.status, "Completed");
    assert_eq!(std::fs::read(&ha.storage).unwrap(), data_a);
    assert_eq!(std::fs::read(&hb.storage).unwrap(), data_b);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_tokio_runtime_stays_responsive_during_par2_repair() {
    use nzbrush_core::par2::{
        create_par2_set, load_par2_files, repair_par2_set_cancellable, verify_par2_set_cancellable,
    };

    let tmp = tempfile::tempdir().unwrap();
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let slice_size = 65_536usize;
    let data: Vec<u8> = (0..slice_size * 32)
        .map(|i| ((i * 53 + 7) & 0xFF) as u8)
        .collect();
    let fpath = work.join("resp.bin");
    std::fs::write(&fpath, &data).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&fpath),
        &work,
        "resp",
        slice_size as u64,
        &[(0, 8)],
    )
    .unwrap();

    // Corrupt 4 slices so repair must run full GF(2^16) reconstruction.
    let mut damaged = data.clone();
    for s in [1usize, 5, 11, 20] {
        damaged[s * slice_size] ^= 0xFF;
    }
    std::fs::write(&fpath, &damaged).unwrap();

    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.into_values().next().unwrap();
    let vrep = verify_par2_set_cancellable(&set, &work, None, false, None).unwrap();
    assert!(vrep.needs_repair && vrep.repairable);

    let done = Arc::new(AtomicBool::new(false));
    let done_probe = Arc::clone(&done);
    let probe = tokio::spawn(async move {
        let mut max_gap = Duration::ZERO;
        while !done_probe.load(Ordering::Acquire) {
            let t0 = Instant::now();
            tokio::time::sleep(Duration::from_millis(5)).await;
            let elapsed = t0.elapsed();
            if elapsed > max_gap {
                max_gap = elapsed;
            }
        }
        max_gap
    });

    let work_rep = work.clone();
    let rrep = tokio::task::spawn_blocking(move || {
        repair_par2_set_cancellable(&set, &work_rep, &vrep, true, 0, 64, None)
    })
    .await
    .unwrap()
    .unwrap();
    done.store(true, Ordering::Release);
    let max_gap = probe.await.unwrap();

    assert_eq!(rrep.repaired_slices, 4);
    assert_eq!(std::fs::read(&fpath).unwrap(), data);
    assert!(
        max_gap < Duration::from_millis(200),
        "Tokio async runtime stalled for {:?} during spawn_blocking PAR2 repair",
        max_gap
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_direct_unpack_preserves_progress_across_pause_resume_and_cleans_on_shutdown() {
    use nzbrush_core::archive::create_rar4_volumes_real;
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src_vols");
    std::fs::create_dir_all(&src_dir).unwrap();

    let movie_data: Vec<u8> = (0..180 * 1024usize)
        .map(|i| ((i * 73 + 19) & 0xFF) as u8)
        .collect();
    let vol_names = vec![
        "rel.part1.rar".to_string(),
        "rel.part2.rar".to_string(),
        "rel.part3.rar".to_string(),
    ];
    let vol_paths = create_rar4_volumes_real(
        &[("movie.bin", movie_data.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();

    // Build yEnc articles (1 segment per volume) and an NZB referencing all 3 volumes.
    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut nzb = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n");
    for (idx, (vname, vpath)) in vol_names.iter().zip(&vol_paths).enumerate() {
        let vbytes = std::fs::read(vpath).unwrap();
        let mid = format!("du-vol-{idx}@test.local");
        let encoded = encode_yenc(
            &vbytes,
            vname,
            128,
            Some((
                1,
                1,
                1,
                vbytes.len() as u64,
                vbytes.len() as u64,
                Some(crc32fast::hash(&vbytes)),
            )),
        );
        bodies.insert(format!("<{mid}>"), encoded);
        nzb.push_str(&format!(
            "  <file poster=\"t@t\" date=\"1700000000\" subject=\"&quot;{vname}&quot; yEnc (1/1)\">\n\
             \x20   <groups><group>alt.binaries.test</group></groups>\n\
             \x20   <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
             \x20 </file>\n",
            vbytes.len()
        ));
    }
    nzb.push_str("</nzb>\n");

    // Gate release of volume 2 so we deterministically pause AFTER volume 1 is unpacked by DU.
    let gate_open = Arc::new(AtomicBool::new(false));
    let vol1_served = Arc::new(AtomicUsize::new(0));
    let bodies = Arc::new(bodies);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_bodies = Arc::clone(&bodies);
    let srv_gate = Arc::clone(&gate_open);
    let srv_v1 = Arc::clone(&vol1_served);
    let srv = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            let bmap = Arc::clone(&srv_bodies);
            let gate = Arc::clone(&srv_gate);
            let v1 = Arc::clone(&srv_v1);
            tokio::spawn(async move {
                let (r, mut w) = sock.into_split();
                let mut reader = BufReader::new(r);
                let _ = w.write_all(b"200 sim ready\r\n").await;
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
                    if let Some(mid) = cmd
                        .strip_prefix("BODY ")
                        .or_else(|| cmd.strip_prefix("body "))
                    {
                        let mid = mid.trim();
                        if mid == "<du-vol-1@test.local>" {
                            while !gate.load(Ordering::Acquire) {
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                        if let Some(raw) = bmap.get(mid) {
                            let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                            resp.extend_from_slice(&dot_stuff_body(raw));
                            let _ = w.write_all(&resp).await;
                            let _ = w.flush().await;
                            if mid == "<du-vol-0@test.local>" {
                                v1.fetch_add(1, Ordering::Release);
                            }
                        } else {
                            let _ = w.write_all(b"430 missing\r\n").await;
                            let _ = w.flush().await;
                        }
                    }
                }
            });
        }
    });

    let data_dir = tmp.path().join("data");
    let mut cfg = Config::with_base_dir(&data_dir);
    cfg.direct_unpack = true;
    cfg.direct_write = true;
    cfg.servers = vec![ServerConfig {
        name: "du_sim".into(),
        display_name: "du_sim".into(),
        host: "127.0.0.1".into(),
        port,
        connections: 1,
        priority: 0,
        enabled: true,
        timeout_secs: 10,
        ..Default::default()
    }];
    cfg.articles_per_request = 1;

    let eng = NzbEngine::new(cfg).unwrap();
    let add = eng
        .add_nzb_bytes("du_pause.nzb", nzb.as_bytes(), AddJobOptions::default())
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();
    let job_rec = eng.store.get_job(&nzo_id).unwrap().unwrap();
    let unpack_dir = job_rec.work_dir.join(format!("_UNPACK_{nzo_id}"));
    let staged_movie = unpack_dir.join("movie.bin");

    let loops = eng.spawn_background_loops();

    // Wait until Direct Unpack has extracted volume 1 into `_UNPACK_<nzo_id>/movie.bin`.
    let wait_du = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_du {
        if staged_movie.is_file()
            && std::fs::metadata(&staged_movie)
                .map(|m| m.len())
                .unwrap_or(0)
                > 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        staged_movie.is_file(),
        "DirectUnpacker must create staged movie.bin after volume 1"
    );

    // Pause the job while volume 2 is gated; then release the gate so the single in-flight
    // volume 2 completes immediately while volume 3 is not fetched, settling into Paused.
    assert!(eng.pause_job(&nzo_id).unwrap());
    gate_open.store(true, Ordering::Release);
    let wait_pause = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_pause {
        if let Ok(Some(j)) = eng.store.get_job(&nzo_id) {
            if j.status == JobStatus::Paused && !eng.active_download_ids.lock().contains(&nzo_id) {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Verify `_UNPACK_` progress is RETAINED while paused AND cached in engine!
    assert!(
        eng.paused_direct_unpack_cache.lock().contains_key(&nzo_id),
        "paused DirectUnpacker state must be retained across pause"
    );
    assert!(
        staged_movie.is_file(),
        "_UNPACK_/movie.bin must remain on disk while paused"
    );
    #[cfg(unix)]
    let paused_ino = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&staged_movie).unwrap().ino()
    };
    let paused_len = std::fs::metadata(&staged_movie).unwrap().len();
    assert!(paused_len > 0 && paused_len < movie_data.len() as u64);

    // Resume job in the SAME process -> must continue from volume 3 without
    // recreating `_UNPACK_/movie.bin`, and deliver ONLY complete `du_pause.bin`.
    assert!(eng.resume_job(&nzo_id).unwrap());

    let wait_done = Instant::now() + Duration::from_secs(15);
    let mut completed_storage: Option<PathBuf> = None;
    while Instant::now() < wait_done {
        let hist = eng.store.list_history(false, false, None, None).unwrap();
        if let Some(h) = hist.iter().find(|h| h.nzo_id == nzo_id) {
            assert_eq!(h.status, "Completed");
            completed_storage = Some(PathBuf::from(&h.storage));
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let storage = completed_storage.expect("resumed DU job must complete");
    let (delivered_dir, delivered_file) = if storage.is_file() {
        (storage.parent().unwrap().to_path_buf(), storage.clone())
    } else {
        (storage.clone(), storage.join("du_pause.bin"))
    };
    assert_eq!(
        delivered_file.file_name().and_then(|s| s.to_str()),
        Some("du_pause.bin")
    );
    assert_eq!(std::fs::read(&delivered_file).unwrap(), movie_data);
    assert!(
        !delivered_dir.join("movie(1).bin").exists() && !delivered_dir.join("movie_1.bin").exists(),
        "resumed DU must not leave duplicate/colliding outputs"
    );
    // Hardlink publishing preserves the original staged inode when the file wasn't rewritten!
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let final_ino = std::fs::metadata(&delivered_file).unwrap().ino();
        assert_eq!(
            final_ino, paused_ino,
            "resumed DirectUnpacker must continue writing the same file inode without rewriting prior volumes"
        );
    }

    // Second check: pausing and then gracefully shutting down MUST clean up `_UNPACK_`!
    gate_open.store(false, Ordering::Release);
    let add2 = eng
        .add_nzb_bytes(
            "du_pause_shut.nzb",
            nzb.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap();
    let nzo2 = add2.nzo_ids[0].clone();
    let job2 = eng.store.get_job(&nzo2).unwrap().unwrap();
    let unpack_dir2 = job2.work_dir.join(format!("_UNPACK_{nzo2}"));
    let staged2 = unpack_dir2.join("movie.bin");

    let wait_du2 = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_du2 {
        if staged2.is_file() && std::fs::metadata(&staged2).map(|m| m.len()).unwrap_or(0) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(staged2.is_file());
    assert!(eng.pause_job(&nzo2).unwrap());
    gate_open.store(true, Ordering::Release);
    let wait_pause2 = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_pause2 {
        if eng.paused_direct_unpack_cache.lock().contains_key(&nzo2) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(unpack_dir2.exists());

    // Graceful shutdown must clear paused DirectUnpacker and remove `_UNPACK_` cleanly!
    eng.request_shutdown();
    eng.wait_for_active_flush(Duration::from_secs(5)).await;
    assert!(
        !unpack_dir2.exists(),
        "graceful shutdown must clean up paused DirectUnpacker _UNPACK_ staging dir"
    );
    loops.abort_all();
    srv.abort();
}

#[tokio::test]
async fn sevenz_multivolume_pp2_pp3_and_error_classification() {
    use nzbrush_core::archive::create_7z_volumes;
    use nzbrush_core::config::{EncryptedArchivePolicy, PostProcessLevel};
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    let gen_bytes = |seed: u64, len: usize| -> Vec<u8> {
        let mut s = seed;
        (0..len)
            .map(|_| {
                s = s
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (s >> 33) as u8
            })
            .collect()
    };
    let payload_a = gen_bytes(0xCAFE_0001, 16_384);
    let payload_b = gen_bytes(0xCAFE_0002, 8_192);

    let vols = create_7z_volumes(
        &[("movie.bin", &payload_a), ("subs.srt", &payload_b)],
        &src_dir,
        "film",
        4096,
        Some("Correct7zSecret#99"),
        true,
    )
    .unwrap();
    assert!(vols.len() >= 4, "need >= 4 volumes, got {}", vols.len());

    let build_nzb_and_bodies = |subset: &[PathBuf], tag: &str| {
        let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
        let mut files_xml = String::new();
        for (idx, vp) in subset.iter().enumerate() {
            let raw = std::fs::read(vp).unwrap();
            let fname = vp.file_name().unwrap().to_str().unwrap();
            let mid = format!("{tag}_v{idx}@7z.test");
            let yenc = encode_yenc(
                &raw,
                fname,
                128,
                Some((
                    1,
                    1,
                    1,
                    raw.len() as u64,
                    raw.len() as u64,
                    Some(crc32fast::hash(&raw)),
                )),
            );
            bodies.insert(format!("<{mid}>"), yenc);
            files_xml.push_str(&format!(
                "  <file poster=\"t@7z.test\" date=\"1700000000\" subject=\"{tag} - &quot;{fname}&quot; yEnc (1/1)\">\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
                 </file>\n",
                raw.len()
            ));
        }
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{files_xml}</nzb>"
        );
        (xml, bodies)
    };

    let (nzb_pp3, mut all_bodies) = build_nzb_and_bodies(&vols, "pp3");
    let (nzb_pp2, b2) = build_nzb_and_bodies(&vols, "pp2");
    let (nzb_trunc, b3) = build_nzb_and_bodies(&vols[..vols.len() - 1], "trunc");
    all_bodies.extend(b2);
    all_bodies.extend(b3);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_bodies = Arc::new(all_bodies);
    let srv = tokio::spawn({
        let srv_bodies = Arc::clone(&srv_bodies);
        async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let srv_bodies = Arc::clone(&srv_bodies);
                tokio::spawn(async move {
                    let (r, mut w) = socket.into_split();
                    let mut br = BufReader::new(r);
                    let _ = w.write_all(b"200 ready\r\n").await;
                    let mut line = String::new();
                    loop {
                        line.clear();
                        let Ok(n) = br.read_line(&mut line).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let trimmed = line.trim();
                        let upper = trimmed.to_ascii_uppercase();
                        if upper == "QUIT" {
                            let _ = w.write_all(b"205 bye\r\n").await;
                            break;
                        } else if upper.starts_with("GROUP ") {
                            let _ = w.write_all(b"211 1 1 1 alt.binaries.test\r\n").await;
                        } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                            let mid = trimmed.split_whitespace().nth(1).unwrap_or("").to_string();
                            if let Some(raw) = srv_bodies.get(&mid) {
                                let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                resp.extend_from_slice(&dot_stuff_body(raw));
                                let _ = w.write_all(&resp).await;
                            } else {
                                let _ = w.write_all(b"430 no such article\r\n").await;
                            }
                            let _ = w.flush().await;
                        } else {
                            let _ = w.write_all(b"500 unknown\r\n").await;
                        }
                    }
                });
            }
        }
    });

    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.pause_on_pwrar = EncryptedArchivePolicy::Pause;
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

    // 1. PP=3 (Delete): publishes extracted files only; NO `.7z.001..N` volumes published.
    let id_pp3 = eng
        .add_nzb_bytes(
            "film_pp3.nzb",
            nzb_pp3.as_bytes(),
            AddJobOptions {
                name: Some("Film_PP3".into()),
                password: Some("Correct7zSecret#99".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    eng.run_until_idle().await.unwrap();
    let j_pp3 = eng.get_job(&id_pp3).unwrap().unwrap();
    assert_eq!(j_pp3.status, JobStatus::Completed);
    let dir_pp3 = j_pp3.final_dir.unwrap();
    assert_eq!(std::fs::read(dir_pp3.join("movie.bin")).unwrap(), payload_a);
    assert_eq!(std::fs::read(dir_pp3.join("subs.srt")).unwrap(), payload_b);
    for vp in &vols {
        let name = vp.file_name().unwrap();
        assert!(
            !dir_pp3.join(name).exists(),
            "PP=3 must not publish source 7z volume {}",
            name.to_string_lossy()
        );
    }

    // 2. PP=2 (Unpack): publishes extracted files AND keeps all `.7z.001..N` volumes.
    let id_pp2 = eng
        .add_nzb_bytes(
            "film_pp2.nzb",
            nzb_pp2.as_bytes(),
            AddJobOptions {
                name: Some("Film_PP2".into()),
                password: Some("Correct7zSecret#99".into()),
                pp: Some(PostProcessLevel::Unpack),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    eng.run_until_idle().await.unwrap();
    let j_pp2 = eng.get_job(&id_pp2).unwrap().unwrap();
    assert_eq!(j_pp2.status, JobStatus::Completed);
    let dir_pp2 = j_pp2.final_dir.unwrap();
    assert_eq!(std::fs::read(dir_pp2.join("movie.bin")).unwrap(), payload_a);
    assert_eq!(std::fs::read(dir_pp2.join("subs.srt")).unwrap(), payload_b);
    for vp in &vols {
        let name = vp.file_name().unwrap();
        assert!(
            dir_pp2.join(name).is_file(),
            "PP=2 must preserve source 7z volume {}",
            name.to_string_lossy()
        );
    }

    // 3. Truncated tail (missing last volume) WITH password and pause_on_pwrar=Pause:
    //    must FAIL as truncated/corrupt, NEVER pause waiting for a password!
    let id_trunc = eng
        .add_nzb_bytes(
            "film_trunc.nzb",
            nzb_trunc.as_bytes(),
            AddJobOptions {
                name: Some("Film_Trunc".into()),
                password: Some("Correct7zSecret#99".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    eng.run_until_idle().await.unwrap();
    let j_trunc = eng.get_job(&id_trunc).unwrap().unwrap();
    assert_eq!(
        j_trunc.status,
        JobStatus::Failed,
        "truncated 7z tail must fail, not pause as WrongPassword (fail_message={:?})",
        j_trunc.fail_message
    );
    assert!(
        j_trunc.fail_message.contains("truncated") || j_trunc.fail_message.contains("incomplete"),
        "expected truncation reason, got {:?}",
        j_trunc.fail_message
    );

    srv.abort();
}

#[tokio::test]
async fn par2_rename_unpack_pause_restart_resumes_in_place_without_nntp() {
    use nzbrush_core::archive::create_7z_volumes;
    use nzbrush_core::config::{EncryptedArchivePolicy, PostProcessLevel};
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    enum ResumeMode {
        WithCheckpoint,
        RetryInPlaceWithCheckpoint,
        LegacyWithoutCheckpoint,
        MissingLocalVolumeFallback,
        LegacyMissingLocalVolumeFallback,
    }

    async fn run_case(mode: ResumeMode) {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        let gen_bytes = |seed: u64, len: usize| -> Vec<u8> {
            let mut s = seed;
            (0..len)
                .map(|_| {
                    s = s
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    (s >> 33) as u8
                })
                .collect()
        };
        let payload_a = gen_bytes(0xDEAD_0001, 16_384);
        let payload_b = gen_bytes(0xDEAD_0002, 8_192);

        let real_pw = "RealArchivePass#2026";
        let wrong_pw = "WrongArchivePass#0000";
        let vols = create_7z_volumes(
            &[("video.mkv", &payload_a), ("audio.flac", &payload_b)],
            &src_dir,
            "release",
            4096,
            Some(real_pw),
            true,
        )
        .unwrap();
        assert!(vols.len() >= 4);

        let par2_paths = create_par2_set(&vols, &src_dir, "release", 2048, &[(0, 2)]).unwrap();

        let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
        let mut files_xml = String::new();

        // Include PAR2 index (and recovery volume) with canonical `.par2` names.
        for (idx, p) in par2_paths.iter().enumerate() {
            let raw = std::fs::read(p).unwrap();
            let pname = p.file_name().unwrap().to_str().unwrap();
            let mid = format!("par2_{idx}@resume7z.test");
            let yenc = encode_yenc(
                &raw,
                pname,
                128,
                Some((
                    1,
                    1,
                    1,
                    raw.len() as u64,
                    raw.len() as u64,
                    Some(crc32fast::hash(&raw)),
                )),
            );
            bodies.insert(format!("<{mid}>"), yenc);
            files_xml.push_str(&format!(
                "  <file poster=\"t@resume7z.test\" date=\"1700000000\" subject=\"rel - &quot;{pname}&quot; yEnc (1/1)\">\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
                 </file>\n",
                raw.len()
            ));
        }

        // Publish the 4 `.7z.001..004` volumes under OBFUSCATED names in the NZB so PAR2
        // must rename them on disk during post-processing while SQLite `job_files` still holds
        // the old obfuscated filenames!
        for (idx, vp) in vols.iter().enumerate() {
            let raw = std::fs::read(vp).unwrap();
            let obf_name = format!("obf_{:04}.dat", idx + 1);
            let mid = format!("data_{idx}@resume7z.test");
            let yenc = encode_yenc(
                &raw,
                &obf_name,
                128,
                Some((
                    1,
                    1,
                    1,
                    raw.len() as u64,
                    raw.len() as u64,
                    Some(crc32fast::hash(&raw)),
                )),
            );
            bodies.insert(format!("<{mid}>"), yenc);
            files_xml.push_str(&format!(
                "  <file poster=\"t@resume7z.test\" date=\"1700000000\" subject=\"rel - &quot;{obf_name}&quot; yEnc (1/1)\">\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
                 </file>\n",
                raw.len()
            ));
        }

        let nzb_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{files_xml}</nzb>"
        );

        let body_requests = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_bodies = Arc::new(bodies);
        let srv = tokio::spawn({
            let srv_bodies = Arc::clone(&srv_bodies);
            let body_requests = Arc::clone(&body_requests);
            async move {
                loop {
                    let Ok((socket, _)) = listener.accept().await else {
                        break;
                    };
                    let srv_bodies = Arc::clone(&srv_bodies);
                    let body_requests = Arc::clone(&body_requests);
                    tokio::spawn(async move {
                        let (r, mut w) = socket.into_split();
                        let mut br = BufReader::new(r);
                        let _ = w.write_all(b"200 ready\r\n").await;
                        let mut line = String::new();
                        loop {
                            line.clear();
                            let Ok(n) = br.read_line(&mut line).await else {
                                break;
                            };
                            if n == 0 {
                                break;
                            }
                            let trimmed = line.trim();
                            let upper = trimmed.to_ascii_uppercase();
                            if upper == "QUIT" {
                                let _ = w.write_all(b"205 bye\r\n").await;
                                break;
                            } else if upper.starts_with("GROUP ") {
                                let _ = w.write_all(b"211 1 1 1 alt.binaries.test\r\n").await;
                            } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                                body_requests.fetch_add(1, Ordering::SeqCst);
                                let mid =
                                    trimmed.split_whitespace().nth(1).unwrap_or("").to_string();
                                if let Some(raw) = srv_bodies.get(&mid) {
                                    let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                    resp.extend_from_slice(&dot_stuff_body(raw));
                                    let _ = w.write_all(&resp).await;
                                } else {
                                    let _ = w.write_all(b"430 no such article\r\n").await;
                                }
                                let _ = w.flush().await;
                            } else {
                                let _ = w.write_all(b"500 unknown\r\n").await;
                            }
                        }
                    });
                }
            }
        });

        let data_dir = tmp.path().join("data");
        let make_cfg = || {
            let mut cfg = Config::with_base_dir(&data_dir);
            cfg.pause_on_pwrar = EncryptedArchivePolicy::Pause;
            cfg.default_pp = PostProcessLevel::Delete;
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
            cfg
        };

        // Phase 1: Download obfuscated volumes -> PAR2 renames to `release.7z.001..N` ->
        // unpack hits wrong password and pauses!
        let (nzo_id, work_dir) = {
            let eng1 = NzbEngine::new(make_cfg()).unwrap();
            let add = eng1
                .add_nzb_bytes(
                    "obf_release.nzb",
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some("ObfRelease".into()),
                        password: Some(wrong_pw.into()),
                        pp: Some(PostProcessLevel::Delete),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let nzo_id = add.nzo_ids[0].clone();
            eng1.run_until_idle().await.unwrap();

            let paused = eng1.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(paused.status, JobStatus::Paused);
            assert!(
                !paused.fail_message.contains(wrong_pw),
                "fail_message must never leak password values: {:?}",
                paused.fail_message
            );
            assert!(
                paused.fail_message.contains("manual"),
                "fail_message should record password source: {:?}",
                paused.fail_message
            );
            // Verify PAR2 renamed obfuscated files to canonical `.7z.001..N` on disk, synced
            // `job_files` to the canonical names, and persisted a post-processing checkpoint.
            assert!(paused.work_dir.join("release.7z.001").is_file());
            assert!(!paused.work_dir.join("obf_0001.dat").exists());
            assert!(
                eng1.store
                    .get_postproc_checkpoint(&nzo_id)
                    .unwrap()
                    .is_some(),
                "new jobs must persist a post-processing checkpoint before unpack"
            );
            let synced_names: Vec<String> = eng1
                .store
                .get_job_files(&nzo_id)
                .unwrap()
                .into_iter()
                .map(|f| f.filename)
                .collect();
            assert!(
                synced_names.iter().any(|n| n == "release.7z.001"),
                "PAR2 rename should sync job_files to canonical names: {synced_names:?}"
            );

            match mode {
                ResumeMode::WithCheckpoint | ResumeMode::RetryInPlaceWithCheckpoint => {}
                ResumeMode::LegacyWithoutCheckpoint => {
                    // Simulate a job paused BEFORE this upgrade (no postproc checkpoint row,
                    // and `job_files` still holding the original obfuscated filenames).
                    eng1.store.clear_postproc_checkpoint(&nzo_id).unwrap();
                    for idx in 0..vols.len() {
                        let canon = format!("release.7z.{:03}", idx + 1);
                        let obf = format!("obf_{:04}.dat", idx + 1);
                        eng1.store.rename_job_file(&nzo_id, &canon, &obf).unwrap();
                    }
                    assert!(eng1
                        .store
                        .get_postproc_checkpoint(&nzo_id)
                        .unwrap()
                        .is_none());
                }
                ResumeMode::MissingLocalVolumeFallback => {
                    // Delete one local `.7z` volume while `job_files` has canonical names:
                    // fallback should re-fetch ONLY that 1 missing volume.
                    std::fs::remove_file(paused.work_dir.join("release.7z.002")).unwrap();
                }
                ResumeMode::LegacyMissingLocalVolumeFallback => {
                    // Simulate a pre-upgrade paused job whose DB still has obfuscated names AND
                    // one local canonical volume was deleted before resume.
                    eng1.store.clear_postproc_checkpoint(&nzo_id).unwrap();
                    for idx in 0..vols.len() {
                        let canon = format!("release.7z.{:03}", idx + 1);
                        let obf = format!("obf_{:04}.dat", idx + 1);
                        eng1.store.rename_job_file(&nzo_id, &canon, &obf).unwrap();
                    }
                    std::fs::remove_file(paused.work_dir.join("release.7z.002")).unwrap();
                }
            }
            (nzo_id, paused.work_dir)
        };

        let fetches_before_restart = body_requests.load(Ordering::SeqCst);
        assert!(fetches_before_restart > 0);

        // Phase 2: Fresh engine instance (service restart) -> supply correct password & resume!
        let eng2 = NzbEngine::new(make_cfg()).unwrap();
        let _ = eng2.queue_repair();
        match mode {
            ResumeMode::RetryInPlaceWithCheckpoint => {
                match eng2
                    .retry_job_async(&nzo_id, None, Some(real_pw.into()))
                    .await
                    .unwrap()
                {
                    RetryOutcome::Started(retry_id) => {
                        assert_eq!(
                            retry_id, nzo_id,
                            "in-place retry of paused job must keep the same nzo_id"
                        );
                    }
                    other => panic!("expected RetryOutcome::Started, got {other:?}"),
                }
            }
            ResumeMode::WithCheckpoint | ResumeMode::LegacyMissingLocalVolumeFallback => {
                eng2.change_job_options(&nzo_id, None, None, None, Some(real_pw.into()))
                    .unwrap();
                assert!(eng2.resume_job_async(&nzo_id).await.unwrap());
            }
            _ => {
                eng2.change_job_options(&nzo_id, None, None, None, Some(real_pw.into()))
                    .unwrap();
                assert!(eng2.resume_job(&nzo_id).unwrap());
            }
        }

        let after_resume = eng2.get_job(&nzo_id).unwrap().unwrap();
        match mode {
            ResumeMode::WithCheckpoint
            | ResumeMode::RetryInPlaceWithCheckpoint
            | ResumeMode::LegacyWithoutCheckpoint => {
                assert_eq!(
                    after_resume.status,
                    JobStatus::Verifying,
                    "intact postproc job must resume directly to Verifying"
                );
            }
            ResumeMode::MissingLocalVolumeFallback
            | ResumeMode::LegacyMissingLocalVolumeFallback => {
                assert_eq!(
                    after_resume.status,
                    JobStatus::Queued,
                    "missing local volume must fall back to Queued download recovery"
                );
            }
        }

        eng2.run_until_idle().await.unwrap();

        let done = eng2.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(done.nzo_id, nzo_id, "job ID must stay unchanged on resume");
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "unexpected job status {:?}, fail_message={:?}, stage_log={:?}",
            done.status,
            done.fail_message,
            done.stage_log
        );
        assert!(done.published);
        assert!(
            eng2.store
                .get_postproc_checkpoint(&nzo_id)
                .unwrap()
                .is_none(),
            "postproc checkpoint must be cleared once job completes"
        );

        let fetches_after_resume = body_requests.load(Ordering::SeqCst);
        match mode {
            ResumeMode::WithCheckpoint
            | ResumeMode::RetryInPlaceWithCheckpoint
            | ResumeMode::LegacyWithoutCheckpoint => {
                assert_eq!(
                    fetches_after_resume, fetches_before_restart,
                    "in-place postproc resume must issue ZERO NNTP data requests"
                );
            }
            ResumeMode::MissingLocalVolumeFallback
            | ResumeMode::LegacyMissingLocalVolumeFallback => {
                assert_eq!(
                    fetches_after_resume,
                    fetches_before_restart + 1,
                    "synced/reconciled job_files must re-fetch ONLY the 1 missing local volume"
                );
            }
        }

        // Published exactly once, with exact payloads and no leftover `.7z.001..N` volumes.
        let final_dir = done.final_dir.unwrap();
        assert_eq!(
            std::fs::read(final_dir.join("video.mkv")).unwrap(),
            payload_a
        );
        assert_eq!(
            std::fs::read(final_dir.join("audio.flac")).unwrap(),
            payload_b
        );
        for vp in &vols {
            let name = vp.file_name().unwrap();
            assert!(!final_dir.join(name).exists());
        }
        let complete_entries: Vec<PathBuf> = std::fs::read_dir(data_dir.join("complete"))
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        assert_eq!(
            complete_entries.len(),
            1,
            "release must be published exactly once, found {complete_entries:?}"
        );
        let history = eng2.list_history(false, false, None, None).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].nzo_id, nzo_id);
        assert!(!work_dir.exists() || std::fs::read_dir(&work_dir).unwrap().next().is_none());

        srv.abort();
    }

    run_case(ResumeMode::WithCheckpoint).await;
    run_case(ResumeMode::RetryInPlaceWithCheckpoint).await;
    run_case(ResumeMode::LegacyWithoutCheckpoint).await;
    run_case(ResumeMode::MissingLocalVolumeFallback).await;
    run_case(ResumeMode::LegacyMissingLocalVolumeFallback).await;
}

#[tokio::test]
async fn legacy_resume_does_not_skip_missing_unprotected_nzb_file() {
    use nzbrush_core::archive::create_7z_volumes;
    use nzbrush_core::config::{EncryptedArchivePolicy, PostProcessLevel};
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    let gen_bytes = |seed: u64, len: usize| -> Vec<u8> {
        let mut s = seed;
        (0..len)
            .map(|_| {
                s = s
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (s >> 33) as u8
            })
            .collect()
    };
    let payload_a = gen_bytes(0xBEEF_0001, 16_384);
    let payload_b = gen_bytes(0xBEEF_0002, 8_192);

    let real_pw = "RealExtrasPass#2026";
    let wrong_pw = "WrongExtrasPass#0000";
    let vols = create_7z_volumes(
        &[("video.mkv", &payload_a), ("audio.flac", &payload_b)],
        &src_dir,
        "release",
        4096,
        Some(real_pw),
        true,
    )
    .unwrap();
    assert!(vols.len() >= 4);

    // Primary PAR2 set covering the multi-volume 7z archive.
    let par2_paths = create_par2_set(&vols, &src_dir, "release", 2048, &[(0, 2)]).unwrap();
    let base_par2 = par2_paths
        .iter()
        .find(|p| p.file_name().and_then(|n| n.to_str()) == Some("release.par2"))
        .expect("base release.par2 must exist")
        .clone();
    let base_par2_len = std::fs::metadata(&base_par2).unwrap().len() as usize;

    // Second PAR2 set protecting `release.par2` itself so total PAR2-covered files on disk
    // (`vols.len() + 1`) equals `data_job_files.len()` (`vols.len() + 1` including `extras.txt`),
    // ensuring a pure count heuristic would falsely mask the missing unprotected `extras.txt`.
    let meta_par2_paths = create_par2_set(
        std::slice::from_ref(&base_par2),
        &src_dir,
        "meta",
        1024,
        &[],
    )
    .unwrap();

    // Unprotected companion NZB file padded to the exact same byte length as `release.par2`
    // (different content/CRC32) so length-only matching would also fail without CRC32 verification.
    let mut extras_bytes = b"Release notes and metadata for legacy resume test\n".to_vec();
    extras_bytes.resize(base_par2_len.max(extras_bytes.len()), b'X');
    assert_eq!(extras_bytes.len(), base_par2_len);

    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut files_xml = String::new();

    for (idx, p) in par2_paths.iter().chain(meta_par2_paths.iter()).enumerate() {
        let raw = std::fs::read(p).unwrap();
        let pname = p.file_name().unwrap().to_str().unwrap();
        let mid = format!("par2_{idx}@extras7z.test");
        let yenc = encode_yenc(
            &raw,
            pname,
            128,
            Some((
                1,
                1,
                1,
                raw.len() as u64,
                raw.len() as u64,
                Some(crc32fast::hash(&raw)),
            )),
        );
        bodies.insert(format!("<{mid}>"), yenc);
        files_xml.push_str(&format!(
            "  <file poster=\"t@extras7z.test\" date=\"1700000000\" subject=\"rel - &quot;{pname}&quot; yEnc (1/1)\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
             </file>\n",
            raw.len()
        ));
    }

    // Publish the 7z volumes under obfuscated names so PAR2 renames them on disk.
    for (idx, vp) in vols.iter().enumerate() {
        let raw = std::fs::read(vp).unwrap();
        let obf_name = format!("obf_{:04}.dat", idx + 1);
        let mid = format!("data_{idx}@extras7z.test");
        let yenc = encode_yenc(
            &raw,
            &obf_name,
            128,
            Some((
                1,
                1,
                1,
                raw.len() as u64,
                raw.len() as u64,
                Some(crc32fast::hash(&raw)),
            )),
        );
        bodies.insert(format!("<{mid}>"), yenc);
        files_xml.push_str(&format!(
            "  <file poster=\"t@extras7z.test\" date=\"1700000000\" subject=\"rel - &quot;{obf_name}&quot; yEnc (1/1)\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
             </file>\n",
            raw.len()
        ));
    }

    // Unprotected companion file `extras.txt` (not covered by any PAR2 set).
    let extras_mid = "extras_0@extras7z.test";
    let extras_yenc = encode_yenc(
        &extras_bytes,
        "extras.txt",
        128,
        Some((
            1,
            1,
            1,
            extras_bytes.len() as u64,
            extras_bytes.len() as u64,
            Some(crc32fast::hash(&extras_bytes)),
        )),
    );
    bodies.insert(format!("<{extras_mid}>"), extras_yenc);
    files_xml.push_str(&format!(
        "  <file poster=\"t@extras7z.test\" date=\"1700000000\" subject=\"rel - &quot;extras.txt&quot; yEnc (1/1)\">\n\
         <groups><group>alt.binaries.test</group></groups>\n\
         <segments><segment bytes=\"{}\" number=\"1\">{extras_mid}</segment></segments>\n\
         </file>\n",
        extras_bytes.len()
    ));

    let nzb_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{files_xml}</nzb>"
    );

    let body_requests = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_bodies = Arc::new(bodies);
    let srv = tokio::spawn({
        let srv_bodies = Arc::clone(&srv_bodies);
        let body_requests = Arc::clone(&body_requests);
        async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let srv_bodies = Arc::clone(&srv_bodies);
                let body_requests = Arc::clone(&body_requests);
                tokio::spawn(async move {
                    let (r, mut w) = socket.into_split();
                    let mut br = BufReader::new(r);
                    let _ = w.write_all(b"200 ready\r\n").await;
                    let mut line = String::new();
                    loop {
                        line.clear();
                        let Ok(n) = br.read_line(&mut line).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let trimmed = line.trim();
                        let upper = trimmed.to_ascii_uppercase();
                        if upper == "QUIT" {
                            let _ = w.write_all(b"205 bye\r\n").await;
                            break;
                        } else if upper.starts_with("GROUP ") {
                            let _ = w.write_all(b"211 1 1 1 alt.binaries.test\r\n").await;
                        } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                            body_requests.fetch_add(1, Ordering::SeqCst);
                            let mid = trimmed.split_whitespace().nth(1).unwrap_or("").to_string();
                            if let Some(raw) = srv_bodies.get(&mid) {
                                let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                resp.extend_from_slice(&dot_stuff_body(raw));
                                let _ = w.write_all(&resp).await;
                            } else {
                                let _ = w.write_all(b"430 no such article\r\n").await;
                            }
                            let _ = w.flush().await;
                        } else {
                            let _ = w.write_all(b"500 unknown\r\n").await;
                        }
                    }
                });
            }
        }
    });

    let data_dir = tmp.path().join("data");
    let make_cfg = || {
        let mut cfg = Config::with_base_dir(&data_dir);
        cfg.pause_on_pwrar = EncryptedArchivePolicy::Pause;
        cfg.default_pp = PostProcessLevel::Delete;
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
        cfg
    };

    // Phase 1: Download everything -> PAR2 renames obfuscated 7z volumes -> pause on wrong password.
    let nzo_id = {
        let eng1 = NzbEngine::new(make_cfg()).unwrap();
        let add = eng1
            .add_nzb_bytes(
                "obf_with_extras.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("ObfWithExtras".into()),
                    password: Some(wrong_pw.into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();
        eng1.run_until_idle().await.unwrap();

        let paused = eng1.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(paused.status, JobStatus::Paused);
        assert!(paused.work_dir.join("release.7z.001").is_file());
        assert!(paused.work_dir.join("extras.txt").is_file());

        // Simulate legacy pre-checkpoint state: clear checkpoint, revert DB names to obfuscated
        // names, AND delete the unprotected `extras.txt` from `work_dir`.
        eng1.store.clear_postproc_checkpoint(&nzo_id).unwrap();
        for idx in 0..vols.len() {
            let canon = format!("release.7z.{:03}", idx + 1);
            let obf = format!("obf_{:04}.dat", idx + 1);
            eng1.store.rename_job_file(&nzo_id, &canon, &obf).unwrap();
        }
        std::fs::remove_file(paused.work_dir.join("extras.txt")).unwrap();
        nzo_id
    };

    let fetches_before = body_requests.load(Ordering::SeqCst);
    assert!(fetches_before > 0);

    // Phase 2: Fresh engine -> supply correct password and resume via `resume_job_async`.
    let eng2 = NzbEngine::new(make_cfg()).unwrap();
    let _ = eng2.queue_repair();
    eng2.change_job_options(&nzo_id, None, None, None, Some(real_pw.into()))
        .unwrap();
    assert!(eng2.resume_job_async(&nzo_id).await.unwrap());

    let after_resume = eng2.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        after_resume.status,
        JobStatus::Queued,
        "missing unprotected extras.txt must NOT jump directly to Verifying"
    );

    eng2.run_until_idle().await.unwrap();

    let done = eng2.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        done.status,
        JobStatus::Completed,
        "fail_message={:?}, stage_log={:?}",
        done.fail_message,
        done.stage_log
    );
    assert!(done.published);

    let fetches_after = body_requests.load(Ordering::SeqCst);
    assert_eq!(
        fetches_after,
        fetches_before + 1,
        "must re-fetch ONLY the 1 missing unprotected file (extras.txt), not the intact PAR2-renamed 7z volumes"
    );

    let final_dir = done.final_dir.unwrap();
    assert_eq!(
        std::fs::read(final_dir.join("video.mkv")).unwrap(),
        payload_a
    );
    assert_eq!(
        std::fs::read(final_dir.join("audio.flac")).unwrap(),
        payload_b
    );
    assert_eq!(
        std::fs::read(final_dir.join("extras.txt")).unwrap(),
        extras_bytes
    );

    srv.abort();
}

#[test]
fn postproc_checkpoint_validates_known_stages() {
    use nzbrush_core::par2::compute_file_prefix_16k_md5;
    use nzbrush_core::state::{PostProcCheckpoint, PostProcCheckpointFile};

    let tmp = tempfile::tempdir().unwrap();
    let fpath = tmp.path().join("sample.7z.001");
    std::fs::write(&fpath, b"checkpoint payload bytes").unwrap();
    let (file_len, prefix_16k_md5) = compute_file_prefix_16k_md5(&fpath).unwrap();
    let make_cp = |stage: &str| PostProcCheckpoint {
        stage: stage.into(),
        verified_ok: true,
        files: vec![PostProcCheckpointFile {
            relative_path: "sample.7z.001".into(),
            file_len,
            prefix_16k_md5,
        }],
    };

    assert!(checkpoint::verify_postproc_checkpoint(
        tmp.path(),
        &make_cp("unpack")
    ));
    assert!(checkpoint::verify_postproc_checkpoint(
        tmp.path(),
        &make_cp("cleanup")
    ));
    assert!(checkpoint::verify_postproc_checkpoint(
        tmp.path(),
        &make_cp("unwanted_ext")
    ));
    assert!(!checkpoint::verify_postproc_checkpoint(
        tmp.path(),
        &make_cp("unknown_stage")
    ));
    assert!(!checkpoint::verify_postproc_checkpoint(
        tmp.path(),
        &make_cp("")
    ));
}

#[tokio::test]
async fn sevenz_recursive_nested_multivolume_unpack() {
    use nzbrush_core::archive::create_7z_volumes;
    use nzbrush_core::config::PostProcessLevel;
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let tmp = tempfile::tempdir().unwrap();
    let inner_dir = tmp.path().join("inner_src");
    let mut seed: u64 = 0xCAFE_1234_5678_9ABC;
    let inner_payload: Vec<u8> = (0..18_000)
        .map(|_| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u8
        })
        .collect();
    let pw = "Nested7zPass#2026";
    let inner_vols = create_7z_volumes(
        &[("nested_movie.mkv", &inner_payload)],
        &inner_dir,
        "inner",
        4096,
        Some(pw),
        true,
    )
    .unwrap();
    assert!(inner_vols.len() >= 4);

    let inner_entries_owned: Vec<(String, Vec<u8>)> = inner_vols
        .iter()
        .map(|p| {
            (
                p.file_name().unwrap().to_str().unwrap().to_string(),
                std::fs::read(p).unwrap(),
            )
        })
        .collect();
    let inner_entries: Vec<(&str, &[u8])> = inner_entries_owned
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();

    // Pack the nested `.7z.001..N` volumes inside an outer single-volume `.7z` archive.
    let outer_dir = tmp.path().join("outer_src");
    let outer_vols =
        create_7z_volumes(&inner_entries, &outer_dir, "outer", 0, None, false).unwrap();
    let outer_raw = std::fs::read(&outer_vols[0]).unwrap();
    let mid = "outer_0@nested7z.test";
    let yenc = encode_yenc(
        &outer_raw,
        "outer.7z",
        128,
        Some((
            1,
            1,
            1,
            outer_raw.len() as u64,
            outer_raw.len() as u64,
            Some(crc32fast::hash(&outer_raw)),
        )),
    );
    let mut bodies = HashMap::new();
    bodies.insert(format!("<{mid}>"), yenc);

    let nzb_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
           <file poster=\"t@nested7z.test\" date=\"1700000000\" subject=\"nested - &quot;outer.7z&quot; yEnc (1/1)\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
           </file>\n\
         </nzb>",
        outer_raw.len()
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_bodies = Arc::new(bodies);
    let srv = tokio::spawn({
        let srv_bodies = Arc::clone(&srv_bodies);
        async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let srv_bodies = Arc::clone(&srv_bodies);
                tokio::spawn(async move {
                    let (r, mut w) = socket.into_split();
                    let mut br = BufReader::new(r);
                    let _ = w.write_all(b"200 ready\r\n").await;
                    let mut line = String::new();
                    loop {
                        line.clear();
                        let Ok(n) = br.read_line(&mut line).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let trimmed = line.trim();
                        let upper = trimmed.to_ascii_uppercase();
                        if upper == "QUIT" {
                            let _ = w.write_all(b"205 bye\r\n").await;
                            break;
                        } else if upper.starts_with("GROUP ") {
                            let _ = w.write_all(b"211 1 1 1 alt.binaries.test\r\n").await;
                        } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                            let mid = trimmed.split_whitespace().nth(1).unwrap_or("").to_string();
                            if let Some(raw) = srv_bodies.get(&mid) {
                                let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                resp.extend_from_slice(&dot_stuff_body(raw));
                                let _ = w.write_all(&resp).await;
                            } else {
                                let _ = w.write_all(b"430 no such article\r\n").await;
                            }
                            let _ = w.flush().await;
                        } else {
                            let _ = w.write_all(b"500 unknown\r\n").await;
                        }
                    }
                });
            }
        }
    });

    let data_dir = tmp.path().join("data");
    let mut cfg = Config::with_base_dir(&data_dir);
    cfg.recursive_unpack = true;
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
    let add = eng
        .add_nzb_bytes(
            "nested_7z.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("Nested7z".into()),
                password: Some(pw.into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    eng.run_until_idle().await.unwrap();

    let done = eng.get_job(&add.nzo_ids[0]).unwrap().unwrap();
    assert_eq!(
        done.status,
        JobStatus::Completed,
        "fail_message={:?}",
        done.fail_message
    );
    let final_dir = done.final_dir.unwrap();
    assert_eq!(
        std::fs::read(final_dir.join("nested_movie.mkv")).unwrap(),
        inner_payload
    );
    assert!(!final_dir.join("outer.7z").exists());
    for (name, _) in &inner_entries_owned {
        assert!(
            !final_dir.join(name).exists(),
            "nested 7z source volume {name} must be deleted after recursive unpack"
        );
    }

    srv.abort();
}

#[tokio::test]
async fn concurrent_retry_while_resume_completes_does_not_requeue_or_delete_history() {
    use nzbrush_core::archive::create_7z_volumes;
    use nzbrush_core::config::{EncryptedArchivePolicy, PostProcessLevel};
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    let mut seed: u64 = 0x1122_3344_5566_7788;
    let payload: Vec<u8> = (0..12_288)
        .map(|_| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u8
        })
        .collect();
    let real_pw = "ConcurrentRacePass#1";
    let wrong_pw = "ConcurrentRaceWrong#0";
    let vols = create_7z_volumes(
        &[("movie.mkv", &payload)],
        &src_dir,
        "race",
        4096,
        Some(real_pw),
        true,
    )
    .unwrap();
    let par2_paths = create_par2_set(&vols, &src_dir, "race", 2048, &[]).unwrap();

    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut files_xml = String::new();
    for (idx, p) in par2_paths.iter().chain(vols.iter()).enumerate() {
        let raw = std::fs::read(p).unwrap();
        let fname = p.file_name().unwrap().to_str().unwrap();
        let mid = format!("race_{idx}@concurrent.test");
        let yenc = encode_yenc(
            &raw,
            fname,
            128,
            Some((
                1,
                1,
                1,
                raw.len() as u64,
                raw.len() as u64,
                Some(crc32fast::hash(&raw)),
            )),
        );
        bodies.insert(format!("<{mid}>"), yenc);
        files_xml.push_str(&format!(
            "  <file poster=\"t@concurrent.test\" date=\"1700000000\" subject=\"race - &quot;{fname}&quot; yEnc (1/1)\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
             </file>\n",
            raw.len()
        ));
    }
    let nzb_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{files_xml}</nzb>"
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_bodies = Arc::new(bodies);
    let srv = tokio::spawn({
        let srv_bodies = Arc::clone(&srv_bodies);
        async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let srv_bodies = Arc::clone(&srv_bodies);
                tokio::spawn(async move {
                    let (r, mut w) = socket.into_split();
                    let mut br = BufReader::new(r);
                    let _ = w.write_all(b"200 ready\r\n").await;
                    let mut line = String::new();
                    loop {
                        line.clear();
                        let Ok(n) = br.read_line(&mut line).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let trimmed = line.trim();
                        let upper = trimmed.to_ascii_uppercase();
                        if upper == "QUIT" {
                            let _ = w.write_all(b"205 bye\r\n").await;
                            break;
                        } else if upper.starts_with("GROUP ") {
                            let _ = w.write_all(b"211 1 1 1 alt.binaries.test\r\n").await;
                        } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                            let mid = trimmed.split_whitespace().nth(1).unwrap_or("").to_string();
                            if let Some(raw) = srv_bodies.get(&mid) {
                                let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                resp.extend_from_slice(&dot_stuff_body(raw));
                                let _ = w.write_all(&resp).await;
                            } else {
                                let _ = w.write_all(b"430 no such article\r\n").await;
                            }
                            let _ = w.flush().await;
                        } else {
                            let _ = w.write_all(b"500 unknown\r\n").await;
                        }
                    }
                });
            }
        }
    });

    let data_dir = tmp.path().join("data");
    let mut cfg = Config::with_base_dir(&data_dir);
    cfg.pause_on_pwrar = EncryptedArchivePolicy::Pause;
    cfg.default_pp = PostProcessLevel::Delete;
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
    let add = eng
        .add_nzb_bytes(
            "race.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("RaceRelease".into()),
                password: Some(wrong_pw.into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();
    eng.run_until_idle().await.unwrap();
    assert_eq!(
        eng.get_job(&nzo_id).unwrap().unwrap().status,
        JobStatus::Paused
    );

    // Pause concurrent `retry_job_async` right after its async disk verification completes,
    // then race `resume_job_async` + full publish to `Completed` before releasing Retry!
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    *eng.retry_pre_apply_hook.lock() = Some(Arc::clone(&barrier));
    let retry_task = tokio::spawn({
        let eng = Arc::clone(&eng);
        let nzo_id = nzo_id.clone();
        async move {
            eng.retry_job_async(&nzo_id, None, Some(real_pw.into()))
                .await
        }
    });

    // Wait briefly until Retry has passed disk verification and consumed the test hook.
    for _ in 0..100 {
        if eng.retry_pre_apply_hook.lock().is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        eng.retry_pre_apply_hook.lock().is_none(),
        "retry task must reach pre-apply barrier"
    );

    // Concurrently supply the valid password, resume, and run to Completed + published!
    eng.change_job_options(&nzo_id, None, None, None, Some(real_pw.into()))
        .unwrap();
    assert!(eng.resume_job_async(&nzo_id).await.unwrap());
    eng.run_until_idle().await.unwrap();

    let completed = eng.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(completed.status, JobStatus::Completed);
    assert!(completed.published);
    let final_dir = completed.final_dir.clone().unwrap();
    assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);
    assert_eq!(eng.list_history(false, false, None, None).unwrap().len(), 1);

    // Release Retry so `apply_retry_in_place` runs against the now-Completed job.
    barrier.wait().await;
    let retry_outcome = retry_task.await.unwrap().unwrap();
    assert!(
        matches!(retry_outcome, RetryOutcome::Refused(_)),
        "concurrent Retry after completion must be Refused, got {retry_outcome:?}"
    );

    // Job MUST remain Completed + published and its History entry MUST remain intact!
    let after = eng.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(after.status, JobStatus::Completed);
    assert!(after.published);
    let history = eng.list_history(false, false, None, None).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].nzo_id, nzo_id);
    assert_eq!(history[0].status, "Completed");
    assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);

    // Direct store-level retry helpers must also refuse Completed/published jobs atomically.
    assert!(eng
        .store
        .reset_missing_segments_for_retry(&nzo_id, None)
        .is_err());
    let parsed = nzbrush_core::nzb::parse_nzb(nzb_xml.as_bytes(), false)
        .unwrap()
        .document;
    assert!(eng.store.merge_retry_nzb(&nzo_id, &parsed).is_err());
    assert_eq!(
        eng.get_job(&nzo_id).unwrap().unwrap().status,
        JobStatus::Completed
    );
    assert!(eng.get_job(&nzo_id).unwrap().unwrap().published);
    assert_eq!(eng.list_history(false, false, None, None).unwrap().len(), 1);

    srv.abort();
}

#[tokio::test]
async fn legacy_resume_re_fetches_missing_par2_index_and_allows_same_set_substitute() {
    use nzbrush_core::archive::create_7z_volumes;
    use nzbrush_core::config::{EncryptedArchivePolicy, PostProcessLevel};
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    enum MissingPar2Case {
        MissingIndexWithCorruptFile,
        SubstitutedBySameSetRecoveryVolume,
    }

    async fn run_case(case: MissingPar2Case) {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let gen_bytes = |seed: u64, len: usize| -> Vec<u8> {
            let mut s = seed;
            (0..len)
                .map(|_| {
                    s = s
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    (s >> 33) as u8
                })
                .collect()
        };

        let archive_payload = gen_bytes(0xAAAA_0001, 10_000);
        let file_b_orig = gen_bytes(0xBBBB_0002, 24_576); // > 16 KiB so we can corrupt past 16 KiB too
        let real_pw = "TwoPar2Pass#2026";
        let wrong_pw = "TwoPar2Wrong#0000";

        let vols_a = create_7z_volumes(
            &[("video.mkv", &archive_payload)],
            &src_dir,
            "set_a",
            4096,
            Some(real_pw),
            true,
        )
        .unwrap();
        let file_b_path = src_dir.join("companion_b.bin");
        std::fs::write(&file_b_path, &file_b_orig).unwrap();

        // Two independent PAR2 sets: Set A protects the 7z volumes, Set B protects companion_b.bin.
        let par2_a = create_par2_set(&vols_a, &src_dir, "set_a", 2048, &[]).unwrap();
        let par2_b = create_par2_set(
            std::slice::from_ref(&file_b_path),
            &src_dir,
            "set_b",
            2048,
            &[(0, 4)],
        )
        .unwrap();

        let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
        let mut files_xml = String::new();
        let mut all_paths: Vec<PathBuf> = Vec::new();
        all_paths.extend(par2_a.iter().cloned());
        all_paths.extend(par2_b.iter().cloned());
        all_paths.extend(vols_a.iter().cloned());
        all_paths.push(file_b_path.clone());

        for (idx, p) in all_paths.iter().enumerate() {
            let raw = std::fs::read(p).unwrap();
            let fname = p.file_name().unwrap().to_str().unwrap();
            let mid = format!("twopar_{idx}@par2miss.test");
            let yenc = encode_yenc(
                &raw,
                fname,
                128,
                Some((
                    1,
                    1,
                    1,
                    raw.len() as u64,
                    raw.len() as u64,
                    Some(crc32fast::hash(&raw)),
                )),
            );
            bodies.insert(format!("<{mid}>"), yenc);
            files_xml.push_str(&format!(
                "  <file poster=\"t@par2miss.test\" date=\"1700000000\" subject=\"twopar - &quot;{fname}&quot; yEnc (1/1)\">\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
                 </file>\n",
                raw.len()
            ));
        }
        let nzb_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{files_xml}</nzb>"
        );

        let body_requests = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_bodies = Arc::new(bodies);
        let srv = tokio::spawn({
            let srv_bodies = Arc::clone(&srv_bodies);
            let body_requests = Arc::clone(&body_requests);
            async move {
                loop {
                    let Ok((socket, _)) = listener.accept().await else {
                        break;
                    };
                    let srv_bodies = Arc::clone(&srv_bodies);
                    let body_requests = Arc::clone(&body_requests);
                    tokio::spawn(async move {
                        let (r, mut w) = socket.into_split();
                        let mut br = BufReader::new(r);
                        let _ = w.write_all(b"200 ready\r\n").await;
                        let mut line = String::new();
                        loop {
                            line.clear();
                            let Ok(n) = br.read_line(&mut line).await else {
                                break;
                            };
                            if n == 0 {
                                break;
                            }
                            let trimmed = line.trim();
                            let upper = trimmed.to_ascii_uppercase();
                            if upper == "QUIT" {
                                let _ = w.write_all(b"205 bye\r\n").await;
                                break;
                            } else if upper.starts_with("GROUP ") {
                                let _ = w.write_all(b"211 1 1 1 alt.binaries.test\r\n").await;
                            } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                                body_requests.fetch_add(1, Ordering::SeqCst);
                                let mid =
                                    trimmed.split_whitespace().nth(1).unwrap_or("").to_string();
                                if let Some(raw) = srv_bodies.get(&mid) {
                                    let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                    resp.extend_from_slice(&dot_stuff_body(raw));
                                    let _ = w.write_all(&resp).await;
                                } else {
                                    let _ = w.write_all(b"430 no such article\r\n").await;
                                }
                                let _ = w.flush().await;
                            } else {
                                let _ = w.write_all(b"500 unknown\r\n").await;
                            }
                        }
                    });
                }
            }
        });

        let data_dir = tmp.path().join("data");
        let make_cfg = || {
            let mut cfg = Config::with_base_dir(&data_dir);
            cfg.pause_on_pwrar = EncryptedArchivePolicy::Pause;
            cfg.default_pp = PostProcessLevel::Delete;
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
            cfg
        };

        let nzo_id = {
            let eng1 = NzbEngine::new(make_cfg()).unwrap();
            let add = eng1
                .add_nzb_bytes(
                    "two_par2.nzb",
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some("TwoPar2Release".into()),
                        password: Some(wrong_pw.into()),
                        pp: Some(PostProcessLevel::Delete),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let nzo_id = add.nzo_ids[0].clone();
            eng1.run_until_idle().await.unwrap();
            let paused = eng1.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(paused.status, JobStatus::Paused);

            // Simulate legacy paused job without checkpoint.
            eng1.store.clear_postproc_checkpoint(&nzo_id).unwrap();

            // Delete Set B's base index `set_b.par2` and corrupt `companion_b.bin` in-place
            // preserving exact length!
            std::fs::remove_file(paused.work_dir.join("set_b.par2")).unwrap();
            let mut corrupt_b = file_b_orig.clone();
            match case {
                MissingPar2Case::MissingIndexWithCorruptFile => {
                    // Corrupt first bytes (and keep exact length) with NO Set B metadata on disk.
                    for b in &mut corrupt_b[..64] {
                        *b ^= 0xFF;
                    }
                    std::fs::write(paused.work_dir.join("companion_b.bin"), &corrupt_b).unwrap();
                }
                MissingPar2Case::SubstitutedBySameSetRecoveryVolume => {
                    // Place Set B's same-set recovery volume on disk as a metadata substitute,
                    // and corrupt companion_b.bin past 16 KiB (same length + same hash_16k!).
                    let rec_src = par2_b
                        .iter()
                        .find(|p| p.file_name().unwrap().to_str().unwrap().contains(".vol"))
                        .unwrap();
                    let rec_name = rec_src.file_name().unwrap();
                    std::fs::copy(rec_src, paused.work_dir.join(rec_name)).unwrap();
                    for b in &mut corrupt_b[18_000..18_064] {
                        *b ^= 0xAA;
                    }
                    std::fs::write(paused.work_dir.join("companion_b.bin"), &corrupt_b).unwrap();
                }
            }
            nzo_id
        };

        let fetches_before = body_requests.load(Ordering::SeqCst);
        let eng2 = NzbEngine::new(make_cfg()).unwrap();
        let _ = eng2.queue_repair();
        eng2.change_job_options(&nzo_id, None, None, None, Some(real_pw.into()))
            .unwrap();
        assert!(eng2.resume_job_async(&nzo_id).await.unwrap());

        let after_resume = eng2.get_job(&nzo_id).unwrap().unwrap();
        match case {
            MissingPar2Case::MissingIndexWithCorruptFile => {
                assert_eq!(
                    after_resume.status,
                    JobStatus::Queued,
                    "missing required PAR2 index with no same-set metadata substitute must fall back to Queued"
                );
            }
            MissingPar2Case::SubstitutedBySameSetRecoveryVolume => {
                assert_eq!(
                    after_resume.status,
                    JobStatus::Verifying,
                    "same-set PAR2 volume with complete metadata should substitute for missing base index"
                );
            }
        }

        eng2.run_until_idle().await.unwrap();
        let done = eng2.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        let final_dir = done.final_dir.unwrap();
        assert_eq!(
            std::fs::read(final_dir.join("video.mkv")).unwrap(),
            archive_payload
        );
        // Crucially, in BOTH cases Set B caught and repaired the corrupted companion_b.bin!
        assert_eq!(
            std::fs::read(final_dir.join("companion_b.bin")).unwrap(),
            file_b_orig,
            "corrupted companion_b.bin must NEVER be published unverified/unrepaired"
        );

        let fetches_after = body_requests.load(Ordering::SeqCst);
        match case {
            MissingPar2Case::MissingIndexWithCorruptFile => {
                assert!(
                    fetches_after > fetches_before,
                    "missing set_b.par2 must trigger re-download before verify/repair"
                );
            }
            MissingPar2Case::SubstitutedBySameSetRecoveryVolume => {
                assert_eq!(
                    fetches_after, fetches_before,
                    "same-set recovery volume on disk should verify and repair with zero extra NNTP fetches"
                );
            }
        }

        srv.abort();
    }

    run_case(MissingPar2Case::MissingIndexWithCorruptFile).await;
    run_case(MissingPar2Case::SubstitutedBySameSetRecoveryVolume).await;
}

fn test_deterministic_payload(seed: u64, len: usize) -> Vec<u8> {
    let mut s = seed;
    (0..len)
        .map(|_| {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (s >> 33) as u8
        })
        .collect()
}

fn make_7z_test_config(
    data_dir: &Path,
    port: u16,
    pause_on_pwrar: nzbrush_core::config::EncryptedArchivePolicy,
) -> Config {
    let mut cfg = Config::with_base_dir(data_dir);
    cfg.pause_on_pwrar = pause_on_pwrar;
    cfg.default_pp = PostProcessLevel::Delete;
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
    cfg
}

async fn spawn_7z_password_fixture(
    src_dir: &Path,
    stem: &str,
    entries: &[(&str, &[u8])],
    volume_size: usize,
    password: Option<&str>,
    encrypt_header: bool,
    meta_password: Option<&str>,
) -> (Vec<PathBuf>, String, u16, tokio::task::JoinHandle<()>) {
    use nzbrush_core::archive::create_7z_volumes;
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let vols = create_7z_volumes(
        entries,
        src_dir,
        stem,
        volume_size,
        password,
        encrypt_header,
    )
    .unwrap();

    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut files_xml = String::new();
    for (idx, p) in vols.iter().enumerate() {
        let raw = std::fs::read(p).unwrap();
        let fname = p.file_name().unwrap().to_str().unwrap();
        let mid = format!("{stem}_{idx}@pw7z.test");
        let yenc = encode_yenc(
            &raw,
            fname,
            128,
            Some((
                1,
                1,
                1,
                raw.len() as u64,
                raw.len() as u64,
                Some(crc32fast::hash(&raw)),
            )),
        );
        bodies.insert(format!("<{mid}>"), yenc);
        files_xml.push_str(&format!(
            "  <file poster=\"t@pw7z.test\" date=\"1700000000\" subject=\"{stem} - &quot;{fname}&quot; yEnc (1/1)\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
             </file>\n",
            raw.len()
        ));
    }
    let head_xml = match meta_password {
        Some(mpw) => format!("  <head>\n    <meta type=\"password\">{mpw}</meta>\n  </head>\n"),
        None => String::new(),
    };
    let nzb_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{head_xml}{files_xml}</nzb>"
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_bodies = Arc::new(bodies);
    let srv = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let srv_bodies = Arc::clone(&srv_bodies);
            tokio::spawn(async move {
                let (r, mut w) = socket.into_split();
                let mut br = BufReader::new(r);
                let _ = w.write_all(b"200 ready\r\n").await;
                let mut line = String::new();
                loop {
                    line.clear();
                    let Ok(n) = br.read_line(&mut line).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let trimmed = line.trim();
                    let upper = trimmed.to_ascii_uppercase();
                    if upper == "QUIT" {
                        let _ = w.write_all(b"205 bye\r\n").await;
                        break;
                    } else if upper.starts_with("GROUP ") {
                        let _ = w.write_all(b"211 1 1 1 alt.binaries.test\r\n").await;
                    } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                        let mid = trimmed.split_whitespace().nth(1).unwrap_or("").to_string();
                        if let Some(raw) = srv_bodies.get(&mid) {
                            let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                            resp.extend_from_slice(&dot_stuff_body(raw));
                            let _ = w.write_all(&resp).await;
                        } else {
                            let _ = w.write_all(b"430 no such article\r\n").await;
                        }
                        let _ = w.flush().await;
                    } else {
                        let _ = w.write_all(b"500 unknown\r\n").await;
                    }
                }
            });
        }
    });

    (vols, nzb_xml, port, srv)
}

#[tokio::test]
async fn test_password_fallback_to_nzb_meta_when_filename_password_is_wrong() {
    use nzbrush_core::config::EncryptedArchivePolicy;

    let tmp = tempfile::tempdir().unwrap();
    let payload = test_deterministic_payload(0x7001_0001, 10_240);
    let real_pw = "RealMetaPass#7";
    let (_, nzb_xml, port, srv) = spawn_7z_password_fixture(
        &tmp.path().join("src"),
        "metafb",
        &[("movie.mkv", &payload)],
        4096,
        Some(real_pw),
        true,
        Some(real_pw),
    )
    .await;

    let cfg = make_7z_test_config(
        &tmp.path().join("data"),
        port,
        EncryptedArchivePolicy::Pause,
    );
    let eng = NzbEngine::new(cfg).unwrap();
    let add = eng
        .add_nzb_bytes(
            "Release{{WrongFilenamePass}}.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();
    let initial = eng.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        initial.password.as_deref(),
        Some("WrongFilenamePass"),
        "higher-precedence filename password should populate job.password initially"
    );

    eng.run_until_idle().await.unwrap();

    let done = eng.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        done.status,
        JobStatus::Completed,
        "fail_message={:?}, stage_log={:?}",
        done.fail_message,
        done.stage_log
    );
    assert!(done.published);
    let final_dir = done.final_dir.unwrap();
    assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);

    srv.abort();
}

#[tokio::test]
async fn test_indexer_header_password_persists_across_restart_and_falls_back() {
    use nzbrush_core::config::EncryptedArchivePolicy;

    let tmp = tempfile::tempdir().unwrap();
    let payload = test_deterministic_payload(0x7002_0002, 10_240);
    let header_pw = "HeaderSurvivesRestart#9";
    let (_, nzb_xml, port, srv) = spawn_7z_password_fixture(
        &tmp.path().join("src"),
        "hdrpw",
        &[("movie.mkv", &payload)],
        4096,
        Some(header_pw),
        true,
        None,
    )
    .await;

    let data_dir = tmp.path().join("data");
    let nzo_id = {
        let eng1 = NzbEngine::new(make_7z_test_config(
            &data_dir,
            port,
            EncryptedArchivePolicy::Pause,
        ))
        .unwrap();
        let add = eng1
            .add_nzb_bytes(
                "Release{{WrongFilenamePass}}.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    indexer_header_pw: Some(header_pw.into()),
                    priority: Some(Priority::Paused),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();
        let initial = eng1.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(initial.status, JobStatus::Paused);
        assert_eq!(initial.password.as_deref(), Some("WrongFilenamePass"));
        assert_eq!(
            eng1.store
                .get_job_indexer_password(&nzo_id)
                .unwrap()
                .as_deref(),
            Some(header_pw)
        );
        nzo_id
    };

    // Brand-new engine instance backed by the same StateStore (empty in-memory HashMap).
    let eng2 = NzbEngine::new(make_7z_test_config(
        &data_dir,
        port,
        EncryptedArchivePolicy::Pause,
    ))
    .unwrap();
    let _ = eng2.queue_repair();
    assert!(
        eng2.indexer_passwords.lock().is_empty(),
        "restarted engine must start with an empty in-memory indexer_passwords map"
    );
    eng2.change_job_priority(&nzo_id, Priority::Normal).unwrap();
    assert!(eng2.resume_job_async(&nzo_id).await.unwrap());
    eng2.run_until_idle().await.unwrap();

    let done = eng2.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        done.status,
        JobStatus::Completed,
        "fail_message={:?}, stage_log={:?}",
        done.fail_message,
        done.stage_log
    );
    assert!(done.published);
    let final_dir = done.final_dir.unwrap();
    assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);

    srv.abort();
}

#[tokio::test]
async fn test_whitespace_padded_password_extracts_end_to_end() {
    use nzbrush_core::config::EncryptedArchivePolicy;

    let tmp = tempfile::tempdir().unwrap();
    let padded_pw = " pad secret ";

    // 1. Whitespace-padded password delivered via NZB `<meta type="password">`.
    let payload_meta = test_deterministic_payload(0x7003_0001, 10_240);
    let (_, nzb_meta, port_meta, srv_meta) = spawn_7z_password_fixture(
        &tmp.path().join("src_meta"),
        "padmeta",
        &[("movie.mkv", &payload_meta)],
        4096,
        Some(padded_pw),
        true,
        Some(padded_pw),
    )
    .await;
    let eng_meta = NzbEngine::new(make_7z_test_config(
        &tmp.path().join("data_meta"),
        port_meta,
        EncryptedArchivePolicy::Pause,
    ))
    .unwrap();
    let nzo_meta = eng_meta
        .add_nzb_bytes(
            "PaddedMeta.nzb",
            nzb_meta.as_bytes(),
            AddJobOptions {
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    eng_meta.run_until_idle().await.unwrap();
    let done_meta = eng_meta.get_job(&nzo_meta).unwrap().unwrap();
    assert_eq!(
        done_meta.status,
        JobStatus::Completed,
        "meta padded pw failed: fail_message={:?}, stage_log={:?}",
        done_meta.fail_message,
        done_meta.stage_log
    );
    assert!(done_meta.published);
    assert_eq!(
        std::fs::read(done_meta.final_dir.unwrap().join("movie.mkv")).unwrap(),
        payload_meta
    );
    srv_meta.abort();

    // 2. Whitespace-padded password delivered via manual `AddJobOptions.password`.
    let payload_manual = test_deterministic_payload(0x7003_0002, 10_240);
    let (_, nzb_manual, port_manual, srv_manual) = spawn_7z_password_fixture(
        &tmp.path().join("src_manual"),
        "padmanual",
        &[("movie.mkv", &payload_manual)],
        4096,
        Some(padded_pw),
        true,
        None,
    )
    .await;
    let eng_manual = NzbEngine::new(make_7z_test_config(
        &tmp.path().join("data_manual"),
        port_manual,
        EncryptedArchivePolicy::Pause,
    ))
    .unwrap();
    let nzo_manual = eng_manual
        .add_nzb_bytes(
            "PaddedManual.nzb",
            nzb_manual.as_bytes(),
            AddJobOptions {
                password: Some(padded_pw.into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    eng_manual.run_until_idle().await.unwrap();
    let done_manual = eng_manual.get_job(&nzo_manual).unwrap().unwrap();
    assert_eq!(
        done_manual.status,
        JobStatus::Completed,
        "manual padded pw failed: fail_message={:?}, stage_log={:?}",
        done_manual.fail_message,
        done_manual.stage_log
    );
    assert!(done_manual.published);
    assert_eq!(
        std::fs::read(done_manual.final_dir.unwrap().join("movie.mkv")).unwrap(),
        payload_manual
    );
    srv_manual.abort();
}

#[tokio::test]
async fn test_7z_wrong_password_delete_mode_does_not_publish_or_delete_archives() {
    use nzbrush_core::config::EncryptedArchivePolicy;

    let real_pw = "DeleteSafeReal#42";
    let wrong_pw = "DeleteSafeWrong#00";

    for encrypt_header in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let payload = test_deterministic_payload(
            if encrypt_header {
                0x7004_0002
            } else {
                0x7004_0001
            },
            10_240,
        );
        let stem = if encrypt_header {
            "delsafe_enc_hdr"
        } else {
            "delsafe_plain_hdr"
        };
        let (vols, nzb_xml, port, srv) = spawn_7z_password_fixture(
            &tmp.path().join("src"),
            stem,
            &[("movie.mkv", &payload)],
            4096,
            Some(real_pw),
            encrypt_header,
            None,
        )
        .await;
        let orig_vols: Vec<(std::ffi::OsString, Vec<u8>)> = vols
            .iter()
            .map(|p| {
                (
                    p.file_name().unwrap().to_os_string(),
                    std::fs::read(p).unwrap(),
                )
            })
            .collect();

        // 1. Delete mode + Ignore policy + keep_broken_archives=true with wrong password:
        //    must FAIL without publishing anything or deleting source `.7z.*` archives.
        let data_ignore = tmp.path().join("data_ignore");
        let mut cfg_ignore =
            make_7z_test_config(&data_ignore, port, EncryptedArchivePolicy::Ignore);
        cfg_ignore.keep_broken_archives = true;
        let complete_ignore = cfg_ignore.complete_dir.clone();
        let eng_ignore = NzbEngine::new(cfg_ignore).unwrap();
        let id_ignore = eng_ignore
            .add_nzb_bytes(
                &format!("{stem}_ignore.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    password: Some(wrong_pw.into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();
        eng_ignore.run_until_idle().await.unwrap();
        let failed = eng_ignore.get_job(&id_ignore).unwrap().unwrap();
        assert_eq!(
            failed.status,
            JobStatus::Failed,
            "encrypt_header={encrypt_header}: wrong password must fail under Ignore policy"
        );
        assert!(!failed.published);
        assert!(failed.final_dir.is_none());
        assert!(
            std::fs::read_dir(&complete_ignore)
                .unwrap()
                .next()
                .is_none(),
            "complete_dir must stay empty on wrong-password failure"
        );
        assert!(
            !failed
                .work_dir
                .join(format!("_UNPACK_{id_ignore}"))
                .exists(),
            "_UNPACK_ staging dir must be removed on wrong-password failure"
        );
        for (name, bytes) in &orig_vols {
            let work_vol = failed.work_dir.join(name);
            assert!(
                work_vol.is_file(),
                "Delete mode must not delete source volume {} on wrong password",
                name.to_string_lossy()
            );
            assert_eq!(std::fs::read(&work_vol).unwrap(), *bytes);
        }

        // 2. Delete mode + Pause policy with wrong password:
        //    must PAUSE with all source volumes intact, then recover cleanly once given real_pw.
        let data_pause = tmp.path().join("data_pause");
        let cfg_pause = make_7z_test_config(&data_pause, port, EncryptedArchivePolicy::Pause);
        let complete_pause = cfg_pause.complete_dir.clone();
        let eng_pause = NzbEngine::new(cfg_pause).unwrap();
        let id_pause = eng_pause
            .add_nzb_bytes(
                &format!("{stem}_pause.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    password: Some(wrong_pw.into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();
        eng_pause.run_until_idle().await.unwrap();
        let paused = eng_pause.get_job(&id_pause).unwrap().unwrap();
        assert_eq!(
            paused.status,
            JobStatus::Paused,
            "encrypt_header={encrypt_header}: wrong password must pause under Pause policy"
        );
        assert!(!paused.published);
        assert!(paused.final_dir.is_none());
        assert!(
            std::fs::read_dir(&complete_pause).unwrap().next().is_none(),
            "complete_dir must stay empty while paused on wrong password"
        );
        for (name, bytes) in &orig_vols {
            let work_vol = paused.work_dir.join(name);
            assert!(
                work_vol.is_file(),
                "Delete mode must keep source volume {} intact while paused",
                name.to_string_lossy()
            );
            assert_eq!(std::fs::read(&work_vol).unwrap(), *bytes);
        }

        eng_pause
            .change_job_options(&id_pause, None, None, None, Some(real_pw.into()))
            .unwrap();
        assert!(eng_pause.resume_job_async(&id_pause).await.unwrap());
        eng_pause.run_until_idle().await.unwrap();
        let done = eng_pause.get_job(&id_pause).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "encrypt_header={encrypt_header}: resume with real_pw failed: fail_message={:?}",
            done.fail_message
        );
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);
        for (name, _) in &orig_vols {
            assert!(
                !final_dir.join(name).exists(),
                "Delete mode must omit source volume {} after successful unpack",
                name.to_string_lossy()
            );
        }

        srv.abort();
    }
}

fn build_multi_seg_nzb_fixture(
    tag: &str,
    files: &[(&str, &[u8], usize)],
) -> (String, HashMap<String, Vec<u8>>, Vec<Vec<String>>) {
    use nzbrush_core::yenc::encode_yenc;

    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut file_mids: Vec<Vec<String>> = Vec::with_capacity(files.len());
    let mut files_xml = String::new();

    for (fidx, &(fname, raw, seg_size)) in files.iter().enumerate() {
        assert!(!raw.is_empty(), "fixture file {fname} must be non-empty");
        let seg_sz = seg_size.max(64);
        let num_segs = raw.len().div_ceil(seg_sz).max(1);
        let file_crc = crc32fast::hash(raw);
        let mut mids = Vec::with_capacity(num_segs);
        let mut segs_xml = String::new();

        for sidx in 0..num_segs {
            let start = sidx * seg_sz;
            let end = ((sidx + 1) * seg_sz).min(raw.len());
            let chunk = &raw[start..end];
            let seg_num = (sidx + 1) as u32;
            let mid = format!("{tag}_f{fidx}_s{seg_num}@obfpar2.test");
            let bracketed = format!("<{mid}>");
            let yenc = encode_yenc(
                chunk,
                fname,
                128,
                Some((
                    seg_num,
                    num_segs as u32,
                    (start + 1) as u64,
                    end as u64,
                    raw.len() as u64,
                    if sidx + 1 == num_segs {
                        Some(file_crc)
                    } else {
                        None
                    },
                )),
            );
            bodies.insert(bracketed.clone(), yenc);
            mids.push(bracketed);
            segs_xml.push_str(&format!(
                "      <segment bytes=\"{}\" number=\"{seg_num}\">{mid}</segment>\n",
                chunk.len()
            ));
        }

        file_mids.push(mids);
        files_xml.push_str(&format!(
            "  <file poster=\"t@obfpar2.test\" date=\"1700000000\" subject=\"{tag} - &quot;{fname}&quot; yEnc (1/{num_segs})\">\n\
             \x20   <groups><group>alt.binaries.test</group></groups>\n\
             \x20   <segments>\n{segs_xml}    </segments>\n\
             \x20 </file>\n"
        ));
    }

    let nzb_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{files_xml}</nzb>"
    );
    (nzb_xml, bodies, file_mids)
}

async fn spawn_obf_par2_mock_nntp(
    bodies: HashMap<String, Vec<u8>>,
) -> (u16, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_bodies = Arc::new(bodies);
    let requested = Arc::new(Mutex::new(Vec::<String>::new()));
    let srv_req = Arc::clone(&requested);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let bmap = Arc::clone(&srv_bodies);
            let req = Arc::clone(&srv_req);
            tokio::spawn(async move {
                let (r, mut w) = socket.into_split();
                let mut br = BufReader::new(r);
                let _ = w.write_all(b"200 ready\r\n").await;
                let _ = w.flush().await;
                let mut line = String::new();
                loop {
                    line.clear();
                    let Ok(n) = br.read_line(&mut line).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let trimmed = line.trim();
                    let upper = trimmed.to_ascii_uppercase();
                    if upper == "QUIT" {
                        let _ = w.write_all(b"205 bye\r\n").await;
                        let _ = w.flush().await;
                        break;
                    } else if upper.starts_with("GROUP ") {
                        let _ = w.write_all(b"211 1 1 1 alt.binaries.test\r\n").await;
                        let _ = w.flush().await;
                    } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                        let mid = trimmed.split_whitespace().nth(1).unwrap_or("").to_string();
                        req.lock().push(mid.clone());
                        if let Some(raw) = bmap.get(&mid) {
                            let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                            resp.extend_from_slice(&dot_stuff_body(raw));
                            let _ = w.write_all(&resp).await;
                        } else {
                            let _ = w.write_all(b"430 no such article\r\n").await;
                        }
                        let _ = w.flush().await;
                    } else {
                        let _ = w.write_all(b"500 unknown\r\n").await;
                        let _ = w.flush().await;
                    }
                }
            });
        }
    });

    (port, requested, handle)
}

fn make_obf_par2_test_config(data_dir: &Path, port: u16, serial: bool) -> Config {
    let mut cfg = Config::with_base_dir(data_dir);
    cfg.default_pp = PostProcessLevel::Delete;
    if serial {
        cfg.articles_per_request = 1;
        cfg.max_inflight_articles = 1;
    }
    cfg.servers = vec![ServerConfig {
        name: "sim".into(),
        display_name: "sim".into(),
        host: "127.0.0.1".into(),
        port,
        connections: if serial { 1 } else { 2 },
        priority: 0,
        enabled: true,
        timeout_secs: 10,
        ..Default::default()
    }];
    cfg
}

#[test]
fn test_obfuscated_recovery_candidate_and_slice_detection_helpers() {
    use super::checkpoint::{file_has_par2_recovery_slices, may_hide_obfuscated_recovery};
    use nzbrush_core::par2::create_par2_set;

    let make_rec =
        |filename: &str, is_par2: bool, is_par2_recovery: bool, deleted: bool| JobFileRecord {
            nzo_id: "nzo_helper".into(),
            file_index: 0,
            filename: filename.into(),
            subject: String::new(),
            poster: String::new(),
            post_date: 0,
            declared_bytes: 1024,
            actual_total_size: None,
            declared_crc32: None,
            groups: Vec::new(),
            is_par2,
            is_par2_recovery,
            completed: false,
            deleted,
        };

    // Candidates that may hold recovery data
    assert!(may_hide_obfuscated_recovery(&make_rec(
        "set.vol00+04.par2",
        true,
        true,
        false
    )));
    assert!(may_hide_obfuscated_recovery(&make_rec(
        "d4f82b19.par2",
        true,
        false,
        false
    )));
    assert!(may_hide_obfuscated_recovery(&make_rec(
        "release.rev",
        false,
        false,
        false
    )));
    assert!(may_hide_obfuscated_recovery(&make_rec(
        "9a8b7c6d", false, false, false
    )));
    assert!(may_hide_obfuscated_recovery(&make_rec(
        "deadbeef.001",
        false,
        false,
        false
    )));
    assert!(may_hide_obfuscated_recovery(&make_rec(
        "obf.customext",
        false,
        false,
        false
    )));

    // Clearly recognized non-PAR2 data/archive/media/metadata files & deleted entries
    for non_candidate in [
        "movie.part1.rar",
        "movie.rar",
        "movie.r00",
        "movie.s12",
        "archive.7z",
        "archive.7z.001",
        "payload.bin",
        "companion.dat",
        "film.mkv",
        "notes.nfo",
        "subs.srt",
        "bundle.zip",
    ] {
        assert!(
            !may_hide_obfuscated_recovery(&make_rec(non_candidate, false, false, false)),
            "{non_candidate} must not be classified as an obfuscated recovery candidate"
        );
    }
    assert!(!may_hide_obfuscated_recovery(&make_rec(
        "9a8b7c6d", false, false, true
    )));
    assert!(!may_hide_obfuscated_recovery(&make_rec(
        "d4f82b19.par2",
        true,
        false,
        true
    )));

    // Real PAR2 packet scan checks
    let tmp = tempfile::tempdir().unwrap();
    let data_path = tmp.path().join("sample.bin");
    let data = test_deterministic_payload(0x51C0_0001, 16 * 1024);
    std::fs::write(&data_path, &data).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&data_path),
        tmp.path(),
        "sample",
        4096,
        &[(0, 2)],
    )
    .unwrap();
    assert_eq!(par2_paths.len(), 2);

    let obf_rec_par2 = tmp.path().join("d4f82b19.par2");
    std::fs::copy(&par2_paths[1], &obf_rec_par2).unwrap();
    let obf_rec_noext = tmp.path().join("9a8b7c6d");
    std::fs::copy(&par2_paths[1], &obf_rec_noext).unwrap();
    let obf_idx_noext = tmp.path().join("e5f60718");
    std::fs::copy(&par2_paths[0], &obf_idx_noext).unwrap();
    let non_par2_noext = tmp.path().join("a1b2c3d4");
    std::fs::copy(&data_path, &non_par2_noext).unwrap();

    assert!(!file_has_par2_recovery_slices(&par2_paths[0]));
    assert!(file_has_par2_recovery_slices(&par2_paths[1]));
    assert!(file_has_par2_recovery_slices(&obf_rec_par2));
    assert!(file_has_par2_recovery_slices(&obf_rec_noext));
    assert!(!file_has_par2_recovery_slices(&obf_idx_noext));
    assert!(!file_has_par2_recovery_slices(&data_path));
    assert!(!file_has_par2_recovery_slices(&non_par2_noext));
}

#[tokio::test]
async fn test_obfuscated_par2_recovery_volume_name_repairs_missing_article() {
    use nzbrush_core::archive::create_rar4_volumes_real;
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = test_deterministic_payload(0x0BF1_0001, 48 * 1024);
    let vol_names = vec![
        "release.part1.rar".to_string(),
        "release.part2.rar".to_string(),
    ];
    let vol_paths = create_rar4_volumes_real(
        &[("movie.mkv", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let par2_paths = create_par2_set(&vol_paths, &src_dir, "release", 4096, &[(0, 6)]).unwrap();
    assert_eq!(par2_paths.len(), 2);

    let par2_idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let par2_rec_bytes = std::fs::read(&par2_paths[1]).unwrap();
    let vol1_bytes = std::fs::read(&vol_paths[0]).unwrap();
    let vol2_bytes = std::fs::read(&vol_paths[1]).unwrap();

    // Obfuscated `.par2` recovery volume name (NO `.vol` suffix) + obfuscated RAR volume names.
    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
        "obf_par2_ext",
        &[
            ("a7c391e0.par2", par2_idx_bytes.as_slice(), 16 * 1024),
            ("d4f82b19.par2", par2_rec_bytes.as_slice(), 16 * 1024),
            ("7b2e4a91.part1.rar", vol1_bytes.as_slice(), 8192),
            ("91c4e022.part2.rar", vol2_bytes.as_slice(), 8192),
        ],
    );
    // Drop segment 2 of the first archive volume (430 Not Found -> 2 missing PAR2 slices).
    assert!(bodies.remove(&file_mids[2][1]).is_some());

    let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
    let engine = NzbEngine::new(make_obf_par2_test_config(
        &tmp.path().join("data"),
        port,
        false,
    ))
    .unwrap();

    let nzo_id = engine
        .add_nzb_bytes(
            "obf_par2_ext.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("ObfPar2ExtRelease".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    engine.run_until_idle().await.unwrap();

    let done = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        done.status,
        JobStatus::Completed,
        "obfuscated .par2 recovery volume must not abort prematurely: fail_message={:?}, stage_log={:?}",
        done.fail_message,
        done.stage_log
    );
    assert!(done.fail_message.is_empty());
    assert!(done.published);
    let final_dir = done.final_dir.unwrap();
    assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);

    srv.abort();
}

#[tokio::test]
async fn test_fully_obfuscated_extensionless_par2_repairs_missing_article() {
    use nzbrush_core::archive::create_rar4_volumes_real;
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = test_deterministic_payload(0x0BF2_0002, 48 * 1024);
    let vol_names = vec![
        "release.part1.rar".to_string(),
        "release.part2.rar".to_string(),
    ];
    let vol_paths = create_rar4_volumes_real(
        &[("movie.mkv", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let par2_paths = create_par2_set(&vol_paths, &src_dir, "release", 4096, &[(0, 6)]).unwrap();
    assert_eq!(par2_paths.len(), 2);

    let par2_idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let par2_rec_bytes = std::fs::read(&par2_paths[1]).unwrap();
    let vol1_bytes = std::fs::read(&vol_paths[0]).unwrap();
    let vol2_bytes = std::fs::read(&vol_paths[1]).unwrap();

    // Worst-case order: damaged extensionless archive volume FIRST, PAR2 recovery volume LAST,
    // with NO `.par2` and NO `.rar` extension anywhere in the NZB.
    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
        "obf_noext",
        &[
            ("a1b2c3d4", vol1_bytes.as_slice(), 8192),
            ("b2c3d4e5", vol2_bytes.as_slice(), 8192),
            ("e5f60718", par2_idx_bytes.as_slice(), 16 * 1024),
            ("9a8b7c6d", par2_rec_bytes.as_slice(), 16 * 1024),
        ],
    );
    // Drop segment 2 of `a1b2c3d4` (missing article on the very first file downloaded!).
    assert!(bodies.remove(&file_mids[0][1]).is_some());

    let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
    // Serial mode guarantees `a1b2c3d4` finishes with its missing segment BEFORE any PAR2 file starts.
    let engine = NzbEngine::new(make_obf_par2_test_config(
        &tmp.path().join("data"),
        port,
        true,
    ))
    .unwrap();

    let nzo_id = engine
        .add_nzb_bytes(
            "obf_noext.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("FullyObfExtensionlessRelease".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    engine.run_until_idle().await.unwrap();

    let done = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        done.status,
        JobStatus::Completed,
        "extensionless obfuscated release must download remaining files, discover PAR2 by magic, repair and extract: fail_message={:?}, stage_log={:?}",
        done.fail_message,
        done.stage_log
    );
    assert!(done.fail_message.is_empty());
    assert!(done.published);
    let final_dir = done.final_dir.unwrap();
    assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);

    srv.abort();
}

#[tokio::test]
async fn test_multiset_obfuscated_par2_recovery_volumes_repair_missing_article() {
    use nzbrush_core::archive::create_rar4_volumes_real;
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let src_a = tmp.path().join("src_a");
    let src_b = tmp.path().join("src_b");
    std::fs::create_dir_all(&src_a).unwrap();
    std::fs::create_dir_all(&src_b).unwrap();

    let payload_a = test_deterministic_payload(0x0BF3_000A, 48 * 1024);
    let payload_b = test_deterministic_payload(0x0BF3_000B, 48 * 1024);

    let vols_a = create_rar4_volumes_real(
        &[("alpha.mkv", payload_a.as_slice())],
        &src_a,
        &["set_a.part1.rar".to_string(), "set_a.part2.rar".to_string()],
        false,
        None,
    )
    .unwrap();
    let vols_b = create_rar4_volumes_real(
        &[("beta.mkv", payload_b.as_slice())],
        &src_b,
        &["set_b.part1.rar".to_string(), "set_b.part2.rar".to_string()],
        false,
        None,
    )
    .unwrap();

    let par2_a = create_par2_set(&vols_a, &src_a, "set_a", 4096, &[(0, 6)]).unwrap();
    let par2_b = create_par2_set(&vols_b, &src_b, "set_b", 4096, &[(0, 6)]).unwrap();
    assert_eq!(par2_a.len(), 2);
    assert_eq!(par2_b.len(), 2);

    let par2_a_idx = std::fs::read(&par2_a[0]).unwrap();
    let par2_a_rec = std::fs::read(&par2_a[1]).unwrap();
    let par2_b_idx = std::fs::read(&par2_b[0]).unwrap();
    let par2_b_rec = std::fs::read(&par2_b[1]).unwrap();
    let vol_a1 = std::fs::read(&vols_a[0]).unwrap();
    let vol_a2 = std::fs::read(&vols_a[1]).unwrap();
    let vol_b1 = std::fs::read(&vols_b[0]).unwrap();
    let vol_b2 = std::fs::read(&vols_b[1]).unwrap();

    // Two independent obfuscated PAR2 sets (none with `.vol` suffix) + 1 missing article on set A.
    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
        "obf_multiset",
        &[
            ("aa11bb22.par2", par2_a_idx.as_slice(), 16 * 1024),
            ("cc33dd44.par2", par2_a_rec.as_slice(), 16 * 1024),
            ("ee55ff66.par2", par2_b_idx.as_slice(), 16 * 1024),
            ("1122aabb.par2", par2_b_rec.as_slice(), 16 * 1024),
            ("90ab12cd.part1.rar", vol_a1.as_slice(), 8192),
            ("90ab12cd.part2.rar", vol_a2.as_slice(), 8192),
            ("fe34dc56.part1.rar", vol_b1.as_slice(), 8192),
            ("fe34dc56.part2.rar", vol_b2.as_slice(), 8192),
        ],
    );
    // Drop segment 2 of set A's first archive volume.
    assert!(bodies.remove(&file_mids[4][1]).is_some());

    let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
    let engine = NzbEngine::new(make_obf_par2_test_config(
        &tmp.path().join("data"),
        port,
        false,
    ))
    .unwrap();

    let nzo_id = engine
        .add_nzb_bytes(
            "obf_multiset.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("MultiSetObfPar2Release".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    engine.run_until_idle().await.unwrap();

    let done = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        done.status,
        JobStatus::Completed,
        "multi-set obfuscated PAR2 release must repair and complete: fail_message={:?}, stage_log={:?}",
        done.fail_message,
        done.stage_log
    );
    assert!(done.fail_message.is_empty());
    assert!(done.published);
    let final_dir = done.final_dir.unwrap();
    assert_eq!(
        std::fs::read(final_dir.join("alpha.mkv")).unwrap(),
        payload_a
    );
    assert_eq!(
        std::fs::read(final_dir.join("beta.mkv")).unwrap(),
        payload_b
    );

    srv.abort();
}

#[tokio::test]
async fn test_non_obfuscated_index_only_par2_still_fails_fast_on_missing_article() {
    use nzbrush_core::archive::create_rar4_volumes_real;
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = test_deterministic_payload(0x0BF4_0004, 48 * 1024);
    let vol_names = vec!["movie.part1.rar".to_string(), "movie.part2.rar".to_string()];
    let vol_paths = create_rar4_volumes_real(
        &[("movie.mkv", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    // Index-only PAR2 set with ZERO recovery slices.
    let par2_paths = create_par2_set(&vol_paths, &src_dir, "set", 4096, &[]).unwrap();
    assert_eq!(par2_paths.len(), 1);

    let par2_idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let vol1_bytes = std::fs::read(&vol_paths[0]).unwrap();
    let vol2_bytes = std::fs::read(&vol_paths[1]).unwrap();

    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
        "ctrl_index_only",
        &[
            ("set.par2", par2_idx_bytes.as_slice(), 16 * 1024),
            ("movie.part1.rar", vol1_bytes.as_slice(), 8192),
            ("movie.part2.rar", vol2_bytes.as_slice(), 8192),
        ],
    );
    // Drop segment 2 of `movie.part1.rar`.
    assert!(bodies.remove(&file_mids[1][1]).is_some());

    let (port, requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
    // Serial mode ensures `set.par2` completes first (confirmed 0 recovery slices), then
    // `movie.part1.rar` fails fast before any segment of `movie.part2.rar` is ever requested.
    let engine = NzbEngine::new(make_obf_par2_test_config(
        &tmp.path().join("data"),
        port,
        true,
    ))
    .unwrap();

    let nzo_id = engine
        .add_nzb_bytes(
            "ctrl_index_only.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("IndexOnlyNoRecovery".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    engine.run_until_idle().await.unwrap();

    let failed = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(failed.status, JobStatus::Failed);
    assert_eq!(
        failed.fail_message,
        "Download failed - Not on your server(s)"
    );
    let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(hist.status, "Failed");
    assert_eq!(hist.fail_message, "Download failed - Not on your server(s)");

    let reqs = requested.lock().clone();
    for mid in &file_mids[2] {
        assert!(
            !reqs.contains(mid),
            "control job with index-only PAR2 must fail fast before fetching movie.part2.rar ({mid})"
        );
    }

    srv.abort();
}

#[tokio::test]
async fn test_rar5_embedded_rr_repairs_missing_article_without_par2() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::rar_recovery::append_rar5_recovery_record;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = test_deterministic_payload(0x5252_0005, 64 * 1024);

    // Subcase A (always-on, no external CLI): RAR5 archive with embedded RR and ZERO PAR2 files,
    // missing segment 0 (wiping the RAR5 signature). Must NOT fail fast in download phase; PostProc
    // repairs the archive via embedded RR and extracts the exact payload.
    let vol_names = vec!["release.rar".to_string()];
    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    append_rar5_recovery_record(&vols[0], 6).unwrap();
    let rar_bytes = std::fs::read(&vols[0]).unwrap();

    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
        "rr5_no_par2",
        &[("release.rar", rar_bytes.as_slice(), 4096)],
    );
    assert!(file_mids[0].len() >= 10);
    // Drop segment 0 (bytes 0..4096, destroying the RAR5 signature & HEAD_MAIN).
    assert!(bodies.remove(&file_mids[0][0]).is_some());

    let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
    let engine = NzbEngine::new(make_obf_par2_test_config(
        &tmp.path().join("data_a"),
        port,
        true,
    ))
    .unwrap();
    let nzo_id = engine
        .add_nzb_bytes(
            "rr5_no_par2.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("Rar5EmbeddedRrNoPar2".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    engine.run_until_idle().await.unwrap();
    let done = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        done.status,
        JobStatus::Completed,
        "RAR5 with embedded RR must repair and complete without PAR2: fail={}",
        done.fail_message
    );
    let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
    let out_a = PathBuf::from(&hist.storage);
    let file_a = if out_a.is_file() {
        out_a
    } else {
        out_a.join("payload.bin")
    };
    assert_eq!(std::fs::read(&file_a).unwrap(), payload);
    srv.abort();

    // Subcase B (when official `rar` CLI is installed): real `rar -ma5 -m3 -rr15%` `{RB}` archive
    // with ZERO PAR2 files and missing segment 0 (wiping RAR5 signature).
    let rar_bin = ["/opt/homebrew/bin/rar", "/usr/local/bin/rar", "rar"]
        .into_iter()
        .find(|cand| {
            std::process::Command::new(cand)
                .arg("-?")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok()
        });
    if let Some(rar_bin) = rar_bin {
        let src_file = src_dir.join("real_payload.bin");
        let real_arc = src_dir.join("real_rb.rar");
        std::fs::write(&src_file, &payload).unwrap();
        let st = std::process::Command::new(rar_bin)
            .args(["a", "-ma5", "-m3", "-rr15%", "-ep"])
            .arg(&real_arc)
            .arg(&src_file)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(st.success(), "rar CLI failed to create real {{RB}} fixture");
        let real_bytes = std::fs::read(&real_arc).unwrap();

        let (nzb_xml_b, mut bodies_b, mids_b) = build_multi_seg_nzb_fixture(
            "real_rb_no_par2",
            &[("real_rb.rar", real_bytes.as_slice(), 2048)],
        );
        assert!(mids_b[0].len() >= 10);
        // Drop segment 0 (bytes 0..2048, wiping RAR5 signature & headers).
        assert!(bodies_b.remove(&mids_b[0][0]).is_some());

        let (port_b, _reqs_b, srv_b) = spawn_obf_par2_mock_nntp(bodies_b).await;
        let engine_b = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data_b"),
            port_b,
            true,
        ))
        .unwrap();
        let nzo_b = engine_b
            .add_nzb_bytes(
                "real_rb_no_par2.nzb",
                nzb_xml_b.as_bytes(),
                AddJobOptions {
                    name: Some("RealRar5RbNoPar2".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();
        engine_b.run_until_idle().await.unwrap();
        let done_b = engine_b.get_job(&nzo_b).unwrap().unwrap();
        assert_eq!(
            done_b.status,
            JobStatus::Completed,
            "Real RAR5 {{RB}} archive must repair missing segment 0 without PAR2: fail={}",
            done_b.fail_message
        );
        let hist_b = engine_b.store.get_history_item(&nzo_b).unwrap().unwrap();
        let out_b = PathBuf::from(&hist_b.storage);
        let file_b = if out_b.is_file() {
            out_b
        } else {
            out_b.join("real_payload.bin")
        };
        assert_eq!(std::fs::read(&file_b).unwrap(), payload);
        srv_b.abort();
    }
}

#[tokio::test]
async fn test_extensionless_par2_missing_seg0_with_intact_data_completes() {
    use nzbrush_core::archive::create_rar4_volumes_real;
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = test_deterministic_payload(0x0BF6_0001, 48 * 1024);
    let vol_names = vec![
        "release.part1.rar".to_string(),
        "release.part2.rar".to_string(),
    ];
    let vol_paths = create_rar4_volumes_real(
        &[("movie.mkv", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let par2_paths = create_par2_set(&vol_paths, &src_dir, "release", 4096, &[(0, 8)]).unwrap();
    assert_eq!(par2_paths.len(), 2);

    let par2_idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let par2_rec_bytes = std::fs::read(&par2_paths[1]).unwrap();
    let vol1_bytes = std::fs::read(&vol_paths[0]).unwrap();
    let vol2_bytes = std::fs::read(&vol_paths[1]).unwrap();

    // Variant A: extensionless PAR2 recovery volume missing segment 0 while data is 100% intact,
    // across serial/parallel and direct_write on/off modes.
    for (label, serial, direct_write) in [
        ("serial_dw_on", true, true),
        ("parallel_dw_on", false, true),
        ("serial_dw_off", true, false),
    ] {
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            &format!("extless_par2_seg0_intact_{label}"),
            &[
                ("a1b2c3d4", vol1_bytes.as_slice(), 8192),
                ("b2c3d4e5", vol2_bytes.as_slice(), 8192),
                ("e5f60718", par2_idx_bytes.as_slice(), 16 * 1024),
                ("m5n6b7v8", par2_rec_bytes.as_slice(), 8192),
            ],
        );
        assert!(
            file_mids[3].len() >= 3,
            "recovery volume must span multiple segments"
        );
        // Drop ONLY segment 0 of the extensionless PAR2 recovery volume (datadrop=0).
        assert!(bodies.remove(&file_mids[3][0]).is_some());

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg =
            make_obf_par2_test_config(&tmp.path().join(format!("data_{label}")), port, serial);
        cfg.direct_write = direct_write;
        let engine = NzbEngine::new(cfg).unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                &format!("intact_{label}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("ExtlessPar2Seg0Intact_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{label}: intact data + extensionless PAR2 missing seg 0 must complete: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);
        assert!(
            !final_dir.join("m5n6b7v8").exists(),
            "{label}: damaged extensionless PAR2 volume must be cleaned up under Delete PP"
        );
        srv.abort();
    }

    // Variant B: index-only extensionless PAR2 (ZERO recovery slices anywhere in the job!)
    // missing segment 0 while all data volumes are 100% intact must NOT falsely count as
    // `missing_data_segments` and fail the intact download.
    let mut doubled_idx = par2_idx_bytes.clone();
    doubled_idx.extend_from_slice(&par2_idx_bytes);
    let idx_seg_sz = par2_idx_bytes.len();
    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
        "extless_par2_idxonly_seg0_intact",
        &[
            ("a1b2c3d4", vol1_bytes.as_slice(), 8192),
            ("b2c3d4e5", vol2_bytes.as_slice(), 8192),
            ("m5n6b7v8", doubled_idx.as_slice(), idx_seg_sz),
        ],
    );
    assert_eq!(file_mids[2].len(), 2);
    // Drop segment 0 of the index-only extensionless PAR2 (segment 1 holds intact metadata packets
    // with 0 recovery slices).
    assert!(bodies.remove(&file_mids[2][0]).is_some());

    let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
    let engine = NzbEngine::new(make_obf_par2_test_config(
        &tmp.path().join("data_idxonly"),
        port,
        true,
    ))
    .unwrap();
    let nzo_id = engine
        .add_nzb_bytes(
            "idxonly_seg0_intact.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("ExtlessIndexOnlyPar2Seg0Intact".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    engine.run_until_idle().await.unwrap();

    let done = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        done.status,
        JobStatus::Completed,
        "index-only extensionless PAR2 missing seg 0 must not fail a 100% intact download: fail_message={:?}, stage_log={:?}",
        done.fail_message,
        done.stage_log
    );
    assert!(done.fail_message.is_empty());
    assert!(done.published);
    let final_dir = done.final_dir.unwrap();
    assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);
    srv.abort();
}

#[tokio::test]
async fn test_extensionless_par2_missing_seg0_repairs_damaged_data_all_orderings() {
    use nzbrush_core::archive::create_rar4_volumes_real;
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = test_deterministic_payload(0x0BF6_0002, 48 * 1024);
    let vol_names = vec![
        "release.part1.rar".to_string(),
        "release.part2.rar".to_string(),
    ];
    let vol_paths = create_rar4_volumes_real(
        &[("movie.mkv", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    // 8 recovery blocks at 4 KiB slice size -> ~34 KiB recovery volume; at 8 KiB segments,
    // dropping segment 0 wipes <= 2 blocks, leaving >= 5 intact recovery blocks to repair 2
    // damaged data slices from one missing 8 KiB data segment.
    let par2_paths = create_par2_set(&vol_paths, &src_dir, "release", 4096, &[(0, 8)]).unwrap();
    assert_eq!(par2_paths.len(), 2);

    let par2_idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let par2_rec_bytes = std::fs::read(&par2_paths[1]).unwrap();
    let vol1_bytes = std::fs::read(&vol_paths[0]).unwrap();
    let vol2_bytes = std::fs::read(&vol_paths[1]).unwrap();

    #[derive(Clone, Copy)]
    enum OrderingCase {
        RecBeforeExtlessIndex,
        ExtlessIndexBeforeRec,
        NamedIndexBeforeRec,
        NamedIndexBeforeRecDirectWriteOff,
    }

    let cases = [
        (
            "rec_first_serial",
            OrderingCase::RecBeforeExtlessIndex,
            true,
        ),
        (
            "rec_first_parallel",
            OrderingCase::RecBeforeExtlessIndex,
            false,
        ),
        ("rec_last_serial", OrderingCase::ExtlessIndexBeforeRec, true),
        (
            "rec_last_parallel",
            OrderingCase::ExtlessIndexBeforeRec,
            false,
        ),
        ("named_idx_serial", OrderingCase::NamedIndexBeforeRec, true),
        (
            "named_idx_parallel",
            OrderingCase::NamedIndexBeforeRec,
            false,
        ),
        (
            "named_idx_serial_dw_off",
            OrderingCase::NamedIndexBeforeRecDirectWriteOff,
            true,
        ),
    ];

    for (label, ordering, serial) in cases {
        let (files, data_idx, rec_idx) = match ordering {
            OrderingCase::RecBeforeExtlessIndex => (
                [
                    ("m5n6b7v8", par2_rec_bytes.as_slice(), 8192),
                    ("e5f60718", par2_idx_bytes.as_slice(), 16 * 1024),
                    ("a1b2c3d4", vol1_bytes.as_slice(), 8192),
                    ("b2c3d4e5", vol2_bytes.as_slice(), 8192),
                ],
                2,
                0,
            ),
            OrderingCase::ExtlessIndexBeforeRec => (
                [
                    ("a1b2c3d4", vol1_bytes.as_slice(), 8192),
                    ("b2c3d4e5", vol2_bytes.as_slice(), 8192),
                    ("e5f60718", par2_idx_bytes.as_slice(), 16 * 1024),
                    ("m5n6b7v8", par2_rec_bytes.as_slice(), 8192),
                ],
                0,
                3,
            ),
            OrderingCase::NamedIndexBeforeRec | OrderingCase::NamedIndexBeforeRecDirectWriteOff => {
                (
                    [
                        ("m5n6b7v8", par2_rec_bytes.as_slice(), 8192),
                        ("set.par2", par2_idx_bytes.as_slice(), 16 * 1024),
                        ("a1b2c3d4", vol1_bytes.as_slice(), 8192),
                        ("b2c3d4e5", vol2_bytes.as_slice(), 8192),
                    ],
                    2,
                    0,
                )
            }
        };

        let (nzb_xml, mut bodies, file_mids) =
            build_multi_seg_nzb_fixture(&format!("extless_par2_seg0_repair_{label}"), &files);
        assert!(file_mids[rec_idx].len() >= 3);
        assert!(file_mids[data_idx].len() >= 3);
        // Drop segment 0 of the extensionless PAR2 recovery volume AND segment 2 of vol1.
        assert!(bodies.remove(&file_mids[rec_idx][0]).is_some());
        assert!(bodies.remove(&file_mids[data_idx][1]).is_some());

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg =
            make_obf_par2_test_config(&tmp.path().join(format!("data_{label}")), port, serial);
        if matches!(ordering, OrderingCase::NamedIndexBeforeRecDirectWriteOff) {
            cfg.direct_write = false;
        }
        let engine = NzbEngine::new(cfg).unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                &format!("repair_{label}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("ExtlessPar2Seg0Repair_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{label}: extensionless PAR2 recovery volume missing seg 0 must still repair damaged data using remaining recovery blocks: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);
        assert!(
            !final_dir.join("m5n6b7v8").exists(),
            "{label}: damaged extensionless PAR2 volume must be cleaned up under Delete PP"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_extensionless_non_par2_missing_seg0_with_index_only_par2_still_fails() {
    use nzbrush_core::archive::create_rar4_volumes_real;
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = test_deterministic_payload(0x0BF6_0003, 48 * 1024);
    let vol_names = vec![
        "release.part1.rar".to_string(),
        "release.part2.rar".to_string(),
    ];
    let vol_paths = create_rar4_volumes_real(
        &[("movie.mkv", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    // Index-only PAR2 set with ZERO recovery blocks.
    let par2_paths = create_par2_set(&vol_paths, &src_dir, "release", 4096, &[]).unwrap();
    assert_eq!(par2_paths.len(), 1);

    let par2_idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let vol1_bytes = std::fs::read(&vol_paths[0]).unwrap();
    let vol2_bytes = std::fs::read(&vol_paths[1]).unwrap();

    for (label, serial) in [("serial", true), ("parallel", false)] {
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            &format!("ctrl_extless_data_seg0_{label}"),
            &[
                ("set.par2", par2_idx_bytes.as_slice(), 16 * 1024),
                ("a1b2c3d4", vol1_bytes.as_slice(), 8192),
                ("b2c3d4e5", vol2_bytes.as_slice(), 8192),
            ],
        );
        // Drop segment 0 of the extensionless non-PAR2 data volume (leaving zeros at offset 0).
        assert!(bodies.remove(&file_mids[1][0]).is_some());

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join(format!("data_{label}")),
            port,
            serial,
        ))
        .unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                &format!("ctrl_extless_seg0_{label}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("CtrlExtlessNonPar2Seg0_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let failed = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            failed.status,
            JobStatus::Failed,
            "{label}: extensionless non-PAR2 data file missing seg 0 with 0 recovery blocks must fail"
        );
        assert_eq!(
            failed.fail_message,
            "Download failed - Not on your server(s)"
        );
        let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
        assert_eq!(hist.status, "Failed");
        assert_eq!(hist.fail_message, "Download failed - Not on your server(s)");
        srv.abort();
    }
}

async fn spawn_gated_obf_par2_mock_nntp(
    bodies: HashMap<String, Vec<u8>>,
    gate_mid: String,
    gate_hit: Arc<AtomicBool>,
    gate_open: Arc<AtomicBool>,
) -> (u16, tokio::task::JoinHandle<()>) {
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_bodies = Arc::new(bodies);
    let srv_gate_mid = Arc::new(gate_mid);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let bmap = Arc::clone(&srv_bodies);
            let gmid = Arc::clone(&srv_gate_mid);
            let ghit = Arc::clone(&gate_hit);
            let gopen = Arc::clone(&gate_open);
            tokio::spawn(async move {
                let (r, mut w) = socket.into_split();
                let mut br = BufReader::new(r);
                let _ = w.write_all(b"200 ready\r\n").await;
                let _ = w.flush().await;
                let mut line = String::new();
                loop {
                    line.clear();
                    let Ok(n) = br.read_line(&mut line).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let trimmed = line.trim();
                    let upper = trimmed.to_ascii_uppercase();
                    if upper == "QUIT" {
                        let _ = w.write_all(b"205 bye\r\n").await;
                        let _ = w.flush().await;
                        break;
                    } else if upper.starts_with("GROUP ") {
                        let _ = w.write_all(b"211 1 1 1 alt.binaries.test\r\n").await;
                        let _ = w.flush().await;
                    } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                        let mid = trimmed.split_whitespace().nth(1).unwrap_or("").to_string();
                        if mid == *gmid {
                            ghit.store(true, Ordering::Release);
                            while !gopen.load(Ordering::Acquire) {
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                        if let Some(raw) = bmap.get(&mid) {
                            let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                            resp.extend_from_slice(&dot_stuff_body(raw));
                            let _ = w.write_all(&resp).await;
                        } else {
                            let _ = w.write_all(b"430 no such article\r\n").await;
                        }
                        let _ = w.flush().await;
                    } else {
                        let _ = w.write_all(b"500 unknown\r\n").await;
                        let _ = w.flush().await;
                    }
                }
            });
        }
    });

    (port, handle)
}

#[tokio::test]
async fn test_extensionless_par2_missing_seg0_and_last_completes_and_repairs() {
    use nzbrush_core::archive::create_rar4_volumes_real;
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = test_deterministic_payload(0x0BF7_0001, 48 * 1024);
    let vol_names = vec![
        "release.part1.rar".to_string(),
        "release.part2.rar".to_string(),
    ];
    let vol_paths = create_rar4_volumes_real(
        &[("movie.mkv", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    // 12 recovery blocks at 4 KiB slice size -> ~50 KiB recovery volume (>= 6 segments of 8 KiB),
    // so dropping BOTH segment 0 AND segment last leaves >= 6 intact recovery blocks.
    let par2_paths = create_par2_set(&vol_paths, &src_dir, "release", 4096, &[(0, 12)]).unwrap();
    assert_eq!(par2_paths.len(), 2);

    let par2_idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let par2_rec_bytes = std::fs::read(&par2_paths[1]).unwrap();
    let vol1_bytes = std::fs::read(&vol_paths[0]).unwrap();
    let vol2_bytes = std::fs::read(&vol_paths[1]).unwrap();

    // Part 1: Direct runs across intact data (`datadrop=0`) and damaged data (`datadrop=1`),
    // serial & parallel, and `direct_write` on/off.
    for (label, datadrop, serial, direct_write) in [
        ("du0_dd0_serial_dw_on", false, true, true),
        ("du0_dd0_parallel_dw_on", false, false, true),
        ("du0_dd0_serial_dw_off", false, true, false),
        ("du0_dd1_serial_dw_on", true, true, true),
        ("du0_dd1_parallel_dw_on", true, false, true),
    ] {
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            &format!("extless_par2_s0last_{label}"),
            &[
                ("m5n6b7v8", par2_rec_bytes.as_slice(), 8192),
                ("e5f60718", par2_idx_bytes.as_slice(), 16 * 1024),
                ("a1b2c3d4", vol1_bytes.as_slice(), 8192),
                ("b2c3d4e5", vol2_bytes.as_slice(), 8192),
            ],
        );
        assert!(file_mids[0].len() >= 5);
        assert!(file_mids[2].len() >= 3);
        // Drop BOTH segment 0 AND the final segment of the extensionless PAR2 recovery volume.
        assert!(bodies.remove(&file_mids[0][0]).is_some());
        assert!(bodies.remove(file_mids[0].last().unwrap()).is_some());
        if datadrop {
            assert!(bodies.remove(&file_mids[2][1]).is_some());
        }

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg =
            make_obf_par2_test_config(&tmp.path().join(format!("data_{label}")), port, serial);
        cfg.direct_write = direct_write;
        cfg.direct_unpack = false;
        let engine = NzbEngine::new(cfg).unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                &format!("s0last_{label}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("ExtlessPar2S0Last_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{label}: extensionless PAR2 missing seg 0 + last must complete: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);
        assert!(
            !final_dir.join("m5n6b7v8").exists(),
            "{label}: damaged extensionless PAR2 volume must be cleaned up under Delete PP"
        );
        srv.abort();
    }

    // Part 2: Pause/Resume AND Pause/Restart with `direct_unpack = false` (`du=0`), both when
    // gating mid-download of the seg0+last-damaged extensionless PAR2 (truncated on disk) AND when
    // gating after that PAR2 volume has already been finalized on disk.
    for (label, restart_engine, datadrop, gate_after_par2) in [
        ("pause_resume_dd0", false, false, false),
        ("pause_restart_dd0", true, false, false),
        ("pause_restart_dd1", true, true, false),
        ("pause_restart_after_par2_dd0", true, false, true),
    ] {
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            &format!("extless_par2_s0last_{label}"),
            &[
                ("m5n6b7v8", par2_rec_bytes.as_slice(), 8192),
                ("e5f60718", par2_idx_bytes.as_slice(), 16 * 1024),
                ("a1b2c3d4", vol1_bytes.as_slice(), 8192),
                ("b2c3d4e5", vol2_bytes.as_slice(), 8192),
            ],
        );
        assert!(file_mids[0].len() >= 5);
        // Drop seg 0 AND seg last of extensionless PAR2 recovery volume.
        assert!(bodies.remove(&file_mids[0][0]).is_some());
        assert!(bodies.remove(file_mids[0].last().unwrap()).is_some());
        if datadrop {
            assert!(bodies.remove(&file_mids[2][1]).is_some());
        }
        // Either gate on segment 3 (index 2) of `m5n6b7v8` (leaving it zero-prefixed & truncated
        // mid-packet on disk at pause), or gate on `b2c3d4e5` seg 2 after `m5n6b7v8` is finalized.
        let gate_mid = if gate_after_par2 {
            file_mids[3][1].clone()
        } else {
            file_mids[0][2].clone()
        };
        let gate_hit = Arc::new(AtomicBool::new(false));
        let gate_open = Arc::new(AtomicBool::new(false));

        let (port, srv) = spawn_gated_obf_par2_mock_nntp(
            bodies,
            gate_mid,
            Arc::clone(&gate_hit),
            Arc::clone(&gate_open),
        )
        .await;

        let data_dir = tmp.path().join(format!("data_{label}"));
        let make_cfg = || {
            let mut cfg = make_obf_par2_test_config(&data_dir, port, true);
            cfg.direct_unpack = false;
            cfg.direct_write = true;
            cfg
        };
        let eng = NzbEngine::new(make_cfg()).unwrap();
        let nzo_id = eng
            .add_nzb_bytes(
                &format!("{label}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("ExtlessPar2S0Last_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        let loops = eng.spawn_background_loops();

        let wait_gate = Instant::now() + Duration::from_secs(10);
        while Instant::now() < wait_gate && !gate_hit.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            gate_hit.load(Ordering::Acquire),
            "{label}: download must reach gated segment"
        );

        assert!(eng.pause_job(&nzo_id).unwrap());
        gate_open.store(true, Ordering::Release);

        let wait_pause = Instant::now() + Duration::from_secs(10);
        while Instant::now() < wait_pause {
            if let Ok(Some(j)) = eng.store.get_job(&nzo_id) {
                if j.status == JobStatus::Paused
                    && !eng.active_download_ids.lock().contains(&nzo_id)
                {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let paused_job = eng.store.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            paused_job.status,
            JobStatus::Paused,
            "{label}: job must settle into Paused"
        );

        let done = if restart_engine {
            eng.request_shutdown();
            eng.wait_for_active_flush(Duration::from_secs(5)).await;
            loops.abort_all();
            drop(eng);

            let eng2 = NzbEngine::new(make_cfg()).unwrap();
            assert!(eng2.resume_job(&nzo_id).unwrap());
            eng2.run_until_idle().await.unwrap();
            eng2.get_job(&nzo_id).unwrap().unwrap()
        } else {
            assert!(eng.resume_job(&nzo_id).unwrap());
            let wait_done = Instant::now() + Duration::from_secs(15);
            while Instant::now() < wait_done {
                if let Ok(Some(j)) = eng.get_job(&nzo_id) {
                    if matches!(j.status, JobStatus::Completed | JobStatus::Failed) {
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            let j = eng.get_job(&nzo_id).unwrap().unwrap();
            eng.request_shutdown();
            eng.wait_for_active_flush(Duration::from_secs(5)).await;
            loops.abort_all();
            j
        };

        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{label}: resumed/restarted job with seg0+last-damaged extensionless PAR2 must complete: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);
        assert!(
            !final_dir.join("m5n6b7v8").exists(),
            "{label}: damaged extensionless PAR2 volume must be cleaned up under Delete PP"
        );
        srv.abort();
    }
}

fn build_ustar_fixture(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(name, data) in entries {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        hdr[..nb.len()].copy_from_slice(nb);
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(size_oct.as_bytes());
        hdr[136..148].copy_from_slice(b"14530000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let csum: u32 = hdr.iter().map(|&b| b as u32).sum();
        let csum_oct = format!("{csum:06o}\0 ");
        hdr[148..156].copy_from_slice(csum_oct.as_bytes());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.resize(out.len() + pad, 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

#[tokio::test]
async fn test_extensionless_containers_with_nested_par2_missing_seg0_not_misclassified() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let inner_dir = tmp.path().join("inner");
    let outer_dir = tmp.path().join("outer");
    std::fs::create_dir_all(&inner_dir).unwrap();
    std::fs::create_dir_all(&outer_dir).unwrap();

    // Build a real multi-packet inner PAR2 volume covering `movie.mkv`, then align `movie.mkv` so
    // `nested.par2` sits at a 4-byte-aligned offset inside the `-m0` RAR5 archive.
    let base_movie = test_deterministic_payload(0x0EC7_0001, 20 * 1024);
    let base_movie_path = inner_dir.join("movie.mkv");
    std::fs::write(&base_movie_path, &base_movie).unwrap();
    let probe_par2 = create_par2_set(
        std::slice::from_ref(&base_movie_path),
        &inner_dir,
        "probe",
        4096,
        &[(0, 4)],
    )
    .unwrap();
    let probe_rec = std::fs::read(&probe_par2[1]).unwrap();
    let probe_rar_vols = create_rar5_volumes(
        &[
            ("movie.mkv", base_movie.as_slice()),
            ("nested.par2", probe_rec.as_slice()),
        ],
        &inner_dir,
        &["probe_align.rar".to_string()],
        false,
        None,
    )
    .unwrap();
    let probe_rar = std::fs::read(&probe_rar_vols[0]).unwrap();
    let probe_off = probe_rar
        .windows(8)
        .position(|w| w == b"PAR2\0PKT")
        .unwrap();
    let align_pad = (4 - (probe_off % 4)) % 4;
    let movie = test_deterministic_payload(0x0EC7_0001, 20 * 1024 + align_pad);
    std::fs::write(&base_movie_path, &movie).unwrap();
    let inner_par2_paths = create_par2_set(
        std::slice::from_ref(&base_movie_path),
        &inner_dir,
        "inner",
        4096,
        &[(0, 4)],
    )
    .unwrap();
    let inner_par2_rec = std::fs::read(&inner_par2_paths[1]).unwrap();

    // (1) Extensionless `.tar` containing `[movie.mkv, nested.par2]` missing seg 0 (and seg 0 + last)
    // WITH outer PAR2 -> outer PAR2 must repair & rename to `release.tar` without misclassifying it
    // as a PAR2 file.
    let tar_bytes = build_ustar_fixture(&[
        ("movie.mkv", movie.as_slice()),
        ("nested.par2", inner_par2_rec.as_slice()),
    ]);
    let tar_path = outer_dir.join("release.tar");
    std::fs::write(&tar_path, &tar_bytes).unwrap();
    let outer_tar_par2 = create_par2_set(
        std::slice::from_ref(&tar_path),
        &outer_dir,
        "outer_tar",
        4096,
        &[(0, 10)],
    )
    .unwrap();
    let outer_tar_idx = std::fs::read(&outer_tar_par2[0]).unwrap();
    let outer_tar_rec = std::fs::read(&outer_tar_par2[1]).unwrap();

    for (label, drop_last, serial) in [
        ("tar_seg0_serial", false, true),
        ("tar_seg0_last_parallel", true, false),
    ] {
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            &format!("ec_container_{label}"),
            &[
                ("t0a1r2b3", tar_bytes.as_slice(), 8192),
                ("outer_tar.par2", outer_tar_idx.as_slice(), 16 * 1024),
                (
                    "outer_tar.vol00+10.par2",
                    outer_tar_rec.as_slice(),
                    16 * 1024,
                ),
            ],
        );
        assert!(file_mids[0].len() >= 4);
        assert!(bodies.remove(&file_mids[0][0]).is_some());
        if drop_last {
            assert!(bodies.remove(file_mids[0].last().unwrap()).is_some());
        }

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join(format!("data_{label}")),
            port,
            serial,
        ))
        .unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{label}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("EcContainer_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{label}: outer PAR2 must repair damaged extensionless .tar containing nested .par2: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), movie);
        assert!(!final_dir.join("t0a1r2b3").exists());
        assert!(!final_dir.join("release.tar").exists());
        assert!(!final_dir.join("nested.par2").exists());
        srv.abort();
    }

    // (2) Extensionless `.tar` containing nested `.par2` missing seg 0 with NO outer PAR2 recovery
    // MUST fail with `"Download failed - Not on your server(s)"`.
    {
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "ec_tar_seg0_no_par2",
            &[("t0a1r2b3", tar_bytes.as_slice(), 8192)],
        );
        assert!(bodies.remove(&file_mids[0][0]).is_some());

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data_tar_no_par2"),
            port,
            true,
        ))
        .unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "ec_tar_seg0_no_par2.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("EcTarSeg0NoPar2".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let failed = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            failed.status,
            JobStatus::Failed,
            "extensionless .tar containing nested .par2 missing seg 0 without outer PAR2 must fail"
        );
        assert_eq!(
            failed.fail_message,
            "Download failed - Not on your server(s)"
        );
        srv.abort();
    }

    // (3) Extensionless `-m0` stored RAR5 archive containing 4-byte-aligned `[movie.mkv, nested.par2]`
    // missing BOTH seg 0 AND seg last (wiping HEAD_ENDARC and truncating nested.par2!) with outer
    // PAR2 -> outer PAR2 must repair & rename `release.rar`, unpack cleanly, and deliver `movie.mkv`.
    let rar_vols = create_rar5_volumes(
        &[
            ("movie.mkv", movie.as_slice()),
            ("nested.par2", inner_par2_rec.as_slice()),
        ],
        &outer_dir,
        &["release.rar".to_string()],
        false,
        None,
    )
    .unwrap();
    let rar_bytes = std::fs::read(&rar_vols[0]).unwrap();
    let nested_off = rar_bytes
        .windows(8)
        .position(|w| w == b"PAR2\0PKT")
        .unwrap();
    assert_eq!(
        nested_off % 4,
        0,
        "nested.par2 inside -m0 RAR5 must be 4-byte aligned to test container header guard"
    );

    let outer_rar_par2 = create_par2_set(
        std::slice::from_ref(&rar_vols[0]),
        &outer_dir,
        "outer_rar",
        4096,
        &[(0, 10)],
    )
    .unwrap();
    let outer_rar_idx = std::fs::read(&outer_rar_par2[0]).unwrap();
    let outer_rar_rec = std::fs::read(&outer_rar_par2[1]).unwrap();

    for (label, serial) in [
        ("m0_rar5_seg0_last_serial", true),
        ("m0_rar5_seg0_last_parallel", false),
    ] {
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            &format!("ec_{label}"),
            &[
                ("r0a1r2m0", rar_bytes.as_slice(), 8192),
                ("outer_rar.par2", outer_rar_idx.as_slice(), 16 * 1024),
                (
                    "outer_rar.vol00+10.par2",
                    outer_rar_rec.as_slice(),
                    16 * 1024,
                ),
            ],
        );
        assert!(file_mids[0].len() >= 4);
        // Drop BOTH seg 0 AND seg last of the extensionless `-m0` RAR5 archive.
        assert!(bodies.remove(&file_mids[0][0]).is_some());
        assert!(bodies.remove(file_mids[0].last().unwrap()).is_some());

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join(format!("data_{label}")),
            port,
            serial,
        ))
        .unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{label}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Ec_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{label}: outer PAR2 must repair extensionless -m0 RAR5 missing seg 0 + last and unpack movie.mkv: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), movie);
        assert!(!final_dir.join("r0a1r2m0").exists());
        srv.abort();
    }
}

#[tokio::test]
async fn test_obfuscated_containers_with_wiped_inner_par2_header_mode_a_b_c_complete() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::par2::{create_par2_set, load_par2_files};

    let tmp = tempfile::tempdir().unwrap();

    // =========================================================================
    // Mode A (ec3_tarb_seg0_seg16): Obfuscated `.tar` holding `notes.txt`,
    // `extra.dat`, `inner.par2`, `inner.vol00+04.par2`, protected by an outer
    // obfuscated PAR2 set (`z9x8c7v6` + `m5n6b7v8`). Missing BOTH seg 0 AND the
    // interior segment covering the TAR headers before `inner.par2` /
    // `inner.vol00+04.par2` causes `is_par2_file_path` to heuristically classify
    // the damaged `.tar` as a PAR2 file containing `inner_set_id < outer_set_id`
    // with fewer recovery slices than input slices.
    // Primary outer PAR2 MUST run first, repair & rename `t5y6u7i8 -> tb_*.tar`,
    // skip the stale heuristic-only inner set, unpack, verify nested PAR2, and
    // publish `notes.txt` + `extra.dat` byte-for-byte.
    // =========================================================================
    {
        let inner_dir = tmp.path().join("mode_a_inner");
        let outer_dir = tmp.path().join("mode_a_outer");
        std::fs::create_dir_all(&inner_dir).unwrap();
        std::fs::create_dir_all(&outer_dir).unwrap();

        let notes = test_deterministic_payload(0x0EC3_A001, 4096);
        let extra = test_deterministic_payload(0x0EC3_A002, 32 * 1024);
        let notes_path = inner_dir.join("notes.txt");
        let extra_path = inner_dir.join("extra.dat");
        std::fs::write(&notes_path, &notes).unwrap();
        std::fs::write(&extra_path, &extra).unwrap();

        let inner_par2_paths = create_par2_set(
            &[notes_path, extra_path],
            &inner_dir,
            "inner",
            4096,
            &[(0, 4)],
        )
        .unwrap();
        let inner_idx = std::fs::read(&inner_par2_paths[0]).unwrap();
        let inner_vol = std::fs::read(&inner_par2_paths[1]).unwrap();
        let inner_sid = *load_par2_files(&inner_par2_paths)
            .unwrap()
            .keys()
            .next()
            .unwrap();

        let tar_bytes = build_ustar_fixture(&[
            ("notes.txt", notes.as_slice()),
            ("extra.dat", extra.as_slice()),
            ("inner.par2", inner_idx.as_slice()),
            ("inner.vol00+04.par2", inner_vol.as_slice()),
        ]);

        // Deterministically choose a canonical `.tar` filename whose outer PAR2
        // `set_id` sorts AFTER `inner_sid` (`inner_sid < outer_sid`) so Mode A
        // would run the bogus inner heuristic set first without batch ordering.
        let mut chosen_outer = None;
        for attempt in 0u32..128 {
            let candidate_name = format!("tb_{attempt}.tar");
            let candidate_path = outer_dir.join(&candidate_name);
            std::fs::write(&candidate_path, &tar_bytes).unwrap();
            let base = format!("outer_a_{attempt}");
            let par2_paths = create_par2_set(
                std::slice::from_ref(&candidate_path),
                &outer_dir,
                &base,
                4096,
                &[(0, 16)],
            )
            .unwrap();
            let outer_sid = *load_par2_files(&par2_paths).unwrap().keys().next().unwrap();
            if inner_sid < outer_sid {
                chosen_outer = Some((
                    candidate_name,
                    outer_sid,
                    std::fs::read(&par2_paths[0]).unwrap(),
                    std::fs::read(&par2_paths[1]).unwrap(),
                ));
                break;
            }
        }
        let (canonical_tar_name, outer_sid, outer_idx, outer_vol) = chosen_outer
            .expect("must find canonical .tar name with inner_sid < outer_sid for Mode A");
        assert!(inner_sid < outer_sid);

        // Locate the TAR header immediately before `inner.par2` and verify that
        // dropping seg 0 + the interior 4096-byte segment covering both
        // `inner.par2`'s and `inner.vol00+04.par2`'s TAR headers makes
        // `is_par2_file_path` heuristically classify the damaged `.tar` as PAR2.
        let seg_sz = 4096usize;
        let inner_idx_off = tar_bytes
            .windows(inner_idx.len())
            .position(|w| w == inner_idx.as_slice())
            .unwrap();
        let inner_tar_hdr_off = inner_idx_off - 512;
        let interior_seg = inner_tar_hdr_off / seg_sz;
        assert!(interior_seg > 0);

        let mut damaged_tar = tar_bytes.clone();
        damaged_tar[0..seg_sz].fill(0);
        let int_start = interior_seg * seg_sz;
        let int_end = ((interior_seg + 1) * seg_sz).min(damaged_tar.len());
        damaged_tar[int_start..int_end].fill(0);
        let probe_damaged = tmp.path().join("t5y6u7i8_mode_a_probe");
        std::fs::write(&probe_damaged, &damaged_tar).unwrap();
        assert!(
            crate::postproc::is_par2_file_path(&probe_damaged),
            "Mode A fixture must trigger zero-prefixed heuristic PAR2 classification on damaged .tar"
        );
        let probe_sets = load_par2_files(&[probe_damaged]).unwrap();
        let probe_inner = probe_sets
            .get(&inner_sid)
            .expect("Mode A damaged .tar must expose inner PAR2 set");
        assert!(
            probe_inner.recovery_slices.len() < probe_inner.total_input_slices(),
            "Mode A fixture must have fewer inner recovery slices ({}) than input slices ({})",
            probe_inner.recovery_slices.len(),
            probe_inner.total_input_slices()
        );

        for (label, serial) in [("mode_a_tar_serial", true), ("mode_a_tar_parallel", false)] {
            let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
                label,
                &[
                    ("t5y6u7i8", tar_bytes.as_slice(), seg_sz),
                    ("z9x8c7v6", outer_idx.as_slice(), 16 * 1024),
                    ("m5n6b7v8", outer_vol.as_slice(), 16 * 1024),
                ],
            );
            assert!(bodies.remove(&file_mids[0][0]).is_some());
            assert!(bodies.remove(&file_mids[0][interior_seg]).is_some());

            let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
            let engine = NzbEngine::new(make_obf_par2_test_config(
                &tmp.path().join(format!("data_{label}")),
                port,
                serial,
            ))
            .unwrap();
            let nzo_id = engine
                .add_nzb_bytes(
                    &format!("{label}.nzb"),
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("ModeA_{label}")),
                        pp: Some(PostProcessLevel::Delete),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .nzo_ids[0]
                .clone();

            engine.run_until_idle().await.unwrap();

            let done = engine.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(
                done.status,
                JobStatus::Completed,
                "{label}: outer PAR2 must repair & rename {canonical_tar_name} before skipping bogus inner set: fail_message={:?}, stage_log={:?}",
                done.fail_message,
                done.stage_log
            );
            assert!(done.fail_message.is_empty());
            let final_dir = done.final_dir.unwrap();
            assert_eq!(std::fs::read(final_dir.join("notes.txt")).unwrap(), notes);
            assert_eq!(std::fs::read(final_dir.join("extra.dat")).unwrap(), extra);
            assert!(!final_dir.join("t5y6u7i8").exists());
            assert!(!final_dir.join(&canonical_tar_name).exists());
            assert!(!final_dir.join("inner.par2").exists());
            assert!(!final_dir.join("inner.vol00+04.par2").exists());
            assert!(!final_dir.join("z9x8c7v6").exists());
            assert!(!final_dir.join("m5n6b7v8").exists());
            let inner_short = format!(
                "{:02x}{:02x}{:02x}{:02x}",
                inner_sid[0], inner_sid[1], inner_sid[2], inner_sid[3]
            );
            let outer_short = format!(
                "{:02x}{:02x}{:02x}{:02x}",
                outer_sid[0], outer_sid[1], outer_sid[2], outer_sid[3]
            );
            let all_actions: Vec<&str> = done
                .stage_log
                .iter()
                .flat_map(|s| s.actions.iter().map(String::as_str))
                .collect();
            assert!(
                all_actions
                    .iter()
                    .any(|a| a.starts_with(&format!("PAR2 set {outer_short}:"))),
                "{label}: expected outer PAR2 set {outer_short} verification in stage_log={:?}",
                done.stage_log
            );
            assert!(
                !all_actions
                    .iter()
                    .any(|a| a.starts_with(&format!("PAR2 set {inner_short}:"))),
                "{label}: stale heuristic inner PAR2 set {inner_short} must be skipped in outer Step 1: stage_log={:?}",
                done.stage_log
            );
            assert!(
                all_actions
                    .iter()
                    .any(|a| a.starts_with(&format!("Nested PAR2 set {inner_short}:"))),
                "{label}: expected nested PAR2 set {inner_short} verification after unpack: stage_log={:?}",
                done.stage_log
            );
            srv.abort();
        }
    }

    // =========================================================================
    // Mode B (ec3_m0b16k_seg0_67_last / ec4_zxa_seg0_last): Obfuscated stored
    // (`-m0`) RAR5 archive holding `notes.txt`, `extra.dat`, `inner.par2`,
    // `inner.vol00+07.par2`, protected by an outer obfuscated PAR2 set with
    // `outer_sid < inner_sid`. Missing seg 0 + the interior segment covering the
    // RAR `HEAD_FILE` before `inner.par2` / `inner.vol00+07.par2` + the final
    // segment (wiping `HEAD_ENDARC`) makes `is_par2_file_path` classify the
    // damaged RAR as a heuristic PAR2 file whose inner set is repairable
    // (`available_recovery_slices >= total_input_slices`).
    // Without skipping/pruning stale heuristic sets after the outer set renames
    // `r7t8y9u0 -> m0b_*.rar`, `repair_par2_set` opens `r7t8y9u0` -> ENOENT ->
    // job enters `Paused`. With the fix, job MUST complete cleanly.
    // =========================================================================
    {
        let inner_dir = tmp.path().join("mode_b_inner");
        let outer_dir = tmp.path().join("mode_b_outer");
        std::fs::create_dir_all(&inner_dir).unwrap();
        std::fs::create_dir_all(&outer_dir).unwrap();

        let seg_sz = 4096usize;
        let notes = test_deterministic_payload(0x0EC3_B001, 4096);
        let notes_path = inner_dir.join("notes.txt");
        let extra_path = inner_dir.join("extra.dat");
        std::fs::write(&notes_path, &notes).unwrap();

        // Probe once to determine the exact `extra.dat` length (within 8193..=16000
        // so `total_input_slices <= 5` and RAR5 vint header sizes stay constant)
        // that simultaneously gives:
        //   - 4-byte-aligned `inner.vol00+07.par2` offset inside the `-m0` RAR5
        //   - `inner.par2` HEAD_FILE + body + `inner.vol00+07.par2` HEAD_FILE all
        //     inside one interior 4096-byte segment
        //   - a short trailing final segment (32..=72 bytes) wiping HEAD_ENDARC
        //     while leaving Main/FileDesc/IFSC and >= 5 RecvSlic packets intact.
        let probe_extra = test_deterministic_payload(0x0EC3_B002, 9216);
        std::fs::write(&extra_path, &probe_extra).unwrap();
        let probe_par2 = create_par2_set(
            &[notes_path.clone(), extra_path.clone()],
            &inner_dir,
            "probe_b",
            4096,
            &[(0, 7)],
        )
        .unwrap();
        let probe_idx = std::fs::read(&probe_par2[0]).unwrap();
        let probe_vol = std::fs::read(&probe_par2[1]).unwrap();
        let probe_rar_path = create_rar5_volumes(
            &[
                ("notes.txt", notes.as_slice()),
                ("extra.dat", probe_extra.as_slice()),
                ("inner.par2", probe_idx.as_slice()),
                ("inner.vol00+07.par2", probe_vol.as_slice()),
            ],
            &inner_dir,
            &["probe_b.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        let probe_rar = std::fs::read(&probe_rar_path[0]).unwrap();
        let probe_idx_off = probe_rar
            .windows(probe_idx.len())
            .position(|w| w == probe_idx.as_slice())
            .unwrap();
        let probe_vol_off = probe_rar[probe_idx_off + probe_idx.len()..]
            .windows(8)
            .position(|w| w == b"PAR2\0PKT")
            .unwrap()
            + probe_idx_off
            + probe_idx.len();
        let align_rem = (4 - (probe_vol_off % 4)) % 4;
        let mut target_extra_len = None;
        for delta in (align_rem..=6000).step_by(4) {
            let cand_len = 9216 + delta;
            if cand_len > 12288 {
                continue;
            }
            let cand_total = probe_rar.len() + delta;
            let tail = cand_total % seg_sz;
            if !(32..=72).contains(&tail) {
                continue;
            }
            let cand_idx_hdr = (probe_idx_off + delta).saturating_sub(64);
            let cand_vol_off = probe_vol_off + delta;
            if cand_idx_hdr / seg_sz == cand_vol_off / seg_sz {
                target_extra_len = Some(cand_len);
                break;
            }
        }
        let extra_len = target_extra_len
            .expect("must find aligned extra.dat length for Mode B -m0 RAR5 fixture");
        let extra = test_deterministic_payload(0x0EC3_B002, extra_len);
        std::fs::write(&extra_path, &extra).unwrap();

        let inner_par2_paths = create_par2_set(
            &[notes_path, extra_path],
            &inner_dir,
            "inner",
            4096,
            &[(0, 7)],
        )
        .unwrap();
        let inner_idx = std::fs::read(&inner_par2_paths[0]).unwrap();
        let inner_vol = std::fs::read(&inner_par2_paths[1]).unwrap();
        let inner_sid = *load_par2_files(&inner_par2_paths)
            .unwrap()
            .keys()
            .next()
            .unwrap();

        // Pick a canonical `.rar` filename whose outer PAR2 `set_id` sorts
        // BEFORE `inner_sid` (`outer_sid < inner_sid`) to exercise Mode B.
        let mut chosen_outer = None;
        for attempt in 0u32..128 {
            let candidate_name = format!("m0b_{attempt}.rar");
            let rar_vols = create_rar5_volumes(
                &[
                    ("notes.txt", notes.as_slice()),
                    ("extra.dat", extra.as_slice()),
                    ("inner.par2", inner_idx.as_slice()),
                    ("inner.vol00+07.par2", inner_vol.as_slice()),
                ],
                &outer_dir,
                std::slice::from_ref(&candidate_name),
                false,
                None,
            )
            .unwrap();
            let base = format!("outer_b_{attempt}");
            let par2_paths = create_par2_set(
                std::slice::from_ref(&rar_vols[0]),
                &outer_dir,
                &base,
                4096,
                &[(0, 16)],
            )
            .unwrap();
            let outer_sid = *load_par2_files(&par2_paths).unwrap().keys().next().unwrap();
            if outer_sid < inner_sid {
                chosen_outer = Some((
                    candidate_name,
                    outer_sid,
                    std::fs::read(&rar_vols[0]).unwrap(),
                    std::fs::read(&par2_paths[0]).unwrap(),
                    std::fs::read(&par2_paths[1]).unwrap(),
                ));
                break;
            }
        }
        let (canonical_rar_name, outer_sid, rar_bytes, outer_idx, outer_vol) = chosen_outer
            .expect("must find canonical .rar name with outer_sid < inner_sid for Mode B");
        assert!(outer_sid < inner_sid);

        let idx_off = rar_bytes
            .windows(inner_idx.len())
            .position(|w| w == inner_idx.as_slice())
            .unwrap();
        let vol_off = rar_bytes[idx_off + inner_idx.len()..]
            .windows(8)
            .position(|w| w == b"PAR2\0PKT")
            .unwrap()
            + idx_off
            + inner_idx.len();
        assert_eq!(vol_off % 4, 0);
        let interior_seg = vol_off / seg_sz;
        let last_seg = rar_bytes.len().div_ceil(seg_sz) - 1;
        assert!(interior_seg > 0 && interior_seg < last_seg);

        let mut damaged_rar = rar_bytes.clone();
        damaged_rar[0..seg_sz].fill(0);
        let rar_int_end = ((interior_seg + 1) * seg_sz).min(damaged_rar.len());
        damaged_rar[interior_seg * seg_sz..rar_int_end].fill(0);
        damaged_rar[last_seg * seg_sz..].fill(0);
        let probe_damaged = tmp.path().join("r7t8y9u0_mode_b_probe");
        std::fs::write(&probe_damaged, &damaged_rar).unwrap();
        assert!(
            crate::postproc::is_par2_file_path(&probe_damaged),
            "Mode B fixture must trigger zero-prefixed heuristic PAR2 classification on damaged -m0 RAR5"
        );
        let probe_sets = load_par2_files(&[probe_damaged]).unwrap();
        let probe_inner = probe_sets
            .get(&inner_sid)
            .expect("Mode B damaged -m0 RAR5 must expose inner PAR2 set");
        assert!(
            probe_inner.recovery_slices.len() >= probe_inner.total_input_slices(),
            "Mode B fixture must have enough inner recovery slices ({}) for repairable=true (input={})",
            probe_inner.recovery_slices.len(),
            probe_inner.total_input_slices()
        );

        for (label, serial) in [("mode_b_rar_serial", true), ("mode_b_rar_parallel", false)] {
            let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
                label,
                &[
                    ("r7t8y9u0", rar_bytes.as_slice(), seg_sz),
                    ("z9x8c7v6", outer_idx.as_slice(), 16 * 1024),
                    ("m5n6b7v8", outer_vol.as_slice(), 16 * 1024),
                ],
            );
            assert!(bodies.remove(&file_mids[0][0]).is_some());
            assert!(bodies.remove(&file_mids[0][interior_seg]).is_some());
            assert!(bodies.remove(file_mids[0].last().unwrap()).is_some());

            let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
            let engine = NzbEngine::new(make_obf_par2_test_config(
                &tmp.path().join(format!("data_{label}")),
                port,
                serial,
            ))
            .unwrap();
            let nzo_id = engine
                .add_nzb_bytes(
                    &format!("{label}.nzb"),
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("ModeB_{label}")),
                        pp: Some(PostProcessLevel::Delete),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .nzo_ids[0]
                .clone();

            engine.run_until_idle().await.unwrap();

            let done = engine.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(
                done.status,
                JobStatus::Completed,
                "{label}: outer PAR2 must repair & rename {canonical_rar_name} without ENOENT/Paused from stale inner set: fail_message={:?}, stage_log={:?}",
                done.fail_message,
                done.stage_log
            );
            assert!(done.fail_message.is_empty());
            let final_dir = done.final_dir.unwrap();
            assert_eq!(std::fs::read(final_dir.join("notes.txt")).unwrap(), notes);
            assert_eq!(std::fs::read(final_dir.join("extra.dat")).unwrap(), extra);
            assert!(!final_dir.join("r7t8y9u0").exists());
            assert!(!final_dir.join(&canonical_rar_name).exists());
            assert!(!final_dir.join("inner.par2").exists());
            assert!(!final_dir.join("inner.vol00+07.par2").exists());
            assert!(!final_dir.join("z9x8c7v6").exists());
            assert!(!final_dir.join("m5n6b7v8").exists());
            let inner_short = format!(
                "{:02x}{:02x}{:02x}{:02x}",
                inner_sid[0], inner_sid[1], inner_sid[2], inner_sid[3]
            );
            let outer_short = format!(
                "{:02x}{:02x}{:02x}{:02x}",
                outer_sid[0], outer_sid[1], outer_sid[2], outer_sid[3]
            );
            let all_actions: Vec<&str> = done
                .stage_log
                .iter()
                .flat_map(|s| s.actions.iter().map(String::as_str))
                .collect();
            assert!(
                all_actions
                    .iter()
                    .any(|a| a.starts_with(&format!("PAR2 set {outer_short}:"))),
                "{label}: expected outer PAR2 set {outer_short} verification in stage_log={:?}",
                done.stage_log
            );
            assert!(
                !all_actions
                    .iter()
                    .any(|a| a.starts_with(&format!("PAR2 set {inner_short}:"))),
                "{label}: stale heuristic inner PAR2 set {inner_short} must be skipped in outer Step 1: stage_log={:?}",
                done.stage_log
            );
            assert!(
                all_actions
                    .iter()
                    .any(|a| a.starts_with(&format!("Nested PAR2 set {inner_short}:"))),
                "{label}: expected nested PAR2 set {inner_short} verification after unpack: stage_log={:?}",
                done.stage_log
            );
            srv.abort();
        }
    }

    // =========================================================================
    // Mode C (Publish safety): A non-archive protected target file claimed by
    // an outer primary PAR2 set that starts with zero bytes + valid PAR2 packet
    // chain (so `is_par2_file_path` returns true) MUST NOT be mistakenly
    // dropped as a PAR2 file during Step 3 publish in `PostProcessLevel::Delete`.
    // =========================================================================
    {
        let inner_dir = tmp.path().join("mode_c_inner");
        let outer_dir = tmp.path().join("mode_c_outer");
        std::fs::create_dir_all(&inner_dir).unwrap();
        std::fs::create_dir_all(&outer_dir).unwrap();

        let dummy_payload = test_deterministic_payload(0x0EC3_C001, 8192);
        let dummy_path = inner_dir.join("inner_data.bin");
        std::fs::write(&dummy_path, &dummy_payload).unwrap();
        let inner_par2_paths = create_par2_set(
            std::slice::from_ref(&dummy_path),
            &inner_dir,
            "embedded",
            4096,
            &[(0, 1)],
        )
        .unwrap();
        let embedded_par2 = std::fs::read(&inner_par2_paths[1]).unwrap();

        // Extensionless protected target starting with 64 zero bytes followed by
        // a contiguous PAR2 packet chain so `is_par2_file_path` returns `true`.
        let mut zero_blob = vec![0u8; 64];
        zero_blob.extend_from_slice(&embedded_par2);
        let target_path = outer_dir.join("payload_blob");
        std::fs::write(&target_path, &zero_blob).unwrap();
        assert!(
            crate::postproc::is_par2_file_path(&target_path),
            "Mode C target must match heuristic is_par2_file_path to test publish guard"
        );

        let outer_par2 = create_par2_set(
            std::slice::from_ref(&target_path),
            &outer_dir,
            "outer_c",
            4096,
            &[(0, 4)],
        )
        .unwrap();
        let outer_idx = std::fs::read(&outer_par2[0]).unwrap();
        let outer_vol = std::fs::read(&outer_par2[1]).unwrap();

        let (nzb_xml, bodies, _file_mids) = build_multi_seg_nzb_fixture(
            "mode_c_publish",
            &[
                ("payload_blob", zero_blob.as_slice(), 4096),
                ("outer_c.par2", outer_idx.as_slice(), 16 * 1024),
                ("outer_c.vol00+04.par2", outer_vol.as_slice(), 16 * 1024),
            ],
        );

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data_mode_c"),
            port,
            true,
        ))
        .unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "mode_c_publish.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("ModeCPublishGuard".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "Mode C: protected zero-prefixed target must complete and be published: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        let final_dir = done.final_dir.unwrap();
        assert_eq!(
            std::fs::read(final_dir.join("payload_blob")).unwrap(),
            zero_blob,
            "Mode C: claimed protected target file must NOT be dropped as a PAR2 file during publish"
        );
        assert!(!final_dir.join("outer_c.par2").exists());
        assert!(!final_dir.join("outer_c.vol00+04.par2").exists());
        srv.abort();
    }
}

#[tokio::test]
async fn test_primary_set_zero_slice_donor_does_not_prune_heuristic_set() {
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::yenc::encode_yenc;

    let tmp = tempfile::tempdir().unwrap();
    let src_a = tmp.path().join("src_a");
    let src_b = tmp.path().join("src_b");
    std::fs::create_dir_all(&src_a).unwrap();
    std::fs::create_dir_all(&src_b).unwrap();

    // Set A (primary `.par2` + recovery vol): protects `a_sparse.bin` (4 x 4 KiB slices)
    // where slice 1 (`[4096..8192)`) is an all-zero slice.
    let slice_sz = 4096usize;
    let mut a_sparse = test_deterministic_payload(0x0A5A_0001, 4 * slice_sz);
    a_sparse[slice_sz..2 * slice_sz].fill(0);
    let a_path = src_a.join("a_sparse.bin");
    std::fs::write(&a_path, &a_sparse).unwrap();
    let par2_a = create_par2_set(
        std::slice::from_ref(&a_path),
        &src_a,
        "set_a",
        slice_sz as u64,
        &[(0, 4)],
    )
    .unwrap();
    let set_a_idx = std::fs::read(&par2_a[0]).unwrap();
    let set_a_vol = std::fs::read(&par2_a[1]).unwrap();

    // Set B (heuristic-only: NO offset-0 `.par2`, ONLY an obfuscated extensionless recovery
    // volume `rec_b` missing seg 0 of length 8192 >= Set A's slice_size so `[0..8192)` is all
    // zeros): protects `b_data.bin` (16 KiB, non-zero, 2 KiB segments so dropping 1 segment leaves
    // only a 2 KiB zero hole and `rec_b` is the sole 4 KiB zero donor in `work_dir`).
    let b_data = test_deterministic_payload(0x0B5B_0002, 4 * slice_sz);
    assert!(
        !b_data.windows(slice_sz).any(|w| w.iter().all(|&b| b == 0)),
        "b_data must not accidentally contain a 4 KiB zero run"
    );
    let b_path = src_b.join("b_data.bin");
    std::fs::write(&b_path, &b_data).unwrap();
    let par2_b = create_par2_set(
        std::slice::from_ref(&b_path),
        &src_b,
        "set_b",
        slice_sz as u64,
        &[(0, 8)],
    )
    .unwrap();
    let rec_b_bytes = std::fs::read(&par2_b[1]).unwrap();
    assert!(rec_b_bytes.len() > 24 * 1024);

    // Sanity-check that `rec_b` missing seg 0 (8 KiB zero prefix) is heuristically classified as
    // a PAR2 file (not primary).
    let mut probe_rec_b = rec_b_bytes.clone();
    probe_rec_b[0..8192].fill(0);
    let probe_rec_b_path = tmp.path().join("rec_b_probe");
    std::fs::write(&probe_rec_b_path, &probe_rec_b).unwrap();
    assert!(
        crate::postproc::is_par2_file_path(&probe_rec_b_path),
        "zero-prefixed rec_b must classify as heuristic PAR2"
    );

    for (label, a_nzb_name, drop_a_seg0) in [
        ("canonical_a", "a_sparse.bin", false),
        ("obfuscated_a", "obf_a_sparse", false),
        ("obfuscated_a_missing_seg0", "zz_obf_a", true),
    ] {
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            &format!("zero_donor_{label}"),
            &[
                ("set_a.par2", set_a_idx.as_slice(), 16 * 1024),
                ("set_a.vol00+04.par2", set_a_vol.as_slice(), 16 * 1024),
                (a_nzb_name, a_sparse.as_slice(), slice_sz),
                ("rec_b", rec_b_bytes.as_slice(), 8192),
                ("b_data.bin", b_data.as_slice(), 2048),
            ],
        );

        if drop_a_seg0 {
            // Also drop seg 0 of `zz_obf_a` (breaking `hash_16k`) so Step 2b scans `rec_b`
            // alphabetically before `zz_obf_a`.
            assert!(bodies.remove(&file_mids[2][0]).is_some());
        }

        // Corrupt segment 1 (the all-zero slice `[4096..8192)`) of `a_sparse.bin` with valid yEnc
        // non-zero bytes so Phase 1 flags slice 1 damaged and Phase 2 matches it against `rec_b@0`.
        let corrupt_chunk = vec![0xA5u8; slice_sz];
        let corrupt_yenc = encode_yenc(
            &corrupt_chunk,
            a_nzb_name,
            128,
            Some((
                2,
                4,
                (slice_sz + 1) as u64,
                (2 * slice_sz) as u64,
                a_sparse.len() as u64,
                None,
            )),
        );
        bodies.insert(file_mids[2][1].clone(), corrupt_yenc);

        // Drop seg 0 of `rec_b` so `[0..8192)` is zero-filled on disk (heuristic-only PAR2 volume).
        assert!(bodies.remove(&file_mids[3][0]).is_some());
        // Drop 1 segment (2 KiB) of `b_data.bin` so Set B MUST repair `b_data.bin`.
        assert!(bodies.remove(&file_mids[4][2]).is_some());

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join(format!("data_{label}")),
            port,
            true,
        ))
        .unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                &format!("zero_donor_{label}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("ZeroDonor_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{label}: both primary Set A and heuristic-only Set B must complete: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let all_actions: Vec<&str> = done
            .stage_log
            .iter()
            .flat_map(|s| s.actions.iter().map(String::as_str))
            .collect();
        if !drop_a_seg0 {
            assert!(
                all_actions
                    .iter()
                    .any(|a| a.contains("a_sparse.bin") && a.contains("0 recovery slices needed")),
                "{label}: expected Set A to borrow the missing all-zero slice from rec_b via Phase 2 (0 recovery slices needed), stage_log={:?}",
                done.stage_log
            );
        } else {
            assert!(
                all_actions
                    .iter()
                    .any(|a| a.contains("a_sparse.bin") && a.contains("Repaired 1 slice(s)")),
                "{label}: expected Set A to repair only seg 0 via RS while borrowing slice 1 from rec_b, stage_log={:?}",
                done.stage_log
            );
        }
        assert!(
            all_actions
                .iter()
                .any(|a| a.contains("b_data.bin") && a.contains("Repaired 1 slice(s)")),
            "{label}: expected heuristic-only Set B to repair b_data.bin, stage_log={:?}",
            done.stage_log
        );
        let final_dir = done.final_dir.unwrap();
        assert_eq!(
            std::fs::read(final_dir.join("a_sparse.bin")).unwrap(),
            a_sparse,
            "{label}: a_sparse.bin must be repaired and published byte-for-byte intact"
        );
        assert_eq!(
            std::fs::read(final_dir.join("b_data.bin")).unwrap(),
            b_data,
            "{label}: b_data.bin must be repaired by heuristic-only Set B and published intact"
        );
        assert!(
            !final_dir.join("rec_b").exists(),
            "{label}: heuristic PAR2 recovery volume rec_b must NOT be published under Delete PP"
        );
        assert!(!final_dir.join("set_a.par2").exists());
        assert!(!final_dir.join("set_a.vol00+04.par2").exists());
        srv.abort();
    }
}

#[tokio::test]
async fn test_intact_extensionless_zero_prefixed_non_fs_image_with_embedded_par2_published_intact()
{
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let inner_dir = tmp.path().join("inner_par2");
    std::fs::create_dir_all(&inner_dir).unwrap();

    // Build an embedded PAR2 set for an unrelated dummy file inside the disk image.
    let dummy_payload = test_deterministic_payload(0x0E4E_1001, 8192);
    let dummy_path = inner_dir.join("inner_secret.bin");
    std::fs::write(&dummy_path, &dummy_payload).unwrap();
    let inner_par2_paths = create_par2_set(
        std::slice::from_ref(&dummy_path),
        &inner_dir,
        "inner_embed",
        4096,
        &[(0, 2)],
    )
    .unwrap();
    let embedded_par2 = std::fs::read(&inner_par2_paths[1]).unwrap();

    // Construct an extensionless binary image with:
    // - 64 KiB leading zeros (NO ext4 / GPT / Btrfs / ISO / UDF signature!),
    // - 8 KiB arbitrary non-FS binary data (4-byte aligned),
    // - embedded valid PAR2 recovery volume bytes,
    // - 4 KiB trailing zero padding.
    // Standalone `is_par2_file_path` WILL classify this as heuristic PAR2 (proving the architectural
    // intact-download bypass is what protects it!), while `is_primary_par2_file_path` returns false.
    let mut raw_image = vec![0u8; 64 * 1024];
    raw_image.extend_from_slice(&test_deterministic_payload(0x0E4E_2002, 8192));
    raw_image.extend_from_slice(&embedded_par2);
    raw_image.extend_from_slice(&vec![0u8; 4096]);

    let probe_path = tmp.path().join("raw_disk_blob_probe");
    std::fs::write(&probe_path, &raw_image).unwrap();
    assert!(
        crate::postproc::is_par2_file_path(&probe_path),
        "standalone heuristic is_par2_file_path must match raw_image so this test proves the intact-download guard"
    );
    assert!(
        !crate::postproc::is_primary_par2_file_path(&probe_path),
        "is_primary_par2_file_path must reject zero-prefixed raw_image"
    );

    // =========================================================================
    // Part A: 100%-intact extensionless zero-prefixed image with embedded PAR2
    // and NO outer PAR2 set at all. Must complete with ZERO PAR2 verify/repair
    // triggered and be published byte-for-byte intact under Delete PP.
    // =========================================================================
    {
        let (nzb_xml, bodies, _file_mids) = build_multi_seg_nzb_fixture(
            "intact_extless_zero_img",
            &[("raw_disk_blob", raw_image.as_slice(), 16 * 1024)],
        );

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data_part_a"),
            port,
            true,
        ))
        .unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "intact_extless_zero_img.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("IntactExtlessZeroImg".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "Part A: intact extensionless zero-prefixed image must complete: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        assert!(
            !done
                .stage_log
                .iter()
                .any(|s| matches!(s.name.as_str(), "Verify" | "Repair")),
            "Part A: ZERO PAR2 verify/repair must be triggered on an intact zero-prefixed image without outer PAR2, stage_log={:?}",
            done.stage_log
        );
        let final_dir = done.final_dir.unwrap();
        assert_eq!(
            std::fs::read(final_dir.join("raw_disk_blob")).unwrap(),
            raw_image,
            "Part A: intact extensionless zero-prefixed image must be published byte-for-byte intact under Delete PP"
        );
        assert!(
            !final_dir.join("inner_secret.bin").exists(),
            "Part A: embedded PAR2 must never be run to fabricate inner_secret.bin"
        );
        srv.abort();
    }

    // =========================================================================
    // Part B: Same intact extensionless image alongside a REAL damaged data file
    // (`real_data.bin`, missing 1 segment) AND a REAL extensionless PAR2 recovery
    // volume (`extless_rec`, missing seg 0 -> zero-prefixed on disk!).
    // Verifies that:
    // 1. `extless_rec` (missing seg 0) IS still detected, repairs `real_data.bin`,
    //    and is deleted under Delete PP.
    // 2. `raw_disk_blob` (intact, 0 missing segs) is NOT misclassified as PAR2
    //    and is published byte-for-byte intact alongside `real_data.bin`.
    // =========================================================================
    {
        let outer_dir = tmp.path().join("outer_real_par2");
        std::fs::create_dir_all(&outer_dir).unwrap();
        let real_data = test_deterministic_payload(0x0E4E_3003, 16 * 1024);
        let real_data_path = outer_dir.join("real_data.bin");
        std::fs::write(&real_data_path, &real_data).unwrap();
        let real_par2 = create_par2_set(
            std::slice::from_ref(&real_data_path),
            &outer_dir,
            "real_set",
            4096,
            &[(0, 8)],
        )
        .unwrap();
        let extless_rec_bytes = std::fs::read(&real_par2[1]).unwrap();
        assert!(extless_rec_bytes.len() > 16 * 1024);

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "mixed_intact_img_and_missing_seg0_par2",
            &[
                ("raw_disk_blob", raw_image.as_slice(), 16 * 1024),
                ("real_data.bin", real_data.as_slice(), 4096),
                ("extless_rec", extless_rec_bytes.as_slice(), 4096),
            ],
        );

        // Drop 1 segment of `real_data.bin` (requiring PAR2 repair).
        assert!(bodies.remove(&file_mids[1][1]).is_some());
        // Drop segment 0 of `extless_rec` (so it starts with 4 KiB zeros on disk).
        assert!(bodies.remove(&file_mids[2][0]).is_some());

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data_part_b"),
            port,
            true,
        ))
        .unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "mixed_intact_img_and_missing_seg0_par2.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("MixedIntactImgAndMissingSeg0Par2".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "Part B: job with intact zero-prefixed image + damaged data + extensionless PAR2 missing seg 0 must complete: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(
            std::fs::read(final_dir.join("real_data.bin")).unwrap(),
            real_data,
            "Part B: real_data.bin must be repaired by extensionless PAR2 missing seg 0"
        );
        assert_eq!(
            std::fs::read(final_dir.join("raw_disk_blob")).unwrap(),
            raw_image,
            "Part B: intact raw_disk_blob must still be published byte-for-byte intact"
        );
        assert!(
            !final_dir.join("extless_rec").exists(),
            "Part B: real extensionless PAR2 recovery volume must be deleted under Delete PP"
        );
        assert!(
            !final_dir.join("inner_secret.bin").exists(),
            "Part B: embedded PAR2 inside intact raw_disk_blob must never run"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_missing_par2_index_multiset_named_bootstraps_deferred_vol_and_repairs() {
    use nzbrush_core::par2::create_par2_set;

    // Repro k1 / iso i8 / vhdx i8:
    // Two independent named PAR2 sets (`x` and `y`). `x` is fully intact with `x.par2` and
    // deferred `x.vol0+8.par2`. `y.bin` is missing 1 segment, `y.par2` is missing (430), and
    // `y.vol0+8.par2` is deferred during download.
    // PostProc must bootstrap ONLY `y.vol0+8.par2` (never touching `x.vol0+8.par2`), discover
    // `y`'s PAR2 set, repair `y.bin` byte-exact, clean up `.par2` under Delete PP, and complete.
    let tmp = tempfile::tempdir().unwrap();
    let src_x = tmp.path().join("src_x");
    let src_y = tmp.path().join("src_y");
    std::fs::create_dir_all(&src_x).unwrap();
    std::fs::create_dir_all(&src_y).unwrap();

    let x_data = test_deterministic_payload(0x4B31_0001, 32 * 1024);
    let y_data = test_deterministic_payload(0x4B31_0002, 32 * 1024);
    let x_path = src_x.join("x.bin");
    let y_path = src_y.join("y.bin");
    std::fs::write(&x_path, &x_data).unwrap();
    std::fs::write(&y_path, &y_data).unwrap();

    let par2_x =
        create_par2_set(std::slice::from_ref(&x_path), &src_x, "x", 4096, &[(0, 8)]).unwrap();
    let par2_y =
        create_par2_set(std::slice::from_ref(&y_path), &src_y, "y", 4096, &[(0, 8)]).unwrap();
    let px = std::fs::read(&par2_x[0]).unwrap();
    let vx = std::fs::read(&par2_x[1]).unwrap();
    let py = std::fs::read(&par2_y[0]).unwrap();
    let vy = std::fs::read(&par2_y[1]).unwrap();

    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
        "k1_multiset_missing_idx",
        &[
            ("x.bin", x_data.as_slice(), 4096),
            ("x.par2", px.as_slice(), 4096),
            ("x.vol0+8.par2", vx.as_slice(), 4096),
            ("y.bin", y_data.as_slice(), 4096),
            ("y.par2", py.as_slice(), 4096),
            ("y.vol0+8.par2", vy.as_slice(), 4096),
        ],
    );
    // Drop segment 4 (index 3) of `y.bin` and ALL segments of `y.par2`.
    assert!(bodies.remove(&file_mids[3][3]).is_some());
    for mid in &file_mids[4] {
        assert!(bodies.remove(mid).is_some());
    }

    let (port, requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
    let engine = NzbEngine::new(make_obf_par2_test_config(
        &tmp.path().join("data"),
        port,
        false,
    ))
    .unwrap();

    let nzo_id = engine
        .add_nzb_bytes(
            "k1_multiset_missing_idx.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("K1MultisetMissingIdx".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    engine.run_until_idle().await.unwrap();

    let done = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        done.status,
        JobStatus::Completed,
        "k1 must bootstrap y.vol0+8.par2, repair y.bin, and complete: fail_message={:?}, stage_log={:?}",
        done.fail_message,
        done.stage_log
    );
    assert!(done.fail_message.is_empty());
    assert!(
        done.warnings.is_empty(),
        "unexpected warnings: {:?}",
        done.warnings
    );
    assert!(done.published);

    let final_dir = done.final_dir.unwrap();
    assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_data);
    assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), y_data);
    assert!(!final_dir.join("x.par2").exists());
    assert!(!final_dir.join("x.vol0+8.par2").exists());
    assert!(!final_dir.join("y.par2").exists());
    assert!(!final_dir.join("y.vol0+8.par2").exists());

    let reqs = requested.lock().clone();
    for mid in &file_mids[2] {
        assert!(
            !reqs.contains(mid),
            "covered stem x must NOT spuriously fetch x.vol0+8.par2 ({mid})"
        );
    }
    assert!(
        file_mids[5].iter().all(|mid| reqs.contains(mid)),
        "uncovered stem y must bootstrap y.vol0+8.par2"
    );
    let slog = serde_json::to_string(&done.stage_log).unwrap();
    assert!(
        slog.contains("PAR2 missing-index bootstrap"),
        "stage log must document missing-index bootstrap: {slog}"
    );
    srv.abort();
}

#[tokio::test]
async fn test_missing_par2_index_multiset_obfuscated_repairs_without_false_gate_failure() {
    use nzbrush_core::par2::create_par2_set;

    // Repro k3:
    // Two independent fully obfuscated extensionless PAR2 sets. `p5o6i7u8` (set y's index)
    // is 100% missing (430, never written to disk, `is_par2 == false` in DB because of its
    // obfuscated extensionless name), `k5f6g7h8` (`y.bin`) is missing 1 segment, and `v5c6x7z8`
    // (`y.vol0+8.par2`) is intact.
    // The completeness gate must NOT falsely fail on absent `p5o6i7u8`, and both `x.bin` and
    // `y.bin` must be repaired/renamed and published byte-exact.
    let tmp = tempfile::tempdir().unwrap();
    let src_x = tmp.path().join("src_x");
    let src_y = tmp.path().join("src_y");
    std::fs::create_dir_all(&src_x).unwrap();
    std::fs::create_dir_all(&src_y).unwrap();

    let x_data = test_deterministic_payload(0x4B33_0001, 32 * 1024);
    let y_data = test_deterministic_payload(0x4B33_0002, 32 * 1024);
    let x_path = src_x.join("x.bin");
    let y_path = src_y.join("y.bin");
    std::fs::write(&x_path, &x_data).unwrap();
    std::fs::write(&y_path, &y_data).unwrap();

    let par2_x =
        create_par2_set(std::slice::from_ref(&x_path), &src_x, "x", 4096, &[(0, 8)]).unwrap();
    let par2_y =
        create_par2_set(std::slice::from_ref(&y_path), &src_y, "y", 4096, &[(0, 8)]).unwrap();
    let px = std::fs::read(&par2_x[0]).unwrap();
    let vx = std::fs::read(&par2_x[1]).unwrap();
    let py = std::fs::read(&par2_y[0]).unwrap();
    let vy = std::fs::read(&par2_y[1]).unwrap();

    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
        "k3_multiset_obf",
        &[
            ("k1a2s3d4", x_data.as_slice(), 4096),
            ("k5f6g7h8", y_data.as_slice(), 4096),
            ("p1o2i3u4", px.as_slice(), 4096),
            ("v1c2x3z4", vx.as_slice(), 4096),
            ("p5o6i7u8", py.as_slice(), 4096),
            ("v5c6x7z8", vy.as_slice(), 4096),
        ],
    );
    // Drop segment 4 (index 3) of `k5f6g7h8` and ALL segments of `p5o6i7u8`.
    assert!(bodies.remove(&file_mids[1][3]).is_some());
    for mid in &file_mids[4] {
        assert!(bodies.remove(mid).is_some());
    }

    let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
    let engine = NzbEngine::new(make_obf_par2_test_config(
        &tmp.path().join("data"),
        port,
        false,
    ))
    .unwrap();

    let nzo_id = engine
        .add_nzb_bytes(
            "k3_multiset_obf.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("K3MultisetObf".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    engine.run_until_idle().await.unwrap();

    let done = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        done.status,
        JobStatus::Completed,
        "k3 must complete with absent obfuscated PAR2 index p5o6i7u8: fail_message={:?}, stage_log={:?}",
        done.fail_message,
        done.stage_log
    );
    assert!(done.fail_message.is_empty());
    assert!(done.published);
    let final_dir = done.final_dir.unwrap();
    assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_data);
    assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), y_data);
    for obf_par2 in ["p1o2i3u4", "v1c2x3z4", "p5o6i7u8", "v5c6x7z8"] {
        assert!(
            !final_dir.join(obf_par2).exists(),
            "obfuscated PAR2 file {obf_par2} must be removed under Delete PP"
        );
    }
    srv.abort();
}

#[tokio::test]
async fn test_uncovered_incomplete_file_not_covered_by_par2_fails_instead_of_publishing() {
    use nzbrush_core::par2::create_par2_set;

    // Repro k4:
    // `x.bin` is covered by `x.par2` + `x.vol0+8.par2` (so download sees confirmed recovery and
    // proceeds to postproc). `y.bin` is NOT covered by any PAR2 set and has missing segment(s).
    // PostProc MUST fail the job instead of silently publishing `y.bin` with holes (or missing).
    for (tag, drop_all_y_segs) in [("partial_hole", false), ("all_missing", true)] {
        let tmp = tempfile::tempdir().unwrap();
        let src_x = tmp.path().join("src_x");
        std::fs::create_dir_all(&src_x).unwrap();

        let x_data = test_deterministic_payload(0x4B34_0001, 32 * 1024);
        let y_data = test_deterministic_payload(0x4B34_0002, 32 * 1024);
        let x_path = src_x.join("x.bin");
        std::fs::write(&x_path, &x_data).unwrap();

        let par2_x =
            create_par2_set(std::slice::from_ref(&x_path), &src_x, "x", 4096, &[(0, 8)]).unwrap();
        let px = std::fs::read(&par2_x[0]).unwrap();
        let vx = std::fs::read(&par2_x[1]).unwrap();

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            &format!("k4_{tag}"),
            &[
                ("x.bin", x_data.as_slice(), 4096),
                ("y.bin", y_data.as_slice(), 4096),
                ("x.par2", px.as_slice(), 4096),
                ("x.vol0+8.par2", vx.as_slice(), 4096),
            ],
        );
        if drop_all_y_segs {
            for mid in &file_mids[1] {
                assert!(bodies.remove(mid).is_some());
            }
        } else {
            assert!(bodies.remove(&file_mids[1][3]).is_some());
        }

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let data_dir = tmp.path().join("data");
        let cfg = make_obf_par2_test_config(&data_dir, port, false);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                &format!("k4_{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("K4Uncovered_{tag}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let failed = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            failed.status,
            JobStatus::Failed,
            "k4 ({tag}): uncovered incomplete y.bin must FAIL, never publish as Completed: stage_log={:?}",
            failed.stage_log
        );
        assert!(!failed.published, "k4 ({tag}): must not publish");
        assert!(
            failed.fail_message.contains("y.bin")
                && failed.fail_message.contains("not covered by PAR2"),
            "k4 ({tag}): fail_message must identify uncovered y.bin: {:?}",
            failed.fail_message
        );
        let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
        assert_eq!(hist.status, "Failed");
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "k4 ({tag}): nothing may be published to complete_dir"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_missing_par2_index_single_set_bootstraps_smallest_vol_and_repairs() {
    use nzbrush_core::par2::create_par2_set;

    // Subcase A (k5): single PAR2 set where `y.par2` is missing, `y.vol0+8.par2` is deferred,
    // and `y.bin` is missing 1 segment -> bootstraps `y.vol0+8.par2`, repairs `y.bin` byte-exact,
    // and completes cleanly.
    {
        let tmp = tempfile::tempdir().unwrap();
        let src_y = tmp.path().join("src_y");
        std::fs::create_dir_all(&src_y).unwrap();

        let y_data = test_deterministic_payload(0x4B35_0001, 32 * 1024);
        let y_path = src_y.join("y.bin");
        std::fs::write(&y_path, &y_data).unwrap();

        let par2_y =
            create_par2_set(std::slice::from_ref(&y_path), &src_y, "y", 4096, &[(0, 8)]).unwrap();
        let py = std::fs::read(&par2_y[0]).unwrap();
        let vy = std::fs::read(&par2_y[1]).unwrap();

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "k5_single_missing_idx",
            &[
                ("y.bin", y_data.as_slice(), 4096),
                ("y.par2", py.as_slice(), 4096),
                ("y.vol0+8.par2", vy.as_slice(), 4096),
            ],
        );
        assert!(bodies.remove(&file_mids[0][3]).is_some());
        for mid in &file_mids[1] {
            assert!(bodies.remove(mid).is_some());
        }

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data"),
            port,
            false,
        ))
        .unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                "k5_single_missing_idx.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("K5SingleMissingIdx".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "k5 must bootstrap y.vol0+8.par2 and repair y.bin: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), y_data);
        assert!(!final_dir.join("y.vol0+8.par2").exists());
        srv.abort();
    }

    // Subcase B (k9 multi-vol smallest-first fallback): `y.par2` is missing, smallest
    // `y.vol00+01.par2` is ALSO missing (430), `y.vol01+02.par2` is intact, and larger
    // `y.vol03+08.par2` is intact. Bootstrap must try `y.vol00+01.par2`, fall through to
    // `y.vol01+02.par2`, discover the set, stop BEFORE touching `y.vol03+08.par2`, repair `y.bin`
    // byte-exact, and complete cleanly.
    {
        let tmp = tempfile::tempdir().unwrap();
        let src_y = tmp.path().join("src_y");
        std::fs::create_dir_all(&src_y).unwrap();

        let y_data = test_deterministic_payload(0x4B39_0001, 32 * 1024);
        let y_path = src_y.join("y.bin");
        std::fs::write(&y_path, &y_data).unwrap();

        let par2_y = create_par2_set(
            std::slice::from_ref(&y_path),
            &src_y,
            "y",
            4096,
            &[(0, 1), (1, 2), (3, 8)],
        )
        .unwrap();
        assert_eq!(par2_y.len(), 4);
        let py = std::fs::read(&par2_y[0]).unwrap();
        let v1 = std::fs::read(&par2_y[1]).unwrap();
        let v2 = std::fs::read(&par2_y[2]).unwrap();
        let v8 = std::fs::read(&par2_y[3]).unwrap();

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "k9_multivol_fallback",
            &[
                ("y.bin", y_data.as_slice(), 4096),
                ("y.par2", py.as_slice(), 4096),
                ("y.vol00+01.par2", v1.as_slice(), 4096),
                ("y.vol01+02.par2", v2.as_slice(), 4096),
                ("y.vol03+08.par2", v8.as_slice(), 4096),
            ],
        );
        // Drop 1 segment of `y.bin`, all segments of `y.par2`, AND all segments of `y.vol00+01.par2`.
        assert!(bodies.remove(&file_mids[0][3]).is_some());
        for mid in &file_mids[1] {
            assert!(bodies.remove(mid).is_some());
        }
        for mid in &file_mids[2] {
            assert!(bodies.remove(mid).is_some());
        }

        let (port, requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data"),
            port,
            false,
        ))
        .unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                "k9_multivol_fallback.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("K9MultiVolFallback".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "k9 must fall through missing vol00+01 to vol01+02 and repair y.bin: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), y_data);
        assert!(!final_dir.join("y.vol01+02.par2").exists());

        let reqs = requested.lock().clone();
        for mid in &file_mids[4] {
            assert!(
                !reqs.contains(mid),
                "bootstrap must stop once vol01+02 yields a valid index and never fetch vol03+08 ({mid})"
            );
        }
        srv.abort();
    }
}

#[tokio::test]
async fn test_missing_par2_index_and_missing_deferred_vol_fails_cleanly() {
    use nzbrush_core::par2::create_par2_set;

    // Repro k5_vol_also_missing:
    // `y.par2` is missing AND `y.vol0+8.par2` is ALSO missing (all 430), while `y.bin` is
    // missing 1 segment. Bootstrap attempts `y.vol0+8.par2` (0 usable volumes), then the
    // completeness gate MUST fail the job instead of publishing damaged `y.bin` as Completed.
    let tmp = tempfile::tempdir().unwrap();
    let src_y = tmp.path().join("src_y");
    std::fs::create_dir_all(&src_y).unwrap();

    let y_data = test_deterministic_payload(0x4B35_F001, 32 * 1024);
    let y_path = src_y.join("y.bin");
    std::fs::write(&y_path, &y_data).unwrap();

    let par2_y =
        create_par2_set(std::slice::from_ref(&y_path), &src_y, "y", 4096, &[(0, 8)]).unwrap();
    let py = std::fs::read(&par2_y[0]).unwrap();
    let vy = std::fs::read(&par2_y[1]).unwrap();

    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
        "k5_vol_also_missing",
        &[
            ("y.bin", y_data.as_slice(), 4096),
            ("y.par2", py.as_slice(), 4096),
            ("y.vol0+8.par2", vy.as_slice(), 4096),
        ],
    );
    assert!(bodies.remove(&file_mids[0][3]).is_some());
    for mid in &file_mids[1] {
        assert!(bodies.remove(mid).is_some());
    }
    for mid in &file_mids[2] {
        assert!(bodies.remove(mid).is_some());
    }

    let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
    let data_dir = tmp.path().join("data");
    let cfg = make_obf_par2_test_config(&data_dir, port, false);
    let complete_dir = cfg.complete_dir.clone();
    let engine = NzbEngine::new(cfg).unwrap();

    let nzo_id = engine
        .add_nzb_bytes(
            "k5_vol_also_missing.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("K5VolAlsoMissing".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    engine.run_until_idle().await.unwrap();

    let failed = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        failed.status,
        JobStatus::Failed,
        "k5_vol_also_missing must FAIL when both index and deferred vol are missing: stage_log={:?}",
        failed.stage_log
    );
    assert!(!failed.published);
    assert!(
        failed.fail_message.contains("y.bin")
            && failed.fail_message.contains("not covered by PAR2"),
        "unexpected fail_message: {:?}",
        failed.fail_message
    );
    let slog = serde_json::to_string(&failed.stage_log).unwrap();
    assert!(
        slog.contains("PAR2 missing-index bootstrap") && slog.contains("1 failed volume(s)"),
        "stage log must record failed bootstrap attempt: {slog}"
    );
    assert!(
        !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
        "damaged y.bin must never be published"
    );
    srv.abort();
}

#[tokio::test]
async fn test_missing_par2_index_with_intact_data_bootstraps_verifies_and_completes() {
    use nzbrush_core::par2::create_par2_set;

    // Repro k8:
    // Single PAR2 set where `y.par2` is missing (430), `y.bin` is 100% intact, and
    // `y.vol0+8.par2` is deferred. Bootstrap fetches `y.vol0+8.par2`, verifies `y.bin` intact,
    // strips `y.vol0+8.par2` under Delete PP, and publishes `y.bin` byte-exact as Completed.
    let tmp = tempfile::tempdir().unwrap();
    let src_y = tmp.path().join("src_y");
    std::fs::create_dir_all(&src_y).unwrap();

    let y_data = test_deterministic_payload(0x4B38_0001, 32 * 1024);
    let y_path = src_y.join("y.bin");
    std::fs::write(&y_path, &y_data).unwrap();

    let par2_y =
        create_par2_set(std::slice::from_ref(&y_path), &src_y, "y", 4096, &[(0, 8)]).unwrap();
    let py = std::fs::read(&par2_y[0]).unwrap();
    let vy = std::fs::read(&par2_y[1]).unwrap();

    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
        "k8_missing_idx_intact",
        &[
            ("y.bin", y_data.as_slice(), 4096),
            ("y.par2", py.as_slice(), 4096),
            ("y.vol0+8.par2", vy.as_slice(), 4096),
        ],
    );
    // Drop ONLY `y.par2`; `y.bin` and `y.vol0+8.par2` are intact.
    for mid in &file_mids[1] {
        assert!(bodies.remove(mid).is_some());
    }

    let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
    let engine = NzbEngine::new(make_obf_par2_test_config(
        &tmp.path().join("data"),
        port,
        false,
    ))
    .unwrap();

    let nzo_id = engine
        .add_nzb_bytes(
            "k8_missing_idx_intact.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("K8MissingIdxIntact".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    engine.run_until_idle().await.unwrap();

    let done = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        done.status,
        JobStatus::Completed,
        "k8 must bootstrap y.vol0+8.par2, verify y.bin intact, and complete: fail_message={:?}, stage_log={:?}",
        done.fail_message,
        done.stage_log
    );
    assert!(done.fail_message.is_empty());
    assert!(done.published);
    let final_dir = done.final_dir.unwrap();
    assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), y_data);
    assert!(!final_dir.join("y.par2").exists());
    assert!(!final_dir.join("y.vol0+8.par2").exists());
    srv.abort();
}

fn assert_colliding_same_bin_outputs(label: &str, final_dir: &Path, c1: &[u8], c2: &[u8]) {
    let mut files = nzbrush_core::sorting::collect_files_recursive(final_dir).unwrap();
    files.sort();
    let rel_names: Vec<String> = files
        .iter()
        .map(|p| {
            p.strip_prefix(final_dir)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    assert_eq!(
        files.len(),
        2,
        "{label}: expected exactly 2 published data files in {}, got {rel_names:?}",
        final_dir.display()
    );
    assert_eq!(
        rel_names,
        vec!["same.1.bin".to_string(), "same.bin".to_string()],
        "{label}: expected disambiguated same.bin + same.1.bin, got {rel_names:?}"
    );
    let b0 = std::fs::read(&files[0]).unwrap();
    let b1 = std::fs::read(&files[1]).unwrap();
    let matches_either_order = (b0.as_slice() == c1 && b1.as_slice() == c2)
        || (b0.as_slice() == c2 && b1.as_slice() == c1);
    assert!(
        matches_either_order,
        "{label}: published files {rel_names:?} must contain both c1 and c2 byte-exact (lens=({}, {}))",
        b0.len(),
        b1.len()
    );
}

#[tokio::test]
async fn test_multiset_colliding_par2_target_filenames_s1_through_s10() {
    use nzbrush_core::par2::{create_par2_set, load_par2_files};

    let tmp = tempfile::tempdir().unwrap();
    let src_1 = tmp.path().join("src_1");
    let src_2 = tmp.path().join("src_2");
    std::fs::create_dir_all(&src_1).unwrap();
    std::fs::create_dir_all(&src_2).unwrap();

    const FILE_LEN: usize = 512 * 1024;
    const SLICE_SIZE: usize = 64 * 1024;
    const SEG_SIZE: usize = 64 * 1024;

    let c1 = test_deterministic_payload(0xF11D_0001, FILE_LEN);
    let c2 = test_deterministic_payload(0xF11D_0002, FILE_LEN);
    assert_ne!(c1, c2);

    let p1_data = src_1.join("same.bin");
    let p2_data = src_2.join("same.bin");
    std::fs::write(&p1_data, &c1).unwrap();
    std::fs::write(&p2_data, &c2).unwrap();

    let par2_1 = create_par2_set(
        std::slice::from_ref(&p1_data),
        &src_1,
        "s1",
        SLICE_SIZE as u64,
        &[(0, 8)],
    )
    .unwrap();
    let par2_2 = create_par2_set(
        std::slice::from_ref(&p2_data),
        &src_2,
        "s2",
        SLICE_SIZE as u64,
        &[(0, 8)],
    )
    .unwrap();
    let s1_idx = std::fs::read(&par2_1[0]).unwrap();
    let s1_vol = std::fs::read(&par2_1[1]).unwrap();
    let s2_idx = std::fs::read(&par2_2[0]).unwrap();
    let s2_vol = std::fs::read(&par2_2[1]).unwrap();
    let sid1 = *load_par2_files(&par2_1).unwrap().keys().next().unwrap();
    let sid2 = *load_par2_files(&par2_2).unwrap().keys().next().unwrap();
    assert_ne!(sid1, sid2);

    struct CaseSpec<'a> {
        label: &'a str,
        entries: Vec<(&'a str, &'a [u8], usize)>,
        drops: Vec<(usize, usize)>,
        serial: bool,
        assert_no_vol_fetch: Option<Vec<usize>>,
    }

    let cases = vec![
        // s1: two NZB `same.bin`, both intact -> zero recovery volumes fetched, both preserved.
        CaseSpec {
            label: "s1_two_same_intact",
            entries: vec![
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("same.bin", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![],
            serial: false,
            assert_no_vol_fetch: Some(vec![3, 5]),
        },
        // s2: two NZB `same.bin`, drop seg in 2nd (`c2`).
        CaseSpec {
            label: "s2_two_same_drop_2nd",
            entries: vec![
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("same.bin", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![(1, 3)],
            serial: false,
            assert_no_vol_fetch: Some(vec![3]),
        },
        // s3: two NZB `same.bin`, drop seg in 1st (`c1`).
        CaseSpec {
            label: "s3_two_same_drop_1st",
            entries: vec![
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("same.bin", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![(0, 3)],
            serial: false,
            assert_no_vol_fetch: Some(vec![5]),
        },
        // s4: two NZB `same.bin`, drop seg in BOTH `c1` and `c2`.
        CaseSpec {
            label: "s4_two_same_drop_both",
            entries: vec![
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("same.bin", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![(0, 2), (1, 5)],
            serial: false,
            assert_no_vol_fetch: None,
        },
        // s4 reversed payload order so BOTH `sid_first < sid_second` and `sid_first > sid_second`
        // are exercised in multi-set Phase 1/2 + disambiguation.
        CaseSpec {
            label: "s4_two_same_drop_both_swapped_sid",
            entries: vec![
                ("same.bin", c2.as_slice(), SEG_SIZE),
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![(0, 2), (1, 5)],
            serial: false,
            assert_no_vol_fetch: None,
        },
        // s5: PAR2 files FIRST in NZB (streaming verifier sees colliding `same.bin` before data),
        // drop seg in 2nd `same.bin`.
        CaseSpec {
            label: "s5_par2_first_drop_2nd",
            entries: vec![
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("same.bin", c2.as_slice(), SEG_SIZE),
            ],
            drops: vec![(5, 3)],
            serial: true,
            assert_no_vol_fetch: Some(vec![1]),
        },
        // s6: obfuscated `k1a2s3d4` + `k5f6g7h8` intact with named PAR2 sets.
        CaseSpec {
            label: "s6_obf_data_intact",
            entries: vec![
                ("k1a2s3d4", c1.as_slice(), SEG_SIZE),
                ("k5f6g7h8", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![],
            serial: false,
            assert_no_vol_fetch: Some(vec![3, 5]),
        },
        // s7: obfuscated `k1a2s3d4` + `k5f6g7h8`, drop seg in 2nd (`k5f6g7h8`).
        CaseSpec {
            label: "s7_obf_data_drop_2nd",
            entries: vec![
                ("k1a2s3d4", c1.as_slice(), SEG_SIZE),
                ("k5f6g7h8", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![(1, 3)],
            serial: false,
            assert_no_vol_fetch: Some(vec![3]),
        },
        // s8: ALL obfuscated including PAR2, drop seg in 1st (`k1a2s3d4`).
        CaseSpec {
            label: "s8_all_obf_drop_1st",
            entries: vec![
                ("k1a2s3d4", c1.as_slice(), SEG_SIZE),
                ("k5f6g7h8", c2.as_slice(), SEG_SIZE),
                ("p1o2i3u4", s1_idx.as_slice(), SEG_SIZE),
                ("v1c2x3z4", s1_vol.as_slice(), SEG_SIZE),
                ("p5o6i7u8", s2_idx.as_slice(), SEG_SIZE),
                ("v5c6x7z8", s2_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![(0, 4)],
            serial: false,
            assert_no_vol_fetch: None,
        },
        // s9: ALL obfuscated including PAR2, drop seg 0 of 2nd (`k5f6g7h8`, breaking `hash_16k`).
        CaseSpec {
            label: "s9_all_obf_drop_seg0_2nd",
            entries: vec![
                ("k1a2s3d4", c1.as_slice(), SEG_SIZE),
                ("k5f6g7h8", c2.as_slice(), SEG_SIZE),
                ("p1o2i3u4", s1_idx.as_slice(), SEG_SIZE),
                ("v1c2x3z4", s1_vol.as_slice(), SEG_SIZE),
                ("p5o6i7u8", s2_idx.as_slice(), SEG_SIZE),
                ("v5c6x7z8", s2_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![(1, 0)],
            serial: false,
            assert_no_vol_fetch: None,
        },
        // s10: one named `same.bin` dropped + one obfuscated `k5f6g7h8` intact.
        CaseSpec {
            label: "s10_named_dropped_obf_intact",
            entries: vec![
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("k5f6g7h8", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![(0, 3)],
            serial: false,
            assert_no_vol_fetch: Some(vec![5]),
        },
        // s10 swapped set-id order (`same.bin` = c2 dropped, `k5f6g7h8` = c1 intact).
        CaseSpec {
            label: "s10_named_dropped_obf_intact_swapped_sid",
            entries: vec![
                ("same.bin", c2.as_slice(), SEG_SIZE),
                ("k5f6g7h8", c1.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![(0, 3)],
            serial: false,
            assert_no_vol_fetch: Some(vec![3]),
        },
        // s10 reverse damage: named `same.bin` intact + obfuscated `k5f6g7h8` missing seg 0.
        CaseSpec {
            label: "s10_named_intact_obf_drop_seg0",
            entries: vec![
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("k5f6g7h8", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            drops: vec![(1, 0)],
            serial: false,
            assert_no_vol_fetch: Some(vec![3]),
        },
    ];

    for case in cases {
        let (nzb_xml, mut bodies, file_mids) =
            build_multi_seg_nzb_fixture(case.label, &case.entries);
        for &(fidx, sidx) in &case.drops {
            assert!(
                bodies.remove(&file_mids[fidx][sidx]).is_some(),
                "{}: missing drop target ({fidx}, {sidx})",
                case.label
            );
        }

        let (port, requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(
            &tmp.path().join(format!("data_{}", case.label)),
            port,
            case.serial,
        );
        cfg.direct_write = true;
        cfg.par2_streaming_verify = true;
        let engine = NzbEngine::new(cfg).unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{}.nzb", case.label),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Colliding_{}", case.label)),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{}: colliding-target multi-set job must complete: fail_message={:?}, stage_log={:?}",
            case.label,
            done.fail_message,
            done.stage_log
        );
        assert!(
            done.fail_message.is_empty(),
            "{}: unexpected fail_message={:?}",
            case.label,
            done.fail_message
        );
        assert!(done.published, "{}: job must publish", case.label);

        let final_dir = done.final_dir.unwrap();
        assert_colliding_same_bin_outputs(case.label, &final_dir, &c1, &c2);

        if let Some(unfetched_indices) = case.assert_no_vol_fetch {
            let reqs = requested.lock().clone();
            for fidx in unfetched_indices {
                for mid in &file_mids[fidx] {
                    assert!(
                        !reqs.contains(mid),
                        "{}: intact set should not fetch recovery volume file[{fidx}] ({mid})",
                        case.label
                    );
                }
            }
        }
        srv.abort();
    }

    // Extra adversarial check A (shared zero slice 1): BOTH `z1` and `z2` have distinct prefixes
    // (so their PAR2 `file_id` and `set_id` are distinct per PAR2 spec) while sharing an identical
    // all-zero 64 KiB slice 1, so Phase 1 reports `valid_slices = 1` on `same.bin` for the
    // non-owning set while the true owner reports `valid_slices = 7`. Exercises
    // `resolve_multi_set_owned_paths` winner-takes-all ownership and `implicit_orig_slices`
    // re-anchoring in BOTH `set_id` orders.
    {
        let mut z1 = test_deterministic_payload(0xF11D_A001, FILE_LEN);
        let mut z2 = test_deterministic_payload(0xF11D_A002, FILE_LEN);
        z1[SLICE_SIZE..2 * SLICE_SIZE].fill(0);
        z2[SLICE_SIZE..2 * SLICE_SIZE].fill(0);
        let zsrc_1 = tmp.path().join("zsrc_1");
        let zsrc_2 = tmp.path().join("zsrc_2");
        std::fs::create_dir_all(&zsrc_1).unwrap();
        std::fs::create_dir_all(&zsrc_2).unwrap();
        let zp1 = zsrc_1.join("same.bin");
        let zp2 = zsrc_2.join("same.bin");
        std::fs::write(&zp1, &z1).unwrap();
        std::fs::write(&zp2, &z2).unwrap();
        let zpar1 = create_par2_set(
            std::slice::from_ref(&zp1),
            &zsrc_1,
            "z1",
            SLICE_SIZE as u64,
            &[(0, 8)],
        )
        .unwrap();
        let zpar2 = create_par2_set(
            std::slice::from_ref(&zp2),
            &zsrc_2,
            "z2",
            SLICE_SIZE as u64,
            &[(0, 8)],
        )
        .unwrap();
        let zsid1 = *load_par2_files(&zpar1).unwrap().keys().next().unwrap();
        let zsid2 = *load_par2_files(&zpar2).unwrap().keys().next().unwrap();
        assert_ne!(
            zsid1, zsid2,
            "distinct prefixes must yield distinct set_ids"
        );
        let z1_idx = std::fs::read(&zpar1[0]).unwrap();
        let z1_vol = std::fs::read(&zpar1[1]).unwrap();
        let z2_idx = std::fs::read(&zpar2[0]).unwrap();
        let z2_vol = std::fs::read(&zpar2[1]).unwrap();

        for (label, first_data, second_data) in [
            ("s11_shared_zero_slice1_fwd", z1.as_slice(), z2.as_slice()),
            ("s11_shared_zero_slice1_rev", z2.as_slice(), z1.as_slice()),
        ] {
            let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
                label,
                &[
                    ("same.bin", first_data, SEG_SIZE),
                    ("same.bin", second_data, SEG_SIZE),
                    ("z1.par2", z1_idx.as_slice(), SEG_SIZE),
                    ("z1.vol0+8.par2", z1_vol.as_slice(), SEG_SIZE),
                    ("z2.par2", z2_idx.as_slice(), SEG_SIZE),
                    ("z2.vol0+8.par2", z2_vol.as_slice(), SEG_SIZE),
                ],
            );
            assert!(bodies.remove(&file_mids[0][3]).is_some());
            assert!(bodies.remove(&file_mids[1][5]).is_some());

            let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
            let engine = NzbEngine::new(make_obf_par2_test_config(
                &tmp.path().join(format!("data_{label}")),
                port,
                false,
            ))
            .unwrap();
            let nzo_id = engine
                .add_nzb_bytes(
                    &format!("{label}.nzb"),
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("Colliding_{label}")),
                        pp: Some(PostProcessLevel::Delete),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .nzo_ids[0]
                .clone();

            engine.run_until_idle().await.unwrap();
            let done = engine.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(
                done.status,
                JobStatus::Completed,
                "{label}: shared zero slice 1 multi-set job must complete: fail_message={:?}, stage_log={:?}",
                done.fail_message,
                done.stage_log
            );
            assert!(done.fail_message.is_empty());
            assert!(done.published);
            assert_colliding_same_bin_outputs(label, &done.final_dir.unwrap(), &z1, &z2);
            srv.abort();
        }
    }

    // Extra adversarial check B (3-way collision): three distinct files (`c1`, `c2`, `c3`)
    // protected by three independent PAR2 sets all targeting `same.bin`, obfuscated and each
    // missing 1 segment -> must publish `same.bin`, `same.1.bin`, and `same.2.bin` byte-exact.
    {
        let c3 = test_deterministic_payload(0xF11D_0003, FILE_LEN);
        let src_3 = tmp.path().join("src_3");
        std::fs::create_dir_all(&src_3).unwrap();
        let p3_data = src_3.join("same.bin");
        std::fs::write(&p3_data, &c3).unwrap();
        let par2_3 = create_par2_set(
            std::slice::from_ref(&p3_data),
            &src_3,
            "s3",
            SLICE_SIZE as u64,
            &[(0, 8)],
        )
        .unwrap();
        let s3_idx = std::fs::read(&par2_3[0]).unwrap();
        let s3_vol = std::fs::read(&par2_3[1]).unwrap();

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "s12_three_way_obf_collision",
            &[
                ("k1a2s3d4", c1.as_slice(), SEG_SIZE),
                ("k5f6g7h8", c2.as_slice(), SEG_SIZE),
                ("k9j0l1m2", c3.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
                ("s3.par2", s3_idx.as_slice(), SEG_SIZE),
                ("s3.vol0+8.par2", s3_vol.as_slice(), SEG_SIZE),
            ],
        );
        assert!(bodies.remove(&file_mids[0][1]).is_some());
        assert!(bodies.remove(&file_mids[1][0]).is_some());
        assert!(bodies.remove(&file_mids[2][6]).is_some());

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data_s12_three_way"),
            port,
            false,
        ))
        .unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "s12_three_way.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("Colliding_s12_three_way".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "s12_three_way must complete: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);

        let final_dir = done.final_dir.unwrap();
        let mut files = nzbrush_core::sorting::collect_files_recursive(&final_dir).unwrap();
        files.sort();
        let rel_names: Vec<String> = files
            .iter()
            .map(|p| {
                p.strip_prefix(&final_dir)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        assert_eq!(
            rel_names,
            vec![
                "same.1.bin".to_string(),
                "same.2.bin".to_string(),
                "same.bin".to_string()
            ]
        );
        let mut actual_blobs: Vec<Vec<u8>> =
            files.iter().map(|p| std::fs::read(p).unwrap()).collect();
        actual_blobs.sort();
        let mut expected_blobs = vec![c1.clone(), c2.clone(), c3];
        expected_blobs.sort();
        assert_eq!(
            actual_blobs, expected_blobs,
            "s12_three_way: all 3 payloads must be published byte-exact"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_multiset_colliding_par2_target_pause_pp_restart_and_tamper_p4_through_p10() {
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let src_1 = tmp.path().join("src_1");
    let src_2 = tmp.path().join("src_2");
    std::fs::create_dir_all(&src_1).unwrap();
    std::fs::create_dir_all(&src_2).unwrap();

    const FILE_LEN: usize = 512 * 1024;
    const SLICE_SIZE: usize = 64 * 1024;
    const SEG_SIZE: usize = 64 * 1024;

    let c1 = test_deterministic_payload(0xF11E_0001, FILE_LEN);
    let c2 = test_deterministic_payload(0xF11E_0002, FILE_LEN);
    assert_ne!(c1, c2);

    let p1_data = src_1.join("same.bin");
    let p2_data = src_2.join("same.bin");
    std::fs::write(&p1_data, &c1).unwrap();
    std::fs::write(&p2_data, &c2).unwrap();

    let par2_1 = create_par2_set(
        std::slice::from_ref(&p1_data),
        &src_1,
        "s1",
        SLICE_SIZE as u64,
        &[(0, 8)],
    )
    .unwrap();
    let par2_2 = create_par2_set(
        std::slice::from_ref(&p2_data),
        &src_2,
        "s2",
        SLICE_SIZE as u64,
        &[(0, 8)],
    )
    .unwrap();
    let s1_idx = std::fs::read(&par2_1[0]).unwrap();
    let s1_vol = std::fs::read(&par2_1[1]).unwrap();
    let s2_idx = std::fs::read(&par2_2[0]).unwrap();
    let s2_vol = std::fs::read(&par2_2[1]).unwrap();

    struct PauseCase<'a> {
        label: &'a str,
        entries: Vec<(&'a str, &'a [u8], usize)>,
        /// `(work_dir_filename, byte_offset)` pairs to XOR-tamper while stopped between restart.
        tampers: Vec<(&'a str, usize)>,
    }

    let cases = vec![
        // p4: two NZB `same.bin` -> `pause_pp` -> clean shutdown -> no tamper -> restart.
        PauseCase {
            label: "p4_two_same_clean_restart",
            entries: vec![
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("same.bin", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            tampers: vec![],
        },
        // p5: two NZB `same.bin` -> tamper `c1` (`same.bin`) while stopped -> restart.
        PauseCase {
            label: "p5_two_same_tamper_c1",
            entries: vec![
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("same.bin", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            tampers: vec![("same.bin", 1200)],
        },
        // p6: two NZB `same.bin` -> tamper `c2` (`same.1.bin`) while stopped -> restart.
        PauseCase {
            label: "p6_two_same_tamper_c2",
            entries: vec![
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("same.bin", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            tampers: vec![("same.1.bin", 1200)],
        },
        // p7: two NZB `same.bin` (PAR2 first) -> tamper BOTH `same.bin` and `same.1.bin` while
        // stopped (one in prefix, one mid-file) -> restart.
        PauseCase {
            label: "p7_two_same_par2_first_tamper_both",
            entries: vec![
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
                ("same.bin", c1.as_slice(), SEG_SIZE),
                ("same.bin", c2.as_slice(), SEG_SIZE),
            ],
            tampers: vec![("same.bin", 1200), ("same.1.bin", 3 * SLICE_SIZE + 100)],
        },
        // p8: distinct names `one.bin` + `two.bin` with colliding PAR2 target `same.bin`, clean
        // restart without tamper.
        PauseCase {
            label: "p8_one_two_clean_restart",
            entries: vec![
                ("one.bin", c1.as_slice(), SEG_SIZE),
                ("two.bin", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            tampers: vec![],
        },
        // p9: distinct names `one.bin` + `two.bin` with colliding PAR2 target `same.bin`, tamper
        // `one.bin` (`c1`) while stopped -> restart.
        PauseCase {
            label: "p9_one_two_tamper_c1",
            entries: vec![
                ("one.bin", c1.as_slice(), SEG_SIZE),
                ("two.bin", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            tampers: vec![("one.bin", 1200)],
        },
        // p10: distinct names `one.bin` + `two.bin` with colliding PAR2 target `same.bin`, tamper
        // `two.bin` (`c2`) while stopped -> restart.
        PauseCase {
            label: "p10_one_two_tamper_c2",
            entries: vec![
                ("one.bin", c1.as_slice(), SEG_SIZE),
                ("two.bin", c2.as_slice(), SEG_SIZE),
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
            ],
            tampers: vec![("two.bin", 1200)],
        },
        // p10_both: distinct names `one.bin` + `two.bin` (PAR2 first), tamper BOTH while stopped.
        PauseCase {
            label: "p10_one_two_par2_first_tamper_both",
            entries: vec![
                ("s1.par2", s1_idx.as_slice(), SEG_SIZE),
                ("s1.vol0+8.par2", s1_vol.as_slice(), SEG_SIZE),
                ("s2.par2", s2_idx.as_slice(), SEG_SIZE),
                ("s2.vol0+8.par2", s2_vol.as_slice(), SEG_SIZE),
                ("one.bin", c1.as_slice(), SEG_SIZE),
                ("two.bin", c2.as_slice(), SEG_SIZE),
            ],
            tampers: vec![("one.bin", 1200), ("two.bin", 3 * SLICE_SIZE + 100)],
        },
    ];

    for case in cases {
        let (nzb_xml, bodies, _file_mids) = build_multi_seg_nzb_fixture(case.label, &case.entries);
        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;

        let data_dir = tmp.path().join(format!("data_{}", case.label));
        let make_cfg = || {
            let mut cfg = make_obf_par2_test_config(&data_dir, port, false);
            cfg.direct_write = true;
            cfg.par2_streaming_verify = true;
            cfg.par2_full_md5_verify = false;
            cfg
        };

        // Phase 1: pause post-processing, download the whole job into `pending_postproc`, and
        // perform a clean shutdown.
        let (nzo_id, work_dir) = {
            let eng1 = NzbEngine::new(make_cfg()).unwrap();
            eng1.pause_pp();
            let add = eng1
                .add_nzb_bytes(
                    &format!("{}.nzb", case.label),
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("CollidingPP_{}", case.label)),
                        pp: Some(PostProcessLevel::Delete),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let nzo_id = add.nzo_ids[0].clone();
            assert!(
                eng1.download_next_job().await.unwrap(),
                "{}: download_next_job must download job",
                case.label
            );
            let job = eng1.store.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(
                job.status,
                JobStatus::Verifying,
                "{}: job must wait in Verifying while PP is paused",
                case.label
            );
            let work_dir = job.work_dir.clone();

            eng1.request_shutdown();
            eng1.wait_for_active_flush(Duration::from_secs(5)).await;
            (nzo_id, work_dir)
        };

        // Optional on-disk tamper while engine is stopped.
        for &(fname, off) in &case.tampers {
            let target = work_dir.join(fname);
            let mut bytes = std::fs::read(&target)
                .unwrap_or_else(|e| panic!("{}: expected {fname} in work_dir: {e}", case.label));
            for b in &mut bytes[off..off + 32] {
                *b ^= 0xFF;
            }
            std::fs::write(&target, &bytes).unwrap();
        }

        // Phase 2: fresh engine restarts, runs `queue_repair`, and completes post-processing.
        let eng2 = NzbEngine::new(make_cfg()).unwrap();
        let rep = eng2.queue_repair().unwrap();
        assert_eq!(
            rep.resumed_postproc_ids,
            vec![nzo_id.clone()],
            "{}: queue_repair must resume paused postproc job",
            case.label
        );
        assert_eq!(
            eng2.store.get_job(&nzo_id).unwrap().unwrap().status,
            JobStatus::Verifying
        );
        assert!(
            eng2.run_until_idle().await.unwrap() > 0,
            "{}: restarted engine must finish resumed postproc job",
            case.label
        );

        let done = eng2.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{}: restarted colliding-target job must complete: fail_message={:?}, stage_log={:?}",
            case.label,
            done.fail_message,
            done.stage_log
        );
        assert!(
            done.fail_message.is_empty(),
            "{}: unexpected fail_message={:?}",
            case.label,
            done.fail_message
        );
        assert!(done.published, "{}: job must publish", case.label);

        let final_dir = done.final_dir.unwrap();
        assert_colliding_same_bin_outputs(case.label, &final_dir, &c1, &c2);

        eng2.request_shutdown();
        srv.abort();
    }
}

#[tokio::test]
async fn test_r4_damaged_duplicate_of_par2_verified_file_completes_and_different_content_fails() {
    use nzbrush_core::par2::create_par2_set;

    let x_data = test_deterministic_payload(0x5234_0001, 32 * 1024);
    let diff_data = test_deterministic_payload(0x5234_0002, 32 * 1024);

    // Subcase A (`r4`): NZB lists `x.bin` twice with different message-ids (`x.bin` + `x.1.bin`)
    // plus `x.par2` + `x.vol0+8.par2`. Copy 2 (`x.1.bin`) is missing segment 3; test both when
    // copy 1 is intact and when copy 1 also needs PAR2 repair. Only clean `x.bin` may publish
    // and damaged `x.1.bin` must be removed.
    for (tag, drop_copy1_seg0) in [("r4_copy1_intact", false), ("r4_copy1_repaired", true)] {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let x_path = src_dir.join("x.bin");
        std::fs::write(&x_path, &x_data).unwrap();
        let par2_files = create_par2_set(
            std::slice::from_ref(&x_path),
            &src_dir,
            "x",
            4096,
            &[(0, 8)],
        )
        .unwrap();
        let px = std::fs::read(&par2_files[0]).unwrap();
        let vx = std::fs::read(&par2_files[1]).unwrap();

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("x.bin", x_data.as_slice(), 4096),
                ("x.bin", x_data.as_slice(), 4096),
                ("x.par2", px.as_slice(), 4096),
                ("x.vol0+8.par2", vx.as_slice(), 4096),
            ],
        );
        if drop_copy1_seg0 {
            assert!(bodies.remove(&file_mids[0][0]).is_some());
        }
        // Drop segment 3 (index 2) of copy 2 (`x.1.bin`).
        assert!(bodies.remove(&file_mids[1][2]).is_some());

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data"),
            port,
            false,
        ))
        .unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("R4Dup_{tag}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: damaged duplicate of PAR2-verified x.bin must complete: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_data);
        assert!(
            !final_dir.join("x.1.bin").exists(),
            "{tag}: damaged duplicate x.1.bin must be removed and never published"
        );
        let slog = serde_json::to_string(&done.stage_log).unwrap();
        assert!(
            slog.contains("Removed damaged duplicate 'x.1.bin'"),
            "{tag}: stage log should record removal of damaged duplicate: {slog}"
        );
        srv.abort();
    }

    // Subcase B (negative control): `x.bin` (`content_A`) is PAR2-verified, while `x.1.bin`
    // (`content_B`, genuinely different bytes colliding on name `x.bin`) is missing segment 3.
    // Must FAIL cleanly and NEVER delete/exempt different content!
    {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let x_path = src_dir.join("x.bin");
        std::fs::write(&x_path, &x_data).unwrap();
        let par2_files = create_par2_set(
            std::slice::from_ref(&x_path),
            &src_dir,
            "x",
            4096,
            &[(0, 8)],
        )
        .unwrap();
        let px = std::fs::read(&par2_files[0]).unwrap();
        let vx = std::fs::read(&par2_files[1]).unwrap();

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "r4_neg_diff",
            &[
                ("x.bin", x_data.as_slice(), 4096),
                ("x.bin", diff_data.as_slice(), 4096),
                ("x.par2", px.as_slice(), 4096),
                ("x.vol0+8.par2", vx.as_slice(), 4096),
            ],
        );
        assert!(bodies.remove(&file_mids[1][2]).is_some());

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "r4_neg_diff.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("R4NegDiff".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let failed = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            failed.status,
            JobStatus::Failed,
            "different-content damaged x.1.bin must FAIL: stage_log={:?}",
            failed.stage_log
        );
        assert!(!failed.published);
        assert!(
            failed.fail_message.contains("x.1.bin"),
            "fail_message must identify x.1.bin: {:?}",
            failed.fail_message
        );
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "nothing may publish to complete_dir on negative control failure"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_k16_uncovered_absent_obfuscated_data_file_fails_while_k22_absent_index_passes() {
    use nzbrush_core::par2::create_par2_set;

    // Subcase A (`k16`): fully obfuscated job with `k1a2s3d4` (`x.bin`), `p1o2i3u4` (`x.par2`),
    // `v1c2x3z4` (`x.vol0+8.par2`), plus uncovered 100%-missing `k5f6g7h8` (16 segments, 512 KiB).
    // Because set `x` already has index-only `p1o2i3u4`, `missing_obf_index_max_bytes` is empty
    // and `k16` MUST FAIL cleanly without silently losing `y`.
    {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let x_data = test_deterministic_payload(0x4B16_0001, 32 * 1024);
        let y_data = test_deterministic_payload(0x4B16_0002, 512 * 1024);
        let x_path = src_dir.join("x.bin");
        std::fs::write(&x_path, &x_data).unwrap();
        let par2_x = create_par2_set(
            std::slice::from_ref(&x_path),
            &src_dir,
            "x",
            4096,
            &[(0, 8)],
        )
        .unwrap();
        let px = std::fs::read(&par2_x[0]).unwrap();
        let vx = std::fs::read(&par2_x[1]).unwrap();

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "k16_obf_uncovered",
            &[
                ("k1a2s3d4", x_data.as_slice(), 4096),
                ("k5f6g7h8", y_data.as_slice(), 32 * 1024),
                ("p1o2i3u4", px.as_slice(), 4096),
                ("v1c2x3z4", vx.as_slice(), 4096),
            ],
        );
        assert_eq!(file_mids[1].len(), 16);
        for mid in &file_mids[1] {
            assert!(bodies.remove(mid).is_some());
        }

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "k16_obf_uncovered.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("K16ObfUncovered".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let failed = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            failed.status,
            JobStatus::Failed,
            "k16: 100%-missing uncovered obfuscated k5f6g7h8 must FAIL: stage_log={:?}",
            failed.stage_log
        );
        assert!(!failed.published);
        assert!(
            failed.fail_message.contains("k5f6g7h8"),
            "k16: fail_message must name k5f6g7h8: {:?}",
            failed.fail_message
        );
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "k16: nothing may be published to complete_dir"
        );
        srv.abort();
    }

    // Subcase B (`k22`): absent obfuscated index `p5o6i7u8` (1 seg, 430) with multiple
    // recovery-slice-bearing obfuscated volumes `v5..v8` and 1 damaged segment of `k5f6g7h8`.
    // Must still PASS cleanly and publish byte-exact `y.bin`.
    {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let y_data = test_deterministic_payload(0x4B22_0001, 32 * 1024);
        let y_path = src_dir.join("y.bin");
        std::fs::write(&y_path, &y_data).unwrap();
        let par2_y = create_par2_set(
            std::slice::from_ref(&y_path),
            &src_dir,
            "y",
            4096,
            &[(0, 2), (2, 2), (4, 2), (6, 2)],
        )
        .unwrap();
        assert_eq!(par2_y.len(), 5);
        let py = std::fs::read(&par2_y[0]).unwrap();
        let v5 = std::fs::read(&par2_y[1]).unwrap();
        let v6 = std::fs::read(&par2_y[2]).unwrap();
        let v7 = std::fs::read(&par2_y[3]).unwrap();
        let v8 = std::fs::read(&par2_y[4]).unwrap();

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "k22_multi_obf_vols",
            &[
                ("k5f6g7h8", y_data.as_slice(), 4096),
                ("p5o6i7u8", py.as_slice(), 4096),
                ("v5c6x7z8", v5.as_slice(), 4096),
                ("v6c7x8z9", v6.as_slice(), 4096),
                ("v7c8x9z0", v7.as_slice(), 4096),
                ("v8c9x0z1", v8.as_slice(), 4096),
            ],
        );
        // Drop 1 data segment of `k5f6g7h8` and ALL segments of index `p5o6i7u8`.
        assert!(bodies.remove(&file_mids[0][3]).is_some());
        for mid in &file_mids[1] {
            assert!(bodies.remove(mid).is_some());
        }

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data"),
            port,
            false,
        ))
        .unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "k22_multi_obf_vols.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("K22MultiObfVols".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "k22: absent obfuscated PAR2 index with v5..v8 must complete: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), y_data);
        for obf in ["p5o6i7u8", "v5c6x7z8", "v6c7x8z9", "v7c8x9z0", "v8c9x0z1"] {
            assert!(!final_dir.join(obf).exists());
        }
        srv.abort();
    }
}

#[tokio::test]
async fn test_u1_through_u5_reconstructed_spec_blocks_unrelated_missing_files_and_allows_match() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::par2::create_par2_set;

    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = test_deterministic_payload(0x5531_0001, 64 * 1024);
    let vol_names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();
    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let p1 = std::fs::read(&vols[0]).unwrap();
    let p2 = std::fs::read(&vols[1]).unwrap();
    let p3 = std::fs::read(&vols[2]).unwrap();
    let p4 = std::fs::read(&vols[3]).unwrap();

    // Enough recovery blocks to reconstruct the entire omitted `nr.part4.rar` from scratch.
    let slice_size = 4096u64;
    let p4_slices = p4.len().div_ceil(slice_size as usize) as u32;
    let par2_files =
        create_par2_set(&vols, &src_dir, "nr", slice_size, &[(0, p4_slices + 4)]).unwrap();
    let nr_par2 = std::fs::read(&par2_files[0]).unwrap();
    let nr_vol = std::fs::read(&par2_files[1]).unwrap();

    let small_jpg = test_deterministic_payload(0x5531_0002, 4 * 1024);
    let partial_jpg = test_deterministic_payload(0x5531_0003, 8 * 1024);
    let tiny_obf = test_deterministic_payload(0x5531_0004, 1024);
    let same_size_cover = test_deterministic_payload(0x5531_0005, p4.len());

    enum ExtraKind<'a> {
        None,
        AllMissing(&'a str, &'a [u8]),
        PartialMissing(&'a str, &'a [u8]),
    }

    let cases = [
        (
            "u1_absent_y_jpg",
            ExtraKind::AllMissing("y.jpg", &small_jpg),
            false,
        ),
        ("u2_omitted_part4_only", ExtraKind::None, true),
        (
            "u3_partial_y_jpg",
            ExtraKind::PartialMissing("y.jpg", &partial_jpg),
            false,
        ),
        (
            "u4_absent_obf_wrong_size",
            ExtraKind::AllMissing("deadbeef", &tiny_obf),
            false,
        ),
        (
            "u5_absent_cover_jpg_same_size",
            ExtraKind::AllMissing("cover.jpg", &same_size_cover),
            false,
        ),
        (
            "u_obf_matching_size",
            ExtraKind::AllMissing("k5f6g7h8", &p4),
            true,
        ),
    ];

    for (tag, extra, expect_completed) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let mut fixture: Vec<(&str, &[u8], usize)> = vec![
            ("nr.part1.rar", p1.as_slice(), 4096),
            ("nr.part2.rar", p2.as_slice(), 4096),
            ("nr.part3.rar", p3.as_slice(), 4096),
            ("nr.par2", nr_par2.as_slice(), 4096),
            ("nr.vol0+8.par2", nr_vol.as_slice(), 4096),
        ];
        let extra_name = match extra {
            ExtraKind::None => None,
            ExtraKind::AllMissing(name, bytes) => {
                fixture.push((name, bytes, 4096));
                Some((name, true))
            }
            ExtraKind::PartialMissing(name, bytes) => {
                fixture.push((name, bytes, 4096));
                Some((name, false))
            }
        };

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(tag, &fixture);
        if let Some((_, drop_all)) = extra_name {
            let extra_mids = file_mids.last().unwrap();
            if drop_all {
                for mid in extra_mids {
                    assert!(bodies.remove(mid).is_some());
                }
            } else {
                assert!(bodies.remove(&extra_mids[0]).is_some());
            }
        }

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        if expect_completed {
            assert_eq!(
                done.status,
                JobStatus::Completed,
                "{tag}: expected Completed: fail={:?}, stage_log={:?}",
                done.fail_message,
                done.stage_log
            );
            assert!(done.published);
            let final_dir = done.final_dir.unwrap();
            let bin_files: Vec<PathBuf> = std::fs::read_dir(&final_dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
                .collect();
            assert_eq!(
                bin_files.len(),
                1,
                "{tag}: expected 1 extracted .bin payload in {final_dir:?}, got {bin_files:?}"
            );
            assert_eq!(std::fs::read(&bin_files[0]).unwrap(), payload);
        } else {
            let expected_name = extra_name.unwrap().0;
            assert_eq!(
                done.status,
                JobStatus::Failed,
                "{tag}: expected Failed for unrelated {expected_name}: stage_log={:?}",
                done.stage_log
            );
            assert!(!done.published);
            assert!(
                done.fail_message.contains(expected_name),
                "{tag}: fail_message must identify {expected_name}: {:?}",
                done.fail_message
            );
            assert!(
                !complete_dir.exists()
                    || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
                "{tag}: nothing may publish to complete_dir"
            );
        }
        srv.abort();
    }
}

#[tokio::test]
async fn test_q1_q2_q3_q5_g4_rar5_rr_repair_pp_levels_and_uncovered_failures() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::rar_recovery::append_rar5_recovery_record;

    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = test_deterministic_payload(0x5131_0001, 64 * 1024);
    let vol_names: Vec<String> = (1..=4).map(|i| format!("rr.part{i}.rar")).collect();
    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    for v in &vols {
        append_rar5_recovery_record(v, 6).unwrap();
    }
    let v1 = std::fs::read(&vols[0]).unwrap();
    let v2 = std::fs::read(&vols[1]).unwrap();
    let v3 = std::fs::read(&vols[2]).unwrap();
    let v4 = std::fs::read(&vols[3]).unwrap();

    // Subcases `q1` (pp=Repair), `q2` (pp=Unpack), `q3` (pp=Delete):
    // 4-volume RAR5 with embedded RR, ZERO PAR2 files, segment 3 (index 2) of `rr.part2.rar` missing.
    for (tag, pp_level) in [
        ("q1_pp_repair", PostProcessLevel::Repair),
        ("q2_pp_unpack", PostProcessLevel::Unpack),
        ("q3_pp_delete", PostProcessLevel::Delete),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("rr.part1.rar", v1.as_slice(), 4096),
                ("rr.part2.rar", v2.as_slice(), 4096),
                ("rr.part3.rar", v3.as_slice(), 4096),
                ("rr.part4.rar", v4.as_slice(), 4096),
            ],
        );
        assert!(file_mids[1].len() >= 4);
        assert!(bodies.remove(&file_mids[1][2]).is_some());

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data"),
            port,
            true,
        ))
        .unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(pp_level),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: RAR5 embedded RR must repair and complete at {pp_level:?}: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        match pp_level {
            PostProcessLevel::Repair => {
                assert_eq!(std::fs::read(final_dir.join("rr.part1.rar")).unwrap(), v1);
                assert_eq!(
                    std::fs::read(final_dir.join("rr.part2.rar")).unwrap(),
                    v2,
                    "q1: repaired rr.part2.rar must be published byte-exact"
                );
                assert_eq!(std::fs::read(final_dir.join("rr.part3.rar")).unwrap(), v3);
                assert_eq!(std::fs::read(final_dir.join("rr.part4.rar")).unwrap(), v4);
                assert!(
                    !final_dir.join("payload.bin").exists(),
                    "q1: pp=Repair must not unpack archive"
                );
                let slog = serde_json::to_string(&done.stage_log).unwrap();
                assert!(
                    slog.contains("RAR5 RR"),
                    "q1: stage log must record RAR5 RR repair: {slog}"
                );
            }
            PostProcessLevel::Unpack => {
                let bin_files: Vec<PathBuf> = std::fs::read_dir(&final_dir)
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
                    .collect();
                assert_eq!(
                    bin_files.len(),
                    1,
                    "{tag}: expected 1 extracted .bin payload in {final_dir:?}, got {bin_files:?}"
                );
                assert_eq!(std::fs::read(&bin_files[0]).unwrap(), payload);
                assert_eq!(std::fs::read(final_dir.join("rr.part2.rar")).unwrap(), v2);
            }
            PostProcessLevel::Delete => {
                let bin_files: Vec<PathBuf> = std::fs::read_dir(&final_dir)
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
                    .collect();
                assert_eq!(
                    bin_files.len(),
                    1,
                    "{tag}: expected 1 extracted .bin payload in {final_dir:?}, got {bin_files:?}"
                );
                assert_eq!(std::fs::read(&bin_files[0]).unwrap(), payload);
                assert!(!final_dir.join("rr.part2.rar").exists());
            }
            _ => unreachable!(),
        }
        srv.abort();
    }

    // Subcase `q5`: `pp=Repair` on `x.bin` with NO PAR2 and NO RAR RR, missing 1 segment -> MUST FAIL.
    {
        let tmp = tempfile::tempdir().unwrap();
        let x_data = test_deterministic_payload(0x5135_0001, 32 * 1024);
        let (nzb_xml, mut bodies, file_mids) =
            build_multi_seg_nzb_fixture("q5_no_rr_no_par2", &[("x.bin", x_data.as_slice(), 4096)]);
        assert!(bodies.remove(&file_mids[0][2]).is_some());

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "q5.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("Q5NoPar2NoRr".into()),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let failed = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(failed.status, JobStatus::Failed);
        assert!(!failed.published);
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none()
        );
        srv.abort();
    }

    // Subcase `g4`: uncovered `cover.jpg` missing 1 segment alongside PAR2-covered `x.bin` -> MUST FAIL.
    {
        let tmp = tempfile::tempdir().unwrap();
        let x_data = test_deterministic_payload(0x4734_0001, 32 * 1024);
        let cover_jpg = test_deterministic_payload(0x4734_0002, 16 * 1024);
        let x_path = src_dir.join("g4_x.bin");
        std::fs::write(&x_path, &x_data).unwrap();
        let par2_x = create_par2_set(
            std::slice::from_ref(&x_path),
            &src_dir,
            "g4_x",
            4096,
            &[(0, 8)],
        )
        .unwrap();
        let px = std::fs::read(&par2_x[0]).unwrap();
        let vx = std::fs::read(&par2_x[1]).unwrap();

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "g4_uncovered_cover_jpg",
            &[
                ("g4_x.bin", x_data.as_slice(), 4096),
                ("cover.jpg", cover_jpg.as_slice(), 4096),
                ("g4_x.par2", px.as_slice(), 4096),
                ("g4_x.vol0+8.par2", vx.as_slice(), 4096),
            ],
        );
        assert!(bodies.remove(&file_mids[1][1]).is_some());

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "g4.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("G4UncoveredCoverJpg".into()),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let failed = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            failed.status,
            JobStatus::Failed,
            "g4: uncovered damaged cover.jpg must FAIL: stage_log={:?}",
            failed.stage_log
        );
        assert!(!failed.published);
        assert!(
            failed.fail_message.contains("cover.jpg"),
            "g4: fail_message must identify cover.jpg: {:?}",
            failed.fail_message
        );
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none()
        );
        srv.abort();
    }

    // Subcase `g4_rr`: uncovered `cover.jpg` missing 1 segment alongside RAR5 RR volumes -> MUST FAIL.
    {
        let tmp = tempfile::tempdir().unwrap();
        let cover_jpg = test_deterministic_payload(0x4734_0003, 16 * 1024);
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "g4_rr_uncovered_cover_jpg",
            &[
                ("rr.part1.rar", v1.as_slice(), 4096),
                ("rr.part2.rar", v2.as_slice(), 4096),
                ("rr.part3.rar", v3.as_slice(), 4096),
                ("rr.part4.rar", v4.as_slice(), 4096),
                ("cover.jpg", cover_jpg.as_slice(), 4096),
            ],
        );
        assert!(bodies.remove(&file_mids[1][2]).is_some());
        assert!(bodies.remove(&file_mids[4][1]).is_some());

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "g4_rr.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("G4RrUncoveredCoverJpg".into()),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let failed = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(failed.status, JobStatus::Failed);
        assert!(!failed.published);
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none()
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_duplicate_rar_without_par2_download_continuation_and_fallback_d2_v1_through_v14_svd_mvd(
) {
    use nzbrush_core::archive::create_rar5_volumes;

    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // 4-volume RAR5 set with ZERO PAR2 files and ZERO embedded RR.
    let payload = test_deterministic_payload(0x4432_0001, 64 * 1024);
    let vol_names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();
    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let v1 = std::fs::read(&vols[0]).unwrap();
    let v2 = std::fs::read(&vols[1]).unwrap();
    let v3 = std::fs::read(&vols[2]).unwrap();
    let v4 = std::fs::read(&vols[3]).unwrap();

    // Two distinct single-volume RAR5 archives for svd4/svd5/svd6.
    let sv_dir_a = src_dir.join("sv_a");
    let sv_dir_b = src_dir.join("sv_b");
    std::fs::create_dir_all(&sv_dir_a).unwrap();
    std::fs::create_dir_all(&sv_dir_b).unwrap();
    let payload_a = test_deterministic_payload(0x5356_0001, 48 * 1024);
    let payload_b = test_deterministic_payload(0x5356_0002, 48 * 1024);
    let sv_a_vols = create_rar5_volumes(
        &[("payload_a.bin", payload_a.as_slice())],
        &sv_dir_a,
        &["pack.rar".to_string()],
        false,
        None,
    )
    .unwrap();
    let sv_b_vols = create_rar5_volumes(
        &[("payload_b.bin", payload_b.as_slice())],
        &sv_dir_b,
        &["pack.rar".to_string()],
        false,
        None,
    )
    .unwrap();
    let sv_a = std::fs::read(&sv_a_vols[0]).unwrap();
    let sv_b = std::fs::read(&sv_b_vols[0]).unwrap();

    enum DropSpec {
        Single(usize, usize),
    }

    // Success cases: intact duplicate sibling exists in the same NZB (NO PAR2, NO RAR RR).
    #[allow(clippy::type_complexity)]
    let success_cases: Vec<(
        &str,
        PostProcessLevel,
        Vec<(&str, &[u8])>,
        Vec<DropSpec>,
        &str,
        &[u8],
    )> = vec![
        (
            "d2_part2_first_holed",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            vec![DropSpec::Single(1, 2)],
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "d2_part2_first_holed_pp_unpack",
            PostProcessLevel::Unpack,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            vec![DropSpec::Single(1, 2)],
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "d2b_part2_second_holed",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            vec![DropSpec::Single(2, 2)],
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "v1_part2_first_seg0_missing",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            vec![DropSpec::Single(1, 0)],
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "v2_part1_first_seg0_missing",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            vec![DropSpec::Single(0, 0)],
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "v3_part3_first_seg0_missing",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            vec![DropSpec::Single(2, 0)],
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "v4_part4_first_seg0_missing",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            vec![DropSpec::Single(3, 0)],
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "v6_three_copies_first_two_holed",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            vec![DropSpec::Single(1, 1), DropSpec::Single(2, 2)],
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "v10_part1_second_seg0_missing",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            vec![DropSpec::Single(1, 0)],
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "v13_part2_second_seg0_missing",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            vec![DropSpec::Single(2, 0)],
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "mvd10_full_dup_set_part2_holed",
            PostProcessLevel::Delete,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            vec![DropSpec::Single(1, 2)],
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "svd4_single_vol_first_holed",
            PostProcessLevel::Delete,
            vec![("pack.rar", sv_a.as_slice()), ("pack.rar", sv_a.as_slice())],
            vec![DropSpec::Single(0, 2)],
            "payload_a.bin",
            payload_a.as_slice(),
        ),
        (
            "svd5_single_vol_first_seg0_missing",
            PostProcessLevel::Delete,
            vec![("pack.rar", sv_a.as_slice()), ("pack.rar", sv_a.as_slice())],
            vec![DropSpec::Single(0, 0)],
            "payload_a.bin",
            payload_a.as_slice(),
        ),
    ];

    for (tag, pp_level, entries, drops, expected_name, expected_payload) in success_cases {
        let tmp = tempfile::tempdir().unwrap();
        let fixture_files: Vec<(&str, &[u8], usize)> = entries
            .iter()
            .map(|&(name, bytes)| (name, bytes, 4096))
            .collect();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(tag, &fixture_files);
        for drop in drops {
            match drop {
                DropSpec::Single(fidx, sidx) => {
                    assert!(
                        bodies.remove(&file_mids[fidx][sidx]).is_some(),
                        "{tag}: missing expected segment ({fidx}, {sidx})"
                    );
                }
            }
        }

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data"),
            port,
            true,
        ))
        .unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(pp_level),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: expected Completed via intact dedup sibling: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        let bin_files: Vec<PathBuf> = std::fs::read_dir(&final_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
            .collect();
        assert_eq!(
            bin_files.len(),
            1,
            "{tag}: expected 1 extracted .bin file ({expected_name}) in {final_dir:?}, got {bin_files:?}"
        );
        assert_eq!(
            std::fs::read(&bin_files[0]).unwrap(),
            expected_payload,
            "{tag}: extracted payload must be byte-exact"
        );
        srv.abort();
    }

    // Full E2E absent-volume cases `v7`, `v8`, `v14`: ALL segments of one duplicate copy are
    // missing (absent primary or secondary volume on disk) while its dedup sibling is intact.
    // The download phase MUST continue into PostProc and PostProc MUST extract byte-exact!
    #[allow(clippy::type_complexity)]
    let absent_vol_cases: Vec<(&str, Vec<(&str, &[u8])>, usize, &str, &[u8])> = vec![
        (
            "v7_part2_first_all_missing",
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            1,
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "v8_part1_first_all_missing",
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            0,
            "payload.bin",
            payload.as_slice(),
        ),
        (
            "v14_part2_second_all_missing",
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            2,
            "payload.bin",
            payload.as_slice(),
        ),
    ];
    for (tag, entries, absent_fidx, expected_name, expected_payload) in absent_vol_cases {
        let tmp = tempfile::tempdir().unwrap();
        let fixture_files: Vec<(&str, &[u8], usize)> = entries
            .iter()
            .map(|&(name, bytes)| (name, bytes, 4096))
            .collect();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(tag, &fixture_files);
        for mid in &file_mids[absent_fidx] {
            assert!(bodies.remove(mid).is_some());
        }

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data"),
            port,
            true,
        ))
        .unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: absent duplicate volume must complete via intact dedup sibling: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        let bin_files: Vec<PathBuf> = std::fs::read_dir(&final_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
            .collect();
        assert_eq!(
            bin_files.len(),
            1,
            "{tag}: expected 1 extracted .bin file ({expected_name}) in {final_dir:?}, got {bin_files:?}"
        );
        assert_eq!(
            std::fs::read(&bin_files[0]).unwrap(),
            expected_payload,
            "{tag}: extracted payload must be byte-exact"
        );
        srv.abort();
    }

    // Failure case `v5`: BOTH copies of `nr.part2.rar` holed on different segments -> MUST FAIL
    // cleanly at download phase ("Download failed - Not on your server(s)").
    {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "v5_both_copies_holed",
            &[
                ("nr.part1.rar", v1.as_slice(), 4096),
                ("nr.part2.rar", v2.as_slice(), 4096),
                ("nr.part2.rar", v2.as_slice(), 4096),
                ("nr.part3.rar", v3.as_slice(), 4096),
                ("nr.part4.rar", v4.as_slice(), 4096),
            ],
        );
        assert!(bodies.remove(&file_mids[1][1]).is_some());
        assert!(bodies.remove(&file_mids[2][2]).is_some());

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "v5.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("Case_v5".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let failed = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            failed.status,
            JobStatus::Failed,
            "v5: both copies holed must FAIL: stage_log={:?}",
            failed.stage_log
        );
        assert_eq!(
            failed.fail_message,
            "Download failed - Not on your server(s)"
        );
        assert!(!failed.published);
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none()
        );
        srv.abort();
    }

    // Failure case `svd6`: two DISTINCT single-volume archives with the same filename
    // (`pack.rar` [A, seg0 missing] + `pack.rar` [B, intact]) -> MUST FAIL cleanly.
    {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "svd6_distinct_single_vol",
            &[
                ("pack.rar", sv_a.as_slice(), 4096),
                ("pack.rar", sv_b.as_slice(), 4096),
            ],
        );
        assert!(bodies.remove(&file_mids[0][0]).is_some());

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "svd6.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("Case_svd6".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let failed = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            failed.status,
            JobStatus::Failed,
            "svd6: distinct damaged single-volume archive must FAIL: stage_log={:?}",
            failed.stage_log
        );
        assert!(!failed.published);
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none()
        );
        srv.abort();
    }

    // Failure case: duplicate RAR without PAR2/RR at `pp=Download` (< Repair) MUST FAIL cleanly
    // instead of continuing into PostProc when repair/dedup recovery is disabled.
    {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "d2_pp_download_expect_fail",
            &[
                ("nr.part1.rar", v1.as_slice(), 4096),
                ("nr.part2.rar", v2.as_slice(), 4096),
                ("nr.part2.rar", v2.as_slice(), 4096),
                ("nr.part3.rar", v3.as_slice(), 4096),
                ("nr.part4.rar", v4.as_slice(), 4096),
            ],
        );
        assert!(bodies.remove(&file_mids[1][2]).is_some());

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "d2_pp_download.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("Case_d2_pp_download".into()),
                    pp: Some(PostProcessLevel::Download),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let failed = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(failed.status, JobStatus::Failed);
        assert_eq!(
            failed.fail_message,
            "Download failed - Not on your server(s)"
        );
        assert!(!failed.published);
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none()
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_q7_rr5_pp_download_fails_instead_of_publishing_damaged_rar() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::rar_recovery::append_rar5_recovery_record;

    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = test_deterministic_payload(0x5137_0001, 64 * 1024);
    let vol_names: Vec<String> = (1..=4).map(|i| format!("rr.part{i}.rar")).collect();
    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    for v in &vols {
        append_rar5_recovery_record(v, 6).unwrap();
    }
    let v1 = std::fs::read(&vols[0]).unwrap();
    let v2 = std::fs::read(&vols[1]).unwrap();
    let v3 = std::fs::read(&vols[2]).unwrap();
    let v4 = std::fs::read(&vols[3]).unwrap();

    // `q7`: 4-volume RAR5 with embedded RR, ZERO PAR2 files, 1 segment missing from `rr.part2.rar`,
    // `pp=Download` -> MUST FAIL instead of skipping Step 1 Repair and publishing a damaged RAR!
    let tmp = tempfile::tempdir().unwrap();
    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
        "q7_rr5_pp_download",
        &[
            ("rr.part1.rar", v1.as_slice(), 4096),
            ("rr.part2.rar", v2.as_slice(), 4096),
            ("rr.part3.rar", v3.as_slice(), 4096),
            ("rr.part4.rar", v4.as_slice(), 4096),
        ],
    );
    assert!(file_mids[1].len() >= 4);
    assert!(bodies.remove(&file_mids[1][2]).is_some());

    let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
    let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
    let complete_dir = cfg.complete_dir.clone();
    let engine = NzbEngine::new(cfg).unwrap();
    let nzo_id = engine
        .add_nzb_bytes(
            "q7.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("Case_q7_pp_download".into()),
                pp: Some(PostProcessLevel::Download),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    engine.run_until_idle().await.unwrap();
    let failed = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        failed.status,
        JobStatus::Failed,
        "q7: pp=Download with missing segment on RAR5 RR must FAIL instead of publishing damaged RAR: stage_log={:?}",
        failed.stage_log
    );
    assert_eq!(
        failed.fail_message,
        "Download failed - Not on your server(s)"
    );
    assert!(!failed.published);
    assert!(
        !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
        "q7: complete_dir must remain empty on failed download"
    );
    srv.abort();

    // `q7_obf`: obfuscated extensionless RAR5 with embedded RR + a trailing obfuscated file so
    // `uninspected_recovery_candidates` reaches the download final safety net (`download.rs`).
    // At `pp=Download`, the final safety net MUST also refuse embedded RR and FAIL cleanly.
    {
        let tmp_obf = tempfile::tempdir().unwrap();
        let (nzb_xml_obf, mut bodies_obf, file_mids_obf) = build_multi_seg_nzb_fixture(
            "q7_obf_rr5_pp_download",
            &[
                ("obf_alpha", v1.as_slice(), 4096),
                ("obf_beta", v2.as_slice(), 4096),
                ("obf_gamma", v3.as_slice(), 4096),
                ("obf_delta", v4.as_slice(), 4096),
            ],
        );
        assert!(bodies_obf.remove(&file_mids_obf[1][2]).is_some());

        let (port_obf, _reqs_obf, srv_obf) = spawn_obf_par2_mock_nntp(bodies_obf).await;
        let cfg_obf = make_obf_par2_test_config(&tmp_obf.path().join("data"), port_obf, true);
        let complete_dir_obf = cfg_obf.complete_dir.clone();
        let engine_obf = NzbEngine::new(cfg_obf).unwrap();
        let nzo_obf = engine_obf
            .add_nzb_bytes(
                "q7_obf.nzb",
                nzb_xml_obf.as_bytes(),
                AddJobOptions {
                    name: Some("Case_q7_obf_pp_download".into()),
                    pp: Some(PostProcessLevel::Download),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine_obf.run_until_idle().await.unwrap();
        let failed_obf = engine_obf.get_job(&nzo_obf).unwrap().unwrap();
        assert_eq!(
            failed_obf.status,
            JobStatus::Failed,
            "q7_obf: pp=Download final safety net must reject RAR5 RR instead of publishing damaged archive: stage_log={:?}",
            failed_obf.stage_log
        );
        assert_eq!(
            failed_obf.fail_message,
            "Download failed - Not on your server(s)"
        );
        assert!(!failed_obf.published);
        assert!(
            !complete_dir_obf.exists()
                || std::fs::read_dir(&complete_dir_obf)
                    .unwrap()
                    .next()
                    .is_none()
        );
        srv_obf.abort();
    }
}

fn omit_nzb_segment_mid(nzb_xml: &str, bracketed_mid: &str) -> String {
    let bare_mid = bracketed_mid
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .unwrap_or(bracketed_mid);
    let needle = format!(">{bare_mid}</segment>");
    let mut removed = 0usize;
    let out: String = nzb_xml
        .lines()
        .filter(|line| {
            if line.contains(&needle) {
                removed += 1;
                false
            } else {
                true
            }
        })
        .map(|line| format!("{line}\n"))
        .collect();
    assert_eq!(
        removed, 1,
        "expected to omit exactly 1 <segment> for {bare_mid}, removed {removed}"
    );
    out
}

#[tokio::test]
async fn test_nzb_omitted_segment_coverage_gap_gated_and_repaired_ctl1_through_ctl6_and_sub5_sub6()
{
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::rar_recovery::append_rar5_recovery_record;

    let x_data = test_deterministic_payload(0x4354_0001, 32 * 1024);
    let y_data = test_deterministic_payload(0x4354_0002, 32 * 1024);
    let diff_data = test_deterministic_payload(0x4354_0003, 32 * 1024);

    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let x_path = src_dir.join("x.bin");
    std::fs::write(&x_path, &x_data).unwrap();
    let par2_files = create_par2_set(
        std::slice::from_ref(&x_path),
        &src_dir,
        "x",
        4096,
        &[(0, 8)],
    )
    .unwrap();
    let px = std::fs::read(&par2_files[0]).unwrap();
    let vx = std::fs::read(&par2_files[1]).unwrap();

    // 1. ctl1 (omitted middle segment, no PAR2) & ctl2 (omitted trailing segment, no PAR2): MUST FAIL.
    for (tag, omit_seg_idx) in [("ctl1_omitted_mid", 2usize), ("ctl2_omitted_tail", 7usize)] {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, bodies, file_mids) =
            build_multi_seg_nzb_fixture(tag, &[("x.bin", x_data.as_slice(), 4096)]);
        let nzb_xml = omit_nzb_segment_mid(&nzb_xml, &file_mids[0][omit_seg_idx]);

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Failed,
            "{tag}: omitted segment without PAR2 must FAIL: stage_log={:?}",
            done.stage_log
        );
        assert!(!done.published);
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{tag}: complete_dir must remain empty on failed job"
        );
        srv.abort();
    }

    // 2. ctl3 (`x.bin` + `x.par2` + `x.vol0+8.par2`, omitted middle segment): PAR2 repairs & Completed byte-exact.
    {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, bodies, file_mids) = build_multi_seg_nzb_fixture(
            "ctl3_par2_repaired",
            &[
                ("x.bin", x_data.as_slice(), 4096),
                ("x.par2", px.as_slice(), 4096),
                ("x.vol0+8.par2", vx.as_slice(), 4096),
            ],
        );
        let nzb_xml = omit_nzb_segment_mid(&nzb_xml, &file_mids[0][2]);

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "ctl3.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("Case_ctl3".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "ctl3: PAR2-covered omitted segment must repair & complete: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_data);
        srv.abort();
    }

    // 3. ctl5 (uncovered `y.bin` omitted middle seg) & ctl6 (uncovered `y.bin` omitted trailing seg)
    //    alongside PAR2-covered `x.bin`: MUST FAIL and NEVER publish `y.bin` with a zero hole!
    for (tag, omit_seg_idx) in [
        ("ctl5_uncovered_omitted_mid", 2usize),
        ("ctl6_uncovered_omitted_tail", 7usize),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, bodies, file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("x.bin", x_data.as_slice(), 4096),
                ("y.bin", y_data.as_slice(), 4096),
                ("x.par2", px.as_slice(), 4096),
                ("x.vol0+8.par2", vx.as_slice(), 4096),
            ],
        );
        let nzb_xml = omit_nzb_segment_mid(&nzb_xml, &file_mids[1][omit_seg_idx]);

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Failed,
            "{tag}: uncovered y.bin with omitted NZB segment must FAIL: stage_log={:?}",
            done.stage_log
        );
        assert!(!done.published);
        assert!(
            done.fail_message.contains("y.bin")
                && done
                    .fail_message
                    .contains("incomplete assembly / missing NZB segment"),
            "{tag}: unexpected fail_message: {:?}",
            done.fail_message
        );
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{tag}: complete_dir must remain empty when uncovered y.bin has a zero hole"
        );
        srv.abort();
    }

    // 4. sub5_diff_mids (middle gap inside and outside 16 KiB prefix) & sub6_diff_mids (trailing gap):
    //    second copy `x.1.bin` with DIFFERENT message-ids and omitted NZB segment -> Completed,
    //    damaged `x.1.bin` removed, ONLY intact `x.bin` published byte-exact!
    for (tag, omit_seg_idx) in [
        ("sub5_diff_mids_mid_in_16k", 2usize),
        ("sub5_diff_mids_mid_post_16k", 4usize),
        ("sub6_diff_mids_tail", 7usize),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, bodies, file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("x.bin", x_data.as_slice(), 4096),
                ("x.bin", x_data.as_slice(), 4096),
                ("x.par2", px.as_slice(), 4096),
                ("x.vol0+8.par2", vx.as_slice(), 4096),
            ],
        );
        let nzb_xml = omit_nzb_segment_mid(&nzb_xml, &file_mids[1][omit_seg_idx]);

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: damaged duplicate x.1.bin with omitted NZB segment must clean up & complete: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_data);
        assert!(
            !final_dir.join("x.1.bin").exists(),
            "{tag}: damaged duplicate x.1.bin must be removed and never published"
        );
        let slog = serde_json::to_string(&done.stage_log).unwrap();
        assert!(
            slog.contains(
                "Removed damaged duplicate 'x.1.bin' (incomplete assembly / missing NZB segment; verified base 'x.bin')"
            ),
            "{tag}: stage log must explain incomplete-assembly duplicate removal: {slog}"
        );
        srv.abort();
    }

    // 5. sub5_diff_content_expect_fail: DIFFERENT-content `x.1.bin` with omitted middle segment -> MUST FAIL!
    {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, bodies, file_mids) = build_multi_seg_nzb_fixture(
            "sub5_diff_content",
            &[
                ("x.bin", x_data.as_slice(), 4096),
                ("x.bin", diff_data.as_slice(), 4096),
                ("x.par2", px.as_slice(), 4096),
                ("x.vol0+8.par2", vx.as_slice(), 4096),
            ],
        );
        let nzb_xml = omit_nzb_segment_mid(&nzb_xml, &file_mids[1][2]);

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "sub5_diff_content.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("Case_sub5_diff_content".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Failed,
            "sub5_diff_content: different-content x.1.bin with omitted segment must FAIL: stage_log={:?}",
            done.stage_log
        );
        assert!(!done.published);
        assert!(
            done.fail_message.contains("x.1.bin")
                && done
                    .fail_message
                    .contains("incomplete assembly / missing NZB segment"),
            "sub5_diff_content: unexpected fail_message: {:?}",
            done.fail_message
        );
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "sub5_diff_content: complete_dir must remain empty on failure"
        );
        srv.abort();
    }

    // 6. Step 1b RAR5 RR E2E: RAR5 volume with embedded RR, NO PAR2, omitted middle NZB segment,
    //    `pp=Repair` -> Step 1b detects incomplete assembly, repairs via RR, publishes byte-exact!
    {
        let tmp = tempfile::tempdir().unwrap();
        let rr_src = tmp.path().join("rr_src");
        std::fs::create_dir_all(&rr_src).unwrap();
        let payload = test_deterministic_payload(0x5252_0005, 64 * 1024);
        let vol_names: Vec<String> = (1..=4).map(|i| format!("rr.part{i}.rar")).collect();
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &rr_src,
            &vol_names,
            false,
            None,
        )
        .unwrap();
        for v in &vols {
            append_rar5_recovery_record(v, 6).unwrap();
        }
        let v1 = std::fs::read(&vols[0]).unwrap();
        let v2 = std::fs::read(&vols[1]).unwrap();
        let v3 = std::fs::read(&vols[2]).unwrap();
        let v4 = std::fs::read(&vols[3]).unwrap();

        let (nzb_xml, bodies, file_mids) = build_multi_seg_nzb_fixture(
            "rr5_omitted_seg_repair",
            &[
                ("rr.part1.rar", v1.as_slice(), 4096),
                ("rr.part2.rar", v2.as_slice(), 4096),
                ("rr.part3.rar", v3.as_slice(), 4096),
                ("rr.part4.rar", v4.as_slice(), 4096),
            ],
        );
        let nzb_xml = omit_nzb_segment_mid(&nzb_xml, &file_mids[1][2]);

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "rr5_omitted_seg.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("Case_rr5_omitted_seg".into()),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "rr5_omitted_seg: Step 1b RR must repair omitted NZB segment at pp=Repair: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("rr.part2.rar")).unwrap(), v2);
        srv.abort();
    }
}

#[tokio::test]
async fn test_e26z_z1_and_w13_end_to_end() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::par2::create_par2_set;

    // 1. `e26z_z1`: distinct `same.1.bin` (`z2`) whose ONLY verified segment is an all-zero slice
    //    shared with PAR2-covered `same.bin` (`z1`) -> MUST FAIL and NEVER silently delete `same.1.bin`!
    //    Verify both NNTP-missing segments (1..7 absent on server) and NZB-omitted segments (1..7 omitted).
    let mut z1 = test_deterministic_payload(0x4532_6001, 32 * 1024);
    let mut z2 = test_deterministic_payload(0x4532_6002, 32 * 1024);
    z1[28_672..32_768].fill(0);
    z2[28_672..32_768].fill(0);

    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let z1_path = src_dir.join("same.bin");
    std::fs::write(&z1_path, &z1).unwrap();
    let par2_files = create_par2_set(
        std::slice::from_ref(&z1_path),
        &src_dir,
        "same",
        4096,
        &[(0, 8)],
    )
    .unwrap();
    let p_same = std::fs::read(&par2_files[0]).unwrap();
    let v_same = std::fs::read(&par2_files[1]).unwrap();

    for (tag, omit_in_nzb) in [
        ("e26z_z1_missing_segs", false),
        ("e26z_z1_omitted_segs", true),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (mut nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("same.bin", z1.as_slice(), 4096),
                ("same.bin", z2.as_slice(), 4096),
                ("same.par2", p_same.as_slice(), 4096),
                ("same.vol0+8.par2", v_same.as_slice(), 4096),
            ],
        );
        // Leave ONLY segment 8 (index 7, the all-zero slice) available for `same.1.bin`.
        for mid in &file_mids[1][0..7] {
            if omit_in_nzb {
                nzb_xml = omit_nzb_segment_mid(&nzb_xml, mid);
            } else {
                assert!(bodies.remove(mid).is_some());
            }
        }

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Failed,
            "{tag}: zero-only verified segment must NEVER allow deleting distinct same.1.bin: stage_log={:?}",
            done.stage_log
        );
        assert!(!done.published);
        assert!(
            done.fail_message.contains("same.1.bin"),
            "{tag}: fail_message must identify same.1.bin: {:?}",
            done.fail_message
        );
        assert!(
            done.work_dir.join("same.1.bin").is_file(),
            "{tag}: distinct same.1.bin must NOT be deleted on failure"
        );
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{tag}: complete_dir must remain empty on failure"
        );
        srv.abort();
    }

    // 2. `w13`: 4-volume RAR5 set with NO PAR2 and NO RR; `nr.part1.rar` is 100% absent on NNTP,
    //    while duplicate `nr.part1.1.rar` is intact -> MUST COMPLETE byte-exact!
    {
        let tmp = tempfile::tempdir().unwrap();
        let rar_src = tmp.path().join("rar_src");
        std::fs::create_dir_all(&rar_src).unwrap();
        let payload = test_deterministic_payload(0x5731_3001, 64 * 1024);
        let vol_names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &rar_src,
            &vol_names,
            false,
            None,
        )
        .unwrap();
        let v1 = std::fs::read(&vols[0]).unwrap();
        let v2 = std::fs::read(&vols[1]).unwrap();
        let v3 = std::fs::read(&vols[2]).unwrap();
        let v4 = std::fs::read(&vols[3]).unwrap();

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "w13_part1_absent",
            &[
                ("nr.part1.rar", v1.as_slice(), 4096),
                ("nr.part1.rar", v1.as_slice(), 4096),
                ("nr.part2.rar", v2.as_slice(), 4096),
                ("nr.part3.rar", v3.as_slice(), 4096),
                ("nr.part4.rar", v4.as_slice(), 4096),
            ],
        );
        // Drop ALL segments of `nr.part1.rar` so it is 100% absent on disk.
        for mid in &file_mids[0] {
            assert!(bodies.remove(mid).is_some());
        }

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "w13.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("Case_w13".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "w13: 100% absent nr.part1.rar with intact nr.part1.1.rar must complete: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        let entries: Vec<PathBuf> = std::fs::read_dir(&final_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        let bin_files: Vec<&PathBuf> = entries
            .iter()
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
            .collect();
        assert_eq!(
            bin_files.len(),
            1,
            "w13: expected 1 extracted .bin file in {final_dir:?}, got {entries:?}"
        );
        assert_eq!(
            std::fs::read(bin_files[0]).unwrap(),
            payload,
            "w13: extracted payload must match byte-for-byte"
        );
        assert!(
            entries
                .iter()
                .all(|p| p.extension().and_then(|e| e.to_str()) != Some("rar")),
            "w13: Delete mode must clean up source RAR volumes, got {entries:?}"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_pp_download_fails_on_missing_or_omitted_segments_even_when_par2_present_k4_through_k8_c5d_c6d(
) {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::par2::create_par2_set;

    let x_data = test_deterministic_payload(0x4B34_0001, 32 * 1024);
    let y_data = test_deterministic_payload(0x4B34_0002, 32 * 1024);
    let rar_payload = test_deterministic_payload(0x4B37_0001, 64 * 1024);

    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // PAR2 set covering `x.bin` only (leaving `y.bin` uncovered).
    let x_path = src_dir.join("x.bin");
    std::fs::write(&x_path, &x_data).unwrap();
    let x_par2 = create_par2_set(
        std::slice::from_ref(&x_path),
        &src_dir,
        "x",
        4096,
        &[(0, 8)],
    )
    .unwrap();
    let px = std::fs::read(&x_par2[0]).unwrap();
    let vx = std::fs::read(&x_par2[1]).unwrap();

    // Multi-volume RAR5 set + PAR2 covering all 4 volumes (for `k7` and `k7_rev`).
    let rar_dir = tmp_src.path().join("rar");
    std::fs::create_dir_all(&rar_dir).unwrap();
    let vol_names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();
    let vols = create_rar5_volumes(
        &[("payload.bin", rar_payload.as_slice())],
        &rar_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let set_par2 = create_par2_set(&vols, &rar_dir, "set", 4096, &[(0, 8)]).unwrap();
    let v1 = std::fs::read(&vols[0]).unwrap();
    let v2 = std::fs::read(&vols[1]).unwrap();
    let v3 = std::fs::read(&vols[2]).unwrap();
    let v4 = std::fs::read(&vols[3]).unwrap();
    let p_set = std::fs::read(&set_par2[0]).unwrap();
    let v_set = std::fs::read(&set_par2[1]).unwrap();
    let fake_rev = test_deterministic_payload(0x5245_5601, 16 * 1024);

    enum FaultKind {
        MissingNntp { file_idx: usize, seg_idx: usize },
        OmitNzbSeg { file_idx: usize, seg_idx: usize },
    }

    #[allow(clippy::type_complexity)]
    let fail_cases: Vec<(
        &str,
        Vec<(&str, &[u8])>,
        FaultKind,
        Option<usize>, // optional `.vol` file index that must NEVER be fetched
    )> = vec![
        // k4: uncovered `y.bin` missing 1 NNTP segment while `x.par2` + `x.vol` exist
        (
            "k4_uncovered_nntp_missing",
            vec![
                ("x.bin", x_data.as_slice()),
                ("y.bin", y_data.as_slice()),
                ("x.par2", px.as_slice()),
                ("x.vol0+8.par2", vx.as_slice()),
            ],
            FaultKind::MissingNntp {
                file_idx: 1,
                seg_idx: 2,
            },
            Some(3),
        ),
        // c5d: uncovered `y.bin` omitted middle NZB segment while `x.par2` + `x.vol` exist
        (
            "c5d_uncovered_omitted_mid",
            vec![
                ("x.bin", x_data.as_slice()),
                ("y.bin", y_data.as_slice()),
                ("x.par2", px.as_slice()),
                ("x.vol0+8.par2", vx.as_slice()),
            ],
            FaultKind::OmitNzbSeg {
                file_idx: 1,
                seg_idx: 2,
            },
            Some(3),
        ),
        // c6d: uncovered `y.bin` omitted trailing NZB segment while `x.par2` + `x.vol` exist
        (
            "c6d_uncovered_omitted_tail",
            vec![
                ("x.bin", x_data.as_slice()),
                ("y.bin", y_data.as_slice()),
                ("x.par2", px.as_slice()),
                ("x.vol0+8.par2", vx.as_slice()),
            ],
            FaultKind::OmitNzbSeg {
                file_idx: 1,
                seg_idx: 7,
            },
            Some(3),
        ),
        // k5: PAR2-covered `x.bin` missing 1 NNTP segment with `x.par2` + `x.vol`
        (
            "k5_covered_nntp_missing",
            vec![
                ("x.bin", x_data.as_slice()),
                ("x.par2", px.as_slice()),
                ("x.vol0+8.par2", vx.as_slice()),
            ],
            FaultKind::MissingNntp {
                file_idx: 0,
                seg_idx: 2,
            },
            Some(2),
        ),
        // k5_obf: PAR2-covered `x.bin` missing 1 NNTP segment with obfuscated recovery volume
        (
            "k5_obf_recovery_nntp_missing",
            vec![
                ("obf_rec_blob", vx.as_slice()),
                ("x.bin", x_data.as_slice()),
                ("x.par2", px.as_slice()),
            ],
            FaultKind::MissingNntp {
                file_idx: 1,
                seg_idx: 2,
            },
            None,
        ),
        // k6: PAR2-covered `x.bin` omitted middle NZB segment with `x.par2` + `x.vol`
        (
            "k6_covered_omitted_mid",
            vec![
                ("x.bin", x_data.as_slice()),
                ("x.par2", px.as_slice()),
                ("x.vol0+8.par2", vx.as_slice()),
            ],
            FaultKind::OmitNzbSeg {
                file_idx: 0,
                seg_idx: 2,
            },
            Some(2),
        ),
        // k7: multi-volume RAR `nr.part2.rar` missing 1 NNTP segment with `set.par2` + `set.vol`
        (
            "k7_rar_par2_nntp_missing",
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
                ("set.par2", p_set.as_slice()),
                ("set.vol0+8.par2", v_set.as_slice()),
            ],
            FaultKind::MissingNntp {
                file_idx: 1,
                seg_idx: 2,
            },
            Some(5),
        ),
        // k7_rev: multi-volume RAR `nr.part2.rar` missing 1 NNTP segment with `.rev` file present
        (
            "k7_rar_rev_nntp_missing",
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
                ("nr.part01.rev", fake_rev.as_slice()),
            ],
            FaultKind::MissingNntp {
                file_idx: 1,
                seg_idx: 2,
            },
            None,
        ),
        // k8: control (no PAR2), `x.bin` missing 1 NNTP segment
        (
            "k8_no_par2_nntp_missing",
            vec![("x.bin", x_data.as_slice())],
            FaultKind::MissingNntp {
                file_idx: 0,
                seg_idx: 2,
            },
            None,
        ),
    ];

    for (tag, files, fault, vol_idx) in fail_cases {
        let tmp = tempfile::tempdir().unwrap();
        let fixture_specs: Vec<(&str, &[u8], usize)> = files
            .iter()
            .map(|(name, data)| (*name, *data, 4096))
            .collect();
        let (mut nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(tag, &fixture_specs);
        match fault {
            FaultKind::MissingNntp { file_idx, seg_idx } => {
                assert!(bodies.remove(&file_mids[file_idx][seg_idx]).is_some());
            }
            FaultKind::OmitNzbSeg { file_idx, seg_idx } => {
                nzb_xml = omit_nzb_segment_mid(&nzb_xml, &file_mids[file_idx][seg_idx]);
            }
        }

        let (port, reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Download),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Failed,
            "{tag}: pp=Download with missing/omitted segment must FAIL even if PAR2/REV exists: stage_log={:?}",
            done.stage_log
        );
        assert_eq!(
            done.fail_message, "Download failed - Not on your server(s)",
            "{tag}: unexpected fail_message"
        );
        assert!(!done.published, "{tag}: failed job must not be published");
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{tag}: complete_dir must remain empty on failed download"
        );
        if let Some(v_idx) = vol_idx {
            let fetched = reqs.lock().clone();
            for vol_mid in &file_mids[v_idx] {
                assert!(
                    !fetched.iter().any(|r| r == vol_mid),
                    "{tag}: pp=Download must never fetch PAR2 recovery volume segment {vol_mid}"
                );
            }
        }
        srv.abort();
    }

    // Positive controls at `pp=Download`:
    // 1. Intact `x.bin` + `x.par2` + `x.vol0+8.par2` -> MUST COMPLETE byte-exact without fetching `.vol`.
    // 2. Intact `x.bin` + `x.par2` (missing 1 NNTP seg) + `x.vol0+8.par2` -> MUST COMPLETE byte-exact without fetching `.vol`.
    for (tag, drop_par2_index_seg) in [
        ("pos_ctrl_intact_with_par2", false),
        ("pos_ctrl_intact_data_missing_par2_seg", true),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("x.bin", x_data.as_slice(), 4096),
                ("x.par2", px.as_slice(), 4096),
                ("x.vol0+8.par2", vx.as_slice(), 4096),
            ],
        );
        if drop_par2_index_seg {
            assert!(bodies.remove(&file_mids[1][0]).is_some());
        }

        let (port, reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Download),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: intact data at pp=Download must complete: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(
            std::fs::read(final_dir.join("x.bin")).unwrap(),
            x_data,
            "{tag}: published x.bin must match byte-for-byte"
        );
        let fetched = reqs.lock().clone();
        for vol_mid in &file_mids[2] {
            assert!(
                !fetched.iter().any(|r| r == vol_mid),
                "{tag}: pp=Download must never fetch PAR2 recovery volume segment {vol_mid}"
            );
        }
        srv.abort();
    }
}

#[tokio::test]
async fn test_ignorable_aux_and_rev_missing_segments_succeed_when_data_intact_p3_p4_p5_p12() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::par2::create_par2_set;

    let x_data = test_deterministic_payload(0x5033_0001, 32 * 1024);
    let nfo_data = test_deterministic_payload(0x5033_0002, 12 * 1024);
    let sfv_data = test_deterministic_payload(0x5033_0003, 12 * 1024);
    let fake_rev = test_deterministic_payload(0x5035_0001, 16 * 1024);
    let rar_payload = test_deterministic_payload(0x5035_0002, 64 * 1024);

    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // PAR2 set covering both `x.bin` and `x.nfo` (for `p3` / `p3o`).
    let x_path = src_dir.join("x.bin");
    let nfo_path = src_dir.join("x.nfo");
    std::fs::write(&x_path, &x_data).unwrap();
    std::fs::write(&nfo_path, &nfo_data).unwrap();
    let xnfo_par2 = create_par2_set(
        &[x_path.clone(), nfo_path.clone()],
        &src_dir,
        "x",
        4096,
        &[(0, 8)],
    )
    .unwrap();
    let px_with_nfo = std::fs::read(&xnfo_par2[0]).unwrap();
    let vx_with_nfo = std::fs::read(&xnfo_par2[1]).unwrap();

    // PAR2 set covering `x.bin` only (for `p12` with `x.sfv`).
    let sfv_dir = tmp_src.path().join("sfv");
    std::fs::create_dir_all(&sfv_dir).unwrap();
    let x_sfv_path = sfv_dir.join("x.bin");
    std::fs::write(&x_sfv_path, &x_data).unwrap();
    let x_only_par2 = create_par2_set(
        std::slice::from_ref(&x_sfv_path),
        &sfv_dir,
        "x",
        4096,
        &[(0, 8)],
    )
    .unwrap();
    let px_only = std::fs::read(&x_only_par2[0]).unwrap();
    let vx_only = std::fs::read(&x_only_par2[1]).unwrap();

    // PAR2 set covering solo `only.nfo` (for negative control).
    let solo_dir = tmp_src.path().join("solo");
    std::fs::create_dir_all(&solo_dir).unwrap();
    let solo_nfo_path = solo_dir.join("only.nfo");
    std::fs::write(&solo_nfo_path, &nfo_data).unwrap();
    let solo_par2 = create_par2_set(
        std::slice::from_ref(&solo_nfo_path),
        &solo_dir,
        "only",
        4096,
        &[(0, 8)],
    )
    .unwrap();
    let p_solo = std::fs::read(&solo_par2[0]).unwrap();
    let v_solo = std::fs::read(&solo_par2[1]).unwrap();

    // Intact 4-volume RAR5 set + PAR2 covering the volumes (for `p5` and `p5p`).
    let rar_dir = tmp_src.path().join("rar");
    std::fs::create_dir_all(&rar_dir).unwrap();
    let vol_names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();
    let vols = create_rar5_volumes(
        &[("payload.bin", rar_payload.as_slice())],
        &rar_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let set_par2 = create_par2_set(&vols, &rar_dir, "set", 4096, &[(0, 8)]).unwrap();
    let v1 = std::fs::read(&vols[0]).unwrap();
    let v2 = std::fs::read(&vols[1]).unwrap();
    let v3 = std::fs::read(&vols[2]).unwrap();
    let v4 = std::fs::read(&vols[3]).unwrap();
    let p_set = std::fs::read(&set_par2[0]).unwrap();
    let v_set = std::fs::read(&set_par2[1]).unwrap();

    enum AuxFault {
        MissingNntp { file_idx: usize, seg_idx: usize },
        OmitNzbSeg { file_idx: usize, seg_idx: usize },
    }

    #[allow(clippy::type_complexity)]
    let pass_cases: Vec<(
        &str,
        PostProcessLevel,
        Vec<(&str, &[u8])>,
        AuxFault,
        Vec<(&str, &[u8])>, // files that must exist byte-exact in final_dir
        Option<usize>,      // optional `.vol` file index that must NEVER be fetched
    )> = vec![
        // p3: intact x.bin + x.par2 + x.vol0+8.par2 + x.nfo (missing 1 NNTP seg) at pp=Download
        (
            "p3_nfo_missing_pp_download",
            PostProcessLevel::Download,
            vec![
                ("x.bin", x_data.as_slice()),
                ("x.nfo", nfo_data.as_slice()),
                ("x.par2", px_with_nfo.as_slice()),
                ("x.vol0+8.par2", vx_with_nfo.as_slice()),
            ],
            AuxFault::MissingNntp {
                file_idx: 1,
                seg_idx: 1,
            },
            vec![("x.bin", x_data.as_slice())],
            Some(3),
        ),
        // p3o: intact x.bin + x.par2 + x.vol0+8.par2 + x.nfo (omitted 1 NZB seg) at pp=Download
        (
            "p3o_nfo_omitted_pp_download",
            PostProcessLevel::Download,
            vec![
                ("x.bin", x_data.as_slice()),
                ("x.nfo", nfo_data.as_slice()),
                ("x.par2", px_with_nfo.as_slice()),
                ("x.vol0+8.par2", vx_with_nfo.as_slice()),
            ],
            AuxFault::OmitNzbSeg {
                file_idx: 1,
                seg_idx: 1,
            },
            vec![("x.bin", x_data.as_slice())],
            Some(3),
        ),
        // p4 (pp=Download): intact x.bin + x.nfo missing 1 seg WITHOUT PAR2
        (
            "p4_no_par2_nfo_missing_pp_download",
            PostProcessLevel::Download,
            vec![("x.bin", x_data.as_slice()), ("x.nfo", nfo_data.as_slice())],
            AuxFault::MissingNntp {
                file_idx: 1,
                seg_idx: 1,
            },
            vec![("x.bin", x_data.as_slice())],
            None,
        ),
        // p4 (pp=Delete): intact x.bin + x.nfo missing 1 seg WITHOUT PAR2
        (
            "p4_no_par2_nfo_missing_pp_delete",
            PostProcessLevel::Delete,
            vec![("x.bin", x_data.as_slice()), ("x.nfo", nfo_data.as_slice())],
            AuxFault::MissingNntp {
                file_idx: 1,
                seg_idx: 1,
            },
            vec![("x.bin", x_data.as_slice())],
            None,
        ),
        // p12: intact x.bin + x.par2 + x.vol0+8.par2 + x.sfv missing 1 seg at pp=Download
        (
            "p12_sfv_missing_pp_download",
            PostProcessLevel::Download,
            vec![
                ("x.bin", x_data.as_slice()),
                ("x.sfv", sfv_data.as_slice()),
                ("x.par2", px_only.as_slice()),
                ("x.vol0+8.par2", vx_only.as_slice()),
            ],
            AuxFault::MissingNntp {
                file_idx: 1,
                seg_idx: 1,
            },
            vec![("x.bin", x_data.as_slice())],
            Some(3),
        ),
        // p5: intact RAR volumes + nr.part01.rev missing 1 seg (without PAR2) at pp=Download
        (
            "p5_rar_rev_missing_no_par2_pp_download",
            PostProcessLevel::Download,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
                ("nr.part01.rev", fake_rev.as_slice()),
            ],
            AuxFault::MissingNntp {
                file_idx: 4,
                seg_idx: 1,
            },
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            None,
        ),
        // p5p: intact RAR volumes + nr.part01.rev missing 1 seg (with PAR2) at pp=Download
        (
            "p5p_rar_rev_missing_with_par2_pp_download",
            PostProcessLevel::Download,
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
                ("nr.part01.rev", fake_rev.as_slice()),
                ("set.par2", p_set.as_slice()),
                ("set.vol0+8.par2", v_set.as_slice()),
            ],
            AuxFault::MissingNntp {
                file_idx: 4,
                seg_idx: 1,
            },
            vec![
                ("nr.part1.rar", v1.as_slice()),
                ("nr.part2.rar", v2.as_slice()),
                ("nr.part3.rar", v3.as_slice()),
                ("nr.part4.rar", v4.as_slice()),
            ],
            Some(6),
        ),
    ];

    for (tag, pp_level, files, fault, expected_intact, vol_idx) in pass_cases {
        let tmp = tempfile::tempdir().unwrap();
        let fixture_specs: Vec<(&str, &[u8], usize)> = files
            .iter()
            .map(|(name, data)| (*name, *data, 4096))
            .collect();
        let (mut nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(tag, &fixture_specs);
        match fault {
            AuxFault::MissingNntp { file_idx, seg_idx } => {
                assert!(bodies.remove(&file_mids[file_idx][seg_idx]).is_some());
            }
            AuxFault::OmitNzbSeg { file_idx, seg_idx } => {
                nzb_xml = omit_nzb_segment_mid(&nzb_xml, &file_mids[file_idx][seg_idx]);
            }
        }

        let (port, reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(pp_level),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: intact data with missing/omitted aux or .rev segment must complete: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(
            done.fail_message.is_empty(),
            "{tag}: unexpected fail_message"
        );
        assert!(done.published, "{tag}: completed job must be published");
        let final_dir = done.final_dir.unwrap();
        for (fname, expected_bytes) in expected_intact {
            assert_eq!(
                std::fs::read(final_dir.join(fname)).unwrap(),
                expected_bytes,
                "{tag}: published {fname} must match byte-for-byte"
            );
        }
        if let Some(v_idx) = vol_idx {
            let fetched = reqs.lock().clone();
            for vol_mid in &file_mids[v_idx] {
                assert!(
                    !fetched.iter().any(|r| r == vol_mid),
                    "{tag}: pp=Download must never fetch PAR2 recovery volume segment {vol_mid}"
                );
            }
        }
        srv.abort();
    }

    // Negative controls: solo ignorable aux file (NO non-aux data file) missing 1 seg MUST FAIL.
    #[allow(clippy::type_complexity)]
    let neg_cases: Vec<(&str, PostProcessLevel, Vec<(&str, &[u8])>, Option<usize>)> = vec![
        (
            "neg_solo_nfo_missing_pp_download",
            PostProcessLevel::Download,
            vec![("only.nfo", nfo_data.as_slice())],
            None,
        ),
        (
            "neg_solo_nfo_with_par2_missing_pp_download",
            PostProcessLevel::Download,
            vec![
                ("only.nfo", nfo_data.as_slice()),
                ("only.par2", p_solo.as_slice()),
                ("only.vol0+8.par2", v_solo.as_slice()),
            ],
            Some(2),
        ),
        (
            "neg_solo_nfo_missing_pp_delete",
            PostProcessLevel::Delete,
            vec![("only.nfo", nfo_data.as_slice())],
            None,
        ),
    ];

    for (tag, pp_level, files, vol_idx) in neg_cases {
        let tmp = tempfile::tempdir().unwrap();
        let fixture_specs: Vec<(&str, &[u8], usize)> = files
            .iter()
            .map(|(name, data)| (*name, *data, 4096))
            .collect();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(tag, &fixture_specs);
        assert!(bodies.remove(&file_mids[0][1]).is_some());

        let (port, reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(pp_level),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Failed,
            "{tag}: solo ignorable aux file with no non-aux data file must FAIL: stage_log={:?}",
            done.stage_log
        );
        assert_eq!(
            done.fail_message, "Download failed - Not on your server(s)",
            "{tag}: unexpected fail_message"
        );
        assert!(!done.published, "{tag}: failed job must not be published");
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{tag}: complete_dir must remain empty on failed download"
        );
        if let Some(v_idx) = vol_idx {
            let fetched = reqs.lock().clone();
            for vol_mid in &file_mids[v_idx] {
                assert!(
                    !fetched.iter().any(|r| r == vol_mid),
                    "{tag}: pp=Download must never fetch PAR2 recovery volume segment {vol_mid}"
                );
            }
        }
        srv.abort();
    }
}

#[tokio::test]
async fn test_sfv_fallback_aux_exemption_incomplete_sfv_and_strict_data_s1_s3a_s6a() {
    let x_data = test_deterministic_payload(0x5346_0001, 8 * 1024);
    let nfo_data = test_deterministic_payload(0x5346_0002, 8 * 1024);
    let x_crc = crc32fast::hash(&x_data);
    let nfo_crc = crc32fast::hash(&nfo_data);
    let wrong_x_crc = x_crc ^ 0xffff_ffff;
    let wrong_nfo_crc = nfo_crc ^ 0xffff_ffff;

    // s1: complete 1-segment SFV listing both `x.bin` and `x.nfo`.
    let sfv_s1 =
        format!("; Release SFV\r\nx.bin {x_crc:08x}\r\nx.nfo {nfo_crc:08x}\r\n").into_bytes();

    // s3a (seg 1 / seg_idx=0 dropped): 3-segment SFV where 31-byte `;` comments cause byte 4096
    // to land mid-comment (`ene comment padding_nonhex`), so a leading 4 KiB NUL hole wipes `;`
    // and leaves a non-comment NUL-prefixed line while `x.bin <crc32>` sits intact in seg 3.
    let mut sfv_s3a_seg1 = Vec::with_capacity(9 * 1024);
    for _ in 0..270 {
        sfv_s3a_seg1.extend_from_slice(b"; scene comment padding_nonhex\n");
    }
    sfv_s3a_seg1.extend_from_slice(format!("x.bin {x_crc:08x}\n").as_bytes());
    assert!(sfv_s3a_seg1.len() > 8192 && sfv_s3a_seg1.len() < 12288);

    // s3a (middle seg / seg_idx=1 dropped): 3-segment SFV where 32-byte `;` comments end cleanly
    // at byte 4096 and byte 8192, so a middle 4 KiB NUL hole starts a fresh NUL-prefixed line
    // while `x.bin <crc32>` sits intact in seg 3.
    let mut sfv_s3a_mid = Vec::with_capacity(9 * 1024);
    for _ in 0..257 {
        sfv_s3a_mid.extend_from_slice(b"; scene comment padding_nonhex\r\n");
    }
    sfv_s3a_mid.extend_from_slice(format!("x.bin {x_crc:08x}\r\n").as_bytes());
    assert!(sfv_s3a_mid.len() > 8192 && sfv_s3a_mid.len() < 12288);

    // s6a: 3-segment SFV with repeated 15-byte `x.bin <crc32>\n` lines so byte 4096 and byte 8192
    // slice right through `x.bin`, leaving a NUL-corrupted line with a valid 8-hex CRC at the hole
    // boundary whether seg 1 (seg_idx=0) or seg 2 (seg_idx=1) returns 430.
    let sfv_s6a_line = format!("x.bin {x_crc:08x}\n");
    assert_eq!(sfv_s6a_line.len(), 15);
    let mut sfv_s6a = Vec::with_capacity(9 * 1024);
    for _ in 0..600 {
        sfv_s6a.extend_from_slice(sfv_s6a_line.as_bytes());
    }
    assert!(sfv_s6a.len() > 8192 && sfv_s6a.len() < 12288);

    // s_cp437: complete 1-segment SFV with a non-UTF8 CP437/Latin-1 `;` comment line + `x.bin`.
    let mut sfv_cp437 = Vec::new();
    sfv_cp437.extend_from_slice(b"; \xc4\xc4\xc4 scene \xc4\xc4\xc4\r\n");
    sfv_cp437.extend_from_slice(format!("x.bin {x_crc:08x}\r\n").as_bytes());
    assert!(std::str::from_utf8(&sfv_cp437).is_err());

    // Negative-control SFVs.
    let sfv_corrupt_data =
        format!("; Release SFV\r\nx.bin {wrong_x_crc:08x}\r\nx.nfo {nfo_crc:08x}\r\n").into_bytes();
    let sfv_solo_nfo_wrong =
        format!("; Solo NFO SFV\r\nonly.nfo {wrong_nfo_crc:08x}\r\n").into_bytes();
    let sfv_solo_nfo_good = format!("; Solo NFO SFV\r\nonly.nfo {nfo_crc:08x}\r\n").into_bytes();

    #[allow(clippy::type_complexity)]
    let pass_cases: Vec<(
        &str,
        PostProcessLevel,
        Vec<(&str, &[u8])>,
        Option<(usize, usize)>, // optional (file_idx, seg_idx) to drop -> 430
        Vec<usize>,             // expected segment counts per file
    )> = vec![
        (
            "s1_nfo_damaged_in_sfv_pp_repair",
            PostProcessLevel::Repair,
            vec![
                ("x.bin", x_data.as_slice()),
                ("x.nfo", nfo_data.as_slice()),
                ("x.sfv", sfv_s1.as_slice()),
            ],
            Some((1, 1)),
            vec![2, 2, 1],
        ),
        (
            "s1_nfo_damaged_in_sfv_pp_delete",
            PostProcessLevel::Delete,
            vec![
                ("x.bin", x_data.as_slice()),
                ("x.nfo", nfo_data.as_slice()),
                ("x.sfv", sfv_s1.as_slice()),
            ],
            Some((1, 1)),
            vec![2, 2, 1],
        ),
        (
            "s3a_incomplete_sfv_seg1_hole_pp_repair",
            PostProcessLevel::Repair,
            vec![
                ("x.bin", x_data.as_slice()),
                ("x.sfv", sfv_s3a_seg1.as_slice()),
            ],
            Some((1, 0)),
            vec![2, 3],
        ),
        (
            "s3a_incomplete_sfv_mid_hole_pp_repair",
            PostProcessLevel::Repair,
            vec![
                ("x.bin", x_data.as_slice()),
                ("x.sfv", sfv_s3a_mid.as_slice()),
            ],
            Some((1, 1)),
            vec![2, 3],
        ),
        (
            "s6a_incomplete_sfv_repeated_seg1_hole_pp_repair",
            PostProcessLevel::Repair,
            vec![("x.bin", x_data.as_slice()), ("x.sfv", sfv_s6a.as_slice())],
            Some((1, 0)),
            vec![2, 3],
        ),
        (
            "s6a_incomplete_sfv_repeated_mid_hole_pp_repair",
            PostProcessLevel::Repair,
            vec![("x.bin", x_data.as_slice()), ("x.sfv", sfv_s6a.as_slice())],
            Some((1, 1)),
            vec![2, 3],
        ),
        (
            "s_cp437_non_utf8_comment_sfv_pp_repair",
            PostProcessLevel::Repair,
            vec![
                ("x.bin", x_data.as_slice()),
                ("x.sfv", sfv_cp437.as_slice()),
            ],
            None,
            vec![2, 1],
        ),
    ];

    for (tag, pp_level, files, drop_seg, expected_seg_counts) in pass_cases {
        let tmp = tempfile::tempdir().unwrap();
        let fixture_specs: Vec<(&str, &[u8], usize)> = files
            .iter()
            .map(|(name, data)| (*name, *data, 4096))
            .collect();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(tag, &fixture_specs);
        for (fidx, expected_cnt) in expected_seg_counts.iter().enumerate() {
            assert_eq!(
                file_mids[fidx].len(),
                *expected_cnt,
                "{tag}: unexpected segment count for file index {fidx}"
            );
        }
        if let Some((fidx, sidx)) = drop_seg {
            assert!(
                bodies.remove(&file_mids[fidx][sidx]).is_some(),
                "{tag}: missing expected segment ({fidx}, {sidx})"
            );
        }

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        assert!(cfg.sfv_check, "{tag}: sfv_check must default to true");
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(pp_level),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: expected Completed via SFV fallback: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(
            done.fail_message.is_empty(),
            "{tag}: unexpected fail_message: {:?}",
            done.fail_message
        );
        assert!(done.published, "{tag}: completed job must be published");
        let final_dir = done.final_dir.unwrap();
        assert_eq!(
            std::fs::read(final_dir.join("x.bin")).unwrap(),
            x_data,
            "{tag}: published x.bin must match byte-for-byte"
        );
        srv.abort();
    }

    // Negative controls: corrupt data CRC in SFV (with 0 missing segments) AND solo damaged or
    // wrong-CRC `.nfo` with no non-aux data file MUST FAIL cleanly and publish nothing.
    #[allow(clippy::type_complexity)]
    let fail_cases: Vec<(
        &str,
        Vec<(&str, &[u8])>,
        Option<(usize, usize)>,
        bool, // expect fail_message to mention "SFV"
    )> = vec![
        (
            "s_corrupt_data_wrong_crc_pp_repair",
            vec![
                ("x.bin", x_data.as_slice()),
                ("x.nfo", nfo_data.as_slice()),
                ("x.sfv", sfv_corrupt_data.as_slice()),
            ],
            None,
            true,
        ),
        (
            "s_solo_nfo_wrong_crc_pp_repair",
            vec![
                ("only.nfo", nfo_data.as_slice()),
                ("only.sfv", sfv_solo_nfo_wrong.as_slice()),
            ],
            None,
            true,
        ),
        (
            "s_solo_nfo_damaged_pp_repair",
            vec![
                ("only.nfo", nfo_data.as_slice()),
                ("only.sfv", sfv_solo_nfo_good.as_slice()),
            ],
            Some((0, 1)),
            false,
        ),
    ];

    for (tag, files, drop_seg, expect_sfv_reason) in fail_cases {
        let tmp = tempfile::tempdir().unwrap();
        let fixture_specs: Vec<(&str, &[u8], usize)> = files
            .iter()
            .map(|(name, data)| (*name, *data, 4096))
            .collect();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(tag, &fixture_specs);
        if let Some((fidx, sidx)) = drop_seg {
            assert!(
                bodies.remove(&file_mids[fidx][sidx]).is_some(),
                "{tag}: missing expected segment ({fidx}, {sidx})"
            );
        }

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        assert!(cfg.sfv_check, "{tag}: sfv_check must default to true");
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Failed,
            "{tag}: negative control must FAIL: stage_log={:?}",
            done.stage_log
        );
        if expect_sfv_reason {
            assert!(
                done.fail_message.contains("SFV"),
                "{tag}: fail_message must mention SFV, got {:?}",
                done.fail_message
            );
        } else {
            assert!(
                !done.fail_message.is_empty(),
                "{tag}: failed job must record a fail_message"
            );
        }
        assert!(!done.published, "{tag}: failed job must not be published");
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{tag}: complete_dir must remain empty on failed job"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_d2_unpack_replaces_damaged_duplicate_rar_volume_without_publishing_hole() {
    use nzbrush_core::archive::create_rar5_volumes;

    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // 4-volume RAR5 set with NO PAR2 files and NO embedded recovery record.
    let payload = test_deterministic_payload(0x4432_1701, 64 * 1024);
    let vol_names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();
    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let v1 = std::fs::read(&vols[0]).unwrap();
    let v2 = std::fs::read(&vols[1]).unwrap();
    let v3 = std::fs::read(&vols[2]).unwrap();
    let v4 = std::fs::read(&vols[3]).unwrap();

    // Case B (`d2@Unpack`): damaged `nr.part2.rar` + intact duplicate `nr.part2.1.rar` ->
    // `nr.part2.1.rar` must replace damaged `nr.part2.rar` before publish so no 4 KiB zero hole
    // is published and no stray `nr.part2.1.rar` remains.
    // Case A (`d2_reverse@Unpack`): intact `nr.part2.rar` + damaged `nr.part2.1.rar` ->
    // damaged `nr.part2.1.rar` must be removed before publish (exercised with Direct Unpack both
    // enabled and disabled so PostProc `archive_source_files` contains `nr.part2.1.rar`).
    let cases: Vec<(
        &str,
        &str,  // NZB filename of the 3rd entry (`nr.part2.1.rar` or duplicate `nr.part2.rar`)
        usize, // file index whose segment returns 430 (1 = primary, 2 = duplicate)
        usize, // segment index to drop (0 = seg 1 / leading hole, 1 = seg 2 / middle hole)
        bool,  // cfg.direct_unpack
    )> = vec![
        ("d2_unpack_mid_hole", "nr.part2.1.rar", 1, 1, true),
        ("d2_unpack_seg0_hole", "nr.part2.1.rar", 1, 0, true),
        (
            "d2_unpack_same_name_dup_mid_hole",
            "nr.part2.rar",
            1,
            1,
            false,
        ),
        (
            "d2_reverse_unpack_mid_hole_du_on",
            "nr.part2.1.rar",
            2,
            1,
            true,
        ),
        (
            "d2_reverse_unpack_mid_hole_du_off",
            "nr.part2.1.rar",
            2,
            1,
            false,
        ),
        (
            "d2_reverse_unpack_seg0_hole_du_off",
            "nr.part2.1.rar",
            2,
            0,
            false,
        ),
    ];

    for (tag, dup_nzb_name, drop_fidx, drop_sidx, direct_unpack) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("nr.part1.rar", v1.as_slice(), 4096),
                ("nr.part2.rar", v2.as_slice(), 4096),
                (dup_nzb_name, v2.as_slice(), 4096),
                ("nr.part3.rar", v3.as_slice(), 4096),
                ("nr.part4.rar", v4.as_slice(), 4096),
            ],
        );
        assert!(
            file_mids[drop_fidx].len() >= 3,
            "{tag}: expected >= 3 segments in file {drop_fidx} so dropping seg {drop_sidx} leaves a 4 KiB hole"
        );
        assert!(
            bodies.remove(&file_mids[drop_fidx][drop_sidx]).is_some(),
            "{tag}: missing expected segment ({drop_fidx}, {drop_sidx})"
        );

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
        cfg.direct_unpack = direct_unpack;
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Unpack),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: expected Completed at pp=Unpack: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(
            done.fail_message.is_empty(),
            "{tag}: unexpected fail_message: {:?}",
            done.fail_message
        );
        assert!(done.published, "{tag}: completed job must be published");
        let final_dir = done.final_dir.unwrap();

        let entries: Vec<PathBuf> = std::fs::read_dir(&final_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        let bin_files: Vec<&PathBuf> = entries
            .iter()
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
            .collect();
        assert_eq!(
            bin_files.len(),
            1,
            "{tag}: expected 1 extracted .bin file in {final_dir:?}, got {entries:?}"
        );
        assert_eq!(
            std::fs::read(bin_files[0]).unwrap(),
            payload,
            "{tag}: extracted payload must be byte-exact"
        );
        for (vol_name, expected_bytes) in [
            ("nr.part1.rar", &v1),
            ("nr.part2.rar", &v2),
            ("nr.part3.rar", &v3),
            ("nr.part4.rar", &v4),
        ] {
            assert_eq!(
                std::fs::read(final_dir.join(vol_name)).unwrap(),
                *expected_bytes,
                "{tag}: published {vol_name} must match intact original volume byte-for-byte (no 4 KiB hole)"
            );
        }
        assert!(
            !final_dir.join("nr.part2.1.rar").exists(),
            "{tag}: published dir must NOT contain stray nr.part2.1.rar"
        );
        let mut published_rars: Vec<String> = std::fs::read_dir(&final_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".rar"))
            .collect();
        published_rars.sort();
        assert_eq!(
            published_rars,
            vec![
                "nr.part1.rar",
                "nr.part2.rar",
                "nr.part3.rar",
                "nr.part4.rar",
            ],
            "{tag}: published dir must contain only the 4 canonical intact RAR volumes"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_sfv_fallback_dedup_sibling_recovery_o_d2s_and_o_dm12s() {
    use nzbrush_core::archive::create_rar5_volumes;

    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // Part 1 (`o_d2s`): 4-volume RAR5 set (`nr.part1.rar`..`nr.part4.rar` containing `payload.bin`)
    // plus duplicate `nr.part2.rar` (saved as `nr.part2.1.rar`) plus `nr.sfv` listing all 4 RAR
    // CRCs, NO PAR2, `sfv_check = true`. Primary `nr.part2.rar` drops 1 segment (430) while
    // `nr.part2.1.rar` is intact. Exercised across Repair/Unpack/Delete with direct_unpack off/on.
    let payload = test_deterministic_payload(0x5346_1801, 64 * 1024);
    let vol_names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();
    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let v1 = std::fs::read(&vols[0]).unwrap();
    let v2 = std::fs::read(&vols[1]).unwrap();
    let v3 = std::fs::read(&vols[2]).unwrap();
    let v4 = std::fs::read(&vols[3]).unwrap();
    let nr_sfv = format!(
        "; RAR5 set SFV\r\n\
         nr.part1.rar {:08x}\r\n\
         nr.part2.rar {:08x}\r\n\
         nr.part3.rar {:08x}\r\n\
         nr.part4.rar {:08x}\r\n",
        crc32fast::hash(&v1),
        crc32fast::hash(&v2),
        crc32fast::hash(&v3),
        crc32fast::hash(&v4),
    )
    .into_bytes();

    for pp_level in [
        PostProcessLevel::Repair,
        PostProcessLevel::Unpack,
        PostProcessLevel::Delete,
    ] {
        for direct_unpack in [false, true] {
            let pp_tag = match pp_level {
                PostProcessLevel::Repair => "repair",
                PostProcessLevel::Unpack => "unpack",
                PostProcessLevel::Delete => "delete",
                _ => unreachable!(),
            };
            let du_tag = if direct_unpack { "du_on" } else { "du_off" };
            let tag = format!("o_d2s_{pp_tag}_{du_tag}");

            let tmp = tempfile::tempdir().unwrap();
            let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
                &tag,
                &[
                    ("nr.part1.rar", v1.as_slice(), 4096),
                    ("nr.part2.rar", v2.as_slice(), 4096),
                    ("nr.part2.rar", v2.as_slice(), 4096),
                    ("nr.part3.rar", v3.as_slice(), 4096),
                    ("nr.part4.rar", v4.as_slice(), 4096),
                    ("nr.sfv", nr_sfv.as_slice(), 4096),
                ],
            );
            assert!(
                file_mids[1].len() >= 3,
                "{tag}: expected >= 3 segments in primary nr.part2.rar"
            );
            assert!(
                bodies.remove(&file_mids[1][1]).is_some(),
                "{tag}: missing expected segment (1, 1)"
            );

            let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
            let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
            cfg.direct_unpack = direct_unpack;
            cfg.sfv_check = true;
            let engine = NzbEngine::new(cfg).unwrap();
            let nzo_id = engine
                .add_nzb_bytes(
                    &format!("{tag}.nzb"),
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("Case_{tag}")),
                        pp: Some(pp_level),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .nzo_ids[0]
                .clone();

            engine.run_until_idle().await.unwrap();
            let done = engine.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(
                done.status,
                JobStatus::Completed,
                "{tag}: expected Completed via SFV + dedup sibling recovery: fail={:?}, stage_log={:?}",
                done.fail_message,
                done.stage_log
            );
            assert!(
                done.fail_message.is_empty(),
                "{tag}: unexpected fail_message: {:?}",
                done.fail_message
            );
            assert!(done.published, "{tag}: completed job must be published");
            let final_dir = done.final_dir.unwrap();

            let entries: Vec<PathBuf> = std::fs::read_dir(&final_dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .collect();
            let bin_files: Vec<&PathBuf> = entries
                .iter()
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
                .collect();
            let mut published_rars: Vec<String> = entries
                .iter()
                .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                .filter(|name| name.ends_with(".rar"))
                .collect();
            published_rars.sort();

            assert!(
                !final_dir.join("nr.part2.1.rar").exists(),
                "{tag}: published dir must NOT contain stray nr.part2.1.rar"
            );

            match pp_level {
                PostProcessLevel::Repair => {
                    assert!(
                        bin_files.is_empty(),
                        "{tag}: pp=Repair must not unpack .bin files, got {bin_files:?}"
                    );
                    assert_eq!(
                        published_rars,
                        vec![
                            "nr.part1.rar",
                            "nr.part2.rar",
                            "nr.part3.rar",
                            "nr.part4.rar",
                        ],
                        "{tag}: pp=Repair must publish only the 4 canonical RAR volumes"
                    );
                    for (vol_name, expected_bytes) in [
                        ("nr.part1.rar", &v1),
                        ("nr.part2.rar", &v2),
                        ("nr.part3.rar", &v3),
                        ("nr.part4.rar", &v4),
                    ] {
                        assert_eq!(
                            std::fs::read(final_dir.join(vol_name)).unwrap(),
                            *expected_bytes,
                            "{tag}: published {vol_name} must match intact original byte-for-byte (zero holes)"
                        );
                    }
                }
                PostProcessLevel::Unpack => {
                    assert_eq!(
                        bin_files.len(),
                        1,
                        "{tag}: expected 1 extracted .bin file in {final_dir:?}, got {entries:?}"
                    );
                    assert_eq!(
                        std::fs::read(bin_files[0]).unwrap(),
                        payload,
                        "{tag}: extracted payload must be byte-exact"
                    );
                    assert_eq!(
                        published_rars,
                        vec![
                            "nr.part1.rar",
                            "nr.part2.rar",
                            "nr.part3.rar",
                            "nr.part4.rar",
                        ],
                        "{tag}: pp=Unpack must publish only the 4 canonical RAR volumes"
                    );
                    for (vol_name, expected_bytes) in [
                        ("nr.part1.rar", &v1),
                        ("nr.part2.rar", &v2),
                        ("nr.part3.rar", &v3),
                        ("nr.part4.rar", &v4),
                    ] {
                        assert_eq!(
                            std::fs::read(final_dir.join(vol_name)).unwrap(),
                            *expected_bytes,
                            "{tag}: published {vol_name} must match intact original byte-for-byte (zero holes)"
                        );
                    }
                }
                PostProcessLevel::Delete => {
                    assert_eq!(
                        bin_files.len(),
                        1,
                        "{tag}: expected 1 extracted .bin file in {final_dir:?}, got {entries:?}"
                    );
                    assert_eq!(
                        std::fs::read(bin_files[0]).unwrap(),
                        payload,
                        "{tag}: extracted payload must be byte-exact"
                    );
                    assert!(
                        published_rars.is_empty(),
                        "{tag}: pp=Delete must remove all .rar files, got {published_rars:?}"
                    );
                }
                _ => unreachable!(),
            }
            srv.abort();
        }
    }

    // Part 2 (`o_dm12s`): single file `x.bin` duplicated in NZB (primary `x.bin` drops 1 seg,
    // `x.1.bin` intact) + `x.sfv` listing `x.bin <crc>`, NO PAR2, across Repair & Delete.
    let x_data = test_deterministic_payload(0x5346_1802, 16 * 1024);
    let x_crc = crc32fast::hash(&x_data);
    let x_sfv = format!("; Single file SFV\r\nx.bin {x_crc:08x}\r\n").into_bytes();

    for (tag, pp_level) in [
        ("o_dm12s_repair", PostProcessLevel::Repair),
        ("o_dm12s_delete", PostProcessLevel::Delete),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("x.bin", x_data.as_slice(), 4096),
                ("x.bin", x_data.as_slice(), 4096),
                ("x.sfv", x_sfv.as_slice(), 4096),
            ],
        );
        assert_eq!(file_mids[0].len(), 4);
        assert!(
            bodies.remove(&file_mids[0][1]).is_some(),
            "{tag}: missing expected segment (0, 1)"
        );

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(pp_level),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: expected Completed via dedup sibling recovery + SFV: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(
            done.fail_message.is_empty(),
            "{tag}: unexpected fail_message: {:?}",
            done.fail_message
        );
        assert!(done.published, "{tag}: completed job must be published");
        let final_dir = done.final_dir.unwrap();
        assert_eq!(
            std::fs::read(final_dir.join("x.bin")).unwrap(),
            x_data,
            "{tag}: published x.bin must match byte-for-byte"
        );
        assert!(
            !final_dir.join("x.1.bin").exists(),
            "{tag}: published dir must NOT contain stray x.1.bin"
        );
        srv.abort();
    }

    // Part 3 (negative control `o_dm12s_complete_corrupt_primary_fails`): primary `x.bin` has ALL
    // segments delivered cleanly on NNTP (0 missing segs) with corrupted bytes alongside intact
    // `x.1.bin` matching `x.sfv` CRC, `pp=Repair`, NO PAR2 -> MUST FAIL (`SFV`), nothing published.
    {
        let tag = "o_dm12s_complete_corrupt_primary_fails";
        let mut x_corrupt = x_data.clone();
        x_corrupt[1024] ^= 0x5a;
        assert_ne!(crc32fast::hash(&x_corrupt), x_crc);

        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, bodies, file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("x.bin", x_corrupt.as_slice(), 4096),
                ("x.bin", x_data.as_slice(), 4096),
                ("x.sfv", x_sfv.as_slice(), 4096),
            ],
        );
        assert_eq!(file_mids[0].len(), 4);
        assert_eq!(file_mids[1].len(), 4);

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Failed,
            "{tag}: complete primary with wrong CRC must FAIL even with intact sibling: stage_log={:?}",
            done.stage_log
        );
        assert!(
            done.fail_message.contains("SFV"),
            "{tag}: fail_message must mention SFV, got {:?}",
            done.fail_message
        );
        assert!(!done.published, "{tag}: failed job must not be published");
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{tag}: complete_dir must remain empty on failed job"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_sfv_fallback_filename_encoding_subpath_cr_and_crc_fallback_o_lat1_o_sub_o_cr() {
    let x_data = test_deterministic_payload(0x5346_1811, 8 * 1024);
    let a_data = test_deterministic_payload(0x5346_1812, 8 * 1024);
    let b_data = test_deterministic_payload(0x5346_1813, 8 * 1024);
    let x_crc = crc32fast::hash(&x_data);
    let a_crc = crc32fast::hash(&a_data);
    let b_crc = crc32fast::hash(&b_data);
    assert_ne!(x_crc, 0x1234_5678);
    assert_ne!(a_crc, b_crc);
    let wrong_b_crc = b_crc ^ 0xffff_ffff;

    // `o_lat1`: raw Latin-1/CP1252 `caf\xe9.bin` entry matching UTF-8 `café.bin` delivered by NZB.
    let mut sfv_lat1 = b"caf\xe9.bin ".to_vec();
    sfv_lat1.extend_from_slice(format!("{x_crc:08x}\r\n").as_bytes());
    assert!(std::str::from_utf8(&sfv_lat1).is_err());

    // `o_sub`: relative Windows subpath `sub\x.bin` matching flat `x.bin` delivered by NZB.
    let sfv_sub = format!("sub\\x.bin {x_crc:08x}\r\n").into_bytes();

    // `o_case`: case-mismatched `X.BIN` matching `x.bin` delivered by NZB.
    let sfv_case = format!("X.BIN {x_crc:08x}\r\n").into_bytes();

    // `o_cr`: bare `\r` (classic Mac) line endings with `; mac sfv` header + two files.
    let sfv_cr = format!("; mac sfv\ra.bin {a_crc:08x}\rb.bin {b_crc:08x}\r").into_bytes();

    // `o_obf_crc`: obfuscated delivered filename `9f8e7d6c5b4a.bin` matched via CRC fallback to
    // `original_release.bin <crc>` in `release.sfv`.
    let sfv_obf_crc = format!("original_release.bin {x_crc:08x}\r\n").into_bytes();

    // Negative controls.
    let sfv_extra = format!("x.bin {x_crc:08x}\r\nx.jpg 12345678\r\n").into_bytes();
    let sfv_extra_same_crc_first =
        format!("ghost.bin {x_crc:08x}\r\nx.bin {x_crc:08x}\r\n").into_bytes();
    let sfv_cr_wrong_crc =
        format!("; mac sfv\ra.bin {a_crc:08x}\rb.bin {wrong_b_crc:08x}\r").into_bytes();

    #[allow(clippy::type_complexity)]
    let pass_cases: Vec<(
        &str,
        Vec<(&str, &[u8])>,
        usize, // expected `SFV verified N file(s)` count
        Vec<(&str, &[u8])>,
    )> = vec![
        (
            "o_lat1",
            vec![
                ("caf\u{00e9}.bin", x_data.as_slice()),
                ("release.sfv", sfv_lat1.as_slice()),
            ],
            1,
            vec![("caf\u{00e9}.bin", x_data.as_slice())],
        ),
        (
            "o_sub",
            vec![
                ("x.bin", x_data.as_slice()),
                ("release.sfv", sfv_sub.as_slice()),
            ],
            1,
            vec![("x.bin", x_data.as_slice())],
        ),
        (
            "o_case",
            vec![
                ("x.bin", x_data.as_slice()),
                ("release.sfv", sfv_case.as_slice()),
            ],
            1,
            vec![("x.bin", x_data.as_slice())],
        ),
        (
            "o_cr",
            vec![
                ("a.bin", a_data.as_slice()),
                ("b.bin", b_data.as_slice()),
                ("release.sfv", sfv_cr.as_slice()),
            ],
            2,
            vec![("a.bin", a_data.as_slice()), ("b.bin", b_data.as_slice())],
        ),
    ];

    for (tag, files, expected_verified, expected_outputs) in pass_cases {
        let tmp = tempfile::tempdir().unwrap();
        let fixture_specs: Vec<(&str, &[u8], usize)> = files
            .iter()
            .map(|(name, data)| (*name, *data, 4096))
            .collect();
        let (nzb_xml, bodies, _file_mids) = build_multi_seg_nzb_fixture(tag, &fixture_specs);

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: expected Completed via SFV fallback: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(
            done.fail_message.is_empty(),
            "{tag}: unexpected fail_message: {:?}",
            done.fail_message
        );
        assert!(done.published, "{tag}: completed job must be published");
        let expected_verify_msg = format!("SFV verified {expected_verified} file(s)");
        assert!(
            done.stage_log.iter().any(|s| {
                s.name == "Verify" && s.actions.iter().any(|a| a.contains(&expected_verify_msg))
            }),
            "{tag}: expected Verify stage containing {expected_verify_msg:?}, got {:?}",
            done.stage_log
        );
        let final_dir = done.final_dir.unwrap();
        for (out_name, expected_bytes) in expected_outputs {
            assert_eq!(
                std::fs::read(final_dir.join(out_name)).unwrap(),
                expected_bytes,
                "{tag}: published {out_name} must match byte-for-byte"
            );
        }
        srv.abort();
    }

    // `o_obf_crc`: NZB delivers `9f8e7d6c5b4a.bin` (intact) + `release.sfv` listing
    // `original_release.bin <crc>` -> Completed, published `.bin` file byte-exact.
    {
        let tag = "o_obf_crc";
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, bodies, _file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("9f8e7d6c5b4a.bin", x_data.as_slice(), 4096),
                ("release.sfv", sfv_obf_crc.as_slice(), 4096),
            ],
        );

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: expected Completed via SFV CRC fallback: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(
            done.fail_message.is_empty(),
            "{tag}: unexpected fail_message: {:?}",
            done.fail_message
        );
        assert!(done.published, "{tag}: completed job must be published");
        assert!(
            done.stage_log.iter().any(|s| {
                s.name == "Verify"
                    && s.actions
                        .iter()
                        .any(|a| a.contains("SFV verified 1 file(s)"))
            }),
            "{tag}: expected Verify stage containing SFV verified 1 file(s), got {:?}",
            done.stage_log
        );
        let final_dir = done.final_dir.unwrap();
        let bin_files: Vec<PathBuf> = std::fs::read_dir(&final_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
            .collect();
        assert_eq!(
            bin_files.len(),
            1,
            "{tag}: expected 1 published .bin file in {final_dir:?}, got {bin_files:?}"
        );
        let published_name = bin_files[0]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(
            published_name == "9f8e7d6c5b4a.bin" || published_name == "original_release.bin",
            "{tag}: unexpected published filename {published_name:?}"
        );
        assert_eq!(
            std::fs::read(&bin_files[0]).unwrap(),
            x_data,
            "{tag}: published file must match byte-for-byte"
        );
        srv.abort();
    }

    // Negative controls: `o_extra` (undelivered `x.jpg`), `o_extra_same_crc_first` (undelivered
    // `ghost.bin` with same CRC listed before `x.bin`), and `o_cr_wrong_crc` (bare `\r` SFV with
    // wrong CRC on `b.bin`) MUST FAIL with SFV error and publish nothing.
    #[allow(clippy::type_complexity)]
    let fail_cases: Vec<(&str, Vec<(&str, &[u8])>)> = vec![
        (
            "o_extra",
            vec![
                ("x.bin", x_data.as_slice()),
                ("release.sfv", sfv_extra.as_slice()),
            ],
        ),
        (
            "o_extra_same_crc_first",
            vec![
                ("x.bin", x_data.as_slice()),
                ("release.sfv", sfv_extra_same_crc_first.as_slice()),
            ],
        ),
        (
            "o_cr_wrong_crc",
            vec![
                ("a.bin", a_data.as_slice()),
                ("b.bin", b_data.as_slice()),
                ("release.sfv", sfv_cr_wrong_crc.as_slice()),
            ],
        ),
    ];

    for (tag, files) in fail_cases {
        let tmp = tempfile::tempdir().unwrap();
        let fixture_specs: Vec<(&str, &[u8], usize)> = files
            .iter()
            .map(|(name, data)| (*name, *data, 4096))
            .collect();
        let (nzb_xml, bodies, _file_mids) = build_multi_seg_nzb_fixture(tag, &fixture_specs);

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Failed,
            "{tag}: negative control must FAIL: stage_log={:?}",
            done.stage_log
        );
        assert!(
            done.fail_message.contains("SFV"),
            "{tag}: fail_message must mention SFV, got {:?}",
            done.fail_message
        );
        assert!(!done.published, "{tag}: failed job must not be published");
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{tag}: complete_dir must remain empty on failed job"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_sfv_duplicate_entries_and_flattened_cd_subpaths_f1_f3() {
    use nzbrush_core::archive::create_rar5_volumes;

    let x_data = test_deterministic_payload(0x5346_1901, 8 * 1024);
    let x_crc = crc32fast::hash(&x_data);
    let wrong_x_crc = x_crc ^ 0xffff_ffff;
    assert_ne!(x_crc, wrong_x_crc);

    let sfv_x = format!("; Release SFV\r\nx.bin {x_crc:08x}\r\n").into_bytes();
    let sfv_x_dupl =
        format!("; Duplicate entry SFV\r\nx.bin {x_crc:08x}\r\nx.bin {x_crc:08x}\r\n").into_bytes();
    let sfv_x_wrong = format!("; Conflicting SFV\r\nx.bin {wrong_x_crc:08x}\r\n").into_bytes();

    // F1 (`v_obf2sfv`, `v_obf2name`, `v_obfdupl`): obfuscated `9f8e7d6c5b4a.bin` (intact) with
    // duplicate identical SFV entries across duplicate/multiple SFV files or repeated lines in a
    // single SFV -> Completed with byte-exact published file (NO PAR2, `sfv_check = true`).
    #[allow(clippy::type_complexity)]
    let f1_obf_cases: Vec<(&str, Vec<(&str, &[u8])>)> = vec![
        (
            "v_obf2sfv",
            vec![
                ("9f8e7d6c5b4a.bin", x_data.as_slice()),
                ("x.sfv", sfv_x.as_slice()),
                ("x.sfv", sfv_x.as_slice()),
            ],
        ),
        (
            "v_obf2name",
            vec![
                ("9f8e7d6c5b4a.bin", x_data.as_slice()),
                ("x.sfv", sfv_x.as_slice()),
                ("release.sfv", sfv_x.as_slice()),
            ],
        ),
        (
            "v_obfdupl",
            vec![
                ("9f8e7d6c5b4a.bin", x_data.as_slice()),
                ("x.sfv", sfv_x_dupl.as_slice()),
            ],
        ),
    ];

    for (tag, files) in f1_obf_cases {
        let tmp = tempfile::tempdir().unwrap();
        let fixture_specs: Vec<(&str, &[u8], usize)> = files
            .iter()
            .map(|(name, data)| (*name, *data, 4096))
            .collect();
        let (nzb_xml, bodies, _file_mids) = build_multi_seg_nzb_fixture(tag, &fixture_specs);

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: expected Completed via deduped SFV entries: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(
            done.fail_message.is_empty(),
            "{tag}: unexpected fail_message: {:?}",
            done.fail_message
        );
        assert!(done.published, "{tag}: completed job must be published");
        assert!(
            done.stage_log.iter().any(|s| {
                s.name == "Verify" && s.actions.iter().any(|a| a.contains("SFV verified"))
            }),
            "{tag}: expected Verify stage containing SFV verified, got {:?}",
            done.stage_log
        );
        let final_dir = done.final_dir.unwrap();
        let bin_files: Vec<PathBuf> = std::fs::read_dir(&final_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
            .collect();
        assert_eq!(
            bin_files.len(),
            1,
            "{tag}: expected 1 published .bin file in {final_dir:?}, got {bin_files:?}"
        );
        let published_name = bin_files[0]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(
            published_name == "9f8e7d6c5b4a.bin" || published_name == "x.bin",
            "{tag}: unexpected published filename {published_name:?}"
        );
        assert_eq!(
            std::fs::read(&bin_files[0]).unwrap(),
            x_data,
            "{tag}: published file must match byte-for-byte"
        );
        srv.abort();
    }

    // F1 (`v_miss2sfv`): 4-volume RAR5 (`nr.part1..4.rar`) + duplicate `nr.part2.rar` + TWO
    // `nr.sfv` files; ALL segments of primary `nr.part2.rar` return 430 (absent on disk) while
    // `nr.part2.1.rar` is intact -> Completed across Repair, Unpack, and Delete.
    {
        let tmp_src = tempfile::tempdir().unwrap();
        let src_dir = tmp_src.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();

        let payload = test_deterministic_payload(0x5346_1902, 64 * 1024);
        let vol_names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &src_dir,
            &vol_names,
            false,
            None,
        )
        .unwrap();
        let v1 = std::fs::read(&vols[0]).unwrap();
        let v2 = std::fs::read(&vols[1]).unwrap();
        let v3 = std::fs::read(&vols[2]).unwrap();
        let v4 = std::fs::read(&vols[3]).unwrap();
        let nr_sfv = format!(
            "; RAR5 set SFV\r\n\
             nr.part1.rar {:08x}\r\n\
             nr.part2.rar {:08x}\r\n\
             nr.part3.rar {:08x}\r\n\
             nr.part4.rar {:08x}\r\n",
            crc32fast::hash(&v1),
            crc32fast::hash(&v2),
            crc32fast::hash(&v3),
            crc32fast::hash(&v4),
        )
        .into_bytes();

        for pp_level in [
            PostProcessLevel::Repair,
            PostProcessLevel::Unpack,
            PostProcessLevel::Delete,
        ] {
            let pp_tag = match pp_level {
                PostProcessLevel::Repair => "repair",
                PostProcessLevel::Unpack => "unpack",
                PostProcessLevel::Delete => "delete",
                _ => unreachable!(),
            };
            let tag = format!("v_miss2sfv_{pp_tag}");

            let tmp = tempfile::tempdir().unwrap();
            let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
                &tag,
                &[
                    ("nr.part1.rar", v1.as_slice(), 4096),
                    ("nr.part2.rar", v2.as_slice(), 4096),
                    ("nr.part2.rar", v2.as_slice(), 4096),
                    ("nr.part3.rar", v3.as_slice(), 4096),
                    ("nr.part4.rar", v4.as_slice(), 4096),
                    ("nr.sfv", nr_sfv.as_slice(), 4096),
                    ("nr.sfv", nr_sfv.as_slice(), 4096),
                ],
            );
            assert!(
                file_mids[1].len() >= 3,
                "{tag}: expected >= 3 segments in primary nr.part2.rar"
            );
            for mid in &file_mids[1] {
                assert!(
                    bodies.remove(mid).is_some(),
                    "{tag}: missing expected segment {mid} for primary nr.part2.rar"
                );
            }

            let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
            let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
            cfg.direct_unpack = false;
            cfg.sfv_check = true;
            let engine = NzbEngine::new(cfg).unwrap();
            let nzo_id = engine
                .add_nzb_bytes(
                    &format!("{tag}.nzb"),
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("Case_{tag}")),
                        pp: Some(pp_level),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .nzo_ids[0]
                .clone();

            engine.run_until_idle().await.unwrap();
            let done = engine.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(
                done.status,
                JobStatus::Completed,
                "{tag}: expected Completed with absent primary + duplicate SFV: fail={:?}, stage_log={:?}",
                done.fail_message,
                done.stage_log
            );
            assert!(
                done.fail_message.is_empty(),
                "{tag}: unexpected fail_message: {:?}",
                done.fail_message
            );
            assert!(done.published, "{tag}: completed job must be published");
            let final_dir = done.final_dir.unwrap();

            let entries: Vec<PathBuf> = std::fs::read_dir(&final_dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .collect();
            let bin_files: Vec<&PathBuf> = entries
                .iter()
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
                .collect();
            let mut published_rars: Vec<String> = entries
                .iter()
                .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                .filter(|name| name.ends_with(".rar"))
                .collect();
            published_rars.sort();

            assert!(
                !final_dir.join("nr.part2.1.rar").exists(),
                "{tag}: published dir must NOT contain stray nr.part2.1.rar"
            );

            match pp_level {
                PostProcessLevel::Repair => {
                    assert!(
                        bin_files.is_empty(),
                        "{tag}: pp=Repair must not unpack .bin files, got {bin_files:?}"
                    );
                    assert_eq!(
                        published_rars,
                        vec![
                            "nr.part1.rar",
                            "nr.part2.rar",
                            "nr.part3.rar",
                            "nr.part4.rar",
                        ],
                        "{tag}: pp=Repair must publish only the 4 canonical RAR volumes"
                    );
                    for (vol_name, expected_bytes) in [
                        ("nr.part1.rar", &v1),
                        ("nr.part2.rar", &v2),
                        ("nr.part3.rar", &v3),
                        ("nr.part4.rar", &v4),
                    ] {
                        assert_eq!(
                            std::fs::read(final_dir.join(vol_name)).unwrap(),
                            *expected_bytes,
                            "{tag}: published {vol_name} must match intact original byte-for-byte"
                        );
                    }
                }
                PostProcessLevel::Unpack => {
                    assert_eq!(
                        bin_files.len(),
                        1,
                        "{tag}: expected 1 extracted .bin file in {final_dir:?}, got {entries:?}"
                    );
                    assert_eq!(
                        std::fs::read(bin_files[0]).unwrap(),
                        payload,
                        "{tag}: extracted payload must be byte-exact"
                    );
                    assert_eq!(
                        published_rars,
                        vec![
                            "nr.part1.rar",
                            "nr.part2.rar",
                            "nr.part3.rar",
                            "nr.part4.rar",
                        ],
                        "{tag}: pp=Unpack must publish only the 4 canonical RAR volumes"
                    );
                    for (vol_name, expected_bytes) in [
                        ("nr.part1.rar", &v1),
                        ("nr.part2.rar", &v2),
                        ("nr.part3.rar", &v3),
                        ("nr.part4.rar", &v4),
                    ] {
                        assert_eq!(
                            std::fs::read(final_dir.join(vol_name)).unwrap(),
                            *expected_bytes,
                            "{tag}: published {vol_name} must match intact original byte-for-byte"
                        );
                    }
                }
                PostProcessLevel::Delete => {
                    assert_eq!(
                        bin_files.len(),
                        1,
                        "{tag}: expected 1 extracted .bin file in {final_dir:?}, got {entries:?}"
                    );
                    assert_eq!(
                        std::fs::read(bin_files[0]).unwrap(),
                        payload,
                        "{tag}: extracted payload must be byte-exact"
                    );
                    assert!(
                        published_rars.is_empty(),
                        "{tag}: pp=Delete must remove all .rar files, got {published_rars:?}"
                    );
                }
                _ => unreachable!(),
            }
            srv.abort();
        }
    }

    // F1 negative control: conflicting CRCs for `x.bin` across `a.sfv` (right CRC) and `b.sfv`
    // (wrong CRC) MUST FAIL with SFV error and publish nothing.
    {
        let tag = "f1_conflicting_sfv_crcs_fails";
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, bodies, _file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("x.bin", x_data.as_slice(), 4096),
                ("a.sfv", sfv_x.as_slice(), 4096),
                ("b.sfv", sfv_x_wrong.as_slice(), 4096),
            ],
        );

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Failed,
            "{tag}: conflicting SFV CRCs must FAIL: stage_log={:?}",
            done.stage_log
        );
        assert!(
            done.fail_message.contains("SFV"),
            "{tag}: fail_message must mention SFV, got {:?}",
            done.fail_message
        );
        assert!(!done.published, "{tag}: failed job must not be published");
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{tag}: complete_dir must remain empty on failed job"
        );
        srv.abort();
    }

    // F3 (`o_cd` & `o_cdr`): NZB delivers two distinct files both named `x.bin` (`t1` and `t2`,
    // auto-deduped to `x.bin` and `x.1.bin`) + `release.sfv` listing `CD1\x.bin <crc(t1)>` and
    // `CD2\x.bin <crc(t2)>` in both orderings -> Completed with both files byte-exact.
    let t1 = test_deterministic_payload(0x5346_1903, 8 * 1024);
    let t2 = test_deterministic_payload(0x5346_1904, 8 * 1024);
    let t1_crc = crc32fast::hash(&t1);
    let t2_crc = crc32fast::hash(&t2);
    assert_ne!(t1, t2);
    assert_ne!(t1_crc, t2_crc);

    let sfv_cd =
        format!("; Multi-CD SFV\r\nCD1\\x.bin {t1_crc:08x}\r\nCD2\\x.bin {t2_crc:08x}\r\n")
            .into_bytes();

    for (tag, first_bytes, second_bytes) in [
        ("o_cd", t1.as_slice(), t2.as_slice()),
        ("o_cdr", t2.as_slice(), t1.as_slice()),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, bodies, _file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("x.bin", first_bytes, 4096),
                ("x.bin", second_bytes, 4096),
                ("release.sfv", sfv_cd.as_slice(), 4096),
            ],
        );

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: expected Completed for flattened multi-CD subpaths: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(
            done.fail_message.is_empty(),
            "{tag}: unexpected fail_message: {:?}",
            done.fail_message
        );
        assert!(done.published, "{tag}: completed job must be published");
        assert!(
            done.stage_log.iter().any(|s| {
                s.name == "Verify" && s.actions.iter().any(|a| a.contains("SFV verified"))
            }),
            "{tag}: expected Verify stage containing SFV verified, got {:?}",
            done.stage_log
        );
        let final_dir = done.final_dir.unwrap();
        assert_eq!(
            std::fs::read(final_dir.join("x.bin")).unwrap(),
            first_bytes,
            "{tag}: published x.bin must match byte-for-byte"
        );
        assert_eq!(
            std::fs::read(final_dir.join("x.1.bin")).unwrap(),
            second_bytes,
            "{tag}: published x.1.bin must match byte-for-byte"
        );
        srv.abort();
    }

    // F3 negative control: NZB delivers ONLY ONE `x.bin` (`t1`) + `release.sfv` listing both
    // `CD1\x.bin <crc(t1)>` and `CD2\x.bin <crc(t1)>` (missing second copy with same CRC) -> MUST
    // FAIL with SFV error and publish nothing.
    {
        let tag = "f3_cd_missing_second_copy_same_crc_fails";
        let sfv_cd_same_crc = format!(
            "; Multi-CD same CRC\r\nCD1\\x.bin {t1_crc:08x}\r\nCD2\\x.bin {t1_crc:08x}\r\n"
        )
        .into_bytes();

        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, bodies, _file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("x.bin", t1.as_slice(), 4096),
                ("release.sfv", sfv_cd_same_crc.as_slice(), 4096),
            ],
        );

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Failed,
            "{tag}: missing second CD copy with same CRC must FAIL: stage_log={:?}",
            done.stage_log
        );
        assert!(
            done.fail_message.contains("SFV"),
            "{tag}: fail_message must mention SFV, got {:?}",
            done.fail_message
        );
        assert!(!done.published, "{tag}: failed job must not be published");
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{tag}: complete_dir must remain empty on failed job"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_sfv_absent_primary_and_all_zero_verified_primary_recovery_f2_f2b() {
    use nzbrush_core::archive::create_rar5_volumes;

    // F2 (`v_dm_miss`): non-archive `x.bin` posted twice (8 segments each); ALL 8/8 segments of
    // primary `x.bin` return 430 (absent on disk), `x.1.bin` intact + `x.sfv` listing `x.bin <crc>`
    // -> Completed at Repair, Unpack, and Delete with canonical `x.bin` byte-exact and NO `x.1.bin`.
    let x_data = test_deterministic_payload(0x5346_1911, 32 * 1024);
    let x_crc = crc32fast::hash(&x_data);
    let x_sfv = format!("; Non-archive SFV\r\nx.bin {x_crc:08x}\r\n").into_bytes();

    for pp_level in [
        PostProcessLevel::Repair,
        PostProcessLevel::Unpack,
        PostProcessLevel::Delete,
    ] {
        let pp_tag = match pp_level {
            PostProcessLevel::Repair => "repair",
            PostProcessLevel::Unpack => "unpack",
            PostProcessLevel::Delete => "delete",
            _ => unreachable!(),
        };
        let tag = format!("v_dm_miss_{pp_tag}");

        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            &tag,
            &[
                ("x.bin", x_data.as_slice(), 4096),
                ("x.bin", x_data.as_slice(), 4096),
                ("x.sfv", x_sfv.as_slice(), 4096),
            ],
        );
        assert_eq!(file_mids[0].len(), 8);
        assert_eq!(file_mids[1].len(), 8);
        for mid in &file_mids[0] {
            assert!(
                bodies.remove(mid).is_some(),
                "{tag}: missing expected segment {mid} for primary x.bin"
            );
        }

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(pp_level),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: expected Completed via SFV absent-primary sibling recovery: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(
            done.fail_message.is_empty(),
            "{tag}: unexpected fail_message: {:?}",
            done.fail_message
        );
        assert!(done.published, "{tag}: completed job must be published");
        let final_dir = done.final_dir.unwrap();
        assert_eq!(
            std::fs::read(final_dir.join("x.bin")).unwrap(),
            x_data,
            "{tag}: published canonical x.bin must match byte-for-byte"
        );
        assert!(
            !final_dir.join("x.1.bin").exists(),
            "{tag}: published dir must NOT contain stray x.1.bin"
        );
        srv.abort();
    }

    // F2 negative (`o_dm_miss_nosfv`): same absent primary `x.bin` + intact `x.1.bin` WITHOUT
    // `x.sfv` (and no PAR2) at `pp=Delete` -> MUST FAIL and publish nothing.
    {
        let tag = "o_dm_miss_nosfv";
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            tag,
            &[
                ("x.bin", x_data.as_slice(), 4096),
                ("x.bin", x_data.as_slice(), 4096),
            ],
        );
        assert_eq!(file_mids[0].len(), 8);
        assert_eq!(file_mids[1].len(), 8);
        for mid in &file_mids[0] {
            assert!(
                bodies.remove(mid).is_some(),
                "{tag}: missing expected segment {mid} for primary x.bin"
            );
        }

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Failed,
            "{tag}: absent primary without SFV/PAR2 must FAIL: stage_log={:?}",
            done.stage_log
        );
        assert!(
            !done.fail_message.is_empty(),
            "{tag}: failed job must record a fail_message"
        );
        assert!(!done.published, "{tag}: failed job must not be published");
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{tag}: complete_dir must remain empty on failed job"
        );
        srv.abort();
    }

    // F2 (`v_miss`, `v_case_miss`, `v_sub_miss`): 4-vol RAR5 with ALL segments of primary
    // `nr.part2.rar` returning 430 (absent on disk), `nr.part2.1.rar` intact + `nr.sfv` listing
    // `nr.part2.rar` / `NR.PART2.RAR` / `sub\nr.part2.rar` -> Completed across Repair/Unpack/Delete
    // with direct_unpack off and on.
    {
        let tmp_src = tempfile::tempdir().unwrap();
        let src_dir = tmp_src.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();

        let payload = test_deterministic_payload(0x5346_1912, 64 * 1024);
        let vol_names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &src_dir,
            &vol_names,
            false,
            None,
        )
        .unwrap();
        let v1 = std::fs::read(&vols[0]).unwrap();
        let v2 = std::fs::read(&vols[1]).unwrap();
        let v3 = std::fs::read(&vols[2]).unwrap();
        let v4 = std::fs::read(&vols[3]).unwrap();
        let c1 = crc32fast::hash(&v1);
        let c2 = crc32fast::hash(&v2);
        let c3 = crc32fast::hash(&v3);
        let c4 = crc32fast::hash(&v4);

        let sfv_miss = format!(
            "; RAR5 exact SFV\r\n\
             nr.part1.rar {c1:08x}\r\n\
             nr.part2.rar {c2:08x}\r\n\
             nr.part3.rar {c3:08x}\r\n\
             nr.part4.rar {c4:08x}\r\n"
        )
        .into_bytes();
        let sfv_case_miss = format!(
            "; RAR5 uppercase SFV\r\n\
             NR.PART1.RAR {c1:08x}\r\n\
             NR.PART2.RAR {c2:08x}\r\n\
             NR.PART3.RAR {c3:08x}\r\n\
             NR.PART4.RAR {c4:08x}\r\n"
        )
        .into_bytes();
        let sfv_sub_miss = format!(
            "; RAR5 subpath SFV\r\n\
             sub\\nr.part1.rar {c1:08x}\r\n\
             sub\\nr.part2.rar {c2:08x}\r\n\
             sub\\nr.part3.rar {c3:08x}\r\n\
             sub\\nr.part4.rar {c4:08x}\r\n"
        )
        .into_bytes();

        for (sfv_tag, sfv_bytes) in [
            ("v_miss", sfv_miss.as_slice()),
            ("v_case_miss", sfv_case_miss.as_slice()),
            ("v_sub_miss", sfv_sub_miss.as_slice()),
        ] {
            for pp_level in [
                PostProcessLevel::Repair,
                PostProcessLevel::Unpack,
                PostProcessLevel::Delete,
            ] {
                for direct_unpack in [false, true] {
                    let pp_tag = match pp_level {
                        PostProcessLevel::Repair => "repair",
                        PostProcessLevel::Unpack => "unpack",
                        PostProcessLevel::Delete => "delete",
                        _ => unreachable!(),
                    };
                    let du_tag = if direct_unpack { "du_on" } else { "du_off" };
                    let tag = format!("{sfv_tag}_{pp_tag}_{du_tag}");

                    let tmp = tempfile::tempdir().unwrap();
                    let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
                        &tag,
                        &[
                            ("nr.part1.rar", v1.as_slice(), 4096),
                            ("nr.part2.rar", v2.as_slice(), 4096),
                            ("nr.part2.rar", v2.as_slice(), 4096),
                            ("nr.part3.rar", v3.as_slice(), 4096),
                            ("nr.part4.rar", v4.as_slice(), 4096),
                            ("nr.sfv", sfv_bytes, 4096),
                        ],
                    );
                    assert!(
                        file_mids[1].len() >= 3,
                        "{tag}: expected >= 3 segments in primary nr.part2.rar"
                    );
                    for mid in &file_mids[1] {
                        assert!(
                            bodies.remove(mid).is_some(),
                            "{tag}: missing expected segment {mid} for primary nr.part2.rar"
                        );
                    }

                    let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
                    let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
                    cfg.direct_unpack = direct_unpack;
                    cfg.sfv_check = true;
                    let engine = NzbEngine::new(cfg).unwrap();
                    let nzo_id = engine
                        .add_nzb_bytes(
                            &format!("{tag}.nzb"),
                            nzb_xml.as_bytes(),
                            AddJobOptions {
                                name: Some(format!("Case_{tag}")),
                                pp: Some(pp_level),
                                ..Default::default()
                            },
                        )
                        .await
                        .unwrap()
                        .nzo_ids[0]
                        .clone();

                    engine.run_until_idle().await.unwrap();
                    let done = engine.get_job(&nzo_id).unwrap().unwrap();
                    assert_eq!(
                        done.status,
                        JobStatus::Completed,
                        "{tag}: expected Completed via SFV absent-primary RAR recovery: fail={:?}, stage_log={:?}",
                        done.fail_message,
                        done.stage_log
                    );
                    assert!(
                        done.fail_message.is_empty(),
                        "{tag}: unexpected fail_message: {:?}",
                        done.fail_message
                    );
                    assert!(done.published, "{tag}: completed job must be published");
                    let final_dir = done.final_dir.unwrap();

                    let entries: Vec<PathBuf> = std::fs::read_dir(&final_dir)
                        .unwrap()
                        .map(|e| e.unwrap().path())
                        .collect();
                    let bin_files: Vec<&PathBuf> = entries
                        .iter()
                        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
                        .collect();
                    let mut published_rars: Vec<String> = entries
                        .iter()
                        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                        .filter(|name| name.ends_with(".rar"))
                        .collect();
                    published_rars.sort();

                    assert!(
                        !final_dir.join("nr.part2.1.rar").exists(),
                        "{tag}: published dir must NOT contain stray nr.part2.1.rar"
                    );

                    match pp_level {
                        PostProcessLevel::Repair => {
                            assert!(
                                bin_files.is_empty(),
                                "{tag}: pp=Repair must not unpack .bin files, got {bin_files:?}"
                            );
                            assert_eq!(
                                published_rars,
                                vec![
                                    "nr.part1.rar",
                                    "nr.part2.rar",
                                    "nr.part3.rar",
                                    "nr.part4.rar",
                                ],
                                "{tag}: pp=Repair must publish only the 4 canonical RAR volumes"
                            );
                            for (vol_name, expected_bytes) in [
                                ("nr.part1.rar", &v1),
                                ("nr.part2.rar", &v2),
                                ("nr.part3.rar", &v3),
                                ("nr.part4.rar", &v4),
                            ] {
                                assert_eq!(
                                    std::fs::read(final_dir.join(vol_name)).unwrap(),
                                    *expected_bytes,
                                    "{tag}: published {vol_name} must match intact original byte-for-byte"
                                );
                            }
                        }
                        PostProcessLevel::Unpack => {
                            assert_eq!(
                                bin_files.len(),
                                1,
                                "{tag}: expected 1 extracted .bin file in {final_dir:?}, got {entries:?}"
                            );
                            assert_eq!(
                                std::fs::read(bin_files[0]).unwrap(),
                                payload,
                                "{tag}: extracted payload must be byte-exact"
                            );
                            assert_eq!(
                                published_rars,
                                vec![
                                    "nr.part1.rar",
                                    "nr.part2.rar",
                                    "nr.part3.rar",
                                    "nr.part4.rar",
                                ],
                                "{tag}: pp=Unpack must publish only the 4 canonical RAR volumes"
                            );
                            for (vol_name, expected_bytes) in [
                                ("nr.part1.rar", &v1),
                                ("nr.part2.rar", &v2),
                                ("nr.part3.rar", &v3),
                                ("nr.part4.rar", &v4),
                            ] {
                                assert_eq!(
                                    std::fs::read(final_dir.join(vol_name)).unwrap(),
                                    *expected_bytes,
                                    "{tag}: published {vol_name} must match intact original byte-for-byte"
                                );
                            }
                        }
                        PostProcessLevel::Delete => {
                            assert_eq!(
                                bin_files.len(),
                                1,
                                "{tag}: expected 1 extracted .bin file in {final_dir:?}, got {entries:?}"
                            );
                            assert_eq!(
                                std::fs::read(bin_files[0]).unwrap(),
                                payload,
                                "{tag}: extracted payload must be byte-exact"
                            );
                            assert!(
                                published_rars.is_empty(),
                                "{tag}: pp=Delete must remove all .rar files, got {published_rars:?}"
                            );
                        }
                        _ => unreachable!(),
                    }
                    srv.abort();
                }
            }
        }
    }

    // F2b (`x_zz0` & `x_zz1`): 8-segment `x.bin` whose first 4 segments (0..16 KiB) are ALL ZERO
    // bytes and last 4 segments (16..32 KiB) are non-zero, posted twice + `x.sfv` listing
    // `x.bin <crc>`. When primary `x.bin` drops segs 4..7 (`x_zz0`) or segs 3..7 (`x_zz1`), all
    // verified segments on disk are all-zero yet match SFV-verified `x.1.bin` -> Completed with
    // canonical `x.bin` byte-exact and NO `x.1.bin`.
    let mut zz_data = vec![0u8; 32 * 1024];
    let zz_tail = test_deterministic_payload(0x5346_192b, 16 * 1024);
    assert!(zz_tail.iter().any(|&b| b != 0));
    zz_data[16 * 1024..].copy_from_slice(&zz_tail);
    let zz_crc = crc32fast::hash(&zz_data);
    let zz_sfv = format!("; Zero-prefix SFV\r\nx.bin {zz_crc:08x}\r\n").into_bytes();

    for (case_tag, drop_range) in [("x_zz0", 4..8), ("x_zz1", 3..8)] {
        for pp_level in [PostProcessLevel::Repair, PostProcessLevel::Delete] {
            let pp_tag = match pp_level {
                PostProcessLevel::Repair => "repair",
                PostProcessLevel::Delete => "delete",
                _ => unreachable!(),
            };
            let tag = format!("{case_tag}_{pp_tag}");

            let tmp = tempfile::tempdir().unwrap();
            let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
                &tag,
                &[
                    ("x.bin", zz_data.as_slice(), 4096),
                    ("x.bin", zz_data.as_slice(), 4096),
                    ("x.sfv", zz_sfv.as_slice(), 4096),
                ],
            );
            assert_eq!(file_mids[0].len(), 8);
            assert_eq!(file_mids[1].len(), 8);
            for sidx in drop_range.clone() {
                assert!(
                    bodies.remove(&file_mids[0][sidx]).is_some(),
                    "{tag}: missing expected segment (0, {sidx})"
                );
            }

            let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
            let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
            cfg.sfv_check = true;
            let engine = NzbEngine::new(cfg).unwrap();
            let nzo_id = engine
                .add_nzb_bytes(
                    &format!("{tag}.nzb"),
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("Case_{tag}")),
                        pp: Some(pp_level),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .nzo_ids[0]
                .clone();

            engine.run_until_idle().await.unwrap();
            let done = engine.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(
                done.status,
                JobStatus::Completed,
                "{tag}: expected Completed via SFV all-zero verified primary recovery: fail={:?}, stage_log={:?}",
                done.fail_message,
                done.stage_log
            );
            assert!(
                done.fail_message.is_empty(),
                "{tag}: unexpected fail_message: {:?}",
                done.fail_message
            );
            assert!(done.published, "{tag}: completed job must be published");
            let final_dir = done.final_dir.unwrap();
            assert_eq!(
                std::fs::read(final_dir.join("x.bin")).unwrap(),
                zz_data,
                "{tag}: published canonical x.bin must match byte-for-byte"
            );
            assert!(
                !final_dir.join("x.1.bin").exists(),
                "{tag}: published dir must NOT contain stray x.1.bin"
            );
            srv.abort();
        }
    }

    // F2b negative control (`o_zab0_nosfv`): same `x_zz0` layout (primary drops segs 4..7,
    // `x.1.bin` intact) WITHOUT `x.sfv` -> MUST FAIL and publish nothing.
    for pp_level in [PostProcessLevel::Repair, PostProcessLevel::Delete] {
        let pp_tag = match pp_level {
            PostProcessLevel::Repair => "repair",
            PostProcessLevel::Delete => "delete",
            _ => unreachable!(),
        };
        let tag = format!("o_zab0_nosfv_{pp_tag}");

        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            &tag,
            &[
                ("x.bin", zz_data.as_slice(), 4096),
                ("x.bin", zz_data.as_slice(), 4096),
            ],
        );
        assert_eq!(file_mids[0].len(), 8);
        assert_eq!(file_mids[1].len(), 8);
        for (sidx, mid) in file_mids[0].iter().enumerate().skip(4) {
            assert!(
                bodies.remove(mid).is_some(),
                "{tag}: missing expected segment (0, {sidx})"
            );
        }

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(pp_level),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Failed,
            "{tag}: all-zero verified primary without SFV must FAIL: stage_log={:?}",
            done.stage_log
        );
        assert!(
            !done.fail_message.is_empty(),
            "{tag}: failed job must record a fail_message"
        );
        assert!(!done.published, "{tag}: failed job must not be published");
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{tag}: complete_dir must remain empty on failed job"
        );
        srv.abort();
    }

    // F2b negative control (`w_zab_mismatch_with_sfv`): primary `x.bin` drops segs 4..7 and has
    // different bytes in verified segment 0 than `x.1.bin`, plus `x.sfv` matching `x.1.bin` ->
    // MUST FAIL and publish nothing.
    {
        let mut zz_primary_mismatch = zz_data.clone();
        zz_primary_mismatch[128] = 0x5a;
        assert_ne!(&zz_primary_mismatch[..4096], &zz_data[..4096]);
        assert_ne!(crc32fast::hash(&zz_primary_mismatch), zz_crc);

        for pp_level in [PostProcessLevel::Repair, PostProcessLevel::Delete] {
            let pp_tag = match pp_level {
                PostProcessLevel::Repair => "repair",
                PostProcessLevel::Delete => "delete",
                _ => unreachable!(),
            };
            let tag = format!("w_zab_mismatch_with_sfv_{pp_tag}");

            let tmp = tempfile::tempdir().unwrap();
            let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
                &tag,
                &[
                    ("x.bin", zz_primary_mismatch.as_slice(), 4096),
                    ("x.bin", zz_data.as_slice(), 4096),
                    ("x.sfv", zz_sfv.as_slice(), 4096),
                ],
            );
            assert_eq!(file_mids[0].len(), 8);
            assert_eq!(file_mids[1].len(), 8);
            for (sidx, mid) in file_mids[0].iter().enumerate().skip(4) {
                assert!(
                    bodies.remove(mid).is_some(),
                    "{tag}: missing expected segment (0, {sidx})"
                );
            }

            let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
            let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
            cfg.sfv_check = true;
            let complete_dir = cfg.complete_dir.clone();
            let engine = NzbEngine::new(cfg).unwrap();
            let nzo_id = engine
                .add_nzb_bytes(
                    &format!("{tag}.nzb"),
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("Case_{tag}")),
                        pp: Some(pp_level),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .nzo_ids[0]
                .clone();

            engine.run_until_idle().await.unwrap();
            let done = engine.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(
                done.status,
                JobStatus::Failed,
                "{tag}: primary with mismatched verified segment 0 must FAIL even with matching SFV sibling: stage_log={:?}",
                done.stage_log
            );
            assert!(
                !done.fail_message.is_empty(),
                "{tag}: failed job must record a fail_message"
            );
            assert!(!done.published, "{tag}: failed job must not be published");
            assert!(
                !complete_dir.exists()
                    || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
                "{tag}: complete_dir must remain empty on failed job"
            );
            srv.abort();
        }
    }
}

#[tokio::test]
async fn test_sfv_round19_p2_1_rar5_rr_zero_hole_drop_and_omit() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::rar_recovery::append_rar5_recovery_record;

    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // 64 KiB payload with a 32 KiB all-zero interior region so a 4096-byte segment falls cleanly
    // inside all-zero bytes in the stored RAR5 volume.
    let mut payload = vec![0u8; 64 * 1024];
    payload[..16 * 1024].copy_from_slice(&test_deterministic_payload(0x5231_9001, 16 * 1024));
    payload[48 * 1024..].copy_from_slice(&test_deterministic_payload(0x5231_9002, 16 * 1024));

    let vols = create_rar5_volumes(
        &[("zpayload.bin", payload.as_slice())],
        &src_dir,
        &["rr.rar".to_string()],
        false,
        None,
    )
    .unwrap();
    append_rar5_recovery_record(&vols[0], 6).unwrap();
    let rr_bytes = std::fs::read(&vols[0]).unwrap();
    let rr_crc = crc32fast::hash(&rr_bytes);
    let rr_sfv = format!("; RAR5 RR SFV\r\nrr.rar {rr_crc:08x}\r\n").into_bytes();

    let seg_sz = 4096usize;
    let num_segs = rr_bytes.len().div_ceil(seg_sz);
    let zero_seg_idx = (1..(num_segs - 1))
        .find(|&sidx| {
            let start = sidx * seg_sz;
            let end = ((sidx + 1) * seg_sz).min(rr_bytes.len());
            rr_bytes[start..end].iter().all(|&b| b == 0)
        })
        .expect("expected an interior all-zero 4096-byte segment in stored RAR5-RR volume");

    // `y_zrr_drop` (missing 430 segment in zero-padding zone) and `y_zrr_omit` (segment omitted
    // from NZB XML completely) across `PostProcessLevel::Unpack` and `PostProcessLevel::Delete`.
    for (mode_tag, omit_from_nzb) in [("y_zrr_drop", false), ("y_zrr_omit", true)] {
        for pp_level in [PostProcessLevel::Unpack, PostProcessLevel::Delete] {
            let pp_tag = match pp_level {
                PostProcessLevel::Unpack => "unpack",
                PostProcessLevel::Delete => "delete",
                _ => unreachable!(),
            };
            let tag = format!("{mode_tag}_{pp_tag}");

            let tmp = tempfile::tempdir().unwrap();
            let (mut nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
                &tag,
                &[
                    ("rr.rar", rr_bytes.as_slice(), seg_sz),
                    ("rr.sfv", rr_sfv.as_slice(), seg_sz),
                ],
            );
            let target_mid = file_mids[0][zero_seg_idx].clone();
            assert!(
                bodies.remove(&target_mid).is_some(),
                "{tag}: missing expected segment {target_mid}"
            );
            if omit_from_nzb {
                let raw_mid = target_mid
                    .strip_prefix('<')
                    .and_then(|s| s.strip_suffix('>'))
                    .unwrap();
                let marker = format!(">{raw_mid}</segment>");
                let filtered: Vec<&str> = nzb_xml
                    .lines()
                    .filter(|line| !line.contains(&marker))
                    .collect();
                assert_eq!(
                    filtered.len() + 1,
                    nzb_xml.lines().count(),
                    "{tag}: expected to omit exactly 1 segment line from NZB"
                );
                nzb_xml = filtered.join("\n");
            }

            let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
            let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
            cfg.direct_unpack = false;
            cfg.sfv_check = true;
            let engine = NzbEngine::new(cfg).unwrap();
            let nzo_id = engine
                .add_nzb_bytes(
                    &format!("{tag}.nzb"),
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("Case_{tag}")),
                        pp: Some(pp_level),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .nzo_ids[0]
                .clone();

            engine.run_until_idle().await.unwrap();
            let done = engine.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(
                done.status,
                JobStatus::Completed,
                "{tag}: RAR5-RR + SFV with zero-zone hole must Complete: fail={:?}, stage_log={:?}",
                done.fail_message,
                done.stage_log
            );
            assert!(
                done.fail_message.is_empty(),
                "{tag}: unexpected fail_message: {:?}",
                done.fail_message
            );
            assert!(done.published, "{tag}: completed job must be published");
            assert!(
                done.stage_log.iter().any(|s| {
                    s.name == "Verify" && s.actions.iter().any(|a| a.contains("SFV verified 1"))
                }),
                "{tag}: expected Verify stage confirming SFV verified 1 file, got {:?}",
                done.stage_log
            );
            let final_dir = done.final_dir.unwrap();
            let bin_files: Vec<PathBuf> = std::fs::read_dir(&final_dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
                .collect();
            assert_eq!(
                bin_files.len(),
                1,
                "{tag}: expected 1 extracted .bin file in {final_dir:?}, got {bin_files:?}"
            );
            assert_eq!(
                std::fs::read(&bin_files[0]).unwrap(),
                payload,
                "{tag}: extracted payload must be byte-exact"
            );
            if pp_level == PostProcessLevel::Delete {
                assert!(
                    !final_dir.join("rr.rar").exists(),
                    "{tag}: pp=Delete must remove rr.rar"
                );
            } else {
                assert_eq!(
                    std::fs::read(final_dir.join("rr.rar")).unwrap(),
                    rr_bytes,
                    "{tag}: pp=Unpack must preserve byte-exact rr.rar"
                );
            }
            srv.abort();
        }
    }
}

#[tokio::test]
async fn test_sfv_round19_p2_2_flat_and_subpath_multi_sfv_any_order() {
    use nzbrush_core::archive::create_rar5_volumes;

    let x_data = test_deterministic_payload(0x5231_9201, 12 * 1024);
    let y_data = test_deterministic_payload(0x5231_9202, 12 * 1024);
    let x_crc = crc32fast::hash(&x_data);
    let y_crc = crc32fast::hash(&y_data);

    // 1. `z_mcd` (multi-CD flat + subpath SFVs in BOTH filename orderings) across Repair & Delete.
    let sfv_cd1 = format!("x.bin {x_crc:08x}\r\n").into_bytes();
    let sfv_cd2 = format!("y.bin {y_crc:08x}\r\n").into_bytes();
    let sfv_rel_mcd = format!("CD1\\x.bin {x_crc:08x}\r\nCD2\\y.bin {y_crc:08x}\r\n").into_bytes();
    for (order_tag, rel_sfv_name) in [
        ("z_mcd_flat_first", "release.sfv"),
        ("z_mcd_sub_first", "00_release.sfv"),
    ] {
        for pp_level in [PostProcessLevel::Repair, PostProcessLevel::Delete] {
            let pp_tag = match pp_level {
                PostProcessLevel::Repair => "repair",
                PostProcessLevel::Delete => "delete",
                _ => unreachable!(),
            };
            let tag = format!("{order_tag}_{pp_tag}");
            let tmp = tempfile::tempdir().unwrap();
            let (nzb_xml, bodies, _mids) = build_multi_seg_nzb_fixture(
                &tag,
                &[
                    ("x.bin", x_data.as_slice(), 4096),
                    ("y.bin", y_data.as_slice(), 4096),
                    ("cd1.sfv", sfv_cd1.as_slice(), 4096),
                    ("cd2.sfv", sfv_cd2.as_slice(), 4096),
                    (rel_sfv_name, sfv_rel_mcd.as_slice(), 4096),
                ],
            );
            let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
            let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
            cfg.sfv_check = true;
            let engine = NzbEngine::new(cfg).unwrap();
            let nzo_id = engine
                .add_nzb_bytes(
                    &format!("{tag}.nzb"),
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("Case_{tag}")),
                        pp: Some(pp_level),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .nzo_ids[0]
                .clone();

            engine.run_until_idle().await.unwrap();
            let done = engine.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(
                done.status,
                JobStatus::Completed,
                "{tag}: expected Completed: fail={:?}, stage_log={:?}",
                done.fail_message,
                done.stage_log
            );
            assert!(done.fail_message.is_empty());
            assert!(done.published);
            let final_dir = done.final_dir.unwrap();
            assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_data);
            assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), y_data);
            srv.abort();
        }
    }

    // 2. `y_2form_x` and `y_2formr_x` (flat + subpath SFVs for `x.bin` in both orders).
    let sfv_sub_x = format!("CD1\\x.bin {x_crc:08x}\r\n").into_bytes();
    for (order_tag, s1_name, s1_bytes, s2_name, s2_bytes) in [
        (
            "y_2form_x",
            "a_flat.sfv",
            sfv_cd1.as_slice(),
            "z_sub.sfv",
            sfv_sub_x.as_slice(),
        ),
        (
            "y_2formr_x",
            "a_sub.sfv",
            sfv_sub_x.as_slice(),
            "z_flat.sfv",
            sfv_cd1.as_slice(),
        ),
    ] {
        for pp_level in [PostProcessLevel::Repair, PostProcessLevel::Delete] {
            let pp_tag = match pp_level {
                PostProcessLevel::Repair => "repair",
                PostProcessLevel::Delete => "delete",
                _ => unreachable!(),
            };
            let tag = format!("{order_tag}_{pp_tag}");
            let tmp = tempfile::tempdir().unwrap();
            let (nzb_xml, bodies, _mids) = build_multi_seg_nzb_fixture(
                &tag,
                &[
                    ("x.bin", x_data.as_slice(), 4096),
                    (s1_name, s1_bytes, 4096),
                    (s2_name, s2_bytes, 4096),
                ],
            );
            let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
            let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
            cfg.sfv_check = true;
            let engine = NzbEngine::new(cfg).unwrap();
            let nzo_id = engine
                .add_nzb_bytes(
                    &format!("{tag}.nzb"),
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("Case_{tag}")),
                        pp: Some(pp_level),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .nzo_ids[0]
                .clone();

            engine.run_until_idle().await.unwrap();
            let done = engine.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(
                done.status,
                JobStatus::Completed,
                "{tag}: expected Completed: fail={:?}, stage_log={:?}",
                done.fail_message,
                done.stage_log
            );
            assert!(done.fail_message.is_empty());
            assert!(done.published);
            let final_dir = done.final_dir.unwrap();
            assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_data);
            srv.abort();
        }
    }

    // 3. `y_2form_d2` and `z_2formr_d2`: 4-volume RAR5 where primary `nr.part2.rar` drops
    //    segment 1 while duplicate `nr.part2.1.rar` is intact, with BOTH flat & subpath SFVs in
    //    BOTH filename orders across Repair, Unpack, and Delete.
    {
        let tmp_src = tempfile::tempdir().unwrap();
        let src_dir = tmp_src.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();

        let payload = test_deterministic_payload(0x5231_9203, 64 * 1024);
        let vol_names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &src_dir,
            &vol_names,
            false,
            None,
        )
        .unwrap();
        let v1 = std::fs::read(&vols[0]).unwrap();
        let v2 = std::fs::read(&vols[1]).unwrap();
        let v3 = std::fs::read(&vols[2]).unwrap();
        let v4 = std::fs::read(&vols[3]).unwrap();
        let (c1, c2, c3, c4) = (
            crc32fast::hash(&v1),
            crc32fast::hash(&v2),
            crc32fast::hash(&v3),
            crc32fast::hash(&v4),
        );
        let flat_sfv = format!(
            "nr.part1.rar {c1:08x}\r\nnr.part2.rar {c2:08x}\r\nnr.part3.rar {c3:08x}\r\nnr.part4.rar {c4:08x}\r\n"
        )
        .into_bytes();
        let sub_sfv = format!(
            "sub\\nr.part1.rar {c1:08x}\r\nsub\\nr.part2.rar {c2:08x}\r\nsub\\nr.part3.rar {c3:08x}\r\nsub\\nr.part4.rar {c4:08x}\r\n"
        )
        .into_bytes();

        for (order_tag, s1_name, s1_bytes, s2_name, s2_bytes) in [
            (
                "y_2form_d2",
                "a_flat.sfv",
                flat_sfv.as_slice(),
                "z_sub.sfv",
                sub_sfv.as_slice(),
            ),
            (
                "z_2formr_d2",
                "a_sub.sfv",
                sub_sfv.as_slice(),
                "z_flat.sfv",
                flat_sfv.as_slice(),
            ),
        ] {
            for pp_level in [
                PostProcessLevel::Repair,
                PostProcessLevel::Unpack,
                PostProcessLevel::Delete,
            ] {
                let pp_tag = match pp_level {
                    PostProcessLevel::Repair => "repair",
                    PostProcessLevel::Unpack => "unpack",
                    PostProcessLevel::Delete => "delete",
                    _ => unreachable!(),
                };
                let tag = format!("{order_tag}_{pp_tag}");
                let tmp = tempfile::tempdir().unwrap();
                let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
                    &tag,
                    &[
                        ("nr.part1.rar", v1.as_slice(), 4096),
                        ("nr.part2.rar", v2.as_slice(), 4096),
                        ("nr.part2.rar", v2.as_slice(), 4096),
                        ("nr.part3.rar", v3.as_slice(), 4096),
                        ("nr.part4.rar", v4.as_slice(), 4096),
                        (s1_name, s1_bytes, 4096),
                        (s2_name, s2_bytes, 4096),
                    ],
                );
                assert!(file_mids[1].len() >= 3);
                // Drop middle segment of primary `nr.part2.rar` so it is damaged/incomplete on disk.
                assert!(bodies.remove(&file_mids[1][1]).is_some());

                let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
                let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
                cfg.direct_unpack = false;
                cfg.sfv_check = true;
                let engine = NzbEngine::new(cfg).unwrap();
                let nzo_id = engine
                    .add_nzb_bytes(
                        &format!("{tag}.nzb"),
                        nzb_xml.as_bytes(),
                        AddJobOptions {
                            name: Some(format!("Case_{tag}")),
                            pp: Some(pp_level),
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap()
                    .nzo_ids[0]
                    .clone();

                engine.run_until_idle().await.unwrap();
                let done = engine.get_job(&nzo_id).unwrap().unwrap();
                assert_eq!(
                    done.status,
                    JobStatus::Completed,
                    "{tag}: expected Completed: fail={:?}, stage_log={:?}",
                    done.fail_message,
                    done.stage_log
                );
                assert!(done.fail_message.is_empty());
                assert!(done.published);
                let final_dir = done.final_dir.unwrap();
                assert!(
                    !final_dir.join("nr.part2.1.rar").exists(),
                    "{tag}: published dir must NOT contain stray nr.part2.1.rar"
                );
                let entries: Vec<PathBuf> = std::fs::read_dir(&final_dir)
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .collect();
                let bin_files: Vec<&PathBuf> = entries
                    .iter()
                    .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
                    .collect();
                let mut published_rars: Vec<String> = entries
                    .iter()
                    .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                    .filter(|name| name.ends_with(".rar"))
                    .collect();
                published_rars.sort();
                match pp_level {
                    PostProcessLevel::Repair => {
                        assert!(
                            bin_files.is_empty(),
                            "{tag}: pp=Repair must not unpack .bin files, got {bin_files:?}"
                        );
                        assert_eq!(
                            published_rars,
                            vec![
                                "nr.part1.rar",
                                "nr.part2.rar",
                                "nr.part3.rar",
                                "nr.part4.rar"
                            ]
                        );
                        for (name, expected) in [
                            ("nr.part1.rar", &v1),
                            ("nr.part2.rar", &v2),
                            ("nr.part3.rar", &v3),
                            ("nr.part4.rar", &v4),
                        ] {
                            assert_eq!(std::fs::read(final_dir.join(name)).unwrap(), *expected);
                        }
                    }
                    PostProcessLevel::Unpack => {
                        assert_eq!(
                            bin_files.len(),
                            1,
                            "{tag}: expected 1 extracted .bin file in {final_dir:?}, got {entries:?}"
                        );
                        assert_eq!(std::fs::read(bin_files[0]).unwrap(), payload);
                        assert_eq!(
                            published_rars,
                            vec![
                                "nr.part1.rar",
                                "nr.part2.rar",
                                "nr.part3.rar",
                                "nr.part4.rar"
                            ]
                        );
                        for (name, expected) in [
                            ("nr.part1.rar", &v1),
                            ("nr.part2.rar", &v2),
                            ("nr.part3.rar", &v3),
                            ("nr.part4.rar", &v4),
                        ] {
                            assert_eq!(std::fs::read(final_dir.join(name)).unwrap(), *expected);
                        }
                    }
                    PostProcessLevel::Delete => {
                        assert_eq!(
                            bin_files.len(),
                            1,
                            "{tag}: expected 1 extracted .bin file in {final_dir:?}, got {entries:?}"
                        );
                        assert_eq!(std::fs::read(bin_files[0]).unwrap(), payload);
                        assert!(published_rars.is_empty());
                    }
                    _ => unreachable!(),
                }
                srv.abort();
            }
        }
    }

    // 4. Negative `z_mcd_missing_cd2_same_crc`: `cd1.sfv` has `x.bin`, `release.sfv` has
    //    `CD1\x.bin` AND `CD2\x.bin` with IDENTICAL CRC, only 1 `x.bin` on disk -> MUST FAIL
    //    in BOTH SFV filename orderings and publish nothing.
    let sfv_rel_same_crc =
        format!("CD1\\x.bin {x_crc:08x}\r\nCD2\\x.bin {x_crc:08x}\r\n").into_bytes();
    for (order_tag, cd1_name, rel_name) in [
        (
            "z_mcd_missing_cd2_same_crc_flat_first",
            "a_cd1.sfv",
            "z_release.sfv",
        ),
        (
            "z_mcd_missing_cd2_same_crc_sub_first",
            "z_cd1.sfv",
            "a_release.sfv",
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, bodies, _mids) = build_multi_seg_nzb_fixture(
            order_tag,
            &[
                ("x.bin", x_data.as_slice(), 4096),
                (cd1_name, sfv_cd1.as_slice(), 4096),
                (rel_name, sfv_rel_same_crc.as_slice(), 4096),
            ],
        );
        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let complete_dir = cfg.complete_dir.clone();
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{order_tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{order_tag}")),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Failed,
            "{order_tag}: missing CD2\\x.bin with same CRC must FAIL: stage_log={:?}",
            done.stage_log
        );
        assert!(
            done.fail_message.contains("SFV target missing: CD2\\x.bin"),
            "{order_tag}: unexpected fail_message: {:?}",
            done.fail_message
        );
        assert!(!done.published);
        assert!(
            !complete_dir.exists() || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
            "{order_tag}: complete_dir must remain empty on failed job"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_sfv_round19_p3_bad_yenc_file_crc_with_valid_pcrc32() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::rar_recovery::append_rar5_recovery_record;
    use nzbrush_core::yenc::encode_yenc;

    // Helper: overwrite one segment's yEnc body with valid `pcrc32=` and a caller-supplied `crc32=`.
    let make_custom_file_crc_yenc =
        |raw: &[u8], fname: &str, seg_sz: usize, sidx: usize, file_crc: Option<u32>| -> Vec<u8> {
            let num_segs = raw.len().div_ceil(seg_sz).max(1);
            let start = sidx * seg_sz;
            let end = ((sidx + 1) * seg_sz).min(raw.len());
            let chunk = &raw[start..end];
            encode_yenc(
                chunk,
                fname,
                128,
                Some((
                    (sidx + 1) as u32,
                    num_segs as u32,
                    (start + 1) as u64,
                    end as u64,
                    raw.len() as u64,
                    file_crc,
                )),
            )
        };

    // Helper: rewrite EVERY segment of a multi-part file so `crc32=<part_crc>` (buggy poster
    // emitting each part's CRC32 as the whole-file `crc32=` trailer, i.e. `z_pc1_*`).
    let apply_per_part_file_crc = |bodies: &mut HashMap<String, Vec<u8>>,
                                   mids: &[String],
                                   raw: &[u8],
                                   fname: &str,
                                   seg_sz: usize| {
        assert!(
            mids.len() >= 2,
            "{fname}: z_pc1 fixture requires multi-part file"
        );
        for (sidx, mid) in mids.iter().enumerate() {
            let start = sidx * seg_sz;
            let end = ((sidx + 1) * seg_sz).min(raw.len());
            let part_crc = crc32fast::hash(&raw[start..end]);
            bodies.insert(
                mid.clone(),
                make_custom_file_crc_yenc(raw, fname, seg_sz, sidx, Some(part_crc)),
            );
        }
    };

    let x_data = test_deterministic_payload(0x5231_9301, 12 * 1024);
    let x_crc = crc32fast::hash(&x_data);
    let x_sfv = format!("x.bin {x_crc:08x}\r\n").into_bytes();

    // 1. `z_pc1_x` (multi-part `x.bin` where every part sets `crc32=<part_crc>`, no SFV)
    //    and `z_pc1_xs` (same with `x.sfv`).
    for (tag, with_sfv) in [("z_pc1_x", false), ("z_pc1_xs", true)] {
        let tmp = tempfile::tempdir().unwrap();
        let mut specs: Vec<(&str, &[u8], usize)> = vec![("x.bin", x_data.as_slice(), 4096)];
        if with_sfv {
            specs.push(("x.sfv", x_sfv.as_slice(), 4096));
        }
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(tag, &specs);
        apply_per_part_file_crc(&mut bodies, &file_mids[0], &x_data, "x.bin", 4096);

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: expected Completed: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_data);
        srv.abort();
    }

    // 2. `z_pc2_x` (multi-part `x.bin`, non-final part has valid `pcrc32=` and bad `crc32=`,
    //    tested both when the final part has the true `crc32=` AND when it omits `crc32=`).
    for (tag, final_crc) in [
        ("z_pc2_x_good_final", Some(x_crc)),
        ("z_pc2_x_no_final", None),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (nzb_xml, mut bodies, file_mids) =
            build_multi_seg_nzb_fixture(tag, &[("x.bin", x_data.as_slice(), 4096)]);
        assert_eq!(file_mids[0].len(), 3);
        let bogus_crc = x_crc ^ 0xBAD1_0001;
        // Non-final part 1 carries bogus `crc32=`, part 2 omits `crc32=`, final part 3 uses `final_crc`.
        bodies.insert(
            file_mids[0][0].clone(),
            make_custom_file_crc_yenc(&x_data, "x.bin", 4096, 0, Some(bogus_crc)),
        );
        bodies.insert(
            file_mids[0][2].clone(),
            make_custom_file_crc_yenc(&x_data, "x.bin", 4096, 2, final_crc),
        );

        let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, false);
        cfg.sfv_check = true;
        let engine = NzbEngine::new(cfg).unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{tag}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Case_{tag}")),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{tag}: non-final bad crc32= with valid pcrc32= must Complete: fail={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_data);
        srv.abort();
    }

    // 3. `z_pc1_nr` (4-volume RAR5, multi-part `nr.part2.rar` with per-part `crc32=<part_crc>`)
    //    and `y_bcrc_nr` (4-volume RAR5, multi-part `nr.part2.rar` with bad last-part `crc32=`
    //    and valid per-part `pcrc32=`).
    {
        let tmp_src = tempfile::tempdir().unwrap();
        let src_dir = tmp_src.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let payload = test_deterministic_payload(0x5231_9302, 64 * 1024);
        let vol_names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &src_dir,
            &vol_names,
            false,
            None,
        )
        .unwrap();
        let v1 = std::fs::read(&vols[0]).unwrap();
        let v2 = std::fs::read(&vols[1]).unwrap();
        let v3 = std::fs::read(&vols[2]).unwrap();
        let v4 = std::fs::read(&vols[3]).unwrap();

        for (tag, per_part_mode) in [("z_pc1_nr", true), ("y_bcrc_nr", false)] {
            let tmp = tempfile::tempdir().unwrap();
            let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
                tag,
                &[
                    ("nr.part1.rar", v1.as_slice(), 4096),
                    ("nr.part2.rar", v2.as_slice(), 4096),
                    ("nr.part3.rar", v3.as_slice(), 4096),
                    ("nr.part4.rar", v4.as_slice(), 4096),
                ],
            );
            if per_part_mode {
                apply_per_part_file_crc(&mut bodies, &file_mids[1], &v2, "nr.part2.rar", 4096);
            } else {
                let last_sidx = file_mids[1].len() - 1;
                let bogus_crc = crc32fast::hash(&v2) ^ 0xA5A5_5A5A;
                bodies.insert(
                    file_mids[1][last_sidx].clone(),
                    make_custom_file_crc_yenc(
                        &v2,
                        "nr.part2.rar",
                        4096,
                        last_sidx,
                        Some(bogus_crc),
                    ),
                );
            }

            let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
            let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
            cfg.direct_unpack = false;
            cfg.sfv_check = true;
            let engine = NzbEngine::new(cfg).unwrap();
            let nzo_id = engine
                .add_nzb_bytes(
                    &format!("{tag}.nzb"),
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("Case_{tag}")),
                        pp: Some(PostProcessLevel::Delete),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .nzo_ids[0]
                .clone();

            engine.run_until_idle().await.unwrap();
            let done = engine.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(
                done.status,
                JobStatus::Completed,
                "{tag}: expected Completed: fail={:?}, stage_log={:?}",
                done.fail_message,
                done.stage_log
            );
            assert!(done.fail_message.is_empty());
            assert!(done.published);
            let final_dir = done.final_dir.unwrap();
            let bin_files: Vec<PathBuf> = std::fs::read_dir(&final_dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
                .collect();
            assert_eq!(
                bin_files.len(),
                1,
                "{tag}: expected 1 extracted .bin file in {final_dir:?}, got {bin_files:?}"
            );
            assert_eq!(std::fs::read(&bin_files[0]).unwrap(), payload);
            srv.abort();
        }
    }

    // 4. `z_pc1_rr` and `y_bcrc_rr` (RAR5 with embedded RR + SFV, multi-part per-part
    //    `crc32=<part_crc>` and bad last-part `crc32=` with valid per-part `pcrc32=`).
    {
        let tmp_src = tempfile::tempdir().unwrap();
        let src_dir = tmp_src.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let payload = test_deterministic_payload(0x5231_9303, 64 * 1024);
        let vols = create_rar5_volumes(
            &[("rr_payload.bin", payload.as_slice())],
            &src_dir,
            &["rr.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        append_rar5_recovery_record(&vols[0], 6).unwrap();
        let rr_bytes = std::fs::read(&vols[0]).unwrap();
        let rr_crc = crc32fast::hash(&rr_bytes);
        let rr_sfv = format!("rr.rar {rr_crc:08x}\r\n").into_bytes();

        for (case_tag, per_part_mode) in [("z_pc1_rr", true), ("y_bcrc_rr", false)] {
            for pp_level in [PostProcessLevel::Unpack, PostProcessLevel::Delete] {
                let pp_tag = match pp_level {
                    PostProcessLevel::Unpack => "unpack",
                    PostProcessLevel::Delete => "delete",
                    _ => unreachable!(),
                };
                let tag = format!("{case_tag}_{pp_tag}");
                let tmp = tempfile::tempdir().unwrap();
                let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
                    &tag,
                    &[
                        ("rr.rar", rr_bytes.as_slice(), 4096),
                        ("rr.sfv", rr_sfv.as_slice(), 4096),
                    ],
                );
                if per_part_mode {
                    apply_per_part_file_crc(&mut bodies, &file_mids[0], &rr_bytes, "rr.rar", 4096);
                } else {
                    let last_sidx = file_mids[0].len() - 1;
                    let bogus_crc = rr_crc ^ 0xA5A5_5A5A;
                    bodies.insert(
                        file_mids[0][last_sidx].clone(),
                        make_custom_file_crc_yenc(
                            &rr_bytes,
                            "rr.rar",
                            4096,
                            last_sidx,
                            Some(bogus_crc),
                        ),
                    );
                }

                let (port, _reqs, srv) = spawn_obf_par2_mock_nntp(bodies).await;
                let mut cfg = make_obf_par2_test_config(&tmp.path().join("data"), port, true);
                cfg.direct_unpack = false;
                cfg.sfv_check = true;
                let engine = NzbEngine::new(cfg).unwrap();
                let nzo_id = engine
                    .add_nzb_bytes(
                        &format!("{tag}.nzb"),
                        nzb_xml.as_bytes(),
                        AddJobOptions {
                            name: Some(format!("Case_{tag}")),
                            pp: Some(pp_level),
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap()
                    .nzo_ids[0]
                    .clone();

                engine.run_until_idle().await.unwrap();
                let done = engine.get_job(&nzo_id).unwrap().unwrap();
                assert_eq!(
                    done.status,
                    JobStatus::Completed,
                    "{tag}: expected Completed: fail={:?}, stage_log={:?}",
                    done.fail_message,
                    done.stage_log
                );
                assert!(done.fail_message.is_empty());
                assert!(done.published);
                let final_dir = done.final_dir.unwrap();
                let bin_files: Vec<PathBuf> = std::fs::read_dir(&final_dir)
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
                    .collect();
                assert_eq!(
                    bin_files.len(),
                    1,
                    "{tag}: expected 1 extracted .bin file in {final_dir:?}, got {bin_files:?}"
                );
                assert_eq!(std::fs::read(&bin_files[0]).unwrap(), payload);
                srv.abort();
            }
        }
    }
}

#[tokio::test]
async fn test_restart_and_config_change_preserve_unverified_part_crc_enforcement() {
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    const SEG_LEN: usize = 4096;
    const NUM_SEGS: usize = 6;

    #[derive(Clone, Copy, Debug)]
    enum ResumePath {
        NoRestart,
        GracefulRestart,
        CrashReconcile,
        ConfigChangeDirectWrite,
        ConfigChangeCacheLimit,
    }

    // Encode a single yEnc multi-part segment with valid `pcrc32=` and caller-supplied `crc32=`.
    let make_custom_file_crc_yenc = |chunk: &[u8],
                                     total_len: usize,
                                     fname: &str,
                                     sidx: usize,
                                     num_segs: usize,
                                     file_crc: Option<u32>|
     -> Vec<u8> {
        let start = sidx * SEG_LEN;
        let end = start + chunk.len();
        encode_yenc(
            chunk,
            fname,
            128,
            Some((
                (sidx + 1) as u32,
                num_segs as u32,
                (start + 1) as u64,
                end as u64,
                total_len as u64,
                file_crc,
            )),
        )
    };

    // Strip the `pcrc32=...` token from the final `=yend ` trailer line while preserving the
    // encoded body bytes and any remaining `=yend` fields (such as `size=`, `part=`, `crc32=`).
    let strip_yend_pcrc32 = |yenc: &[u8]| -> Vec<u8> {
        let needle = b"=yend ";
        let pos = yenc
            .windows(needle.len())
            .rposition(|w| w == needle)
            .expect("encoded yEnc article must contain =yend trailer");
        let trailer = std::str::from_utf8(&yenc[pos..]).expect("=yend trailer must be ASCII");
        let has_crlf = trailer.ends_with("\r\n");
        let trimmed = trailer.trim_end_matches(['\r', '\n']);
        let mut removed = false;
        let kept: Vec<&str> = trimmed
            .split(' ')
            .filter(|tok| {
                if tok.starts_with("pcrc32=") {
                    removed = true;
                    false
                } else {
                    true
                }
            })
            .collect();
        assert!(
            removed,
            "expected pcrc32= token in =yend trailer: {trailer:?}"
        );
        let mut out = yenc[..pos].to_vec();
        out.extend_from_slice(kept.join(" ").as_bytes());
        out.extend_from_slice(if has_crlf { b"\r\n" } else { b"\n" });
        out
    };

    // Spawn a mock NNTP server that optionally pauses on `initial_hold_mid` using race-free
    // `watch` channels until the caller releases it.
    async fn spawn_gated_mock_nntp(
        bodies: HashMap<String, Vec<u8>>,
        initial_hold_mid: Option<String>,
    ) -> (
        u16,
        tokio::sync::watch::Receiver<bool>,
        tokio::sync::watch::Sender<bool>,
        Arc<Mutex<Option<String>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_bodies = Arc::new(bodies);
        let hold_mid = Arc::new(Mutex::new(initial_hold_mid));
        let (arrived_tx, arrived_rx) = tokio::sync::watch::channel(false);
        let (release_tx, release_rx) = tokio::sync::watch::channel(false);

        let handle = tokio::spawn({
            let srv_bodies = Arc::clone(&srv_bodies);
            let hold_mid = Arc::clone(&hold_mid);
            async move {
                loop {
                    let Ok((socket, _)) = listener.accept().await else {
                        break;
                    };
                    let srv_bodies = Arc::clone(&srv_bodies);
                    let hold_mid = Arc::clone(&hold_mid);
                    let arrived_tx = arrived_tx.clone();
                    let release_rx = release_rx.clone();
                    tokio::spawn(async move {
                        let (r, mut w) = socket.into_split();
                        let mut br = BufReader::new(r);
                        let _ = w.write_all(b"200 ready\r\n").await;
                        let _ = w.flush().await;
                        let mut line = String::new();
                        loop {
                            line.clear();
                            let Ok(n) = br.read_line(&mut line).await else {
                                break;
                            };
                            if n == 0 {
                                break;
                            }
                            let trimmed = line.trim();
                            let upper = trimmed.to_ascii_uppercase();
                            if upper == "QUIT" {
                                let _ = w.write_all(b"205 bye\r\n").await;
                                let _ = w.flush().await;
                                break;
                            } else if upper.starts_with("GROUP ") {
                                let _ = w.write_all(b"211 1 1 1 alt.binaries.test\r\n").await;
                                let _ = w.flush().await;
                            } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                                let mid =
                                    trimmed.split_whitespace().nth(1).unwrap_or("").to_string();
                                let should_hold = hold_mid.lock().as_deref() == Some(mid.as_str());
                                if should_hold {
                                    let _ = arrived_tx.send(true);
                                    let mut rx = release_rx.clone();
                                    let _ = rx.wait_for(|&open| open).await;
                                }
                                if let Some(raw) = srv_bodies.get(&mid) {
                                    let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                    resp.extend_from_slice(&dot_stuff_body(raw));
                                    let _ = w.write_all(&resp).await;
                                } else {
                                    let _ = w.write_all(b"430 no such article\r\n").await;
                                }
                                let _ = w.flush().await;
                            } else {
                                let _ = w.write_all(b"500 unknown\r\n").await;
                                let _ = w.flush().await;
                            }
                        }
                    });
                }
            }
        });

        (port, arrived_rx, release_tx, hold_mid, handle)
    }

    async fn run_case(
        tag: &str,
        nzb_xml: &str,
        bodies: HashMap<String, Vec<u8>>,
        gate_mid: &str,
        path: ResumePath,
        expect_complete: bool,
        expected_bytes: &[u8],
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let initial_hold = match path {
            ResumePath::NoRestart => None,
            _ => Some(gate_mid.to_string()),
        };
        let (port, mut arrived_rx, release_tx, hold_mid, srv) =
            spawn_gated_mock_nntp(bodies, initial_hold).await;

        let make_cfg = || {
            let mut cfg = make_obf_par2_test_config(&data_dir, port, true);
            cfg.direct_write = true;
            cfg.direct_unpack = false;
            cfg
        };
        let complete_dir = make_cfg().complete_dir;

        let done = match path {
            ResumePath::NoRestart => {
                let eng = NzbEngine::new(make_cfg()).unwrap();
                let nzo_id = eng
                    .add_nzb_bytes(
                        &format!("{tag}.nzb"),
                        nzb_xml.as_bytes(),
                        AddJobOptions {
                            name: Some(format!("Case_{tag}")),
                            pp: Some(PostProcessLevel::Delete),
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap()
                    .nzo_ids[0]
                    .clone();
                eng.run_until_idle().await.unwrap();
                let done = eng.get_job(&nzo_id).unwrap().unwrap();
                eng.request_shutdown();
                done
            }
            ResumePath::GracefulRestart | ResumePath::CrashReconcile => {
                let is_graceful = matches!(path, ResumePath::GracefulRestart);
                let nzo_id = {
                    let eng1 = NzbEngine::new(make_cfg()).unwrap();
                    let nzo_id = eng1
                        .add_nzb_bytes(
                            &format!("{tag}.nzb"),
                            nzb_xml.as_bytes(),
                            AddJobOptions {
                                name: Some(format!("Case_{tag}")),
                                pp: Some(PostProcessLevel::Delete),
                                ..Default::default()
                            },
                        )
                        .await
                        .unwrap()
                        .nzo_ids[0]
                        .clone();
                    let dl_task = tokio::spawn({
                        let eng1 = Arc::clone(&eng1);
                        async move {
                            let _ = eng1.process_next_job().await;
                        }
                    });

                    tokio::time::timeout(Duration::from_secs(5), arrived_rx.wait_for(|&hit| hit))
                        .await
                        .unwrap_or_else(|_| panic!("{tag}: engine 1 must reach gated seg 3"))
                        .unwrap();

                    eng1.request_shutdown();
                    *hold_mid.lock() = None;
                    let _ = release_tx.send(true);
                    dl_task.await.unwrap();

                    let mid_job = eng1.get_job(&nzo_id).unwrap().unwrap();
                    assert!(
                        !matches!(mid_job.status, JobStatus::Completed | JobStatus::Failed),
                        "{tag}: job must remain incomplete after mid-download shutdown, got {:?}",
                        mid_job.status
                    );
                    let verified_before = eng1
                        .store
                        .get_verified_segments_for_file(&nzo_id, 0)
                        .unwrap();
                    assert!(
                        verified_before.len() >= 3 && verified_before.len() < NUM_SEGS,
                        "{tag}: expected 3..{NUM_SEGS} persisted segments before restart, got {}",
                        verified_before.len()
                    );
                    assert!(
                        verified_before.iter().any(|s| s.seg_number == 1),
                        "{tag}: seg 0 (part 1) must be persisted before shutdown"
                    );
                    assert!(
                        !verified_before
                            .iter()
                            .any(|s| s.seg_number == NUM_SEGS as u32),
                        "{tag}: final seg (part {NUM_SEGS}) must not finish before restart"
                    );

                    // Verify `clean_restart_files` persisted a partial checkpoint row for `x.bin`.
                    let (clean_files, par2_snap) =
                        eng1.store.take_clean_restart_state(&nzo_id).unwrap();
                    assert!(
                        clean_files.values().any(|r| {
                            r.filename == "x.bin"
                                && !r.completed
                                && r.verified_segment_count >= 3
                                && r.verified_segment_count < NUM_SEGS
                        }),
                        "{tag}: expected persisted clean_restart_files checkpoint row for x.bin, got {clean_files:?}"
                    );
                    if is_graceful {
                        // Restore the exact checkpoint records for the fresh restarted engine.
                        let recs: Vec<_> = clean_files.into_values().collect();
                        eng1.store
                            .save_clean_restart_state(&nzo_id, &recs, par2_snap.as_deref())
                            .unwrap();
                    } else {
                        // Simulate SIGKILL: leave `clean_restart_files` cleared so the fresh
                        // engine must recover via `disk_reconcile`.
                        eng1.store.clear_clean_restart_state(&nzo_id).unwrap();
                    }
                    nzo_id
                };

                let eng2 = NzbEngine::new(make_cfg()).unwrap();
                let processed = eng2.run_until_idle().await.unwrap();
                assert!(
                    processed > 0,
                    "{tag}: restarted engine must process the queued job"
                );
                let done = eng2.get_job(&nzo_id).unwrap().unwrap();
                let reads = eng2
                    .limiter
                    .metrics
                    .total_bytes_read
                    .load(Ordering::Relaxed);
                if is_graceful {
                    assert_eq!(
                        reads, 0,
                        "{tag}: graceful restart must use clean_restart_checkpoint with 0 disk reads"
                    );
                } else {
                    assert!(
                        reads >= (3 * SEG_LEN) as u64,
                        "{tag}: crash recovery must take disk_reconcile path reading persisted segments; got {reads}"
                    );
                }
                eng2.request_shutdown();
                done
            }
            ResumePath::ConfigChangeDirectWrite | ResumePath::ConfigChangeCacheLimit => {
                let eng = NzbEngine::new(make_cfg()).unwrap();
                let nzo_id = eng
                    .add_nzb_bytes(
                        &format!("{tag}.nzb"),
                        nzb_xml.as_bytes(),
                        AddJobOptions {
                            name: Some(format!("Case_{tag}")),
                            pp: Some(PostProcessLevel::Delete),
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap()
                    .nzo_ids[0]
                    .clone();
                let dl_task = tokio::spawn({
                    let eng = Arc::clone(&eng);
                    async move {
                        let _ = eng.process_next_job().await;
                    }
                });

                tokio::time::timeout(Duration::from_secs(5), arrived_rx.wait_for(|&hit| hit))
                    .await
                    .unwrap_or_else(|_| panic!("{tag}: engine must reach gated seg 3"))
                    .unwrap();

                assert!(
                    eng.pause_job(&nzo_id).unwrap(),
                    "{tag}: pause_job must succeed while download is active"
                );
                *hold_mid.lock() = None;
                let _ = release_tx.send(true);
                dl_task.await.unwrap();

                let paused_job = eng.get_job(&nzo_id).unwrap().unwrap();
                assert_eq!(
                    paused_job.status,
                    JobStatus::Paused,
                    "{tag}: job must settle into Paused before config change"
                );
                let verified_before = eng
                    .store
                    .get_verified_segments_for_file(&nzo_id, 0)
                    .unwrap();
                assert!(
                    verified_before.len() >= 3 && verified_before.len() < NUM_SEGS,
                    "{tag}: expected 3..{NUM_SEGS} persisted segments before resume, got {}",
                    verified_before.len()
                );
                assert!(
                    verified_before.iter().any(|s| s.seg_number == 1),
                    "{tag}: seg 0 (part 1) must be persisted before pause"
                );
                assert!(
                    !verified_before
                        .iter()
                        .any(|s| s.seg_number == NUM_SEGS as u32),
                    "{tag}: final seg (part {NUM_SEGS}) must not finish before resume"
                );

                // Mutate `direct_write` or `article_cache_limit_bytes` so in-process resume
                // takes the `clean_memory_cache` assembler-rebuild fallback instead of reusing
                // the cached `FileAssembler` instance directly.
                match path {
                    ResumePath::ConfigChangeDirectWrite => {
                        eng.update_config(|c| {
                            c.direct_write = !c.direct_write;
                        });
                    }
                    ResumePath::ConfigChangeCacheLimit => {
                        eng.update_config(|c| {
                            c.article_cache_limit_bytes =
                                c.article_cache_limit_bytes.saturating_add(64 * 1024);
                        });
                    }
                    _ => unreachable!(),
                }

                assert!(
                    eng.resume_job(&nzo_id).unwrap(),
                    "{tag}: resume_job must succeed after config change"
                );
                let processed = eng.run_until_idle().await.unwrap();
                assert!(
                    processed > 0,
                    "{tag}: resumed engine must finish the paused job"
                );
                let done = eng.get_job(&nzo_id).unwrap().unwrap();
                let reads = eng.limiter.metrics.total_bytes_read.load(Ordering::Relaxed);
                assert_eq!(
                    reads, 0,
                    "{tag}: config-change resume must use clean_memory_cache with 0 disk reads"
                );
                eng.request_shutdown();
                done
            }
        };

        if expect_complete {
            assert_eq!(
                done.status,
                JobStatus::Completed,
                "{tag} ({path:?}): expected Completed: fail={:?}, stage_log={:?}",
                done.fail_message,
                done.stage_log
            );
            assert!(
                done.fail_message.is_empty(),
                "{tag} ({path:?}): unexpected fail_message={:?}",
                done.fail_message
            );
            assert!(done.published, "{tag} ({path:?}): expected published=true");
            let final_dir = done
                .final_dir
                .expect("completed job must have final_dir set");
            assert_eq!(
                std::fs::read(final_dir.join("x.bin")).unwrap(),
                expected_bytes,
                "{tag} ({path:?}): published x.bin must be byte-exact"
            );
        } else {
            assert_eq!(
                done.status,
                JobStatus::Failed,
                "{tag} ({path:?}): corrupt seg 0 without pcrc32= must FAIL (never silently publish): published={}, fail={:?}, stage_log={:?}",
                done.published,
                done.fail_message,
                done.stage_log
            );
            assert!(
                !done.published,
                "{tag} ({path:?}): corrupt job must not be published"
            );
            assert!(
                done.final_dir.is_none(),
                "{tag} ({path:?}): failed job must not set final_dir: {:?}",
                done.final_dir
            );
            assert!(
                !done.fail_message.is_empty(),
                "{tag} ({path:?}): failed job must record a fail_message"
            );
            assert!(
                !complete_dir.exists()
                    || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
                "{tag} ({path:?}): complete_dir must stay empty on integrity failure"
            );
        }

        srv.abort();
    }

    let x_data = test_deterministic_payload(0x5232_0020, NUM_SEGS * SEG_LEN);
    let x_crc = crc32fast::hash(&x_data);

    // Helper: build the corrupt-seg0 (1 bit flipped + `pcrc32=` stripped) 6-segment fixture.
    // Segs 1..4 have valid `pcrc32=`; seg 5 has valid `pcrc32=` + true whole-file `crc32=`.
    let build_corrupt_seg0_no_pcrc = |tag: &str| {
        let (nzb_xml, mut bodies, file_mids) =
            build_multi_seg_nzb_fixture(tag, &[("x.bin", x_data.as_slice(), SEG_LEN)]);
        assert_eq!(file_mids[0].len(), NUM_SEGS);
        let mut corrupt_seg0 = x_data[..SEG_LEN].to_vec();
        corrupt_seg0[17] ^= 0x01;
        let seg0_yenc =
            make_custom_file_crc_yenc(&corrupt_seg0, x_data.len(), "x.bin", 0, NUM_SEGS, None);
        bodies.insert(file_mids[0][0].clone(), strip_yend_pcrc32(&seg0_yenc));
        (nzb_xml, bodies, file_mids[0][3].clone())
    };

    // Subcase 1: No restart (baseline control) -> MUST FAIL, !published, complete_dir empty.
    {
        let (nzb_xml, bodies, gate_mid) = build_corrupt_seg0_no_pcrc("r20p3_sub1_baseline");
        run_case(
            "r20p3_sub1_baseline",
            &nzb_xml,
            bodies,
            &gate_mid,
            ResumePath::NoRestart,
            false,
            &x_data,
        )
        .await;
    }

    // Subcase 2: Graceful shutdown + restart (`clean_restart_checkpoint`) -> MUST FAIL.
    {
        let (nzb_xml, bodies, gate_mid) = build_corrupt_seg0_no_pcrc("r20p3_sub2_graceful");
        run_case(
            "r20p3_sub2_graceful",
            &nzb_xml,
            bodies,
            &gate_mid,
            ResumePath::GracefulRestart,
            false,
            &x_data,
        )
        .await;
    }

    // Subcase 3: Crash recovery (`disk_reconcile`, `clean_restart_files` cleared) -> MUST FAIL.
    {
        let (nzb_xml, bodies, gate_mid) = build_corrupt_seg0_no_pcrc("r20p3_sub3_crash");
        run_case(
            "r20p3_sub3_crash",
            &nzb_xml,
            bodies,
            &gate_mid,
            ResumePath::CrashReconcile,
            false,
            &x_data,
        )
        .await;
    }

    // Subcase 4: In-process config-change resume (`clean_memory_cache` after `direct_write`
    // and `article_cache_limit_bytes` changes) -> MUST FAIL.
    for (tag, path) in [
        ("r20p3_sub4_cfg_dw", ResumePath::ConfigChangeDirectWrite),
        ("r20p3_sub4_cfg_cache", ResumePath::ConfigChangeCacheLimit),
    ] {
        let (nzb_xml, bodies, gate_mid) = build_corrupt_seg0_no_pcrc(tag);
        run_case(tag, &nzb_xml, bodies, &gate_mid, path, false, &x_data).await;
    }

    // Subcase 5: Positive control across graceful & crash restart (and config-change resume):
    // seg 0 missing `pcrc32=` with INTACT bytes, seg 5 with true whole-file `crc32=` -> MUST Complete.
    for (tag, path) in [
        ("r20p3_sub5_intact_graceful", ResumePath::GracefulRestart),
        ("r20p3_sub5_intact_crash", ResumePath::CrashReconcile),
        (
            "r20p3_sub5_intact_cfg_dw",
            ResumePath::ConfigChangeDirectWrite,
        ),
    ] {
        let (nzb_xml, mut bodies, file_mids) =
            build_multi_seg_nzb_fixture(tag, &[("x.bin", x_data.as_slice(), SEG_LEN)]);
        assert_eq!(file_mids[0].len(), NUM_SEGS);
        let seg0_yenc =
            make_custom_file_crc_yenc(&x_data[..SEG_LEN], x_data.len(), "x.bin", 0, NUM_SEGS, None);
        bodies.insert(file_mids[0][0].clone(), strip_yend_pcrc32(&seg0_yenc));
        let gate_mid = file_mids[0][3].clone();
        run_case(tag, &nzb_xml, bodies, &gate_mid, path, true, &x_data).await;
    }

    // Subcase 6: Positive controls across graceful & crash restart (and config-change resume):
    // (a) `z_pc1`: all 6 segments have valid `pcrc32=` and conflicting per-part `crc32=<part_crc>`.
    for (tag, path) in [
        ("r20p3_sub6_zpc1_graceful", ResumePath::GracefulRestart),
        ("r20p3_sub6_zpc1_crash", ResumePath::CrashReconcile),
        (
            "r20p3_sub6_zpc1_cfg_dw",
            ResumePath::ConfigChangeDirectWrite,
        ),
    ] {
        let (nzb_xml, mut bodies, file_mids) =
            build_multi_seg_nzb_fixture(tag, &[("x.bin", x_data.as_slice(), SEG_LEN)]);
        assert_eq!(file_mids[0].len(), NUM_SEGS);
        for (sidx, mid) in file_mids[0].iter().enumerate() {
            let chunk = &x_data[sidx * SEG_LEN..(sidx + 1) * SEG_LEN];
            let part_crc = crc32fast::hash(chunk);
            bodies.insert(
                mid.clone(),
                make_custom_file_crc_yenc(
                    chunk,
                    x_data.len(),
                    "x.bin",
                    sidx,
                    NUM_SEGS,
                    Some(part_crc),
                ),
            );
        }
        let gate_mid = file_mids[0][3].clone();
        run_case(tag, &nzb_xml, bodies, &gate_mid, path, true, &x_data).await;
    }

    // (b) `y_bcrc`: all 6 segments have valid `pcrc32=`, final seg 5 has wrong `crc32=`.
    for (tag, path) in [
        ("r20p3_sub6_ybcrc_graceful", ResumePath::GracefulRestart),
        ("r20p3_sub6_ybcrc_crash", ResumePath::CrashReconcile),
        (
            "r20p3_sub6_ybcrc_cfg_dw",
            ResumePath::ConfigChangeDirectWrite,
        ),
    ] {
        let (nzb_xml, mut bodies, file_mids) =
            build_multi_seg_nzb_fixture(tag, &[("x.bin", x_data.as_slice(), SEG_LEN)]);
        assert_eq!(file_mids[0].len(), NUM_SEGS);
        let last_idx = NUM_SEGS - 1;
        let bogus_crc = x_crc ^ 0xA5A5_5A5A;
        bodies.insert(
            file_mids[0][last_idx].clone(),
            make_custom_file_crc_yenc(
                &x_data[last_idx * SEG_LEN..],
                x_data.len(),
                "x.bin",
                last_idx,
                NUM_SEGS,
                Some(bogus_crc),
            ),
        );
        let gate_mid = file_mids[0][3].clone();
        run_case(tag, &nzb_xml, bodies, &gate_mid, path, true, &x_data).await;
    }

    // (c) `declared_file_crc_conflicted` preservation across restart/config-change:
    // seg 0 is intact with missing `pcrc32=` and `crc32=<part0_crc>`, seg 1 has valid `pcrc32=`
    // and conflicting `crc32=<part1_crc>` (conflict occurs BEFORE shutdown/pause), and segs 2..5
    // have valid `pcrc32=` with `crc32=` omitted. Preserving `declared_file_crc_conflicted`
    // prevents a false mismatch against the stale conflicting `part1_crc` at finalize.
    {
        let part0_crc = crc32fast::hash(&x_data[..SEG_LEN]);
        let part1_crc = crc32fast::hash(&x_data[SEG_LEN..2 * SEG_LEN]);
        assert_ne!(part0_crc, part1_crc);
        assert_ne!(part1_crc, x_crc);

        for (tag, path) in [
            ("r20p3_sub6_conflict_base", ResumePath::NoRestart),
            ("r20p3_sub6_conflict_graceful", ResumePath::GracefulRestart),
            ("r20p3_sub6_conflict_crash", ResumePath::CrashReconcile),
            (
                "r20p3_sub6_conflict_cfg_dw",
                ResumePath::ConfigChangeDirectWrite,
            ),
        ] {
            let (nzb_xml, mut bodies, file_mids) =
                build_multi_seg_nzb_fixture(tag, &[("x.bin", x_data.as_slice(), SEG_LEN)]);
            assert_eq!(file_mids[0].len(), NUM_SEGS);
            let seg0_yenc = make_custom_file_crc_yenc(
                &x_data[..SEG_LEN],
                x_data.len(),
                "x.bin",
                0,
                NUM_SEGS,
                Some(part0_crc),
            );
            bodies.insert(file_mids[0][0].clone(), strip_yend_pcrc32(&seg0_yenc));
            bodies.insert(
                file_mids[0][1].clone(),
                make_custom_file_crc_yenc(
                    &x_data[SEG_LEN..2 * SEG_LEN],
                    x_data.len(),
                    "x.bin",
                    1,
                    NUM_SEGS,
                    Some(part1_crc),
                ),
            );
            // Omit `crc32=` on final seg 5 so any conflict must be preserved from segs 0..1.
            let last_idx = NUM_SEGS - 1;
            bodies.insert(
                file_mids[0][last_idx].clone(),
                make_custom_file_crc_yenc(
                    &x_data[last_idx * SEG_LEN..],
                    x_data.len(),
                    "x.bin",
                    last_idx,
                    NUM_SEGS,
                    None,
                ),
            );
            let gate_mid = file_mids[0][3].clone();
            run_case(tag, &nzb_xml, bodies, &gate_mid, path, true, &x_data).await;
        }
    }
}
