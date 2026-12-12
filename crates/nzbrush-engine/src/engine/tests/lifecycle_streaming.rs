use super::*;

#[test]
fn single_file_storage_path_distinguishes_single_vs_multi_and_subdirs() {
    let tmp = tempfile::tempdir().unwrap();
    let single_dir = tmp.path().join("single");
    std::fs::create_dir_all(&single_dir).unwrap();
    let only_file = single_dir.join("movie.mkv");
    std::fs::write(&only_file, b"payload").unwrap();
    assert_eq!(single_file_storage_path(&single_dir), Some(only_file));

    let multi_dir = tmp.path().join("multi");
    std::fs::create_dir_all(&multi_dir).unwrap();
    std::fs::write(multi_dir.join("a.bin"), b"a").unwrap();
    std::fs::write(multi_dir.join("b.bin"), b"b").unwrap();
    assert_eq!(single_file_storage_path(&multi_dir), None);

    let nested_dir = tmp.path().join("nested");
    std::fs::create_dir_all(nested_dir.join("sub")).unwrap();
    std::fs::write(nested_dir.join("a.bin"), b"a").unwrap();
    assert_eq!(single_file_storage_path(&nested_dir), None);
}

#[tokio::test]
async fn startup_shutdown_and_queue_done_after_failed_job_notifications() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.notifications = vec![NotificationChannel {
        name: "audit_webhook".into(),
        enabled: true,
        kind: NotificationChannelKind::Webhook {
            url: "http://127.0.0.1:1/unreachable".into(),
            headers: HashMap::new(),
        },
        events: vec![
            NotifyEvent::Startup,
            NotifyEvent::Shutdown,
            NotifyEvent::PostProcessStart,
            NotifyEvent::Failed,
            NotifyEvent::QueueDone,
        ],
        categories: vec![],
    }];

    let engine = NzbEngine::new(cfg).unwrap();
    engine.notify_startup().await;

    let nzb_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="tester" date="1700000000" subject="Missing [1/1] - &quot;missing.bin&quot; yEnc (1/1)">
<groups><group>alt.binaries.test</group></groups>
<segments>
  <segment bytes="1024" number="1">missing_seg@nzbrush.invalid</segment>
</segments>
  </file>
</nzb>"#;

    let add = engine
        .add_nzb_bytes(
            "missing.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("MissingJob".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = &add.nzo_ids[0];
    engine.run_until_idle().await.unwrap();

    let hist = engine.store.get_history_item(nzo_id).unwrap().unwrap();
    assert_eq!(hist.status, "Failed");
    assert_eq!(
        hist.fail_message,
        "Download failed - No enabled/available NNTP servers"
    );
    assert!(!hist.fail_message.contains("/tmp/"));
    assert!(!hist.fail_message.contains("/private/"));

    engine.request_shutdown();
    engine.wait_for_active_flush(Duration::from_secs(1)).await;
    engine.notify_shutdown().await;

    let events: Vec<NotifyEvent> = engine
        .notification_records()
        .into_iter()
        .map(|r| r.event)
        .collect();
    assert!(events.contains(&NotifyEvent::Startup));
    assert!(events.contains(&NotifyEvent::PostProcessStart));
    assert!(events.contains(&NotifyEvent::Failed));
    assert!(
        events.contains(&NotifyEvent::QueueDone),
        "QueueDone must fire even when all jobs failed; got {events:?}"
    );
    assert!(events.contains(&NotifyEvent::Shutdown));
}

#[tokio::test]
async fn speedlimit_is_runtime_only_while_bandwidth_max_persists() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("nzbrush.toml");
    let cfg = Config::with_base_dir(tmp.path().join("data"));
    let engine = NzbEngine::with_config_path(cfg, cfg_path.clone()).unwrap();

    engine.set_bandwidth_max(50 * 1024 * 1024);
    engine.set_speed_limit_spec(20 * 1024 * 1024, Some(40));

    // Live runtime state reflects the active 40% cap
    let live = engine.config_snapshot();
    assert_eq!(live.bandwidth_max_bps, 50 * 1024 * 1024);
    assert_eq!(live.speedlimit_percent, Some(40));
    assert_eq!(live.bandwidth_limit_bps, 20 * 1024 * 1024);
    assert_eq!(engine.diagnostics().bandwidth_limit_bps, 20 * 1024 * 1024);

    // Saving another config change (like adding a server) must NOT leak runtime speedlimit to TOML
    engine.upsert_server(ServerConfig {
        name: "s1".into(),
        host: "127.0.0.1".into(),
        port: 1190,
        ..Default::default()
    });

    let reloaded = Config::load_toml(&cfg_path).unwrap();
    assert_eq!(reloaded.bandwidth_max_bps, 50 * 1024 * 1024);
    assert_eq!(reloaded.speedlimit_percent, None);
    assert_eq!(reloaded.bandwidth_limit_bps, 0);
    assert!(reloaded.servers.iter().any(|s| s.name == "s1"));
}

#[cfg(unix)]
#[tokio::test]
async fn two_step_shutdown_notifications_use_startup_category_and_titles() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let script_dir = tmp.path().join("scripts");
    std::fs::create_dir_all(&script_dir).unwrap();
    let log_path = tmp.path().join("events.log");
    let script_path = script_dir.join("capture.sh");
    std::fs::write(
        &script_path,
        format!(
            "#!/bin/sh\nprintf '%s|%s|%s\\n' \"$NZBRUSH_NOTIFICATION_TYPE\" \"$NZBRUSH_NOTIFICATION_TITLE\" \"$NZBRUSH_NOTIFICATION_MSG\" >> \"{}\"\n",
            log_path.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.script_dir = Some(script_dir);
    // Channel subscribed ONLY to NotifyEvent::Startup must receive both shutdown events!
    cfg.notifications = vec![NotificationChannel {
        name: "nscript".into(),
        enabled: true,
        kind: NotificationChannelKind::Script {
            script_name: "capture.sh".into(),
        },
        events: vec![NotifyEvent::Startup],
        categories: vec![],
    }];

    let engine = NzbEngine::new(cfg).unwrap();
    engine.notify_shutting_down().await;
    engine.request_shutdown();
    engine.wait_for_active_flush(Duration::from_secs(1)).await;
    engine.notify_shutdown().await;

    let lines: Vec<String> = std::fs::read_to_string(&log_path)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(
        lines,
        vec![
            "startup|NZBrush: Startup/Shutdown|Shutting down",
            "startup|NZBrush: Startup/Shutdown|NZBrush shutdown finished",
        ]
    );
}

#[tokio::test]
async fn wait_for_active_flush_waits_for_postproc_workers() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = Config::with_base_dir(tmp.path().join("data"));
    let engine = NzbEngine::new(cfg).unwrap();

    // Simulate an active post-processing worker running for 80ms
    let eng_bg = Arc::clone(&engine);
    let pp_task = tokio::spawn(async move {
        let _g =
            ActiveWorkerGuard::enter(&eng_bg.active_postproc_workers, &eng_bg.flush_done_notify);
        tokio::time::sleep(Duration::from_millis(80)).await;
    });
    tokio::time::sleep(Duration::from_millis(15)).await;

    let t0 = Instant::now();
    engine.request_shutdown();
    engine.wait_for_active_flush(Duration::from_secs(2)).await;
    let elapsed = t0.elapsed();
    assert!(
        elapsed >= Duration::from_millis(50),
        "wait_for_active_flush must wait for active postproc worker; elapsed={elapsed:?}"
    );
    pp_task.await.unwrap();
}

#[tokio::test]
async fn pause_global_stops_new_body_commands_immediately_and_resumes_cleanly() {
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let part_len = 2048usize;
    let num_parts = 6usize;
    let full_data: Vec<u8> = (0..(part_len * num_parts))
        .map(|i| ((i * 37 + 13) & 0xFF) as u8)
        .collect();
    let file_crc = crc32fast::hash(&full_data);

    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut seg_xml = String::new();
    for p in 0..num_parts {
        let start = p * part_len;
        let end = start + part_len;
        let mid = format!("pseg{p}@engine.test");
        let yenc = encode_yenc(
            &full_data[start..end],
            "paused.bin",
            128,
            Some((
                (p + 1) as u32,
                num_parts as u32,
                (start + 1) as u64,
                end as u64,
                full_data.len() as u64,
                if p + 1 == num_parts {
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

    let arrived = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let hold_once = Arc::new(AtomicBool::new(true));
    let paused_flag = Arc::new(AtomicBool::new(false));
    let new_during_pause = Arc::new(AtomicUsize::new(0));
    let req_counts: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_bodies = Arc::new(bodies);
    let srv = tokio::spawn({
        let arrived = Arc::clone(&arrived);
        let release = Arc::clone(&release);
        let hold_once = Arc::clone(&hold_once);
        let paused_flag = Arc::clone(&paused_flag);
        let new_during_pause = Arc::clone(&new_during_pause);
        let req_counts = Arc::clone(&req_counts);
        let srv_bodies = Arc::clone(&srv_bodies);
        async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let arrived = Arc::clone(&arrived);
                let release = Arc::clone(&release);
                let hold_once = Arc::clone(&hold_once);
                let paused_flag = Arc::clone(&paused_flag);
                let new_during_pause = Arc::clone(&new_during_pause);
                let req_counts = Arc::clone(&req_counts);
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
                        } else if let Some(mid) = cmd.strip_prefix("BODY ") {
                            let mid = mid.trim().to_string();
                            if paused_flag.load(Ordering::SeqCst) {
                                new_during_pause.fetch_add(1, Ordering::SeqCst);
                            }
                            *req_counts.lock().entry(mid.clone()).or_insert(0) += 1;
                            if mid == "<pseg0@engine.test>"
                                && hold_once.swap(false, Ordering::SeqCst)
                            {
                                arrived.notify_waiters();
                                release.notified().await;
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

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.articles_per_request = 1;
    cfg.servers = vec![ServerConfig {
        name: "s_pause".into(),
        host: "127.0.0.1".into(),
        port,
        connections: 1,
        articles_per_request: Some(1),
        ..Default::default()
    }];
    let engine = NzbEngine::new(cfg).unwrap();

    let nzb_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
           <file poster=\"t\" date=\"1700000000\" subject=\"Pause [1/1] - &quot;paused.bin&quot; yEnc (1/{num_parts})\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments>\n{seg_xml}    </segments>\n\
           </file>\n\
         </nzb>"
    );
    let add = engine
        .add_nzb_bytes(
            "pause.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("PauseJob".into()),
                pp: Some(PostProcessLevel::Download),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    let eng_dl = Arc::clone(&engine);
    let dl_task = tokio::spawn(async move { eng_dl.download_next_job().await });

    tokio::time::timeout(Duration::from_secs(2), arrived.notified())
        .await
        .expect("first BODY command must arrive");

    engine.pause_global(Some("test pause".into())).await;
    paused_flag.store(true, Ordering::SeqCst);

    // Release the held first reply AFTER global pause is active
    tokio::time::sleep(Duration::from_millis(20)).await;
    release.notify_waiters();

    assert!(tokio::time::timeout(Duration::from_secs(2), dl_task)
        .await
        .expect("download must pause cleanly")
        .unwrap()
        .unwrap());

    assert_eq!(
        new_during_pause.load(Ordering::SeqCst),
        0,
        "zero new BODY commands may be sent after pause_global()"
    );
    // Resume and finish the remaining segments; pseg0 must NOT be re-requested!
    paused_flag.store(false, Ordering::SeqCst);
    engine.resume_global().await;
    engine.run_until_idle().await.unwrap();

    let counts = req_counts.lock().clone();
    for p in 0..num_parts {
        let mid = format!("<pseg{p}@engine.test>");
        assert_eq!(
            counts.get(&mid).copied().unwrap_or(0),
            1,
            "segment {mid} must be fetched exactly once across pause/resume; counts={counts:?}"
        );
    }
    let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(hist.status, "Completed");
    srv.abort();
}

#[tokio::test]
async fn multifile_job_streams_concurrently_across_connections_in_one_stream() {
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let num_files = 16usize;
    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut files_xml = String::new();
    for i in 0..num_files {
        let fname = format!("small_{i:02}.bin");
        let data = vec![(i as u8).wrapping_add(1); 1024];
        let mid = format!("mf_{i}@engine.test");
        let yenc = encode_yenc(&data, &fname, 128, None);
        bodies.insert(format!("<{mid}>"), yenc);
        files_xml.push_str(&format!(
            "  <file poster=\"t\" date=\"1700000000\" subject=\"MF [{}/{}] - &quot;{fname}&quot; yEnc (1/1)\">\n\
             \x20   <groups><group>alt.binaries.test</group></groups>\n\
             \x20   <segments><segment bytes=\"1024\" number=\"1\">{mid}</segment></segments>\n\
             \x20 </file>\n",
            i + 1,
            num_files
        ));
    }

    let conns_accepted = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_bodies = Arc::new(bodies);
    let srv = tokio::spawn({
        let conns_accepted = Arc::clone(&conns_accepted);
        let srv_bodies = Arc::clone(&srv_bodies);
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
                        } else if let Some(mid) = cmd.strip_prefix("BODY ") {
                            let mid = mid.trim().to_string();
                            tokio::time::sleep(Duration::from_millis(20)).await;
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

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.articles_per_request = 2;
    cfg.servers = vec![ServerConfig {
        name: "s_mf".into(),
        host: "127.0.0.1".into(),
        port,
        connections: 4,
        articles_per_request: Some(2),
        ..Default::default()
    }];
    let engine = NzbEngine::new(cfg).unwrap();

    let nzb_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{files_xml}</nzb>"
    );
    let add = engine
        .add_nzb_bytes(
            "mf16.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("MultiFile16".into()),
                pp: Some(PostProcessLevel::Download),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    engine.run_until_idle().await.unwrap();

    let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(hist.status, "Completed");
    let out_dir = PathBuf::from(&hist.path);
    for i in 0..num_files {
        let p = out_dir.join(format!("small_{i:02}.bin"));
        assert_eq!(
            std::fs::read(&p).unwrap(),
            vec![(i as u8).wrapping_add(1); 1024]
        );
    }
    assert!(
        conns_accepted.load(Ordering::SeqCst) >= 2,
        "16 single-segment files must stream concurrently across multiple connections, got {}",
        conns_accepted.load(Ordering::SeqCst)
    );
    srv.abort();
}

#[tokio::test]
async fn in_process_pause_resume_zero_reread_and_tamper_fallback() {
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let part_len = 4096usize;
    let num_parts = 6usize;
    let full_data: Vec<u8> = (0..(part_len * num_parts))
        .map(|i| ((i * 53 + 17) & 0xFF) as u8)
        .collect();
    let file_crc = crc32fast::hash(&full_data);

    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut seg_xml = String::new();
    for p in 0..num_parts {
        let start = p * part_len;
        let end = start + part_len;
        let mid = format!("zrseg{p}@engine.test");
        let yenc = encode_yenc(
            &full_data[start..end],
            "zero_reread.bin",
            128,
            Some((
                (p + 1) as u32,
                num_parts as u32,
                (start + 1) as u64,
                end as u64,
                full_data.len() as u64,
                if p + 1 == num_parts {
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

    let arrived = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let hold_mid = Arc::new(Mutex::new(Some("<zrseg1@engine.test>".to_string())));
    let req_counts: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_bodies = Arc::new(bodies);
    let srv = tokio::spawn({
        let arrived = Arc::clone(&arrived);
        let release = Arc::clone(&release);
        let hold_mid = Arc::clone(&hold_mid);
        let req_counts = Arc::clone(&req_counts);
        let srv_bodies = Arc::clone(&srv_bodies);
        async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let arrived = Arc::clone(&arrived);
                let release = Arc::clone(&release);
                let hold_mid = Arc::clone(&hold_mid);
                let req_counts = Arc::clone(&req_counts);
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
                        } else if let Some(mid) = cmd.strip_prefix("BODY ") {
                            let mid = mid.trim().to_string();
                            *req_counts.lock().entry(mid.clone()).or_insert(0) += 1;
                            let should_hold = {
                                let mut guard = hold_mid.lock();
                                if guard.as_deref() == Some(mid.as_str()) {
                                    *guard = None;
                                    true
                                } else {
                                    false
                                }
                            };
                            if should_hold {
                                arrived.notify_waiters();
                                release.notified().await;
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

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.articles_per_request = 1;
    cfg.servers = vec![ServerConfig {
        name: "s_zr".into(),
        host: "127.0.0.1".into(),
        port,
        connections: 1,
        articles_per_request: Some(1),
        ..Default::default()
    }];
    let engine = NzbEngine::new(cfg).unwrap();

    let nzb_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
           <file poster=\"t\" date=\"1700000000\" subject=\"ZR [1/1] - &quot;zero_reread.bin&quot; yEnc (1/{num_parts})\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments>\n{seg_xml}    </segments>\n\
           </file>\n\
         </nzb>"
    );

    // Part A: Clean in-process pause -> resume must do ZERO disk re-reads
    let add1 = engine
        .add_nzb_bytes(
            "zr_clean.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("ZeroRereadClean".into()),
                pp: Some(PostProcessLevel::Download),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo1 = add1.nzo_ids[0].clone();

    let eng_dl = Arc::clone(&engine);
    let dl_task = tokio::spawn(async move { eng_dl.download_next_job().await });
    tokio::time::timeout(Duration::from_secs(2), arrived.notified())
        .await
        .expect("second BODY must arrive");
    engine.pause_global(Some("clean pause".into())).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    release.notify_waiters();
    assert!(dl_task.await.unwrap().unwrap());
    assert_eq!(
        engine.diagnostics().disk_bytes_read,
        0,
        "clean pause must not read disk"
    );

    engine.resume_global().await;
    engine.run_until_idle().await.unwrap();
    assert_eq!(
        engine.diagnostics().disk_bytes_read,
        0,
        "in-process pause->resume + finalize must incur 0 disk re-read bytes"
    );
    let hist1 = engine.store.get_history_item(&nzo1).unwrap().unwrap();
    assert_eq!(hist1.status, "Completed");
    assert_eq!(
        std::fs::read(PathBuf::from(&hist1.path).join("zero_reread.bin")).unwrap(),
        full_data
    );

    // Part B: External tamper on disk while paused must trigger off-thread reconcile_from_disk
    *hold_mid.lock() = Some("<zrseg1@engine.test>".to_string());
    req_counts.lock().clear();
    let add2 = engine
        .add_nzb_bytes(
            "zr_tamper.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("ZeroRereadTamper".into()),
                pp: Some(PostProcessLevel::Download),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo2 = add2.nzo_ids[0].clone();

    let eng_dl2 = Arc::clone(&engine);
    let dl_task2 = tokio::spawn(async move { eng_dl2.download_next_job().await });
    tokio::time::timeout(Duration::from_secs(2), arrived.notified())
        .await
        .expect("second BODY must arrive for tamper test");
    engine.pause_global(Some("tamper pause".into())).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    release.notify_waiters();
    assert!(dl_task2.await.unwrap().unwrap());

    // Corrupt segment 0 on disk and change file size so metadata validation rejects the cache
    let job2 = engine.store.get_job(&nzo2).unwrap().unwrap();
    let partial_path = job2.work_dir.join("zero_reread.bin");
    let mut tampered = std::fs::read(&partial_path).unwrap();
    tampered[0] ^= 0xFF;
    tampered.push(0xAA);
    std::fs::write(&partial_path, &tampered).unwrap();

    engine.resume_global().await;
    engine.run_until_idle().await.unwrap();
    assert!(
        engine.diagnostics().disk_bytes_read > 0,
        "tampered partial file must fall back to reconcile_from_disk"
    );
    assert_eq!(
        req_counts
            .lock()
            .get("<zrseg0@engine.test>")
            .copied()
            .unwrap_or(0),
        2,
        "corrupted segment 0 must be re-fetched after reconciliation"
    );
    let hist2 = engine.store.get_history_item(&nzo2).unwrap().unwrap();
    assert_eq!(hist2.status, "Completed");
    assert_eq!(
        std::fs::read(PathBuf::from(&hist2.path).join("zero_reread.bin")).unwrap(),
        full_data
    );
    srv.abort();
}

#[tokio::test]
async fn bandwidth_max_enforced_on_startup_restart_and_download() {
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("nzbrush.toml");

    // 1. Fresh NzbEngine::new with bandwidth_max_bps=50 MiB/s and bandwidth_limit_bps=0
    let mut init_cfg = Config::with_base_dir(tmp.path().join("data"));
    init_cfg.bandwidth_max_bps = 50 * 1024 * 1024;
    init_cfg.bandwidth_limit_bps = 0;
    let engine = NzbEngine::with_config_path(init_cfg, cfg_path.clone()).unwrap();
    assert_eq!(
        engine.diagnostics().bandwidth_limit_bps,
        50 * 1024 * 1024,
        "NzbEngine::new must default effective speed limit to 100% of bandwidth_max_bps"
    );

    // 2. Apply temporary 40% cap, persist, and restart -> effective limit must return to 100% of bandwidth_max
    engine.set_speed_limit_spec(20 * 1024 * 1024, Some(40));
    assert_eq!(engine.diagnostics().bandwidth_limit_bps, 20 * 1024 * 1024);
    engine.persist_config().unwrap();
    let reloaded = Config::load_toml(&cfg_path).unwrap();
    assert_eq!(reloaded.bandwidth_max_bps, 50 * 1024 * 1024);
    assert_eq!(reloaded.bandwidth_limit_bps, 0);
    let restarted = NzbEngine::new(reloaded).unwrap();
    assert_eq!(
        restarted.diagnostics().bandwidth_limit_bps,
        50 * 1024 * 1024,
        "restarted engine must enforce 100% of persisted bandwidth_max_bps"
    );

    // 3. Updating bandwidth_max when no percentage override is active immediately updates limiter
    restarted.set_bandwidth_max(10 * 1024 * 1024);
    assert_eq!(
        restarted.diagnostics().bandwidth_limit_bps,
        10 * 1024 * 1024
    );

    // 4. Actual download throttling at bandwidth_max_bps = 64 KiB/s across 112 KiB payload
    // Initial 1s token bucket allows 64 KiB burst; remaining ~48 KiB+ takes >= ~0.65s.
    let part_len = 16 * 1024usize;
    let num_parts = 7usize;
    let full_data: Vec<u8> = (0..(part_len * num_parts))
        .map(|i| ((i * 19 + 7) & 0xFF) as u8)
        .collect();
    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut seg_xml = String::new();
    for p in 0..num_parts {
        let start = p * part_len;
        let end = start + part_len;
        let mid = format!("bwseg{p}@engine.test");
        let yenc = encode_yenc(
            &full_data[start..end],
            "throttled.bin",
            128,
            Some((
                (p + 1) as u32,
                num_parts as u32,
                (start + 1) as u64,
                end as u64,
                full_data.len() as u64,
                None,
            )),
        );
        bodies.insert(format!("<{mid}>"), yenc);
        seg_xml.push_str(&format!(
            "      <segment bytes=\"{part_len}\" number=\"{}\">{mid}</segment>\n",
            p + 1
        ));
    }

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
                    } else if let Some(mid) = cmd.strip_prefix("BODY ") {
                        let mid = mid.trim().to_string();
                        if let Some(body) = srv_bodies.get(&mid) {
                            let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                            resp.extend_from_slice(&dot_stuff_body(body));
                            if w.write_all(&resp).await.is_err() {
                                break;
                            }
                            let _ = w.flush().await;
                        }
                    }
                }
            });
        }
    });

    let mut dl_cfg = Config::with_base_dir(tmp.path().join("data_bw"));
    dl_cfg.bandwidth_max_bps = 64 * 1024;
    dl_cfg.bandwidth_limit_bps = 0;
    dl_cfg.servers = vec![ServerConfig {
        name: "s_bw".into(),
        host: "127.0.0.1".into(),
        port,
        connections: 2,
        articles_per_request: Some(2),
        ..Default::default()
    }];
    let dl_engine = NzbEngine::new(dl_cfg).unwrap();
    assert_eq!(dl_engine.diagnostics().bandwidth_limit_bps, 64 * 1024);

    let nzb_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
           <file poster=\"t\" date=\"1700000000\" subject=\"BW [1/1] - &quot;throttled.bin&quot; yEnc (1/{num_parts})\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments>\n{seg_xml}    </segments>\n\
           </file>\n\
         </nzb>"
    );
    let add = dl_engine
        .add_nzb_bytes(
            "bw.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("ThrottledJob".into()),
                pp: Some(PostProcessLevel::Download),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let t0 = Instant::now();
    dl_engine.run_until_idle().await.unwrap();
    let elapsed = t0.elapsed();
    assert!(
        elapsed >= Duration::from_millis(450),
        "bandwidth_max_bps=64KiB/s must actively throttle 112KiB download; elapsed={elapsed:?}"
    );
    let hist = dl_engine
        .store
        .get_history_item(&add.nzo_ids[0])
        .unwrap()
        .unwrap();
    assert_eq!(hist.status, "Completed");
    srv.abort();
}

#[tokio::test]
async fn parallel_streaming_par2_verifies_slices_without_postproc_reread() {
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let slice_size = 4096usize;
    let num_parts = 4usize;
    let data_bytes: Vec<u8> = (0..(slice_size * num_parts))
        .map(|i| ((i * 61 + 23) & 0xFF) as u8)
        .collect();
    let data_path = src_dir.join("payload.bin");
    std::fs::write(&data_path, &data_bytes).unwrap();

    let par2_paths = create_par2_set(
        std::slice::from_ref(&data_path),
        &src_dir,
        "payload",
        slice_size as u64,
        &[],
    )
    .unwrap();
    let par2_bytes = std::fs::read(&par2_paths[0]).unwrap();

    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    bodies.insert(
        "<par2_idx@engine.test>".into(),
        encode_yenc(&par2_bytes, "payload.par2", 128, None),
    );
    let mut data_seg_xml = String::new();
    for p in 0..num_parts {
        let start = p * slice_size;
        let end = start + slice_size;
        let mid = format!("p2seg{p}@engine.test");
        let yenc = encode_yenc(
            &data_bytes[start..end],
            "payload.bin",
            128,
            Some((
                (p + 1) as u32,
                num_parts as u32,
                (start + 1) as u64,
                end as u64,
                data_bytes.len() as u64,
                None,
            )),
        );
        bodies.insert(format!("<{mid}>"), yenc);
        data_seg_xml.push_str(&format!(
            "      <segment bytes=\"{slice_size}\" number=\"{}\">{mid}</segment>\n",
            p + 1
        ));
    }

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
                    } else if let Some(mid) = cmd.strip_prefix("BODY ") {
                        let mid = mid.trim().to_string();
                        if let Some(body) = srv_bodies.get(&mid) {
                            let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                            resp.extend_from_slice(&dot_stuff_body(body));
                            if w.write_all(&resp).await.is_err() {
                                break;
                            }
                            let _ = w.flush().await;
                        }
                    }
                }
            });
        }
    });

    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.par2_streaming_verify = true;
    cfg.servers = vec![ServerConfig {
        name: "s_par2".into(),
        host: "127.0.0.1".into(),
        port,
        connections: 2,
        ..Default::default()
    }];
    let engine = NzbEngine::new(cfg).unwrap();

    let nzb_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
           <file poster=\"t\" date=\"1700000000\" subject=\"Set [1/2] - &quot;payload.par2&quot; yEnc (1/1)\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"{}\" number=\"1\">par2_idx@engine.test</segment></segments>\n\
           </file>\n\
           <file poster=\"t\" date=\"1700000000\" subject=\"Set [2/2] - &quot;payload.bin&quot; yEnc (1/{num_parts})\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments>\n{data_seg_xml}    </segments>\n\
           </file>\n\
         </nzb>",
        par2_bytes.len()
    );
    let add = engine
        .add_nzb_bytes(
            "par2_stream.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("Par2StreamJob".into()),
                pp: Some(PostProcessLevel::Repair),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    // Run download phase alone first so we can inspect streaming_par2 before postproc consumes it
    assert!(engine.download_next_job().await.unwrap());
    let verified_slices = engine
        .pending_postproc
        .lock()
        .get(&nzo_id)
        .map(|p| p.streaming_par2.streaming_verified_slices)
        .unwrap_or(0);
    assert_eq!(
        verified_slices, num_parts,
        "parallel worker threads must verify all {num_parts} PAR2 slices during download"
    );

    assert!(engine.postproc_next_job().await.unwrap());
    let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(hist.status, "Completed");
    assert!(
        hist.stage_log
            .iter()
            .any(|s| s.actions.iter().any(|a| a.contains("reread=0B"))),
        "postproc should reuse streaming PAR2 verification results with reread=0B; stages={:?}",
        hist.stage_log
    );
    srv.abort();
}

#[tokio::test]
async fn idle_background_loops_wake_immediately_on_job_add() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = Config::with_base_dir(tmp.path().join("data"));
    let engine = NzbEngine::new(cfg).unwrap();
    let loops = engine.spawn_background_loops();

    // Let loops settle into their 1s idle wait
    tokio::time::sleep(Duration::from_millis(80)).await;

    let nzb_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="t" date="1700000000" subject="Wake [1/1] - &quot;wake.bin&quot; yEnc (1/1)">
<groups><group>alt.binaries.test</group></groups>
<segments>
  <segment bytes="1024" number="1">wake_missing@engine.test</segment>
</segments>
  </file>
</nzb>"#;

    let t0 = Instant::now();
    let add = engine
        .add_nzb_bytes(
            "wake.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("WakeJob".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = &add.nzo_ids[0];

    // With 1s idle fallback, immediate event-driven wakeup must process this job in well under 500ms
    let mut done = false;
    for _ in 0..50 {
        if engine.store.get_history_item(nzo_id).unwrap().is_some() {
            done = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let elapsed = t0.elapsed();
    engine.request_shutdown();
    loops.abort_all();
    assert!(done, "background loop must process newly added job");
    assert!(
        elapsed < Duration::from_millis(400),
        "event-driven wakeup must not wait for 1s idle timer; elapsed={elapsed:?}"
    );
}

#[tokio::test]
async fn queue_edits_cannot_replay_stale_worker_state() {
    let tmp = tempfile::tempdir().unwrap();
    let engine = NzbEngine::new(Config::with_base_dir(tmp.path())).unwrap();
    let xml = br#"<nzb><file subject="test.bin"><segments><segment number="1" bytes="128">id@test</segment></segments></file></nzb>"#;
    let add = engine
        .add_nzb_bytes("test.nzb", xml, Default::default())
        .await
        .unwrap();
    let id = &add.nzo_ids[0];
    let mut stale = engine.get_job(id).unwrap().unwrap();
    let mut worker = stale.clone();
    worker.status = JobStatus::Verifying;
    worker.bytes_downloaded = 128;
    engine.store.update_job_progress(&worker).unwrap();
    stale.category = "tv".into();
    engine.store.update_job_category(&stale).unwrap();
    engine.store.persist_queue_order(&[stale]).unwrap();
    engine.change_job_priority(id, Priority::High).unwrap();
    let latest = engine.get_job(id).unwrap().unwrap();
    assert_eq!(latest.category, "tv");
    assert_eq!(latest.priority, Priority::High);
    assert_eq!(latest.status, JobStatus::Verifying);
    assert_eq!(latest.bytes_downloaded, 128);
}

#[cfg(unix)]
struct RestoreDirModeOnDrop(std::path::PathBuf);

#[cfg(unix)]
impl Drop for RestoreDirModeOnDrop {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
    }
}

#[cfg(unix)]
fn make_p2_02b_watch_nzb(title: &str, seg_id: &str) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
           <head><meta type=\"title\">{title}</meta></head>\n\
           <file poster=\"p@test\" date=\"1700000000\" subject='\"{title}.bin\" yEnc (1/1)'>\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"512\" number=\"1\">{seg_id}@watch.test</segment></segments>\n\
           </file>\n\
         </nzb>"
    )
    .into_bytes()
}

#[cfg(unix)]
fn build_p2_02b_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip_bytes = Vec::new();
    let mut central_dir = Vec::new();

    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let crc = crc32fast::hash(data);
        let size = data.len() as u32;
        let name_len = name_bytes.len() as u16;
        let local_offset = zip_bytes.len() as u32;

        zip_bytes.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        zip_bytes.extend_from_slice(&20u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&crc.to_le_bytes());
        zip_bytes.extend_from_slice(&size.to_le_bytes());
        zip_bytes.extend_from_slice(&size.to_le_bytes());
        zip_bytes.extend_from_slice(&name_len.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(name_bytes);
        zip_bytes.extend_from_slice(data);

        central_dir.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
        central_dir.extend_from_slice(&20u16.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&size.to_le_bytes());
        central_dir.extend_from_slice(&size.to_le_bytes());
        central_dir.extend_from_slice(&name_len.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u32.to_le_bytes());
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = zip_bytes.len() as u32;
    let cd_size = central_dir.len() as u32;
    let count = entries.len() as u16;
    zip_bytes.extend_from_slice(&central_dir);

    zip_bytes.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&count.to_le_bytes());
    zip_bytes.extend_from_slice(&count.to_le_bytes());
    zip_bytes.extend_from_slice(&cd_size.to_le_bytes());
    zip_bytes.extend_from_slice(&cd_offset.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes
}

#[cfg(unix)]
#[tokio::test]
async fn watch_scan_readonly_dir_persists_ingested_and_rejected_state_across_restart() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let watch_dir = tmp.path().join("watch_ro_restart");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&watch_dir).unwrap();

    let valid_path = watch_dir.join("readonly.nzb");
    let corrupt_path = watch_dir.join("corrupt.nzb");
    std::fs::write(
        &valid_path,
        make_p2_02b_watch_nzb("ReadOnlyRestartJob", "ro-restart-1"),
    )
    .unwrap();
    std::fs::write(&corrupt_path, b"<nzb>not valid xml").unwrap();

    let mut cfg = Config::with_base_dir(&data_dir);
    cfg.watch_dir = Some(watch_dir.clone());

    std::fs::set_permissions(&watch_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    let _ro_guard = RestoreDirModeOnDrop(watch_dir.clone());

    // Engine 1: scan 4 times -> 1 job enqueued, corrupt file permanently rejected.
    let engine1 = NzbEngine::new(cfg.clone()).unwrap();
    let mut enqueued_e1 = Vec::new();
    for _ in 0..4 {
        let rep = engine1.scan_watch_dir(true).await.unwrap();
        enqueued_e1.extend(rep.enqueued_jobs);
    }
    assert_eq!(
        enqueued_e1.len(),
        1,
        "Engine 1 must enqueue readonly.nzb exactly once across 4 scans"
    );
    let first_nzo_id = enqueued_e1[0].clone();
    let persisted = engine1.store.list_watch_file_states().unwrap();
    assert_eq!(persisted.len(), 2, "persisted watch state: {persisted:?}");
    assert!(persisted
        .iter()
        .any(|r| r.path == valid_path.to_string_lossy() && r.status == "ingested"));
    assert!(persisted
        .iter()
        .any(|r| r.path == corrupt_path.to_string_lossy() && r.status == "rejected"));
    drop(engine1);

    // Engine 2 on the exact same SQLite DB & watch dir: scan 4 times -> 0 new jobs, 0 re-rejections.
    let engine2 = NzbEngine::new(cfg).unwrap();
    for idx in 0..4 {
        let rep = engine2.scan_watch_dir(true).await.unwrap();
        assert!(
            rep.enqueued_jobs.is_empty()
                && rep.skipped_in_progress.is_empty()
                && rep.failed_files.is_empty(),
            "Engine 2 scan {} must skip persisted ingested/rejected watch files: {rep:?}",
            idx + 1
        );
    }
    let jobs_after_restart = engine2.store.list_active_jobs().unwrap();
    assert_eq!(jobs_after_restart.len(), 1);
    assert_eq!(jobs_after_restart[0].nzo_id, first_nzo_id);

    // Restore write permissions and overwrite both files with modified valid NZBs -> both enqueue.
    std::fs::set_permissions(&watch_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(
        &valid_path,
        make_p2_02b_watch_nzb("ReadOnlyRestartJobUpdatedLonger", "ro-restart-2"),
    )
    .unwrap();
    std::fs::write(
        &corrupt_path,
        make_p2_02b_watch_nzb("RepairedCorruptJob", "ro-restart-3"),
    )
    .unwrap();

    let scan_mod1 = engine2.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan_mod1.skipped_in_progress.len(), 2);
    let scan_mod2 = engine2.scan_watch_dir(true).await.unwrap();
    assert_eq!(
        scan_mod2.enqueued_jobs.len(),
        2,
        "modified watch files must be enqueued after overwrite: {scan_mod2:?}"
    );
    assert!(!valid_path.exists());
    assert!(!corrupt_path.exists());
    assert_eq!(engine2.store.list_active_jobs().unwrap().len(), 3);
    assert!(
        engine2.store.list_watch_file_states().unwrap().is_empty(),
        "watch_file_state rows must be deleted once modified files are removed"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn watch_scan_partial_multi_nzb_container_persists_across_restart() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let watch_dir = tmp.path().join("watch_partial_restart");
    let script_dir = tmp.path().join("scripts");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&watch_dir).unwrap();
    std::fs::create_dir_all(&script_dir).unwrap();

    let mut cfg = Config::with_base_dir(&data_dir);
    let download_dir = cfg.download_dir.clone();
    std::fs::create_dir_all(&download_dir).unwrap();
    let _dl_guard = RestoreDirModeOnDrop(download_dir.clone());

    let seen_first = tmp.path().join("seen_first.flag");
    let locked_once = tmp.path().join("locked_once.flag");
    let script_path = script_dir.join("flip_dl_ro_restart.sh");
    let script_body = format!(
        "#!/bin/sh\n\
         if [ ! -f \"{first}\" ]; then\n\
           touch \"{first}\"\n\
         elif [ ! -f \"{locked}\" ]; then\n\
           touch \"{locked}\"\n\
           chmod 0555 \"{dl}\"\n\
         fi\n\
         echo 1\n",
        first = seen_first.display(),
        locked = locked_once.display(),
        dl = download_dir.display(),
    );
    std::fs::write(&script_path, script_body).unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    cfg.watch_dir = Some(watch_dir.clone());
    cfg.script_dir = Some(script_dir);
    cfg.pre_script = Some("flip_dl_ro_restart.sh".into());

    let nzb_a = make_p2_02b_watch_nzb("RestartBatchAlpha", "rbatch-seg-a");
    let nzb_b = make_p2_02b_watch_nzb("RestartBatchBeta", "rbatch-seg-b");
    let zip_bytes = build_p2_02b_stored_zip(&[("a.nzb", &nzb_a), ("b.nzb", &nzb_b)]);
    let batch_zip = watch_dir.join("batch.zip");
    std::fs::write(&batch_zip, zip_bytes).unwrap();

    // Engine 1: a.nzb enqueues, b.nzb fails transiently -> batch.zip retained with partial state in SQLite.
    let engine1 = NzbEngine::new(cfg.clone()).unwrap();
    let scan1 = engine1.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan1.skipped_in_progress, vec![batch_zip.clone()]);

    let scan2 = engine1.scan_watch_dir(true).await.unwrap();
    std::fs::set_permissions(&download_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(scan2.enqueued_jobs.len(), 1, "scan2: {scan2:?}");
    assert_eq!(scan2.failed_files.len(), 1, "scan2: {scan2:?}");
    assert!(scan2.removed_files.is_empty(), "scan2: {scan2:?}");
    assert!(batch_zip.exists());

    let partial_rows = engine1.store.list_watch_file_states().unwrap();
    assert_eq!(partial_rows.len(), 1, "partial rows: {partial_rows:?}");
    assert_eq!(partial_rows[0].path, batch_zip.to_string_lossy());
    assert_eq!(partial_rows[0].status, "partial");
    assert_eq!(partial_rows[0].completed_indices, vec![0]);
    assert!(partial_rows[0].had_enqueued);
    drop(engine1);

    // Engine 2 on the same SQLite DB & watch dir: only b.nzb enqueues, batch.zip removed.
    let engine2 = NzbEngine::new(cfg).unwrap();
    let scan3 = engine2.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan3.skipped_in_progress, vec![batch_zip.clone()]);

    let scan4 = engine2.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan4.enqueued_jobs.len(), 1, "scan4: {scan4:?}");
    assert!(scan4.failed_files.is_empty(), "scan4: {scan4:?}");
    assert_eq!(scan4.removed_files, vec![batch_zip.clone()]);
    assert!(!batch_zip.exists(), "batch.zip must be removed once complete");

    let mut names: Vec<String> = engine2
        .store
        .list_active_jobs()
        .unwrap()
        .into_iter()
        .map(|j| j.name)
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            "RestartBatchAlpha".to_string(),
            "RestartBatchBeta".to_string(),
        ],
        "a.nzb must NOT be duplicated across restart when retrying b.nzb"
    );
    assert!(
        engine2.store.list_watch_file_states().unwrap().is_empty(),
        "partial watch_file_state row must be deleted after container completes"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn watch_scan_persists_per_entry_container_progress_before_mid_container_crash() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let watch_dir = tmp.path().join("watch_mid_crash");
    let script_dir = tmp.path().join("scripts");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&watch_dir).unwrap();
    std::fs::create_dir_all(&script_dir).unwrap();

    let first_seen = tmp.path().join("first_seen.flag");
    let second_started = tmp.path().join("second_started.flag");
    let release_second = tmp.path().join("release_second.flag");
    let script_path = script_dir.join("pause_second_entry.sh");
    let script_body = format!(
        "#!/bin/sh\n\
         if [ ! -f \"{first}\" ]; then\n\
           touch \"{first}\"\n\
           echo 1\n\
           exit 0\n\
         fi\n\
         touch \"{started}\"\n\
         i=0\n\
         while [ ! -f \"{release}\" ] && [ \"$i\" -lt 200 ]; do\n\
           sleep 0.05\n\
           i=$((i + 1))\n\
         done\n\
         echo 1\n",
        first = first_seen.display(),
        started = second_started.display(),
        release = release_second.display(),
    );
    std::fs::write(&script_path, script_body).unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut cfg = Config::with_base_dir(&data_dir);
    cfg.watch_dir = Some(watch_dir.clone());
    cfg.script_dir = Some(script_dir);
    cfg.pre_script = Some("pause_second_entry.sh".into());

    let nzb_first = make_p2_02b_watch_nzb("MidCrashAlpha", "mid-crash-seg-a");
    let nzb_second = make_p2_02b_watch_nzb("MidCrashBeta", "mid-crash-seg-b");
    let zip_bytes =
        build_p2_02b_stored_zip(&[("first.nzb", &nzb_first), ("second.nzb", &nzb_second)]);
    let batch_zip = watch_dir.join("batch.zip");
    std::fs::write(&batch_zip, zip_bytes).unwrap();

    let engine1 = std::sync::Arc::new(NzbEngine::new(cfg.clone()).unwrap());
    let scan1 = engine1.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan1.skipped_in_progress, vec![batch_zip.clone()]);

    // Pass 2 claims batch.zip, ingests first.nzb, and blocks in second.nzb's pre_script.
    let engine1_bg = std::sync::Arc::clone(&engine1);
    let scan2_task = tokio::spawn(async move { engine1_bg.scan_watch_dir(true).await });

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while !second_started.exists() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for second.nzb pre_script to start"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    // While add_nzb_bytes_for_watch is still in flight on second.nzb, SQLite MUST already hold
    // partial progress for entry 0 on the active claim path.
    let mid_rows = engine1.store.list_watch_file_states().unwrap();
    assert_eq!(mid_rows.len(), 1, "mid-container rows: {mid_rows:?}");
    let claim_row = &mid_rows[0];
    assert!(
        claim_row.path.contains(".nzbrush_claim_") && claim_row.path.ends_with("_batch.zip"),
        "expected persisted partial state on active claim path, got {claim_row:?}"
    );
    assert_eq!(claim_row.status, "partial");
    assert_eq!(claim_row.completed_indices, vec![0]);
    assert!(claim_row.had_enqueued);
    assert_eq!(engine1.store.list_active_jobs().unwrap().len(), 1);

    // Simulate abrupt mid-container crash leaving the .nzbrush_claim_*_batch.zip file on disk.
    scan2_task.abort();
    let _ = scan2_task.await;
    std::fs::write(&release_second, b"ok").unwrap();
    drop(engine1);

    let claim_path = std::path::PathBuf::from(&claim_row.path);
    assert!(
        claim_path.exists(),
        "orphaned claim file must remain on disk after mid-container crash"
    );
    assert!(!batch_zip.exists());

    // Engine 2 on the same SQLite DB recovers the orphaned claim, skips entry 0, enqueues ONLY second.nzb.
    let engine2 = NzbEngine::new(cfg).unwrap();
    let scan_recover = engine2.scan_watch_dir(true).await.unwrap();
    assert_eq!(
        scan_recover.enqueued_jobs.len(),
        1,
        "Engine 2 must enqueue only second.nzb: {scan_recover:?}"
    );
    assert!(scan_recover.failed_files.is_empty(), "{scan_recover:?}");
    assert!(!claim_path.exists(), "claim file must be removed");
    assert!(!batch_zip.exists(), "restored batch.zip must be removed");

    let mut names: Vec<String> = engine2
        .store
        .list_active_jobs()
        .unwrap()
        .into_iter()
        .map(|j| j.name)
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["MidCrashAlpha".to_string(), "MidCrashBeta".to_string()],
        "first.nzb must NOT be duplicated after mid-container crash"
    );
    assert!(
        engine2.store.list_watch_file_states().unwrap().is_empty(),
        "watch_file_state must be empty after container completes"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn watch_scan_ingested_claim_remove_failure_cleans_up_without_duplicating() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let watch_dir = tmp.path().join("watch_claim_rm_fail");
    let script_dir = tmp.path().join("scripts");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&watch_dir).unwrap();
    std::fs::create_dir_all(&script_dir).unwrap();
    let _watch_guard = RestoreDirModeOnDrop(watch_dir.clone());

    let script_path = script_dir.join("lock_watch_dir_on_ingest.sh");
    let script_body = format!(
        "#!/bin/sh\n\
         chmod 0555 \"{watch}\"\n\
         echo 1\n",
        watch = watch_dir.display(),
    );
    std::fs::write(&script_path, script_body).unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut cfg = Config::with_base_dir(&data_dir);
    cfg.watch_dir = Some(watch_dir.clone());
    cfg.script_dir = Some(script_dir);
    cfg.pre_script = Some("lock_watch_dir_on_ingest.sh".into());

    // Part 1: Same-engine cleanup after transient remove_file failure on a claimed NZB.
    let nzb1 = watch_dir.join("claim_cleanup_one.nzb");
    std::fs::write(
        &nzb1,
        make_p2_02b_watch_nzb("ClaimCleanupOne", "claim-rm-seg-1"),
    )
    .unwrap();

    let engine1 = NzbEngine::new(cfg.clone()).unwrap();
    let scan1 = engine1.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan1.skipped_in_progress, vec![nzb1.clone()]);

    // Scan 2 atomically claims nzb1, pre_script chmods watch_dir to 0o555, job enqueues,
    // and remove_file(&claim_path) fails with PermissionDenied.
    let scan2 = engine1.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan2.enqueued_jobs.len(), 1, "scan2: {scan2:?}");
    assert!(scan2.removed_files.is_empty(), "scan2: {scan2:?}");
    assert!(!nzb1.exists());

    let persisted1 = engine1.store.list_watch_file_states().unwrap();
    assert_eq!(persisted1.len(), 1, "persisted1: {persisted1:?}");
    assert!(
        persisted1[0].path.contains(".nzbrush_claim_")
            && persisted1[0].path.ends_with("_claim_cleanup_one.nzb"),
        "expected ingested marker on claim path: {persisted1:?}"
    );
    assert_eq!(persisted1[0].status, "ingested");
    let claim1 = std::path::PathBuf::from(&persisted1[0].path);
    assert!(claim1.exists());

    // While watch_dir is still 0o555, another scan must NOT restore or duplicate the job.
    let scan3 = engine1.scan_watch_dir(true).await.unwrap();
    assert!(
        scan3.enqueued_jobs.is_empty()
            && scan3.failed_files.is_empty()
            && scan3.skipped_in_progress.is_empty(),
        "scan3 while read-only: {scan3:?}"
    );
    assert!(claim1.exists());
    assert_eq!(engine1.store.list_active_jobs().unwrap().len(), 1);

    // Restore 0o755 -> next scan deletes claim1 cleanly with 0 duplicate jobs and prunes DB row.
    std::fs::set_permissions(&watch_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let scan4 = engine1.scan_watch_dir(true).await.unwrap();
    assert!(
        scan4.enqueued_jobs.is_empty()
            && scan4.failed_files.is_empty()
            && scan4.skipped_in_progress.is_empty(),
        "scan4 after chmod 0755: {scan4:?}"
    );
    assert!(!claim1.exists(), "ingested claim1 must be deleted");
    assert!(!nzb1.exists(), "original nzb1 must NOT be restored");
    assert_eq!(engine1.store.list_active_jobs().unwrap().len(), 1);
    assert!(engine1.store.list_watch_file_states().unwrap().is_empty());

    // Part 2: Cross-restart Engine 2 cleanup on the same SQLite DB.
    let nzb2 = watch_dir.join("claim_cleanup_two.nzb");
    std::fs::write(
        &nzb2,
        make_p2_02b_watch_nzb("ClaimCleanupTwo", "claim-rm-seg-2"),
    )
    .unwrap();
    let scan5 = engine1.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan5.skipped_in_progress, vec![nzb2.clone()]);
    let scan6 = engine1.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan6.enqueued_jobs.len(), 1, "scan6: {scan6:?}");
    let persisted2 = engine1.store.list_watch_file_states().unwrap();
    assert_eq!(persisted2.len(), 1);
    assert_eq!(persisted2[0].status, "ingested");
    let claim2 = std::path::PathBuf::from(&persisted2[0].path);
    assert!(claim2.exists());
    drop(engine1);

    // Engine 2 hydrates from SQLite: still 0o555 -> no duplicate; then 0o755 -> deletes claim2 with 0 duplicates.
    let engine2 = NzbEngine::new(cfg).unwrap();
    let scan7 = engine2.scan_watch_dir(true).await.unwrap();
    assert!(
        scan7.enqueued_jobs.is_empty()
            && scan7.failed_files.is_empty()
            && scan7.skipped_in_progress.is_empty(),
        "Engine 2 scan while 0o555: {scan7:?}"
    );
    assert!(claim2.exists());
    assert_eq!(engine2.store.list_active_jobs().unwrap().len(), 2);

    std::fs::set_permissions(&watch_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let scan8 = engine2.scan_watch_dir(true).await.unwrap();
    assert!(
        scan8.enqueued_jobs.is_empty()
            && scan8.failed_files.is_empty()
            && scan8.skipped_in_progress.is_empty(),
        "Engine 2 cleanup scan after 0o755: {scan8:?}"
    );
    assert!(!claim2.exists(), "ingested claim2 must be deleted after restart");
    assert!(!nzb2.exists(), "original nzb2 must NOT be restored");
    assert_eq!(
        engine2.store.list_active_jobs().unwrap().len(),
        2,
        "total active jobs must stay 2 with 0 duplicates"
    );
    assert!(
        engine2.store.list_watch_file_states().unwrap().is_empty(),
        "watch_file_state must be empty after cleanup"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_unpack_offloads_encrypted_compressed_rar_and_records_stage_summary() {
    use nzbrush_core::archive::create_rar4_volumes_real;
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src_vols");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload: Vec<u8> = (0..256 * 1024usize)
        .map(|i| ((i * 31 + (i >> 7)) & 0xFF) as u8)
        .collect();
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
        Some("du-bg-pass"),
    )
    .unwrap();

    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut nzb = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n",
    );
    // Intentionally list volumes out of order in NZB to exercise volume sorting + background DU worker.
    for idx in [2usize, 0, 3, 1] {
        let vname = &vol_names[idx];
        let vbytes = std::fs::read(&vol_paths[idx]).unwrap();
        let mid = format!("bg-du-{idx}@test.local");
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

    let bodies = Arc::new(bodies);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_bodies = Arc::clone(&bodies);
    let srv = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let bmap = Arc::clone(&srv_bodies);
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
                        if let Some(raw) = bmap.get(mid) {
                            let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                            resp.extend_from_slice(&dot_stuff_body(raw));
                            let _ = w.write_all(&resp).await;
                        } else {
                            let _ = w.write_all(b"430 missing\r\n").await;
                        }
                        let _ = w.flush().await;
                    }
                    line.clear();
                }
            });
        }
    });

    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.direct_unpack = true;
    cfg.direct_write = true;
    cfg.servers = vec![ServerConfig {
        name: "bg_du_sim".into(),
        display_name: "bg_du_sim".into(),
        host: "127.0.0.1".into(),
        port,
        connections: 3,
        priority: 0,
        enabled: true,
        timeout_secs: 10,
        ..Default::default()
    }];

    let eng = NzbEngine::new(cfg).unwrap();
    let add = eng
        .add_nzb_bytes(
            "show{{du-bg-pass}}.nzb",
            nzb.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();
    let loops = eng.spawn_background_loops();

    let deadline = Instant::now() + Duration::from_secs(15);
    let hist = loop {
        assert!(Instant::now() < deadline, "Direct Unpack job timed out");
        let list = eng.store.list_history(false, false, None, None).unwrap();
        if let Some(h) = list.into_iter().find(|h| h.nzo_id == nzo_id) {
            break h;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    };
    assert_eq!(hist.status, "Completed");
    assert!(
        hist.stage_log.iter().any(|s| {
            s.name == "Download"
                && s.actions
                    .iter()
                    .any(|a| a.contains("Direct Unpack: completed (1 file)"))
        }),
        "Download stage_log must record Direct Unpack completion: {:?}",
        hist.stage_log
    );
    let storage = PathBuf::from(&hist.storage);
    let delivered = if storage.is_file() {
        storage
    } else {
        storage.join("show.bin")
    };
    assert_eq!(std::fs::read(&delivered).unwrap(), payload);

    loops.abort_all();
    srv.abort();
}
