use super::*;
use nzbrush_core::config::{NotificationChannel, NotificationChannelKind};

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
    assert_eq!(hist.fail_message, "Download failed - Not on your server(s)");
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
async fn enqueue_add_url_async_returns_immediately_on_silent_server_with_fetching_placeholder() {
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // Accept TCP connections and hold them silent without sending bytes.
    let srv = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            held.push(sock);
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.proxy.no_proxy = vec!["127.0.0.1".into()];
    let engine = NzbEngine::new(cfg).unwrap();

    let url = format!("http://127.0.0.1:{port}/slow.nzb?apikey=SilentSecret999");
    let t0 = Instant::now();
    let nzo_id = engine
        .enqueue_add_url_async(url, AddJobOptions::default())
        .unwrap();
    let elapsed = t0.elapsed();

    assert!(
        elapsed < Duration::from_millis(100),
        "enqueue_add_url_async must return immediately; elapsed={elapsed:?}"
    );

    let job = engine
        .store
        .get_job(&nzo_id)
        .unwrap()
        .expect("placeholder job must exist in store");
    assert_eq!(job.status, JobStatus::Fetching);
    assert!(
        !job.name.contains("SilentSecret999"),
        "placeholder display name must redact API key: {}",
        job.name
    );
    assert!(
        !job.source.origin.contains("SilentSecret999"),
        "placeholder source origin must redact API key: {}",
        job.source.origin
    );
    assert!(
        engine
            .store
            .list_active_jobs()
            .unwrap()
            .iter()
            .any(|j| j.nzo_id == nzo_id && j.status == JobStatus::Fetching),
        "Fetching placeholder must be visible in active queue"
    );
    assert!(
        !engine.download_next_job().await.unwrap(),
        "download scheduler must never attempt to download a Fetching placeholder"
    );

    // User deleting a Fetching placeholder removes it cleanly without failing later.
    assert!(engine.delete_job(&nzo_id, true).unwrap());
    assert!(engine.store.get_job(&nzo_id).unwrap().is_none());

    engine.request_shutdown();
    srv.abort();
}

#[tokio::test]
async fn enqueue_add_url_async_404_and_malformed_nzb_record_redacted_failed_history() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if req.starts_with("GET /missing.nzb") {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found".to_string()
                } else {
                    let body = "<html>not a valid nzb</html>";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/x-nzb\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    )
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.proxy.no_proxy = vec!["127.0.0.1".into()];
    let engine = NzbEngine::new(cfg).unwrap();

    // 1. HTTP 404 URL with secret query parameter
    let nzo_404 = engine
        .enqueue_add_url_async(
            format!("http://127.0.0.1:{port}/missing.nzb?apikey=SecretKey404"),
            AddJobOptions::default(),
        )
        .unwrap();

    let mut hist_404 = None;
    for _ in 0..100 {
        if let Some(h) = engine.store.get_history_item(&nzo_404).unwrap() {
            hist_404 = Some(h);
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let hist_404 = hist_404.expect("404 URL fetch must record Failed history entry");
    assert_eq!(hist_404.nzo_id, nzo_404);
    assert_eq!(hist_404.status, "Failed");
    assert!(
        hist_404.fail_message.starts_with("URL Fetching failed;"),
        "unexpected 404 fail_message: {}",
        hist_404.fail_message
    );
    assert!(
        !hist_404.fail_message.contains("SecretKey404"),
        "API key must be redacted in fail_message: {}",
        hist_404.fail_message
    );
    assert!(
        hist_404.fail_message.contains("apikey=**********"),
        "API key should be masked in fail_message: {}",
        hist_404.fail_message
    );
    assert!(
        engine.store.get_job(&nzo_404).unwrap().is_none(),
        "failed URL placeholder must be removed from jobs table"
    );
    assert!(!hist_404.stage_log.is_empty());

    // 2. HTTP 200 with malformed / empty NZB payload
    let nzo_bad = engine
        .enqueue_add_url_async(
            format!("http://127.0.0.1:{port}/broken.nzb?apikey=SecretKeyBad"),
            AddJobOptions::default(),
        )
        .unwrap();

    let mut hist_bad = None;
    for _ in 0..100 {
        if let Some(h) = engine.store.get_history_item(&nzo_bad).unwrap() {
            hist_bad = Some(h);
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let hist_bad = hist_bad.expect("malformed NZB fetch must record Failed history entry");
    assert_eq!(hist_bad.nzo_id, nzo_bad);
    assert_eq!(hist_bad.status, "Failed");
    assert!(
        hist_bad
            .fail_message
            .starts_with("URL Fetching failed; Empty NZB file broken.nzb"),
        "unexpected malformed NZB fail_message: {}",
        hist_bad.fail_message
    );
    assert!(
        !hist_bad.fail_message.contains("SecretKeyBad"),
        "API key must not leak in malformed NZB fail_message: {}",
        hist_bad.fail_message
    );
    assert!(
        engine.store.get_job(&nzo_bad).unwrap().is_none(),
        "malformed NZB placeholder must be removed from jobs table"
    );
    let warnings = engine.store.list_warnings().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w.text.contains("URL Fetching failed;") && !w.text.contains("SecretKey")),
        "URL fetch failures must record redacted warnings: {warnings:?}"
    );

    engine.request_shutdown();
    srv.abort();
}

#[tokio::test]
async fn enqueue_add_url_async_valid_nzb_replaces_placeholder_under_same_nzo_id() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let valid_nzb = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="poster@example.com" date="1700000000" subject="Release [1/1] - &quot;movie.mkv&quot; yEnc (1/2)">
<groups><group>alt.binaries.test</group></groups>
<segments>
  <segment bytes="512" number="1">seg1@asyncurl.test</segment>
  <segment bytes="512" number="2">seg2@asyncurl.test</segment>
</segments>
  </file>
</nzb>"#;
    let body_bytes = valid_nzb.as_bytes().to_vec();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let body = body_bytes.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/x-nzb\r\n\
                     Content-Disposition: attachment; filename=\"release.nzb\"\r\n\
                     X-DNZB-Name: AsyncFetchedMovie\r\n\
                     X-DNZB-Category: movies\r\n\
                     X-DNZB-Password: HeaderPass123\r\n\
                     Content-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.flush().await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.proxy.no_proxy = vec!["127.0.0.1".into()];
    cfg.nzb_backup_dir = Some(tmp.path().join("backup"));
    cfg.categories.push(CategoryConfig {
        name: "movies".into(),
        ..Default::default()
    });
    let engine = NzbEngine::new(cfg).unwrap();

    let nzo_id = engine
        .enqueue_add_url_async(
            format!("http://127.0.0.1:{port}/getnzb?id=42&apikey=ValidUrlSecret"),
            AddJobOptions::default(),
        )
        .unwrap();

    let mut populated = None;
    for _ in 0..100 {
        if let Some(j) = engine.store.get_job(&nzo_id).unwrap() {
            if j.status == JobStatus::Queued {
                populated = Some(j);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let populated = populated.expect("valid URL fetch must replace placeholder with Queued job");
    assert_eq!(populated.nzo_id, nzo_id);
    assert_eq!(populated.status, JobStatus::Queued);
    assert_eq!(populated.name, "AsyncFetchedMovie");
    assert_eq!(populated.category, "movies");
    assert_eq!(populated.password.as_deref(), Some("HeaderPass123"));
    assert_eq!(populated.bytes_total, 1024);
    assert!(!populated.source.origin.contains("ValidUrlSecret"));

    let files = engine.store.get_job_files(&nzo_id).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].filename, "movie.mkv");
    let segs = engine.store.get_file_segments(&nzo_id, 0).unwrap();
    assert_eq!(segs.len(), 2);
    assert!(
        tmp.path()
            .join("backup")
            .join(format!("{nzo_id}.nzb"))
            .is_file(),
        "NZB backup file must be written under the placeholder's nzo_id"
    );

    engine.request_shutdown();
    srv.abort();
}

#[tokio::test]
async fn test_recover_pending_fetches_resumes_and_cleans_legacy_placeholders() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let nzb_body = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="a@b.c" date="1700000000" subject="recovered.bin (1/1)">
<groups><group>alt.binaries.test</group></groups>
<segments>
  <segment bytes="512" number="1">rec-seg1@test</segment>
</segments>
  </file>
</nzb>"#
        .to_vec();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen_secret = Arc::new(AtomicBool::new(false));
    let seen_secret_srv = Arc::clone(&seen_secret);
    let body_clone = nzb_body.clone();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let body = body_clone.clone();
            let flag = Arc::clone(&seen_secret_srv);
            tokio::spawn(async move {
                let mut req = [0u8; 4096];
                let n = sock.read(&mut req).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req[..n]);
                if req_str.contains("apikey=RestartSecret99") {
                    flag.store(true, Ordering::SeqCst);
                }
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/x-nzb\r\n\
                     Content-Disposition: attachment; filename=\"recovered.nzb\"\r\n\
                     Content-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.flush().await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let make_cfg = || {
        let mut cfg = Config::with_base_dir(data_dir.clone());
        cfg.proxy.no_proxy = vec!["127.0.0.1".into()];
        cfg
    };

    // Pre-populate SQLite with:
    // 1) A Fetching placeholder WITH pending_fetches raw URL (simulating restart/SIGKILL mid-fetch)
    // 2) A legacy Fetching placeholder WITHOUT pending_fetches row
    let raw_url = format!("http://127.0.0.1:{port}/dl?id=7&apikey=RestartSecret99");
    let safe_url = redact_url_secrets(&raw_url);
    let nzo_recoverable = "NZBrush_nzo_recover_test_1".to_string();
    let nzo_legacy = "NZBrush_nzo_legacy_test_2".to_string();
    {
        let eng1 = NzbEngine::new(make_cfg()).unwrap();
        let make_ph = |id: &str, name: &str, paused: bool| JobRecord {
            nzo_id: id.into(),
            name: name.into(),
            source: JobSource {
                kind: "url".into(),
                origin: safe_url.clone(),
                original_filename: None,
            },
            category: "*".into(),
            priority: Priority::High,
            pp_level: PostProcessLevel::default(),
            script: String::new(),
            password: None,
            status: JobStatus::Fetching,
            paused,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: String::new(),
            failure_url: None,
            work_dir: data_dir.join("incomplete").join(id),
            final_dir: None,
            queue_order: 1,
            created_at: Timestamp::now().as_second(),
            completed_at: None,
            bytes_total: 0,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        let ph1 = make_ph(&nzo_recoverable, "CustomRestartJob", true);
        let opts_json = serde_json::to_string(&AddJobOptions {
            name: Some("CustomRestartJob".into()),
            priority: Some(Priority::High),
            ..Default::default()
        })
        .unwrap();
        eng1.store
            .insert_placeholder_job_with_fetch(&ph1, &raw_url, &opts_json)
            .unwrap();

        let ph2 = make_ph(&nzo_legacy, "LegacyStuckFetch", false);
        eng1.store.insert_placeholder_job(&ph2).unwrap();
    }

    // Restart fresh engine and run startup recovery
    let eng2 = NzbEngine::new(make_cfg()).unwrap();
    eng2.recover_pending_fetches();

    // Wait for recoverable job to become Paused (preserving paused=true) and legacy job to enter Failed history
    let mut recovered_job = None;
    let mut legacy_failed = false;
    for _ in 0..100 {
        if recovered_job.is_none() {
            if let Some(j) = eng2.store.get_job(&nzo_recoverable).unwrap() {
                if j.status != JobStatus::Fetching {
                    recovered_job = Some(j);
                }
            }
        }
        if !legacy_failed {
            let hist = eng2.store.list_history(false, true, None, None).unwrap();
            if hist
                .iter()
                .any(|h| h.nzo_id == nzo_legacy && h.status == "Failed")
            {
                legacy_failed = true;
            }
        }
        if recovered_job.is_some() && legacy_failed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let job = recovered_job.expect("Fetching placeholder with stored URL must resume on restart");
    assert!(
        seen_secret.load(Ordering::SeqCst),
        "indexer must receive unredacted raw URL"
    );
    assert_eq!(job.name, "CustomRestartJob");
    assert_eq!(job.priority, Priority::High);
    assert_eq!(job.status, JobStatus::Paused);
    assert!(job.paused);
    assert!(!job.source.origin.contains("RestartSecret99"));
    assert!(
        eng2.store
            .list_fetching_jobs_with_urls()
            .unwrap()
            .is_empty(),
        "no Fetching jobs or pending_fetches may remain after recovery"
    );
    assert!(
        legacy_failed,
        "legacy Fetching job without raw URL must transition to Failed history"
    );

    eng2.request_shutdown();
    srv.abort();
}

#[tokio::test]
async fn queue_timer_cancellation_and_expiry_preserve_automatic_holds() {
    let tmp = tempfile::tempdir().unwrap();
    let engine = NzbEngine::new(Config::with_base_dir(tmp.path())).unwrap();
    for hold in [&engine.quota_paused, &engine.provider_auth_paused] {
        hold.store(true, Ordering::SeqCst);
        engine.pause_global(Some("Automatic hold".into())).await;
        for expire in [false, true] {
            engine.pause_global_for(120, None).await;
            if expire {
                *engine.pause_until.lock() = Some(Timestamp::now());
                engine.check_timed_pause_expiry();
            } else {
                engine.clear_queue_pause().await;
            }
            assert!(engine.is_global_paused());
            assert!(hold.load(Ordering::SeqCst));
            assert!(engine.pause_until.lock().is_none());
            assert_eq!(
                engine.last_pause_reason.lock().as_deref(),
                Some("Automatic hold")
            );
        }
        engine.resume_global().await;
        assert!(!hold.load(Ordering::SeqCst));
    }

    // An earlier retry deadline can expire while credentials still require attention.
    engine.provider_auth_paused.store(true, Ordering::SeqCst);
    engine
        .pause_global(Some("Authentication failed".into()))
        .await;
    engine.pp_provider_paused_jobs.lock().insert("pp".into());
    *engine.provider_limit_backoff_until.lock() = Some(Timestamp::now());
    engine.check_timed_pause_expiry();
    assert!(engine.is_global_paused());
    assert!(engine.pp_provider_paused_jobs.lock().contains("pp"));
}

#[tokio::test]
async fn queue_timer_preserves_provider_retry_deadlines_and_deferred_jobs() {
    let tmp = tempfile::tempdir().unwrap();
    let engine = NzbEngine::new(Config::with_base_dir(tmp.path())).unwrap();
    let later = Timestamp::now() + jiff::SignedDuration::from_secs(300);
    *engine.provider_limit_backoff_until.lock() = Some(later);
    engine.pp_provider_paused_jobs.lock().insert("pp".into());
    engine.deferred_jobs.lock().insert(
        "waiting".into(),
        DeferredJobWait {
            server_name: "provider".into(),
            until: Instant::now() + Duration::from_secs(300),
            server_success_epoch: 0,
        },
    );
    engine
        .deferred_job_rounds
        .lock()
        .insert("waiting".into(), (2, 0, 0));
    engine.pause_global_for(30, None).await;
    *engine.pause_until.lock() = Some(Timestamp::now());
    engine.check_timed_pause_expiry();
    assert_eq!(*engine.pause_until.lock(), Some(later));
    engine.clear_queue_pause().await;
    assert!(engine.is_global_paused());
    assert_eq!(*engine.provider_limit_backoff_until.lock(), Some(later));
    assert!(engine.pp_provider_paused_jobs.lock().contains("pp"));
    // The provider may recover before a later user timer finishes.
    engine.pause_global_for(600, None).await;
    *engine.provider_limit_backoff_until.lock() = Some(Timestamp::now());
    assert!(engine.check_timed_pause_expiry());
    assert!(engine.is_global_paused());
    assert!(engine.pp_provider_paused_jobs.lock().is_empty());
    engine.clear_queue_pause().await;
    assert!(!engine.is_global_paused());
    assert!(engine.is_job_provider_deferred("waiting"));
    assert_eq!(
        engine.deferred_job_rounds.lock().get("waiting"),
        Some(&(2, 0, 0))
    );
    engine.resume_global().await;
    assert!(!engine.is_job_provider_deferred("waiting"));
}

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

#[tokio::test]
async fn category_auto_matching_for_upload_and_url_headers_matches_sabnzbd() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let make_nzb = |meta_cats: &[&str], mid_suffix: &str| {
        let mut head = String::new();
        for c in meta_cats {
            let escaped = c
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            head.push_str(&format!("    <meta type=\"category\">{escaped}</meta>\n"));
        }
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
               <head>\n{head}  </head>\n\
               <file poster=\"t@cat.test\" date=\"1700000000\" subject='Rel \"a.bin\" yEnc (1/1)'>\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments><segment bytes=\"512\" number=\"1\">m-{mid_suffix}@cat.test</segment></segments>\n\
               </file>\n\
             </nzb>"
        )
    };

    let nzb_movie_hier = make_nzb(&["MOVIE > HD"], "hier");
    let nzb_multi_cat = make_nzb(&["Unmapped > Misc", "MOVIE > HD"], "multi");
    let nzb_unmapped = make_nzb(&["Unmapped > Misc"], "unmapped");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let body_unmapped = nzb_unmapped.clone().into_bytes();
    let body_movie = nzb_movie_hier.clone().into_bytes();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let body_unmapped = body_unmapped.clone();
            let body_movie = body_movie.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (disp_filename, extra_hdr, body) = match path {
                    "/dnzb-movie" => (
                        "item.nzb",
                        "X-DNZB-Category: MOVIE > HD\r\n",
                        body_unmapped,
                    ),
                    "/catid-movie" => ("item.nzb", "Category_ID: MOVIEHD\r\n", body_unmapped),
                    "/unmapped-hdr-falls-through" => {
                        ("item.nzb", "X-DNZB-Category: Other > Unknown\r\n", body_movie)
                    }
                    "/unmapped-hdr-to-default" => (
                        "item.nzb",
                        "X-DNZB-Category: Other > Unknown\r\n",
                        body_unmapped,
                    ),
                    "/wire-catid-first" => (
                        "item.nzb",
                        "Category_ID: movies\r\nX-DNZB-Category: tv\r\n",
                        body_unmapped,
                    ),
                    "/wire-dnzb-first" => (
                        "item.nzb",
                        "X-DNZB-Category: tv\r\nCategory_ID: movies\r\n",
                        body_unmapped,
                    ),
                    "/dup-catid-unrecognized-dnzb-tv" => (
                        "item.nzb",
                        "Category_ID: unrecognized\r\nX-DNZB-Category: tv\r\nCategory_ID: movies\r\n",
                        body_unmapped,
                    ),
                    "/hdr-beats-filename-prefix" => (
                        "{{tv}}clip.nzb",
                        "X-DNZB-Category: movies\r\n",
                        body_unmapped,
                    ),
                    "/unmapped-hdr-falls-to-filename-prefix" => (
                        "{{tv}}clip.nzb",
                        "X-DNZB-Category: Unmapped\r\n",
                        body_unmapped,
                    ),
                    _ => ("item.nzb", "", body_unmapped),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/x-nzb\r\n\
                     Content-Disposition: attachment; filename=\"{disp_filename}\"\r\n\
                     {extra_hdr}\
                     Content-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.flush().await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.proxy.no_proxy = vec!["127.0.0.1".into()];
    cfg.categories = vec![
        CategoryConfig::default(),
        CategoryConfig {
            name: "movies".into(),
            order: 0,
            dir: "movies".into(),
            groups: vec![],
            ..Default::default()
        },
        CategoryConfig {
            name: "movie".into(),
            order: 1,
            dir: "MOVIE".into(),
            groups: vec![], // No explicit aliases — relies on SABnzbd prefix matching!
            ..Default::default()
        },
        CategoryConfig {
            name: "tv".into(),
            order: 2,
            dir: "tv".into(),
            groups: vec![],
            ..Default::default()
        },
    ];
    let engine = NzbEngine::new(cfg).unwrap();

    // 1. Direct upload with `<meta type="category">MOVIE > HD</meta>` and empty `movie.groups`
    let up1 = engine
        .add_nzb_bytes(
            "upload_hier.nzb",
            nzb_movie_hier.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        engine.get_job(&up1.nzo_ids[0]).unwrap().unwrap().category,
        "movie"
    );

    // 2. Direct upload with multiple `<meta type="category">` tags takes first matching tag
    let up2 = engine
        .add_nzb_bytes(
            "upload_multi.nzb",
            nzb_multi_cat.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        engine.get_job(&up2.nzo_ids[0]).unwrap().unwrap().category,
        "movie"
    );

    // 3. Direct upload with explicit `cat=*` / `cat=Default` stays `*`, whereas
    //    `cat=None` (omitted or literal `"None"`) auto-categorizes from `<meta type="category">`.
    let up3_star = engine
        .add_nzb_bytes(
            "upload_star.nzb",
            nzb_movie_hier.as_bytes(),
            AddJobOptions {
                category: Some("*".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&up3_star.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "*"
    );

    let up3_default = engine
        .add_nzb_bytes(
            "upload_default.nzb",
            nzb_movie_hier.as_bytes(),
            AddJobOptions {
                category: Some("Default".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&up3_default.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "*"
    );

    let up3_none_literal = engine
        .add_nzb_bytes(
            "upload_none_literal.nzb",
            nzb_movie_hier.as_bytes(),
            AddJobOptions {
                category: Some("None".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&up3_none_literal.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "movie"
    );

    // 4. URL fetch with `cat=*` + `X-DNZB-Category: MOVIE > HD` resolves to `movie`,
    //    while `cat=*` + unmapped `X-DNZB-Category` stays `*` (does NOT fall through to NZB `<meta>`).
    let url1 = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/dnzb-movie"),
            AddJobOptions {
                name: Some("UrlDnzbMovie".into()),
                category: Some("*".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine.get_job(&url1.nzo_ids[0]).unwrap().unwrap().category,
        "movie"
    );

    let url1_unmapped_star = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/unmapped-hdr-falls-through"),
            AddJobOptions {
                name: Some("UrlUnmappedStar".into()),
                category: Some("*".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&url1_unmapped_star.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "*"
    );

    // Explicit `cat=Default` on URL fetch stays `*` even when the server returns a mapped
    // `X-DNZB-Category` header (SABnzbd RC3 only allows header override on omitted cat or `*`).
    let url1_explicit_default = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/hdr-beats-filename-prefix"),
            AddJobOptions {
                name: Some("UrlExplicitDefault".into()),
                category: Some("Default".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&url1_explicit_default.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "*"
    );

    // 5. Async URL fetch with `Category_ID: MOVIEHD` resolves to `movie`
    let async_id = engine
        .enqueue_add_url_async(
            format!("http://127.0.0.1:{port}/catid-movie"),
            AddJobOptions {
                name: Some("AsyncCatIdMovie".into()),
                ..Default::default()
            },
        )
        .unwrap();
    let mut async_job = None;
    for _ in 0..100 {
        if let Some(j) = engine.store.get_job(&async_id).unwrap() {
            if j.status == JobStatus::Queued {
                async_job = Some(j);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(async_job.unwrap().category, "movie");

    // 6. Unmapped `X-DNZB-Category` falls through to NZB `<meta type="category">` (`movie`),
    //    and when NZB is also unmapped, resolves to default `*` (never a phantom unknown cat!).
    let url_ft = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/unmapped-hdr-falls-through"),
            AddJobOptions {
                name: Some("UrlFallthrough".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&url_ft.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "movie"
    );

    let url_def = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/unmapped-hdr-to-default"),
            AddJobOptions {
                name: Some("UrlDefault".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&url_def.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "*"
    );

    // 7. RSS feed / rule category beats `X-DNZB-Category` header on URL fetch!
    let url_rss = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/dnzb-movie"),
            AddJobOptions {
                name: Some("UrlRssWins".into()),
                rss_feed_cat: Some("movies".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&url_rss.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "movies"
    );

    // 8. URL fetch preserves HTTP response header wire arrival order for `Category_ID` / `X-DNZB-Category`.
    let url_catid_first = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/wire-catid-first"),
            AddJobOptions {
                name: Some("UrlWireCatIdFirst".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&url_catid_first.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "movies"
    );

    let url_dnzb_first = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/wire-dnzb-first"),
            AddJobOptions {
                name: Some("UrlWireDnzbFirst".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&url_dnzb_first.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "tv"
    );

    // Duplicate response headers take only the first value per header name:
    // `Category_ID: unrecognized`, `X-DNZB-Category: tv`, `Category_ID: movies` -> `tv`.
    let url_dup_hdrs = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/dup-catid-unrecognized-dnzb-tv"),
            AddJobOptions {
                name: Some("UrlDupHeaders".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&url_dup_hdrs.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "tv"
    );

    // 9. Matched URL `X-DNZB-Category` takes precedence over `{{cat}}` filename prefix;
    //    unmapped `X-DNZB-Category` falls through to `{{cat}}` filename prefix.
    let url_hdr_beats_prefix = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/hdr-beats-filename-prefix"),
            AddJobOptions {
                name: Some("UrlHdrBeatsPrefix".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&url_hdr_beats_prefix.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "movies"
    );

    let url_unmapped_hdr_prefix = engine
        .add_nzb_url(
            &format!("http://127.0.0.1:{port}/unmapped-hdr-falls-to-filename-prefix"),
            AddJobOptions {
                name: Some("UrlUnmappedHdrPrefix".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .get_job(&url_unmapped_hdr_prefix.nzo_ids[0])
            .unwrap()
            .unwrap()
            .category,
        "tv"
    );

    srv.abort();
}

#[tokio::test]
async fn rss_preview_matches_actual_enqueue_category_resolution() {
    use nzbrush_core::config::{RssFilterAction, RssFilterRule};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let make_nzb = |mid_suffix: &str| {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
               <head>\n    <meta type=\"category\">Unmapped &gt; Misc</meta>\n  </head>\n\
               <file poster=\"t@rss.test\" date=\"1700000000\" subject='Rel \"a.bin\" yEnc (1/1)'>\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments><segment bytes=\"512\" number=\"1\">rss-{mid_suffix}@rss.test</segment></segments>\n\
               </file>\n\
             </nzb>"
        )
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let rss_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <rss version=\"2.0\">\n\
           <channel>\n\
             <title>Test Feed</title>\n\
             <item>\n\
               <title>Clip One 1080p</title>\n\
               <guid>guid-item-1</guid>\n\
               <link>http://127.0.0.1:{port}/nzb-1.nzb</link>\n\
               <category>MOVIE &gt; HD</category>\n\
             </item>\n\
             <item>\n\
               <title>Clip Two Misc</title>\n\
               <guid>guid-item-2</guid>\n\
               <link>http://127.0.0.1:{port}/nzb-2.nzb</link>\n\
               <category>Unmapped &gt; Misc</category>\n\
             </item>\n\
           </channel>\n\
         </rss>"
    )
    .into_bytes();
    let nzb1 = make_nzb("item1").into_bytes();
    let nzb2 = make_nzb("item2").into_bytes();

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let rss_xml = rss_xml.clone();
            let nzb1 = nzb1.clone();
            let nzb2 = nzb2.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (content_type, body) = match path {
                    "/feed.xml" => ("application/rss+xml", rss_xml),
                    "/nzb-1.nzb" => ("application/x-nzb", nzb1),
                    "/nzb-2.nzb" => ("application/x-nzb", nzb2),
                    _ => ("text/plain", b"not found".to_vec()),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: {content_type}\r\n\
                     Content-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.flush().await;
            });
        }
    });

    let feed = RssFeedConfig {
        name: "preview_parity".into(),
        uri: format!("http://127.0.0.1:{port}/feed.xml"),
        uris: vec![],
        enabled: true,
        category: None,
        pp: None,
        script: None,
        priority: None,
        filters: vec![RssFilterRule {
            action: RssFilterAction::Accept,
            pattern: "*".into(),
            category: None,
            pp: None,
            script: None,
            priority: None,
            enabled: true,
        }],
        is_cart: false,
        allow_duplicates: false,
    };

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.proxy.no_proxy = vec!["127.0.0.1".into()];
    cfg.categories = vec![
        CategoryConfig::default(),
        CategoryConfig {
            name: "movie".into(),
            order: 0,
            dir: "MOVIE".into(),
            pp: Some(PostProcessLevel::Repair),
            priority: Some(Priority::High),
            script: Some("notify-movie.sh".into()),
            groups: vec![],
        },
    ];
    cfg.rss_feeds = vec![feed.clone()];
    let engine = NzbEngine::new(cfg).unwrap();

    let preview = engine.preview_rss_feed(&feed).await.unwrap();
    assert_eq!(preview.items.len(), 2);
    assert_eq!(preview.items[0].title, "Clip One 1080p");
    assert_eq!(preview.items[0].effective_category.as_deref(), Some("movie"));
    assert_eq!(
        preview.items[0].effective_pp,
        Some(PostProcessLevel::Repair.as_i32())
    );
    assert_eq!(preview.items[0].effective_priority.as_deref(), Some("High"));
    assert_eq!(
        preview.items[0].effective_script.as_deref(),
        Some("notify-movie.sh")
    );
    assert_eq!(preview.items[1].title, "Clip Two Misc");
    assert_eq!(preview.items[1].effective_category, None);
    assert_eq!(preview.items[1].effective_pp, None);
    assert_eq!(preview.items[1].effective_priority, None);
    assert_eq!(preview.items[1].effective_script, None);

    let poll = engine.poll_rss(true).await.unwrap();
    assert_eq!(poll.items_enqueued.len(), 2, "poll report: {poll:?}");
    let job1 = engine.get_job(&poll.items_enqueued[0].2).unwrap().unwrap();
    let job2 = engine.get_job(&poll.items_enqueued[1].2).unwrap().unwrap();
    assert_eq!(job1.name, "Clip One 1080p");
    assert_eq!(job1.category, "movie");
    assert_eq!(
        preview.items[0].effective_category.as_deref(),
        Some(job1.category.as_str())
    );
    assert_eq!(preview.items[0].effective_pp, Some(job1.pp_level.as_i32()));
    assert_eq!(
        preview.items[0].effective_priority.as_deref(),
        Some(job1.priority.label())
    );
    assert_eq!(
        preview.items[0].effective_script.as_deref(),
        Some(job1.script.as_str())
    );
    assert_eq!(job2.name, "Clip Two Misc");
    assert_eq!(job2.category, "*");

    srv.abort();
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
