use super::*;

#[tokio::test]
async fn test_connection_limit_502_recovers_same_message_id_after_backoff() {
    let mut bodies = HashMap::new();
    let mid = "<same-id-502-recover@test>".to_string();
    bodies.insert(mid.clone(), b"recovered-after-502-limit\r\n".to_vec());

    let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
        .ok()
        .unwrap();
    st.auth_502_custom = Some((
        "max number of simultaneous IP addresses reached: 2".to_string(),
        Arc::new(AtomicUsize::new(2)),
    ));
    let st = Arc::new(st);
    let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let mut cfg = make_server_cfg("primary", port, 0, 4, 2);
    cfg.username = "user".into();
    cfg.password = "pass".into();
    let pool = Arc::new(ProviderPool::new(
        vec![cfg],
        ProxyConfig::default(),
        2,
        4,
        0,
        &[],
    ));
    pool.set_connection_limit_backoff_base(Duration::from_millis(15));

    let (work_tx, work_rx) = mpsc::channel(4);
    work_tx
        .send(DynamicWorkItem {
            item: FetchWorkItem {
                id: 0,
                message_id: mid.clone(),
                expected_bytes: 0,
            },
            group: None,
            excluded_servers: Vec::new(),
        })
        .await
        .unwrap();
    drop(work_tx);

    let (res_tx, mut res_rx) = mpsc::channel(4);
    let summary = pool
        .fetch_stream_dynamic(
            work_rx,
            FetchStreamOptions::default(),
            res_tx,
            StreamControl::new(),
        )
        .await;

    assert!(
        summary.temporary_unavailable.is_none(),
        "transient 502 IP limit should recover within retries"
    );
    assert!(summary.cancelled_items.is_empty());

    let res = res_rx.recv().await.expect("article result must arrive");
    assert_eq!(res.message_id, mid);
    assert_eq!(res.outcome.unwrap(), bodies[&mid]);
    assert_eq!(st.connections_accepted.load(Ordering::SeqCst), 3);

    let stats = pool.all_stats();
    assert_eq!(stats[0].articles_failed, 0);
    assert_eq!(stats[0].articles_success, 1);
    assert!(stats[0].last_error.is_none());
    srv.abort();
}

#[tokio::test]
async fn test_connection_limit_502_fails_over_to_available_provider() {
    let mut bodies = HashMap::new();
    let ids: Vec<String> = (0..3).map(|i| format!("<failover-{i}@test>")).collect();
    for (i, mid) in ids.iter().enumerate() {
        bodies.insert(mid.clone(), format!("backup-body-{i}\r\n").into_bytes());
    }

    let mut st_primary = Arc::try_unwrap(MockServerState::new(bodies.clone()))
        .ok()
        .unwrap();
    st_primary.auth_502_custom = Some((
        "max number of simultaneous IP addresses reached: 2".to_string(),
        Arc::new(AtomicUsize::new(usize::MAX)),
    ));
    let st_primary = Arc::new(st_primary);
    let (port_primary, srv_primary) = spawn_mock_nntp(Arc::clone(&st_primary)).await;

    let st_backup = MockServerState::new(bodies.clone());
    let (port_backup, srv_backup) = spawn_mock_nntp(Arc::clone(&st_backup)).await;

    let mut cfg_primary = make_server_cfg("primary", port_primary, 0, 2, 2);
    cfg_primary.username = "u".into();
    cfg_primary.password = "p".into();
    let cfg_backup = make_server_cfg("backup", port_backup, 1, 2, 2);

    let pool = Arc::new(ProviderPool::new(
        vec![cfg_primary, cfg_backup],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    ));
    pool.set_connection_limit_backoff_base(Duration::from_millis(15));

    let (work_tx, work_rx) = mpsc::channel(8);
    for (i, mid) in ids.iter().enumerate() {
        work_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: i,
                    message_id: mid.clone(),
                    expected_bytes: 0,
                },
                group: None,
                excluded_servers: Vec::new(),
            })
            .await
            .unwrap();
    }
    drop(work_tx);

    let (res_tx, mut res_rx) = mpsc::channel(8);
    let summary = pool
        .fetch_stream_dynamic(
            work_rx,
            FetchStreamOptions::default(),
            res_tx,
            StreamControl::new(),
        )
        .await;

    assert!(summary.temporary_unavailable.is_none());
    assert!(summary.cancelled_items.is_empty());

    let mut got = HashMap::new();
    while let Some(r) = res_rx.recv().await {
        assert_eq!(r.provider_id, "backup");
        got.insert(r.id, r.outcome.unwrap());
    }
    assert_eq!(got.len(), 3);
    assert!(
        st_primary.connections_accepted.load(Ordering::SeqCst) <= 2,
        "limited primary must not busy-loop reconnect when backup is available"
    );
    srv_primary.abort();
    srv_backup.abort();
}

#[tokio::test]
async fn test_connection_limit_502_exhausted_preserves_retryable_items_even_with_backup_430() {
    let mut bodies = HashMap::new();
    let mid = "<only-on-limited-primary@test>".to_string();
    bodies.insert(mid.clone(), b"secret-on-primary\r\n".to_vec());

    // Primary has the article but is persistently blocked by 502 simultaneous IP limit
    let mut st_primary = Arc::try_unwrap(MockServerState::new(bodies)).ok().unwrap();
    st_primary.auth_502_custom = Some((
        "max number of simultaneous IP addresses reached: 2".to_string(),
        Arc::new(AtomicUsize::new(usize::MAX)),
    ));
    let st_primary = Arc::new(st_primary);
    let (port_primary, srv_primary) = spawn_mock_nntp(Arc::clone(&st_primary)).await;

    // Backup does NOT have the article (returns 430)
    let st_backup = MockServerState::new(HashMap::new());
    let (port_backup, srv_backup) = spawn_mock_nntp(Arc::clone(&st_backup)).await;

    let mut cfg_primary = make_server_cfg("primary", port_primary, 0, 2, 2);
    cfg_primary.username = "u".into();
    cfg_primary.password = "p".into();
    let cfg_backup = make_server_cfg("backup", port_backup, 1, 1, 2);

    let pool = Arc::new(ProviderPool::new(
        vec![cfg_primary, cfg_backup],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    ));
    pool.set_connection_limit_backoff_base(Duration::from_millis(10));

    let (work_tx, work_rx) = mpsc::channel(4);
    work_tx
        .send(DynamicWorkItem {
            item: FetchWorkItem {
                id: 0,
                message_id: mid.clone(),
                expected_bytes: 0,
            },
            group: None,
            excluded_servers: Vec::new(),
        })
        .await
        .unwrap();
    drop(work_tx);

    let (res_tx, mut res_rx) = mpsc::channel(4);
    let summary = pool
        .fetch_stream_dynamic(
            work_rx,
            FetchStreamOptions::default(),
            res_tx,
            StreamControl::new(),
        )
        .await;

    let tu = summary
        .temporary_unavailable
        .expect("backup 430 after primary 502 limit must stay recoverable, NOT 430 missing");
    assert_eq!(tu.server_name, "primary");
    assert!(tu
        .reason
        .contains("max number of simultaneous IP addresses reached: 2"));
    assert_eq!(summary.cancelled_items.len(), 1);
    assert_eq!(summary.cancelled_items[0].message_id, mid);
    assert!(
        res_rx.try_recv().is_err(),
        "must NOT emit ArticleNotFound when primary was temporarily blocked by 502 limit"
    );
    srv_primary.abort();
    srv_backup.abort();
}

async fn spawn_concurrent_cap_mock_nntp(
    bodies: HashMap<String, Vec<u8>>,
    max_concurrent_sessions: usize,
    limit_greeting: String,
) -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let bodies = Arc::new(bodies);
    let active = Arc::new(AtomicUsize::new(0));
    let rejected = Arc::new(AtomicUsize::new(0));
    let rejected_ret = Arc::clone(&rejected);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let bodies = Arc::clone(&bodies);
            let active = Arc::clone(&active);
            let rejected = Arc::clone(&rejected);
            let limit_greeting = limit_greeting.clone();
            tokio::spawn(async move {
                let prev = active.fetch_add(1, Ordering::AcqRel);
                struct ActiveGuard(Arc<AtomicUsize>);
                impl Drop for ActiveGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                let _guard = ActiveGuard(active);
                let (r, mut w) = socket.into_split();
                if prev >= max_concurrent_sessions {
                    rejected.fetch_add(1, Ordering::Relaxed);
                    let _ = w
                        .write_all(format!("{limit_greeting}\r\n").as_bytes())
                        .await;
                    let _ = w.flush().await;
                    return;
                }
                if w.write_all(b"200 Mock Cap NNTP ready\r\n").await.is_err() {
                    return;
                }
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let trimmed = line.trim();
                    if trimmed.eq_ignore_ascii_case("QUIT") {
                        let _ = w.write_all(b"205 Bye\r\n").await;
                        break;
                    }
                    if let Some(rest) = trimmed.strip_prefix("BODY ") {
                        let mid = rest.trim();
                        if let Some(body) = bodies.get(mid) {
                            let hdr = format!("222 0 {mid} body\r\n");
                            let _ = w.write_all(hdr.as_bytes()).await;
                            let _ = w.write_all(body).await;
                            let _ = w.write_all(b".\r\n").await;
                        } else {
                            let _ = w.write_all(b"430 No such article\r\n").await;
                        }
                        let _ = w.flush().await;
                    } else {
                        let _ = w.write_all(b"200 OK\r\n").await;
                        let _ = w.flush().await;
                    }
                }
            });
        }
    });
    (port, rejected_ret, handle)
}

#[tokio::test]
async fn test_overprovisioned_connections_shrinks_excess_workers_without_pausing() {
    let total_items = 200usize;
    let mut bodies = HashMap::new();
    for i in 0..total_items {
        bodies.insert(
            format!("<cap-{i}@test>"),
            format!("payload-cap-{i}\r\n").into_bytes(),
        );
    }

    // Server allows 2 concurrent sessions; client is configured with 6 connections.
    let (port, rejected, srv) =
        spawn_concurrent_cap_mock_nntp(bodies, 2, "502 Too many connections".to_string()).await;

    let cfg = make_server_cfg("capped_srv", port, 0, 6, 4);
    let pool = Arc::new(ProviderPool::new(
        vec![cfg],
        ProxyConfig::default(),
        4,
        3,
        0,
        &[],
    ));
    pool.set_connection_limit_backoff_base(Duration::from_millis(20));

    let (work_tx, work_rx) = mpsc::channel(4);
    let (res_tx, mut res_rx) = mpsc::channel(16);
    let feeder = tokio::spawn(async move {
        for i in 0..total_items {
            if work_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: i,
                        message_id: format!("<cap-{i}@test>"),
                        expected_bytes: 0,
                    },
                    group: None,
                    excluded_servers: Vec::new(),
                })
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let pool_run = Arc::clone(&pool);
    let runner = tokio::spawn(async move {
        pool_run
            .fetch_stream_dynamic(
                work_rx,
                FetchStreamOptions::default(),
                res_tx,
                StreamControl::new(),
            )
            .await
    });

    let mut ok_ids = HashSet::new();
    while let Some(res) = res_rx.recv().await {
        assert!(
            res.outcome.is_ok(),
            "item {} must succeed via surviving connections: {:?}",
            res.id,
            res.outcome
        );
        ok_ids.insert(res.id);
    }

    feeder.await.unwrap();
    let summary = runner.await.unwrap();
    assert_eq!(ok_ids.len(), total_items);
    assert!(summary.temporary_unavailable.is_none());
    assert!(summary.cancelled_items.is_empty());
    assert!(
        rejected.load(Ordering::Relaxed) >= 1,
        "mock should have rejected at least one excess connection"
    );
    srv.abort();
}

#[tokio::test]
async fn test_backoff_window_next_stream_backup_430_stays_retryable() {
    let mut primary_bodies = HashMap::new();
    primary_bodies.insert("<only-primary-y@test>".to_string(), b"only-y\r\n".to_vec());
    let mut st_primary = Arc::try_unwrap(MockServerState::new(primary_bodies))
        .ok()
        .unwrap();
    st_primary.auth_502_custom = Some((
        "max number of simultaneous IP addresses reached: 2".to_string(),
        Arc::new(AtomicUsize::new(1)),
    ));
    let st_primary = Arc::new(st_primary);
    let (port_primary, srv_primary) = spawn_mock_nntp(Arc::clone(&st_primary)).await;

    let mut backup_bodies = HashMap::new();
    backup_bodies.insert("<shared-x@test>".to_string(), b"from-backup-x\r\n".to_vec());
    let st_backup = MockServerState::new(backup_bodies);
    let (port_backup, srv_backup) = spawn_mock_nntp(Arc::clone(&st_backup)).await;

    let mut cfg_primary = make_server_cfg("primary", port_primary, 0, 1, 2);
    cfg_primary.username = "u".into();
    cfg_primary.password = "p".into();
    let cfg_backup = make_server_cfg("backup", port_backup, 1, 1, 2);

    let pool = Arc::new(ProviderPool::new(
        vec![cfg_primary, cfg_backup],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    ));
    // Long enough that stream 2 starts squarely inside primary's backoff window.
    pool.set_connection_limit_backoff_base(Duration::from_secs(2));

    // Stream 1: primary hits 502 IP limit -> enters backoff; backup serves <shared-x@test>.
    let (wtx1, wrx1) = mpsc::channel(4);
    wtx1.send(DynamicWorkItem {
        item: FetchWorkItem {
            id: 0,
            message_id: "<shared-x@test>".into(),
            expected_bytes: 0,
        },
        group: None,
        excluded_servers: Vec::new(),
    })
    .await
    .unwrap();
    drop(wtx1);
    let (rtx1, mut rrx1) = mpsc::channel(4);
    let sum1 = pool
        .fetch_stream_dynamic(
            wrx1,
            FetchStreamOptions::default(),
            rtx1,
            StreamControl::new(),
        )
        .await;
    assert!(sum1.temporary_unavailable.is_none());
    let r1 = rrx1.recv().await.unwrap();
    assert_eq!(r1.provider_id, "backup");
    assert!(r1.outcome.is_ok());

    // Stream 2 starts immediately while primary is skipped due to active backoff.
    // Backup returns 430 for <only-primary-y@test>; this MUST remain recoverable, NOT 430 missing!
    let (wtx2, wrx2) = mpsc::channel(4);
    wtx2.send(DynamicWorkItem {
        item: FetchWorkItem {
            id: 1,
            message_id: "<only-primary-y@test>".into(),
            expected_bytes: 0,
        },
        group: None,
        excluded_servers: Vec::new(),
    })
    .await
    .unwrap();
    drop(wtx2);
    let (rtx2, mut rrx2) = mpsc::channel(4);
    let sum2 = pool
        .fetch_stream_dynamic(
            wrx2,
            FetchStreamOptions::default(),
            rtx2,
            StreamControl::new(),
        )
        .await;

    let tu = sum2
        .temporary_unavailable
        .expect("backup 430 during primary backoff window must stay recoverable");
    assert_eq!(tu.server_name, "primary");
    assert_eq!(sum2.cancelled_items.len(), 1);
    assert_eq!(sum2.cancelled_items[0].message_id, "<only-primary-y@test>");
    assert!(
        rrx2.try_recv().is_err(),
        "must NOT emit terminal ArticleNotFound while higher-priority provider is backing off"
    );

    srv_primary.abort();
    srv_backup.abort();
}

#[tokio::test]
async fn test_dynamic_stream_late_items_failover_after_primary_group_dies() {
    let total_items = 60usize;
    let mut bodies = HashMap::new();
    for i in 0..total_items {
        bodies.insert(
            format!("<late-{i}@test>"),
            format!("backup-late-{i}\r\n").into_bytes(),
        );
    }

    let mut st_primary = Arc::try_unwrap(MockServerState::new(bodies.clone()))
        .ok()
        .unwrap();
    st_primary.auth_502_custom = Some((
        "max number of simultaneous IP addresses reached: 2".to_string(),
        Arc::new(AtomicUsize::new(usize::MAX)),
    ));
    let st_primary = Arc::new(st_primary);
    let (port_primary, srv_primary) = spawn_mock_nntp(Arc::clone(&st_primary)).await;

    let st_backup = MockServerState::new(bodies);
    let (port_backup, srv_backup) = spawn_mock_nntp(Arc::clone(&st_backup)).await;

    let mut cfg_primary = make_server_cfg("primary", port_primary, 0, 2, 2);
    cfg_primary.username = "u".into();
    cfg_primary.password = "p".into();
    let cfg_backup = make_server_cfg("backup", port_backup, 1, 2, 4);

    let pool = Arc::new(ProviderPool::new(
        vec![cfg_primary, cfg_backup],
        ProxyConfig::default(),
        4,
        3,
        0,
        &[],
    ));
    pool.set_connection_limit_backoff_base(Duration::from_millis(15));

    // Feed incrementally via a small bounded channel (cap=4) so later items arrive
    // AFTER primary group 0 has already been marked dead.
    let (work_tx, work_rx) = mpsc::channel(4);
    let (res_tx, mut res_rx) = mpsc::channel(16);
    let feeder = tokio::spawn(async move {
        for i in 0..total_items {
            if i == 2 {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            if work_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: i,
                        message_id: format!("<late-{i}@test>"),
                        expected_bytes: 0,
                    },
                    group: None,
                    excluded_servers: Vec::new(),
                })
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let pool_run = Arc::clone(&pool);
    let runner = tokio::spawn(async move {
        pool_run
            .fetch_stream_dynamic(
                work_rx,
                FetchStreamOptions::default(),
                res_tx,
                StreamControl::new(),
            )
            .await
    });

    let mut ok_ids = HashSet::new();
    while let Some(res) = res_rx.recv().await {
        assert_eq!(res.provider_id, "backup");
        assert!(res.outcome.is_ok());
        ok_ids.insert(res.id);
    }

    feeder.await.unwrap();
    let summary = runner.await.unwrap();
    assert_eq!(ok_ids.len(), total_items);
    assert!(summary.cancelled_items.is_empty());
    assert!(summary.temporary_unavailable.is_none());

    srv_primary.abort();
    srv_backup.abort();
}

#[tokio::test]
async fn test_overprovisioned_connections_ramps_up_when_server_frees_slots() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let total_items = 200usize;
    let mut bodies = HashMap::new();
    for i in 0..total_items {
        bodies.insert(
            format!("<ramp-{i}@test>"),
            format!("payload-ramp-{i}\r\n").into_bytes(),
        );
    }
    let bodies = Arc::new(bodies);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cap = Arc::new(AtomicUsize::new(2));
    let active = Arc::new(AtomicUsize::new(0));
    let peak_active = Arc::new(AtomicUsize::new(0));
    let served = Arc::new(AtomicUsize::new(0));

    let cap_srv = Arc::clone(&cap);
    let active_srv = Arc::clone(&active);
    let peak_srv = Arc::clone(&peak_active);
    let served_srv = Arc::clone(&served);
    let srv = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let bodies = Arc::clone(&bodies);
            let cap = Arc::clone(&cap_srv);
            let active = Arc::clone(&active_srv);
            let peak = Arc::clone(&peak_srv);
            let served = Arc::clone(&served_srv);
            tokio::spawn(async move {
                let prev = active.fetch_add(1, Ordering::AcqRel);
                struct ActiveGuard(Arc<AtomicUsize>);
                impl Drop for ActiveGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                let _guard = ActiveGuard(Arc::clone(&active));
                let (r, mut w) = socket.into_split();
                if prev >= cap.load(Ordering::Acquire) {
                    let _ = w.write_all(b"502 Too many connections\r\n").await;
                    let _ = w.flush().await;
                    return;
                }
                let cur = prev + 1;
                peak.fetch_max(cur, Ordering::AcqRel);
                if w.write_all(b"200 Mock Ramp NNTP ready\r\n").await.is_err() {
                    return;
                }
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let trimmed = line.trim();
                    if trimmed.eq_ignore_ascii_case("QUIT") {
                        let _ = w.write_all(b"205 Bye\r\n").await;
                        break;
                    }
                    if let Some(rest) = trimmed.strip_prefix("BODY ") {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                        let mid = rest.trim();
                        if let Some(body) = bodies.get(mid) {
                            let hdr = format!("222 0 {mid} body\r\n");
                            let _ = w.write_all(hdr.as_bytes()).await;
                            let _ = w.write_all(body).await;
                            let _ = w.write_all(b".\r\n").await;
                            let done = served.fetch_add(1, Ordering::AcqRel) + 1;
                            if done == 20 {
                                // Free up extra server connection slots mid-stream!
                                cap.store(4, Ordering::Release);
                            }
                        } else {
                            let _ = w.write_all(b"430 No such article\r\n").await;
                        }
                        let _ = w.flush().await;
                    }
                }
            });
        }
    });

    let cfg = make_server_cfg("ramp_srv", port, 0, 6, 2);
    let pool = Arc::new(ProviderPool::new(
        vec![cfg],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    ));
    pool.set_connection_limit_backoff_base(Duration::from_millis(15));

    let (work_tx, work_rx) = mpsc::channel(16);
    let (res_tx, mut res_rx) = mpsc::channel(32);
    let feeder = tokio::spawn(async move {
        for i in 0..total_items {
            if work_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: i,
                        message_id: format!("<ramp-{i}@test>"),
                        expected_bytes: 0,
                    },
                    group: None,
                    excluded_servers: Vec::new(),
                })
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let pool_run = Arc::clone(&pool);
    let runner = tokio::spawn(async move {
        pool_run
            .fetch_stream_dynamic(
                work_rx,
                FetchStreamOptions::default(),
                res_tx,
                StreamControl::new(),
            )
            .await
    });

    let mut ok_ids = HashSet::new();
    while let Some(res) = res_rx.recv().await {
        assert!(res.outcome.is_ok());
        ok_ids.insert(res.id);
    }

    feeder.await.unwrap();
    let summary = runner.await.unwrap();
    assert_eq!(ok_ids.len(), total_items);
    assert!(summary.temporary_unavailable.is_none());
    assert!(summary.cancelled_items.is_empty());
    assert!(
        peak_active.load(Ordering::Acquire) >= 3,
        "parked excess workers should ramp up 1-by-1 in the same stream once server frees slots (peak={})",
        peak_active.load(Ordering::Acquire)
    );

    srv.abort();
}
