use super::*;

#[tokio::test]
async fn test_503_mid_pipeline_reconnects_and_retries_batch_and_stream() {
    let mut bodies = HashMap::new();
    let mut ids = Vec::new();
    for i in 0..12 {
        let mid = format!("<art{i}@test>");
        let body =
            format!("=ybegin line=128 size=16 name=f.bin\r\n.body_{i}\r\n=yend\r\n").into_bytes();
        bodies.insert(mid.clone(), body);
        ids.push(mid);
    }

    // 1) Verify `fetch_batch` recovers cleanly from mid-pipeline 503
    {
        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
            .ok()
            .unwrap();
        st.actions.insert(
            ids[5].clone(),
            MockAction::StatusOnce {
                code: 503,
                msg: "Server busy".into(),
                remaining: Arc::new(AtomicUsize::new(1)),
            },
        );
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;
        let pool = ProviderPool::new(
            vec![make_server_cfg("primary", port, 0, 1, 4)],
            ProxyConfig::default(),
            4,
            3,
            0,
            &[],
        );

        let outcome = pool.fetch_batch(&ids, None, None).await;
        assert!(outcome.required_failure.is_none());
        assert_eq!(outcome.results.len(), 12);
        for (i, res) in outcome.results.iter().enumerate() {
            let (srv_name, data) = res.as_ref().expect("all articles should succeed");
            assert_eq!(srv_name, "primary");
            assert_eq!(data, &bodies[&ids[i]]);
        }
        assert!(
            st.connections_accepted.load(Ordering::SeqCst) >= 2,
            "503 must drop broken connection and reconnect"
        );
        let reqs = st.requests_per_id.lock();
        assert_eq!(reqs[&ids[0]], 1);
        assert_eq!(reqs[&ids[4]], 1);
        assert_eq!(reqs[&ids[5]], 2);
        srv.abort();
    }

    // 2) Verify `fetch_stream` recovers cleanly from mid-pipeline 503
    {
        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
            .ok()
            .unwrap();
        st.actions.insert(
            ids[5].clone(),
            MockAction::StatusOnce {
                code: 503,
                msg: "Server busy".into(),
                remaining: Arc::new(AtomicUsize::new(1)),
            },
        );
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;
        let pool = Arc::new(ProviderPool::new(
            vec![make_server_cfg("primary", port, 0, 1, 4)],
            ProxyConfig::default(),
            4,
            3,
            0,
            &[],
        ));

        let items: Vec<FetchWorkItem> = ids
            .iter()
            .enumerate()
            .map(|(i, mid)| FetchWorkItem {
                id: i,
                message_id: mid.clone(),
                expected_bytes: bodies[mid].len(),
            })
            .collect();
        let (tx, mut rx) = mpsc::channel(32);
        let cancel = Arc::new(AtomicBool::new(false));
        let summary = pool
            .fetch_stream(items, FetchStreamOptions::default(), tx, cancel)
            .await;
        assert!(summary.required_failure.is_none());
        assert!(summary.cancelled_items.is_empty());

        let mut received = HashMap::new();
        while let Some(r) = rx.recv().await {
            let body = r.outcome.expect("stream article should succeed");
            assert!(r.wire_bytes > 0);
            received.insert(r.id, body);
        }
        assert_eq!(received.len(), 12);
        for (i, mid) in ids.iter().enumerate() {
            assert_eq!(&received[&i], &bodies[mid]);
        }
        assert!(st.connections_accepted.load(Ordering::SeqCst) >= 2);
        let reqs = st.requests_per_id.lock();
        assert_eq!(reqs[&ids[0]], 1);
        assert_eq!(reqs[&ids[5]], 2);
        srv.abort();
    }
}

#[tokio::test]
async fn test_transient_502_retries_while_auth_quota_451_do_not() {
    let mut bodies = HashMap::new();
    let ids: Vec<String> = (0..4).map(|i| format!("<m{i}@test>")).collect();
    for (i, mid) in ids.iter().enumerate() {
        bodies.insert(mid.clone(), format!("payload-{i}\r\n").into_bytes());
    }

    // A. Transient 502 ("Service temporarily unavailable" & "Server busy") retries and succeeds
    for msg in ["Service temporarily unavailable", "Server busy"] {
        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
            .ok()
            .unwrap();
        st.actions.insert(
            ids[2].clone(),
            MockAction::StatusOnce {
                code: 502,
                msg: msg.to_string(),
                remaining: Arc::new(AtomicUsize::new(1)),
            },
        );
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;
        let pool = Arc::new(ProviderPool::new(
            vec![make_server_cfg("p", port, 0, 1, 4)],
            ProxyConfig::default(),
            4,
            3,
            0,
            &[],
        ));
        let items: Vec<FetchWorkItem> = ids
            .iter()
            .enumerate()
            .map(|(i, mid)| FetchWorkItem {
                id: i,
                message_id: mid.clone(),
                expected_bytes: 0,
            })
            .collect();
        let (tx, mut rx) = mpsc::channel(16);
        let summary = pool
            .fetch_stream(
                items,
                FetchStreamOptions::default(),
                tx,
                Arc::new(AtomicBool::new(false)),
            )
            .await;
        assert!(summary.quota_alerts.is_empty());
        let mut ok_count = 0;
        while let Some(r) = rx.recv().await {
            assert!(r.outcome.is_ok(), "502 {msg} should retry and succeed");
            ok_count += 1;
        }
        assert_eq!(ok_count, 4);
        assert!(st.connections_accepted.load(Ordering::SeqCst) >= 2);
        srv.abort();
    }

    // B. Auth 502 during AUTHINFO fails with AuthFailed (not retried)
    {
        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
            .ok()
            .unwrap();
        st.auth_fail_502 = true;
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;
        let mut cfg = make_server_cfg("auth_srv", port, 0, 1, 2);
        cfg.username = "alice".into();
        cfg.password = "wrong".into();
        let pool = Arc::new(ProviderPool::new(
            vec![cfg],
            ProxyConfig::default(),
            2,
            3,
            0,
            &[],
        ));
        let items = vec![FetchWorkItem {
            id: 0,
            message_id: ids[0].clone(),
            expected_bytes: 0,
        }];
        let (tx, mut rx) = mpsc::channel(4);
        let _ = pool
            .fetch_stream(
                items,
                FetchStreamOptions::default(),
                tx,
                Arc::new(AtomicBool::new(false)),
            )
            .await;
        let res = rx.recv().await.unwrap();
        assert!(matches!(res.outcome, Err(NntpError::AuthFailed(_))));
        assert_eq!(st.connections_accepted.load(Ordering::SeqCst), 1);
        srv.abort();
    }

    // C. Quota 502 fails with QuotaExceeded and records quota alert
    {
        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
            .ok()
            .unwrap();
        st.actions.insert(
            ids[1].clone(),
            MockAction::StatusAlways {
                code: 502,
                msg: "Download quota limit exceeded".into(),
            },
        );
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;
        let pool = Arc::new(ProviderPool::new(
            vec![make_server_cfg("quota_srv", port, 0, 1, 4)],
            ProxyConfig::default(),
            4,
            3,
            0,
            &[],
        ));
        let items: Vec<FetchWorkItem> = ids
            .iter()
            .enumerate()
            .map(|(i, mid)| FetchWorkItem {
                id: i,
                message_id: mid.clone(),
                expected_bytes: 0,
            })
            .collect();
        let (tx, mut rx) = mpsc::channel(16);
        let summary = pool
            .fetch_stream(
                items,
                FetchStreamOptions::default(),
                tx,
                Arc::new(AtomicBool::new(false)),
            )
            .await;
        assert_eq!(summary.quota_alerts, vec!["quota_srv".to_string()]);
        let mut saw_quota = false;
        while let Some(r) = rx.recv().await {
            if r.id == 1 {
                assert!(matches!(r.outcome, Err(NntpError::QuotaExceeded(_))));
                saw_quota = true;
            }
        }
        assert!(saw_quota);
        srv.abort();
    }

    // D. 451 returns non-retryable Protocol error while closing the dirty connection and reconnecting for remaining pipelined items
    {
        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
            .ok()
            .unwrap();
        st.actions.insert(
            ids[2].clone(),
            MockAction::StatusAlways {
                code: 451,
                msg: "Internal server error".into(),
            },
        );
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;
        let pool = Arc::new(ProviderPool::new(
            vec![make_server_cfg("p451", port, 0, 1, 4)],
            ProxyConfig::default(),
            4,
            3,
            0,
            &[],
        ));
        let items: Vec<FetchWorkItem> = ids
            .iter()
            .enumerate()
            .map(|(i, mid)| FetchWorkItem {
                id: i,
                message_id: mid.clone(),
                expected_bytes: 0,
            })
            .collect();
        let (tx, mut rx) = mpsc::channel(16);
        let _ = pool
            .fetch_stream(
                items,
                FetchStreamOptions::default(),
                tx,
                Arc::new(AtomicBool::new(false)),
            )
            .await;
        let mut outcomes = HashMap::new();
        while let Some(r) = rx.recv().await {
            outcomes.insert(r.id, r.outcome);
        }
        assert!(outcomes[&0].is_ok());
        assert!(outcomes[&1].is_ok());
        assert!(matches!(outcomes[&2], Err(NntpError::Protocol(_))));
        assert!(outcomes[&3].is_ok());
        assert_eq!(st.requests_per_id.lock()[&ids[2]], 1, "451 must not retry");
        assert_eq!(
            st.connections_accepted.load(Ordering::SeqCst),
            2,
            "451 must close dirty connection and reconnect for remaining pipelined items"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_503_exhausted_retries_falls_over_to_backup_provider() {
    let mut bodies = HashMap::new();
    let ids: Vec<String> = (0..6).map(|i| format!("<fb{i}@test>")).collect();
    for (i, mid) in ids.iter().enumerate() {
        bodies.insert(mid.clone(), format!("backup-data-{i}\r\n").into_bytes());
    }

    let mut primary_st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
        .ok()
        .unwrap();
    primary_st.actions.insert(
        ids[3].clone(),
        MockAction::StatusAlways {
            code: 503,
            msg: "Server busy".into(),
        },
    );
    let primary_st = Arc::new(primary_st);
    let backup_st = MockServerState::new(bodies.clone());

    let (p_port, p_srv) = spawn_mock_nntp(Arc::clone(&primary_st)).await;
    let (b_port, b_srv) = spawn_mock_nntp(Arc::clone(&backup_st)).await;

    let pool = Arc::new(ProviderPool::new(
        vec![
            make_server_cfg("primary", p_port, 0, 1, 3),
            make_server_cfg("backup", b_port, 1, 1, 3),
        ],
        ProxyConfig::default(),
        3,
        2,
        0,
        &[],
    ));

    let items: Vec<FetchWorkItem> = ids
        .iter()
        .enumerate()
        .map(|(i, mid)| FetchWorkItem {
            id: i,
            message_id: mid.clone(),
            expected_bytes: 0,
        })
        .collect();
    let (tx, mut rx) = mpsc::channel(16);
    let _ = pool
        .fetch_stream(
            items,
            FetchStreamOptions::default(),
            tx,
            Arc::new(AtomicBool::new(false)),
        )
        .await;

    let mut providers = HashMap::new();
    while let Some(r) = rx.recv().await {
        let body = r.outcome.expect("article should succeed via failover");
        assert_eq!(body, bodies[&ids[r.id]]);
        providers.insert(r.id, r.provider_id);
    }
    assert_eq!(providers.len(), 6);
    assert_eq!(providers[&3], "backup");
    assert_eq!(primary_st.requests_per_id.lock()[&ids[3]], 2);
    assert_eq!(backup_st.requests_per_id.lock()[&ids[3]], 1);
    for i in [0, 1, 2, 4, 5] {
        assert_eq!(providers[&i], "primary");
    }

    p_srv.abort();
    b_srv.abort();
}

#[tokio::test]
async fn test_sliding_window_keeps_depth_in_flight_continuously() {
    let mut bodies = HashMap::new();
    let ids: Vec<String> = (0..24).map(|i| format!("<win{i}@test>")).collect();
    for (i, mid) in ids.iter().enumerate() {
        bodies.insert(
            mid.clone(),
            format!("line1\r\n.dotline-{i}\r\n..twodot\r\n").into_bytes(),
        );
    }

    let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
        .ok()
        .unwrap();
    st.proc_delay = Duration::from_millis(12);
    let st = Arc::new(st);
    let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let depth = 4;
    let mut win_cfg = make_server_cfg("win_srv", port, 0, 1, depth);
    win_cfg.adaptive_pipeline = false;
    let pool = Arc::new(ProviderPool::new(
        vec![win_cfg],
        ProxyConfig::default(),
        depth,
        3,
        0,
        &[],
    ));

    let items: Vec<FetchWorkItem> = ids
        .iter()
        .enumerate()
        .map(|(i, mid)| FetchWorkItem {
            id: i,
            message_id: mid.clone(),
            expected_bytes: bodies[mid].len(),
        })
        .collect();
    let (tx, mut rx) = mpsc::channel(32);
    let summary = pool
        .fetch_stream(
            items,
            FetchStreamOptions::default(),
            tx,
            Arc::new(AtomicBool::new(false)),
        )
        .await;
    assert!(summary.required_failure.is_none());

    let mut received = HashMap::new();
    while let Some(r) = rx.recv().await {
        let body = r.outcome.unwrap();
        assert!(r.wire_bytes >= body.len() as u64);
        received.insert(r.id, body);
    }
    assert_eq!(received.len(), 24);
    for (i, mid) in ids.iter().enumerate() {
        assert_eq!(&received[&i], &bodies[mid]);
    }

    let arrivals = st.in_flight_on_arrival.lock().clone();
    assert_eq!(arrivals.len(), 24);
    let zero_bucket = arrivals.iter().filter(|&&v| v == 0).count();
    let full_window = arrivals.iter().filter(|&&v| v == depth - 1).count();
    assert_eq!(
        zero_bucket, 1,
        "sliding window must never drain to 0 mid-stream; arrivals={arrivals:?}"
    );
    assert!(
        full_window >= 18,
        "expected at least 18 commands arriving with full window (depth-1=3), got {full_window}; arrivals={arrivals:?}"
    );
    srv.abort();
}

#[tokio::test]
async fn test_fetch_stream_cancellation_stops_new_commands_immediately() {
    let mut bodies = HashMap::new();
    let ids: Vec<String> = (0..20).map(|i| format!("<can{i}@test>")).collect();
    for (i, mid) in ids.iter().enumerate() {
        bodies.insert(mid.clone(), format!("cancel-body-{i}\r\n").into_bytes());
    }

    let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
        .ok()
        .unwrap();
    st.actions.insert(ids[2].clone(), MockAction::HoldForever);
    let st = Arc::new(st);
    let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("cancel_srv", port, 0, 1, 2)],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    ));

    let items: Vec<FetchWorkItem> = ids
        .iter()
        .enumerate()
        .map(|(i, mid)| FetchWorkItem {
            id: i,
            message_id: mid.clone(),
            expected_bytes: 0,
        })
        .collect();
    let (tx, mut rx) = mpsc::channel(32);
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel);

    let stream_task = tokio::spawn({
        let pool = Arc::clone(&pool);
        async move {
            pool.fetch_stream(items, FetchStreamOptions::default(), tx, cancel)
                .await
        }
    });

    let mut received_ids = HashSet::new();
    while let Some(r) = rx.recv().await {
        assert!(r.outcome.is_ok());
        received_ids.insert(r.id);
        if received_ids.len() == 2 {
            cancel_trigger.store(true, Ordering::Release);
            break;
        }
    }

    let started = Instant::now();
    let summary = tokio::time::timeout(Duration::from_secs(2), stream_task)
        .await
        .expect("cancellation must not hang on held article")
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "cancellation should complete promptly, took {:?}",
        started.elapsed()
    );

    // Drain any remaining buffered results
    while let Ok(r) = rx.try_recv() {
        if r.outcome.is_ok() {
            received_ids.insert(r.id);
        }
    }

    assert_eq!(received_ids.len(), 2);
    assert!(received_ids.contains(&0));
    assert!(received_ids.contains(&1));
    assert_eq!(
        received_ids.len() + summary.cancelled_items.len(),
        20,
        "no work items may be lost on cancellation"
    );
    // Server must NOT have received requests for articles far beyond the depth=2 window
    let total_sent: usize = st.requests_per_id.lock().values().sum();
    assert!(
        total_sent <= 4,
        "cancellation must stop issuing new BODY commands immediately; total_sent={total_sent}"
    );
    srv.abort();
}

#[tokio::test]
async fn test_fetch_stream_dynamic_stop_sending_drains_inflight_with_zero_new_commands() {
    let mut bodies = HashMap::new();
    let ids: Vec<String> = (0..12).map(|i| format!("<pause{i}@test>")).collect();
    for (i, mid) in ids.iter().enumerate() {
        bodies.insert(mid.clone(), format!("pause-body-{i}\r\n").into_bytes());
    }

    let arrived = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());

    let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
        .ok()
        .unwrap();
    st.actions.insert(
        ids[0].clone(),
        MockAction::HoldUntil {
            arrived: Arc::clone(&arrived),
            release: Arc::clone(&release),
        },
    );
    let st = Arc::new(st);
    let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    // 1 connection, pipeline depth 1 -> only ids[0] is in flight when held.
    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("pause_srv", port, 0, 1, 1)],
        ProxyConfig::default(),
        1,
        3,
        0,
        &[],
    ));

    let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(16);
    let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(16);
    let control = StreamControl::new();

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

    let stream_task = tokio::spawn({
        let pool = Arc::clone(&pool);
        let control = control.clone();
        async move {
            pool.fetch_stream_dynamic(work_rx, FetchStreamOptions::default(), res_tx, control)
                .await
        }
    });

    // Wait until BODY <pause0@test> has arrived at server and is held in flight.
    tokio::time::timeout(Duration::from_secs(2), arrived.notified())
        .await
        .expect("first BODY command must arrive");

    // Trigger stop_sending (simulating pause_global / pause_job).
    let sent_before_pause: usize = st.requests_per_id.lock().values().sum();
    assert_eq!(sent_before_pause, 1);
    control.request_stop_sending();

    // Release the held reply AFTER stop_sending is active.
    tokio::time::sleep(Duration::from_millis(20)).await;
    release.notify_waiters();

    let mut received = Vec::new();
    while let Some(r) = res_rx.recv().await {
        received.push((r.id, r.outcome.unwrap()));
    }

    let summary = tokio::time::timeout(Duration::from_secs(2), stream_task)
        .await
        .expect("stream must finish cleanly after draining in-flight reply")
        .unwrap();

    // ZERO new BODY commands issued during pause!
    let sent_after_pause: usize = st.requests_per_id.lock().values().sum();
    assert_eq!(
        sent_after_pause, sent_before_pause,
        "zero new BODY commands may be sent after request_stop_sending()"
    );
    // The already-in-flight reply must have drained cleanly (0 lost replies).
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].0, 0);
    assert_eq!(received[0].1, bodies[&ids[0]]);
    assert_eq!(received.len() + summary.cancelled_items.len(), 12);
    srv.abort();
}

#[tokio::test]
async fn test_fetch_stream_dynamic_multifile_saturates_multiple_connections() {
    let mut bodies = HashMap::new();
    let ids: Vec<String> = (0..16).map(|i| format!("<mf{i}@test>")).collect();
    for (i, mid) in ids.iter().enumerate() {
        bodies.insert(mid.clone(), format!("mf-body-{i}\r\n").into_bytes());
    }

    let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
        .ok()
        .unwrap();
    st.proc_delay = Duration::from_millis(25);
    let st = Arc::new(st);
    let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("mf_srv", port, 0, 4, 2)],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    ));

    let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(32);
    let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(32);
    let control = StreamControl::new();

    let stream_task = tokio::spawn({
        let pool = Arc::clone(&pool);
        async move {
            pool.fetch_stream_dynamic(work_rx, FetchStreamOptions::default(), res_tx, control)
                .await
        }
    });

    for (i, mid) in ids.iter().enumerate() {
        work_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: i,
                    message_id: mid.clone(),
                    expected_bytes: 128,
                },
                group: None,
                excluded_servers: Vec::new(),
            })
            .await
            .unwrap();
    }
    drop(work_tx);

    let mut got = HashSet::new();
    while let Some(r) = res_rx.recv().await {
        assert_eq!(r.outcome.unwrap(), bodies[&ids[r.id]]);
        got.insert(r.id);
    }

    let summary = stream_task.await.unwrap();
    assert!(summary.cancelled_items.is_empty());
    assert_eq!(got.len(), 16);
    assert!(
        st.connections_accepted.load(Ordering::SeqCst) >= 2,
        "job-level dynamic stream must open multiple concurrent connections across small files, got {}",
        st.connections_accepted.load(Ordering::SeqCst)
    );
    srv.abort();
}

#[tokio::test]
async fn test_fetch_stream_dynamic_high_priority_preempts_normal_within_connection_cap() {
    let mut bodies = HashMap::new();
    let bg_ids: Vec<String> = (0..64).map(|i| format!("<bg{i}@test>")).collect();
    let hp_ids: Vec<String> = (0..8).map(|i| format!("<hp{i}@test>")).collect();
    for (i, mid) in bg_ids.iter().enumerate() {
        bodies.insert(mid.clone(), format!("bg-body-{i}\r\n").into_bytes());
    }
    for (i, mid) in hp_ids.iter().enumerate() {
        bodies.insert(mid.clone(), format!("hp-body-{i}\r\n").into_bytes());
    }

    let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
        .ok()
        .unwrap();
    st.proc_delay = Duration::from_millis(30);
    let st = Arc::new(st);
    let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let max_conns = 4usize;
    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("prio_srv", port, 0, max_conns, 2)],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    ));

    let (bg_tx, bg_rx) = mpsc::channel::<DynamicWorkItem>(128);
    let (bg_res_tx, mut bg_res_rx) = mpsc::channel::<FetchWorkResult>(128);
    let bg_control = StreamControl::new();

    for (i, mid) in bg_ids.iter().enumerate() {
        bg_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: i,
                    message_id: mid.clone(),
                    expected_bytes: 128,
                },
                group: None,
                excluded_servers: Vec::new(),
            })
            .await
            .unwrap();
    }
    drop(bg_tx);

    let bg_done_count = Arc::new(AtomicUsize::new(0));
    let bg_done_counter = Arc::clone(&bg_done_count);
    let bg_stream = tokio::spawn({
        let pool = Arc::clone(&pool);
        async move {
            pool.fetch_stream_dynamic(bg_rx, FetchStreamOptions::default(), bg_res_tx, bg_control)
                .await
        }
    });
    let bg_consumer = tokio::spawn(async move {
        let mut got = HashSet::new();
        while let Some(r) = bg_res_rx.recv().await {
            assert!(r.outcome.is_ok());
            got.insert(r.id);
            bg_done_counter.fetch_add(1, Ordering::SeqCst);
        }
        got.len()
    });

    // Wait until background stream has saturated the provider and delivered a few articles.
    let wait_start = Instant::now();
    while bg_done_count.load(Ordering::SeqCst) < 4 {
        assert!(
            wait_start.elapsed() < Duration::from_secs(5),
            "background stream failed to start"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let bg_before_hp = bg_done_count.load(Ordering::SeqCst);
    assert!(
        bg_before_hp < bg_ids.len() / 2,
        "background stream should still be early in its download"
    );

    // Launch high-priority stream (e.g. on-demand PAR2 recovery volumes) on the SAME pool.
    let (hp_tx, hp_rx) = mpsc::channel::<DynamicWorkItem>(16);
    let (hp_res_tx, mut hp_res_rx) = mpsc::channel::<FetchWorkResult>(16);
    for (i, mid) in hp_ids.iter().enumerate() {
        hp_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: i,
                    message_id: mid.clone(),
                    expected_bytes: 128,
                },
                group: None,
                excluded_servers: Vec::new(),
            })
            .await
            .unwrap();
    }
    drop(hp_tx);

    let hp_opts = FetchStreamOptions {
        high_priority: true,
        max_connections: hp_ids.len(),
        ..FetchStreamOptions::default()
    };
    let hp_stream = tokio::spawn({
        let pool = Arc::clone(&pool);
        async move {
            pool.fetch_stream_dynamic(hp_rx, hp_opts, hp_res_tx, StreamControl::new())
                .await
        }
    });

    let mut hp_got = HashSet::new();
    while let Some(r) = hp_res_rx.recv().await {
        assert_eq!(r.outcome.unwrap(), bodies[&hp_ids[r.id]]);
        hp_got.insert(r.id);
    }
    let hp_summary = hp_stream.await.unwrap();
    assert!(hp_summary.cancelled_items.is_empty());
    assert_eq!(hp_got.len(), hp_ids.len());

    // High-priority stream MUST complete well before the large background stream finishes!
    let bg_at_hp_done = bg_done_count.load(Ordering::SeqCst);
    assert!(
        bg_at_hp_done < bg_ids.len(),
        "high-priority stream waited for background stream to finish ({bg_at_hp_done}/{})",
        bg_ids.len()
    );

    // Background stream must resume and finish all remaining articles cleanly.
    let bg_total = bg_consumer.await.unwrap();
    let bg_summary = bg_stream.await.unwrap();
    assert!(bg_summary.cancelled_items.is_empty());
    assert_eq!(bg_total, bg_ids.len());
    // Warm connections should be reused without exceeding the provider's connection cap.
    assert!(
        st.connections_accepted.load(Ordering::SeqCst) <= max_conns,
        "connection count {} exceeded provider cap {max_conns}",
        st.connections_accepted.load(Ordering::SeqCst)
    );
    srv.abort();
}

#[derive(Clone, Copy)]
enum StatMockMode {
    CloseBeforeGreeting,
    CloseOnStat,
    ReplyOnStat(&'static str),
}

async fn spawn_stat_mock_nntp(mode: StatMockMode) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                if matches!(mode, StatMockMode::CloseBeforeGreeting) {
                    drop(socket);
                    return;
                }
                let (read_half, mut write_half) = socket.into_split();
                if write_half
                    .write_all(b"200 Mock NNTP Ready\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = write_half.flush().await;
                let mut br = BufReader::new(read_half);
                let mut line = String::new();
                if br.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                if let StatMockMode::ReplyOnStat(resp) = mode {
                    let _ = write_half.write_all(resp.as_bytes()).await;
                    let _ = write_half.flush().await;
                }
            });
        }
    });
    (port, handle)
}

#[tokio::test]
async fn test_stat_article_returns_err_on_single_provider_disconnect_and_protocol_error() {
    // 1) Clean 430 still returns Ok(false).
    let (miss_port, miss_srv) = spawn_mock_nntp(MockServerState::new(HashMap::new())).await;
    let miss_pool = ProviderPool::new(
        vec![make_server_cfg("primary", miss_port, 0, 1, 2)],
        ProxyConfig::default(),
        2,
        1,
        0,
        &[],
    );
    assert!(!miss_pool
        .stat_article("<missing@test>", None, None)
        .await
        .expect("clean 430 must return Ok(false)"));
    miss_srv.abort();

    // 2) Provider disconnecting on STAT returns Err(ConnectionClosed), not Ok(false).
    let (drop_port, drop_srv) = spawn_stat_mock_nntp(StatMockMode::CloseOnStat).await;
    let drop_pool = ProviderPool::new(
        vec![make_server_cfg("primary", drop_port, 0, 1, 2)],
        ProxyConfig::default(),
        2,
        1,
        0,
        &[],
    );
    let err = drop_pool
        .stat_article("<drop@test>", None, None)
        .await
        .expect_err("disconnect on STAT must return Err, not Ok(false)");
    assert!(
        matches!(err, NntpError::ConnectionClosed),
        "expected ConnectionClosed, got {err:?}"
    );
    drop_srv.abort();

    // 3) Provider dropping during connect/greeting (checkout_conn error) returns Err.
    let (greet_port, greet_srv) = spawn_stat_mock_nntp(StatMockMode::CloseBeforeGreeting).await;
    let greet_pool = ProviderPool::new(
        vec![make_server_cfg("primary", greet_port, 0, 1, 2)],
        ProxyConfig::default(),
        2,
        1,
        0,
        &[],
    );
    let err = greet_pool
        .stat_article("<greet-drop@test>", None, None)
        .await
        .expect_err("disconnect during checkout_conn must return Err, not Ok(false)");
    assert!(
        matches!(err, NntpError::ConnectionClosed),
        "expected ConnectionClosed, got {err:?}"
    );
    greet_srv.abort();

    // 4) Transient 503 response on STAT returns Err(ServiceUnavailable), not Ok(false).
    let (busy_port, busy_srv) =
        spawn_stat_mock_nntp(StatMockMode::ReplyOnStat("503 Server busy\r\n")).await;
    let busy_pool = ProviderPool::new(
        vec![make_server_cfg("primary", busy_port, 0, 1, 2)],
        ProxyConfig::default(),
        2,
        1,
        0,
        &[],
    );
    let err = busy_pool
        .stat_article("<busy@test>", None, None)
        .await
        .expect_err("503 on STAT must return Err, not Ok(false)");
    assert!(
        matches!(err, NntpError::ServiceUnavailable(_)),
        "expected ServiceUnavailable, got {err:?}"
    );
    busy_srv.abort();
}

#[tokio::test]
async fn test_stat_article_auth_failure_only_invalidates_primary_misses() {
    for failing_priority in [Some(0), Some(1), None] {
        let mut servers = Vec::new();
        let mut tasks = Vec::new();
        for (priority, name) in [(0, "primary"), (1, "backup")] {
            let mut bodies = HashMap::new();
            if priority == 1 {
                bodies.insert("<hit@test>".to_owned(), b"ok\r\n".to_vec());
            }
            let mut state = MockServerState::new(bodies);
            let fails = failing_priority == Some(priority);
            Arc::get_mut(&mut state).unwrap().auth_fail_502 = fails;
            let (port, task) = spawn_mock_nntp(state).await;
            tasks.push(task);
            let mut cfg = make_server_cfg(name, port, priority, 1, 2);
            if fails {
                cfg.username = "alice".into();
                cfg.password = "wrong".into();
            }
            servers.push(cfg);
        }
        let pool = ProviderPool::new(servers, ProxyConfig::default(), 2, 1, 0, &[]);
        // The second request sees the auth lock left by the first.
        for id in ["<missing@test>", "<also-missing@test>"] {
            let result = pool.stat_article(id, None, None).await;
            if failing_priority == Some(0) {
                assert!(
                    matches!(result, Err(NntpError::AuthFailed(_))),
                    "{result:?}"
                );
            } else {
                assert!(matches!(result, Ok(false)), "{result:?}");
            }
        }
        if failing_priority == Some(0) {
            assert!(pool.stat_article("<hit@test>", None, None).await.unwrap());
        }
        for task in tasks {
            task.abort();
        }
    }
}

#[tokio::test]
async fn test_stat_article_returns_err_when_primary_430_and_backup_disconnects() {
    // 1) Primary returns 430 while backup disconnects on STAT -> must return Err (backup might have it).
    let (primary_port, primary_srv) = spawn_mock_nntp(MockServerState::new(HashMap::new())).await;
    let (backup_port, backup_srv) = spawn_stat_mock_nntp(StatMockMode::CloseOnStat).await;
    let pool = ProviderPool::new(
        vec![
            make_server_cfg("primary", primary_port, 0, 1, 2),
            make_server_cfg("backup", backup_port, 1, 1, 2),
        ],
        ProxyConfig::default(),
        2,
        1,
        0,
        &[],
    );
    let err = pool
        .stat_article("<maybe-on-backup@test>", None, None)
        .await
        .expect_err("primary 430 + backup disconnect must return Err, not Ok(false)");
    assert!(
        matches!(err, NntpError::ConnectionClosed),
        "expected ConnectionClosed, got {err:?}"
    );
    primary_srv.abort();
    backup_srv.abort();

    // 2) Primary disconnects on STAT while backup confirms 223 -> still returns Ok(true).
    let (drop_primary_port, drop_primary_srv) =
        spawn_stat_mock_nntp(StatMockMode::CloseOnStat).await;
    let mut backup_bodies = HashMap::new();
    backup_bodies.insert("<on-backup@test>".to_string(), b"ok\r\n".to_vec());
    let (hit_backup_port, hit_backup_srv) =
        spawn_mock_nntp(MockServerState::new(backup_bodies)).await;
    let failover_pool = ProviderPool::new(
        vec![
            make_server_cfg("primary", drop_primary_port, 0, 1, 2),
            make_server_cfg("backup", hit_backup_port, 1, 1, 2),
        ],
        ProxyConfig::default(),
        2,
        1,
        0,
        &[],
    );
    assert!(failover_pool
        .stat_article("<on-backup@test>", None, None)
        .await
        .expect("backup 223 must succeed despite primary disconnect"));
    drop_primary_srv.abort();
    hit_backup_srv.abort();
}

#[tokio::test]
async fn refused_tcp_connection_uses_bounded_setup_retries() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cfg = make_server_cfg("refused", listener.local_addr().unwrap().port(), 0, 1, 1);
    drop(listener);
    let pool = ProviderPool::new(vec![cfg], ProxyConfig::default(), 1, 3, 0, &[]);
    let result = pool.stat_article("<article@test>", None, None).await;
    assert!(matches!(result, Err(NntpError::ConnectFailed(_))));
    assert_eq!(pool.total_retries.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn tunnel_retries_transient_errors_only_within_budget() {
    for (statuses, success) in [
        (&[503, 200][..], true),
        (&[502, 504, 503][..], false),
        (&[407][..], false),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = ProxyConfig {
            http_proxy: Some(format!("http://{}", listener.local_addr().unwrap())),
            nntp_over_http_connect: true,
            ..Default::default()
        };
        let tunnel = tokio::spawn(async move {
            for code in statuses {
                let (socket, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(socket);
                let mut line = String::new();
                while reader.read_line(&mut line).await.unwrap() > 0 {
                    if line == "\r\n" {
                        break;
                    }
                    line.clear();
                }
                reader
                    .get_mut()
                    .write_all(format!("HTTP/1.1 {code} proxy\r\n\r\n").as_bytes())
                    .await
                    .unwrap();
                if *code == 200 {
                    reader
                        .get_mut()
                        .write_all(b"200 NNTP ready\r\n")
                        .await
                        .unwrap();
                    line.clear();
                    reader.read_line(&mut line).await.unwrap();
                    assert_eq!(line, "BODY <article@test>\r\n");
                    reader
                        .get_mut()
                        .write_all(b"222 body\r\nok\r\n.\r\n")
                        .await
                        .unwrap();
                }
            }
        });
        let cfg = make_server_cfg("tunneled", 119, 0, 1, 1);
        let pool = ProviderPool::new(vec![cfg], proxy, 1, 3, 0, &[]);
        let batch = pool
            .fetch_batch(&["<article@test>".into()], None, None)
            .await;
        assert_eq!(batch.results[0].is_ok(), success, "{statuses:?}");
        assert_eq!(
            pool.total_retries.load(Ordering::Relaxed),
            statuses.len() as u64 - 1
        );
        tokio::time::timeout(Duration::from_secs(2), tunnel)
            .await
            .unwrap()
            .unwrap();
    }
}
