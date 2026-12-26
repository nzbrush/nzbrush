use super::*;

#[tokio::test]
async fn explicit_pipeline_refusals_replay_or_fail_over_without_losing_articles() {
    use nzbrush_core::config::PipelineMode;
    let (ids, bodies) = make_numbered_bodies(
        24,
        |i| format!("<mode{i}@test>"),
        |i| format!("payload{i}\r\n"),
    );
    for mode in [PipelineMode::Auto, PipelineMode::Pipelined] {
        let primary = MockServerState::raw(bodies.clone())
            .with_action(
                ids[0].clone(),
                MockAction::StatusOnce {
                    code: 502,
                    msg: "Pipelining not supported".into(),
                    remaining: Arc::new(AtomicUsize::new(2)),
                },
            )
            .into_arc();
        let (port, _srv) = spawn_mock_nntp(primary.clone()).await;
        let (backup, _backup) = spawn_mock_nntp(MockServerState::new(bodies.clone())).await;
        let mut cfg = make_server_cfg("primary", port, 0, 1, 4);
        cfg.pipeline_mode = Some(mode);
        let pool = ProviderPool::new(
            vec![cfg, make_server_cfg("backup", backup, 1, 1, 2)],
            ProxyConfig::default(),
            4,
            1,
            0,
            &[],
        );
        let result =
            tokio::time::timeout(Duration::from_secs(5), pool.fetch_batch(&ids, None, None))
                .await
                .unwrap();
        let auto = mode == PipelineMode::Auto;
        let status = pool.provider_pipeline_status();
        assert!(status["primary"].pipeline_rejected, "{status:?}");
        assert_eq!(status["primary"].pipeline_blocked, !auto);
        assert_eq!(result.results.len(), ids.len());
        for (id, result) in ids.iter().zip(result.results) {
            let (name, body) = result.unwrap();
            assert_eq!(name, if auto { "primary" } else { "backup" });
            assert_eq!(body, bodies[id]);
        }
        if auto {
            assert_eq!(status["primary"].target_depth, 1);
        } else {
            assert!(!result.provider_warnings.is_empty());
        }
    }
}

#[tokio::test]
async fn test_503_mid_pipeline_reconnects_and_retries_batch_and_stream() {
    let (ids, bodies) = make_numbered_bodies(
        12,
        |i| format!("<art{i}@test>"),
        |i| format!("=ybegin line=128 size=16 name=f.bin\r\n.body_{i}\r\n=yend\r\n"),
    );

    // 1) Verify `fetch_batch` recovers cleanly from mid-pipeline 503
    {
        let st = MockServerState::raw(bodies.clone())
            .with_action(
                ids[5].clone(),
                MockAction::StatusOnce {
                    code: 503,
                    msg: "Server busy".into(),
                    remaining: Arc::new(AtomicUsize::new(1)),
                },
            )
            .into_arc();
        let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;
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
    }

    // 2) Verify `fetch_stream` recovers cleanly from mid-pipeline 503
    {
        let st = MockServerState::raw(bodies.clone())
            .with_action(
                ids[5].clone(),
                MockAction::StatusOnce {
                    code: 503,
                    msg: "Server busy".into(),
                    remaining: Arc::new(AtomicUsize::new(1)),
                },
            )
            .into_arc();
        let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;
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
            .map(|(i, mid)| make_work_item(i, mid.clone(), bodies[mid].len()))
            .collect();
        let (results, summary) =
            collect_static_stream(&pool, items, FetchStreamOptions::default()).await;
        assert!(summary.required_failure.is_none());
        assert!(summary.cancelled_items.is_empty());

        let mut received = HashMap::new();
        for r in results {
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
    }
}

#[tokio::test]
async fn test_transient_502_retries_while_auth_quota_451_do_not() {
    let (ids, bodies) = make_numbered_bodies(
        4,
        |i| format!("<m{i}@test>"),
        |i| format!("payload-{i}\r\n"),
    );

    // A. Transient 502 ("Service temporarily unavailable" & "Server busy") retries and succeeds
    for msg in ["Service temporarily unavailable", "Server busy"] {
        let st = MockServerState::raw(bodies.clone())
            .with_action(
                ids[2].clone(),
                MockAction::StatusOnce {
                    code: 502,
                    msg: msg.to_string(),
                    remaining: Arc::new(AtomicUsize::new(1)),
                },
            )
            .into_arc();
        let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;
        let pool = Arc::new(ProviderPool::new(
            vec![make_server_cfg("p", port, 0, 1, 4)],
            ProxyConfig::default(),
            4,
            3,
            0,
            &[],
        ));
        let (results, summary) = collect_static_stream(
            &pool,
            make_work_items(&ids, 0),
            FetchStreamOptions::default(),
        )
        .await;
        assert!(summary.quota_alerts.is_empty());
        assert_eq!(results.len(), 4);
        for r in results {
            assert!(r.outcome.is_ok(), "502 {msg} should retry and succeed");
        }
        assert!(st.connections_accepted.load(Ordering::SeqCst) >= 2);
    }

    // B. Auth 502 during AUTHINFO fails with AuthFailed (not retried)
    {
        let st = MockServerState::raw(bodies.clone())
            .with_auth_fail_502(true)
            .into_arc();
        let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;
        let pool = Arc::new(ProviderPool::new(
            vec![make_auth_server_cfg(
                "auth_srv", port, 0, 1, 2, "alice", "wrong",
            )],
            ProxyConfig::default(),
            2,
            3,
            0,
            &[],
        ));
        let (results, _) = collect_static_stream(
            &pool,
            vec![make_work_item(0, ids[0].clone(), 0)],
            FetchStreamOptions::default(),
        )
        .await;
        assert_eq!(results.len(), 1);
        assert!(matches!(results[0].outcome, Err(NntpError::AuthFailed(_))));
        assert_eq!(st.connections_accepted.load(Ordering::SeqCst), 1);
    }

    // C. Quota 502 fails with QuotaExceeded and records quota alert
    {
        let st = MockServerState::raw(bodies.clone())
            .with_action(
                ids[1].clone(),
                MockAction::StatusAlways {
                    code: 502,
                    msg: "Download quota limit exceeded".into(),
                },
            )
            .into_arc();
        let (port, _srv) = spawn_mock_nntp(st).await;
        let pool = Arc::new(ProviderPool::new(
            vec![make_server_cfg("quota_srv", port, 0, 1, 4)],
            ProxyConfig::default(),
            4,
            3,
            0,
            &[],
        ));
        let (results, summary) = collect_static_stream(
            &pool,
            make_work_items(&ids, 0),
            FetchStreamOptions::default(),
        )
        .await;
        assert_eq!(summary.quota_alerts, vec!["quota_srv".to_string()]);
        assert!(results
            .iter()
            .any(|r| r.id == 1 && matches!(r.outcome, Err(NntpError::QuotaExceeded(_)))));
    }

    // D. 451 returns non-retryable Protocol error while closing dirty connection and reconnecting
    {
        let st = MockServerState::raw(bodies)
            .with_action(
                ids[2].clone(),
                MockAction::StatusAlways {
                    code: 451,
                    msg: "Internal server error".into(),
                },
            )
            .into_arc();
        let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;
        let pool = Arc::new(ProviderPool::new(
            vec![make_server_cfg("p451", port, 0, 1, 4)],
            ProxyConfig::default(),
            4,
            3,
            0,
            &[],
        ));
        let (results, _) = collect_static_stream(
            &pool,
            make_work_items(&ids, 0),
            FetchStreamOptions::default(),
        )
        .await;
        let outcomes: HashMap<usize, _> = results.into_iter().map(|r| (r.id, r.outcome)).collect();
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
    }
}

#[tokio::test]
async fn test_503_exhausted_retries_falls_over_to_backup_provider() {
    let (ids, bodies) = make_numbered_bodies(
        6,
        |i| format!("<fb{i}@test>"),
        |i| format!("backup-data-{i}\r\n"),
    );

    let primary_st = MockServerState::raw(bodies.clone())
        .with_action(
            ids[3].clone(),
            MockAction::StatusAlways {
                code: 503,
                msg: "Server busy".into(),
            },
        )
        .into_arc();
    let backup_st = MockServerState::new(bodies.clone());

    let (p_port, _p_srv) = spawn_mock_nntp(Arc::clone(&primary_st)).await;
    let (b_port, _b_srv) = spawn_mock_nntp(Arc::clone(&backup_st)).await;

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

    let (results, _) = collect_static_stream(
        &pool,
        make_work_items(&ids, 0),
        FetchStreamOptions::default(),
    )
    .await;

    let mut providers = HashMap::new();
    for r in results {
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
}

#[tokio::test]
async fn test_sliding_window_keeps_depth_in_flight_continuously() {
    let (ids, bodies) = make_numbered_bodies(
        24,
        |i| format!("<win{i}@test>"),
        |i| format!("line1\r\n.dotline-{i}\r\n..twodot\r\n"),
    );

    let st = MockServerState::raw(bodies.clone())
        .with_delay(Duration::from_millis(12))
        .into_arc();
    let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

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
        .map(|(i, mid)| make_work_item(i, mid.clone(), bodies[mid].len()))
        .collect();
    let (results, summary) =
        collect_static_stream(&pool, items, FetchStreamOptions::default()).await;
    assert!(summary.required_failure.is_none());

    let mut received = HashMap::new();
    for r in results {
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
}

#[tokio::test]
async fn test_fetch_stream_cancellation_stops_new_commands_immediately() {
    let (ids, bodies) = make_numbered_bodies(
        20,
        |i| format!("<can{i}@test>"),
        |i| format!("cancel-body-{i}\r\n"),
    );

    let st = MockServerState::raw(bodies)
        .with_action(ids[2].clone(), MockAction::HoldForever)
        .into_arc();
    let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("cancel_srv", port, 0, 1, 2)],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    ));

    let items = make_work_items(&ids, 0);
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
    let total_sent = st.total_body_requests();
    assert!(
        total_sent <= 4,
        "cancellation must stop issuing new BODY commands immediately; total_sent={total_sent}"
    );
}

#[tokio::test]
async fn test_fetch_stream_dynamic_stop_sending_drains_inflight_with_zero_new_commands() {
    let (ids, bodies) = make_numbered_bodies(
        12,
        |i| format!("<pause{i}@test>"),
        |i| format!("pause-body-{i}\r\n"),
    );

    let arrived = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let st = MockServerState::raw(bodies.clone())
        .with_action(
            ids[0].clone(),
            MockAction::HoldUntil {
                arrived: Arc::clone(&arrived),
                release: Arc::clone(&release),
            },
        )
        .into_arc();
    let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("pause_srv", port, 0, 1, 1)],
        ProxyConfig::default(),
        1,
        3,
        0,
        &[],
    ));

    let mut harness = DynamicStreamHarness::spawn(&pool, FetchStreamOptions::default(), 16);
    harness.send_all(make_dyn_items(&ids, 0)).await;
    harness.close_input();

    tokio::time::timeout(Duration::from_secs(2), arrived.notified())
        .await
        .expect("first BODY command must arrive");

    let sent_before_pause = st.total_body_requests();
    assert_eq!(sent_before_pause, 1);
    harness.control.request_stop_sending();

    release.notify_waiters();

    let (results, summary) = harness.collect_all_and_finish(Duration::from_secs(2)).await;
    let sent_after_pause = st.total_body_requests();
    assert_eq!(
        sent_after_pause, sent_before_pause,
        "zero new BODY commands may be sent after request_stop_sending()"
    );
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].id, 0);
    assert_eq!(results[0].outcome.as_ref().unwrap(), &bodies[&ids[0]]);
    assert_eq!(results.len() + summary.cancelled_items.len(), 12);
}

#[tokio::test]
async fn test_fetch_stream_dynamic_multifile_saturates_multiple_connections() {
    let (ids, bodies) = make_numbered_bodies(
        16,
        |i| format!("<mf{i}@test>"),
        |i| format!("mf-body-{i}\r\n"),
    );

    let st = MockServerState::raw(bodies.clone())
        .with_delay(Duration::from_millis(25))
        .into_arc();
    let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("mf_srv", port, 0, 4, 2)],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    ));

    let (results, summary) = collect_dynamic_stream(
        &pool,
        make_dyn_items(&ids, 128),
        FetchStreamOptions::default(),
    )
    .await;
    assert!(summary.cancelled_items.is_empty());
    let mut got = HashSet::new();
    for r in results {
        assert_eq!(r.outcome.unwrap(), bodies[&ids[r.id]]);
        got.insert(r.id);
    }
    assert_eq!(got.len(), 16);
    assert!(
        st.connections_accepted.load(Ordering::SeqCst) >= 2,
        "job-level dynamic stream must open multiple concurrent connections across small files, got {}",
        st.connections_accepted.load(Ordering::SeqCst)
    );
}

#[tokio::test]
async fn test_fetch_stream_dynamic_high_priority_preempts_normal_within_connection_cap() {
    let (bg_ids, mut bodies) = make_numbered_bodies(
        64,
        |i| format!("<bg{i}@test>"),
        |i| format!("bg-body-{i}\r\n"),
    );
    let (hp_ids, hp_bodies) = make_numbered_bodies(
        8,
        |i| format!("<hp{i}@test>"),
        |i| format!("hp-body-{i}\r\n"),
    );
    bodies.extend(hp_bodies);

    let st = MockServerState::raw(bodies.clone())
        .with_delay(Duration::from_millis(30))
        .into_arc();
    let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let max_conns = 4usize;
    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("prio_srv", port, 0, max_conns, 2)],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    ));

    let mut bg_harness = DynamicStreamHarness::spawn(&pool, FetchStreamOptions::default(), 128);
    bg_harness.send_all(make_dyn_items(&bg_ids, 128)).await;
    bg_harness.close_input();

    let mut bg_res_rx = std::mem::replace(&mut bg_harness.res_rx, mpsc::channel(1).1);
    let bg_done_count = Arc::new(AtomicUsize::new(0));
    let bg_done_counter = Arc::clone(&bg_done_count);
    let bg_consumer = tokio::spawn(async move {
        let mut got = HashSet::new();
        while let Some(r) = bg_res_rx.recv().await {
            assert!(r.outcome.is_ok());
            got.insert(r.id);
            bg_done_counter.fetch_add(1, Ordering::SeqCst);
        }
        got.len()
    });

    let wait_start = Instant::now();
    let polling = nzbrush_test_support::Poll::within(std::time::Duration::from_secs(30));
    while bg_done_count.load(Ordering::SeqCst) < 4 {
        assert!(
            wait_start.elapsed() < Duration::from_secs(5),
            "background stream failed to start"
        );
        assert!(!polling.expired(), "condition did not settle");
        polling.retry().await;
    }
    assert!(
        bg_done_count.load(Ordering::SeqCst) < bg_ids.len() / 2,
        "background stream should still be early in its download"
    );

    let (hp_results, hp_summary) = collect_dynamic_stream(
        &pool,
        make_dyn_items(&hp_ids, 128),
        FetchStreamOptions {
            high_priority: true,
            max_connections: hp_ids.len(),
            ..Default::default()
        },
    )
    .await;
    assert!(hp_summary.cancelled_items.is_empty());
    assert_eq!(hp_results.len(), hp_ids.len());
    for r in hp_results {
        assert_eq!(r.outcome.unwrap(), bodies[&hp_ids[r.id]]);
    }

    let bg_at_hp_done = bg_done_count.load(Ordering::SeqCst);
    assert!(
        bg_at_hp_done < bg_ids.len(),
        "high-priority stream waited for background stream to finish ({bg_at_hp_done}/{})",
        bg_ids.len()
    );

    let bg_total = bg_consumer.await.unwrap();
    let bg_summary = bg_harness.stream_task.await.unwrap();
    assert!(bg_summary.cancelled_items.is_empty());
    assert_eq!(bg_total, bg_ids.len());
    assert!(
        st.connections_accepted.load(Ordering::SeqCst) <= max_conns,
        "connection count {} exceeded provider cap {max_conns}",
        st.connections_accepted.load(Ordering::SeqCst)
    );
}

#[tokio::test]
async fn test_stat_article_returns_err_on_single_provider_disconnect_and_protocol_error() {
    let single_pool = |port: u16| {
        ProviderPool::new(
            vec![make_server_cfg("primary", port, 0, 1, 2)],
            ProxyConfig::default(),
            2,
            1,
            0,
            &[],
        )
    };

    // 1) Clean 430 still returns Ok(false).
    let (miss_port, _miss_srv) = spawn_mock_nntp(MockServerState::empty().into_arc()).await;
    assert!(!single_pool(miss_port)
        .stat_article("<missing@test>", None, None)
        .await
        .expect("clean 430 must return Ok(false)"));

    // 2) Provider disconnecting on STAT returns Err(ConnectionClosed), not Ok(false).
    let (drop_port, _drop_srv) = spawn_mock_nntp(
        MockServerState::empty()
            .with_stat_action(MockStatAction::Close)
            .into_arc(),
    )
    .await;
    let err = single_pool(drop_port)
        .stat_article("<drop@test>", None, None)
        .await
        .expect_err("disconnect on STAT must return Err, not Ok(false)");
    assert!(matches!(err, NntpError::ConnectionClosed));

    // 3) Provider dropping during connect/greeting (checkout_conn error) returns Err.
    let (greet_port, _greet_srv) = spawn_mock_nntp(
        MockServerState::empty()
            .with_close_before_greeting()
            .into_arc(),
    )
    .await;
    let err = single_pool(greet_port)
        .stat_article("<greet-drop@test>", None, None)
        .await
        .expect_err("disconnect during checkout_conn must return Err, not Ok(false)");
    assert!(matches!(err, NntpError::ConnectionClosed));

    // 4) Transient 503 response on STAT returns Err(ServiceUnavailable), not Ok(false).
    let (busy_port, _busy_srv) = spawn_mock_nntp(
        MockServerState::empty()
            .with_stat_action(MockStatAction::Reply("503 Server busy".into()))
            .into_arc(),
    )
    .await;
    let err = single_pool(busy_port)
        .stat_article("<busy@test>", None, None)
        .await
        .expect_err("503 on STAT must return Err, not Ok(false)");
    assert!(matches!(err, NntpError::ServiceUnavailable(_)));
}

#[tokio::test]
async fn test_stat_article_auth_failure_only_invalidates_primary_misses() {
    for failing_priority in [Some(0), Some(1), None] {
        let mut servers = Vec::new();
        let mut handles = Vec::new();
        for (priority, name) in [(0, "primary"), (1, "backup")] {
            let mut bodies = HashMap::new();
            if priority == 1 {
                bodies.insert("<hit@test>".to_owned(), b"ok\r\n".to_vec());
            }
            let fails = failing_priority == Some(priority);
            let state = MockServerState::raw(bodies)
                .with_auth_fail_502(fails)
                .into_arc();
            let (port, handle) = spawn_mock_nntp(state).await;
            handles.push(handle);
            let cfg = if fails {
                make_auth_server_cfg(name, port, priority, 1, 2, "alice", "wrong")
            } else {
                make_server_cfg(name, port, priority, 1, 2)
            };
            servers.push(cfg);
        }
        let pool = ProviderPool::new(servers, ProxyConfig::default(), 2, 1, 0, &[]);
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
    }
}

#[tokio::test]
async fn test_stat_article_returns_err_when_primary_430_and_backup_disconnects() {
    // 1) Primary returns 430 while backup disconnects on STAT -> must return Err.
    let (primary_port, _primary_srv) = spawn_mock_nntp(MockServerState::empty().into_arc()).await;
    let (backup_port, _backup_srv) = spawn_mock_nntp(
        MockServerState::empty()
            .with_stat_action(MockStatAction::Close)
            .into_arc(),
    )
    .await;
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
    assert!(matches!(err, NntpError::ConnectionClosed));

    // 2) Primary disconnects on STAT while backup confirms 223 -> still returns Ok(true).
    let (drop_primary_port, _drop_primary_srv) = spawn_mock_nntp(
        MockServerState::empty()
            .with_stat_action(MockStatAction::Close)
            .into_arc(),
    )
    .await;
    let (hit_backup_port, _hit_backup_srv) = spawn_mock_nntp(MockServerState::new(HashMap::from(
        [("<on-backup@test>".to_string(), b"ok\r\n".to_vec())],
    )))
    .await;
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
}

#[tokio::test]
async fn refused_tcp_connection_uses_bounded_setup_retries() {
    let port = unused_local_port().await;
    let pool = ProviderPool::new(
        vec![make_server_cfg("refused", port, 0, 1, 1)],
        ProxyConfig::default(),
        1,
        3,
        0,
        &[],
    );
    let result = pool.stat_article("<article@test>", None, None).await;
    assert!(matches!(result, Err(NntpError::ConnectFailed(_))));
    assert_eq!(pool.total_retries.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn tunnel_retries_transient_errors_only_within_budget() {
    for (statuses, success) in [
        (&[503u16, 200][..], true),
        (&[502, 504, 503][..], false),
        (&[407][..], false),
    ] {
        let statuses_vec: Vec<u16> = statuses.to_vec();
        let (proxy_addr, _tunnel) = spawn_raw_tcp_mock(move |socket, idx| {
            let code = statuses_vec[idx];
            async move {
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
                if code == 200 {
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
        })
        .await;

        let proxy = ProxyConfig {
            http_proxy: Some(format!("http://{proxy_addr}")),
            nntp_over_http_connect: nzbrush_core::config::NntpHttpConnectMode::Enabled,
            ..Default::default()
        };
        let pool = ProviderPool::new(
            vec![make_server_cfg("tunneled", 119, 0, 1, 1)],
            proxy,
            1,
            3,
            0,
            &[],
        );
        let batch = pool
            .fetch_batch(&["<article@test>".into()], None, None)
            .await;
        assert_eq!(batch.results[0].is_ok(), success, "{statuses:?}");
        assert_eq!(
            pool.total_retries.load(Ordering::Relaxed),
            statuses.len() as u64 - 1
        );
    }
}
