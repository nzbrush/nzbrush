use super::*;

#[tokio::test]
async fn test_static_stream_transient_disconnect_after_provider_death_fails_over_cleanly() {
    let total_items = 8usize;
    let mut bodies = HashMap::new();
    for i in 0..total_items {
        bodies.insert(
            format!("<static-trans-dead-{i}@test>"),
            format!("backup-static-trans-dead-{i}\r\n").into_bytes(),
        );
    }

    // prio0 (2 conns, auth enabled):
    // - Conn #0 authenticates, receives BODY (holding `local_in_flight`), waits until Conn #1
    //   kills prio0 via `502 Authentication failed`, then abruptly disconnects mid-body (transient
    //   reconnectable error) while `st.alive_providers[0]` is already `false`.
    // - Conn #1 waits until Conn #0 has an in-flight BODY, then rejects auth with 502.
    let listener0 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port0 = listener0.local_addr().unwrap().port();
    let conn_seq = Arc::new(AtomicUsize::new(0));
    let body_arrived = Arc::new(Notify::new());
    let body_arrived_flag = Arc::new(AtomicBool::new(false));
    let auth_failed = Arc::new(Notify::new());
    let auth_failed_flag = Arc::new(AtomicBool::new(false));

    let srv0 = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener0.accept().await else {
                break;
            };
            let _ = socket.set_nodelay(true);
            let idx = conn_seq.fetch_add(1, Ordering::SeqCst);
            let body_arrived = Arc::clone(&body_arrived);
            let body_arrived_flag = Arc::clone(&body_arrived_flag);
            let auth_failed = Arc::clone(&auth_failed);
            let auth_failed_flag = Arc::clone(&auth_failed_flag);
            tokio::spawn(async move {
                let (r, mut w) = socket.into_split();
                if w.write_all(b"200 Mock prio0 ready\r\n").await.is_err() {
                    return;
                }
                let _ = w.flush().await;
                let mut br = BufReader::new(r);
                let mut line = String::new();
                loop {
                    line.clear();
                    match br.read_line(&mut line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let trimmed = line.trim();
                    if trimmed.starts_with("AUTHINFO USER ") {
                        let _ = w.write_all(b"381 Password required\r\n").await;
                        let _ = w.flush().await;
                    } else if trimmed.starts_with("AUTHINFO PASS ") {
                        if idx == 0 {
                            let _ = w.write_all(b"281 Ok\r\n").await;
                            let _ = w.flush().await;
                        } else if idx == 1 {
                            loop {
                                let notified = body_arrived.notified();
                                tokio::pin!(notified);
                                notified.as_mut().enable();
                                if body_arrived_flag.load(Ordering::Acquire) {
                                    break;
                                }
                                notified.await;
                            }
                            let _ = w.write_all(b"502 Authentication failed\r\n").await;
                            let _ = w.flush().await;
                            auth_failed_flag.store(true, Ordering::Release);
                            auth_failed.notify_waiters();
                            break;
                        } else {
                            let _ = w.write_all(b"502 Authentication failed\r\n").await;
                            let _ = w.flush().await;
                            break;
                        }
                    } else if trimmed.starts_with("BODY ") {
                        body_arrived_flag.store(true, Ordering::Release);
                        body_arrived.notify_waiters();
                        loop {
                            let notified = auth_failed.notified();
                            tokio::pin!(notified);
                            notified.as_mut().enable();
                            if auth_failed_flag.load(Ordering::Acquire) {
                                break;
                            }
                            notified.await;
                        }
                        // Allow Worker #1 to mark `alive_providers[0] = false` and sweep
                        // `st.queue`, then abruptly drop Conn #0 mid-body.
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        break;
                    }
                }
            });
        }
    });

    let st_backup = MockServerState::new(bodies.clone());
    let (port_backup, srv_backup) = spawn_mock_nntp(st_backup).await;

    let mut cfg_prio0 = make_server_cfg("prio0", port0, 0, 2, 2);
    cfg_prio0.username = "u".into();
    cfg_prio0.password = "p".into();
    let cfg_backup = make_server_cfg("backup", port_backup, 1, 2, 4);

    let pool = Arc::new(ProviderPool::new(
        vec![cfg_prio0, cfg_backup],
        ProxyConfig::default(),
        4,
        3,
        0,
        &[],
    ));

    let items: Vec<FetchWorkItem> = (0..total_items)
        .map(|i| FetchWorkItem {
            id: i,
            message_id: format!("<static-trans-dead-{i}@test>"),
            expected_bytes: 0,
        })
        .collect();
    let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(16);
    let cancel = Arc::new(AtomicBool::new(false));

    let stream_task = tokio::spawn(async move {
        pool.fetch_stream(items, FetchStreamOptions::default(), res_tx, cancel)
            .await
    });

    let mut got = HashMap::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(res) = res_rx.recv().await {
            assert_eq!(res.provider_id, "backup");
            assert_eq!(
                res.outcome.as_ref().expect("backup delivery must succeed"),
                &bodies[&res.message_id]
            );
            got.insert(res.id, res);
        }
    })
    .await
    .expect("fetch_stream must deliver all articles promptly via backup");

    assert_eq!(
        got.len(),
        total_items,
        "fetch_stream must not silently drop articles on transient disconnect after provider death"
    );

    let summary = tokio::time::timeout(Duration::from_secs(5), stream_task)
        .await
        .expect("fetch_stream task must finish promptly")
        .unwrap();
    assert!(summary.cancelled_items.is_empty());
    assert!(summary.auth_failure.is_none());
    assert!(summary.temporary_unavailable.is_none());

    srv0.abort();
    srv_backup.abort();
}

#[tokio::test]
async fn test_stream_live_worker_guard_drop_marks_exhausted_dead_and_wakes() {
    use super::super::dynamic_stream::{DynamicGroupState, NextDynamicGroup};
    use std::collections::VecDeque;

    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("prov_a", 1, 0, 2, 2)],
        ProxyConfig::default(),
        2,
        2,
        0,
        &[],
    ));
    let prov_a = pool.providers.lock()[0].clone();

    let make_group = |live_workers: usize, in_flight_total: usize| {
        Arc::new(Mutex::new(DynamicGroupState {
            queue: VecDeque::new(),
            in_flight_total,
            input_closed: true,
            provider_names: vec!["prov_a".to_string()],
            alive_providers: vec![true],
            live_workers_by_provider: vec![live_workers],
            excess_parked_by_provider: vec![0],
            ramp_permit_tokens: vec![0],
            ramp_success_counter: vec![0],
            ramp_success_threshold: vec![16],
            cancelled_out: Vec::new(),
            required_failure: None,
            temporary_unavailable: None,
            auth_failure: None,
            group_limit_hit: None,
            group_auth_hit: None,
            provider_warnings: Vec::new(),
            quota_alerts: Vec::new(),
        }))
    };

    // Subcase A: last live worker exits with empty queue and in_flight_total == 0 -> provider
    // marked dead and work_notify fired.
    {
        let shared = make_group(1, 0);
        let work_notify = Arc::new(Notify::new());
        let woke = work_notify.notified();
        tokio::pin!(woke);
        woke.as_mut().enable();

        let (result_tx, _result_rx) = mpsc::channel::<FetchWorkResult>(4);
        let downstream: Arc<[NextDynamicGroup]> = Arc::from([]);
        pool.run_dynamic_stream_worker(
            Arc::clone(&prov_a),
            0,
            0,
            2,
            ArticleProviderContext::default(),
            Arc::clone(&shared),
            Arc::clone(&work_notify),
            downstream,
            result_tx,
            StreamControl::new(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            false,
            false,
        )
        .await;

        {
            let st = shared.lock();
            assert_eq!(st.live_workers_by_provider[0], 0);
            assert!(!st.alive_providers[0]);
        }
        tokio::time::timeout(Duration::from_millis(200), woke)
            .await
            .expect("guard drop must wake work_notify when provider is exhausted");
    }

    // Subcase B: non-last live worker exits with empty queue and in_flight_total == 0 -> provider
    // stays alive and work_notify still fires.
    {
        let shared = make_group(2, 0);
        let work_notify = Arc::new(Notify::new());
        let woke = work_notify.notified();
        tokio::pin!(woke);
        woke.as_mut().enable();

        let (result_tx, _result_rx) = mpsc::channel::<FetchWorkResult>(4);
        let downstream: Arc<[NextDynamicGroup]> = Arc::from([]);
        pool.run_dynamic_stream_worker(
            Arc::clone(&prov_a),
            0,
            0,
            2,
            ArticleProviderContext::default(),
            Arc::clone(&shared),
            Arc::clone(&work_notify),
            downstream,
            result_tx,
            StreamControl::new(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            false,
            false,
        )
        .await;

        {
            let st = shared.lock();
            assert_eq!(st.live_workers_by_provider[0], 1);
            assert!(st.alive_providers[0]);
        }
        tokio::time::timeout(Duration::from_millis(200), woke)
            .await
            .expect("guard drop must still wake work_notify when in_flight_total == 0");
    }

    // Subcase C: last live worker exits while in_flight_total > 0 -> provider_exhausted alone
    // must mark provider dead and wake work_notify.
    {
        let shared = make_group(1, 1);
        let work_notify = Arc::new(Notify::new());
        let woke = work_notify.notified();
        tokio::pin!(woke);
        woke.as_mut().enable();

        let control = StreamControl::new();
        control.request_stop_sending();
        let (result_tx, _result_rx) = mpsc::channel::<FetchWorkResult>(4);
        let downstream: Arc<[NextDynamicGroup]> = Arc::from([]);
        pool.run_dynamic_stream_worker(
            prov_a,
            0,
            0,
            2,
            ArticleProviderContext::default(),
            Arc::clone(&shared),
            Arc::clone(&work_notify),
            downstream,
            result_tx,
            control,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            false,
            false,
        )
        .await;

        {
            let st = shared.lock();
            assert_eq!(st.live_workers_by_provider[0], 0);
            assert!(!st.alive_providers[0]);
        }
        tokio::time::timeout(Duration::from_millis(200), woke)
            .await
            .expect("guard drop must wake work_notify on provider_exhausted even when in_flight_total > 0");
    }
}

#[tokio::test]
async fn test_handle_stream_conn_error_dead_provider_connect_limit_exits_and_preserves_limit() {
    use super::super::dynamic_error::DynamicWorkerCtx;
    use super::super::dynamic_stream::{
        DynamicGroupState, DynamicQueuedItem, NextDynamicGroup, TerminalErrorEntry,
    };
    use std::collections::VecDeque;

    let pool = Arc::new(ProviderPool::new(
        vec![
            make_server_cfg("prov_a", 1, 0, 2, 2),
            make_server_cfg("backup", 2, 1, 2, 2),
        ],
        ProxyConfig::default(),
        2,
        2,
        0,
        &[],
    ));
    let prov_a = pool
        .providers
        .lock()
        .iter()
        .find(|p| p.name() == "prov_a")
        .expect("prov_a must exist")
        .clone();

    // Mark an active sibling connection so `prov_a.has_active_or_connecting() == true`
    // (ensures dead-provider branch runs before excess-worker park branch).
    prov_a.on_connect_success();
    assert!(prov_a.has_active_or_connecting());

    let group_tu = TemporaryProviderUnavailable {
        server_name: "prov_a".to_string(),
        reason: "502 Too many connections".to_string(),
        retry_after_secs: 30,
        manual_resume_required: false,
        scope: ProviderWaitScope::GlobalQueue,
        wave_id: 0,
        from_active_backoff: false,
        success_epoch_at_failure: 0,
        single_retry_only: false,
    };

    let make_downstream = || {
        let backup = Arc::new(Mutex::new(DynamicGroupState {
            queue: VecDeque::new(),
            in_flight_total: 0,
            input_closed: false,
            provider_names: vec!["backup".to_string()],
            alive_providers: vec![true],
            live_workers_by_provider: vec![1],
            excess_parked_by_provider: vec![0],
            ramp_permit_tokens: vec![0],
            ramp_success_counter: vec![0],
            ramp_success_threshold: vec![16],
            cancelled_out: Vec::new(),
            required_failure: None,
            temporary_unavailable: None,
            auth_failure: None,
            group_limit_hit: None,
            group_auth_hit: None,
            provider_warnings: Vec::new(),
            quota_alerts: Vec::new(),
        }));
        let notify = Arc::new(Notify::new());
        let groups: Vec<NextDynamicGroup> = vec![(Arc::clone(&backup), notify, 1usize)];
        (backup, groups)
    };

    {
        let shared = Mutex::new(DynamicGroupState {
            queue: VecDeque::new(),
            in_flight_total: 1,
            input_closed: false,
            provider_names: vec!["prov_a".to_string()],
            alive_providers: vec![false],
            live_workers_by_provider: vec![2],
            excess_parked_by_provider: vec![0],
            ramp_permit_tokens: vec![0],
            ramp_success_counter: vec![0],
            ramp_success_threshold: vec![16],
            cancelled_out: Vec::new(),
            required_failure: None,
            temporary_unavailable: None,
            auth_failure: None,
            group_limit_hit: Some(group_tu.clone()),
            group_auth_hit: None,
            provider_warnings: Vec::new(),
            quota_alerts: Vec::new(),
        });
        let (backup, downstream_groups) = make_downstream();

        let item = DynamicQueuedItem {
            item: FetchWorkItem {
                id: 11,
                message_id: "<s3-s4-dead-limit@test>".to_string(),
                expected_bytes: 0,
            },
            group: None,
            post_date: None,
            retention_excluded: Vec::new(),
            attempts_by_provider: vec![1],
            done_providers: vec![false],
            tried_providers: Vec::new(),
            last_error: None,
            corrupt_payload_err: None,
            connection_limit_hit: None,
            primary_auth_hit: None,
            saw_healthy_430: false,
            from_corrupt_failover: false,
        };

        let mut local_in_flight = VecDeque::new();
        let mut to_send = Vec::new();
        let work_notify = Notify::new();
        let control = StreamControl::new();
        let internal_stop = AtomicBool::new(false);
        let mut terminal_errors: Vec<TerminalErrorEntry> = Vec::new();
        let ctx = ArticleProviderContext::default();
        let env = DynamicWorkerCtx::new(
            &prov_a,
            (0, 0, 2),
            &ctx,
            (&shared, &work_notify, &downstream_groups),
            (&control, &internal_stop),
        );

        let should_exit = pool.handle_dynamic_conn_error(
            &env,
            true,
            NntpError::ConnectionLimit("502 Too many connections".into()),
            Some(item),
            &mut local_in_flight,
            &mut to_send,
            &mut terminal_errors,
        );

        assert!(
            should_exit,
            "dead provider connect-phase ConnectionLimit must exit worker cleanly"
        );
        assert!(
            prov_a.remaining_backoff().is_none(),
            "dead provider connect-phase ConnectionLimit must not fall through into FailoverCarryingLimit backoff"
        );
        let st = shared.lock();
        assert_eq!(st.live_workers_by_provider[0], 1);
        assert_eq!(st.in_flight_total, 0);
        assert!(st.queue.is_empty());
        let dst = backup.lock();
        assert_eq!(dst.queue.len(), 1);
        assert_eq!(
            dst.queue[0]
                .connection_limit_hit
                .as_ref()
                .map(|tu| tu.server_name.as_str()),
            Some("prov_a"),
            "forwarded item must inherit group_limit_hit from DynamicGroupState"
        );
        assert_eq!(dst.queue[0].attempts_by_provider[0], 0);
    }

    // Also verify the alive-provider excess-worker park branch routes already-done items via
    // `requeue_or_route_dynamic_item` (rather than blindly pushing back onto `st.queue`).
    {
        let shared = Mutex::new(DynamicGroupState {
            queue: VecDeque::new(),
            in_flight_total: 2,
            input_closed: false,
            provider_names: vec!["prov_a".to_string()],
            alive_providers: vec![true],
            live_workers_by_provider: vec![2],
            excess_parked_by_provider: vec![0],
            ramp_permit_tokens: vec![0],
            ramp_success_counter: vec![0],
            ramp_success_threshold: vec![16],
            cancelled_out: Vec::new(),
            required_failure: None,
            temporary_unavailable: None,
            auth_failure: None,
            group_limit_hit: Some(group_tu),
            group_auth_hit: None,
            provider_warnings: Vec::new(),
            quota_alerts: Vec::new(),
        });
        let (backup, downstream_groups) = make_downstream();

        let head_item = DynamicQueuedItem {
            item: FetchWorkItem {
                id: 12,
                message_id: "<s4-excess-head@test>".to_string(),
                expected_bytes: 0,
            },
            group: None,
            post_date: None,
            retention_excluded: Vec::new(),
            attempts_by_provider: vec![1],
            done_providers: vec![true],
            tried_providers: Vec::new(),
            last_error: None,
            corrupt_payload_err: None,
            connection_limit_hit: None,
            primary_auth_hit: None,
            saw_healthy_430: false,
            from_corrupt_failover: false,
        };
        let collateral_item = DynamicQueuedItem {
            item: FetchWorkItem {
                id: 13,
                message_id: "<s4-excess-collateral@test>".to_string(),
                expected_bytes: 0,
            },
            group: None,
            post_date: None,
            retention_excluded: Vec::new(),
            attempts_by_provider: vec![1],
            done_providers: vec![true],
            tried_providers: Vec::new(),
            last_error: None,
            corrupt_payload_err: None,
            connection_limit_hit: None,
            primary_auth_hit: None,
            saw_healthy_430: false,
            from_corrupt_failover: false,
        };

        let mut local_in_flight = VecDeque::from([collateral_item]);
        let mut to_send = Vec::new();
        let work_notify = Notify::new();
        let control = StreamControl::new();
        let internal_stop = AtomicBool::new(false);
        let mut terminal_errors: Vec<TerminalErrorEntry> = Vec::new();
        let ctx = ArticleProviderContext::default();
        let env = DynamicWorkerCtx::new(
            &prov_a,
            (0, 0, 2),
            &ctx,
            (&shared, &work_notify, &downstream_groups),
            (&control, &internal_stop),
        );

        let should_exit = pool.handle_dynamic_conn_error(
            &env,
            true,
            NntpError::ConnectionLimit("502 Too many connections".into()),
            Some(head_item),
            &mut local_in_flight,
            &mut to_send,
            &mut terminal_errors,
        );

        assert!(should_exit);
        assert!(prov_a.remaining_backoff().is_none());
        let st = shared.lock();
        assert_eq!(st.live_workers_by_provider[0], 1);
        assert_eq!(st.in_flight_total, 0);
        assert!(st.queue.is_empty());
        let dst = backup.lock();
        assert_eq!(dst.queue.len(), 2);
        assert!(dst.queue.iter().all(|q| {
            q.attempts_by_provider[0] == 0
                && q.connection_limit_hit
                    .as_ref()
                    .map(|tu| tu.server_name.as_str())
                    == Some("prov_a")
        }));
    }

    prov_a.record_conn_closed();
}

#[test]
fn test_stream_requeue_or_fallthrough_routes_and_inherits_group_limit_when_dead() {
    use super::super::dynamic_stream::{
        requeue_or_route_dynamic_item, DynamicGroupState, DynamicQueuedItem, NextDynamicGroup,
        TerminalErrorEntry,
    };
    use std::collections::VecDeque;

    let group_tu = TemporaryProviderUnavailable {
        server_name: "prov_a".to_string(),
        reason: "502 Too many connections".to_string(),
        retry_after_secs: 30,
        manual_resume_required: false,
        scope: ProviderWaitScope::GlobalQueue,
        wave_id: 0,
        from_active_backoff: false,
        success_epoch_at_failure: 0,
        single_retry_only: false,
    };

    let make_backup = || {
        let backup = Arc::new(Mutex::new(DynamicGroupState {
            queue: VecDeque::new(),
            in_flight_total: 0,
            input_closed: false,
            provider_names: vec!["backup".to_string()],
            alive_providers: vec![true],
            live_workers_by_provider: vec![1],
            excess_parked_by_provider: vec![0],
            ramp_permit_tokens: vec![0],
            ramp_success_counter: vec![0],
            ramp_success_threshold: vec![16],
            cancelled_out: Vec::new(),
            required_failure: None,
            temporary_unavailable: None,
            auth_failure: None,
            group_limit_hit: None,
            group_auth_hit: None,
            provider_warnings: Vec::new(),
            quota_alerts: Vec::new(),
        }));
        let groups: Vec<NextDynamicGroup> = vec![(Arc::clone(&backup), Arc::new(Notify::new()), 1)];
        (backup, groups)
    };

    // Dead provider: item must route to downstream backup and inherit `group_limit_hit`.
    {
        let mut st = DynamicGroupState {
            queue: VecDeque::new(),
            in_flight_total: 0,
            input_closed: false,
            provider_names: vec!["prov_a".to_string()],
            alive_providers: vec![false],
            live_workers_by_provider: vec![0],
            excess_parked_by_provider: vec![0],
            ramp_permit_tokens: vec![0],
            ramp_success_counter: vec![0],
            ramp_success_threshold: vec![16],
            cancelled_out: Vec::new(),
            required_failure: None,
            temporary_unavailable: None,
            auth_failure: None,
            group_limit_hit: Some(group_tu),
            group_auth_hit: None,
            provider_warnings: Vec::new(),
            quota_alerts: Vec::new(),
        };
        let (backup, downstream_groups) = make_backup();
        let item = DynamicQueuedItem {
            item: FetchWorkItem {
                id: 21,
                message_id: "<s5-dead-requeue@test>".to_string(),
                expected_bytes: 0,
            },
            group: None,
            post_date: None,
            retention_excluded: Vec::new(),
            attempts_by_provider: vec![0],
            done_providers: vec![false],
            tried_providers: Vec::new(),
            last_error: None,
            corrupt_payload_err: None,
            connection_limit_hit: None,
            primary_auth_hit: None,
            saw_healthy_430: false,
            from_corrupt_failover: false,
        };
        let control = StreamControl::new();
        let internal_stop = AtomicBool::new(false);
        let mut terminal_errors: Vec<TerminalErrorEntry> = Vec::new();

        requeue_or_route_dynamic_item(
            None,
            &mut st,
            item,
            &downstream_groups,
            &control,
            &internal_stop,
            &mut terminal_errors,
        );

        assert!(st.queue.is_empty());
        let dst = backup.lock();
        assert_eq!(dst.queue.len(), 1);
        assert_eq!(dst.queue[0].item.id, 21);
        assert_eq!(
            dst.queue[0]
                .connection_limit_hit
                .as_ref()
                .map(|tu| tu.server_name.as_str()),
            Some("prov_a")
        );
    }

    // Alive untried provider: item must be pushed to the front of `st.queue`, leaving downstream empty.
    {
        let existing = DynamicQueuedItem {
            item: FetchWorkItem {
                id: 99,
                message_id: "<s5-existing@test>".to_string(),
                expected_bytes: 0,
            },
            group: None,
            post_date: None,
            retention_excluded: Vec::new(),
            attempts_by_provider: vec![0],
            done_providers: vec![false],
            tried_providers: Vec::new(),
            last_error: None,
            corrupt_payload_err: None,
            connection_limit_hit: None,
            primary_auth_hit: None,
            saw_healthy_430: false,
            from_corrupt_failover: false,
        };
        let mut st = DynamicGroupState {
            queue: VecDeque::from([existing]),
            in_flight_total: 0,
            input_closed: false,
            provider_names: vec!["prov_a".to_string()],
            alive_providers: vec![true],
            live_workers_by_provider: vec![1],
            excess_parked_by_provider: vec![0],
            ramp_permit_tokens: vec![0],
            ramp_success_counter: vec![0],
            ramp_success_threshold: vec![16],
            cancelled_out: Vec::new(),
            required_failure: None,
            temporary_unavailable: None,
            auth_failure: None,
            group_limit_hit: None,
            group_auth_hit: None,
            provider_warnings: Vec::new(),
            quota_alerts: Vec::new(),
        };
        let (backup, downstream_groups) = make_backup();
        let item = DynamicQueuedItem {
            item: FetchWorkItem {
                id: 22,
                message_id: "<s5-alive-requeue@test>".to_string(),
                expected_bytes: 0,
            },
            group: None,
            post_date: None,
            retention_excluded: Vec::new(),
            attempts_by_provider: vec![1],
            done_providers: vec![false],
            tried_providers: Vec::new(),
            last_error: None,
            corrupt_payload_err: None,
            connection_limit_hit: None,
            primary_auth_hit: None,
            saw_healthy_430: false,
            from_corrupt_failover: false,
        };
        let control = StreamControl::new();
        let internal_stop = AtomicBool::new(false);
        let mut terminal_errors: Vec<TerminalErrorEntry> = Vec::new();

        requeue_or_route_dynamic_item(
            None,
            &mut st,
            item,
            &downstream_groups,
            &control,
            &internal_stop,
            &mut terminal_errors,
        );

        assert_eq!(st.queue.len(), 2);
        assert_eq!(st.queue[0].item.id, 22);
        assert_eq!(st.queue[1].item.id, 99);
        assert!(backup.lock().queue.is_empty());
    }
}

#[tokio::test]
async fn test_handle_stream_conn_error_transient_exits_when_provider_dead() {
    use super::super::dynamic_error::DynamicWorkerCtx;
    use super::super::dynamic_stream::{
        DynamicGroupState, DynamicQueuedItem, NextDynamicGroup, TerminalErrorEntry,
    };
    use std::collections::VecDeque;

    let pool = Arc::new(ProviderPool::new(
        vec![
            make_server_cfg("prov_a", 1, 0, 2, 2),
            make_server_cfg("backup", 2, 1, 2, 2),
        ],
        ProxyConfig::default(),
        2,
        2,
        0,
        &[],
    ));
    let prov_a = pool
        .providers
        .lock()
        .iter()
        .find(|p| p.name() == "prov_a")
        .expect("prov_a must exist")
        .clone();

    let shared = Mutex::new(DynamicGroupState {
        queue: VecDeque::new(),
        in_flight_total: 1,
        input_closed: false,
        provider_names: vec!["prov_a".to_string()],
        alive_providers: vec![false],
        live_workers_by_provider: vec![2],
        excess_parked_by_provider: vec![0],
        ramp_permit_tokens: vec![0],
        ramp_success_counter: vec![0],
        ramp_success_threshold: vec![16],
        cancelled_out: Vec::new(),
        required_failure: None,
        temporary_unavailable: None,
        auth_failure: None,
        group_limit_hit: None,
        group_auth_hit: None,
        provider_warnings: Vec::new(),
        quota_alerts: Vec::new(),
    });
    let backup = Arc::new(Mutex::new(DynamicGroupState {
        queue: VecDeque::new(),
        in_flight_total: 0,
        input_closed: false,
        provider_names: vec!["backup".to_string()],
        alive_providers: vec![true],
        live_workers_by_provider: vec![1],
        excess_parked_by_provider: vec![0],
        ramp_permit_tokens: vec![0],
        ramp_success_counter: vec![0],
        ramp_success_threshold: vec![16],
        cancelled_out: Vec::new(),
        required_failure: None,
        temporary_unavailable: None,
        auth_failure: None,
        group_limit_hit: None,
        group_auth_hit: None,
        provider_warnings: Vec::new(),
        quota_alerts: Vec::new(),
    }));
    let downstream_groups: Vec<NextDynamicGroup> =
        vec![(Arc::clone(&backup), Arc::new(Notify::new()), 1)];

    let item_with_attempts_1 = DynamicQueuedItem {
        item: FetchWorkItem {
            id: 31,
            message_id: "<s6-transient-dead@test>".to_string(),
            expected_bytes: 0,
        },
        group: None,
        post_date: None,
        retention_excluded: Vec::new(),
        attempts_by_provider: vec![1],
        done_providers: vec![false],
        tried_providers: Vec::new(),
        last_error: None,
        corrupt_payload_err: None,
        connection_limit_hit: None,
        primary_auth_hit: None,
        saw_healthy_430: false,
        from_corrupt_failover: false,
    };

    let mut local_in_flight = VecDeque::new();
    let mut to_send = Vec::new();
    let work_notify = Notify::new();
    let control = StreamControl::new();
    let internal_stop = AtomicBool::new(false);
    let mut terminal_errors: Vec<TerminalErrorEntry> = Vec::new();
    let ctx = ArticleProviderContext::default();
    let env = DynamicWorkerCtx::new(
        &prov_a,
        (0, 0, 2),
        &ctx,
        (&shared, &work_notify, &downstream_groups),
        (&control, &internal_stop),
    );

    let should_exit = pool.handle_dynamic_conn_error(
        &env,
        false,
        NntpError::ConnectionClosed,
        Some(item_with_attempts_1),
        &mut local_in_flight,
        &mut to_send,
        &mut terminal_errors,
    );

    assert!(
        should_exit,
        "transient disconnect on already-dead provider must exit worker immediately"
    );
    let st = shared.lock();
    assert_eq!(st.in_flight_total, 0);
    assert!(st.queue.is_empty());
    let dst = backup.lock();
    assert_eq!(dst.queue.len(), 1);
    assert_eq!(dst.queue[0].item.id, 31);
}
