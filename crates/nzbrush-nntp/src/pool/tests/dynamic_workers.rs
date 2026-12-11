use super::*;

#[tokio::test]
async fn test_dynamic_stream_same_tier_small_max_connections_serves_430_and_never_hangs() {
    let total_items = 6usize;
    let mut bodies_b = HashMap::new();
    let mut bodies_a = HashMap::new();
    for i in 0..total_items {
        let mid = format!("<same-tier-mc-{i}@test>");
        let body = format!("payload-same-tier-{i}\r\n").into_bytes();
        bodies_b.insert(mid.clone(), body.clone());
        // prov_a misses article 0 (returns 430) and serves articles 1..6.
        if i > 0 {
            bodies_a.insert(mid, body);
        }
    }

    let st_a = MockServerState::new(bodies_a);
    let st_b = MockServerState::new(bodies_b.clone());
    let (port_a, srv_a) = spawn_mock_nntp(Arc::clone(&st_a)).await;
    let (port_b, srv_b) = spawn_mock_nntp(Arc::clone(&st_b)).await;

    let cfg_a = make_server_cfg("prov_a", port_a, 0, 2, 2);
    let cfg_b = make_server_cfg("prov_b", port_b, 0, 2, 2);
    let pool = Arc::new(ProviderPool::new(
        vec![cfg_a, cfg_b],
        ProxyConfig::default(),
        4,
        2,
        0,
        &[],
    ));

    // Subcases (a) max_connections = 2 and (b) max_connections = 1 with work_tx kept OPEN.
    for max_connections in [2usize, 1usize] {
        let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(16);
        let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(16);
        for i in 0..total_items {
            work_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: i,
                        message_id: format!("<same-tier-mc-{i}@test>"),
                        expected_bytes: 0,
                    },
                    group: None,
                    excluded_servers: Vec::new(),
                })
                .await
                .unwrap();
        }

        let stream_task = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move {
                pool.fetch_stream_dynamic(
                    work_rx,
                    FetchStreamOptions {
                        max_connections,
                        ..Default::default()
                    },
                    res_tx,
                    StreamControl::new(),
                )
                .await
            }
        });

        let mut got = HashMap::new();
        tokio::time::timeout(Duration::from_secs(5), async {
            while got.len() < total_items {
                let res = res_rx
                    .recv()
                    .await
                    .expect("result channel closed before all items arrived");
                assert_eq!(
                    res.outcome.as_ref().expect("article delivery must succeed"),
                    &bodies_b[&res.message_id]
                );
                got.insert(res.id, res);
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!("open-input dynamic stream hung with max_connections={max_connections}")
        });
        assert_eq!(
            got[&0].provider_id, "prov_b",
            "article 0 (430 on prov_a) must be served by same-tier prov_b"
        );

        drop(work_tx);
        assert!(tokio::time::timeout(Duration::from_secs(5), res_rx.recv())
            .await
            .expect("result channel must close promptly after work_tx drop")
            .is_none());
        let summary = tokio::time::timeout(Duration::from_secs(5), stream_task)
            .await
            .expect("stream task must finish promptly")
            .unwrap();
        assert!(summary.cancelled_items.is_empty());
    }

    // Subcase (c): max_connections = 2 with work_tx dropped immediately (bounded/PAR2 mode), 10x.
    for iter in 0..10usize {
        let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(16);
        let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(16);
        for i in 0..total_items {
            work_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: i,
                        message_id: format!("<same-tier-mc-{i}@test>"),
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
            async move {
                pool.fetch_stream_dynamic(
                    work_rx,
                    FetchStreamOptions {
                        max_connections: 2,
                        ..Default::default()
                    },
                    res_tx,
                    StreamControl::new(),
                )
                .await
            }
        });

        let mut got = HashMap::new();
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(res) = res_rx.recv().await {
                assert_eq!(
                    res.outcome.as_ref().unwrap_or_else(|e| panic!(
                        "iter {iter}: unexpected error on {}: {e}",
                        res.id
                    )),
                    &bodies_b[&res.message_id]
                );
                got.insert(res.id, res);
            }
        })
        .await
        .unwrap_or_else(|_| panic!("iter {iter}: bounded dynamic stream hung"));
        assert_eq!(got.len(), total_items, "iter {iter}: missing articles");
        assert_eq!(got[&0].provider_id, "prov_b");

        let summary = tokio::time::timeout(Duration::from_secs(5), stream_task)
            .await
            .expect("bounded stream task must finish promptly")
            .unwrap();
        assert!(summary.cancelled_items.is_empty());
    }

    // Also verify bounded `fetch_stream` (`stream.rs`) with max_connections = 1 and 2.
    for max_connections in [1usize, 2usize] {
        let items: Vec<FetchWorkItem> = (0..total_items)
            .map(|i| FetchWorkItem {
                id: i,
                message_id: format!("<same-tier-mc-{i}@test>"),
                expected_bytes: 0,
            })
            .collect();
        let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(16);
        let cancel = Arc::new(AtomicBool::new(false));
        let stream_task = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move {
                pool.fetch_stream(
                    items,
                    FetchStreamOptions {
                        max_connections,
                        ..Default::default()
                    },
                    res_tx,
                    cancel,
                )
                .await
            }
        });

        let mut got = HashMap::new();
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(res) = res_rx.recv().await {
                assert_eq!(
                    res.outcome.as_ref().expect("fetch_stream must succeed"),
                    &bodies_b[&res.message_id]
                );
                got.insert(res.id, res);
            }
        })
        .await
        .unwrap_or_else(|_| panic!("fetch_stream hung with max_connections={max_connections}"));
        assert_eq!(got.len(), total_items);
        assert_eq!(got[&0].provider_id, "prov_b");

        let summary = tokio::time::timeout(Duration::from_secs(5), stream_task)
            .await
            .expect("fetch_stream task must finish promptly")
            .unwrap();
        assert!(summary.cancelled_items.is_empty());
    }

    srv_a.abort();
    srv_b.abort();
}

#[tokio::test]
async fn test_dynamic_stream_hp_preemption_flap_deterministic_keeps_idle_worker_alive() {
    use super::super::runtime::HpPreemptTestHook;

    let mut bodies_a = HashMap::new();
    let mut bodies_b = HashMap::new();
    for i in 0..4usize {
        let mid = format!("<hp-flap-warm-{i}@test>");
        let body = format!("warm-{i}\r\n").into_bytes();
        bodies_a.insert(mid.clone(), body.clone());
        bodies_b.insert(mid, body);
    }
    for i in 1000..1004usize {
        bodies_b.insert(
            format!("<hp-flap-b-only-{i}@test>"),
            format!("b-only-{i}\r\n").into_bytes(),
        );
    }

    let st_a = MockServerState::new(bodies_a);
    let st_b = MockServerState::new(bodies_b.clone());
    let (port_a, srv_a) = spawn_mock_nntp(st_a).await;
    let (port_b, srv_b) = spawn_mock_nntp(st_b).await;

    let cfg_a = make_server_cfg("prov_a", port_a, 0, 4, 2);
    let cfg_b = make_server_cfg("prov_b", port_b, 0, 4, 2);
    let pool = Arc::new(ProviderPool::new(
        vec![cfg_a, cfg_b],
        ProxyConfig::default(),
        4,
        2,
        0,
        &[],
    ));
    let b_rt = pool
        .providers
        .lock()
        .iter()
        .find(|p| p.name() == "prov_b")
        .expect("prov_b must exist")
        .clone();

    let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(16);
    let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(16);

    let stream_task = tokio::spawn(async move {
        pool.fetch_stream_dynamic(
            work_rx,
            FetchStreamOptions {
                max_connections: 2,
                ..Default::default()
            },
            res_tx,
            StreamControl::new(),
        )
        .await
    });

    // Warm up both providers (directing items 2..4 specifically to prov_b so prov_b's sole worker
    // is guaranteed to acquire its permit and park idle in `select!(wait_high_priority_start, ...)`).
    for i in 0..4usize {
        let excluded_servers = if i < 2 {
            vec!["prov_b".to_string()]
        } else {
            vec!["prov_a".to_string()]
        };
        work_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: i,
                    message_id: format!("<hp-flap-warm-{i}@test>"),
                    expected_bytes: 0,
                },
                group: None,
                excluded_servers,
            })
            .await
            .unwrap();
    }

    let mut warmed = HashSet::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while warmed.len() < 4 {
            let res = res_rx
                .recv()
                .await
                .expect("result channel closed during warm-up");
            assert!(res.outcome.is_ok(), "warm-up item {} failed", res.id);
            if res.id >= 2 {
                assert_eq!(res.provider_id, "prov_b");
            }
            warmed.insert(res.id);
        }
    })
    .await
    .expect("warm-up articles must complete promptly");

    // Let prov_b's idle worker return to the top of its loop and park holding its permit.
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Deterministically force the exact flap window: worker observes `wait_high_priority_start()`
    // and pauses on the hook; we drop `hp_guard` so `has_high_priority_waiters()` is guaranteed
    // `false`, then release the worker into the post-fill check.
    let hook = HpPreemptTestHook::new();
    b_rt.set_hp_preempt_hook(Some(Arc::clone(&hook)));
    let hp_guard = b_rt.enter_high_priority();
    tokio::time::timeout(Duration::from_secs(3), hook.wait_hit())
        .await
        .expect("prov_b idle worker must hit wait_high_priority_start hook");
    drop(hp_guard);
    hook.release();
    b_rt.set_hp_preempt_hook(None);

    // Send prov_b-only articles on the still-open stream: prov_b's worker must still be alive.
    for i in 1000..1004usize {
        work_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: i,
                    message_id: format!("<hp-flap-b-only-{i}@test>"),
                    expected_bytes: 0,
                },
                group: None,
                excluded_servers: Vec::new(),
            })
            .await
            .unwrap();
    }

    let mut got = HashMap::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while got.len() < 4 {
            let res = res_rx
                .recv()
                .await
                .expect("result channel closed before prov_b-only articles completed");
            let body = res.outcome.as_ref().unwrap_or_else(|e| {
                panic!(
                    "prov_b-only article {} must not fail after HP flap (got {e})",
                    res.id
                )
            });
            assert_eq!(res.provider_id, "prov_b");
            assert_eq!(body, &bodies_b[&res.message_id]);
            got.insert(res.id, res);
        }
    })
    .await
    .expect("prov_b-only articles must succeed promptly after HP preemption flap");

    drop(work_tx);
    assert!(tokio::time::timeout(Duration::from_secs(5), res_rx.recv())
        .await
        .expect("result channel must close promptly after work_tx drop")
        .is_none());
    let summary = tokio::time::timeout(Duration::from_secs(5), stream_task)
        .await
        .expect("stream task must finish promptly")
        .unwrap();
    assert!(summary.cancelled_items.is_empty());
    assert!(summary.auth_failure.is_none());
    assert!(summary.temporary_unavailable.is_none());

    srv_a.abort();
    srv_b.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_dynamic_stream_hp_preemption_flap_stress_both_budgets() {
    let mut bodies_a = HashMap::new();
    let mut bodies_b = HashMap::new();
    for i in 0..4usize {
        let mid = format!("<hp-stress-warm-{i}@test>");
        let body = format!("stress-warm-{i}\r\n").into_bytes();
        bodies_a.insert(mid.clone(), body.clone());
        bodies_b.insert(mid, body);
    }
    for round in 0..4usize {
        for j in 0..4usize {
            let id = 1000 + round * 10 + j;
            bodies_b.insert(
                format!("<hp-stress-b-{id}@test>"),
                format!("stress-b-only-{id}\r\n").into_bytes(),
            );
        }
    }

    let st_a = MockServerState::new(bodies_a);
    let st_b = MockServerState::new(bodies_b.clone());
    let (port_a, srv_a) = spawn_mock_nntp(st_a).await;
    let (port_b, srv_b) = spawn_mock_nntp(st_b).await;

    for (max_connections, prov_b_conns) in [(2usize, 4usize), (0usize, 1usize)] {
        let cfg_a = make_server_cfg("prov_a", port_a, 0, 4, 2);
        let cfg_b = make_server_cfg("prov_b", port_b, 0, prov_b_conns, 2);
        let pool = Arc::new(ProviderPool::new(
            vec![cfg_a, cfg_b],
            ProxyConfig::default(),
            4,
            2,
            0,
            &[],
        ));
        let b_rt = pool
            .providers
            .lock()
            .iter()
            .find(|p| p.name() == "prov_b")
            .expect("prov_b must exist")
            .clone();

        let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(16);
        let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(16);

        let stream_task = tokio::spawn(async move {
            pool.fetch_stream_dynamic(
                work_rx,
                FetchStreamOptions {
                    max_connections,
                    ..Default::default()
                },
                res_tx,
                StreamControl::new(),
            )
            .await
        });

        // Warm up both providers so prov_b's sole worker holds a permit.
        for i in 0..4usize {
            let excluded_servers = if i < 2 {
                vec!["prov_b".to_string()]
            } else {
                vec!["prov_a".to_string()]
            };
            work_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: i,
                        message_id: format!("<hp-stress-warm-{i}@test>"),
                        expected_bytes: 0,
                    },
                    group: None,
                    excluded_servers,
                })
                .await
                .unwrap();
        }
        let mut warmed = 0usize;
        tokio::time::timeout(Duration::from_secs(5), async {
            while warmed < 4 {
                let res = res_rx
                    .recv()
                    .await
                    .expect("result channel closed during stress warm-up");
                assert!(res.outcome.is_ok());
                warmed += 1;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "warm-up hung for max_connections={max_connections}, prov_b_conns={prov_b_conns}"
            )
        });

        for round in 0..4usize {
            tokio::time::sleep(Duration::from_millis(10)).await;
            for k in 0..400usize {
                let hp = b_rt.enter_high_priority();
                for _ in 0..(k % 32) {
                    std::hint::spin_loop();
                }
                if k % 8 == 7 {
                    tokio::task::yield_now().await;
                }
                drop(hp);
                if k % 16 == 15 {
                    tokio::task::yield_now().await;
                }
            }

            let base = 1000 + round * 10;
            for j in 0..4usize {
                let id = base + j;
                work_tx
                    .send(DynamicWorkItem {
                        item: FetchWorkItem {
                            id,
                            message_id: format!("<hp-stress-b-{id}@test>"),
                            expected_bytes: 0,
                        },
                        group: None,
                        excluded_servers: Vec::new(),
                    })
                    .await
                    .unwrap();
            }

            let mut round_got = HashSet::new();
            tokio::time::timeout(Duration::from_secs(5), async {
                while round_got.len() < 4 {
                    let res = res_rx.recv().await.unwrap_or_else(|| {
                        panic!(
                            "result channel closed early in round {round} (max_connections={max_connections}, prov_b_conns={prov_b_conns})"
                        )
                    });
                    let body = res.outcome.as_ref().unwrap_or_else(|e| {
                        panic!(
                            "round {round} item {} failed (max_connections={max_connections}, prov_b_conns={prov_b_conns}): {e}",
                            res.id
                        )
                    });
                    assert_eq!(res.provider_id, "prov_b");
                    assert_eq!(body, &bodies_b[&res.message_id]);
                    round_got.insert(res.id);
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "round {round} hung (max_connections={max_connections}, prov_b_conns={prov_b_conns})"
                )
            });
        }

        drop(work_tx);
        assert!(tokio::time::timeout(Duration::from_secs(5), res_rx.recv())
            .await
            .expect("result channel must close promptly after work_tx drop")
            .is_none());
        let summary = tokio::time::timeout(Duration::from_secs(5), stream_task)
            .await
            .expect("stream task must finish promptly")
            .unwrap();
        assert!(summary.cancelled_items.is_empty());
    }

    srv_a.abort();
    srv_b.abort();
}

#[tokio::test]
async fn test_dynamic_and_static_worker_notify_on_in_flight_zero_with_nonempty_queue() {
    use super::super::dynamic_stream::{DynamicGroupState, DynamicQueuedItem, NextDynamicGroup};
    use super::super::stream::{GroupQueueState, QueuedItem};
    use std::collections::VecDeque;

    // ── Part A: dynamic_worker.rs (`run_dynamic_stream_worker`) ───────────────
    {
        let mid = "<n2-dyn-0@test>".to_string();
        let body = b"n2-dyn-body-0\r\n".to_vec();
        let arrived = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let mut bodies = HashMap::new();
        bodies.insert(mid.clone(), body.clone());
        let mut st_mock = Arc::try_unwrap(MockServerState::new(bodies)).ok().unwrap();
        st_mock.actions.insert(
            mid.clone(),
            MockAction::HoldUntil {
                arrived: Arc::clone(&arrived),
                release: Arc::clone(&release),
            },
        );
        let (port_a, srv_a) = spawn_mock_nntp(Arc::new(st_mock)).await;

        let cfg_a = make_server_cfg("prov_a", port_a, 0, 2, 1);
        let pool = Arc::new(ProviderPool::new(
            vec![cfg_a],
            ProxyConfig::default(),
            1,
            2,
            0,
            &[],
        ));
        let prov_a = pool.providers.lock()[0].clone();

        let item0 = DynamicQueuedItem {
            item: FetchWorkItem {
                id: 0,
                message_id: mid,
                expected_bytes: 0,
            },
            group: None,
            post_date: None,
            retention_excluded: Vec::new(),
            attempts_by_provider: vec![0, 0],
            done_providers: vec![false, true],
            tried_providers: Vec::new(),
            last_error: None,
            corrupt_payload_err: None,
            connection_limit_hit: None,
            primary_auth_hit: None,
            saw_healthy_430: false,
            from_corrupt_failover: false,
        };
        // Straggler item already done on prov_a keeps `st.queue` NON-EMPTY when `in_flight_total`
        // drops to 0.
        let item1_straggler = DynamicQueuedItem {
            item: FetchWorkItem {
                id: 1,
                message_id: "<n2-dyn-straggler@test>".to_string(),
                expected_bytes: 0,
            },
            group: None,
            post_date: None,
            retention_excluded: Vec::new(),
            attempts_by_provider: vec![1, 0],
            done_providers: vec![true, false],
            tried_providers: vec!["prov_a".to_string()],
            last_error: None,
            corrupt_payload_err: None,
            connection_limit_hit: None,
            primary_auth_hit: None,
            saw_healthy_430: false,
            from_corrupt_failover: false,
        };

        let shared = Arc::new(Mutex::new(DynamicGroupState {
            queue: VecDeque::from([item0, item1_straggler]),
            in_flight_total: 0,
            input_closed: true,
            provider_names: vec!["prov_a".to_string(), "prov_b".to_string()],
            alive_providers: vec![true, false],
            live_workers_by_provider: vec![2, 0],
            excess_parked_by_provider: vec![0, 0],
            ramp_permit_tokens: vec![0, 0],
            ramp_success_counter: vec![0, 0],
            ramp_success_threshold: vec![16, 16],
            cancelled_out: Vec::new(),
            required_failure: None,
            temporary_unavailable: None,
            auth_failure: None,
            group_limit_hit: None,
            group_auth_hit: None,
            provider_warnings: Vec::new(),
            quota_alerts: Vec::new(),
        }));
        let work_notify = Arc::new(Notify::new());
        let downstream_groups: Arc<[NextDynamicGroup]> = Arc::from([]);
        let control = StreamControl::new();
        let internal_stop = Arc::new(AtomicBool::new(false));
        let feeder_done = Arc::new(AtomicBool::new(true));

        // Pre-fill capacity-1 `result_tx` so after decrementing `in_flight_total` to 0 the worker
        // blocks in `result_tx.send(...)` BEFORE exiting or dropping `DynamicLiveWorkerGuard`.
        let (result_tx, mut result_rx) = mpsc::channel::<FetchWorkResult>(1);
        result_tx
            .try_send(FetchWorkResult {
                id: usize::MAX,
                message_id: "<n2-dyn-blocker@test>".to_string(),
                provider_id: "blocker".to_string(),
                outcome: Ok(Vec::new()),
                decoded: None,
                wire_bytes: 0,
                tried_providers: Vec::new(),
            })
            .unwrap();

        let arrived_fut = arrived.notified();
        tokio::pin!(arrived_fut);
        arrived_fut.as_mut().enable();

        let worker_handle = tokio::spawn({
            let shared = Arc::clone(&shared);
            let work_notify = Arc::clone(&work_notify);
            async move {
                pool.run_dynamic_stream_worker(
                    prov_a,
                    0,
                    0,
                    2,
                    ArticleProviderContext::default(),
                    shared,
                    work_notify,
                    downstream_groups,
                    result_tx,
                    control,
                    internal_stop,
                    feeder_done,
                    false,
                    false,
                )
                .await;
            }
        });

        tokio::time::timeout(Duration::from_secs(2), arrived_fut)
            .await
            .expect("dynamic worker must send BODY for item 0");
        assert_eq!(shared.lock().in_flight_total, 1);

        let woke = work_notify.notified();
        tokio::pin!(woke);
        woke.as_mut().enable();
        release.notify_one();

        // Must wake while `result_tx` is still full and `st.queue` still holds the straggler.
        tokio::time::timeout(Duration::from_secs(2), woke)
            .await
            .expect("dynamic worker must notify work_notify when in_flight_total drops to 0 even with non-empty queue");
        {
            let st = shared.lock();
            assert_eq!(st.in_flight_total, 0);
            assert_eq!(st.queue.len(), 1);
        }

        let dummy = result_rx.recv().await.expect("dummy blocker must arrive");
        assert_eq!(dummy.id, usize::MAX);
        let res0 = tokio::time::timeout(Duration::from_secs(2), result_rx.recv())
            .await
            .expect("item 0 result must arrive after unblocking channel")
            .expect("item 0 result must be Some");
        assert_eq!(res0.id, 0);
        assert_eq!(res0.outcome.unwrap(), body);

        tokio::time::timeout(Duration::from_secs(2), worker_handle)
            .await
            .expect("dynamic worker must exit cleanly")
            .unwrap();
        srv_a.abort();
    }

    // ── Part B: stream.rs (`run_stream_worker`) ──────────────────────────────
    {
        let mid = "<n2-static-0@test>".to_string();
        let body = b"n2-static-body-0\r\n".to_vec();
        let arrived = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let mut bodies = HashMap::new();
        bodies.insert(mid.clone(), body.clone());
        let mut st_mock = Arc::try_unwrap(MockServerState::new(bodies)).ok().unwrap();
        st_mock.actions.insert(
            mid.clone(),
            MockAction::HoldUntil {
                arrived: Arc::clone(&arrived),
                release: Arc::clone(&release),
            },
        );
        let (port_a, srv_a) = spawn_mock_nntp(Arc::new(st_mock)).await;

        let cfg_a = make_server_cfg("prov_a", port_a, 0, 2, 1);
        let pool = Arc::new(ProviderPool::new(
            vec![cfg_a],
            ProxyConfig::default(),
            1,
            2,
            0,
            &[],
        ));
        let prov_a = pool.providers.lock()[0].clone();

        let item0 = QueuedItem {
            item: FetchWorkItem {
                id: 0,
                message_id: mid,
                expected_bytes: 0,
            },
            attempts_by_provider: vec![0, 0],
            done_providers: vec![false, true],
            last_error: None,
            connection_limit_hit: None,
            primary_auth_hit: None,
            saw_healthy_430: false,
        };
        let item1_straggler = QueuedItem {
            item: FetchWorkItem {
                id: 1,
                message_id: "<n2-static-straggler@test>".to_string(),
                expected_bytes: 0,
            },
            attempts_by_provider: vec![1, 0],
            done_providers: vec![true, false],
            last_error: None,
            connection_limit_hit: None,
            primary_auth_hit: None,
            saw_healthy_430: false,
        };

        let shared = Arc::new(Mutex::new(GroupQueueState {
            queue: VecDeque::from([item0, item1_straggler]),
            in_flight_total: 0,
            alive_providers: vec![true, false],
            live_workers_by_provider: vec![2, 0],
            fallthrough: Vec::new(),
            cancelled_out: Vec::new(),
            required_failure: None,
            temporary_unavailable: None,
            group_limit_hit: None,
            auth_failure: None,
            provider_warnings: Vec::new(),
            quota_alerts: Vec::new(),
        }));
        let work_notify = Arc::new(Notify::new());
        let cancel = Arc::new(AtomicBool::new(false));
        let internal_stop = Arc::new(AtomicBool::new(false));
        let stop_notify = Arc::new(Notify::new());

        let (result_tx, mut result_rx) = mpsc::channel::<FetchWorkResult>(1);
        result_tx
            .try_send(FetchWorkResult {
                id: usize::MAX,
                message_id: "<n2-static-blocker@test>".to_string(),
                provider_id: "blocker".to_string(),
                outcome: Ok(Vec::new()),
                decoded: None,
                wire_bytes: 0,
                tried_providers: Vec::new(),
            })
            .unwrap();

        let arrived_fut = arrived.notified();
        tokio::pin!(arrived_fut);
        arrived_fut.as_mut().enable();

        let worker_handle = tokio::spawn({
            let shared = Arc::clone(&shared);
            let work_notify = Arc::clone(&work_notify);
            async move {
                pool.run_stream_worker(
                    prov_a,
                    0,
                    0,
                    false,
                    2,
                    None,
                    ArticleProviderContext::default(),
                    shared,
                    work_notify,
                    result_tx,
                    cancel,
                    internal_stop,
                    stop_notify,
                )
                .await;
            }
        });

        tokio::time::timeout(Duration::from_secs(2), arrived_fut)
            .await
            .expect("static stream worker must send BODY for item 0");
        assert_eq!(shared.lock().in_flight_total, 1);

        let woke = work_notify.notified();
        tokio::pin!(woke);
        woke.as_mut().enable();
        release.notify_one();

        tokio::time::timeout(Duration::from_secs(2), woke)
            .await
            .expect("static stream worker must notify work_notify when in_flight_total drops to 0 even with non-empty queue");
        {
            let st = shared.lock();
            assert_eq!(st.in_flight_total, 0);
            assert_eq!(st.queue.len(), 1);
        }

        let dummy = result_rx.recv().await.expect("dummy blocker must arrive");
        assert_eq!(dummy.id, usize::MAX);
        let res0 = tokio::time::timeout(Duration::from_secs(2), result_rx.recv())
            .await
            .expect("item 0 result must arrive after unblocking channel")
            .expect("item 0 result must be Some");
        assert_eq!(res0.id, 0);
        assert_eq!(res0.outcome.unwrap(), body);

        tokio::time::timeout(Duration::from_secs(2), worker_handle)
            .await
            .expect("static stream worker must exit cleanly")
            .unwrap();
        srv_a.abort();
    }
}

#[tokio::test]
async fn test_dynamic_live_worker_guard_drop_marks_exhausted_dead_and_wakes() {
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

    let make_group = |live_workers: usize, input_closed: bool| {
        Arc::new(Mutex::new(DynamicGroupState {
            queue: VecDeque::new(),
            in_flight_total: 0,
            input_closed,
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

    // Subcase A: last live worker exits with closed input -> provider marked dead and notified.
    {
        let shared = make_group(1, true);
        let work_notify = Arc::new(Notify::new());
        let woke = work_notify.notified();
        tokio::pin!(woke);
        woke.as_mut().enable();

        let (result_tx, _result_rx) = mpsc::channel::<FetchWorkResult>(4);
        let downstream_groups: Arc<[NextDynamicGroup]> = Arc::from([]);
        pool.run_dynamic_stream_worker(
            Arc::clone(&prov_a),
            0,
            0,
            2,
            ArticleProviderContext::default(),
            Arc::clone(&shared),
            Arc::clone(&work_notify),
            downstream_groups,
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

    // Subcase B: non-last live worker exits with closed input and in_flight_total == 0 -> provider
    // remains alive and `work_notify` is still woken.
    {
        let shared = make_group(2, true);
        let work_notify = Arc::new(Notify::new());
        let woke = work_notify.notified();
        tokio::pin!(woke);
        woke.as_mut().enable();

        let (result_tx, _result_rx) = mpsc::channel::<FetchWorkResult>(4);
        let downstream_groups: Arc<[NextDynamicGroup]> = Arc::from([]);
        pool.run_dynamic_stream_worker(
            Arc::clone(&prov_a),
            0,
            0,
            2,
            ArticleProviderContext::default(),
            Arc::clone(&shared),
            Arc::clone(&work_notify),
            downstream_groups,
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
            .expect(
                "guard drop must still wake work_notify when input_closed && in_flight_total == 0",
            );
    }

    // Subcase C: last live worker exits while `input_closed == false` -> provider_exhausted alone
    // must mark provider dead and wake `work_notify`.
    {
        let shared = make_group(1, false);
        let work_notify = Arc::new(Notify::new());
        let woke = work_notify.notified();
        tokio::pin!(woke);
        woke.as_mut().enable();

        let control = StreamControl::new();
        control.request_stop_sending();
        let (result_tx, _result_rx) = mpsc::channel::<FetchWorkResult>(4);
        let downstream_groups: Arc<[NextDynamicGroup]> = Arc::from([]);
        pool.run_dynamic_stream_worker(
            prov_a,
            0,
            0,
            2,
            ArticleProviderContext::default(),
            Arc::clone(&shared),
            Arc::clone(&work_notify),
            downstream_groups,
            result_tx,
            control,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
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
            .expect(
                "guard drop must wake work_notify on provider_exhausted even when input is open",
            );
    }
}

#[tokio::test]
async fn test_handle_dynamic_conn_error_dead_provider_connect_limit_exits_cleanly() {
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
    let downstream_backup = Arc::new(Mutex::new(DynamicGroupState {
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
    let downstream_notify = Arc::new(Notify::new());
    let downstream_woke = downstream_notify.notified();
    tokio::pin!(downstream_woke);
    downstream_woke.as_mut().enable();
    let downstream_groups: Vec<NextDynamicGroup> = vec![(
        Arc::clone(&downstream_backup),
        Arc::clone(&downstream_notify),
        1usize,
    )];

    let item = DynamicQueuedItem {
        item: FetchWorkItem {
            id: 7,
            message_id: "<n4-dead-limit@test>".to_string(),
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

    let should_exit = pool.handle_dynamic_conn_error(
        &shared,
        &downstream_groups,
        &prov_a,
        &ArticleProviderContext::default(),
        0,
        0,
        "prov_a",
        false,
        false,
        2,
        true,
        NntpError::ConnectionLimit("502 Too many connections".into()),
        Some(item),
        &mut local_in_flight,
        &mut to_send,
        &work_notify,
        &control,
        &internal_stop,
        &mut terminal_errors,
    );

    assert!(
        should_exit,
        "dead provider connect-phase ConnectionLimit must exit worker cleanly"
    );
    assert!(terminal_errors.is_empty());
    assert!(
        prov_a.remaining_backoff().is_none(),
        "dead provider connect-phase ConnectionLimit must not apply spurious backoff"
    );
    {
        let st = shared.lock();
        assert_eq!(st.live_workers_by_provider[0], 1);
        assert_eq!(st.excess_parked_by_provider[0], 0);
        assert_eq!(st.in_flight_total, 0);
        assert!(st.queue.is_empty());
        assert!(
            st.group_limit_hit.is_none(),
            "dead provider connect-phase ConnectionLimit must not set group_limit_hit"
        );
    }
    {
        let dst = downstream_backup.lock();
        assert_eq!(dst.queue.len(), 1);
        assert_eq!(dst.queue[0].item.id, 7);
        assert!(
            dst.queue[0].connection_limit_hit.is_none(),
            "forwarded item must not carry spurious connection_limit_hit"
        );
        assert!(
            dst.queue[0].tried_providers.is_empty(),
            "forwarded item must not record dead untried provider in tried_providers"
        );
    }
    tokio::time::timeout(Duration::from_millis(200), downstream_woke)
        .await
        .expect("downstream backup tier must be notified on routed item");
}

#[tokio::test]
async fn test_parked_excess_dynamic_worker_exits_when_only_done_items_remain_in_queue() {
    use super::super::dynamic_stream::{DynamicGroupState, DynamicQueuedItem, NextDynamicGroup};
    use std::collections::VecDeque;

    // Listener immediately rejects every connect attempt with 502 Too many connections.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_a = listener.local_addr().unwrap().port();
    let srv_handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = socket.write_all(b"502 Too many connections\r\n").await;
                let _ = socket.flush().await;
            });
        }
    });

    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("prov_a", port_a, 0, 2, 1)],
        ProxyConfig::default(),
        1,
        2,
        0,
        &[],
    ));
    let prov_a = pool.providers.lock()[0].clone();
    // Simulate a healthy sibling active connection so `prov_a.has_active_or_connecting() == true`
    // and connect-phase `ConnectionLimit` parks this excess worker in the ramp loop.
    prov_a.on_connect_success();

    let item_for_a = DynamicQueuedItem {
        item: FetchWorkItem {
            id: 0,
            message_id: "<n5-trigger-park@test>".to_string(),
            expected_bytes: 0,
        },
        group: None,
        post_date: None,
        retention_excluded: Vec::new(),
        attempts_by_provider: vec![0, 0],
        done_providers: vec![false, true],
        tried_providers: Vec::new(),
        last_error: None,
        corrupt_payload_err: None,
        connection_limit_hit: None,
        primary_auth_hit: None,
        saw_healthy_430: false,
        from_corrupt_failover: false,
    };

    let shared = Arc::new(Mutex::new(DynamicGroupState {
        queue: VecDeque::from([item_for_a]),
        in_flight_total: 0,
        input_closed: false,
        provider_names: vec!["prov_a".to_string(), "prov_b".to_string()],
        alive_providers: vec![true, false],
        live_workers_by_provider: vec![2, 0],
        excess_parked_by_provider: vec![0, 0],
        ramp_permit_tokens: vec![0, 0],
        ramp_success_counter: vec![0, 0],
        ramp_success_threshold: vec![16, 16],
        cancelled_out: Vec::new(),
        required_failure: None,
        temporary_unavailable: None,
        auth_failure: None,
        group_limit_hit: None,
        group_auth_hit: None,
        provider_warnings: Vec::new(),
        quota_alerts: Vec::new(),
    }));
    let work_notify = Arc::new(Notify::new());
    let downstream_groups: Arc<[NextDynamicGroup]> = Arc::from([]);
    let (result_tx, _result_rx) = mpsc::channel::<FetchWorkResult>(4);
    let control = StreamControl::new();
    let internal_stop = Arc::new(AtomicBool::new(false));
    let feeder_done = Arc::new(AtomicBool::new(false));

    let worker_handle = tokio::spawn({
        let prov_a = Arc::clone(&prov_a);
        let shared = Arc::clone(&shared);
        let work_notify = Arc::clone(&work_notify);
        let feeder_done = Arc::clone(&feeder_done);
        async move {
            pool.run_dynamic_stream_worker(
                prov_a,
                0,
                0,
                2,
                ArticleProviderContext::default(),
                shared,
                work_notify,
                downstream_groups,
                result_tx,
                control,
                internal_stop,
                feeder_done,
                false,
                false,
            )
            .await;
        }
    });

    // Wait until the excess worker hits 502 ConnectionLimit and parks in the ramp-wait loop.
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if shared.lock().excess_parked_by_provider[0] == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("excess worker must park on connect-phase ConnectionLimit");

    // Replace `st.queue` with a single straggler already done on `prov_a` (keeping `st.queue`
    // non-empty) and close input + mark feeder done while `in_flight_total == 0`.
    {
        let mut st = shared.lock();
        assert_eq!(st.in_flight_total, 0);
        st.queue.clear();
        st.queue.push_back(DynamicQueuedItem {
            item: FetchWorkItem {
                id: 1,
                message_id: "<n5-done-straggler@test>".to_string(),
                expected_bytes: 0,
            },
            group: None,
            post_date: None,
            retention_excluded: Vec::new(),
            attempts_by_provider: vec![1, 0],
            done_providers: vec![true, false],
            tried_providers: vec!["prov_a".to_string()],
            last_error: None,
            corrupt_payload_err: None,
            connection_limit_hit: None,
            primary_auth_hit: None,
            saw_healthy_430: false,
            from_corrupt_failover: false,
        });
        st.input_closed = true;
        feeder_done.store(true, Ordering::Release);
    }
    work_notify.notify_waiters();

    tokio::time::timeout(Duration::from_secs(2), worker_handle)
        .await
        .expect(
            "parked excess worker must exit when only done_providers[p_idx] == true items remain",
        )
        .unwrap();
    assert_eq!(shared.lock().excess_parked_by_provider[0], 0);

    prov_a.record_conn_closed();
    srv_handle.abort();
}

#[tokio::test]
async fn test_dynamic_worker_hp_yield_exits_immediately_when_provider_dead() {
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

    // Hold a high-priority waiter indefinitely across the entire worker invocation.
    let hp_guard = prov_a.enter_high_priority();

    let shared = Arc::new(Mutex::new(DynamicGroupState {
        queue: VecDeque::new(),
        in_flight_total: 0,
        input_closed: false,
        provider_names: vec!["prov_a".to_string()],
        alive_providers: vec![false],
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
    let work_notify = Arc::new(Notify::new());
    let downstream_groups: Arc<[NextDynamicGroup]> = Arc::from([]);
    let (result_tx, _result_rx) = mpsc::channel::<FetchWorkResult>(4);

    tokio::time::timeout(
        Duration::from_secs(1),
        pool.run_dynamic_stream_worker(
            prov_a,
            0,
            0,
            2,
            ArticleProviderContext::default(),
            Arc::clone(&shared),
            work_notify,
            downstream_groups,
            result_tx,
            StreamControl::new(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            false,
            false,
        ),
    )
    .await
    .expect(
        "dead provider worker must exit immediately instead of waiting on wait_high_priority_done",
    );

    assert_eq!(shared.lock().live_workers_by_provider[0], 0);
    drop(hp_guard);
}

#[tokio::test]
async fn test_requeue_dynamic_unsent_routes_immediately_when_group_dead() {
    use super::super::dynamic_stream::{
        requeue_dynamic_unsent, DynamicGroupState, DynamicQueuedItem, NextDynamicGroup,
        TerminalErrorEntry,
    };
    use std::collections::VecDeque;

    let upstream = Mutex::new(DynamicGroupState {
        queue: VecDeque::new(),
        in_flight_total: 1,
        input_closed: false,
        provider_names: vec!["prov_a".to_string()],
        alive_providers: vec![false],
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
    let backup_notify = Arc::new(Notify::new());
    let backup_woke = backup_notify.notified();
    tokio::pin!(backup_woke);
    backup_woke.as_mut().enable();

    let downstream_groups: Vec<NextDynamicGroup> =
        vec![(Arc::clone(&backup), Arc::clone(&backup_notify), 1usize)];

    let mut to_send = vec![DynamicQueuedItem {
        item: FetchWorkItem {
            id: 42,
            message_id: "<m3-unsent-dead-group@test>".to_string(),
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
    }];
    let work_notify = Notify::new();
    let control = StreamControl::new();
    let internal_stop = AtomicBool::new(false);
    let mut terminal_errors: Vec<TerminalErrorEntry> = Vec::new();

    requeue_dynamic_unsent(
        None,
        &upstream,
        0,
        &mut to_send,
        &work_notify,
        &downstream_groups,
        &control,
        &internal_stop,
        &mut terminal_errors,
    );

    assert!(to_send.is_empty());
    assert!(terminal_errors.is_empty());
    {
        let up = upstream.lock();
        assert!(
            up.queue.is_empty(),
            "dead upstream group must not strand unsent item in st.queue"
        );
        assert_eq!(up.in_flight_total, 0);
    }
    {
        let dst = backup.lock();
        assert_eq!(dst.queue.len(), 1);
        assert_eq!(dst.queue[0].item.id, 42);
        assert!(
            dst.queue[0].tried_providers.is_empty(),
            "untried dead upstream provider must not be added to tried_providers"
        );
        assert_eq!(dst.queue[0].done_providers, vec![false]);
    }
    tokio::time::timeout(Duration::from_millis(200), backup_woke)
        .await
        .expect("downstream backup tier must be notified");
}
