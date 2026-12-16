use super::super::slots::DynamicGroupNotify;
use super::*;

#[tokio::test]
async fn test_dynamic_stream_same_tier_small_max_connections_serves_430_and_never_hangs() {
    let total_items = 6usize;
    let (ids, bodies_b) = make_numbered_bodies(
        total_items,
        |i| format!("<same-tier-mc-{i}@test>"),
        |i| format!("payload-same-tier-{i}\r\n"),
    );
    let mut bodies_a = bodies_b.clone();
    bodies_a.remove(&ids[0]);

    let (port_a, _srv_a) = spawn_mock_nntp(MockServerState::new(bodies_a)).await;
    let (port_b, _srv_b) = spawn_mock_nntp(MockServerState::new(bodies_b.clone())).await;

    let pool = Arc::new(ProviderPool::new(
        vec![
            make_server_cfg("prov_a", port_a, 0, 2, 2),
            make_server_cfg("prov_b", port_b, 0, 2, 2),
        ],
        ProxyConfig::default(),
        4,
        2,
        0,
        &[],
    ));

    for max_connections in [2usize, 1usize] {
        let mut harness = DynamicStreamHarness::spawn(
            &pool,
            FetchStreamOptions {
                max_connections,
                ..Default::default()
            },
            16,
        );
        harness.send_all(make_dyn_items(&ids, 0)).await;

        let emitted = harness
            .recv_exact(
                total_items,
                Duration::from_secs(5),
                "open-input same-tier dynamic stream",
            )
            .await;
        let got: HashMap<usize, FetchWorkResult> = emitted.into_iter().map(|r| (r.id, r)).collect();
        for res in got.values() {
            assert_eq!(
                res.outcome.as_ref().expect("article delivery must succeed"),
                &bodies_b[&res.message_id]
            );
        }
        assert_eq!(
            got[&0].provider_id, "prov_b",
            "article 0 (430 on prov_a) must be served by same-tier prov_b"
        );

        let summary = harness
            .close_and_finish(Duration::from_secs(5), "same-tier open-input close")
            .await;
        assert!(summary.cancelled_items.is_empty());
    }

    for iter in 0..10usize {
        let (results, summary) = collect_dynamic_stream(
            &pool,
            make_dyn_items(&ids, 0),
            FetchStreamOptions {
                max_connections: 2,
                ..Default::default()
            },
        )
        .await;
        assert_eq!(results.len(), total_items, "iter {iter}: missing articles");
        let got: HashMap<usize, FetchWorkResult> = results.into_iter().map(|r| (r.id, r)).collect();
        for res in got.values() {
            assert_eq!(
                res.outcome
                    .as_ref()
                    .unwrap_or_else(|e| panic!("iter {iter}: unexpected error on {}: {e}", res.id)),
                &bodies_b[&res.message_id]
            );
        }
        assert_eq!(got[&0].provider_id, "prov_b");
        assert!(summary.cancelled_items.is_empty());
    }

    for max_connections in [1usize, 2usize] {
        let (results, summary) = collect_static_stream(
            &pool,
            make_work_items(&ids, 0),
            FetchStreamOptions {
                max_connections,
                ..Default::default()
            },
        )
        .await;
        assert_eq!(results.len(), total_items);
        let got: HashMap<usize, FetchWorkResult> = results.into_iter().map(|r| (r.id, r)).collect();
        for res in got.values() {
            assert_eq!(
                res.outcome.as_ref().expect("fetch_stream must succeed"),
                &bodies_b[&res.message_id]
            );
        }
        assert_eq!(got[&0].provider_id, "prov_b");
        assert!(summary.cancelled_items.is_empty());
    }
}

#[tokio::test]
async fn test_dynamic_stream_hp_preemption_flap_deterministic_keeps_idle_worker_alive() {
    use super::super::runtime::HpPreemptTestHook;

    let (_warm_ids, mut bodies_b) = make_numbered_bodies(
        4,
        |i| format!("<hp-flap-warm-{i}@test>"),
        |i| format!("warm-{i}\r\n"),
    );
    let bodies_a = bodies_b.clone();
    for i in 1000..1004usize {
        bodies_b.insert(
            format!("<hp-flap-b-only-{i}@test>"),
            format!("b-only-{i}\r\n").into_bytes(),
        );
    }

    let (port_a, _srv_a) = spawn_mock_nntp(MockServerState::new(bodies_a)).await;
    let (port_b, _srv_b) = spawn_mock_nntp(MockServerState::new(bodies_b.clone())).await;

    let pool = Arc::new(ProviderPool::new(
        vec![
            make_server_cfg("prov_a", port_a, 0, 4, 2),
            make_server_cfg("prov_b", port_b, 0, 4, 2),
        ],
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

    let mut harness = DynamicStreamHarness::spawn(
        &pool,
        FetchStreamOptions {
            max_connections: 2,
            ..Default::default()
        },
        16,
    );

    for i in 0..4usize {
        let ex = if i < 2 { "prov_b" } else { "prov_a" };
        harness
            .send(make_dyn_item_excluding(
                i,
                format!("<hp-flap-warm-{i}@test>"),
                vec![ex.to_string()],
            ))
            .await;
    }

    for res in harness
        .recv_exact(4, Duration::from_secs(5), "HP flap warm-up")
        .await
    {
        assert!(res.outcome.is_ok(), "warm-up item {} failed", res.id);
        if res.id >= 2 {
            assert_eq!(res.provider_id, "prov_b");
        }
    }

    tokio::time::sleep(Duration::from_millis(30)).await;

    let hook = HpPreemptTestHook::new();
    b_rt.set_hp_preempt_hook(Some(Arc::clone(&hook)));
    let hp_guard = b_rt.enter_high_priority();
    tokio::time::timeout(Duration::from_secs(3), hook.wait_hit())
        .await
        .expect("prov_b idle worker must hit wait_high_priority_start hook");
    drop(hp_guard);
    hook.release();
    b_rt.set_hp_preempt_hook(None);

    for i in 1000..1004usize {
        harness
            .send(make_dyn_item(i, format!("<hp-flap-b-only-{i}@test>")))
            .await;
    }

    for res in harness
        .recv_exact(4, Duration::from_secs(5), "prov_b-only after HP flap")
        .await
    {
        let body = res
            .outcome
            .as_ref()
            .unwrap_or_else(|e| panic!("prov_b-only article {} failed: {e}", res.id));
        assert_eq!(res.provider_id, "prov_b");
        assert_eq!(body, &bodies_b[&res.message_id]);
    }

    let summary = harness
        .close_and_finish(Duration::from_secs(5), "HP flap stream")
        .await;
    assert!(summary.cancelled_items.is_empty());
    assert!(summary.auth_failure.is_none());
    assert!(summary.temporary_unavailable.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_dynamic_stream_hp_preemption_flap_stress_both_budgets() {
    let (_warm_ids, mut bodies_b) = make_numbered_bodies(
        4,
        |i| format!("<hp-stress-warm-{i}@test>"),
        |i| format!("stress-warm-{i}\r\n"),
    );
    let bodies_a = bodies_b.clone();
    for round in 0..4usize {
        for j in 0..4usize {
            let id = 1000 + round * 10 + j;
            bodies_b.insert(
                format!("<hp-stress-b-{id}@test>"),
                format!("stress-b-only-{id}\r\n").into_bytes(),
            );
        }
    }

    let (port_a, _srv_a) = spawn_mock_nntp(MockServerState::new(bodies_a)).await;
    let (port_b, _srv_b) = spawn_mock_nntp(MockServerState::new(bodies_b.clone())).await;

    for (max_connections, prov_b_conns) in [(2usize, 4usize), (0usize, 1usize)] {
        let pool = Arc::new(ProviderPool::new(
            vec![
                make_server_cfg("prov_a", port_a, 0, 4, 2),
                make_server_cfg("prov_b", port_b, 0, prov_b_conns, 2),
            ],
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

        let mut harness = DynamicStreamHarness::spawn(
            &pool,
            FetchStreamOptions {
                max_connections,
                ..Default::default()
            },
            16,
        );

        for i in 0..4usize {
            let ex = if i < 2 { "prov_b" } else { "prov_a" };
            harness
                .send(make_dyn_item_excluding(
                    i,
                    format!("<hp-stress-warm-{i}@test>"),
                    vec![ex.to_string()],
                ))
                .await;
        }
        for res in harness
            .recv_exact(4, Duration::from_secs(5), "stress warm-up")
            .await
        {
            assert!(res.outcome.is_ok());
        }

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
                harness
                    .send(make_dyn_item(id, format!("<hp-stress-b-{id}@test>")))
                    .await;
            }

            for res in harness
                .recv_exact(4, Duration::from_secs(5), "stress round")
                .await
            {
                let body = res
                    .outcome
                    .as_ref()
                    .unwrap_or_else(|e| panic!("round {round} item {} failed: {e}", res.id));
                assert_eq!(res.provider_id, "prov_b");
                assert_eq!(body, &bodies_b[&res.message_id]);
            }
        }

        let summary = harness
            .close_and_finish(Duration::from_secs(5), "stress close")
            .await;
        assert!(summary.cancelled_items.is_empty());
    }
}

#[tokio::test]
async fn test_dynamic_and_static_worker_notify_on_in_flight_zero_with_nonempty_queue() {
    use super::super::dynamic_stream::NextDynamicGroup;
    use std::collections::VecDeque;

    let make_blocker = |mid: &str| FetchWorkResult {
        id: usize::MAX,
        message_id: mid.to_string(),
        provider_id: "blocker".to_string(),
        outcome: Ok(Vec::new()),
        decoded: None,
        wire_bytes: 0,
        tried_providers: Vec::new(),
        memory_permit: None,
    };

    // ── Part A: dynamic_worker.rs (`run_dynamic_stream_worker`) ───────────────
    {
        let mid = "<n2-dyn-0@test>".to_string();
        let body = b"n2-dyn-body-0\r\n".to_vec();
        let arrived = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let st_mock = MockServerState::raw(HashMap::from([(mid.clone(), body.clone())]))
            .with_action(
                mid.clone(),
                MockAction::HoldUntil {
                    arrived: Arc::clone(&arrived),
                    release: Arc::clone(&release),
                },
            )
            .into_arc();
        let (port_a, _srv_a) = spawn_mock_nntp(st_mock).await;

        let pool = Arc::new(ProviderPool::new(
            vec![make_server_cfg("prov_a", port_a, 0, 2, 1)],
            ProxyConfig::default(),
            1,
            2,
            0,
            &[],
        ));
        let prov_a = pool.providers.lock()[0].clone();

        let mut item0 = make_test_queued_item(0, &mid, 2);
        item0.done_providers = vec![false, true];
        let mut item1_straggler = make_test_queued_item(1, "<n2-dyn-straggler@test>", 2);
        item1_straggler.attempts_by_provider = vec![1, 0];
        item1_straggler.done_providers = vec![true, false];
        item1_straggler.tried_providers = vec!["prov_a".to_string()];

        let mut st = make_test_group_state(&["prov_a", "prov_b"], &[true, false], &[2, 0]);
        st.queue = VecDeque::from([item0, item1_straggler]);
        st.input_closed = true;
        let shared = Arc::new(Mutex::new(st));
        let work_notify = Arc::new(DynamicGroupNotify::new());
        let downstream_groups: Arc<[NextDynamicGroup]> = Arc::from([]);

        let (result_tx, mut result_rx) = mpsc::channel::<FetchWorkResult>(1);
        result_tx
            .try_send(make_blocker("<n2-dyn-blocker@test>"))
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
                    StreamControl::new(),
                    Arc::new(AtomicBool::new(false)),
                    Arc::new(AtomicBool::new(true)),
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

        tokio::time::timeout(Duration::from_secs(2), woke)
            .await
            .expect("dynamic worker must notify work_notify when in_flight_total drops to 0 even with non-empty queue");
        {
            let st = shared.lock();
            assert_eq!(st.in_flight_total, 0);
            assert_eq!(st.queue.len(), 1);
        }

        assert_eq!(result_rx.recv().await.unwrap().id, usize::MAX);
        let res0 = tokio::time::timeout(Duration::from_secs(2), result_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(res0.id, 0);
        assert_eq!(res0.outcome.unwrap(), body);

        tokio::time::timeout(Duration::from_secs(2), worker_handle)
            .await
            .expect("dynamic worker must exit cleanly")
            .unwrap();
    }

    // ── Part B: `fetch_stream` unified adapter with full result channel & straggler ─
    {
        let mid0 = "<n2-static-0@test>".to_string();
        let mid1 = "<n2-static-straggler@test>".to_string();
        let body0 = b"n2-static-body-0\r\n".to_vec();
        let body1 = b"n2-static-body-1\r\n".to_vec();
        let arrived = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let st_a = MockServerState::raw(HashMap::from([(mid0.clone(), body0.clone())]))
            .with_action(
                mid0.clone(),
                MockAction::HoldUntil {
                    arrived: Arc::clone(&arrived),
                    release: Arc::clone(&release),
                },
            )
            .into_arc();
        let (port_a, _srv_a) = spawn_mock_nntp(st_a).await;
        let (port_b, _srv_b) = spawn_mock_nntp(MockServerState::new(HashMap::from([(
            mid1.clone(),
            body1.clone(),
        )])))
        .await;

        let pool = Arc::new(ProviderPool::new(
            vec![
                make_server_cfg("prov_a", port_a, 0, 1, 1),
                make_server_cfg("prov_b", port_b, 0, 1, 1),
            ],
            ProxyConfig::default(),
            1,
            2,
            0,
            &[],
        ));

        let (result_tx, mut result_rx) = mpsc::channel::<FetchWorkResult>(1);
        result_tx
            .try_send(make_blocker("<n2-static-blocker@test>"))
            .unwrap();

        let arrived_fut = arrived.notified();
        tokio::pin!(arrived_fut);
        arrived_fut.as_mut().enable();

        let items = vec![make_work_item(0, mid0, 0), make_work_item(1, mid1, 0)];
        let cancel = Arc::new(AtomicBool::new(false));
        let stream_handle = tokio::spawn(async move {
            pool.fetch_stream(items, FetchStreamOptions::default(), result_tx, cancel)
                .await
        });

        tokio::time::timeout(Duration::from_secs(2), arrived_fut)
            .await
            .expect("fetch_stream worker must send BODY for item 0");
        release.notify_one();

        assert_eq!(result_rx.recv().await.unwrap().id, usize::MAX);

        let mut got = HashMap::new();
        while let Some(res) = tokio::time::timeout(Duration::from_secs(2), result_rx.recv())
            .await
            .expect("fetch_stream results must arrive promptly after unblocking channel")
        {
            got.insert(res.id, res.outcome.unwrap());
        }
        assert_eq!(got.len(), 2);
        assert_eq!(got[&0], body0);
        assert_eq!(got[&1], body1);

        let summary = tokio::time::timeout(Duration::from_secs(2), stream_handle)
            .await
            .expect("fetch_stream must exit cleanly")
            .unwrap();
        assert!(summary.cancelled_items.is_empty());
    }
}

#[tokio::test]
async fn test_dynamic_live_worker_guard_drop_marks_exhausted_dead_and_wakes() {
    use super::super::dynamic_stream::NextDynamicGroup;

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
        let mut st = make_test_group_state(&["prov_a"], &[true], &[live_workers]);
        st.input_closed = input_closed;
        Arc::new(Mutex::new(st))
    };

    // Subcase A: last live worker exits with closed input -> provider marked dead and notified.
    {
        let shared = make_group(1, true);
        let work_notify = Arc::new(DynamicGroupNotify::new());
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

    // Subcase B: non-last live worker exits with closed input and in_flight_total == 0.
    {
        let shared = make_group(2, true);
        let work_notify = Arc::new(DynamicGroupNotify::new());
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

    // Subcase C: last live worker exits while `input_closed == false`.
    {
        let shared = make_group(1, false);
        let work_notify = Arc::new(DynamicGroupNotify::new());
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
    use super::super::dynamic_error::DynamicWorkerCtx;
    use super::super::dynamic_stream::{NextDynamicGroup, TerminalErrorEntry};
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

    let mut st = make_test_group_state(&["prov_a"], &[false], &[2]);
    st.in_flight_total = 1;
    let shared = Mutex::new(st);
    let downstream_backup = Arc::new(Mutex::new(make_test_group_state(
        &["backup"],
        &[true],
        &[1],
    )));
    let downstream_notify = Arc::new(DynamicGroupNotify::new());
    let downstream_woke = downstream_notify.notified();
    tokio::pin!(downstream_woke);
    downstream_woke.as_mut().enable();
    let downstream_groups: Vec<NextDynamicGroup> = vec![(
        Arc::clone(&downstream_backup),
        Arc::clone(&downstream_notify),
        1usize,
    )];

    let mut item = make_test_queued_item(7, "<n4-dead-limit@test>", 1);
    item.attempts_by_provider = vec![1];

    let mut local_in_flight = VecDeque::new();
    let mut to_send = Vec::new();
    let work_notify = DynamicGroupNotify::new();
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
        assert!(st.group_limit_hit.is_none());
    }
    {
        let dst = downstream_backup.lock();
        assert_eq!(dst.queue.len(), 1);
        assert_eq!(dst.queue[0].item.id, 7);
        assert!(dst.queue[0].connection_limit_hit.is_none());
        assert!(dst.queue[0].tried_providers.is_empty());
    }
    tokio::time::timeout(Duration::from_millis(200), downstream_woke)
        .await
        .expect("downstream backup tier must be notified on routed item");
}

#[tokio::test]
async fn test_parked_excess_dynamic_worker_exits_when_only_done_items_remain_in_queue() {
    use super::super::dynamic_stream::NextDynamicGroup;

    let st_mock = MockServerState::empty()
        .with_max_concurrent(Arc::new(AtomicUsize::new(0)), "502 Too many connections")
        .into_arc();
    let (port_a, _srv) = spawn_mock_nntp(st_mock).await;

    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("prov_a", port_a, 0, 2, 1)],
        ProxyConfig::default(),
        1,
        2,
        0,
        &[],
    ));
    let prov_a = pool.providers.lock()[0].clone();
    prov_a.on_connect_success();

    let mut item_for_a = make_test_queued_item(0, "<n5-trigger-park@test>", 2);
    item_for_a.done_providers = vec![false, true];

    let mut st = make_test_group_state(&["prov_a", "prov_b"], &[true, false], &[2, 0]);
    st.queue.push_back(item_for_a);
    let shared = Arc::new(Mutex::new(st));
    let work_notify = Arc::new(DynamicGroupNotify::new());
    let downstream_groups: Arc<[NextDynamicGroup]> = Arc::from([]);
    let (result_tx, _result_rx) = mpsc::channel::<FetchWorkResult>(4);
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
                StreamControl::new(),
                Arc::new(AtomicBool::new(false)),
                feeder_done,
                false,
                false,
            )
            .await;
        }
    });

    tokio::time::timeout(Duration::from_secs(3), async {
        while shared.lock().excess_parked_by_provider[0] != 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("excess worker must park on connect-phase ConnectionLimit");

    {
        let mut st = shared.lock();
        assert_eq!(st.in_flight_total, 0);
        st.queue.clear();
        let mut straggler = make_test_queued_item(1, "<n5-done-straggler@test>", 2);
        straggler.attempts_by_provider = vec![1, 0];
        straggler.done_providers = vec![true, false];
        straggler.tried_providers = vec!["prov_a".to_string()];
        st.queue.push_back(straggler);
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
}

#[tokio::test]
async fn test_dynamic_worker_hp_yield_exits_immediately_when_provider_dead() {
    use super::super::dynamic_stream::NextDynamicGroup;

    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("prov_a", 1, 0, 2, 2)],
        ProxyConfig::default(),
        2,
        2,
        0,
        &[],
    ));
    let prov_a = pool.providers.lock()[0].clone();
    let hp_guard = prov_a.enter_high_priority();

    let shared = Arc::new(Mutex::new(make_test_group_state(
        &["prov_a"],
        &[false],
        &[1],
    )));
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
            Arc::new(DynamicGroupNotify::new()),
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
        requeue_dynamic_unsent, NextDynamicGroup, TerminalErrorEntry,
    };

    let mut up_st = make_test_group_state(&["prov_a"], &[false], &[1]);
    up_st.in_flight_total = 1;
    let upstream = Mutex::new(up_st);
    let backup = Arc::new(Mutex::new(make_test_group_state(
        &["backup"],
        &[true],
        &[1],
    )));
    let backup_notify = Arc::new(DynamicGroupNotify::new());
    let backup_woke = backup_notify.notified();
    tokio::pin!(backup_woke);
    backup_woke.as_mut().enable();

    let downstream_groups: Vec<NextDynamicGroup> =
        vec![(Arc::clone(&backup), Arc::clone(&backup_notify), 1usize)];

    let mut item = make_test_queued_item(42, "<m3-unsent-dead-group@test>", 1);
    item.attempts_by_provider = vec![1];
    let mut to_send = vec![item];
    let work_notify = DynamicGroupNotify::new();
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
        assert!(dst.queue[0].tried_providers.is_empty());
        assert_eq!(dst.queue[0].done_providers, vec![false]);
    }
    tokio::time::timeout(Duration::from_millis(200), backup_woke)
        .await
        .expect("downstream backup tier must be notified");
}

#[tokio::test]
async fn adaptive_tail_depth_distinguishes_last_wave_from_feeder_gap() {
    // Identical four-command waves on one warmed socket, open input throughout.
    for (adaptive, remaining, expected_peak) in [(true, 100, 4), (true, 4, 2), (false, 4, 4)] {
        let (ids, bodies) = make_numbered_bodies(
            5,
            |i| format!("<tail-{i}@test>"),
            |i| format!("article-{i}\r\n"),
        );
        let state = MockServerState::raw(bodies)
            .with_delay(Duration::from_millis(80))
            .into_arc();
        let (port, _server) = spawn_mock_nntp(state.clone()).await;
        let mut cfg = make_server_cfg("tail", port, 0, 1, 4);
        cfg.adaptive_pipeline = adaptive;
        let pool = Arc::new(ProviderPool::new(
            vec![cfg],
            ProxyConfig::default(),
            4,
            1,
            0,
            &[],
        ));
        let mut stream = DynamicStreamHarness::spawn(&pool, FetchStreamOptions::default(), 8);
        let timeout = Duration::from_secs(5);
        stream.send(make_dyn_item(0, ids[0].clone())).await;
        stream.recv_exact(1, timeout, "warmup").await;
        stream.control.set_remaining_articles(remaining);
        stream.send_all(make_dyn_items(&ids[1..], 64)).await;
        let replies = stream.recv_exact(4, timeout, "tail").await;
        assert!(replies.iter().all(|r| r.outcome.is_ok()));
        stream.close_and_finish(timeout, "tail").await;
        let peak = state.in_flight_on_arrival.lock().iter().max().unwrap() + 1;
        assert_eq!(
            peak, expected_peak,
            "adaptive={adaptive} remaining={remaining}"
        );
    }
}
