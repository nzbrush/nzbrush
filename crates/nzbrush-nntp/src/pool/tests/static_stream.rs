use super::super::slots::DynamicGroupNotify;
use super::*;

#[tokio::test]
async fn test_static_stream_transient_disconnect_after_provider_death_fails_over_cleanly() {
    let total_items = 8usize;
    let (ids, bodies) = make_numbered_bodies(
        total_items,
        |i| format!("<static-trans-dead-{i}@test>"),
        |i| format!("backup-static-trans-dead-{i}\r\n"),
    );

    let (port0, _srv0) = spawn_auth_kill_then_mid_body_drop_mock().await;
    let (port_backup, _srv_backup) = spawn_mock_nntp(MockServerState::new(bodies.clone())).await;

    let pool = Arc::new(ProviderPool::new(
        vec![
            make_auth_server_cfg("prio0", port0, 0, 2, 2, "u", "p"),
            make_server_cfg("backup", port_backup, 1, 2, 4),
        ],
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

    let mut got = HashMap::new();
    for res in results {
        assert_eq!(res.provider_id, "backup");
        assert_eq!(
            res.outcome.as_ref().expect("backup delivery must succeed"),
            &bodies[&res.message_id]
        );
        got.insert(res.id, res);
    }
    assert_eq!(
        got.len(),
        total_items,
        "fetch_stream must not silently drop articles on transient disconnect after provider death"
    );
    assert!(summary.cancelled_items.is_empty());
    assert!(summary.auth_failure.is_none());
    assert!(summary.temporary_unavailable.is_none());
}

#[tokio::test]
async fn test_stream_live_worker_guard_drop_marks_exhausted_dead_and_wakes() {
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

    let make_group = |live_workers: usize, in_flight_total: usize| {
        let mut st = make_test_group_state(&["prov_a"], &[true], &[live_workers]);
        st.in_flight_total = in_flight_total;
        st.input_closed = true;
        Arc::new(Mutex::new(st))
    };

    // Subcase A: last live worker exits with empty queue and in_flight_total == 0 -> provider
    // marked dead and work_notify fired.
    {
        let shared = make_group(1, 0);
        let work_notify = Arc::new(DynamicGroupNotify::new());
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
        let work_notify = Arc::new(DynamicGroupNotify::new());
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
        let work_notify = Arc::new(DynamicGroupNotify::new());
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
        let backup = Arc::new(Mutex::new(make_test_group_state(
            &["backup"],
            &[true],
            &[1],
        )));
        let groups: Vec<NextDynamicGroup> = vec![(
            Arc::clone(&backup),
            Arc::new(DynamicGroupNotify::new()),
            1usize,
        )];
        (backup, groups)
    };

    {
        let mut st = make_test_group_state(&["prov_a"], &[false], &[2]);
        st.in_flight_total = 1;
        st.group_limit_hit = Some(group_tu.clone());
        let shared = Mutex::new(st);
        let (backup, downstream_groups) = make_downstream();

        let mut item = make_test_queued_item(11, "<s3-s4-dead-limit@test>", 1);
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
        let mut st = make_test_group_state(&["prov_a"], &[true], &[2]);
        st.in_flight_total = 2;
        st.group_limit_hit = Some(group_tu);
        let shared = Mutex::new(st);
        let (backup, downstream_groups) = make_downstream();

        let mut head_item = make_test_queued_item(12, "<s4-excess-head@test>", 1);
        head_item.attempts_by_provider = vec![1];
        head_item.done_providers = vec![true];
        let mut collateral_item = make_test_queued_item(13, "<s4-excess-collateral@test>", 1);
        collateral_item.attempts_by_provider = vec![1];
        collateral_item.done_providers = vec![true];

        let mut local_in_flight = VecDeque::from([collateral_item]);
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
        requeue_or_route_dynamic_item, NextDynamicGroup, TerminalErrorEntry,
    };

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
        let backup = Arc::new(Mutex::new(make_test_group_state(
            &["backup"],
            &[true],
            &[1],
        )));
        let groups: Vec<NextDynamicGroup> =
            vec![(Arc::clone(&backup), Arc::new(DynamicGroupNotify::new()), 1)];
        (backup, groups)
    };

    // Dead provider: item must route to downstream backup and inherit `group_limit_hit`.
    {
        let mut st = make_test_group_state(&["prov_a"], &[false], &[0]);
        st.group_limit_hit = Some(group_tu);
        let (backup, downstream_groups) = make_backup();
        let item = make_test_queued_item(21, "<s5-dead-requeue@test>", 1);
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
        let mut st = make_test_group_state(&["prov_a"], &[true], &[1]);
        st.queue
            .push_back(make_test_queued_item(99, "<s5-existing@test>", 1));
        let (backup, downstream_groups) = make_backup();
        let mut item = make_test_queued_item(22, "<s5-alive-requeue@test>", 1);
        item.attempts_by_provider = vec![1];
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
    let backup = Arc::new(Mutex::new(make_test_group_state(
        &["backup"],
        &[true],
        &[1],
    )));
    let downstream_groups: Vec<NextDynamicGroup> =
        vec![(Arc::clone(&backup), Arc::new(DynamicGroupNotify::new()), 1)];

    let mut item_with_attempts_1 = make_test_queued_item(31, "<s6-transient-dead@test>", 1);
    item_with_attempts_1.attempts_by_provider = vec![1];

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
