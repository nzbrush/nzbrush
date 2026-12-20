use super::*;

const SIMULTANEOUS_IP_MSG: &str = "max number of simultaneous IP addresses reached: 2";

#[tokio::test]
async fn test_connection_limit_502_recovers_same_message_id_after_backoff() {
    let mid = "<same-id-502-recover@test>".to_string();
    let bodies = HashMap::from([(mid.clone(), b"recovered-after-502-limit\r\n".to_vec())]);

    let st = MockServerState::raw(bodies.clone())
        .with_auth_502_custom(SIMULTANEOUS_IP_MSG, 2)
        .into_arc();
    let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let pool = Arc::new(ProviderPool::new(
        vec![make_auth_server_cfg(
            "primary", port, 0, 4, 2, "user", "pass",
        )],
        ProxyConfig::default(),
        2,
        4,
        0,
        &[],
    ));
    pool.set_connection_limit_backoff_base(Duration::from_millis(15));

    let (results, summary) = collect_dynamic_stream(
        &pool,
        vec![make_dyn_item(0, mid.clone())],
        FetchStreamOptions::default(),
    )
    .await;

    assert!(
        summary.temporary_unavailable.is_none(),
        "transient 502 IP limit should recover within retries"
    );
    assert!(summary.cancelled_items.is_empty());
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].message_id, mid);
    assert_eq!(results[0].outcome.as_ref().unwrap(), &bodies[&mid]);
    assert_eq!(st.connections_accepted.load(Ordering::SeqCst), 3);

    let stats = pool.all_stats();
    assert_eq!(stats[0].articles_failed, 0);
    assert_eq!(stats[0].articles_success, 1);
    assert!(stats[0].last_error.is_none());
}

#[tokio::test]
async fn test_connection_limit_502_fails_over_to_available_provider() {
    let (ids, bodies) = make_numbered_bodies(
        3,
        |i| format!("<failover-{i}@test>"),
        |i| format!("backup-body-{i}\r\n"),
    );

    let st_primary = MockServerState::raw(bodies.clone())
        .with_auth_502_custom(SIMULTANEOUS_IP_MSG, usize::MAX)
        .into_arc();
    let (port_primary, _srv_primary) = spawn_mock_nntp(Arc::clone(&st_primary)).await;
    let (port_backup, _srv_backup) = spawn_mock_nntp(MockServerState::new(bodies)).await;

    let pool = Arc::new(ProviderPool::new(
        vec![
            make_auth_server_cfg("primary", port_primary, 0, 2, 2, "u", "p"),
            make_server_cfg("backup", port_backup, 1, 2, 2),
        ],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    ));
    pool.set_connection_limit_backoff_base(Duration::from_millis(15));

    let (results, summary) = collect_dynamic_stream(
        &pool,
        make_dyn_items(&ids, 0),
        FetchStreamOptions::default(),
    )
    .await;

    assert!(summary.temporary_unavailable.is_none());
    assert!(summary.cancelled_items.is_empty());
    assert_eq!(results.len(), 3);
    for r in results {
        assert_eq!(r.provider_id, "backup");
        assert!(r.outcome.is_ok());
    }
    assert!(
        st_primary.connections_accepted.load(Ordering::SeqCst) <= 2,
        "limited primary must not busy-loop reconnect when backup is available"
    );
}

#[tokio::test]
async fn test_connection_limit_502_exhausted_preserves_retryable_items_even_with_backup_430() {
    let mid = "<only-on-limited-primary@test>".to_string();
    let bodies = HashMap::from([(mid.clone(), b"secret-on-primary\r\n".to_vec())]);

    let st_primary = MockServerState::raw(bodies)
        .with_auth_502_custom(SIMULTANEOUS_IP_MSG, usize::MAX)
        .into_arc();
    let (port_primary, _srv_primary) = spawn_mock_nntp(st_primary).await;
    let (port_backup, _srv_backup) = spawn_mock_nntp(MockServerState::empty().into_arc()).await;

    let pool = Arc::new(ProviderPool::new(
        vec![
            make_auth_server_cfg("primary", port_primary, 0, 2, 2, "u", "p"),
            make_server_cfg("backup", port_backup, 1, 1, 2),
        ],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    ));
    pool.set_connection_limit_backoff_base(Duration::from_millis(10));

    let (results, summary) = collect_dynamic_stream(
        &pool,
        vec![make_dyn_item(0, mid.clone())],
        FetchStreamOptions::default(),
    )
    .await;

    let tu = summary
        .temporary_unavailable
        .expect("backup 430 after primary 502 limit must stay recoverable, NOT 430 missing");
    assert_eq!(tu.server_name, "primary");
    assert!(tu.reason.contains(SIMULTANEOUS_IP_MSG));
    assert_eq!(summary.cancelled_items.len(), 1);
    assert_eq!(summary.cancelled_items[0].message_id, mid);
    assert!(
        results.is_empty(),
        "must NOT emit ArticleNotFound when primary was temporarily blocked by 502 limit"
    );
}

#[tokio::test]
async fn test_overprovisioned_connections_shrinks_excess_workers_without_pausing() {
    let total_items = 200usize;
    let (_ids, bodies) = make_numbered_bodies(
        total_items,
        |i| format!("<cap-{i}@test>"),
        |i| format!("payload-cap-{i}\r\n"),
    );

    let st = MockServerState::raw(bodies)
        .with_max_concurrent(Arc::new(AtomicUsize::new(2)), "502 Too many connections")
        .into_arc();
    let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("capped_srv", port, 0, 6, 4)],
        ProxyConfig::default(),
        4,
        3,
        0,
        &[],
    ));
    pool.set_connection_limit_backoff_base(Duration::from_millis(20));

    let mut harness = DynamicStreamHarness::spawn(&pool, FetchStreamOptions::default(), 16);
    let tx = harness.work_tx.take().unwrap();
    let feeder = tokio::spawn(async move {
        for i in 0..total_items {
            if tx
                .send(make_dyn_item(i, format!("<cap-{i}@test>")))
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let (results, summary) = harness
        .collect_all_and_finish(Duration::from_secs(10))
        .await;
    feeder.await.unwrap();

    let mut ok_ids = HashSet::new();
    for res in results {
        assert!(
            res.outcome.is_ok(),
            "item {} must succeed via surviving connections: {:?}",
            res.id,
            res.outcome
        );
        ok_ids.insert(res.id);
    }
    assert_eq!(ok_ids.len(), total_items);
    assert!(summary.temporary_unavailable.is_none());
    assert!(summary.cancelled_items.is_empty());
    assert!(
        st.rejected_sessions.load(Ordering::Relaxed) >= 1,
        "mock should have rejected at least one excess connection"
    );
}

#[tokio::test]
async fn test_backoff_window_next_stream_backup_430_stays_retryable() {
    let primary_bodies =
        HashMap::from([("<only-primary-y@test>".to_string(), b"only-y\r\n".to_vec())]);
    let st_primary = MockServerState::raw(primary_bodies)
        .with_auth_502_custom(SIMULTANEOUS_IP_MSG, 1)
        .into_arc();
    let (port_primary, _srv_primary) = spawn_mock_nntp(st_primary).await;

    let backup_bodies =
        HashMap::from([("<shared-x@test>".to_string(), b"from-backup-x\r\n".to_vec())]);
    let (port_backup, _srv_backup) = spawn_mock_nntp(MockServerState::new(backup_bodies)).await;

    let pool = Arc::new(ProviderPool::new(
        vec![
            make_auth_server_cfg("primary", port_primary, 0, 1, 2, "u", "p"),
            make_server_cfg("backup", port_backup, 1, 1, 2),
        ],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    ));
    pool.set_connection_limit_backoff_base(Duration::from_secs(2));

    let (res1, sum1) = collect_dynamic_stream(
        &pool,
        vec![make_dyn_item(0, "<shared-x@test>")],
        FetchStreamOptions::default(),
    )
    .await;
    assert!(sum1.temporary_unavailable.is_none());
    assert_eq!(res1.len(), 1);
    assert_eq!(res1[0].provider_id, "backup");
    assert!(res1[0].outcome.is_ok());

    let (res2, sum2) = collect_dynamic_stream(
        &pool,
        vec![make_dyn_item(1, "<only-primary-y@test>")],
        FetchStreamOptions::default(),
    )
    .await;
    let tu = sum2
        .temporary_unavailable
        .expect("backup 430 during primary backoff window must stay recoverable");
    assert_eq!(tu.server_name, "primary");
    assert_eq!(sum2.cancelled_items.len(), 1);
    assert_eq!(sum2.cancelled_items[0].message_id, "<only-primary-y@test>");
    assert!(
        res2.is_empty(),
        "must NOT emit terminal ArticleNotFound while higher-priority provider is backing off"
    );
}

#[tokio::test]
async fn test_dynamic_stream_late_items_failover_after_primary_group_dies() {
    let total_items = 60usize;
    let (_ids, bodies) = make_numbered_bodies(
        total_items,
        |i| format!("<late-{i}@test>"),
        |i| format!("backup-late-{i}\r\n"),
    );

    let st_primary = MockServerState::raw(bodies.clone())
        .with_auth_502_custom(SIMULTANEOUS_IP_MSG, usize::MAX)
        .into_arc();
    let (port_primary, _srv_primary) = spawn_mock_nntp(st_primary).await;
    let (port_backup, _srv_backup) = spawn_mock_nntp(MockServerState::new(bodies)).await;

    let pool = Arc::new(ProviderPool::new(
        vec![
            make_auth_server_cfg("primary", port_primary, 0, 2, 2, "u", "p"),
            make_server_cfg("backup", port_backup, 1, 2, 4),
        ],
        ProxyConfig::default(),
        4,
        3,
        0,
        &[],
    ));
    pool.set_connection_limit_backoff_base(Duration::from_millis(15));

    let mut harness = DynamicStreamHarness::spawn(&pool, FetchStreamOptions::default(), 4);
    let tx = harness.work_tx.take().unwrap();
    let feeder = tokio::spawn(async move {
        for i in 0..total_items {
            if i == 2 {
                nzbrush_test_support::Pacer::latency(Duration::from_millis(40)).await;
            }
            if tx
                .send(make_dyn_item(i, format!("<late-{i}@test>")))
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let (results, summary) = harness
        .collect_all_and_finish(Duration::from_secs(10))
        .await;
    feeder.await.unwrap();

    let mut ok_ids = HashSet::new();
    for res in results {
        assert_eq!(res.provider_id, "backup");
        assert!(res.outcome.is_ok());
        ok_ids.insert(res.id);
    }
    assert_eq!(ok_ids.len(), total_items);
    assert!(summary.cancelled_items.is_empty());
    assert!(summary.temporary_unavailable.is_none());
}

#[tokio::test]
async fn test_overprovisioned_connections_ramps_up_when_server_frees_slots() {
    let total_items = 200usize;
    let (_ids, bodies) = make_numbered_bodies(
        total_items,
        |i| format!("<ramp-{i}@test>"),
        |i| format!("payload-ramp-{i}\r\n"),
    );

    let cap = Arc::new(AtomicUsize::new(2));
    let cap_hook = Arc::clone(&cap);
    let st = MockServerState::raw(bodies)
        .with_delay(Duration::from_millis(2))
        .with_max_concurrent(cap, "502 Too many connections")
        .with_on_body_served(move |done| {
            if done == 20 {
                cap_hook.store(4, Ordering::Release);
            }
        })
        .into_arc();
    let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("ramp_srv", port, 0, 6, 2)],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    ));
    pool.set_connection_limit_backoff_base(Duration::from_millis(15));

    let mut harness = DynamicStreamHarness::spawn(&pool, FetchStreamOptions::default(), 16);
    let tx = harness.work_tx.take().unwrap();
    let feeder = tokio::spawn(async move {
        for i in 0..total_items {
            if tx
                .send(make_dyn_item(i, format!("<ramp-{i}@test>")))
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let (results, summary) = harness
        .collect_all_and_finish(Duration::from_secs(10))
        .await;
    feeder.await.unwrap();

    let mut ok_ids = HashSet::new();
    for res in results {
        assert!(res.outcome.is_ok());
        ok_ids.insert(res.id);
    }
    assert_eq!(ok_ids.len(), total_items);
    assert!(summary.temporary_unavailable.is_none());
    assert!(summary.cancelled_items.is_empty());
    let peak = st.peak_active_sessions.load(Ordering::Acquire);
    assert!(
        peak >= 3,
        "parked excess workers should ramp up 1-by-1 in the same stream once server frees slots (peak={peak})"
    );
}
