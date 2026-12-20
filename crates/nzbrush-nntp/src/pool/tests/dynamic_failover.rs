use super::super::slots::DynamicGroupNotify;
use super::*;

fn encode_test_yenc(payload: &[u8], name: &str) -> Vec<u8> {
    nzbrush_core::yenc::encode_yenc(payload, name, 128, None)
}

#[tokio::test]
async fn test_dynamic_stream_inline_corrupt_backup_after_430_does_not_re_query_primary_or_deadlock()
{
    let good_count = 24usize;
    let target_id = 0usize;
    let target_mid = "<corrupt-backup-target@test>".to_string();

    let mut prio0_bodies = HashMap::new();
    let mut expected_payloads = HashMap::new();
    for i in 1..=good_count {
        let mid = format!("<good-p0-{i}@test>");
        let payload = format!("valid-primary-payload-{i:04}").into_bytes();
        prio0_bodies.insert(mid, encode_test_yenc(&payload, &format!("good{i}.bin")));
        expected_payloads.insert(i, payload);
    }

    let st0 = MockServerState::raw(prio0_bodies)
        .with_delay(Duration::from_millis(5))
        .into_arc();
    let (port0, _srv0) = spawn_mock_nntp(Arc::clone(&st0)).await;

    let st1 = MockServerState::empty().into_arc();
    let (port1, _srv1) = spawn_mock_nntp(Arc::clone(&st1)).await;

    let st2 = MockServerState::new(HashMap::from([(target_mid.clone(), b"\r\n".to_vec())]));
    let (port2, _srv2) = spawn_mock_nntp(Arc::clone(&st2)).await;

    let pool = Arc::new(ProviderPool::new(
        vec![
            make_server_cfg("prio0", port0, 0, 1, 4),
            make_server_cfg("prio1", port1, 1, 1, 2),
            make_server_cfg("prio2", port2, 5, 1, 2),
        ],
        ProxyConfig::default(),
        4,
        2,
        0,
        &[],
    ));

    let mut harness = DynamicStreamHarness::spawn(
        &pool,
        FetchStreamOptions {
            decode_yenc: true,
            ..Default::default()
        },
        32,
    );
    for i in 1..=good_count {
        if i == 3 {
            harness
                .send(make_dyn_item_with_hint(target_id, target_mid.clone(), 128))
                .await;
        }
        harness
            .send(make_dyn_item_with_hint(
                i,
                format!("<good-p0-{i}@test>"),
                128,
            ))
            .await;
    }

    let emitted = harness
        .recv_exact(
            good_count + 1,
            Duration::from_secs(5),
            "corrupt backup open-input stream",
        )
        .await;
    let summary = harness
        .close_and_finish(Duration::from_secs(5), "corrupt backup open-input stream")
        .await;

    let mut good_seen = HashSet::new();
    let mut target_result = None;
    for res in emitted {
        if res.id == target_id {
            target_result = Some(res);
        } else {
            assert_eq!(res.provider_id, "prio0");
            assert_eq!(res.tried_providers, vec!["prio0".to_string()]);
            assert!(res.outcome.is_ok());
            let frame = res
                .decoded
                .expect("decode_yenc=true must populate decoded")
                .expect("good article must decode cleanly");
            assert_eq!(frame.data, expected_payloads[&res.id]);
            good_seen.insert(res.id);
        }
    }

    assert!(summary.cancelled_items.is_empty());
    assert!(summary.temporary_unavailable.is_none());
    assert!(summary.auth_failure.is_none());
    assert_eq!(good_seen.len(), good_count);

    let target = target_result.expect("target result must be emitted");
    assert_eq!(target.provider_id, "prio2");
    assert!(
        matches!(target.outcome, Err(NntpError::CorruptPayload(_))),
        "expected CorruptPayload error, got {:?}",
        target.outcome
    );
    assert!(target.decoded.is_none());
    assert_eq!(
        target.tried_providers,
        vec![
            "prio0".to_string(),
            "prio1".to_string(),
            "prio2".to_string()
        ]
    );

    assert_eq!(
        st0.requests_per_id.lock().get(&target_mid).copied(),
        Some(1)
    );
    assert_eq!(
        st1.requests_per_id.lock().get(&target_mid).copied(),
        Some(1)
    );
    assert_eq!(
        st2.requests_per_id.lock().get(&target_mid).copied(),
        Some(1)
    );

    let stats = pool.all_stats();
    let prio2_stats = stats
        .iter()
        .find(|s| s.server_name == "prio2")
        .expect("prio2 stats must exist");
    assert_eq!(prio2_stats.articles_failed, 1);
    assert_eq!(prio2_stats.articles_success, 0);
}

#[tokio::test]
async fn test_dynamic_stream_inline_corrupt_primary_fails_over_to_backup() {
    let good_count = 12usize;
    let target_id = 0usize;
    let target_mid = "<corrupt-primary-target@test>".to_string();
    let target_payload = b"valid-recovered-from-backup-payload".to_vec();

    let mut prio0_bodies = HashMap::from([(
        target_mid.clone(),
        b"=ybegin line=128 size=4 name=bad.bin\r\nabcd\r\n=yend size=4 crc32=deadbeef\r\n".to_vec(),
    )]);
    let mut expected_payloads = HashMap::new();
    for i in 1..=good_count {
        let mid = format!("<p0-good-{i}@test>");
        let payload = format!("p0-good-payload-{i:04}").into_bytes();
        prio0_bodies.insert(mid, encode_test_yenc(&payload, &format!("p0_{i}.bin")));
        expected_payloads.insert(i, payload);
    }

    let st0 = MockServerState::raw(prio0_bodies)
        .with_delay(Duration::from_millis(5))
        .into_arc();
    let (port0, _srv0) = spawn_mock_nntp(Arc::clone(&st0)).await;

    let prio1_bodies = HashMap::from([(
        target_mid.clone(),
        encode_test_yenc(&target_payload, "target.bin"),
    )]);
    let (port1, _srv1) = spawn_mock_nntp(MockServerState::new(prio1_bodies)).await;

    let pool = Arc::new(ProviderPool::new(
        vec![
            make_server_cfg("prio0", port0, 0, 1, 4),
            make_server_cfg("prio1", port1, 1, 1, 2),
        ],
        ProxyConfig::default(),
        4,
        2,
        0,
        &[],
    ));

    let mut harness = DynamicStreamHarness::spawn(
        &pool,
        FetchStreamOptions {
            decode_yenc: true,
            ..Default::default()
        },
        32,
    );
    for i in 1..=good_count {
        if i == 2 {
            harness
                .send(make_dyn_item_with_hint(
                    target_id,
                    target_mid.clone(),
                    target_payload.len(),
                ))
                .await;
        }
        harness
            .send(make_dyn_item_with_hint(
                i,
                format!("<p0-good-{i}@test>"),
                128,
            ))
            .await;
    }

    let emitted = harness
        .recv_exact(
            good_count + 1,
            Duration::from_secs(5),
            "corrupt primary failover",
        )
        .await;
    let summary = harness
        .close_and_finish(Duration::from_secs(5), "corrupt primary failover")
        .await;

    let mut good_seen = HashSet::new();
    let mut target_result = None;
    for res in emitted {
        if res.id == target_id {
            target_result = Some(res);
        } else {
            assert_eq!(res.provider_id, "prio0");
            assert!(res.outcome.is_ok());
            assert_eq!(
                res.decoded.unwrap().unwrap().data,
                expected_payloads[&res.id]
            );
            good_seen.insert(res.id);
        }
    }

    assert!(summary.cancelled_items.is_empty());
    assert_eq!(good_seen.len(), good_count);

    let target = target_result.expect("target must succeed via prio1");
    assert_eq!(target.provider_id, "prio1");
    assert!(target.outcome.is_ok());
    let frame = target
        .decoded
        .expect("decoded frame must be present")
        .expect("backup yEnc decode must succeed");
    assert_eq!(frame.data, target_payload);
    assert_eq!(
        target.tried_providers,
        vec!["prio0".to_string(), "prio1".to_string()]
    );
    assert_eq!(st0.connections_accepted.load(Ordering::SeqCst), 1);

    let stats = pool.all_stats();
    let prio0_stats = stats
        .iter()
        .find(|s| s.server_name == "prio0")
        .expect("prio0 stats must exist");
    assert_eq!(prio0_stats.articles_failed, 1);
    assert_eq!(prio0_stats.articles_success, good_count as u64);
}

#[tokio::test]
async fn test_dynamic_stream_per_item_excluded_servers_and_exhausted_does_not_abort_stream() {
    let prio0_bodies = HashMap::from([
        ("<excl-a@test>".to_string(), b"from-p0-a\r\n".to_vec()),
        ("<excl-b@test>".to_string(), b"from-p0-b\r\n".to_vec()),
        ("<excl-c@test>".to_string(), b"from-p0-c\r\n".to_vec()),
    ]);
    let st0 = MockServerState::new(prio0_bodies);
    let (port0, _srv0) = spawn_mock_nntp(Arc::clone(&st0)).await;

    let prio1_bodies = HashMap::from([
        ("<excl-a@test>".to_string(), b"from-p1-a\r\n".to_vec()),
        ("<excl-b@test>".to_string(), b"from-p1-b\r\n".to_vec()),
        ("<excl-c@test>".to_string(), b"from-p1-c\r\n".to_vec()),
    ]);
    let st1 = MockServerState::new(prio1_bodies);
    let (port1, _srv1) = spawn_mock_nntp(Arc::clone(&st1)).await;

    let pool = Arc::new(ProviderPool::new(
        vec![
            make_server_cfg("prio0", port0, 0, 1, 2),
            make_server_cfg("prio1", port1, 1, 1, 2),
        ],
        ProxyConfig::default(),
        2,
        2,
        0,
        &[],
    ));

    assert!(pool.has_configured_provider_excluding(None, &[]));
    assert!(pool.has_configured_provider_excluding(None, &["prio0".to_string()]));
    assert!(
        !pool.has_configured_provider_excluding(None, &["prio0".to_string(), "prio1".to_string()])
    );

    let mut harness = DynamicStreamHarness::spawn(&pool, FetchStreamOptions::default(), 8);
    harness
        .send_all([
            make_dyn_item_excluding(0, "<excl-a@test>", vec!["prio0".into()]),
            make_dyn_item_excluding(1, "<excl-b@test>", vec!["prio0".into(), "prio1".into()]),
            make_dyn_item(2, "<excl-c@test>"),
        ])
        .await;

    let results: HashMap<usize, FetchWorkResult> = harness
        .recv_exact(3, Duration::from_secs(5), "per-item exclusions")
        .await
        .into_iter()
        .map(|r| (r.id, r))
        .collect();
    let summary = harness
        .close_and_finish(Duration::from_secs(5), "per-item exclusions")
        .await;
    assert!(summary.cancelled_items.is_empty());
    assert_eq!(results.len(), 3);

    let res_a = &results[&0];
    assert_eq!(res_a.provider_id, "prio1");
    assert_eq!(res_a.outcome.as_ref().unwrap(), b"from-p1-a\r\n");
    assert_eq!(
        res_a.tried_providers,
        vec!["prio0".to_string(), "prio1".to_string()]
    );

    let res_b = &results[&1];
    assert!(res_b.provider_id.is_empty());
    assert!(matches!(res_b.outcome, Err(NntpError::ArticleNotFound)));
    assert_eq!(
        res_b.tried_providers,
        vec!["prio0".to_string(), "prio1".to_string()]
    );

    let res_c = &results[&2];
    assert_eq!(res_c.provider_id, "prio0");
    assert_eq!(res_c.outcome.as_ref().unwrap(), b"from-p0-c\r\n");
    assert_eq!(res_c.tried_providers, vec!["prio0".to_string()]);

    assert!(!st0.requests_per_id.lock().contains_key("<excl-a@test>"));
    assert!(!st0.requests_per_id.lock().contains_key("<excl-b@test>"));
    assert!(!st1.requests_per_id.lock().contains_key("<excl-b@test>"));
}

#[tokio::test]
async fn test_batch_and_stat_preempt_saturated_dynamic_stream() {
    let bg_count = 60usize;
    let (bg_ids, mut bodies) = make_numbered_bodies(
        bg_count,
        |i| format!("<sat-bg-{i}@test>"),
        |i| format!("sat-bg-body-{i}\r\n"),
    );
    bodies.insert("<stat-hit@test>".to_string(), b"stat-hit-body\r\n".to_vec());
    bodies.insert(
        "<batch-preempt@test>".to_string(),
        b"batch-preempt-body\r\n".to_vec(),
    );

    let st = MockServerState::raw(bodies)
        .with_delay(Duration::from_millis(20))
        .into_arc();
    let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("prio0", port, 0, 1, 2)],
        ProxyConfig::default(),
        2,
        2,
        0,
        &[],
    ));

    let mut harness =
        DynamicStreamHarness::spawn(&pool, FetchStreamOptions::default(), bg_count + 4);
    harness.send_all(make_dyn_items(&bg_ids, 0)).await;

    let mut res_rx = std::mem::replace(&mut harness.res_rx, mpsc::channel(1).1);
    let bg_done = Arc::new(AtomicUsize::new(0));
    let bg_done_consumer = Arc::clone(&bg_done);
    let bg_consumer = tokio::spawn(async move {
        let mut seen = HashSet::new();
        while let Some(res) = res_rx.recv().await {
            assert!(res.outcome.is_ok());
            seen.insert(res.id);
            bg_done_consumer.fetch_add(1, Ordering::SeqCst);
        }
        seen.len()
    });

    tokio::time::timeout(Duration::from_secs(2), async {
        let polling = nzbrush_test_support::Poll::within(std::time::Duration::from_secs(30));
        while bg_done.load(Ordering::SeqCst) < 2 {
            assert!(!polling.expired(), "condition did not settle");
            polling.retry().await;
        }
    })
    .await
    .expect("background stream must start promptly");

    let stat_hit = tokio::time::timeout(
        Duration::from_secs(2),
        pool.stat_article("<stat-hit@test>", None, None),
    )
    .await
    .expect("stat_article must preempt saturated dynamic stream without starving")
    .expect("stat_article hit should succeed");
    assert!(stat_hit);

    let stat_miss = tokio::time::timeout(
        Duration::from_secs(2),
        pool.stat_article("<stat-miss@test>", None, None),
    )
    .await
    .expect("stat_article miss must preempt saturated dynamic stream without starving")
    .expect("stat_article miss should return Ok(false)");
    assert!(!stat_miss);

    let batch_out = tokio::time::timeout(
        Duration::from_secs(2),
        pool.fetch_batch(&["<batch-preempt@test>".to_string()], None, None),
    )
    .await
    .expect("fetch_batch must preempt saturated dynamic stream without starving");
    assert_eq!(batch_out.results.len(), 1);
    let (batch_srv, batch_body) = batch_out.results[0]
        .as_ref()
        .expect("fetch_batch item must succeed");
    assert_eq!(batch_srv, "prio0");
    assert_eq!(batch_body, b"batch-preempt-body\r\n");

    let done_after_preempt = bg_done.load(Ordering::SeqCst);
    assert!(
        done_after_preempt < bg_count,
        "stat/batch waited for entire background stream ({done_after_preempt}/{bg_count})"
    );

    tokio::time::timeout(Duration::from_secs(5), async {
        let polling = nzbrush_test_support::Poll::within(std::time::Duration::from_secs(30));
        while bg_done.load(Ordering::SeqCst) < bg_count {
            assert!(!polling.expired(), "condition did not settle");
            polling.retry().await;
        }
    })
    .await
    .expect("background stream must deliver all items while work_tx is still open");
    harness.close_input();

    let total_bg = tokio::time::timeout(Duration::from_secs(5), bg_consumer)
        .await
        .expect("background consumer must complete")
        .unwrap();
    let bg_summary = tokio::time::timeout(Duration::from_secs(5), harness.stream_task)
        .await
        .expect("background stream must complete")
        .unwrap();
    assert_eq!(total_bg, bg_count);
    assert!(bg_summary.cancelled_items.is_empty());
    assert_eq!(
        st.connections_accepted.load(Ordering::SeqCst),
        1,
        "preemption must reuse warm connection without exceeding 1-connection cap"
    );
}

#[tokio::test]
async fn test_dynamic_stream_transient_disconnect_after_provider_dies_does_not_strand_with_open_input(
) {
    let total_items = 8usize;
    let (ids, bodies) = make_numbered_bodies(
        total_items,
        |i| format!("<trans-dead-{i}@test>"),
        |i| format!("backup-trans-dead-{i}\r\n"),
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

    let mut harness = DynamicStreamHarness::spawn(&pool, FetchStreamOptions::default(), 16);
    harness.send_all(make_dyn_items(&ids, 0)).await;

    let emitted = harness
        .recv_exact(
            total_items,
            Duration::from_secs(5),
            "transient disconnect after provider death",
        )
        .await;
    for res in &emitted {
        assert_eq!(res.provider_id, "backup");
        assert_eq!(
            res.outcome.as_ref().expect("backup delivery must succeed"),
            &bodies[&res.message_id]
        );
    }

    let summary = harness
        .close_and_finish(
            Duration::from_secs(5),
            "transient disconnect after provider death",
        )
        .await;
    assert!(summary.cancelled_items.is_empty());
    assert!(summary.auth_failure.is_none());
    assert!(summary.temporary_unavailable.is_none());
}

#[tokio::test]
async fn test_dynamic_stream_hp_preemption_after_provider_dies_does_not_strand_with_open_input() {
    let total_items = 10usize;
    let (ids, bodies) = make_numbered_bodies(
        total_items,
        |i| format!("<hp-dead-{i}@test>"),
        |i| format!("backup-hp-dead-{i}\r\n"),
    );

    let st_primary = MockServerState::empty()
        .with_auth_502_custom("Authentication failed", 1)
        .with_delay(Duration::from_millis(400))
        .into_arc();
    let (port_primary, _srv_primary) = spawn_mock_nntp(Arc::clone(&st_primary)).await;
    let (port_backup, _srv_backup) = spawn_mock_nntp(MockServerState::new(bodies.clone())).await;

    let pool = Arc::new(ProviderPool::new(
        vec![
            make_auth_server_cfg("primary", port_primary, 0, 3, 2, "u", "p"),
            make_server_cfg("backup", port_backup, 1, 2, 4),
        ],
        ProxyConfig::default(),
        4,
        3,
        0,
        &[],
    ));

    let p_rt = pool
        .providers
        .lock()
        .iter()
        .find(|p| p.name() == "primary")
        .expect("primary provider must exist")
        .clone();
    // Hold 1 of 3 permits so 2 workers acquire permits concurrently: the 1st hits the sole
    // 502 auth failure and kills `primary` while the 2nd reaches BODY on `primary` so HP
    // preemption races against an already-dead provider.
    let p1 = p_rt.acquire_permit().await.unwrap();

    let mut harness = DynamicStreamHarness::spawn(&pool, FetchStreamOptions::default(), 16);
    harness.send_all(make_dyn_items(&ids, 0)).await;

    tokio::time::timeout(Duration::from_secs(5), async {
        let polling = nzbrush_test_support::Poll::within(std::time::Duration::from_secs(30));
        while st_primary.total_body_requests() < 1 {
            assert!(!polling.expired(), "condition did not settle");
            polling.retry().await;
        }
    })
    .await
    .expect("second worker must reach BODY on primary after first worker killed primary");

    tokio::task::yield_now().await;
    let hp = p_rt.enter_high_priority();
    nzbrush_test_support::Pacer::latency(Duration::from_millis(50)).await;

    drop(hp);

    let emitted = harness
        .recv_exact(
            total_items,
            Duration::from_secs(5),
            "HP preemption after provider death",
        )
        .await;
    for res in &emitted {
        assert_eq!(res.provider_id, "backup");
        assert_eq!(
            res.outcome.as_ref().expect("backup delivery must succeed"),
            &bodies[&res.message_id]
        );
    }

    drop(p1);
    let summary = harness
        .close_and_finish(Duration::from_secs(5), "HP preemption after provider death")
        .await;
    assert!(summary.cancelled_items.is_empty());
    assert!(summary.auth_failure.is_none());
    assert!(summary.temporary_unavailable.is_none());
}

#[tokio::test]
async fn test_dynamic_stream_dead_group_straggler_flushes_immediately_with_open_input() {
    let wave1_count = 16usize;
    let wave2_count = 8usize;
    let total_items = wave1_count + wave2_count;
    let (ids, bodies) = make_numbered_bodies(
        total_items,
        |i| format!("<straggler-{i}@test>"),
        |i| format!("backup-straggler-{i}\r\n"),
    );

    let st_quota = MockServerState::empty()
        .with_auth_502_custom("Download quota limit exceeded", usize::MAX)
        .into_arc();
    let (port_quota, _srv_quota) = spawn_mock_nntp(st_quota).await;
    let dead_mid_port = unused_local_port().await;
    let (port_backup, _srv_backup) = spawn_mock_nntp(MockServerState::new(bodies.clone())).await;

    let pool = Arc::new(ProviderPool::new(
        vec![
            make_auth_server_cfg("quota_srv", port_quota, 0, 2, 2, "u", "p"),
            make_server_cfg("dead_mid", dead_mid_port, 1, 2, 2),
            make_server_cfg("backup", port_backup, 2, 2, 4),
        ],
        ProxyConfig::default(),
        4,
        2,
        0,
        &[],
    ));

    let mut harness = DynamicStreamHarness::spawn(&pool, FetchStreamOptions::default(), 32);
    for (i, mid) in ids.iter().enumerate().take(wave1_count) {
        harness.send(make_dyn_item(i, mid.clone())).await;
    }

    let wave1 = harness
        .recv_exact(wave1_count, Duration::from_secs(5), "wave 1 dead tiers")
        .await;
    for res in &wave1 {
        assert_eq!(res.provider_id, "backup");
        assert_eq!(
            res.outcome.as_ref().expect("wave 1 backup must succeed"),
            &bodies[&res.message_id]
        );
    }

    for (i, mid) in ids.iter().enumerate().take(total_items).skip(wave1_count) {
        harness.send(make_dyn_item(i, mid.clone())).await;
    }

    let wave2 = harness
        .recv_exact(wave2_count, Duration::from_secs(5), "wave 2 dead tiers")
        .await;
    for res in &wave2 {
        assert_eq!(res.provider_id, "backup");
        assert_eq!(
            res.outcome.as_ref().expect("wave 2 backup must succeed"),
            &bodies[&res.message_id]
        );
        assert_eq!(
            res.tried_providers,
            vec!["backup".to_string()],
            "untried dead tiers must not be falsely recorded in tried_providers"
        );
    }

    let summary = harness
        .close_and_finish(Duration::from_secs(5), "dead group straggler stream")
        .await;
    assert!(summary.cancelled_items.is_empty());
    assert_eq!(summary.quota_alerts, vec!["quota_srv".to_string()]);
}

#[test]
fn test_allocate_group_workers_fair_and_min_one_per_provider() {
    use super::super::dynamic_stream::allocate_group_workers;

    assert_eq!(allocate_group_workers(&[], 0), Vec::<usize>::new());
    assert_eq!(allocate_group_workers(&[], 4), Vec::<usize>::new());

    assert_eq!(allocate_group_workers(&[2, 2], 0), vec![2, 2]);
    assert_eq!(allocate_group_workers(&[2, 2], 1), vec![1, 1]);
    assert_eq!(allocate_group_workers(&[2, 2], 2), vec![1, 1]);
    assert_eq!(allocate_group_workers(&[2, 2], 3), vec![2, 1]);
    assert_eq!(allocate_group_workers(&[2, 2], 4), vec![2, 2]);
    assert_eq!(allocate_group_workers(&[2, 2], 10), vec![2, 2]);

    let fair = allocate_group_workers(&[4, 2, 3], 5);
    assert_eq!(fair, vec![2, 2, 1]);
    assert_eq!(fair.iter().sum::<usize>(), 5);
    assert!(fair.iter().all(|&c| c >= 1));

    assert_eq!(allocate_group_workers(&[4, 2, 3], 7), vec![3, 2, 2]);
    assert_eq!(allocate_group_workers(&[0, 3], 0), vec![1, 3]);
    assert_eq!(allocate_group_workers(&[0, 3], 2), vec![1, 1]);
    assert_eq!(allocate_group_workers(&[0, 3], 3), vec![1, 2]);
}

#[tokio::test]
async fn test_flush_group_stragglers_whitebox_routes_without_polluting_tried_providers() {
    use super::super::dynamic_queue::{
        flush_group_stragglers, DynamicQueuedItem, NextDynamicGroup,
    };
    use std::collections::VecDeque;

    let make_state = |names: &[&str], queue: VecDeque<DynamicQueuedItem>| {
        let n = names.len();
        let mut st = make_test_group_state(names, &vec![true; n], &vec![0; n]);
        st.queue = queue;
        Arc::new(Mutex::new(st))
    };

    let item_untried = make_test_queued_item(0, "<wb-0@test>", 2);
    let mut item_tried_a = make_test_queued_item(1, "<wb-1@test>", 2);
    item_tried_a.attempts_by_provider = vec![1, 0];
    item_tried_a.done_providers = vec![true, false];
    item_tried_a.tried_providers = vec!["prov_a".to_string()];
    item_tried_a.last_error = Some(("prov_a".to_string(), NntpError::ArticleNotFound));
    item_tried_a.saw_healthy_430 = true;

    let upstream = make_state(
        &["prov_a", "prov_b"],
        VecDeque::from([item_untried, item_tried_a]),
    );
    let downstream = make_state(&["backup"], VecDeque::new());
    let downstream_groups: Vec<NextDynamicGroup> = vec![(
        Arc::clone(&downstream),
        Arc::new(DynamicGroupNotify::new()),
        1usize,
    )];

    let (result_tx, mut result_rx) = mpsc::channel::<FetchWorkResult>(8);
    let control = StreamControl::new();

    flush_group_stragglers(
        None,
        &upstream,
        &downstream_groups,
        &result_tx,
        &control,
        true,
    )
    .await;

    {
        let st = upstream.lock();
        assert_eq!(st.alive_providers, vec![false, false]);
        assert!(st.queue.is_empty(), "upstream queue must be fully drained");
    }
    {
        let dst = downstream.lock();
        assert_eq!(dst.queue.len(), 2);
        assert_eq!(dst.queue[0].item.id, 0);
        assert!(
            dst.queue[0].tried_providers.is_empty(),
            "untried dead providers must not pollute tried_providers: {:?}",
            dst.queue[0].tried_providers
        );
        assert_eq!(dst.queue[0].done_providers, vec![false]);

        assert_eq!(dst.queue[1].item.id, 1);
        assert_eq!(dst.queue[1].tried_providers, vec!["prov_a".to_string()]);
        assert_eq!(dst.queue[1].done_providers, vec![false]);
        assert!(dst.queue[1].saw_healthy_430);
    }
    assert!(result_rx.try_recv().is_err());

    let terminal_untried = make_test_queued_item(10, "<wb-term-0@test>", 2);
    let mut terminal_tried_a = make_test_queued_item(11, "<wb-term-1@test>", 2);
    terminal_tried_a.attempts_by_provider = vec![1, 0];
    terminal_tried_a.done_providers = vec![true, false];
    terminal_tried_a.tried_providers = vec!["prov_a".to_string()];
    terminal_tried_a.last_error = Some(("prov_a".to_string(), NntpError::ArticleNotFound));
    terminal_tried_a.saw_healthy_430 = true;

    let terminal_group = make_state(
        &["prov_a", "prov_b"],
        VecDeque::from([terminal_untried, terminal_tried_a]),
    );
    flush_group_stragglers(None, &terminal_group, &[], &result_tx, &control, true).await;

    {
        let st = terminal_group.lock();
        assert_eq!(st.alive_providers, vec![false, false]);
        assert!(st.queue.is_empty());
    }
    let res0 = result_rx
        .try_recv()
        .expect("untried terminal error must be emitted immediately");
    assert_eq!(res0.id, 10);
    assert!(res0.outcome.is_err());
    assert!(
        res0.tried_providers.is_empty(),
        "terminal error must not list untried dead providers"
    );

    let res1 = result_rx
        .try_recv()
        .expect("tried-on-prov_a terminal error must be emitted immediately");
    assert_eq!(res1.id, 11);
    assert!(matches!(res1.outcome, Err(NntpError::ArticleNotFound)));
    assert_eq!(res1.tried_providers, vec!["prov_a".to_string()]);
}

#[tokio::test]
async fn stat_auth_lock_on_equal_primary_survives_dynamic_failover() {
    let bad = MockServerState::empty().with_auth_fail_502(true).into_arc();
    let (port, _bad_server) = spawn_mock_nntp(bad).await;
    let locked = make_auth_server_cfg("locked", port, 0, 1, 1, "alice", "wrong");

    let bodies = HashMap::from([("<hit@test>".to_owned(), b"ok\r\n".to_vec())]);
    let (peer_port, _peer_server) = spawn_mock_nntp(MockServerState::new(bodies)).await;
    let peer = make_server_cfg("peer", peer_port, 0, 1, 1);

    let pool = Arc::new(ProviderPool::new(
        vec![locked, peer],
        ProxyConfig::default(),
        1,
        1,
        0,
        &[],
    ));
    assert!(matches!(
        pool.stat_article("<miss@test>", None, None).await,
        Err(NntpError::AuthFailed(_))
    ));
    for mid in ["<hit@test>", "<miss@test>"] {
        let (results, summary) = collect_dynamic_stream(
            &pool,
            vec![make_dyn_item(0, mid)],
            FetchStreamOptions::default(),
        )
        .await;
        if mid == "<hit@test>" {
            assert!(summary.auth_failure.is_none());
            assert_eq!(results.len(), 1);
            assert!(results[0].outcome.is_ok());
        } else {
            assert_eq!(summary.auth_failure.unwrap().server_name, "locked");
            assert!(results.is_empty());
        }
    }
}

#[tokio::test]
async fn body_480_requests_auth_instead_of_failing_the_article() {
    let mid = "<auth-required@test>";
    let server = MockServerState::empty()
        .with_action(
            mid,
            MockAction::StatusAlways {
                code: 480,
                msg: "Authentication required".into(),
            },
        )
        .into_arc();
    let (port, _task) = spawn_mock_nntp(server).await;
    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("primary", port, 0, 1, 1)],
        ProxyConfig::default(),
        1,
        3,
        0,
        &[],
    ));
    let (results, summary) = collect_dynamic_stream(
        &pool,
        vec![make_dyn_item(0, mid)],
        FetchStreamOptions::default(),
    )
    .await;
    let auth = summary.auth_failure.unwrap();
    assert_eq!(auth.server_name, "primary");
    assert!(auth.reason.contains("480 Authentication required"));
    assert_eq!(summary.cancelled_items.len(), 1);
    assert!(results.is_empty());
}

#[tokio::test]
async fn tail_hedge_uses_only_idle_primary_and_never_fails_over() {
    let warm = "<warm@test>";
    let missing = "<missing@test>";
    let primary = MockServerState::raw(HashMap::from([(
        warm.into(),
        encode_test_yenc(b"warm", "a.bin"),
    )]))
    .with_action(
        "<limited@test>",
        MockAction::StatusAlways {
            code: 502,
            msg: "Too many connections".into(),
        },
    )
    .into_arc();
    let backup = MockServerState::raw(HashMap::from([(
        missing.into(),
        encode_test_yenc(b"paid", "b.bin"),
    )]))
    .into_arc();
    let (port0, _srv0) = spawn_mock_nntp(primary.clone()).await;
    let (port1, _srv1) = spawn_mock_nntp(backup.clone()).await;
    let mut main = make_server_cfg("main", port0, 0, 1, 2);
    main.retention_days = 10;
    main.send_group = true;
    let pool = Arc::new(ProviderPool::new(
        vec![main, make_server_cfg("paid", port1, 10, 1, 2)],
        ProxyConfig::default(),
        2,
        2,
        0,
        &[],
    ));
    let runtime = pool
        .providers
        .lock()
        .iter()
        .find(|p| p.name() == "main")
        .unwrap()
        .clone();
    let (tx, rx) = mpsc::channel(8);
    let (out, mut results) = mpsc::channel(8);
    let control = StreamControl::new();
    let stream = control.clone().with_tail_stop(Arc::default());
    let task = tokio::spawn(async move {
        pool.fetch_stream_ordered(
            rx,
            FetchStreamOptions {
                decode_yenc: true,
                ..Default::default()
            },
            out,
            stream,
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(4), async {
        let item = |id, mid| {
            let mut w = make_dyn_item(id, mid);
            w.group = Some("alt.test".into());
            w
        };
        assert!(!control.try_dispatch_hedge(item(1, warm), None));
        tx.send((item(0, warm), None, None)).await.unwrap();
        assert!(results.recv().await.unwrap().outcome.is_ok());
        while control.idle_connections() == 0 {
            tokio::task::yield_now().await;
        }
        let mut excluded = item(1, missing);
        excluded.excluded_servers.push("main".into());
        assert!(!control.try_dispatch_hedge(excluded, None));
        assert!(!control.try_dispatch_hedge(item(1, missing), Some(1)));
        assert!(!control.try_dispatch_hedge(make_dyn_item(1, missing), None));
        let epoch = runtime.success_epoch();
        assert!(control.try_dispatch_hedge(item(1, missing), None));
        let copy = results.recv().await.unwrap();
        assert_eq!(copy.id, 1);
        assert_eq!(copy.provider_id, "main");
        assert!(matches!(copy.outcome, Err(NntpError::ArticleNotFound)));
        assert_eq!(runtime.success_epoch(), epoch + 1);
        assert_eq!(runtime.snapshot_stats().articles_failed, 1);
        assert_eq!(runtime.snapshot_stats().articles_missing, 1);
        assert!(backup.requests_per_id.lock().is_empty());
        while control.idle_connections() == 0 {
            tokio::task::yield_now().await;
        }
        assert!(control.try_dispatch_hedge(item(2, warm), None));
        let success = results.recv().await.unwrap();
        assert_eq!(success.id, 2);
        assert_eq!(success.decoded.unwrap().unwrap().data, b"warm");
        assert_eq!(primary.connections_accepted.load(Ordering::Relaxed), 1);
        while control.idle_connections() == 0 {
            tokio::task::yield_now().await;
        }
        let epoch = runtime.success_epoch();
        assert!(control.try_dispatch_hedge(item(3, "<limited@test>"), None));
        let limited = results.recv().await.unwrap();
        assert!(matches!(
            limited.outcome,
            Err(NntpError::ConnectionLimit(_))
        ));
        assert_eq!(runtime.snapshot_stats().articles_failed, 1);
        assert_eq!(runtime.success_epoch(), epoch);
        // Ordinary work still gets normal failover, even with a high-bit ID.
        tx.send((item(usize::MAX, missing), None, None))
            .await
            .unwrap();
        let normal = results.recv().await.unwrap();
        assert_eq!(normal.id, usize::MAX);
        assert_eq!(normal.provider_id, "paid");
        assert!(normal.outcome.is_ok());
        drop(tx);
        let summary = task.await.unwrap();
        assert_eq!(
            summary.pipeline_telemetry.hedge_extra_wire_bytes,
            copy.wire_bytes + success.wire_bytes + limited.wire_bytes
        );
        assert!(summary.cancelled_items.is_empty());
        assert_eq!(control.idle_connections(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn interrupted_tail_hedge_is_cancelled_not_a_second_430() {
    for pool_stop in [false, true] {
        tokio::time::timeout(Duration::from_secs(5), async {
            let warm = "<warm@test>";
            let slow = "<slow@test>";
            let server = MockServerState::raw(HashMap::from([
                (warm.into(), encode_test_yenc(b"warm", "warm.bin")),
                (slow.into(), encode_test_yenc(b"valid", "slow.bin")),
            ]))
            .with_delay(Duration::from_millis(250))
            .into_arc();
            let (port, _srv) = spawn_mock_nntp(server.clone()).await;
            let pool = Arc::new(ProviderPool::new(
                vec![make_server_cfg("main", port, 0, 1, 2)],
                ProxyConfig::default(),
                1,
                1,
                0,
                &[],
            ));
            let (tx, rx) = mpsc::channel(8);
            let (out, mut results) = mpsc::channel(8);
            let control = StreamControl::new();
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stream = control.clone().with_tail_stop(stop.clone());
            let stream_for_task = stream.clone();
            let task = tokio::spawn(async move {
                pool.fetch_stream_ordered(
                    rx,
                    FetchStreamOptions {
                        decode_yenc: true,
                        ..Default::default()
                    },
                    out,
                    stream_for_task,
                )
                .await
            });
            tx.send((make_dyn_item(0, warm), None, None)).await.unwrap();
            assert!(results.recv().await.unwrap().outcome.is_ok());
            while control.idle_connections() == 0 {
                tokio::task::yield_now().await;
            }
            assert!(control.try_dispatch_hedge(make_dyn_item(!1, slow), None));
            while !server.requests_per_id.lock().contains_key(slow) {
                tokio::task::yield_now().await;
            }
            if pool_stop {
                assert!(stream.request_tail_stop());
            } else {
                control.request_stop_sending();
                control.request_abort();
            }
            drop(tx);
            let summary = task.await.unwrap();
            assert!(
                results.recv().await.is_none(),
                "interruption emitted a terminal reply"
            );
            assert_eq!(summary.cancelled_items.len(), 1);
            assert_eq!(summary.cancelled_items[0].id, !1);
            assert_eq!(summary.cancelled_items[0].message_id, slow);
            assert_eq!(control.idle_connections(), 0);
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn unclaimed_hedge_distinguishes_pause_from_live_preemption() {
    for pause in [true, false] {
        let control = StreamControl::new();
        let provider = Arc::new(ProviderRuntime::new(
            make_server_cfg("main", 119, 0, 1, 2),
            None,
        ));
        let shared = Arc::new(parking_lot::Mutex::new(make_test_group_state(
            &["main"],
            &[true],
            &[1],
        )));
        let (out, mut results) = mpsc::channel(2);
        {
            let mut wait = Box::pin(control.wait_hedge(&provider, &None, &out, {
                let shared = Arc::clone(&shared);
                move |item| shared.lock().cancelled_out.push(item)
            }));
            tokio::select! {
                biased;
                _ = &mut wait => panic!("no hedge dispatched yet"),
                _ = std::future::ready(()) => {}
            }
            assert!(control.try_dispatch_hedge(make_dyn_item(!7, "<pending@test>"), None));
            if pause {
                control.request_stop_sending();
            }
            // An ordinary select branch wins before the receiver is polled again.
        }
        if pause {
            assert_eq!(shared.lock().cancelled_out[0].id, !7);
            assert!(results.try_recv().is_err());
        } else {
            assert!(shared.lock().cancelled_out.is_empty());
            assert_eq!(results.try_recv().unwrap().id, !7);
        }
        assert_eq!(out.capacity(), 2);
        assert_eq!(control.idle_connections(), 0);
    }
}

#[tokio::test]
async fn test_pool_splits_430_missing_from_non_430_transport_errors() {
    let ok_mid = "<ok-seg@test>".to_string();
    let missing_mid = "<missing-seg@test>".to_string();
    let err_mid = "<err-500-seg@test>".to_string();

    let mut state = MockServerState::raw(HashMap::from([(
        ok_mid.clone(),
        encode_test_yenc(b"hello-world", "ok.bin"),
    )]));
    state.actions.insert(
        err_mid.clone(),
        MockAction::StatusAlways {
            code: 500,
            msg: "internal server fault".to_string(),
        },
    );
    let (port, _srv) = spawn_mock_nntp(state.into_arc()).await;

    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("primary", port, 0, 1, 1)],
        ProxyConfig::default(),
        4,
        2,
        0,
        &[],
    ));

    let harness = DynamicStreamHarness::spawn(
        &pool,
        FetchStreamOptions {
            decode_yenc: true,
            ..Default::default()
        },
        8,
    );
    harness.send(make_dyn_item(0, ok_mid)).await;
    harness.send(make_dyn_item(1, missing_mid)).await;
    harness.send(make_dyn_item(2, err_mid)).await;
    let (results, _summary) = harness
        .collect_all_and_finish(Duration::from_secs(10))
        .await;

    assert_eq!(results.len(), 3);
    assert!(results.iter().any(|r| r.id == 0 && r.outcome.is_ok()));
    assert!(results
        .iter()
        .any(|r| r.id == 1 && matches!(r.outcome, Err(NntpError::ArticleNotFound))));
    assert!(results.iter().any(|r| r.id == 2
        && r.outcome.is_err()
        && !matches!(r.outcome, Err(NntpError::ArticleNotFound))));

    let stats = pool.all_stats();
    assert_eq!(stats.len(), 1);
    let st = &stats[0];
    assert_eq!(st.server_name, "primary");
    assert_eq!(st.articles_tried, 3);
    assert_eq!(st.articles_success, 1);
    assert_eq!(st.articles_missing, 1);
    assert_eq!(st.articles_failed, 2);
    assert_eq!(st.articles_failed - st.articles_missing, 1);

    pool.reset_server_stats(Some("primary"), "all");
    let after_reset = pool.all_stats();
    assert_eq!(after_reset[0].articles_tried, 0);
    assert_eq!(after_reset[0].articles_success, 0);
    assert_eq!(after_reset[0].articles_missing, 0);
    assert_eq!(after_reset[0].articles_failed, 0);
}

#[tokio::test]
async fn server_group_skips_only_shared_430_inventory_for_body_and_stat() {
    let id = "<missing@test>".to_string();
    for same_tier in [true, false] {
        let first = MockServerState::empty().into_arc();
        let peer = MockServerState::empty().into_arc();
        let fill = MockServerState::new(HashMap::from([(id.clone(), b"article\r\n".to_vec())]));
        let (p0, _s0) = spawn_mock_nntp(first.clone()).await;
        let (p1, _s1) = spawn_mock_nntp(peer.clone()).await;
        let (p2, _s2) = spawn_mock_nntp(fill.clone()).await;
        let mut a = make_server_cfg("first", p0, 0, 1, 1);
        let mut b = make_server_cfg("peer", p1, u8::from(!same_tier), 1, 1);
        a.server_group = 7;
        b.server_group = 7;
        let pool = ProviderPool::new(
            vec![a, b, make_server_cfg("fill", p2, 2, 1, 1)],
            ProxyConfig::default(),
            1,
            2,
            0,
            &[],
        );
        assert!(pool.stat_article(&id, None, None).await.unwrap());
        let count = |s: &MockServerState| s.stat_requests.load(Ordering::SeqCst);
        assert_eq!(count(&first) + count(&peer), 1);
        let result = pool
            .fetch_batch(std::slice::from_ref(&id), None, None)
            .await;
        assert!(result.results[0].is_ok());
        assert_eq!(first.total_body_requests() + peer.total_body_requests(), 1);
        assert_eq!(fill.total_body_requests(), 1);
    }
}
