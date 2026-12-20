use super::*;

async fn run_open_input_shrink_probe(
    initial_conns: usize,
    shrunk_conns: usize,
    with_hp_preemption: bool,
) {
    let total_normal = initial_conns + 16;
    let (normal_ids, mut bodies) = make_numbered_bodies(
        total_normal,
        |i| format!("<open_shrink_{initial_conns}_{shrunk_conns}_{with_hp_preemption}_{i}@test>"),
        |i| format!("open-shrink-payload-{i}\r\n"),
    );
    let hp_count = if with_hp_preemption { 8 } else { 0 };
    let (hp_ids, hp_bodies) = make_numbered_bodies(
        hp_count,
        |i| format!("<open_shrink_hp_{initial_conns}_{shrunk_conns}_{i}@test>"),
        |i| format!("open-shrink-hp-payload-{i}\r\n"),
    );
    bodies.extend(hp_bodies);

    let st = MockServerState::raw(bodies.clone())
        .with_delay(Duration::from_millis(10))
        .into_arc();
    let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let mut cfg = make_server_cfg(
        &format!("open_shrink_{initial_conns}_{shrunk_conns}"),
        port,
        0,
        initial_conns,
        8,
    );
    cfg.adaptive_pipeline = false;
    cfg.max_pipeline_depth = 8;

    let pool = Arc::new(ProviderPool::new(
        vec![cfg.clone()],
        ProxyConfig::default(),
        8,
        3,
        0,
        &[],
    ));

    let mut harness = DynamicStreamHarness::spawn(
        &pool,
        FetchStreamOptions {
            max_inflight_hint: Some(initial_conns),
            ..Default::default()
        },
        32,
    );

    let items = make_dyn_items(&normal_ids, 64);

    // Phase 1: warm up connections with initial batch while keeping input channel OPEN.
    let mut received: HashMap<usize, Vec<u8>> = HashMap::new();
    for item in items.iter().take(initial_conns) {
        harness.send(item.clone()).await;
    }
    let first_batch = harness
        .recv_exact(
            initial_conns,
            Duration::from_secs(5),
            "open-input warmup batch",
        )
        .await;
    for res in first_batch {
        let body = res.outcome.expect("warmup article must succeed");
        assert!(received.insert(res.id, body).is_none());
    }

    // Phase 2: shrink connections live while input stays OPEN.
    cfg.connections = shrunk_conns;
    pool.upsert_server(cfg);
    tokio::task::yield_now().await;

    // Optional high-priority preemption wave right after shrink.
    if with_hp_preemption {
        let mut hp_harness = DynamicStreamHarness::spawn(
            &pool,
            FetchStreamOptions {
                high_priority: true,
                max_connections: shrunk_conns.max(1),
                ..Default::default()
            },
            16,
        );
        for item in make_dyn_items(&hp_ids, 64) {
            hp_harness.send(item).await;
        }
        let hp_got = hp_harness
            .recv_exact(hp_count, Duration::from_secs(5), "hp wave after shrink")
            .await;
        assert_eq!(hp_got.len(), hp_count);
        for res in hp_got {
            assert_eq!(
                res.outcome.expect("hp article must succeed"),
                bodies[&hp_ids[res.id]]
            );
        }
        let hp_summary = hp_harness
            .close_and_finish(Duration::from_secs(5), "hp close")
            .await;
        assert!(hp_summary.cancelled_items.is_empty());
    }

    // Phase 3: feed remaining segments ONE BY ONE while input channel remains OPEN!
    // Every single segment must arrive promptly without requiring `close_input()` broadcast.
    for item in items.iter().skip(initial_conns) {
        harness.send(item.clone()).await;
        let one = harness
            .recv_exact(
                1,
                Duration::from_secs(2),
                &format!(
                    "open-input post-shrink seg {} ({initial_conns}->{shrunk_conns}, hp={with_hp_preemption})",
                    item.item.id
                ),
            )
            .await;
        let res = one.into_iter().next().unwrap();
        let body = res
            .outcome
            .expect("post-shrink open-input article must succeed");
        assert!(
            received.insert(res.id, body).is_none(),
            "duplicate emission for article {}",
            res.id
        );
    }

    let summary = harness
        .close_and_finish(Duration::from_secs(5), "open-input shrink finish")
        .await;
    assert!(summary.cancelled_items.is_empty());
    assert_eq!(received.len(), total_normal);
    for (i, mid) in normal_ids.iter().enumerate() {
        assert_eq!(
            &received[&i], &bodies[mid],
            "payload mismatch for article {i}"
        );
    }
}

#[tokio::test]
async fn dynamic_shrink_2_to_1_open_input_completes_without_lost_wake() {
    run_open_input_shrink_probe(2, 1, false).await;
}

#[tokio::test]
async fn dynamic_shrink_8_to_2_open_input_completes_without_lost_wake() {
    run_open_input_shrink_probe(8, 2, false).await;
}

#[tokio::test]
async fn dynamic_shrink_2_to_1_with_hp_preemption_open_input() {
    run_open_input_shrink_probe(2, 1, true).await;
}

#[tokio::test]
async fn dynamic_shrink_8_to_2_with_hp_preemption_open_input() {
    run_open_input_shrink_probe(8, 2, true).await;
}

#[tokio::test]
async fn starvation_phase_tracker_splits_continuous_wait_across_runnable_budget_and_tail() {
    use crate::pool::StarvationPhase;

    let control = StreamControl::new();
    control.set_starvation_phase(StarvationPhase::Runnable);
    control.on_starved_enter();
    control.on_starved_enter();
    assert!(
        nzbrush_test_support::until(Duration::from_secs(3), || control
            .starvation_snapshot_us()
            .0
            >= 50_000)
        .await
    );

    control.set_starvation_phase(StarvationPhase::BudgetBlocked);
    assert!(
        nzbrush_test_support::until(Duration::from_secs(3), || control
            .starvation_snapshot_us()
            .1
            >= 50_000)
        .await
    );

    control.set_starvation_phase(StarvationPhase::TailDrain);
    assert!(
        nzbrush_test_support::until(Duration::from_secs(3), || control
            .starvation_snapshot_us()
            .2
            >= 50_000)
        .await
    );

    control.on_starved_leave();
    control.on_starved_leave();

    let (runnable_us, budget_us, tail_us) = control.starvation_snapshot_us();
    assert!(
        runnable_us >= 30_000,
        "2 waiters * ~25ms should accumulate >= 30ms runnable, got {runnable_us}"
    );
    assert!(
        budget_us >= 30_000,
        "2 waiters * ~25ms should accumulate >= 30ms budget, got {budget_us}"
    );
    assert!(
        tail_us >= 30_000,
        "2 waiters * ~25ms should accumulate >= 30ms tail, got {tail_us}"
    );
}

#[test]
fn retrying_work_tracker_deduplicates_multi_hop_and_clears_on_drop() {
    let control = StreamControl::new();
    assert!(!control.has_retrying_work());

    let mut q = make_test_queued_item(42, "<seg42@test>", 2);
    q.mark_retrying(&control);
    // Repeated mark_retrying across additional provider hops must not double-count or overwrite.
    q.mark_retrying(&control);
    assert!(control.has_retrying_work());

    let mut seen = Vec::new();
    control.for_each_retrying_work_id(|id| seen.push(id));
    assert_eq!(seen, vec![42]);

    drop(q);
    assert!(!control.has_retrying_work());
    seen.clear();
    control.for_each_retrying_work_id(|id| seen.push(id));
    assert!(seen.is_empty());
}
