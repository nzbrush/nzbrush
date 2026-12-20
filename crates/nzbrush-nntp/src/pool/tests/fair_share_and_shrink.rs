use super::*;
use crate::pool::AdaptivePipelineController;

#[tokio::test]
async fn fair_share_dispatch_prevents_hoarding_and_starvation_across_workers() {
    // Unit-check `effective_depth_capped` telemetry accuracy before exercising live workers.
    let ctrl = AdaptivePipelineController::new(12, true, 12);
    assert_eq!(ctrl.effective_depth_capped(false, Some(8)), 8);
    assert_eq!(ctrl.max_observed_effective_depth(), 8);
    assert_eq!(ctrl.effective_depth_sum_and_samples(), (8, 1));
    assert_eq!(ctrl.effective_depth_capped(false, Some(16)), 12);
    assert_eq!(ctrl.max_observed_effective_depth(), 12);
    assert_eq!(ctrl.effective_depth_capped(true, Some(8)), 2);

    // 8 workers × target_depth=8 = 64 > global inflight window of 16:
    // without fair-share yield + depth capping, 2 waking workers hoard all 16 slots and starve 6.
    let workers = 8usize;
    let window = 16usize;
    let total = 96usize;
    let (ids, bodies) = make_numbered_bodies(
        total,
        |i| format!("<fair_{i}@test>"),
        |i| format!("fair-share-payload-{i:04}\r\n"),
    );

    let st = MockServerState::raw(bodies.clone())
        .with_delay(Duration::from_millis(12))
        .into_arc();
    let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let mut srv_cfg = make_server_cfg("fair_srv", port, 0, workers, 8);
    srv_cfg.adaptive_pipeline = true;
    srv_cfg.max_pipeline_depth = 8;

    let pool = Arc::new(ProviderPool::new(
        vec![srv_cfg],
        ProxyConfig::default(),
        8,
        3,
        0,
        &[],
    ));

    let mut harness = DynamicStreamHarness::spawn(
        &pool,
        FetchStreamOptions {
            max_inflight_hint: Some(window),
            ..Default::default()
        },
        window + 8,
    );

    let mut pending = make_dyn_items(&ids, 64).into_iter();
    let mut in_flight = 0usize;
    let mut got: HashMap<usize, Vec<u8>> = HashMap::with_capacity(total);

    // Feed up to `window` in-flight articles at a time, mirroring `stream_loop.rs`.
    while in_flight < window {
        if let Some(item) = pending.next() {
            harness.send(item).await;
            in_flight += 1;
        } else {
            break;
        }
    }

    while got.len() < total {
        let res = tokio::time::timeout(Duration::from_secs(5), harness.res_rx.recv())
            .await
            .expect("timed out waiting for fair-share article")
            .expect("result channel closed before all fair-share articles arrived");
        let body = res.outcome.expect("fair-share article must succeed");
        assert!(
            got.insert(res.id, body).is_none(),
            "duplicate emission for article {}",
            res.id
        );
        in_flight = in_flight.saturating_sub(1);
        if let Some(next_item) = pending.next() {
            harness.send(next_item).await;
            in_flight += 1;
        } else if in_flight == 0 {
            harness.close_input();
        }
    }

    let summary = harness
        .close_and_finish(Duration::from_secs(5), "fair-share close")
        .await;
    assert!(summary.cancelled_items.is_empty());
    assert_eq!(got.len(), total);
    for (i, mid) in ids.iter().enumerate() {
        assert_eq!(&got[&i], &bodies[mid], "payload mismatch for article {i}");
    }

    let peak_sessions = st.peak_active_sessions.load(Ordering::Relaxed);
    let accepted_sessions = st.connections_accepted.load(Ordering::Relaxed);
    assert_eq!(
        peak_sessions, workers,
        "all {workers} workers must be concurrently active under fair-share dispatch (accepted={accepted_sessions})"
    );
    assert!(
        accepted_sessions >= workers,
        "expected >= {workers} accepted connections, got {accepted_sessions}"
    );

    let snap = pool.pipeline_telemetry_snapshot();
    assert_eq!(
        snap.max_observed_effective_depth, 2,
        "fair-share cap (16 / 8 = 2) must be reflected accurately in max_observed_effective_depth"
    );
    assert!(
        snap.avg_effective_pipeline_depth() <= 2.01,
        "avg_effective_pipeline_depth must stay at <= 2.0, got {:.3}",
        snap.avg_effective_pipeline_depth()
    );
    assert!(
        snap.worker_starved_ratio() < 0.25,
        "worker_starved_ratio must remain low (< 0.25) when all 8 workers share the 16-item window, got {:.3} (starved_us={}, active_us={})",
        snap.worker_starved_ratio(),
        snap.worker_starved_wait_us,
        snap.worker_active_conn_us
    );
}

#[tokio::test]
async fn fair_share_yield_ignores_ineligible_sibling_provider_idle_waiters() {
    use crate::pool::dynamic_queue::FairShareWake;

    // Part 1: Direct state-machine invariants for `pop_for_provider_fair`.
    let mut state = make_test_group_state(&["prov_a", "prov_b"], &[true, true], &[2, 2]);
    state.idle_waiters = 2;
    state.idle_waiters_by_provider = vec![0, 2];

    let mut only_a = make_test_queued_item(0, "<only-a-0@test>", 2);
    only_a.done_providers[1] = true;
    state.queue.push_back(only_a);

    // Sibling prov_b's idle waiters MUST NOT make busy prov_a yield.
    let (popped, wake) = state.pop_for_provider_fair(0, None, true);
    assert_eq!(popped.expect("prov_a must pop item").item.id, 0);
    assert_eq!(wake, FairShareWake::None);

    // When prov_a itself has an idle waiter and an eligible item exists, busy prov_a yields
    // and broadcasts (multi-provider group).
    state.idle_waiters = 3;
    state.idle_waiters_by_provider = vec![1, 2];
    let mut only_a2 = make_test_queued_item(1, "<only-a-1@test>", 2);
    only_a2.done_providers[1] = true;
    state.queue.push_back(only_a2);

    let (popped, wake) = state.pop_for_provider_fair(0, None, true);
    assert!(
        popped.is_none(),
        "busy prov_a must yield to prov_a's own idle waiter"
    );
    assert_eq!(wake, FairShareWake::All);

    // Idle worker (`already_busy == false`) NEVER yields even when sibling waiters exist.
    let (popped, wake) = state.pop_for_provider_fair(0, None, false);
    assert_eq!(popped.expect("idle worker must never yield").item.id, 1);
    assert_eq!(wake, FairShareWake::None);

    // If queued items are ineligible for prov_a, busy prov_a MUST NOT emit a spurious wake.
    let mut only_b = make_test_queued_item(2, "<only-b-2@test>", 2);
    only_b.done_providers[0] = true;
    state.queue.push_back(only_b);
    let (popped, wake) = state.pop_for_provider_fair(0, None, true);
    assert!(popped.is_none());
    assert_eq!(wake, FairShareWake::None);

    // Single-provider group uses targeted `FairShareWake::One`, switching to `All` if parked
    // ramp-probe workers share `work_notify`.
    let mut single = make_test_group_state(&["solo"], &[true], &[2]);
    single.idle_waiters = 1;
    single.idle_waiters_by_provider = vec![1];
    single
        .queue
        .push_back(make_test_queued_item(3, "<solo-3@test>", 1));
    let (popped, wake) = single.pop_for_provider_fair(0, None, true);
    assert!(popped.is_none());
    assert_eq!(wake, FairShareWake::One);

    single.excess_parked_by_provider[0] = 1;
    let (popped, wake) = single.pop_for_provider_fair(0, None, true);
    assert!(popped.is_none());
    assert_eq!(wake, FairShareWake::All);

    // Part 2: End-to-end 2-provider same-priority group where prov_b's 4 workers sit permanently
    // idle on excluded items while prov_a pipelines deeply without stalling.
    let count = 24usize;
    let (ids, bodies) = make_numbered_bodies(
        count,
        |i| format!("<mp_fair_{i}@test>"),
        |i| format!("multi-provider-fair-{i:04}\r\n"),
    );

    let st_a = MockServerState::raw(bodies.clone())
        .with_delay(Duration::from_millis(12))
        .into_arc();
    let st_b = MockServerState::raw(bodies.clone())
        .with_delay(Duration::from_millis(12))
        .into_arc();
    let (port_a, _srv_a) = spawn_mock_nntp(Arc::clone(&st_a)).await;
    let (port_b, _srv_b) = spawn_mock_nntp(Arc::clone(&st_b)).await;

    let mut cfg_a = make_server_cfg("prov_a", port_a, 0, 1, 6);
    cfg_a.adaptive_pipeline = false;
    cfg_a.max_pipeline_depth = 6;

    let mut cfg_b = make_server_cfg("prov_b", port_b, 0, 4, 6);
    cfg_b.adaptive_pipeline = false;
    cfg_b.max_pipeline_depth = 6;

    let pool = Arc::new(ProviderPool::new(
        vec![cfg_a, cfg_b],
        ProxyConfig::default(),
        6,
        3,
        0,
        &[],
    ));

    let items: Vec<DynamicWorkItem> = ids
        .iter()
        .enumerate()
        .map(|(i, mid)| make_dyn_item_excluding(i, mid.clone(), vec!["prov_b".to_string()]))
        .collect();
    let (results, summary) =
        collect_dynamic_stream(&pool, items, FetchStreamOptions::default()).await;

    assert!(summary.cancelled_items.is_empty());
    assert_eq!(results.len(), count);
    assert_eq!(st_b.bodies_served.load(Ordering::Relaxed), 0);
    for res in results {
        assert_eq!(res.provider_id, "prov_a");
        assert_eq!(
            res.outcome.expect("prov_a fetch must succeed"),
            bodies[&ids[res.id]]
        );
    }

    let arrivals_a = st_a.in_flight_on_arrival.lock().clone();
    let peak_depth_a = arrivals_a.iter().copied().max().unwrap_or(0) + 1;
    assert!(
        peak_depth_a >= 5,
        "prov_a must pipeline freely (>= 5) despite 4 idle waiters on excluded sibling prov_b, got peak={peak_depth_a}; arrivals={arrivals_a:?}"
    );
}

#[tokio::test]
async fn fair_share_dispatch_pause_and_cancel_drain_cleanly_without_loss_or_hang() {
    for abort_mode in [false, true] {
        let workers = 8usize;
        let window = 16usize;
        let count = 48usize;
        let (ids, bodies) = make_numbered_bodies(
            count,
            |i| format!("<fair_stop_{abort_mode}_{i}@test>"),
            |i| format!("fair-stop-payload-{i:04}\r\n"),
        );

        let delay = if abort_mode {
            Duration::from_millis(35)
        } else {
            Duration::from_millis(12)
        };
        let st = MockServerState::raw(bodies.clone())
            .with_delay(delay)
            .into_arc();
        let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

        let mut srv_cfg = make_server_cfg("fair_stop_srv", port, 0, workers, 8);
        srv_cfg.adaptive_pipeline = true;
        srv_cfg.max_pipeline_depth = 8;

        let pool = Arc::new(ProviderPool::new(
            vec![srv_cfg],
            ProxyConfig::default(),
            8,
            3,
            0,
            &[],
        ));

        let mut harness = DynamicStreamHarness::spawn(
            &pool,
            FetchStreamOptions {
                max_inflight_hint: Some(window),
                ..Default::default()
            },
            count + 8,
        );
        harness.send_all(make_dyn_items(&ids, 64)).await;

        let mut delivered: HashSet<usize> = HashSet::new();
        if abort_mode {
            // Wait until multiple workers are actively in flight, then abort immediately.
            let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(3));
            while st.active_sessions.load(Ordering::Relaxed) < 4 && !deadline.expired() {
                deadline.retry().await;
            }
            harness.control.request_abort();
        } else {
            // Drain 8 completed articles under active fair-share dispatch, then pause gracefully.
            let initial = harness
                .recv_exact(8, Duration::from_secs(5), "fair-share pre-pause")
                .await;
            for res in initial {
                let body = res.outcome.expect("pre-pause article must succeed");
                assert_eq!(body, bodies[&ids[res.id]]);
                assert!(delivered.insert(res.id), "duplicate id {}", res.id);
            }
            harness.control.request_stop_sending();
        }

        let (remaining, summary) = harness.collect_all_and_finish(Duration::from_secs(5)).await;
        for res in remaining {
            let body = res.outcome.expect("drained article must succeed");
            assert_eq!(body, bodies[&ids[res.id]]);
            assert!(
                delivered.insert(res.id),
                "duplicate delivered id {} (abort_mode={abort_mode})",
                res.id
            );
        }

        let mut accounted = delivered.clone();
        for item in &summary.cancelled_items {
            assert!(
                accounted.insert(item.id),
                "item {} both delivered and cancelled or duplicated in cancelled_items (abort_mode={abort_mode})",
                item.id
            );
        }
        assert_eq!(
            accounted.len(),
            count,
            "every item must be either delivered or returned in cancelled_items (abort_mode={abort_mode}, delivered={}, cancelled={})",
            delivered.len(),
            summary.cancelled_items.len()
        );
        assert!(
            !summary.cancelled_items.is_empty(),
            "expected remaining items to be cancelled on stop (abort_mode={abort_mode})"
        );
    }
}

#[tokio::test]
async fn dynamic_shrink_2_to_1_completes_without_deadlock() {
    use crate::pool::dynamic_queue::FairShareWake;

    // Unit-check: busy worker MUST NOT yield to permit-less idle waiters when `has_idle_capacity == false`,
    // but MUST yield to an idle waiter that already holds a permit.
    let mut state = make_test_group_state(&["shrink_solo"], &[true], &[2]);
    state.idle_waiters = 1;
    state.idle_waiters_by_provider = vec![1];
    state.permit_idle_waiters_by_provider = vec![0];
    state
        .queue
        .push_back(make_test_queued_item(0, "<no-cap-0@test>", 1));
    let (popped, wake) = state.pop_for_provider_fair_with_capacity(0, None, true, false);
    assert_eq!(
        popped
            .expect("busy worker must pop when waiter has no permit and pool has no idle capacity")
            .item
            .id,
        0
    );
    assert_eq!(wake, FairShareWake::None);

    state.permit_idle_waiters_by_provider = vec![1];
    state
        .queue
        .push_back(make_test_queued_item(1, "<has-perm-1@test>", 1));
    let (popped, wake) = state.pop_for_provider_fair_with_capacity(0, None, true, false);
    assert!(
        popped.is_none(),
        "busy worker must yield to idle waiter that already holds a permit"
    );
    assert_eq!(wake, FairShareWake::One);

    // End-to-end repro: 2 conns -> fetch 1 seg (worker A holds sole permit, worker B has none)
    // -> live shrink 2 -> 1 -> send 2 more segs and close input; all 3 must complete cleanly.
    let (ids, bodies) = make_numbered_bodies(
        3,
        |i| format!("<shrink21_{i}@test>"),
        |i| format!("shrink-2-to-1-payload-{i}\r\n"),
    );
    let st = MockServerState::raw(bodies.clone())
        .with_delay(Duration::from_millis(10))
        .into_arc();
    let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let mut cfg = make_server_cfg("shrink21_srv", port, 0, 2, 4);
    cfg.adaptive_pipeline = true;
    cfg.max_pipeline_depth = 4;

    let pool = Arc::new(ProviderPool::new(
        vec![cfg.clone()],
        ProxyConfig::default(),
        4,
        3,
        0,
        &[],
    ));

    let mut harness = DynamicStreamHarness::spawn(
        &pool,
        FetchStreamOptions {
            max_inflight_hint: Some(4),
            ..Default::default()
        },
        8,
    );

    let items = make_dyn_items(&ids, 64);
    harness.send(items[0].clone()).await;
    let first = harness
        .recv_exact(1, Duration::from_secs(5), "shrink 2->1 first seg")
        .await;
    assert_eq!(first[0].id, 0);
    assert_eq!(first[0].outcome.as_ref().unwrap(), &bodies[&ids[0]]);

    // Shrink live from 2 connections to 1 connection while worker A holds the permit.
    cfg.connections = 1;
    pool.upsert_server(cfg);

    harness.send(items[1].clone()).await;
    harness.send(items[2].clone()).await;
    harness.close_input();

    let (rest, summary) = harness.collect_all_and_finish(Duration::from_secs(5)).await;
    assert!(summary.cancelled_items.is_empty());
    let mut got: HashMap<usize, Vec<u8>> = HashMap::new();
    got.insert(first[0].id, first[0].outcome.as_ref().unwrap().clone());
    for res in rest {
        let body = res.outcome.expect("post-shrink article must succeed");
        assert!(
            got.insert(res.id, body).is_none(),
            "duplicate emission for article {}",
            res.id
        );
    }
    assert_eq!(got.len(), 3);
    for (i, mid) in ids.iter().enumerate() {
        assert_eq!(&got[&i], &bodies[mid], "payload mismatch for article {i}");
    }
}

#[tokio::test]
async fn dynamic_shrink_8_to_2_completes_all_segments_once() {
    let total = 64usize;
    let window = 16usize;
    let (ids, bodies) = make_numbered_bodies(
        total,
        |i| format!("<shrink82_{i}@test>"),
        |i| format!("shrink-8-to-2-payload-{i:04}\r\n"),
    );

    let st = MockServerState::raw(bodies.clone())
        .with_delay(Duration::from_millis(12))
        .into_arc();
    let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let mut cfg = make_server_cfg("shrink82_srv", port, 0, 8, 8);
    cfg.adaptive_pipeline = true;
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
            max_inflight_hint: Some(window),
            ..Default::default()
        },
        window + 8,
    );

    let mut pending = make_dyn_items(&ids, 64).into_iter();
    let mut in_flight = 0usize;
    while in_flight < window {
        if let Some(item) = pending.next() {
            harness.send(item).await;
            in_flight += 1;
        }
    }

    // Wait until multiple workers are actively connected before shrinking 8 -> 2 live.
    let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(3));
    while st.active_sessions.load(Ordering::Relaxed) < 4 && !deadline.expired() {
        deadline.retry().await;
    }

    cfg.connections = 2;
    pool.upsert_server(cfg);

    let mut got: HashMap<usize, Vec<u8>> = HashMap::with_capacity(total);
    while got.len() < total {
        let res = tokio::time::timeout(Duration::from_secs(5), harness.res_rx.recv())
            .await
            .expect("timed out waiting for shrink 8->2 article")
            .expect("result channel closed before all shrink 8->2 articles arrived");
        let body = res.outcome.expect("shrink 8->2 article must succeed");
        assert!(
            got.insert(res.id, body).is_none(),
            "duplicate emission for article {}",
            res.id
        );
        in_flight = in_flight.saturating_sub(1);
        if let Some(next_item) = pending.next() {
            harness.send(next_item).await;
            in_flight += 1;
        } else if in_flight == 0 {
            harness.close_input();
        }
    }

    let summary = harness
        .close_and_finish(Duration::from_secs(5), "shrink 8->2 finish")
        .await;
    assert!(summary.cancelled_items.is_empty());
    assert_eq!(got.len(), total);
    for (i, mid) in ids.iter().enumerate() {
        assert_eq!(&got[&i], &bodies[mid], "payload mismatch for article {i}");
    }

    let prov = pool.providers.lock()[0].clone();
    assert_eq!(prov.max_connections(), 2);
    assert!(
        !prov.has_shrink_debt(),
        "all 6 excess permits must be retired after shrink 8->2"
    );
    assert!(
        summary.pipeline_telemetry.max_observed_effective_depth > 2,
        "fair-share depth cap must expand beyond 16/8=2 once provider shrinks to 2 connections, got {}",
        summary.pipeline_telemetry.max_observed_effective_depth
    );
}

#[tokio::test]
async fn dynamic_shrink_with_high_priority_preemption_completes_cleanly() {
    let normal_count = 32usize;
    let hp_count = 12usize;
    let (normal_ids, mut bodies) = make_numbered_bodies(
        normal_count,
        |i| format!("<shrink_hp_norm_{i}@test>"),
        |i| format!("shrink-hp-normal-{i:04}\r\n"),
    );
    let (hp_ids, hp_bodies) = make_numbered_bodies(
        hp_count,
        |i| format!("<shrink_hp_urg_{i}@test>"),
        |i| format!("shrink-hp-urgent-{i:04}\r\n"),
    );
    bodies.extend(hp_bodies);

    let st = MockServerState::raw(bodies.clone())
        .with_delay(Duration::from_millis(15))
        .into_arc();
    let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let mut cfg = make_server_cfg("shrink_hp_srv", port, 0, 4, 4);
    cfg.adaptive_pipeline = false;
    cfg.max_pipeline_depth = 4;

    let pool = Arc::new(ProviderPool::new(
        vec![cfg.clone()],
        ProxyConfig::default(),
        4,
        3,
        0,
        &[],
    ));

    let mut normal_harness = DynamicStreamHarness::spawn(
        &pool,
        FetchStreamOptions {
            high_priority: false,
            max_inflight_hint: Some(8),
            ..Default::default()
        },
        normal_count + 4,
    );
    normal_harness
        .send_all(make_dyn_items(&normal_ids, 64))
        .await;
    normal_harness.close_input();

    // Wait until normal workers are actively connected.
    let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(3));
    while st.active_sessions.load(Ordering::Relaxed) < 2 && !deadline.expired() {
        deadline.retry().await;
    }

    // Shrink 4 -> 2 and launch a concurrent high-priority stream, then shrink again 2 -> 1.
    cfg.connections = 2;
    pool.upsert_server(cfg.clone());

    let mut hp_harness = DynamicStreamHarness::spawn(
        &pool,
        FetchStreamOptions {
            high_priority: true,
            ..Default::default()
        },
        hp_count + 4,
    );
    hp_harness.send_all(make_dyn_items(&hp_ids, 64)).await;
    hp_harness.close_input();

    tokio::task::yield_now().await;
    cfg.connections = 1;
    pool.upsert_server(cfg);

    let ((hp_res, hp_summary), (norm_res, norm_summary)) = tokio::join!(
        hp_harness.collect_all_and_finish(Duration::from_secs(8)),
        normal_harness.collect_all_and_finish(Duration::from_secs(8)),
    );

    assert!(hp_summary.cancelled_items.is_empty());
    assert!(norm_summary.cancelled_items.is_empty());
    assert_eq!(hp_res.len(), hp_count);
    assert_eq!(norm_res.len(), normal_count);

    let mut hp_seen = HashSet::new();
    for res in hp_res {
        assert!(hp_seen.insert(res.id), "duplicate HP article {}", res.id);
        assert_eq!(
            res.outcome.expect("HP article must succeed"),
            bodies[&hp_ids[res.id]]
        );
    }
    let mut norm_seen = HashSet::new();
    for res in norm_res {
        assert!(
            norm_seen.insert(res.id),
            "duplicate normal article {}",
            res.id
        );
        assert_eq!(
            res.outcome.expect("normal article must succeed"),
            bodies[&normal_ids[res.id]]
        );
    }
}

#[tokio::test]
async fn pop_or_wait_starved_wait_recorded_on_cancellation() {
    use crate::pool::adaptive_depth::StreamPipelineTelemetry;
    use crate::pool::dynamic_queue::pop_or_wait_dynamic_work;
    use crate::pool::slots::DynamicGroupNotify;

    let provider = ProviderRuntime::new(make_server_cfg("starve_cancel_srv", 119, 0, 1, 2), None);
    let shared = Arc::new(Mutex::new(make_test_group_state(
        &["starve_cancel_srv"],
        &[true],
        &[1],
    )));
    let work_notify = Arc::new(DynamicGroupNotify::new());
    let control = StreamControl::new();
    let stream_tel = StreamPipelineTelemetry::new(0, &control);
    let feeder_done = AtomicBool::new(false);

    let cancelled = tokio::time::timeout(
        Duration::from_millis(35),
        pop_or_wait_dynamic_work(
            &provider,
            true,
            true,
            Some(&stream_tel),
            &shared,
            0,
            &work_notify,
            &control,
            &feeder_done,
        ),
    )
    .await
    .is_err();
    assert!(
        cancelled,
        "select must cancel pop_or_wait_dynamic_work mid-wait"
    );

    let provider_wait_us = provider.worker_starved_wait_us();
    let stream_wait_us = stream_tel.snapshot(0).worker_starved_wait_us;
    assert!(
        provider_wait_us >= 25_000,
        "provider worker_starved_wait_us must be recorded on cancellation Drop, got {provider_wait_us}"
    );
    assert!(
        stream_wait_us >= 25_000,
        "stream worker_starved_wait_us must be recorded on cancellation Drop, got {stream_wait_us}"
    );
    let st = shared.lock();
    assert_eq!(st.idle_waiters, 0);
    assert_eq!(st.idle_waiters_by_provider[0], 0);
    assert_eq!(st.permit_idle_waiters_by_provider[0], 0);
}

#[tokio::test]
async fn concurrent_fetch_stream_by_file_isolates_per_stream_pipeline_telemetry() {
    let a_count = 4usize;
    let b_count = 24usize;
    let (a_ids, mut bodies) = make_numbered_bodies(
        a_count,
        |i| format!("<iso_a_{i}@test>"),
        |i| format!("isolated-stream-a-{i:04}\r\n"),
    );
    let (b_ids, b_bodies) = make_numbered_bodies(
        b_count,
        |i| format!("<iso_b_{i}@test>"),
        |i| format!("isolated-stream-b-{i:04}\r\n"),
    );
    bodies.extend(b_bodies);

    let st = MockServerState::raw(bodies.clone())
        .with_delay(Duration::from_millis(20))
        .into_arc();
    let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let mut cfg = make_server_cfg("iso_srv", port, 0, 5, 6);
    cfg.adaptive_pipeline = false;
    cfg.max_pipeline_depth = 6;

    let pool = Arc::new(ProviderPool::new(
        vec![cfg],
        ProxyConfig::default(),
        6,
        3,
        0,
        &[],
    ));

    // Stream A: 1 connection, fair-share cap 1 -> effective depth strictly 1, no starvation pause.
    let (a_work_tx, a_work_rx) = mpsc::channel::<(DynamicWorkItem, Option<i64>)>(16);
    let (a_res_tx, mut a_res_rx) = mpsc::channel::<FetchWorkResult>(16);
    for item in make_dyn_items(&a_ids, 64) {
        a_work_tx.send((item, None)).await.unwrap();
    }
    drop(a_work_tx);

    // Stream B: 4 connections, fair-share cap 6 -> effective depth 6, plus deliberate starvation gap.
    let (b_work_tx, b_work_rx) = mpsc::channel::<(DynamicWorkItem, Option<i64>)>(32);
    let (b_res_tx, mut b_res_rx) = mpsc::channel::<FetchWorkResult>(32);
    let b_items = make_dyn_items(&b_ids, 64);
    for item in b_items.iter().take(4).cloned() {
        b_work_tx.send((item, None)).await.unwrap();
    }

    let pool_a = Arc::clone(&pool);
    let stream_a = tokio::spawn(async move {
        pool_a
            .fetch_stream_by_file(
                a_work_rx,
                FetchStreamOptions {
                    max_connections: 1,
                    max_inflight_hint: Some(1),
                    ..Default::default()
                },
                a_res_tx,
                StreamControl::new(),
            )
            .await
    });

    let pool_b = Arc::clone(&pool);
    let stream_b = tokio::spawn(async move {
        pool_b
            .fetch_stream_by_file(
                b_work_rx,
                FetchStreamOptions {
                    max_connections: 4,
                    max_inflight_hint: Some(24),
                    ..Default::default()
                },
                b_res_tx,
                StreamControl::new(),
            )
            .await
    });

    // Drain Stream B's first 4 articles, starve Stream B's open workers for 60 ms, reset global
    // pool telemetry mid-flight (verifying per-stream immunity), then feed Stream B's rest.
    let mut b_got = HashMap::new();
    while b_got.len() < 4 {
        let res = tokio::time::timeout(Duration::from_secs(5), b_res_rx.recv())
            .await
            .expect("timed out waiting for stream B wave 1")
            .expect("stream B closed early");
        b_got.insert(res.id, res.outcome.expect("stream B wave 1 must succeed"));
    }
    // Hold input open and establish a measured idle gap for stream B only.
    assert!(
        tokio::time::timeout(Duration::from_millis(60), b_res_rx.recv())
            .await
            .is_err()
    );
    pool.reset_pipeline_telemetry();
    for item in b_items.into_iter().skip(4) {
        b_work_tx.send((item, None)).await.unwrap();
    }
    drop(b_work_tx);

    let mut a_got = HashMap::new();
    while let Some(res) = tokio::time::timeout(Duration::from_secs(5), a_res_rx.recv())
        .await
        .expect("timed out draining stream A")
    {
        a_got.insert(res.id, res.outcome.expect("stream A article must succeed"));
    }
    while let Some(res) = tokio::time::timeout(Duration::from_secs(5), b_res_rx.recv())
        .await
        .expect("timed out draining stream B")
    {
        b_got.insert(res.id, res.outcome.expect("stream B article must succeed"));
    }

    let summary_a = stream_a.await.unwrap();
    let summary_b = stream_b.await.unwrap();
    assert_eq!(a_got.len(), a_count);
    assert_eq!(b_got.len(), b_count);

    let tel_a = summary_a.pipeline_telemetry;
    let tel_b = summary_b.pipeline_telemetry;
    assert_eq!(
        tel_a.max_observed_effective_depth, 1,
        "stream A depth must remain isolated at 1 despite concurrent depth-6 stream B, got {tel_a:?}"
    );
    assert!(
        tel_a.avg_effective_pipeline_depth() <= 1.01,
        "stream A avg depth must stay <= 1.0, got {:.3}",
        tel_a.avg_effective_pipeline_depth()
    );
    assert_eq!(
        tel_b.max_observed_effective_depth, 6,
        "stream B depth must reflect its own depth-6 pipelining, got {tel_b:?}"
    );
    assert!(
        tel_b.avg_effective_pipeline_depth() >= 5.0,
        "stream B avg depth must stay >= 5.0, got {:.3}",
        tel_b.avg_effective_pipeline_depth()
    );
    assert!(
        tel_b.worker_active_conn_us > tel_a.worker_active_conn_us,
        "4-conn stream B active conn time ({}) must exceed 1-conn stream A ({})",
        tel_b.worker_active_conn_us,
        tel_a.worker_active_conn_us
    );
    assert!(
        tel_b.worker_starved_wait_us >= 30_000,
        "stream B must record its own starved wait (>= 30ms), got {}",
        tel_b.worker_starved_wait_us
    );
    assert_eq!(
        tel_a.worker_starved_wait_us, 0,
        "stream A (all work queued before start) must have 0 starved wait despite concurrent stream B starvation, got {}",
        tel_a.worker_starved_wait_us
    );
    assert!(tel_a.max_first_byte_rtt_ewma_us > 0);
    assert!(tel_a.max_sojourn_ewma_us > 0);
    assert!(tel_b.max_first_byte_rtt_ewma_us > 0);
    assert!(tel_b.max_sojourn_ewma_us > 0);
}

#[test]
fn live_article_defaults_refresh_inherited_depth_and_new_stream_retries() {
    let mut inherited = make_server_cfg("base", 119, 0, 1, 2);
    inherited.articles_per_request = None;
    let fixed = make_server_cfg("fixed", 119, 0, 1, 3);
    let pool = ProviderPool::new(
        vec![inherited.clone(), fixed],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    );
    pool.apply_article_defaults(5, 7);
    inherited.name = "new".to_owned();
    pool.upsert_server(inherited);
    let snapshot = pool.shallow_clone_for_batch();
    assert_eq!(snapshot.max_art_tries.load(Ordering::Relaxed), 7);
    let providers = snapshot.providers.lock();
    assert_eq!(providers[0].target_pipeline_depth(), 5);
    assert_eq!(providers[1].target_pipeline_depth(), 3);
    assert_eq!(providers[2].target_pipeline_depth(), 5);
}

#[tokio::test]
async fn connection_depth_limits_only_the_slow_socket_within_a_provider() {
    for adaptive in [false, true] {
        let ids: Vec<_> = (0..160).map(|i| format!("<mixed-{i}@test>")).collect();
        let payload = [vec![b'x'; 128], b"\r\n".to_vec()].concat().repeat(384);
        let bodies: HashMap<_, _> = ids.iter().map(|id| (id.clone(), payload.clone())).collect();
        let slow = MockServerState::raw(bodies.clone())
            .with_delay(Duration::from_millis(130))
            .into_arc();
        let fast = MockServerState::raw(bodies)
            .with_delay(Duration::from_millis(7))
            .into_arc();
        let (port, _srv) = spawn_mock_nntp_with_first(fast.clone(), Some(slow.clone())).await;
        let mut cfg = make_server_cfg("mixed", port, 0, 2, 4);
        cfg.adaptive_pipeline = adaptive;
        cfg.max_pipeline_depth = 4;
        let pool = Arc::new(ProviderPool::new(
            vec![cfg],
            ProxyConfig::default(),
            4,
            3,
            0,
            &[],
        ));
        let start = Instant::now();
        let (results, summary) = collect_dynamic_stream(
            &pool,
            make_dyn_items(&ids, payload.len()),
            FetchStreamOptions::default(),
        )
        .await;
        assert!(summary.cancelled_items.is_empty());
        assert_eq!(results.len(), ids.len());
        for r in results {
            assert!(r.outcome.unwrap() == payload);
        }
        let slow_prior = slow.in_flight_on_arrival.lock();
        let fast_prior = fast.in_flight_on_arrival.lock();
        eprintln!("adaptive={adaptive}, elapsed={:?}, slow in-flight before arrivals={slow_prior:?}, fast articles={}",start.elapsed(),fast_prior.len());
        assert_eq!(slow.connections_accepted.load(Ordering::Relaxed), 1);
        assert_eq!(fast.connections_accepted.load(Ordering::Relaxed), 1);
        assert_eq!(fast_prior.iter().max(), Some(&3));
        assert_eq!(slow_prior.iter().max(), Some(&3));
        assert_eq!(slow_prior.iter().skip(4).any(|&n| n == 0), adaptive);
    }
}
