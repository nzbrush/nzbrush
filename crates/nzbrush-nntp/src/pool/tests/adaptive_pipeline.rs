use super::*;
use crate::pool::AdaptivePipelineController;

#[test]
fn adaptive_pipeline_controller_scales_up_backs_off_clamps_and_respects_opt_out() {
    // 1. `adaptive_pipeline = false` stays pinned to `base_depth` under all signals.
    let pinned = AdaptivePipelineController::new(3, false, 16);
    assert_eq!(pinned.base_depth(), 3);
    assert!(!pinned.is_adaptive());
    assert_eq!(pinned.target_depth(), 3);
    for _ in 0..32 {
        pinned.record_batch_success(1, 768 * 1024, Duration::from_millis(25), true);
    }
    assert_eq!(pinned.target_depth(), 3);
    assert_eq!(pinned.effective_depth(true), 3);
    pinned.record_error_or_timeout();
    assert_eq!(pinned.target_depth(), 3);

    // 2. Default `max_pipeline_depth == 0` uses auto ceiling `12`, and ramps smoothly from `2 -> 12`
    //    when RTT >= 5ms and `queue_has_backlog == true`.
    let ctrl = AdaptivePipelineController::new(2, true, 0);
    assert_eq!(ctrl.base_depth(), 2);
    assert_eq!(ctrl.max_depth(), 12);
    assert_eq!(ctrl.target_depth(), 2);

    // Without queue backlog, depth never ramps above `2`.
    for _ in 0..20 {
        ctrl.record_batch_success(1, 512 * 1024, Duration::from_millis(12), false);
    }
    assert_eq!(ctrl.target_depth(), 2);
    assert!(ctrl.rtt_ewma_us() >= 5_000);
    assert!(ctrl.bytes_per_sec_ewma() > 0);

    // With queue backlog + 10ms RTT, depth steps up smoothly to 12 and caps at 12.
    let mut observed = vec![ctrl.target_depth()];
    for _ in 0..120 {
        ctrl.record_batch_success(1, 512 * 1024, Duration::from_millis(10), true);
        let d = ctrl.target_depth();
        if *observed.last().unwrap() != d {
            let prev = *observed.last().unwrap();
            assert!(d > prev && d <= prev + 2, "unexpected jump {prev} -> {d}");
            observed.push(d);
        }
    }
    assert_eq!(ctrl.target_depth(), 12);
    assert!(
        observed.len() >= 6,
        "expected smooth multi-step ramp, got {observed:?}"
    );

    // 3. Downstream backpressure clamps effective depth to `base_depth.min(2)`.
    assert_eq!(ctrl.effective_depth(false), 12);
    assert_eq!(ctrl.effective_depth(true), 2);

    // 4. Immediate backoff halves depth (`12 -> 6 -> 3 -> 1`) and holds during cooldown.
    ctrl.set_cooldown_policy(Duration::from_millis(40), 8);
    ctrl.record_error_or_timeout();
    assert_eq!(ctrl.target_depth(), 6);
    assert_eq!(ctrl.error_events(), 1);
    assert_eq!(ctrl.consecutive_healthy_batches(), 0);

    for _ in 0..4 {
        ctrl.record_batch_success(1, 512 * 1024, Duration::from_millis(10), true);
    }
    assert_eq!(
        ctrl.target_depth(),
        6,
        "must hold backed-off depth during cooldown"
    );

    for _ in 0..30 {
        ctrl.record_batch_success(1, 512 * 1024, Duration::from_millis(10), true);
    }
    assert!(ctrl.target_depth() > 6);

    for _ in 0..6 {
        ctrl.record_error_or_timeout();
    }
    assert_eq!(ctrl.target_depth(), 1);

    // 5. `update_config` refreshes `base_depth`, `adaptive_pipeline`, and `max_pipeline_depth`.
    ctrl.update_config(4, true, 100);
    assert_eq!(ctrl.base_depth(), 4);
    assert_eq!(ctrl.max_depth(), 64);
    assert_eq!(ctrl.target_depth(), 4);
    assert_eq!(ctrl.effective_depth(true), 2);

    ctrl.update_config(1, true, 6);
    assert_eq!(ctrl.base_depth(), 1);
    assert_eq!(ctrl.max_depth(), 6);
    assert_eq!(ctrl.effective_depth(true), 1);

    ctrl.update_config(4, true, 2);
    assert_eq!(ctrl.base_depth(), 2);
    assert_eq!(ctrl.max_depth(), 2);
    assert_eq!(ctrl.target_depth(), 2);
    assert_eq!(ctrl.effective_depth(false), 2);
    assert_eq!(ctrl.effective_depth(true), 2);

    ctrl.update_config(4, false, 1);
    assert_eq!(ctrl.base_depth(), 1);
    assert_eq!(ctrl.max_depth(), 1);
    assert_eq!(ctrl.target_depth(), 1);
    assert_eq!(ctrl.effective_depth(false), 1);
    assert_eq!(ctrl.effective_depth(true), 1);
}

#[test]
fn backpressure_never_raises_error_backed_off_pipeline_depth() {
    let ctrl = AdaptivePipelineController::new(2, true, 0);
    assert_eq!(ctrl.base_depth(), 2);
    assert_eq!(ctrl.target_depth(), 2);
    assert_eq!(ctrl.effective_depth(false), 2);
    assert_eq!(ctrl.effective_depth(true), 2);

    ctrl.record_error_or_timeout();
    assert_eq!(ctrl.target_depth(), 1);
    assert_eq!(ctrl.effective_depth(false), 1);
    assert_eq!(
        ctrl.effective_depth(true),
        1,
        "downstream backpressure must be monotonic and never jump backed-off depth 1 -> 2"
    );

    let ctrl4 = AdaptivePipelineController::new(4, true, 12);
    ctrl4.record_error_or_timeout();
    assert_eq!(ctrl4.target_depth(), 2);
    assert_eq!(ctrl4.effective_depth(true), 2);
    ctrl4.record_error_or_timeout();
    assert_eq!(ctrl4.target_depth(), 1);
    assert_eq!(ctrl4.effective_depth(true), 1);

    let mut srv_cfg = make_server_cfg("p3_02_srv", 119, 0, 1, 2);
    srv_cfg.adaptive_pipeline = true;
    srv_cfg.max_pipeline_depth = 0;
    let pool = ProviderPool::new(vec![srv_cfg], ProxyConfig::default(), 2, 3, 0, &[]);
    let provider = Arc::clone(&pool.providers.lock()[0]);
    assert_eq!(pool.pipeline_depth_for(&provider), 2);
    provider
        .adaptive_pipeline_controller()
        .record_error_or_timeout();
    assert_eq!(provider.adaptive_pipeline_controller().target_depth(), 1);
    pool.set_downstream_backpressure(true);
    assert_eq!(pool.pipeline_depth_for(&provider), 1);
}

#[tokio::test]
async fn adaptive_pipeline_dynamic_stream_ramps_up_from_two_under_rtt_and_backlog() {
    for decode_yenc in [false, true] {
        let count = 96usize;
        let mut bodies = HashMap::new();
        let mut expected_raw = HashMap::new();
        let ids: Vec<String> = (0..count)
            .map(|i| format!("<adapt_{decode_yenc}_{i}@test>"))
            .collect();
        for (i, mid) in ids.iter().enumerate() {
            let (plain, body) = if decode_yenc {
                let raw: Vec<u8> = (0..512).map(|b| ((i + b) & 0xff) as u8).collect();
                let yenc =
                    nzbrush_core::yenc::encode_yenc(&raw, &format!("adapt_{i}.bin"), 128, None);
                (raw, yenc)
            } else {
                let raw =
                    format!("raw-adapt-line1-{i:04}\r\nraw-adapt-line2-{i:04}\r\n").into_bytes();
                (raw.clone(), raw)
            };
            expected_raw.insert(i, plain);
            bodies.insert(mid.clone(), body);
        }

        let st = MockServerState::raw(bodies)
            .with_delay(Duration::from_millis(6))
            .into_arc();
        let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

        let mut srv_cfg = make_server_cfg("adapt_srv", port, 0, 1, 2);
        srv_cfg.adaptive_pipeline = true;
        srv_cfg.max_pipeline_depth = 0;

        let pool = Arc::new(ProviderPool::new(
            vec![srv_cfg],
            ProxyConfig::default(),
            2,
            3,
            0,
            &[],
        ));
        let provider = Arc::clone(&pool.providers.lock()[0]);
        assert_eq!(pool.pipeline_depth_for(&provider), 2);

        let (results, summary) = collect_dynamic_stream(
            &pool,
            make_dyn_items(&ids, 640),
            FetchStreamOptions {
                decode_yenc,
                ..Default::default()
            },
        )
        .await;

        let mut got = HashMap::new();
        for res in results {
            if decode_yenc {
                let frame = res.decoded.expect("inline yenc frame").expect("valid yenc");
                got.insert(res.id, frame.data);
            } else {
                got.insert(res.id, res.outcome.expect("raw body"));
            }
        }
        assert!(summary.cancelled_items.is_empty());
        assert_eq!(got.len(), count);
        for (id, exp) in &expected_raw {
            assert_eq!(&got[id], exp, "payload mismatch for article {id}");
        }

        let final_target = provider.adaptive_pipeline_controller().target_depth();
        assert!(
            (6..=12).contains(&final_target),
            "expected adaptive target depth to ramp from 2 into 6..=12 (decode_yenc={decode_yenc}), got {final_target}"
        );
        let arrivals = st.in_flight_on_arrival.lock().clone();
        let max_wire_depth = arrivals.iter().copied().max().unwrap_or(0) + 1;
        assert!(
            (5..=12).contains(&max_wire_depth),
            "expected wire pipelining depth to scale above base=2 into 5..=12 (decode_yenc={decode_yenc}), got {max_wire_depth}; arrivals={arrivals:?}"
        );
    }
}

#[tokio::test]
async fn adaptive_pipeline_backs_off_immediately_on_transient_error_without_losing_articles() {
    let count = 72usize;
    let (ids, bodies) = make_numbered_bodies(
        count,
        |i| format!("<bo_{i}@test>"),
        |i| format!("backoff-payload-{i:04}\r\n"),
    );

    let st = MockServerState::raw(bodies.clone())
        .with_delay(Duration::from_millis(6))
        .with_action(
            ids[44].clone(),
            MockAction::StatusOnce {
                code: 503,
                msg: "Backend overloaded".into(),
                remaining: Arc::new(AtomicUsize::new(1)),
            },
        )
        .into_arc();
    let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let mut srv_cfg = make_server_cfg("backoff_srv", port, 0, 1, 2);
    srv_cfg.adaptive_pipeline = true;
    srv_cfg.max_pipeline_depth = 10;

    let pool = Arc::new(ProviderPool::new(
        vec![srv_cfg],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    ));
    let provider = Arc::clone(&pool.providers.lock()[0]);
    provider
        .adaptive_pipeline_controller()
        .set_cooldown_policy(Duration::from_secs(10), 100);

    let (results, summary) = collect_dynamic_stream(
        &pool,
        make_dyn_items(&ids, 64),
        FetchStreamOptions::default(),
    )
    .await;

    let mut got = HashMap::new();
    for res in results {
        let body = res.outcome.expect("transient 503 must retry and succeed");
        assert!(
            got.insert(res.id, body).is_none(),
            "duplicate emission for article {}",
            res.id
        );
    }
    assert!(summary.cancelled_items.is_empty());
    assert_eq!(
        got.len(),
        count,
        "zero articles may be lost across transient backoff"
    );
    for (i, mid) in ids.iter().enumerate() {
        assert_eq!(&got[&i], &bodies[mid]);
    }

    let arrivals = st.in_flight_on_arrival.lock().clone();
    let peak_wire_depth = arrivals.iter().copied().max().unwrap_or(0) + 1;
    let backed_off_depth = provider.adaptive_pipeline_controller().target_depth();
    assert!(
        peak_wire_depth >= 6,
        "pipeline must have ramped to >= 6 before mid-stream 503, got peak={peak_wire_depth}"
    );
    assert!(
        provider.adaptive_pipeline_controller().error_events() >= 1,
        "transient 503 must record error/backoff event"
    );
    assert!(
        backed_off_depth <= peak_wire_depth / 2 + 1 && backed_off_depth < peak_wire_depth,
        "expected target depth to halve from peak {peak_wire_depth}, got {backed_off_depth}"
    );
}

#[tokio::test]
async fn adaptive_pipeline_clamps_under_downstream_backpressure_and_stays_pinned_when_disabled() {
    // Part A: Live shrink under `set_downstream_backpressure(true)` while commands are in flight.
    {
        let count = 64usize;
        let (ids, bodies) = make_numbered_bodies(
            count,
            |i| format!("<bp_{i}@test>"),
            |i| format!("bp-body-{i:04}\r\n"),
        );

        let arrived = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let st = MockServerState::raw(bodies.clone())
            .with_delay(Duration::from_millis(6))
            .with_action(
                ids[36].clone(),
                MockAction::HoldUntil {
                    arrived: Arc::clone(&arrived),
                    release: Arc::clone(&release),
                },
            )
            .into_arc();
        let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

        let mut srv_cfg = make_server_cfg("bp_srv", port, 0, 1, 2);
        srv_cfg.adaptive_pipeline = true;
        srv_cfg.max_pipeline_depth = 10;

        let pool = Arc::new(ProviderPool::new(
            vec![srv_cfg],
            ProxyConfig::default(),
            2,
            3,
            0,
            &[],
        ));
        let provider = Arc::clone(&pool.providers.lock()[0]);

        let mut harness =
            DynamicStreamHarness::spawn(&pool, FetchStreamOptions::default(), count + 8);
        harness.send_all(make_dyn_items(&ids, 64)).await;
        harness.close_input();

        tokio::time::timeout(Duration::from_secs(5), arrived.notified())
            .await
            .expect("article 36 must arrive at mock server");

        let ramped = provider.adaptive_pipeline_controller().target_depth();
        assert!(
            ramped >= 5,
            "expected ramped depth >= 5 before hold, got {ramped}"
        );
        pool.set_downstream_backpressure(true);
        assert!(pool.is_downstream_backpressured());
        assert_eq!(pool.pipeline_depth_for(&provider), 2);

        release.notify_waiters();

        let (results, summary) = harness.collect_all_and_finish(Duration::from_secs(5)).await;
        let got: HashMap<usize, Vec<u8>> = results
            .into_iter()
            .map(|r| (r.id, r.outcome.unwrap()))
            .collect();
        assert!(summary.cancelled_items.is_empty());
        assert_eq!(
            got.len(),
            count,
            "shrinking target_depth must never drop in-flight commands"
        );
        for (i, mid) in ids.iter().enumerate() {
            assert_eq!(&got[&i], &bodies[mid]);
        }

        let arrivals = st.in_flight_on_arrival.lock().clone();
        let tail = &arrivals[count - 12..];
        assert!(
            tail.iter().all(|&inflight| inflight <= 1),
            "tail arrivals under downstream backpressure must clamp to depth <= 2 (in_flight <= 1), got tail={tail:?}"
        );

        pool.set_downstream_backpressure(false);
        assert!(!pool.is_downstream_backpressured());
        assert_eq!(pool.pipeline_depth_for(&provider), ramped);
    }

    // Part B: `adaptive_pipeline = false` stays strictly pinned on wire even with RTT + backlog.
    {
        let count = 40usize;
        let (ids, bodies) = make_numbered_bodies(
            count,
            |i| format!("<pin_{i}@test>"),
            |i| format!("pin-body-{i:04}\r\n"),
        );

        let st = MockServerState::raw(bodies)
            .with_delay(Duration::from_millis(6))
            .into_arc();
        let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

        let mut srv_cfg = make_server_cfg("pinned_srv", port, 0, 1, 2);
        srv_cfg.adaptive_pipeline = false;

        let pool = Arc::new(ProviderPool::new(
            vec![srv_cfg],
            ProxyConfig::default(),
            2,
            3,
            0,
            &[],
        ));
        let provider = Arc::clone(&pool.providers.lock()[0]);

        let (results, summary) = collect_dynamic_stream(
            &pool,
            make_dyn_items(&ids, 64),
            FetchStreamOptions::default(),
        )
        .await;
        assert!(summary.cancelled_items.is_empty());
        assert_eq!(results.len(), count);
        assert!(results.iter().all(|r| r.outcome.is_ok()));
        assert_eq!(provider.adaptive_pipeline_controller().target_depth(), 2);
        let arrivals = st.in_flight_on_arrival.lock().clone();
        assert!(
            arrivals.iter().all(|&inflight| inflight <= 1),
            "adaptive_pipeline=false with depth=2 must never have >1 prior command in flight, got {arrivals:?}"
        );
    }
}

#[tokio::test]
async fn explicit_max_pipeline_depth_below_base_caps_wire_burst_and_live_update_config() {
    for (max_cap, adaptive_pipeline) in [(1usize, false), (1, true), (2, false), (2, true)] {
        let count = 12usize;
        let (ids, bodies) = make_numbered_bodies(
            count,
            |i| format!("<p3_01_cap{max_cap}_ad{adaptive_pipeline}_{i}@test>"),
            |i| format!("cap-payload-{max_cap}-{i:04}\r\n"),
        );

        let arrived = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let arrived_fut = arrived.notified();
        tokio::pin!(arrived_fut);
        arrived_fut.as_mut().enable();

        let st = MockServerState::raw(bodies.clone())
            .with_delay(Duration::from_millis(6))
            .with_action(
                ids[0].clone(),
                MockAction::HoldUntil {
                    arrived: Arc::clone(&arrived),
                    release: Arc::clone(&release),
                },
            )
            .into_arc();
        let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

        let mut srv_cfg = make_server_cfg("p3_01_srv", port, 0, 1, 4);
        srv_cfg.adaptive_pipeline = adaptive_pipeline;
        srv_cfg.max_pipeline_depth = max_cap;

        let pool = Arc::new(ProviderPool::new(
            vec![srv_cfg],
            ProxyConfig::default(),
            4,
            3,
            0,
            &[],
        ));
        let provider = Arc::clone(&pool.providers.lock()[0]);
        assert_eq!(
            provider.adaptive_pipeline_controller().base_depth(),
            max_cap
        );
        assert_eq!(provider.adaptive_pipeline_controller().max_depth(), max_cap);
        assert_eq!(
            provider.adaptive_pipeline_controller().target_depth(),
            max_cap
        );
        assert_eq!(pool.pipeline_depth_for(&provider), max_cap);

        let mut harness =
            DynamicStreamHarness::spawn(&pool, FetchStreamOptions::default(), count + 4);
        harness.send_all(make_dyn_items(&ids, 64)).await;
        harness.close_input();

        tokio::time::timeout(Duration::from_secs(5), arrived_fut)
            .await
            .expect("first BODY command must arrive at mock server");

        let wait_deadline = Instant::now() + Duration::from_secs(1);
        while st.in_flight_on_arrival.lock().len() < max_cap && Instant::now() < wait_deadline {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;

        let initial_burst = st.in_flight_on_arrival.lock().clone();
        let expected_priors: Vec<usize> = (0..max_cap).collect();
        assert_eq!(
            initial_burst, expected_priors,
            "expected exact initial wire burst == {max_cap} before first response (adaptive={adaptive_pipeline}), got {initial_burst:?}"
        );

        release.notify_one();

        let (results, summary) = harness.collect_all_and_finish(Duration::from_secs(5)).await;
        let got: HashMap<usize, Vec<u8>> = results
            .into_iter()
            .map(|r| (r.id, r.outcome.expect("article fetch must succeed")))
            .collect();
        assert!(summary.cancelled_items.is_empty());
        assert_eq!(got.len(), count);
        for (i, mid) in ids.iter().enumerate() {
            assert_eq!(&got[&i], &bodies[mid]);
        }

        let all_arrivals = st.in_flight_on_arrival.lock().clone();
        assert_eq!(all_arrivals.len(), count);
        let peak_wire_depth = all_arrivals.iter().copied().max().unwrap_or(0) + 1;
        assert_eq!(
            peak_wire_depth, max_cap,
            "wire pipeline depth must never exceed explicit max_pipeline_depth={max_cap} (adaptive={adaptive_pipeline}), arrivals={all_arrivals:?}"
        );
    }

    // Live `update_config` / `upsert_server` lower cap: `(base=4, max=8, adaptive=true)` -> `max=1`.
    {
        let count = 36usize;
        let (ids, bodies) = make_numbered_bodies(
            count,
            |i| format!("<p3_01_live_{i}@test>"),
            |i| format!("live-cap-{i:04}\r\n"),
        );

        let arrived0 = Arc::new(Notify::new());
        let release0 = Arc::new(Notify::new());
        let arrived0_fut = arrived0.notified();
        tokio::pin!(arrived0_fut);
        arrived0_fut.as_mut().enable();

        let arrived16 = Arc::new(Notify::new());
        let release16 = Arc::new(Notify::new());
        let arrived16_fut = arrived16.notified();
        tokio::pin!(arrived16_fut);
        arrived16_fut.as_mut().enable();

        let st = MockServerState::raw(bodies)
            .with_delay(Duration::from_millis(6))
            .with_action(
                ids[0].clone(),
                MockAction::HoldUntil {
                    arrived: Arc::clone(&arrived0),
                    release: Arc::clone(&release0),
                },
            )
            .with_action(
                ids[16].clone(),
                MockAction::HoldUntil {
                    arrived: Arc::clone(&arrived16),
                    release: Arc::clone(&release16),
                },
            )
            .into_arc();
        let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

        let mut srv_cfg = make_server_cfg("p3_01_live_srv", port, 0, 1, 4);
        srv_cfg.adaptive_pipeline = true;
        srv_cfg.max_pipeline_depth = 8;

        let pool = Arc::new(ProviderPool::new(
            vec![srv_cfg.clone()],
            ProxyConfig::default(),
            4,
            3,
            0,
            &[],
        ));
        let provider = Arc::clone(&pool.providers.lock()[0]);
        assert_eq!(pool.pipeline_depth_for(&provider), 4);

        let mut harness =
            DynamicStreamHarness::spawn(&pool, FetchStreamOptions::default(), count + 4);
        harness.send_all(make_dyn_items(&ids, 64)).await;
        harness.close_input();

        tokio::time::timeout(Duration::from_secs(5), arrived0_fut)
            .await
            .expect("article 0 must arrive");
        let wait_deadline = Instant::now() + Duration::from_secs(1);
        while st.in_flight_on_arrival.lock().len() < 4 && Instant::now() < wait_deadline {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(
            st.in_flight_on_arrival.lock().as_slice(),
            &[0, 1, 2, 3],
            "initial burst with base=4, max=8 must send 4 pipelined BODY commands"
        );
        release0.notify_one();

        tokio::time::timeout(Duration::from_secs(5), arrived16_fut)
            .await
            .expect("article 16 must arrive");
        assert!(
            provider.adaptive_pipeline_controller().target_depth() >= 4,
            "expected active depth >= 4 before live lower cap"
        );

        let mut capped_cfg = srv_cfg;
        capped_cfg.max_pipeline_depth = 1;
        pool.upsert_server(capped_cfg);
        assert_eq!(provider.adaptive_pipeline_controller().base_depth(), 1);
        assert_eq!(provider.adaptive_pipeline_controller().max_depth(), 1);
        assert_eq!(provider.adaptive_pipeline_controller().target_depth(), 1);
        assert_eq!(pool.pipeline_depth_for(&provider), 1);

        release16.notify_one();

        let (results, summary) = harness.collect_all_and_finish(Duration::from_secs(5)).await;
        assert!(summary.cancelled_items.is_empty());
        assert_eq!(results.len(), count);
        assert!(results.iter().all(|r| r.outcome.is_ok()));

        let all_arrivals = st.in_flight_on_arrival.lock().clone();
        assert_eq!(all_arrivals.len(), count);
        let tail = &all_arrivals[count - 10..];
        assert!(
            tail.iter().all(|&prior| prior == 0),
            "tail commands after live max_pipeline_depth=1 cap must have 0 prior commands in flight, got tail={tail:?}"
        );
    }
}

#[test]
fn adaptive_pipeline_caps_ramp_on_slow_turnaround_and_sheds_depth_under_congestion() {
    // Slow/throttled link (>= 2 s turnaround per article) must stay at base depth instead of
    // mistaking long transfer times for high RTT and piling up 12 in-flight articles per socket.
    let slow = AdaptivePipelineController::new(2, true, 0);
    for _ in 0..40 {
        slow.record_batch_success(1, 750 * 1024, Duration::from_secs(3), true);
    }
    assert_eq!(
        slow.target_depth(),
        2,
        "slow 3 s/article turnaround must not ramp pipeline depth above base=2"
    );

    // A fast link that previously scaled to depth 12 must shed excess depth back down to base
    // when congestion/throttling pushes per-article turnaround to >= 4 s.
    let degraded = AdaptivePipelineController::new(2, true, 0);
    for _ in 0..120 {
        degraded.record_batch_success(1, 512 * 1024, Duration::from_millis(10), true);
    }
    assert_eq!(degraded.target_depth(), 12);

    let mut steps = vec![degraded.target_depth()];
    for _ in 0..64 {
        degraded.record_batch_success(1, 750 * 1024, Duration::from_secs(5), true);
        let d = degraded.target_depth();
        if *steps.last().unwrap() != d {
            steps.push(d);
        }
    }
    assert_eq!(
        degraded.target_depth(),
        2,
        "congested 5 s/article turnaround must shed depth back down to base=2, steps={steps:?}"
    );
    assert_eq!(steps, vec![12, 6, 3, 2]);
}
