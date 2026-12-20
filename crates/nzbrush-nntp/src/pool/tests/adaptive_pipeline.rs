use super::*;
use crate::pool::AdaptivePipelineController;

#[test]
fn stream_connection_gauge_is_shared_only_with_its_control() {
    use crate::pool::adaptive_depth::StreamPipelineTelemetry;
    let a = StreamControl::new();
    let b = StreamControl::new();
    let tel = StreamPipelineTelemetry::new(0, &a.clone());
    tel.on_worker_conn_active();
    tel.on_worker_conn_active();
    assert_eq!(a.active_connection_count(), 2);
    assert_eq!(b.active_connection_count(), 0);
    tel.on_worker_conn_inactive();
    tel.on_worker_conn_inactive();
    assert_eq!(a.active_connection_count(), 0);
}

#[test]
fn recent_decisions_are_bounded_and_never_measure_across_idle() {
    let mut cfg = make_server_cfg("peer", 119, 0, 8, 2);
    cfg.adaptive_pipeline = true;
    let pool = ProviderPool::new(vec![cfg], ProxyConfig::default(), 2, 3, 0, &[]);
    let p = Arc::clone(&pool.providers.lock()[0]);
    let ctrl = p.adaptive_pipeline_controller();
    let busy = || ctrl.record_batch_success(4, 512 * 1024, Duration::from_millis(30), true);
    busy();
    assert_eq!(pool.adaptive_decisions()["peer"][0].observed_bps, None);
    busy();
    let events = pool.adaptive_decisions();
    assert!(events["peer"][0].gain_pct.is_some());
    ctrl.record_batch_success(1, 1, Duration::from_millis(10), false);
    busy();
    let events = pool.adaptive_decisions();
    assert_eq!(events["peer"][1].observed_bps, None);
    for _ in 0..40 {
        ctrl.update_config(2, false, 12);
        ctrl.update_config(2, true, 12);
        ctrl.record_error_or_timeout();
    }
    let events = pool.adaptive_decisions();
    let events = &events["peer"];
    assert_eq!(events.len(), 32);
    let last = events.last().unwrap();
    assert_eq!(
        (last.kind, last.reason, last.before, last.after),
        ("pipeline", "error_backoff", 2, 1)
    );
    assert!(last.rollback && last.gain_pct.is_none());
}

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
        // `MockServerState::with_delay` serializes responses per command rather than overlapping
        // network RTT, so grow article payload slightly across the stream so window byte throughput
        // rises during ramp instead of tripping the diminishing-returns plateau guard on timer jitter.
        for (i, mid) in ids.iter().enumerate() {
            let (plain, body) = if decode_yenc {
                let raw: Vec<u8> = (0..(512 + i * 64))
                    .map(|b| ((i + b) & 0xff) as u8)
                    .collect();
                let yenc =
                    nzbrush_core::yenc::encode_yenc(&raw, &format!("adapt_{i}.bin"), 128, None);
                (raw, yenc)
            } else {
                let raw = format!(
                    "raw-adapt-line1-{i:04}-{}\r\nraw-adapt-line2-{i:04}\r\n",
                    "x".repeat(i * 64)
                )
                .into_bytes();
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
    // Grow payload slightly across the serial-delay mock stream so window throughput increases
    // during ramp instead of tripping the persistent diminishing-returns plateau guard on jitter.
    let (ids, bodies) = make_numbered_bodies(
        count,
        |i| format!("<bo_{i}@test>"),
        |i| format!("backoff-payload-{i:04}-{}\r\n", "x".repeat(i * 64)),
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
            |i| format!("bp-body-{i:04}-{}\r\n", "x".repeat(i * 64)),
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

        let wait_deadline = nzbrush_test_support::Poll::within(Duration::from_secs(1));
        while st.in_flight_on_arrival.lock().len() < max_cap && !wait_deadline.expired() {
            wait_deadline.retry().await;
        }
        assert!(
            !nzbrush_test_support::until(Duration::from_millis(25), || st
                .in_flight_on_arrival
                .lock()
                .len()
                > max_cap)
            .await
        );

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
        let wait_deadline = nzbrush_test_support::Poll::within(Duration::from_secs(1));
        while st.in_flight_on_arrival.lock().len() < 4 && !wait_deadline.expired() {
            wait_deadline.retry().await;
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

#[test]
fn adaptive_pipeline_separates_first_byte_rtt_sojourn_cap_and_per_conn_vs_aggregate_bps() {
    // 1. Sub-millisecond first-byte RTT (400 us) vs 400 ms body transfer sojourn:
    //    `first_byte_rtt_ewma_us` stays < 1 ms while `sojourn_ewma_us` tracks 400 ms.
    let separated = AdaptivePipelineController::new(2, true, 12);
    for _ in 0..8 {
        separated.record_command_metrics(
            1,
            768 * 1024,
            Duration::from_millis(400),
            Some(Duration::from_micros(400)),
            1,
            false,
        );
    }
    assert!(
        separated.first_byte_rtt_ewma_us() < 1_000,
        "first_byte_rtt_ewma_us must not include body transfer sojourn, got {}",
        separated.first_byte_rtt_ewma_us()
    );
    assert!(
        separated.sojourn_ewma_us() >= 350_000,
        "sojourn_ewma_us must track full command sojourn, got {}",
        separated.sojourn_ewma_us()
    );
    assert_eq!(separated.rtt_ewma_us(), separated.sojourn_ewma_us());

    // 2. Even when first-byte RTT is high (35 ms >= HIGH_RTT_FAST_STEP_US), slow-link sojourn
    //    (>= 2 s pause-drain cap) prevents ramping above base_depth=2.
    let slow_high_rtt = AdaptivePipelineController::new(2, true, 12);
    for _ in 0..48 {
        slow_high_rtt.record_command_metrics(
            1,
            768 * 1024,
            Duration::from_millis(2_500),
            Some(Duration::from_millis(35)),
            1,
            true,
        );
    }
    assert_eq!(
        slow_high_rtt.target_depth(),
        2,
        "2 s sojourn pause-drain cap must hold depth at base=2 despite 35 ms first-byte RTT"
    );

    // 3. Separate `per_conn_bps_ewma` vs aggregate `bytes_per_sec_ewma` (no 50x oscillation)
    //    and `active_workers` aggregate window threshold `(cur * active_workers.clamp(1, 16)).clamp(4, 128)`.
    let multi = AdaptivePipelineController::new(2, true, 12);
    multi.set_cooldown_policy(Duration::from_secs(5), 200);
    // With base=2 and active_workers=16, eval_threshold == 32: 20 completions must not ramp yet
    // or seed aggregate window throughput prematurely.
    for _ in 0..20 {
        multi.record_command_metrics(
            1,
            768 * 1024,
            Duration::from_millis(960), // ~800 KiB/s per connection
            Some(Duration::from_millis(25)),
            16,
            true,
        );
    }
    assert_eq!(
        multi.target_depth(),
        2,
        "20 completions across 16 workers (< eval_threshold 32) must not ramp prematurely"
    );
    assert_eq!(multi.bytes_per_sec_ewma(), 0);

    nzbrush_test_support::blocking_latency(Duration::from_millis(10));

    for _ in 0..12 {
        multi.record_command_metrics(
            1,
            768 * 1024,
            Duration::from_millis(960),
            Some(Duration::from_millis(25)),
            16,
            true,
        );
    }
    assert_eq!(
        multi.target_depth(),
        4,
        "first 32-article aggregate window with 25 ms first-byte RTT must step +2 (2 -> 4)"
    );
    let per_conn_bps = multi.per_conn_bps_ewma();
    let agg_bps_after_win1 = multi.bytes_per_sec_ewma();
    assert!(
        (750_000..=900_000).contains(&per_conn_bps),
        "per_conn_bps_ewma must reflect single-socket ~819 KB/s, got {per_conn_bps}"
    );
    assert!(
        agg_bps_after_win1 > per_conn_bps * 20,
        "aggregate bytes_per_sec_ewma ({agg_bps_after_win1}) must reflect multi-worker throughput, not single-socket ({per_conn_bps})"
    );

    // Mid-window single-article completions must NEVER overwrite or drag down `bytes_per_sec_ewma`!
    for _ in 0..15 {
        multi.record_command_metrics(
            1,
            768 * 1024,
            Duration::from_millis(960),
            Some(Duration::from_millis(25)),
            16,
            true,
        );
    }
    assert_eq!(
        multi.bytes_per_sec_ewma(),
        agg_bps_after_win1,
        "single-command completions must never pollute aggregate bytes_per_sec_ewma"
    );

    // 4. Multi-worker isolated transient error steps down by 1, while 2nd error in cooldown
    //    (or single-worker / <=2-worker error) halves immediately.
    let err_ctrl = AdaptivePipelineController::new(2, true, 12);
    err_ctrl.set_cooldown_policy(Duration::from_secs(10), 500);
    for _ in 0..120 {
        err_ctrl.record_command_metrics(
            1,
            512 * 1024,
            Duration::from_millis(40),
            Some(Duration::from_millis(25)),
            1,
            true,
        );
    }
    assert_eq!(err_ctrl.target_depth(), 12);

    // Single isolated error across 16 active workers: step down by 1 (12 -> 11).
    err_ctrl.record_error_with_workers(16);
    assert_eq!(
        err_ctrl.target_depth(),
        11,
        "isolated transient error across >=4 workers must step down by 1 instead of halving"
    );
    // Even if sibling workers record a couple healthy articles during cooldown, a 2nd error
    // within the cooldown window must halve immediately (11 -> 5).
    err_ctrl.record_command_metrics(
        1,
        512 * 1024,
        Duration::from_millis(40),
        Some(Duration::from_millis(12)),
        16,
        true,
    );
    err_ctrl.record_error_with_workers(16);
    assert_eq!(
        err_ctrl.target_depth(),
        5,
        "second error within active cooldown window must halve depth (11 -> 5)"
    );

    // Single/dual worker (`active_workers <= 2`) halves immediately on the very first error.
    let small_pool_ctrl = AdaptivePipelineController::new(8, true, 12);
    small_pool_ctrl.record_command_metrics(
        1,
        512 * 1024,
        Duration::from_millis(40),
        Some(Duration::from_millis(12)),
        2,
        true,
    );
    small_pool_ctrl.record_error_with_workers(2);
    assert_eq!(
        small_pool_ctrl.target_depth(),
        4,
        "active_workers <= 2 must halve immediately on first error (8 -> 4)"
    );
}

#[tokio::test]
async fn pool_pipeline_telemetry_tracks_depth_rtt_sojourn_starved_wait_and_backpressure() {
    let count = 48usize;
    let (ids, bodies) = make_numbered_bodies(
        count,
        |i| format!("<telem_{i}@test>"),
        |i| format!("telemetry-payload-{i:04}-{}\r\n", "x".repeat(i * 64)),
    );

    let st = MockServerState::raw(bodies)
        .with_delay(Duration::from_millis(6))
        .into_arc();
    let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let mut srv_cfg = make_server_cfg("telem_srv", port, 0, 1, 2);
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
    assert_eq!(
        pool.pipeline_telemetry_snapshot(),
        crate::PoolPipelineTelemetry::default()
    );

    let mut harness = DynamicStreamHarness::spawn(&pool, FetchStreamOptions::default(), count + 8);
    let items = make_dyn_items(&ids, 64);
    let mut iter = items.into_iter();
    for item in iter.by_ref().take(40) {
        harness.send(item).await;
    }
    let first_wave = harness
        .recv_exact(40, Duration::from_secs(5), "telemetry wave 1")
        .await;
    assert_eq!(first_wave.len(), 40);

    // Keep `work_tx` open with an empty queue so the connected worker accumulates starved wait time,
    // while exercising live downstream backpressure wall-time accounting.
    pool.set_downstream_backpressure(true);
    assert!(
        nzbrush_test_support::until(Duration::from_secs(3), || pool
            .pipeline_telemetry_snapshot()
            .backpressure_active_us
            >= 25_000)
        .await
    );
    let mid_snap = pool.pipeline_telemetry_snapshot();
    assert!(
        mid_snap.backpressure_active_us >= 20_000,
        "live active backpressure must be reflected before set_downstream_backpressure(false), got {}",
        mid_snap.backpressure_active_us
    );
    pool.set_downstream_backpressure(false);

    for item in iter {
        harness.send(item).await;
    }
    let second_wave = harness
        .recv_exact(8, Duration::from_secs(5), "telemetry wave 2")
        .await;
    assert_eq!(second_wave.len(), 8);

    let summary = harness
        .close_and_finish(Duration::from_secs(5), "telemetry close")
        .await;
    assert!(summary.cancelled_items.is_empty());

    let snap = pool.pipeline_telemetry_snapshot();
    assert!(
        snap.max_observed_effective_depth >= 5,
        "expected max_observed_effective_depth >= 5, got {}",
        snap.max_observed_effective_depth
    );
    assert!(
        snap.worker_starved_wait_us >= 20_000,
        "expected worker_starved_wait_us >= 20_000 us while open feeder paused, got {}",
        snap.worker_starved_wait_us
    );
    assert!(
        snap.worker_active_conn_us >= snap.worker_starved_wait_us,
        "worker_active_conn_us ({}) must cover worker_starved_wait_us ({})",
        snap.worker_active_conn_us,
        snap.worker_starved_wait_us
    );
    assert!(
        snap.worker_starved_ratio() > 0.0 && snap.worker_starved_ratio() <= 1.0,
        "worker_starved_ratio must be in (0, 1], got {}",
        snap.worker_starved_ratio()
    );
    assert!(
        snap.avg_active_connections(100_000) > 0.0,
        "avg_active_connections must be > 0, got {}",
        snap.avg_active_connections(100_000)
    );
    assert!(
        snap.effective_depth_samples > 0 && snap.avg_effective_pipeline_depth() >= 1.0,
        "expected positive effective_depth_samples ({}) and avg >= 1.0 ({})",
        snap.effective_depth_samples,
        snap.avg_effective_pipeline_depth()
    );
    assert!(
        snap.backpressure_active_us >= 20_000,
        "expected backpressure_active_us >= 20_000 us, got {}",
        snap.backpressure_active_us
    );
    assert!(
        snap.max_first_byte_rtt_ewma_us >= 4_000,
        "expected max_first_byte_rtt_ewma_us >= 4_000 us under 6 ms mock server delay, got {}",
        snap.max_first_byte_rtt_ewma_us
    );
    assert!(
        snap.max_sojourn_ewma_us >= snap.max_first_byte_rtt_ewma_us,
        "max_sojourn_ewma_us ({}) must be >= max_first_byte_rtt_ewma_us ({})",
        snap.max_sojourn_ewma_us,
        snap.max_first_byte_rtt_ewma_us
    );

    pool.reset_pipeline_telemetry();
    assert_eq!(
        pool.pipeline_telemetry_snapshot(),
        crate::PoolPipelineTelemetry::default(),
        "reset_pipeline_telemetry must zero all peak and accumulated telemetry counters"
    );
}

#[tokio::test]
async fn throughput_metrics_stay_invariant_across_pipeline_depth_without_fencepost_bias() {
    let count = 40usize;
    let line_128: Vec<u8> = {
        let mut line = vec![b'x'; 126];
        line.extend_from_slice(b"\r\n");
        line
    };
    let article_64k: Vec<u8> = line_128.repeat(512);
    assert_eq!(article_64k.len(), 64 * 1024);

    async fn measure_at_depth(
        depth: usize,
        adaptive_pipeline: bool,
        count: usize,
        payload: &[u8],
    ) -> (u64, u64, u64, usize) {
        let mut bodies = HashMap::with_capacity(count);
        let mut ids = Vec::with_capacity(count);
        for i in 0..count {
            let mid = format!("<tp_d{depth}_ad{adaptive_pipeline}_{i}@test>");
            bodies.insert(mid.clone(), payload.to_vec());
            ids.push(mid);
        }

        let st = MockServerState::raw(bodies)
            .with_delay(Duration::from_millis(25))
            .into_arc();
        let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

        let mut srv_cfg = make_server_cfg("tp_probe_srv", port, 0, 1, depth);
        srv_cfg.adaptive_pipeline = adaptive_pipeline;
        srv_cfg.max_pipeline_depth = depth;

        let pool = Arc::new(ProviderPool::new(
            vec![srv_cfg],
            ProxyConfig::default(),
            depth,
            3,
            0,
            &[],
        ));
        let provider = Arc::clone(&pool.providers.lock()[0]);
        let items = make_dyn_items(&ids, payload.len() + 128);

        let started_at = Instant::now();
        let (results, summary) =
            collect_dynamic_stream(&pool, items, FetchStreamOptions::default()).await;
        let elapsed = started_at.elapsed();

        assert!(summary.cancelled_items.is_empty());
        assert_eq!(results.len(), count);
        let mut total_wire_bytes = 0u64;
        for res in &results {
            let body = res.outcome.as_ref().expect("article fetch must succeed");
            assert_eq!(body.len(), payload.len());
            total_wire_bytes += res.wire_bytes;
        }

        let arrivals = st.in_flight_on_arrival.lock().clone();
        assert_eq!(arrivals.len(), count);
        let peak_wire_depth = arrivals.iter().copied().max().unwrap_or(0) + 1;

        let actual_bps = ((total_wire_bytes as f64) / elapsed.as_secs_f64()).round() as u64;
        let ctrl = provider.adaptive_pipeline_controller();
        (
            actual_bps,
            ctrl.per_conn_bps_ewma(),
            ctrl.bytes_per_sec_ewma(),
            peak_wire_depth,
        )
    }

    let (actual_d1, per_conn_d1, agg_d1, peak_d1) =
        measure_at_depth(1, true, count, &article_64k).await;
    let (actual_d4, per_conn_d4, agg_d4, peak_d4) =
        measure_at_depth(4, true, count, &article_64k).await;
    let (actual_d4_pinned, per_conn_d4_pinned, agg_d4_pinned, peak_d4_pinned) =
        measure_at_depth(4, false, count, &article_64k).await;

    assert_eq!(peak_d1, 1, "depth=1 stream must keep wire depth at 1");
    assert_eq!(peak_d4, 4, "depth=4 stream must reach wire depth 4");
    assert_eq!(
        peak_d4_pinned, 4,
        "pinned depth=4 stream must reach wire depth 4"
    );

    for (label, actual, per_conn, agg) in [
        ("depth=1 (adaptive)", actual_d1, per_conn_d1, agg_d1),
        ("depth=4 (adaptive)", actual_d4, per_conn_d4, agg_d4),
        (
            "depth=4 (pinned)",
            actual_d4_pinned,
            per_conn_d4_pinned,
            agg_d4_pinned,
        ),
    ] {
        let conn_ratio = (per_conn as f64) / (actual as f64);
        assert!(
            (0.75..=1.25).contains(&conn_ratio),
            "{label}: per_conn_bps_ewma ({per_conn}) must stay within +-25% of actual_bps ({actual}), ratio={conn_ratio:.3}"
        );
        let agg_ratio = (agg as f64) / (actual as f64);
        assert!(
            (0.80..=1.20).contains(&agg_ratio),
            "{label}: bytes_per_sec_ewma ({agg}) must stay within +-20% of actual_bps ({actual}) without +33% fencepost bias, ratio={agg_ratio:.3}"
        );
    }

    let d4_vs_d1_ratio = (per_conn_d4 as f64) / (per_conn_d1 as f64);
    assert!(
        (0.75..=1.30).contains(&d4_vs_d1_ratio),
        "depth=4 per_conn_bps_ewma ({per_conn_d4}) must not collapse by 1/depth relative to depth=1 ({per_conn_d1}), ratio={d4_vs_d1_ratio:.3}"
    );

    // Inter-burst idle gap (>= 500 ms) after a partial 2-article tail must discard the stale
    // partial window rather than dividing 4 articles by the 600 ms idle pause.
    let gap_ctrl = AdaptivePipelineController::new(2, true, 4);
    for _ in 0..2 {
        nzbrush_test_support::Pacer::latency(Duration::from_millis(20)).await;

        gap_ctrl.record_command_sample(crate::pool::CommandMetricsSample {
            batch_len: 1,
            wire_bytes: 65_536,
            sojourn: Duration::from_millis(20),
            service_time: Some(Duration::from_millis(20)),
            first_byte_rtt: Some(Duration::from_millis(5)),
            active_workers: 1,
            queue_has_backlog: true,
        });
    }
    assert_eq!(gap_ctrl.bytes_per_sec_ewma(), 0);
    nzbrush_test_support::Pacer::latency(Duration::from_millis(560)).await;

    for _ in 0..4 {
        nzbrush_test_support::Pacer::latency(Duration::from_millis(20)).await;

        gap_ctrl.record_command_sample(crate::pool::CommandMetricsSample {
            batch_len: 1,
            wire_bytes: 65_536,
            sojourn: Duration::from_millis(20),
            service_time: Some(Duration::from_millis(20)),
            first_byte_rtt: Some(Duration::from_millis(5)),
            active_workers: 1,
            queue_has_backlog: true,
        });
    }
    let post_gap_bps = gap_ctrl.bytes_per_sec_ewma();
    assert!(
        (2_200_000..=3_600_000).contains(&post_gap_bps),
        "post-idle-gap window must reflect ~3.2 MB/s active burst rather than 560 ms idle dilution, got {post_gap_bps}"
    );
}

#[test]
fn high_bdp_fast_start_ramps_faster_than_low_rtt_within_bounds() {
    let high_rtt = AdaptivePipelineController::new(2, true, 0);
    let low_rtt = AdaptivePipelineController::new(2, true, 0);

    let mut high_steps = vec![high_rtt.target_depth()];
    let mut high_articles_to_8 = None;
    let mut high_articles_to_12 = None;
    let mut low_articles_to_8 = None;
    let mut low_articles_to_12 = None;

    for i in 1..=512usize {
        high_rtt.record_command_sample(crate::pool::CommandMetricsSample {
            batch_len: 1,
            wire_bytes: 768 * 1024,
            sojourn: Duration::from_millis(162),
            service_time: Some(Duration::from_millis(12)),
            first_byte_rtt: Some(Duration::from_millis(150)),
            active_workers: 16,
            queue_has_backlog: true,
        });
        let hd = high_rtt.target_depth();
        if *high_steps.last().unwrap() != hd {
            high_steps.push(hd);
        }
        if hd >= 8 && high_articles_to_8.is_none() {
            high_articles_to_8 = Some(i);
        }
        if hd >= 12 && high_articles_to_12.is_none() {
            high_articles_to_12 = Some(i);
        }

        low_rtt.record_command_sample(crate::pool::CommandMetricsSample {
            batch_len: 1,
            wire_bytes: 768 * 1024,
            sojourn: Duration::from_millis(37),
            service_time: Some(Duration::from_millis(12)),
            first_byte_rtt: Some(Duration::from_millis(25)),
            active_workers: 16,
            queue_has_backlog: true,
        });
        let ld = low_rtt.target_depth();
        if ld >= 8 && low_articles_to_8.is_none() {
            low_articles_to_8 = Some(i);
        }
        if ld >= 12 && low_articles_to_12.is_none() {
            low_articles_to_12 = Some(i);
        }
    }

    assert_eq!(
        high_steps,
        vec![2, 4, 8, 12],
        "healthy 150 ms high-BDP link should fast-start 2 -> 4 -> 8 -> 12"
    );
    let hi_8 = high_articles_to_8.expect("high-RTT link must reach depth 8");
    let lo_8 = low_articles_to_8.expect("low-RTT link must reach depth 8");
    let hi_12 = high_articles_to_12.expect("high-RTT link must reach depth 12");
    let lo_12 = low_articles_to_12.expect("low-RTT link must reach depth 12");
    assert!(
        hi_8 * 3 <= lo_8,
        "high-RTT BDP fast-start should reach depth 8 much faster than low-RTT (high={hi_8}, low={lo_8})"
    );
    assert!(
        hi_12 * 2 <= lo_12,
        "high-RTT BDP fast-start should reach max_depth=12 much faster than low-RTT (high={hi_12}, low={lo_12})"
    );
    assert_eq!(high_rtt.target_depth(), 12);

    // Explicit lower max_depth still bounds fast-start strictly.
    let capped = AdaptivePipelineController::new(2, true, 6);
    for _ in 0..64 {
        capped.record_command_sample(crate::pool::CommandMetricsSample {
            batch_len: 1,
            wire_bytes: 768 * 1024,
            sojourn: Duration::from_millis(162),
            service_time: Some(Duration::from_millis(12)),
            first_byte_rtt: Some(Duration::from_millis(150)),
            active_workers: 8,
            queue_has_backlog: true,
        });
    }
    assert_eq!(capped.target_depth(), 6);

    // After a recent error, post-error recovery climbs conservatively (+2) rather than jumping +4.
    let post_err = AdaptivePipelineController::new(2, true, 12);
    post_err.set_cooldown_policy(Duration::from_millis(1), 1);
    post_err.record_error_with_workers(16);
    nzbrush_test_support::blocking_latency(Duration::from_millis(5));

    let mut recovery_steps = vec![post_err.target_depth()];
    for _ in 0..256 {
        post_err.record_command_sample(crate::pool::CommandMetricsSample {
            batch_len: 1,
            wire_bytes: 768 * 1024,
            sojourn: Duration::from_millis(162),
            service_time: Some(Duration::from_millis(12)),
            first_byte_rtt: Some(Duration::from_millis(150)),
            active_workers: 1,
            queue_has_backlog: true,
        });
        let d = post_err.target_depth();
        if *recovery_steps.last().unwrap() != d {
            let prev = *recovery_steps.last().unwrap();
            assert!(
                d <= prev + 2,
                "post-error recovery must not take > +2 fast-start jumps: {prev} -> {d}"
            );
            recovery_steps.push(d);
        }
    }
    assert_eq!(post_err.target_depth(), 12);
}

#[test]
fn adaptive_pipeline_diminishing_returns_plateau_holds_depth() {
    fn record_window(
        ctrl: &AdaptivePipelineController,
        articles: usize,
        sleep_ms: u64,
        wire_bytes: u64,
        sojourn_ms: u64,
    ) {
        for _ in 0..articles {
            nzbrush_test_support::blocking_latency(Duration::from_millis(sleep_ms));

            ctrl.record_command_sample(crate::pool::CommandMetricsSample {
                batch_len: 1,
                wire_bytes,
                sojourn: Duration::from_millis(sojourn_ms),
                service_time: Some(Duration::from_millis(sleep_ms)),
                first_byte_rtt: Some(Duration::from_millis(30)),
                active_workers: 1,
                queue_has_backlog: true,
            });
        }
    }

    // 1. Sustained degradation (W2..W5) stays held at 4 instead of ramping on W3+, and
    // 2. Sustained flat below baseline triggers a single +1 probe after 6 plateau windows
    //    (W2..W7 -> 4 -> 5) and holds again at 5 if throughput/sojourn remain below baseline.
    let sustained = AdaptivePipelineController::new(2, true, 12);
    // W1 healthy at base=2: ramps 2 -> 4 and establishes healthy baseline (sojourn 100 ms).
    record_window(&sustained, 4, 4, 512 * 1024, 100);
    assert_eq!(sustained.target_depth(), 4);

    // W2..W6 (5 consecutive degraded windows): throughput well below W1 baseline and sojourn
    // elevated (> 135% initially, then flat at 210 ms which is still > 120% of 100 ms baseline).
    for (window_idx, sojourn_ms) in [(2usize, 220u64), (3, 210), (4, 215), (5, 210), (6, 205)] {
        record_window(&sustained, 4, 8, 128 * 1024, sojourn_ms);
        assert_eq!(
            sustained.target_depth(),
            4,
            "plateau guard must hold depth at 4 across sustained degradation window W{window_idx}"
        );
    }

    // W7 (6th consecutive non-congested plateau window == PLATEAU_PROBE_INTERVAL_WINDOWS):
    // issues ONE small +1 probe (4 -> 5) while keeping the healthy baseline intact.
    record_window(&sustained, 4, 8, 128 * 1024, 205);
    assert_eq!(
        sustained.target_depth(),
        5,
        "after 6 non-congested plateau windows, controller must issue a single +1 probe (4 -> 5)"
    );

    // W8..W12 at cur=5 (5 held windows after first probe): stays held at 5 until W13.
    for window_idx in 8usize..=12 {
        record_window(&sustained, 5, 8, 128 * 1024, 205);
        assert_eq!(
            sustained.target_depth(),
            5,
            "after 1st +1 probe without recovery, must hold at 5 across W{window_idx} (exact 6-window cadence)"
        );
    }

    // W13 (exact 6th window after W7 probe): 2nd +1 probe (5 -> 6).
    record_window(&sustained, 5, 8, 128 * 1024, 205);
    assert_eq!(
        sustained.target_depth(),
        6,
        "2nd plateau probe must fire exactly 6 windows after W7 on W13 (5 -> 6)"
    );

    // W14..W18 at cur=6 (5 held windows after 2nd probe): stays held at 6 until W19.
    for window_idx in 14usize..=18 {
        record_window(&sustained, 6, 8, 128 * 1024, 205);
        assert_eq!(
            sustained.target_depth(),
            6,
            "after 2nd +1 probe without recovery, must hold at 6 across W{window_idx} (exact 6-window cadence)"
        );
    }

    // W19 (exact 6th window after W13 probe): 3rd +1 probe (6 -> 7).
    record_window(&sustained, 6, 8, 128 * 1024, 205);
    assert_eq!(
        sustained.target_depth(),
        7,
        "3rd plateau probe must fire exactly 6 windows after W13 on W19 (6 -> 7)"
    );

    // 3. Recovery against the saved healthy baseline exits plateau and resumes normal scaling.
    let recovering = AdaptivePipelineController::new(2, true, 12);
    // W1 healthy at base=2: ramps 2 -> 4 (baseline sojourn = 100 ms).
    record_window(&recovering, 4, 4, 512 * 1024, 100);
    assert_eq!(recovering.target_depth(), 4);

    // W2..W3 degraded: enters and stays in plateau at 4.
    record_window(&recovering, 4, 8, 128 * 1024, 220);
    assert_eq!(recovering.target_depth(), 4);
    record_window(&recovering, 4, 8, 128 * 1024, 210);
    assert_eq!(recovering.target_depth(), 4);

    // W4 partial recovery: throughput >= baseline, but sojourn 180 ms (> 120% of 100 ms baseline)
    // must NOT exit plateau yet.
    record_window(&recovering, 4, 2, 2 * 1024 * 1024, 180);
    assert_eq!(
        recovering.target_depth(),
        4,
        "elevated sojourn (> 120% of healthy baseline) must keep controller in plateau"
    );

    // W5 full recovery: throughput >= baseline AND sojourn 115 ms (<= 120% of 100 ms baseline)
    // exits plateau and ramps normally (4 -> 6 with 30 ms first-byte RTT).
    record_window(&recovering, 4, 2, 2 * 1024 * 1024, 115);
    assert_eq!(
        recovering.target_depth(),
        6,
        "full throughput + sojourn recovery must exit plateau and resume normal +2 scaling"
    );

    // W6 healthy at cur=6 (eval_threshold=6): continues normal scaling (6 -> 8).
    record_window(&recovering, 6, 2, 2 * 1024 * 1024, 115);
    assert_eq!(
        recovering.target_depth(),
        8,
        "normal scaling must continue on subsequent healthy windows after leaving plateau"
    );
}

#[test]
fn high_rtt_slow_and_congested_links_respect_2s_ramp_cap_and_4s_shed_back() {
    // 1. Slow high-RTT link (150 ms first-byte RTT, 2.2 s sojourn >= MAX_RAMP_TURNAROUND_US)
    //    must never trigger BDP fast-start and must remain at base_depth=2.
    let slow_high_rtt = AdaptivePipelineController::new(2, true, 12);
    for _ in 0..64 {
        slow_high_rtt.record_command_sample(crate::pool::CommandMetricsSample {
            batch_len: 1,
            wire_bytes: 768 * 1024,
            sojourn: Duration::from_millis(2_200),
            service_time: Some(Duration::from_millis(2_200)),
            first_byte_rtt: Some(Duration::from_millis(150)),
            active_workers: 8,
            queue_has_backlog: true,
        });
    }
    assert_eq!(
        slow_high_rtt.target_depth(),
        2,
        "2 s sojourn ramp cap must hold depth at base=2 even on 150 ms high-RTT link"
    );

    // 2. High-RTT link that fast-started to depth 12 must shed back 12 -> 6 -> 3 -> 2 once
    //    congestion pushes turnaround >= 4 s (CONGESTED_TURNAROUND_US).
    let congested = AdaptivePipelineController::new(2, true, 12);
    for _ in 0..64 {
        congested.record_command_sample(crate::pool::CommandMetricsSample {
            batch_len: 1,
            wire_bytes: 768 * 1024,
            sojourn: Duration::from_millis(162),
            service_time: Some(Duration::from_millis(12)),
            first_byte_rtt: Some(Duration::from_millis(150)),
            active_workers: 1,
            queue_has_backlog: true,
        });
    }
    assert_eq!(congested.target_depth(), 12);

    let mut shed_steps = vec![congested.target_depth()];
    for _ in 0..64 {
        congested.record_command_sample(crate::pool::CommandMetricsSample {
            batch_len: 1,
            wire_bytes: 768 * 1024,
            sojourn: Duration::from_millis(4_500),
            service_time: Some(Duration::from_millis(4_500)),
            first_byte_rtt: Some(Duration::from_millis(150)),
            active_workers: 1,
            queue_has_backlog: true,
        });
        let d = congested.target_depth();
        if *shed_steps.last().unwrap() != d {
            shed_steps.push(d);
        }
    }
    assert_eq!(
        shed_steps,
        vec![12, 6, 3, 2],
        "congested 4.5 s turnaround on 150 ms RTT link must shed depth 12 -> 6 -> 3 -> 2"
    );
}
