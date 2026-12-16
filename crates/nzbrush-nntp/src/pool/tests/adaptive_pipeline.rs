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

    std::thread::sleep(Duration::from_millis(10));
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
        |i| format!("telemetry-payload-{i:04}\r\n"),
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
    tokio::time::sleep(Duration::from_millis(30)).await;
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
        tokio::time::sleep(Duration::from_millis(20)).await;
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
    tokio::time::sleep(Duration::from_millis(560)).await;
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(20)).await;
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
    use crate::pool::dynamic_stream::FairShareWake;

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
            let deadline = Instant::now() + Duration::from_secs(3);
            while st.active_sessions.load(Ordering::Relaxed) < 4 && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(5)).await;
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
    use crate::pool::dynamic_stream::FairShareWake;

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
    let deadline = Instant::now() + Duration::from_secs(3);
    while st.active_sessions.load(Ordering::Relaxed) < 4 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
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
    let deadline = Instant::now() + Duration::from_secs(3);
    while st.active_sessions.load(Ordering::Relaxed) < 2 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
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

    tokio::time::sleep(Duration::from_millis(20)).await;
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
    use crate::pool::dynamic_stream::pop_or_wait_dynamic_work;
    use crate::pool::slots::DynamicGroupNotify;

    let provider = ProviderRuntime::new(make_server_cfg("starve_cancel_srv", 119, 0, 1, 2), None);
    let stream_tel = StreamPipelineTelemetry::new(0);
    let shared = Arc::new(Mutex::new(make_test_group_state(
        &["starve_cancel_srv"],
        &[true],
        &[1],
    )));
    let work_notify = Arc::new(DynamicGroupNotify::new());
    let control = StreamControl::new();
    let internal_stop = AtomicBool::new(false);
    let feeder_done = AtomicBool::new(false);

    let cancelled = tokio::select! {
        biased;
        _ = tokio::time::sleep(Duration::from_millis(35)) => true,
        _ = pop_or_wait_dynamic_work(
            &provider,
            true,
            true,
            Some(&stream_tel),
            &shared,
            0,
            &work_notify,
            &control,
            &internal_stop,
            &feeder_done,
        ) => false,
    };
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
    tokio::time::sleep(Duration::from_millis(60)).await;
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
