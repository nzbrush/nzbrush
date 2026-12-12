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
            // Each step must be smooth (+1 or +2) and monotonic during healthy ramp.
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

    // Still in cooldown for first few batches (< 8 articles and < 40ms).
    for _ in 0..4 {
        ctrl.record_batch_success(1, 512 * 1024, Duration::from_millis(10), true);
    }
    assert_eq!(
        ctrl.target_depth(),
        6,
        "must hold backed-off depth during cooldown"
    );

    // Once cooldown threshold clears, upward probing resumes.
    for _ in 0..30 {
        ctrl.record_batch_success(1, 512 * 1024, Duration::from_millis(10), true);
    }
    assert!(ctrl.target_depth() > 6);

    // Repeated errors floor safely at 1.
    for _ in 0..6 {
        ctrl.record_error_or_timeout();
    }
    assert_eq!(ctrl.target_depth(), 1);

    // 5. `update_config` refreshes `base_depth`, `adaptive_pipeline`, and `max_pipeline_depth`
    //    (clamping explicit `max_pipeline_depth > 0` to `1..=64` and capping `base_depth` to it).
    ctrl.update_config(4, true, 100);
    assert_eq!(ctrl.base_depth(), 4);
    assert_eq!(ctrl.max_depth(), 64);
    assert_eq!(ctrl.target_depth(), 4);
    assert_eq!(ctrl.effective_depth(true), 2); // `4.min(2) == 2`

    ctrl.update_config(1, true, 6);
    assert_eq!(ctrl.base_depth(), 1);
    assert_eq!(ctrl.max_depth(), 6);
    assert_eq!(ctrl.effective_depth(true), 1); // `1.min(2) == 1`

    // Explicit `max_pipeline_depth` below `base_depth` acts as a hard upper bound in both modes.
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
    // P3-02 regression: when `base_depth = 2` backs off to `1` after a transient error/timeout,
    // turning on downstream disk backpressure must never raise effective depth from `1` back to `2`.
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

    // Same guarantee when `base_depth = 4` backs off across multiple errors (`4 -> 2 -> 1`).
    let ctrl4 = AdaptivePipelineController::new(4, true, 12);
    ctrl4.record_error_or_timeout();
    assert_eq!(ctrl4.target_depth(), 2);
    assert_eq!(ctrl4.effective_depth(true), 2);
    ctrl4.record_error_or_timeout();
    assert_eq!(ctrl4.target_depth(), 1);
    assert_eq!(ctrl4.effective_depth(true), 1);

    // End-to-end pool integration check via `ProviderPool::pipeline_depth_for`.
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

        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
            .ok()
            .unwrap();
        st.proc_delay = Duration::from_millis(6);
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

        let mut srv_cfg = make_server_cfg("adapt_srv", port, 0, 1, 2);
        srv_cfg.adaptive_pipeline = true;
        srv_cfg.max_pipeline_depth = 0; // auto ceiling 12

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

        let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(count + 8);
        let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(count + 8);
        for (i, mid) in ids.iter().enumerate() {
            work_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: i,
                        message_id: mid.clone(),
                        expected_bytes: 640,
                    },
                    group: None,
                    excluded_servers: Vec::new(),
                })
                .await
                .unwrap();
        }
        drop(work_tx);

        let opts = FetchStreamOptions {
            decode_yenc,
            ..Default::default()
        };
        let stream_task = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move {
                pool.fetch_stream_dynamic(work_rx, opts, res_tx, StreamControl::new())
                    .await
            }
        });

        let mut got = HashMap::new();
        while let Some(res) = res_rx.recv().await {
            if decode_yenc {
                let frame = res.decoded.expect("inline yenc frame").expect("valid yenc");
                got.insert(res.id, frame.data);
            } else {
                got.insert(res.id, res.outcome.expect("raw body"));
            }
        }
        let summary = stream_task.await.unwrap();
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
        srv.abort();
    }
}

#[tokio::test]
async fn adaptive_pipeline_backs_off_immediately_on_transient_error_without_losing_articles() {
    let count = 72usize;
    let mut bodies = HashMap::new();
    let ids: Vec<String> = (0..count).map(|i| format!("<bo_{i}@test>")).collect();
    for (i, mid) in ids.iter().enumerate() {
        bodies.insert(
            mid.clone(),
            format!("backoff-payload-{i:04}\r\n").into_bytes(),
        );
    }

    let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
        .ok()
        .unwrap();
    st.proc_delay = Duration::from_millis(6);
    // Inject a transient 503 mid-stream after pipeline depth has already ramped up!
    st.actions.insert(
        ids[44].clone(),
        MockAction::StatusOnce {
            code: 503,
            msg: "Backend overloaded".into(),
            remaining: Arc::new(AtomicUsize::new(1)),
        },
    );
    let st = Arc::new(st);
    let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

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
    // Keep post-error cooldown active across the remaining 28 articles so we can assert
    // backed-off depth deterministically at stream end.
    provider
        .adaptive_pipeline_controller()
        .set_cooldown_policy(Duration::from_secs(10), 100);

    let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(count + 8);
    let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(count + 8);
    for (i, mid) in ids.iter().enumerate() {
        work_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: i,
                    message_id: mid.clone(),
                    expected_bytes: 64,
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
                FetchStreamOptions::default(),
                res_tx,
                StreamControl::new(),
            )
            .await
        }
    });

    let mut got = HashMap::new();
    while let Some(res) = res_rx.recv().await {
        let body = res.outcome.expect("transient 503 must retry and succeed");
        assert!(
            got.insert(res.id, body).is_none(),
            "duplicate emission for article {}",
            res.id
        );
    }
    let summary = stream_task.await.unwrap();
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
    srv.abort();
}

#[tokio::test]
async fn adaptive_pipeline_clamps_under_downstream_backpressure_and_stays_pinned_when_disabled() {
    // Part A: Live shrink under `set_downstream_backpressure(true)` while commands are in flight
    // drains all in-flight replies in order without dropping a single command, then clamps wire depth to 2.
    {
        let count = 64usize;
        let mut bodies = HashMap::new();
        let ids: Vec<String> = (0..count).map(|i| format!("<bp_{i}@test>")).collect();
        for (i, mid) in ids.iter().enumerate() {
            bodies.insert(mid.clone(), format!("bp-body-{i:04}\r\n").into_bytes());
        }

        let arrived = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
            .ok()
            .unwrap();
        st.proc_delay = Duration::from_millis(6);
        st.actions.insert(
            ids[36].clone(),
            MockAction::HoldUntil {
                arrived: Arc::clone(&arrived),
                release: Arc::clone(&release),
            },
        );
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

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

        let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(count + 8);
        let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(count + 8);
        for (i, mid) in ids.iter().enumerate() {
            work_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: i,
                        message_id: mid.clone(),
                        expected_bytes: 64,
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
                    FetchStreamOptions::default(),
                    res_tx,
                    StreamControl::new(),
                )
                .await
            }
        });

        tokio::time::timeout(Duration::from_secs(5), arrived.notified())
            .await
            .expect("article 36 must arrive at mock server");

        // Pipeline has already ramped above 2; activate downstream backpressure while >= 4 commands
        // are already in flight on the socket!
        let ramped = provider.adaptive_pipeline_controller().target_depth();
        assert!(
            ramped >= 5,
            "expected ramped depth >= 5 before hold, got {ramped}"
        );
        pool.set_downstream_backpressure(true);
        assert!(pool.is_downstream_backpressured());
        assert_eq!(pool.pipeline_depth_for(&provider), 2);

        release.notify_waiters();

        let mut got = HashMap::new();
        while let Some(res) = res_rx.recv().await {
            got.insert(res.id, res.outcome.unwrap());
        }
        let summary = stream_task.await.unwrap();
        assert!(summary.cancelled_items.is_empty());
        assert_eq!(
            got.len(),
            count,
            "shrinking target_depth must never drop in-flight commands"
        );
        for (i, mid) in ids.iter().enumerate() {
            assert_eq!(&got[&i], &bodies[mid]);
        }

        // Tail commands sent after draining the pre-backpressure burst must stay clamped to depth <= 2
        // (`in_flight_on_arrival <= 1`).
        let arrivals = st.in_flight_on_arrival.lock().clone();
        let tail = &arrivals[count - 12..];
        assert!(
            tail.iter().all(|&inflight| inflight <= 1),
            "tail arrivals under downstream backpressure must clamp to depth <= 2 (in_flight <= 1), got tail={tail:?}"
        );

        pool.set_downstream_backpressure(false);
        assert!(!pool.is_downstream_backpressured());
        assert_eq!(pool.pipeline_depth_for(&provider), ramped);
        srv.abort();
    }

    // Part B: `adaptive_pipeline = false` stays strictly pinned on wire even with RTT + backlog.
    {
        let count = 40usize;
        let mut bodies = HashMap::new();
        let ids: Vec<String> = (0..count).map(|i| format!("<pin_{i}@test>")).collect();
        for (i, mid) in ids.iter().enumerate() {
            bodies.insert(mid.clone(), format!("pin-body-{i:04}\r\n").into_bytes());
        }

        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
            .ok()
            .unwrap();
        st.proc_delay = Duration::from_millis(6);
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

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

        let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(count + 4);
        let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(count + 4);
        for (i, mid) in ids.iter().enumerate() {
            work_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: i,
                        message_id: mid.clone(),
                        expected_bytes: 64,
                    },
                    group: None,
                    excluded_servers: Vec::new(),
                })
                .await
                .unwrap();
        }
        drop(work_tx);

        let summary = pool
            .fetch_stream_dynamic(
                work_rx,
                FetchStreamOptions::default(),
                res_tx,
                StreamControl::new(),
            )
            .await;
        assert!(summary.cancelled_items.is_empty());

        let mut got = 0usize;
        while let Some(res) = res_rx.recv().await {
            assert!(res.outcome.is_ok());
            got += 1;
        }
        assert_eq!(got, count);
        assert_eq!(provider.adaptive_pipeline_controller().target_depth(), 2);
        let arrivals = st.in_flight_on_arrival.lock().clone();
        assert!(
            arrivals.iter().all(|&inflight| inflight <= 1),
            "adaptive_pipeline=false with depth=2 must never have >1 prior command in flight, got {arrivals:?}"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn explicit_max_pipeline_depth_below_base_caps_wire_burst_and_live_update_config() {
    // P3-01 wire-level regression: when base `articles_per_request = 4` (and pool default = 4)
    // is paired with an explicit lower `max_pipeline_depth` (`1` or `2`), the mock server holding
    // the response to the first `BODY` command must observe an exact pipelined burst equal to
    // `max_pipeline_depth` (both `adaptive_pipeline = true` and `adaptive_pipeline = false`).
    for (max_cap, adaptive_pipeline) in [(1usize, false), (1, true), (2, false), (2, true)] {
        let count = 12usize;
        let mut bodies = HashMap::new();
        let ids: Vec<String> = (0..count)
            .map(|i| format!("<p3_01_cap{max_cap}_ad{adaptive_pipeline}_{i}@test>"))
            .collect();
        for (i, mid) in ids.iter().enumerate() {
            bodies.insert(
                mid.clone(),
                format!("cap-payload-{max_cap}-{i:04}\r\n").into_bytes(),
            );
        }

        let arrived = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let arrived_fut = arrived.notified();
        tokio::pin!(arrived_fut);
        arrived_fut.as_mut().enable();

        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
            .ok()
            .unwrap();
        st.proc_delay = Duration::from_millis(6);
        st.actions.insert(
            ids[0].clone(),
            MockAction::HoldUntil {
                arrived: Arc::clone(&arrived),
                release: Arc::clone(&release),
            },
        );
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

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

        let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(count + 4);
        let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(count + 4);
        for (i, mid) in ids.iter().enumerate() {
            work_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: i,
                        message_id: mid.clone(),
                        expected_bytes: 64,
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
                    FetchStreamOptions::default(),
                    res_tx,
                    StreamControl::new(),
                )
                .await
            }
        });

        tokio::time::timeout(Duration::from_secs(5), arrived_fut)
            .await
            .expect("first BODY command must arrive at mock server");

        let wait_deadline = Instant::now() + Duration::from_secs(1);
        while st.in_flight_on_arrival.lock().len() < max_cap && Instant::now() < wait_deadline {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        // Keep first response held briefly so any erroneously pipelined extra commands would arrive.
        tokio::time::sleep(Duration::from_millis(25)).await;

        let initial_burst = st.in_flight_on_arrival.lock().clone();
        let expected_priors: Vec<usize> = (0..max_cap).collect();
        assert_eq!(
            initial_burst, expected_priors,
            "expected exact initial wire burst == {max_cap} before first response (adaptive={adaptive_pipeline}), got {initial_burst:?}"
        );

        release.notify_one();

        let mut got = HashMap::new();
        while let Some(res) = res_rx.recv().await {
            got.insert(res.id, res.outcome.expect("article fetch must succeed"));
        }
        let summary = stream_task.await.unwrap();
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
        srv.abort();
    }

    // Live `update_config` / `upsert_server` lower cap: start at `(base=4, max=8, adaptive=true)`
    // so initial burst is 4 and adaptive depth ramps >= 4, then live-cap `max_pipeline_depth = 1`
    // while keeping `articles_per_request = Some(4)` and verify wire depth clamps down to `1`.
    {
        let count = 36usize;
        let mut bodies = HashMap::new();
        let ids: Vec<String> = (0..count)
            .map(|i| format!("<p3_01_live_{i}@test>"))
            .collect();
        for (i, mid) in ids.iter().enumerate() {
            bodies.insert(mid.clone(), format!("live-cap-{i:04}\r\n").into_bytes());
        }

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

        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
            .ok()
            .unwrap();
        st.proc_delay = Duration::from_millis(6);
        st.actions.insert(
            ids[0].clone(),
            MockAction::HoldUntil {
                arrived: Arc::clone(&arrived0),
                release: Arc::clone(&release0),
            },
        );
        st.actions.insert(
            ids[16].clone(),
            MockAction::HoldUntil {
                arrived: Arc::clone(&arrived16),
                release: Arc::clone(&release16),
            },
        );
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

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

        let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(count + 4);
        let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(count + 4);
        for (i, mid) in ids.iter().enumerate() {
            work_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: i,
                        message_id: mid.clone(),
                        expected_bytes: 64,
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
                    FetchStreamOptions::default(),
                    res_tx,
                    StreamControl::new(),
                )
                .await
            }
        });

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

        // Apply live lower cap `max_pipeline_depth = 1` while `articles_per_request` remains `4`.
        let mut capped_cfg = srv_cfg;
        capped_cfg.max_pipeline_depth = 1;
        pool.upsert_server(capped_cfg);
        assert_eq!(provider.adaptive_pipeline_controller().base_depth(), 1);
        assert_eq!(provider.adaptive_pipeline_controller().max_depth(), 1);
        assert_eq!(provider.adaptive_pipeline_controller().target_depth(), 1);
        assert_eq!(pool.pipeline_depth_for(&provider), 1);

        release16.notify_one();

        let mut got = HashMap::new();
        while let Some(res) = res_rx.recv().await {
            got.insert(res.id, res.outcome.expect("article fetch must succeed"));
        }
        let summary = stream_task.await.unwrap();
        assert!(summary.cancelled_items.is_empty());
        assert_eq!(got.len(), count);

        let all_arrivals = st.in_flight_on_arrival.lock().clone();
        assert_eq!(all_arrivals.len(), count);
        let tail = &all_arrivals[count - 10..];
        assert!(
            tail.iter().all(|&prior| prior == 0),
            "tail commands after live max_pipeline_depth=1 cap must have 0 prior commands in flight, got tail={tail:?}"
        );
        srv.abort();
    }
}
