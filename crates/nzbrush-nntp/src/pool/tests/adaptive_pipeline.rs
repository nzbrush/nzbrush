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
    //    (clamping `max_pipeline_depth` to `base_depth..=64`).
    ctrl.update_config(4, true, 100);
    assert_eq!(ctrl.base_depth(), 4);
    assert_eq!(ctrl.max_depth(), 64);
    assert_eq!(ctrl.target_depth(), 4);
    assert_eq!(ctrl.effective_depth(true), 2); // `4.min(2) == 2`

    ctrl.update_config(1, true, 6);
    assert_eq!(ctrl.base_depth(), 1);
    assert_eq!(ctrl.max_depth(), 6);
    assert_eq!(ctrl.effective_depth(true), 1); // `1.min(2) == 1`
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
