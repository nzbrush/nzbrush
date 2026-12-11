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
        let yenc = encode_test_yenc(&payload, &format!("good{i}.bin"));
        prio0_bodies.insert(mid, yenc);
        expected_payloads.insert(i, payload);
    }

    // prio0 has all good articles, 430 on target; small delay keeps its sole connection saturated.
    let mut st0 = Arc::try_unwrap(MockServerState::new(prio0_bodies))
        .ok()
        .unwrap();
    st0.proc_delay = Duration::from_millis(5);
    let st0 = Arc::new(st0);
    let (port0, srv0) = spawn_mock_nntp(Arc::clone(&st0)).await;

    // prio1 returns 430 on target.
    let st1 = MockServerState::new(HashMap::new());
    let (port1, srv1) = spawn_mock_nntp(Arc::clone(&st1)).await;

    // prio2 returns `222` + 2-byte corrupt body (`\r\n`) on target.
    let mut prio2_bodies = HashMap::new();
    prio2_bodies.insert(target_mid.clone(), b"\r\n".to_vec());
    let st2 = MockServerState::new(prio2_bodies);
    let (port2, srv2) = spawn_mock_nntp(Arc::clone(&st2)).await;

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

    let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(32);
    let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(32);

    // Keep `work_tx` OPEN until all expected results arrive (proving zero dependency on
    // `feeder_done` to deliver failover or terminal results).
    for i in 1..=good_count {
        if i == 3 {
            work_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: target_id,
                        message_id: target_mid.clone(),
                        expected_bytes: 128,
                    },
                    group: None,
                    excluded_servers: Vec::new(),
                })
                .await
                .unwrap();
        }
        work_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: i,
                    message_id: format!("<good-p0-{i}@test>"),
                    expected_bytes: 128,
                },
                group: None,
                excluded_servers: Vec::new(),
            })
            .await
            .unwrap();
    }

    let opts = FetchStreamOptions {
        decode_yenc: true,
        ..FetchStreamOptions::default()
    };
    let stream_task = tokio::spawn({
        let pool = Arc::clone(&pool);
        async move {
            pool.fetch_stream_dynamic(work_rx, opts, res_tx, StreamControl::new())
                .await
        }
    });

    let mut good_seen = HashSet::new();
    let mut target_result: Option<FetchWorkResult> = None;

    tokio::time::timeout(Duration::from_secs(5), async {
        while good_seen.len() < good_count || target_result.is_none() {
            let res = res_rx
                .recv()
                .await
                .expect("result channel closed before all items arrived");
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
    })
    .await
    .expect("dynamic stream must deliver all items with work_tx still open");

    drop(work_tx);
    assert!(
        tokio::time::timeout(Duration::from_secs(5), res_rx.recv())
            .await
            .expect("result channel must close promptly after work_tx drop")
            .is_none(),
        "no unexpected duplicate results after work_tx drop"
    );

    let summary = tokio::time::timeout(Duration::from_secs(5), stream_task)
        .await
        .expect("stream task must finish promptly")
        .unwrap();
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
        Some(1),
        "prio0 must be asked only once for target"
    );
    assert_eq!(
        st1.requests_per_id.lock().get(&target_mid).copied(),
        Some(1),
        "prio1 must be asked only once for target"
    );
    assert_eq!(
        st2.requests_per_id.lock().get(&target_mid).copied(),
        Some(1),
        "prio2 must be asked only once for target"
    );

    let stats = pool.all_stats();
    let prio2_stats = stats
        .iter()
        .find(|s| s.server_name == "prio2")
        .expect("prio2 stats must exist");
    assert_eq!(prio2_stats.articles_failed, 1);
    assert_eq!(prio2_stats.articles_success, 0);

    srv0.abort();
    srv1.abort();
    srv2.abort();
}

#[tokio::test]
async fn test_dynamic_stream_inline_corrupt_primary_fails_over_to_backup() {
    let good_count = 12usize;
    let target_id = 0usize;
    let target_mid = "<corrupt-primary-target@test>".to_string();
    let target_payload = b"valid-recovered-from-backup-payload".to_vec();

    // prio0 has corrupt yEnc (bad pcrc32 / invalid header) on target, valid yEnc on good articles.
    let mut prio0_bodies = HashMap::new();
    let mut expected_payloads = HashMap::new();
    prio0_bodies.insert(
        target_mid.clone(),
        b"=ybegin line=128 size=4 name=bad.bin\r\nabcd\r\n=yend size=4 crc32=deadbeef\r\n".to_vec(),
    );
    for i in 1..=good_count {
        let mid = format!("<p0-good-{i}@test>");
        let payload = format!("p0-good-payload-{i:04}").into_bytes();
        prio0_bodies.insert(mid, encode_test_yenc(&payload, &format!("p0_{i}.bin")));
        expected_payloads.insert(i, payload);
    }

    let mut st0 = Arc::try_unwrap(MockServerState::new(prio0_bodies))
        .ok()
        .unwrap();
    st0.proc_delay = Duration::from_millis(5);
    let st0 = Arc::new(st0);
    let (port0, srv0) = spawn_mock_nntp(Arc::clone(&st0)).await;

    // prio1 serves valid yEnc on target.
    let mut prio1_bodies = HashMap::new();
    prio1_bodies.insert(
        target_mid.clone(),
        encode_test_yenc(&target_payload, "target.bin"),
    );
    let st1 = MockServerState::new(prio1_bodies);
    let (port1, srv1) = spawn_mock_nntp(Arc::clone(&st1)).await;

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

    let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(32);
    let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(32);

    for i in 1..=good_count {
        if i == 2 {
            work_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: target_id,
                        message_id: target_mid.clone(),
                        expected_bytes: target_payload.len(),
                    },
                    group: None,
                    excluded_servers: Vec::new(),
                })
                .await
                .unwrap();
        }
        work_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: i,
                    message_id: format!("<p0-good-{i}@test>"),
                    expected_bytes: 128,
                },
                group: None,
                excluded_servers: Vec::new(),
            })
            .await
            .unwrap();
    }

    let opts = FetchStreamOptions {
        decode_yenc: true,
        ..FetchStreamOptions::default()
    };
    let stream_task = tokio::spawn({
        let pool = Arc::clone(&pool);
        async move {
            pool.fetch_stream_dynamic(work_rx, opts, res_tx, StreamControl::new())
                .await
        }
    });

    let mut good_seen = HashSet::new();
    let mut target_result: Option<FetchWorkResult> = None;

    tokio::time::timeout(Duration::from_secs(5), async {
        while good_seen.len() < good_count || target_result.is_none() {
            let res = res_rx
                .recv()
                .await
                .expect("result channel closed before all items arrived");
            if res.id == target_id {
                target_result = Some(res);
            } else {
                assert_eq!(res.provider_id, "prio0");
                assert!(res.outcome.is_ok());
                let frame = res.decoded.unwrap().unwrap();
                assert_eq!(frame.data, expected_payloads[&res.id]);
                good_seen.insert(res.id);
            }
        }
    })
    .await
    .expect("corrupt primary failover must complete promptly with work_tx still open");

    drop(work_tx);
    assert!(
        tokio::time::timeout(Duration::from_secs(5), res_rx.recv())
            .await
            .expect("result channel must close promptly after work_tx drop")
            .is_none(),
        "no unexpected duplicate results after work_tx drop"
    );

    let summary = tokio::time::timeout(Duration::from_secs(5), stream_task)
        .await
        .expect("stream task must finish promptly")
        .unwrap();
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

    // prio0 connection stayed healthy and synchronized across the corrupt article!
    assert_eq!(st0.connections_accepted.load(Ordering::SeqCst), 1);

    let stats = pool.all_stats();
    let prio0_stats = stats
        .iter()
        .find(|s| s.server_name == "prio0")
        .expect("prio0 stats must exist");
    assert_eq!(prio0_stats.articles_failed, 1);
    assert_eq!(prio0_stats.articles_success, good_count as u64);

    srv0.abort();
    srv1.abort();
}

#[tokio::test]
async fn test_dynamic_stream_per_item_excluded_servers_and_exhausted_does_not_abort_stream() {
    let mut prio0_bodies = HashMap::new();
    prio0_bodies.insert("<excl-a@test>".to_string(), b"from-p0-a\r\n".to_vec());
    prio0_bodies.insert("<excl-b@test>".to_string(), b"from-p0-b\r\n".to_vec());
    prio0_bodies.insert("<excl-c@test>".to_string(), b"from-p0-c\r\n".to_vec());
    let st0 = MockServerState::new(prio0_bodies);
    let (port0, srv0) = spawn_mock_nntp(Arc::clone(&st0)).await;

    let mut prio1_bodies = HashMap::new();
    prio1_bodies.insert("<excl-a@test>".to_string(), b"from-p1-a\r\n".to_vec());
    prio1_bodies.insert("<excl-b@test>".to_string(), b"from-p1-b\r\n".to_vec());
    prio1_bodies.insert("<excl-c@test>".to_string(), b"from-p1-c\r\n".to_vec());
    let st1 = MockServerState::new(prio1_bodies);
    let (port1, srv1) = spawn_mock_nntp(Arc::clone(&st1)).await;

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

    let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(8);
    let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(8);

    // Item A: excludes prio0 -> routed directly to prio1.
    work_tx
        .send(DynamicWorkItem {
            item: FetchWorkItem {
                id: 0,
                message_id: "<excl-a@test>".into(),
                expected_bytes: 0,
            },
            group: None,
            excluded_servers: vec!["prio0".into()],
        })
        .await
        .unwrap();
    // Item B: excludes prio0 and prio1 -> emits terminal ArticleNotFound without stopping stream.
    work_tx
        .send(DynamicWorkItem {
            item: FetchWorkItem {
                id: 1,
                message_id: "<excl-b@test>".into(),
                expected_bytes: 0,
            },
            group: None,
            excluded_servers: vec!["prio0".into(), "prio1".into()],
        })
        .await
        .unwrap();
    // Item C: no exclusions -> succeeds on prio0 even though Item B exhausted all providers!
    work_tx
        .send(DynamicWorkItem {
            item: FetchWorkItem {
                id: 2,
                message_id: "<excl-c@test>".into(),
                expected_bytes: 0,
            },
            group: None,
            excluded_servers: Vec::new(),
        })
        .await
        .unwrap();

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

    let mut results = HashMap::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while results.len() < 3 {
            let res = res_rx
                .recv()
                .await
                .expect("result channel closed before all 3 items arrived");
            results.insert(res.id, res);
        }
    })
    .await
    .expect("stream with per-item exclusions must deliver all results with work_tx still open");

    drop(work_tx);
    assert!(
        tokio::time::timeout(Duration::from_secs(5), res_rx.recv())
            .await
            .expect("result channel must close promptly after work_tx drop")
            .is_none(),
        "no unexpected duplicate results after work_tx drop"
    );

    let summary = tokio::time::timeout(Duration::from_secs(5), stream_task)
        .await
        .expect("stream task must finish promptly")
        .unwrap();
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

    // Verify excluded providers were never queried for excluded items.
    assert!(!st0.requests_per_id.lock().contains_key("<excl-a@test>"));
    assert!(!st0.requests_per_id.lock().contains_key("<excl-b@test>"));
    assert!(!st1.requests_per_id.lock().contains_key("<excl-b@test>"));

    srv0.abort();
    srv1.abort();
}

#[tokio::test]
async fn test_batch_and_stat_preempt_saturated_dynamic_stream() {
    let bg_count = 60usize;
    let mut bodies = HashMap::new();
    for i in 0..bg_count {
        bodies.insert(
            format!("<sat-bg-{i}@test>"),
            format!("sat-bg-body-{i}\r\n").into_bytes(),
        );
    }
    bodies.insert("<stat-hit@test>".to_string(), b"stat-hit-body\r\n".to_vec());
    bodies.insert(
        "<batch-preempt@test>".to_string(),
        b"batch-preempt-body\r\n".to_vec(),
    );

    let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
        .ok()
        .unwrap();
    st.proc_delay = Duration::from_millis(20);
    let st = Arc::new(st);
    let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    // Single connection (cap = 1) saturated by a normal-priority dynamic stream.
    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("prio0", port, 0, 1, 2)],
        ProxyConfig::default(),
        2,
        2,
        0,
        &[],
    ));

    let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(bg_count + 4);
    let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(bg_count + 4);
    for i in 0..bg_count {
        work_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: i,
                    message_id: format!("<sat-bg-{i}@test>"),
                    expected_bytes: 0,
                },
                group: None,
                excluded_servers: Vec::new(),
            })
            .await
            .unwrap();
    }

    let bg_done = Arc::new(AtomicUsize::new(0));
    let bg_done_consumer = Arc::clone(&bg_done);
    let bg_stream = tokio::spawn({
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
    let bg_consumer = tokio::spawn(async move {
        let mut seen = HashSet::new();
        while let Some(res) = res_rx.recv().await {
            assert!(res.outcome.is_ok());
            seen.insert(res.id);
            bg_done_consumer.fetch_add(1, Ordering::SeqCst);
        }
        seen.len()
    });

    // Wait until the dynamic stream holds the sole connection and has delivered at least 2 items.
    tokio::time::timeout(Duration::from_secs(2), async {
        while bg_done.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("background stream must start promptly");

    // Preempt saturated stream with `stat_article` (hit & miss) and `fetch_batch`.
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

    // Both stat_article and fetch_batch must have completed well before the background stream finished.
    let done_after_preempt = bg_done.load(Ordering::SeqCst);
    assert!(
        done_after_preempt < bg_count,
        "stat/batch waited for entire background stream ({done_after_preempt}/{bg_count})"
    );

    // Background stream resumes and delivers ALL articles BEFORE `work_tx` is dropped!
    tokio::time::timeout(Duration::from_secs(5), async {
        while bg_done.load(Ordering::SeqCst) < bg_count {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("background stream must deliver all items while work_tx is still open");
    drop(work_tx);

    let total_bg = tokio::time::timeout(Duration::from_secs(5), bg_consumer)
        .await
        .expect("background consumer must complete")
        .unwrap();
    let bg_summary = tokio::time::timeout(Duration::from_secs(5), bg_stream)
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

    srv.abort();
}

#[tokio::test]
async fn test_dynamic_stream_transient_disconnect_after_provider_dies_does_not_strand_with_open_input(
) {
    let total_items = 8usize;
    let mut bodies = HashMap::new();
    for i in 0..total_items {
        bodies.insert(
            format!("<trans-dead-{i}@test>"),
            format!("backup-trans-dead-{i}\r\n").into_bytes(),
        );
    }

    // prio0 (2 conns, auth enabled):
    // - Conn #0 authenticates, receives BODY (holding `local_in_flight`), waits until Conn #1
    //   kills prio0 via `502 Authentication failed`, then abruptly disconnects mid-body (transient
    //   reconnectable error) while `st.alive_providers[0]` is already `false`.
    // - Conn #1 waits until Conn #0 has an in-flight BODY, then rejects auth with 502.
    let listener0 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port0 = listener0.local_addr().unwrap().port();
    let conn_seq = Arc::new(AtomicUsize::new(0));
    let body_arrived = Arc::new(Notify::new());
    let body_arrived_flag = Arc::new(AtomicBool::new(false));
    let auth_failed = Arc::new(Notify::new());
    let auth_failed_flag = Arc::new(AtomicBool::new(false));

    let srv0 = tokio::spawn({
        let conn_seq = Arc::clone(&conn_seq);
        let body_arrived = Arc::clone(&body_arrived);
        let body_arrived_flag = Arc::clone(&body_arrived_flag);
        let auth_failed = Arc::clone(&auth_failed);
        let auth_failed_flag = Arc::clone(&auth_failed_flag);
        async move {
            loop {
                let Ok((socket, _)) = listener0.accept().await else {
                    break;
                };
                let _ = socket.set_nodelay(true);
                let idx = conn_seq.fetch_add(1, Ordering::SeqCst);
                let body_arrived = Arc::clone(&body_arrived);
                let body_arrived_flag = Arc::clone(&body_arrived_flag);
                let auth_failed = Arc::clone(&auth_failed);
                let auth_failed_flag = Arc::clone(&auth_failed_flag);
                tokio::spawn(async move {
                    let (r, mut w) = socket.into_split();
                    if w.write_all(b"200 Mock prio0 ready\r\n").await.is_err() {
                        return;
                    }
                    let _ = w.flush().await;
                    let mut br = BufReader::new(r);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        match br.read_line(&mut line).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                        let trimmed = line.trim();
                        if trimmed.starts_with("AUTHINFO USER ") {
                            let _ = w.write_all(b"381 Password required\r\n").await;
                            let _ = w.flush().await;
                        } else if trimmed.starts_with("AUTHINFO PASS ") {
                            if idx == 0 {
                                let _ = w.write_all(b"281 Ok\r\n").await;
                                let _ = w.flush().await;
                            } else if idx == 1 {
                                loop {
                                    let notified = body_arrived.notified();
                                    tokio::pin!(notified);
                                    notified.as_mut().enable();
                                    if body_arrived_flag.load(Ordering::Acquire) {
                                        break;
                                    }
                                    notified.await;
                                }
                                let _ = w.write_all(b"502 Authentication failed\r\n").await;
                                let _ = w.flush().await;
                                auth_failed_flag.store(true, Ordering::Release);
                                auth_failed.notify_waiters();
                                break;
                            } else {
                                let _ = w.write_all(b"502 Authentication failed\r\n").await;
                                let _ = w.flush().await;
                                break;
                            }
                        } else if trimmed.starts_with("BODY ") {
                            body_arrived_flag.store(true, Ordering::Release);
                            body_arrived.notify_waiters();
                            loop {
                                let notified = auth_failed.notified();
                                tokio::pin!(notified);
                                notified.as_mut().enable();
                                if auth_failed_flag.load(Ordering::Acquire) {
                                    break;
                                }
                                notified.await;
                            }
                            // Allow Worker #1 to mark `alive_providers[0] = false` and sweep
                            // `st.queue`, then abruptly drop Conn #0 mid-body.
                            tokio::time::sleep(Duration::from_millis(25)).await;
                            break;
                        }
                    }
                });
            }
        }
    });

    let st_backup = MockServerState::new(bodies.clone());
    let (port_backup, srv_backup) = spawn_mock_nntp(Arc::clone(&st_backup)).await;

    let mut cfg_prio0 = make_server_cfg("prio0", port0, 0, 2, 2);
    cfg_prio0.username = "u".into();
    cfg_prio0.password = "p".into();
    let cfg_backup = make_server_cfg("backup", port_backup, 1, 2, 4);

    let pool = Arc::new(ProviderPool::new(
        vec![cfg_prio0, cfg_backup],
        ProxyConfig::default(),
        4,
        3,
        0,
        &[],
    ));

    let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(16);
    let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(16);
    for i in 0..total_items {
        work_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: i,
                    message_id: format!("<trans-dead-{i}@test>"),
                    expected_bytes: 0,
                },
                group: None,
                excluded_servers: Vec::new(),
            })
            .await
            .unwrap();
    }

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

    // Keep `work_tx` OPEN: all 8 items MUST arrive from backup without deadlocking!
    let mut got = HashMap::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while got.len() < total_items {
            let res = res_rx
                .recv()
                .await
                .expect("result channel closed before all items arrived");
            assert_eq!(res.provider_id, "backup");
            assert_eq!(
                res.outcome.as_ref().expect("backup delivery must succeed"),
                &bodies[&res.message_id]
            );
            got.insert(res.id, res);
        }
    })
    .await
    .expect("transient disconnect after provider death must not strand items with open work_tx");

    drop(work_tx);
    assert!(
        tokio::time::timeout(Duration::from_secs(5), res_rx.recv())
            .await
            .expect("result channel must close promptly after work_tx drop")
            .is_none(),
        "no unexpected duplicate results after work_tx drop"
    );

    let summary = tokio::time::timeout(Duration::from_secs(5), stream_task)
        .await
        .expect("stream task must finish promptly")
        .unwrap();
    assert!(summary.cancelled_items.is_empty());
    assert!(summary.auth_failure.is_none());
    assert!(summary.temporary_unavailable.is_none());

    srv0.abort();
    srv_backup.abort();
}

#[tokio::test]
async fn test_dynamic_stream_hp_preemption_after_provider_dies_does_not_strand_with_open_input() {
    let total_items = 10usize;
    let mut bodies = HashMap::new();
    for i in 0..total_items {
        bodies.insert(
            format!("<hp-dead-{i}@test>"),
            format!("backup-hp-dead-{i}\r\n").into_bytes(),
        );
    }

    // primary (priority 0, 3 conns, auth enabled):
    // - Test holds 2 of 3 permits externally (simulating another job) so only 1 worker connects
    //   at a time while sibling workers hold popped `to_send` items blocked in `acquire_permit()`.
    // - Exactly 1 connection gets `502 Authentication failed`, marking `alive_providers[0] = false`
    //   and releasing its permit.
    // - The 2nd worker acquires the freed permit, authenticates cleanly (since `auth_502_custom`
    //   counter hit 0), and sends `BODY` (held by `proc_delay = 400ms`), so it NEVER sweeps
    //   `st.queue` via `handle_dynamic_conn_error` while the 3rd worker is still waiting in
    //   `acquire_permit()`.
    // - Once `primary` records `>= 1` BODY request (proving `primary` is already dead and worker 2
    //   is holding the only free permit), the test enters `enter_high_priority()` to preempt worker 3
    //   into `requeue_dynamic_unsent`. Without `requeue_or_route_dynamic_item` (M1) and eager
    //   `flush_group_stragglers` (M3), worker 3's items would strand in dead group 0 while
    //   `work_tx` remains open.
    let mut st_primary = Arc::try_unwrap(MockServerState::new(HashMap::new()))
        .ok()
        .unwrap();
    st_primary.auth_502_custom = Some((
        "Authentication failed".to_string(),
        Arc::new(AtomicUsize::new(1)),
    ));
    st_primary.proc_delay = Duration::from_millis(400);
    let st_primary = Arc::new(st_primary);
    let (port_primary, srv_primary) = spawn_mock_nntp(Arc::clone(&st_primary)).await;

    let st_backup = MockServerState::new(bodies.clone());
    let (port_backup, srv_backup) = spawn_mock_nntp(Arc::clone(&st_backup)).await;

    let mut cfg_primary = make_server_cfg("primary", port_primary, 0, 3, 2);
    cfg_primary.username = "u".into();
    cfg_primary.password = "p".into();
    let cfg_backup = make_server_cfg("backup", port_backup, 1, 2, 4);

    let pool = Arc::new(ProviderPool::new(
        vec![cfg_primary, cfg_backup],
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
    // Hold 2 of primary's 3 permits externally (simulating another job).
    let p1 = p_rt.acquire_permit().await.unwrap();
    let p2 = p_rt.acquire_permit().await.unwrap();

    let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(16);
    let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(16);
    for i in 0..total_items {
        work_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: i,
                    message_id: format!("<hp-dead-{i}@test>"),
                    expected_bytes: 0,
                },
                group: None,
                excluded_servers: Vec::new(),
            })
            .await
            .unwrap();
    }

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

    // Wait until primary has received >= 1 BODY request (meaning worker 1 already got 502 auth
    // failure and marked primary dead, and worker 2 acquired the freed permit and sent BODY).
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let body_reqs: usize = st_primary.requests_per_id.lock().values().sum();
            if body_reqs >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("second worker must reach BODY on primary after first worker killed primary");

    tokio::time::sleep(Duration::from_millis(30)).await;
    let hp = p_rt.enter_high_priority();
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(hp);

    // Keep `work_tx` OPEN and permits `p1`/`p2` held: 10/10 items MUST arrive within 5s!
    let mut got = HashMap::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while got.len() < total_items {
            let res = res_rx
                .recv()
                .await
                .expect("result channel closed before all items arrived");
            assert_eq!(res.provider_id, "backup");
            assert_eq!(
                res.outcome.as_ref().expect("backup delivery must succeed"),
                &bodies[&res.message_id]
            );
            got.insert(res.id, res);
        }
    })
    .await
    .expect("HP preemption after provider death must not strand items with open work_tx");

    drop(work_tx);
    drop(p1);
    drop(p2);
    assert!(
        tokio::time::timeout(Duration::from_secs(5), res_rx.recv())
            .await
            .expect("result channel must close promptly after work_tx drop")
            .is_none(),
        "no unexpected duplicate results after work_tx drop"
    );

    let summary = tokio::time::timeout(Duration::from_secs(5), stream_task)
        .await
        .expect("stream task must finish promptly")
        .unwrap();
    assert!(summary.cancelled_items.is_empty());
    assert!(summary.auth_failure.is_none());
    assert!(summary.temporary_unavailable.is_none());

    srv_primary.abort();
    srv_backup.abort();
}

#[tokio::test]
async fn test_dynamic_stream_dead_group_straggler_flushes_immediately_with_open_input() {
    let wave1_count = 16usize;
    let wave2_count = 8usize;
    let total_items = wave1_count + wave2_count;
    let mut bodies = HashMap::new();
    for i in 0..total_items {
        bodies.insert(
            format!("<straggler-{i}@test>"),
            format!("backup-straggler-{i}\r\n").into_bytes(),
        );
    }

    // Tier 0: quota-exhausted provider (kills tier 0 immediately on AUTHINFO).
    let mut st_quota = Arc::try_unwrap(MockServerState::new(HashMap::new()))
        .ok()
        .unwrap();
    st_quota.auth_502_custom = Some((
        "Download quota limit exceeded".to_string(),
        Arc::new(AtomicUsize::new(usize::MAX)),
    ));
    let st_quota = Arc::new(st_quota);
    let (port_quota, srv_quota) = spawn_mock_nntp(Arc::clone(&st_quota)).await;

    // Tier 1: closed TCP port (middle tier activates lazily on failover, dies on ConnectFailed).
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_mid_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);

    // Tier 2: healthy backup serving all articles.
    let st_backup = MockServerState::new(bodies.clone());
    let (port_backup, srv_backup) = spawn_mock_nntp(Arc::clone(&st_backup)).await;

    let mut cfg_quota = make_server_cfg("quota_srv", port_quota, 0, 2, 2);
    cfg_quota.username = "u".into();
    cfg_quota.password = "p".into();
    let cfg_dead_mid = make_server_cfg("dead_mid", dead_mid_port, 1, 2, 2);
    let cfg_backup = make_server_cfg("backup", port_backup, 2, 2, 4);

    let pool = Arc::new(ProviderPool::new(
        vec![cfg_quota, cfg_dead_mid, cfg_backup],
        ProxyConfig::default(),
        4,
        2,
        0,
        &[],
    ));

    let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(32);
    let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(32);

    // Send wave 1 while keeping `work_tx` OPEN.
    for i in 0..wave1_count {
        work_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: i,
                    message_id: format!("<straggler-{i}@test>"),
                    expected_bytes: 0,
                },
                group: None,
                excluded_servers: Vec::new(),
            })
            .await
            .unwrap();
    }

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

    // Wave 1 MUST flush through dead tiers 0 & 1 and complete via backup while `work_tx` is OPEN!
    let mut wave1_got = HashSet::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while wave1_got.len() < wave1_count {
            let res = res_rx
                .recv()
                .await
                .expect("result channel closed before wave 1 completed");
            assert_eq!(res.provider_id, "backup");
            assert_eq!(
                res.outcome.as_ref().expect("wave 1 backup must succeed"),
                &bodies[&res.message_id]
            );
            wave1_got.insert(res.id);
        }
    })
    .await
    .expect("dead tiers must flush all queued wave 1 items immediately with open work_tx");

    // Send wave 2 into the STILL-OPEN `work_tx`: dead tiers stay marked dead so wave 2 routes
    // straight to backup without falsely marking untried dead providers in `tried_providers`.
    for i in wave1_count..total_items {
        work_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: i,
                    message_id: format!("<straggler-{i}@test>"),
                    expected_bytes: 0,
                },
                group: None,
                excluded_servers: Vec::new(),
            })
            .await
            .unwrap();
    }

    let mut wave2_got = HashSet::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while wave2_got.len() < wave2_count {
            let res = res_rx
                .recv()
                .await
                .expect("result channel closed before wave 2 completed");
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
            wave2_got.insert(res.id);
        }
    })
    .await
    .expect("wave 2 items must bypass dead tiers and complete with open work_tx");

    drop(work_tx);
    assert!(
        tokio::time::timeout(Duration::from_secs(5), res_rx.recv())
            .await
            .expect("result channel must close promptly after work_tx drop")
            .is_none(),
        "no unexpected duplicate results after work_tx drop"
    );

    let summary = tokio::time::timeout(Duration::from_secs(5), stream_task)
        .await
        .expect("stream task must finish promptly")
        .unwrap();
    assert!(summary.cancelled_items.is_empty());
    assert_eq!(summary.quota_alerts, vec!["quota_srv".to_string()]);

    srv_quota.abort();
    srv_backup.abort();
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
    use super::super::dynamic_stream::{
        flush_group_stragglers, DynamicGroupState, DynamicQueuedItem, NextDynamicGroup,
    };
    use std::collections::VecDeque;

    let make_state = |names: &[&str], queue: VecDeque<DynamicQueuedItem>| {
        let n = names.len();
        Arc::new(Mutex::new(DynamicGroupState {
            queue,
            in_flight_total: 0,
            input_closed: false,
            provider_names: names.iter().map(|s| (*s).to_string()).collect(),
            alive_providers: vec![true; n],
            live_workers_by_provider: vec![0; n],
            excess_parked_by_provider: vec![0; n],
            ramp_permit_tokens: vec![0; n],
            ramp_success_counter: vec![0; n],
            ramp_success_threshold: vec![16; n],
            cancelled_out: Vec::new(),
            required_failure: None,
            temporary_unavailable: None,
            auth_failure: None,
            group_limit_hit: None,
            group_auth_hit: None,
            provider_warnings: Vec::new(),
            quota_alerts: Vec::new(),
        }))
    };

    let item_untried = DynamicQueuedItem {
        item: FetchWorkItem {
            id: 0,
            message_id: "<wb-0@test>".to_string(),
            expected_bytes: 0,
        },
        group: None,
        post_date: None,
        retention_excluded: Vec::new(),
        attempts_by_provider: vec![0, 0],
        done_providers: vec![false, false],
        tried_providers: Vec::new(),
        last_error: None,
        corrupt_payload_err: None,
        connection_limit_hit: None,
        primary_auth_hit: None,
        saw_healthy_430: false,
        from_corrupt_failover: false,
    };
    let item_tried_a = DynamicQueuedItem {
        item: FetchWorkItem {
            id: 1,
            message_id: "<wb-1@test>".to_string(),
            expected_bytes: 0,
        },
        group: None,
        post_date: None,
        retention_excluded: Vec::new(),
        attempts_by_provider: vec![1, 0],
        done_providers: vec![true, false],
        tried_providers: vec!["prov_a".to_string()],
        last_error: Some(("prov_a".to_string(), NntpError::ArticleNotFound)),
        corrupt_payload_err: None,
        connection_limit_hit: None,
        primary_auth_hit: None,
        saw_healthy_430: true,
        from_corrupt_failover: false,
    };

    let upstream = make_state(
        &["prov_a", "prov_b"],
        VecDeque::from([item_untried, item_tried_a]),
    );
    let downstream = make_state(&["backup"], VecDeque::new());
    let downstream_notify = Arc::new(Notify::new());
    let downstream_groups: Vec<NextDynamicGroup> = vec![(
        Arc::clone(&downstream),
        Arc::clone(&downstream_notify),
        1usize,
    )];

    let (result_tx, mut result_rx) = mpsc::channel::<FetchWorkResult>(8);
    let control = StreamControl::new();
    let internal_stop = AtomicBool::new(false);

    flush_group_stragglers(
        None,
        &upstream,
        &downstream_groups,
        &result_tx,
        &control,
        &internal_stop,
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
        assert_eq!(
            dst.queue[1].tried_providers,
            vec!["prov_a".to_string()],
            "already-tried provider must be preserved without adding untried dead prov_b"
        );
        assert_eq!(dst.queue[1].done_providers, vec![false]);
        assert!(dst.queue[1].saw_healthy_430);
    }
    assert!(result_rx.try_recv().is_err());

    // Without downstream groups, stragglers emit terminal errors immediately without polluting
    // `tried_providers` with untried dead providers.
    let terminal_untried = DynamicQueuedItem {
        item: FetchWorkItem {
            id: 10,
            message_id: "<wb-term-0@test>".to_string(),
            expected_bytes: 0,
        },
        group: None,
        post_date: None,
        retention_excluded: Vec::new(),
        attempts_by_provider: vec![0, 0],
        done_providers: vec![false, false],
        tried_providers: Vec::new(),
        last_error: None,
        corrupt_payload_err: None,
        connection_limit_hit: None,
        primary_auth_hit: None,
        saw_healthy_430: false,
        from_corrupt_failover: false,
    };
    let terminal_tried_a = DynamicQueuedItem {
        item: FetchWorkItem {
            id: 11,
            message_id: "<wb-term-1@test>".to_string(),
            expected_bytes: 0,
        },
        group: None,
        post_date: None,
        retention_excluded: Vec::new(),
        attempts_by_provider: vec![1, 0],
        done_providers: vec![true, false],
        tried_providers: vec!["prov_a".to_string()],
        last_error: Some(("prov_a".to_string(), NntpError::ArticleNotFound)),
        corrupt_payload_err: None,
        connection_limit_hit: None,
        primary_auth_hit: None,
        saw_healthy_430: true,
        from_corrupt_failover: false,
    };
    let terminal_group = make_state(
        &["prov_a", "prov_b"],
        VecDeque::from([terminal_untried, terminal_tried_a]),
    );

    flush_group_stragglers(
        None,
        &terminal_group,
        &[],
        &result_tx,
        &control,
        &internal_stop,
        true,
    )
    .await;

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
    let mut bad = MockServerState::new(HashMap::new());
    Arc::get_mut(&mut bad).unwrap().auth_fail_502 = true;
    let (port, bad_server) = spawn_mock_nntp(bad).await;
    let mut locked = make_server_cfg("locked", port, 0, 1, 1);
    locked.username = "alice".into();
    locked.password = "wrong".into();
    let mut bodies = HashMap::new();
    bodies.insert("<hit@test>".to_owned(), b"ok\r\n".to_vec());
    let (peer_port, peer_server) = spawn_mock_nntp(MockServerState::new(bodies)).await;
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
        let (tx, rx) = mpsc::channel(1);
        let (res_tx, mut results) = mpsc::channel(1);
        tx.send(DynamicWorkItem {
            item: FetchWorkItem {
                id: 0,
                message_id: mid.into(),
                expected_bytes: 0,
            },
            group: None,
            excluded_servers: vec![],
        })
        .await
        .unwrap();
        drop(tx);
        let summary = pool
            .fetch_stream_dynamic(
                rx,
                FetchStreamOptions::default(),
                res_tx,
                StreamControl::new(),
            )
            .await;
        if mid == "<hit@test>" {
            assert!(summary.auth_failure.is_none());
            assert!(results.recv().await.unwrap().outcome.is_ok());
        } else {
            assert_eq!(summary.auth_failure.unwrap().server_name, "locked");
            assert!(results.recv().await.is_none());
        }
    }
    bad_server.abort();
    peer_server.abort();
}

#[tokio::test]
async fn body_480_requests_auth_instead_of_failing_the_article() {
    let mid = "<auth-required@test>";
    let mut server = MockServerState::new(HashMap::new());
    Arc::get_mut(&mut server).unwrap().actions.insert(
        mid.into(),
        MockAction::StatusAlways {
            code: 480,
            msg: "Authentication required".into(),
        },
    );
    let (port, task) = spawn_mock_nntp(server).await;
    let cfg = make_server_cfg("primary", port, 0, 1, 1);
    let pool = Arc::new(ProviderPool::new(
        vec![cfg],
        ProxyConfig::default(),
        1,
        3,
        0,
        &[],
    ));
    let (tx, rx) = mpsc::channel(1);
    let (res_tx, mut results) = mpsc::channel(1);
    tx.send(DynamicWorkItem {
        item: FetchWorkItem {
            id: 0,
            message_id: mid.into(),
            expected_bytes: 0,
        },
        group: None,
        excluded_servers: vec![],
    })
    .await
    .unwrap();
    drop(tx);
    let summary = pool
        .fetch_stream_dynamic(
            rx,
            FetchStreamOptions::default(),
            res_tx,
            StreamControl::new(),
        )
        .await;
    let auth = summary.auth_failure.unwrap();
    assert_eq!(auth.server_name, "primary");
    assert!(auth.reason.contains("480 Authentication required"));
    assert_eq!(summary.cancelled_items.len(), 1);
    assert!(results.recv().await.is_none());
    task.abort();
}
