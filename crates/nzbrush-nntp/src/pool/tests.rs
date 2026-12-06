use super::*;
use crate::protocol::dot_stuff_body;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

#[derive(Clone)]
enum MockAction {
    Ok,
    StatusOnce { code: u16, msg: String, remaining: Arc<AtomicUsize> },
    StatusAlways { code: u16, msg: String },
    HoldForever,
    HoldUntil { arrived: Arc<Notify>, release: Arc<Notify> },
}

struct MockServerState {
    bodies: HashMap<String, Vec<u8>>,
    actions: HashMap<String, MockAction>,
    auth_fail_502: bool,
    auth_502_custom: Option<(String, Arc<AtomicUsize>)>,
    proc_delay: Duration,
    connections_accepted: AtomicUsize,
    requests_per_id: Mutex<HashMap<String, usize>>,
    in_flight_on_arrival: Mutex<Vec<usize>>,
}

impl MockServerState {
    fn new(bodies: HashMap<String, Vec<u8>>) -> Arc<Self> {
        Arc::new(Self {
            bodies,
            actions: HashMap::new(),
            auth_fail_502: false,
            auth_502_custom: None,
            proc_delay: Duration::ZERO,
            connections_accepted: AtomicUsize::new(0),
            requests_per_id: Mutex::new(HashMap::new()),
            in_flight_on_arrival: Mutex::new(Vec::new()),
        })
    }
}

async fn spawn_mock_nntp(state: Arc<MockServerState>) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let _ = socket.set_nodelay(true);
            state.connections_accepted.fetch_add(1, Ordering::SeqCst);
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let (read_half, mut write_half) = socket.into_split();
                if write_half.write_all(b"200 Mock NNTP Ready\r\n").await.is_err() {
                    return;
                }
                let _ = write_half.flush().await;

                // Split reader -> unbounded channel -> writer so pipelined commands are read
                // immediately as they arrive while responses are processed sequentially,
                // accurately measuring in-flight depth on arrival.
                let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<String>();
                let conn_in_flight = Arc::new(AtomicUsize::new(0));
                let reader_in_flight = Arc::clone(&conn_in_flight);
                let reader_state = Arc::clone(&st);

                let reader_task = tokio::spawn(async move {
                    let mut br = BufReader::new(read_half);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        match br.read_line(&mut line).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
                                if trimmed.starts_with("BODY ") {
                                    let prior =
                                        reader_in_flight.fetch_add(1, Ordering::SeqCst);
                                    reader_state.in_flight_on_arrival.lock().push(prior);
                                }
                                if cmd_tx.send(trimmed).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });

                while let Some(cmd) = cmd_rx.recv().await {
                    if cmd.starts_with("QUIT") {
                        let _ = write_half.write_all(b"205 Bye\r\n").await;
                        let _ = write_half.flush().await;
                        break;
                    } else if cmd.starts_with("AUTHINFO USER ") {
                        let _ = write_half.write_all(b"381 Password required\r\n").await;
                        let _ = write_half.flush().await;
                    } else if cmd.starts_with("AUTHINFO PASS ") {
                        let custom_err = st.auth_502_custom.as_ref().and_then(|(msg, rem)| {
                            loop {
                                let cur = rem.load(Ordering::SeqCst);
                                if cur == 0 {
                                    return None;
                                }
                                if cur == usize::MAX {
                                    return Some(msg.clone());
                                }
                                if rem
                                    .compare_exchange(
                                        cur,
                                        cur - 1,
                                        Ordering::SeqCst,
                                        Ordering::SeqCst,
                                    )
                                    .is_ok()
                                {
                                    return Some(msg.clone());
                                }
                            }
                        });
                        if let Some(msg) = custom_err {
                            let resp = format!("502 {msg}\r\n");
                            let _ = write_half.write_all(resp.as_bytes()).await;
                            let _ = write_half.flush().await;
                            break;
                        } else if st.auth_fail_502 {
                            let _ = write_half
                                .write_all(b"502 Authentication failed\r\n")
                                .await;
                            let _ = write_half.flush().await;
                            break;
                        } else {
                            let _ = write_half.write_all(b"281 Ok\r\n").await;
                            let _ = write_half.flush().await;
                        }
                    } else if let Some(mid) = cmd.strip_prefix("BODY ") {
                        let mid = mid.trim().to_string();
                        *st.requests_per_id.lock().entry(mid.clone()).or_insert(0) += 1;

                        if !st.proc_delay.is_zero() {
                            tokio::time::sleep(st.proc_delay).await;
                        }

                        let action = st
                            .actions
                            .get(&mid)
                            .cloned()
                            .unwrap_or(MockAction::Ok);
                        match action {
                            MockAction::HoldForever => {
                                // Hold without responding until peer closes socket
                                tokio::time::sleep(Duration::from_secs(30)).await;
                                break;
                            }
                            MockAction::HoldUntil { arrived, release } => {
                                arrived.notify_waiters();
                                release.notified().await;
                                if let Some(body) = st.bodies.get(&mid) {
                                    let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                    resp.extend_from_slice(&dot_stuff_body(body));
                                    if write_half.write_all(&resp).await.is_err() {
                                        break;
                                    }
                                    let _ = write_half.flush().await;
                                } else {
                                    let _ = write_half
                                        .write_all(b"430 No such article\r\n")
                                        .await;
                                    let _ = write_half.flush().await;
                                }
                            }
                            MockAction::StatusOnce {
                                code,
                                msg,
                                remaining,
                            } => {
                                let should_inject = loop {
                                    let cur = remaining.load(Ordering::SeqCst);
                                    if cur == 0 {
                                        break false;
                                    }
                                    if remaining
                                        .compare_exchange(
                                            cur,
                                            cur - 1,
                                            Ordering::SeqCst,
                                            Ordering::SeqCst,
                                        )
                                        .is_ok()
                                    {
                                        break true;
                                    }
                                };
                                if should_inject {
                                    let resp = format!("{code} {msg}\r\n");
                                    let _ = write_half.write_all(resp.as_bytes()).await;
                                    let _ = write_half.flush().await;
                                    conn_in_flight.fetch_sub(1, Ordering::SeqCst);
                                    continue;
                                }
                                if let Some(body) = st.bodies.get(&mid) {
                                    let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                    resp.extend_from_slice(&dot_stuff_body(body));
                                    if write_half.write_all(&resp).await.is_err() {
                                        break;
                                    }
                                    let _ = write_half.flush().await;
                                } else {
                                    let _ = write_half
                                        .write_all(b"430 No such article\r\n")
                                        .await;
                                    let _ = write_half.flush().await;
                                }
                            }
                            MockAction::StatusAlways { code, msg } => {
                                let resp = format!("{code} {msg}\r\n");
                                if write_half.write_all(resp.as_bytes()).await.is_err() {
                                    break;
                                }
                                let _ = write_half.flush().await;
                            }
                            MockAction::Ok => {
                                if let Some(body) = st.bodies.get(&mid) {
                                    let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                    resp.extend_from_slice(&dot_stuff_body(body));
                                    if write_half.write_all(&resp).await.is_err() {
                                        break;
                                    }
                                    let _ = write_half.flush().await;
                                } else {
                                    if write_half
                                        .write_all(b"430 No such article\r\n")
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                    let _ = write_half.flush().await;
                                }
                            }
                        }
                        conn_in_flight.fetch_sub(1, Ordering::SeqCst);
                    }
                }
                reader_task.abort();
            });
        }
    });
    (port, handle)
}

fn make_server_cfg(name: &str, port: u16, priority: u8, connections: usize, depth: usize) -> ServerConfig {
    ServerConfig {
        name: name.to_string(),
        host: "127.0.0.1".to_string(),
        port,
        ssl: false,
        enabled: true,
        priority,
        connections,
        timeout_secs: 5,
        articles_per_request: Some(depth),
        ..Default::default()
    }
}

#[tokio::test]
async fn test_503_mid_pipeline_reconnects_and_retries_batch_and_stream() {
    let mut bodies = HashMap::new();
    let mut ids = Vec::new();
    for i in 0..12 {
        let mid = format!("<art{i}@test>");
        let body = format!("=ybegin line=128 size=16 name=f.bin\r\n.body_{i}\r\n=yend\r\n")
            .into_bytes();
        bodies.insert(mid.clone(), body);
        ids.push(mid);
    }

    // 1) Verify `fetch_batch` recovers cleanly from mid-pipeline 503
    {
        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
        st.actions.insert(
            ids[5].clone(),
            MockAction::StatusOnce {
                code: 503,
                msg: "Server busy".into(),
                remaining: Arc::new(AtomicUsize::new(1)),
            },
        );
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;
        let pool = ProviderPool::new(
            vec![make_server_cfg("primary", port, 0, 1, 4)],
            ProxyConfig::default(),
            4,
            3,
            0,
            &[],
        );

        let outcome = pool.fetch_batch(&ids, None, None).await;
        assert!(outcome.required_failure.is_none());
        assert_eq!(outcome.results.len(), 12);
        for (i, res) in outcome.results.iter().enumerate() {
            let (srv_name, data) = res.as_ref().expect("all articles should succeed");
            assert_eq!(srv_name, "primary");
            assert_eq!(data, &bodies[&ids[i]]);
        }
        assert!(
            st.connections_accepted.load(Ordering::SeqCst) >= 2,
            "503 must drop broken connection and reconnect"
        );
        let reqs = st.requests_per_id.lock();
        assert_eq!(reqs[&ids[0]], 1);
        assert_eq!(reqs[&ids[4]], 1);
        assert_eq!(reqs[&ids[5]], 2);
        srv.abort();
    }

    // 2) Verify `fetch_stream` recovers cleanly from mid-pipeline 503
    {
        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
        st.actions.insert(
            ids[5].clone(),
            MockAction::StatusOnce {
                code: 503,
                msg: "Server busy".into(),
                remaining: Arc::new(AtomicUsize::new(1)),
            },
        );
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;
        let pool = Arc::new(ProviderPool::new(
            vec![make_server_cfg("primary", port, 0, 1, 4)],
            ProxyConfig::default(),
            4,
            3,
            0,
            &[],
        ));

        let items: Vec<FetchWorkItem> = ids
            .iter()
            .enumerate()
            .map(|(i, mid)| FetchWorkItem {
                id: i,
                message_id: mid.clone(),
                expected_bytes: bodies[mid].len(),
            })
            .collect();
        let (tx, mut rx) = mpsc::channel(32);
        let cancel = Arc::new(AtomicBool::new(false));
        let summary = pool
            .fetch_stream(items, FetchStreamOptions::default(), tx, cancel)
            .await;
        assert!(summary.required_failure.is_none());
        assert!(summary.cancelled_items.is_empty());

        let mut received = HashMap::new();
        while let Some(r) = rx.recv().await {
            let body = r.outcome.expect("stream article should succeed");
            assert!(r.wire_bytes > 0);
            received.insert(r.id, body);
        }
        assert_eq!(received.len(), 12);
        for (i, mid) in ids.iter().enumerate() {
            assert_eq!(&received[&i], &bodies[mid]);
        }
        assert!(st.connections_accepted.load(Ordering::SeqCst) >= 2);
        let reqs = st.requests_per_id.lock();
        assert_eq!(reqs[&ids[0]], 1);
        assert_eq!(reqs[&ids[5]], 2);
        srv.abort();
    }
}

#[tokio::test]
async fn test_transient_502_retries_while_auth_quota_451_do_not() {
    let mut bodies = HashMap::new();
    let ids: Vec<String> = (0..4).map(|i| format!("<m{i}@test>")).collect();
    for (i, mid) in ids.iter().enumerate() {
        bodies.insert(mid.clone(), format!("payload-{i}\r\n").into_bytes());
    }

    // A. Transient 502 ("Service temporarily unavailable" & "Server busy") retries and succeeds
    for msg in ["Service temporarily unavailable", "Server busy"] {
        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
        st.actions.insert(
            ids[2].clone(),
            MockAction::StatusOnce {
                code: 502,
                msg: msg.to_string(),
                remaining: Arc::new(AtomicUsize::new(1)),
            },
        );
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;
        let pool = Arc::new(ProviderPool::new(
            vec![make_server_cfg("p", port, 0, 1, 4)],
            ProxyConfig::default(),
            4,
            3,
            0,
            &[],
        ));
        let items: Vec<FetchWorkItem> = ids
            .iter()
            .enumerate()
            .map(|(i, mid)| FetchWorkItem {
                id: i,
                message_id: mid.clone(),
                expected_bytes: 0,
            })
            .collect();
        let (tx, mut rx) = mpsc::channel(16);
        let summary = pool
            .fetch_stream(
                items,
                FetchStreamOptions::default(),
                tx,
                Arc::new(AtomicBool::new(false)),
            )
            .await;
        assert!(summary.quota_alerts.is_empty());
        let mut ok_count = 0;
        while let Some(r) = rx.recv().await {
            assert!(r.outcome.is_ok(), "502 {msg} should retry and succeed");
            ok_count += 1;
        }
        assert_eq!(ok_count, 4);
        assert!(st.connections_accepted.load(Ordering::SeqCst) >= 2);
        srv.abort();
    }

    // B. Auth 502 during AUTHINFO fails with AuthFailed (not retried)
    {
        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
        st.auth_fail_502 = true;
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;
        let mut cfg = make_server_cfg("auth_srv", port, 0, 1, 2);
        cfg.username = "alice".into();
        cfg.password = "wrong".into();
        let pool = Arc::new(ProviderPool::new(vec![cfg], ProxyConfig::default(), 2, 3, 0, &[]));
        let items = vec![FetchWorkItem {
            id: 0,
            message_id: ids[0].clone(),
            expected_bytes: 0,
        }];
        let (tx, mut rx) = mpsc::channel(4);
        let _ = pool
            .fetch_stream(
                items,
                FetchStreamOptions::default(),
                tx,
                Arc::new(AtomicBool::new(false)),
            )
            .await;
        let res = rx.recv().await.unwrap();
        assert!(matches!(res.outcome, Err(NntpError::AuthFailed(_))));
        assert_eq!(st.connections_accepted.load(Ordering::SeqCst), 1);
        srv.abort();
    }

    // C. Quota 502 fails with QuotaExceeded and records quota alert
    {
        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
        st.actions.insert(
            ids[1].clone(),
            MockAction::StatusAlways {
                code: 502,
                msg: "Download quota limit exceeded".into(),
            },
        );
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;
        let pool = Arc::new(ProviderPool::new(
            vec![make_server_cfg("quota_srv", port, 0, 1, 4)],
            ProxyConfig::default(),
            4,
            3,
            0,
            &[],
        ));
        let items: Vec<FetchWorkItem> = ids
            .iter()
            .enumerate()
            .map(|(i, mid)| FetchWorkItem {
                id: i,
                message_id: mid.clone(),
                expected_bytes: 0,
            })
            .collect();
        let (tx, mut rx) = mpsc::channel(16);
        let summary = pool
            .fetch_stream(
                items,
                FetchStreamOptions::default(),
                tx,
                Arc::new(AtomicBool::new(false)),
            )
            .await;
        assert_eq!(summary.quota_alerts, vec!["quota_srv".to_string()]);
        let mut saw_quota = false;
        while let Some(r) = rx.recv().await {
            if r.id == 1 {
                assert!(matches!(r.outcome, Err(NntpError::QuotaExceeded(_))));
                saw_quota = true;
            }
        }
        assert!(saw_quota);
        srv.abort();
    }

    // D. 451 returns non-retryable Protocol error without breaking the connection
    {
        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
        st.actions.insert(
            ids[2].clone(),
            MockAction::StatusAlways {
                code: 451,
                msg: "Internal server error".into(),
            },
        );
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;
        let pool = Arc::new(ProviderPool::new(
            vec![make_server_cfg("p451", port, 0, 1, 4)],
            ProxyConfig::default(),
            4,
            3,
            0,
            &[],
        ));
        let items: Vec<FetchWorkItem> = ids
            .iter()
            .enumerate()
            .map(|(i, mid)| FetchWorkItem {
                id: i,
                message_id: mid.clone(),
                expected_bytes: 0,
            })
            .collect();
        let (tx, mut rx) = mpsc::channel(16);
        let _ = pool
            .fetch_stream(
                items,
                FetchStreamOptions::default(),
                tx,
                Arc::new(AtomicBool::new(false)),
            )
            .await;
        let mut outcomes = HashMap::new();
        while let Some(r) = rx.recv().await {
            outcomes.insert(r.id, r.outcome);
        }
        assert!(outcomes[&0].is_ok());
        assert!(outcomes[&1].is_ok());
        assert!(matches!(outcomes[&2], Err(NntpError::Protocol(_))));
        assert!(outcomes[&3].is_ok());
        assert_eq!(st.requests_per_id.lock()[&ids[2]], 1, "451 must not retry");
        assert_eq!(
            st.connections_accepted.load(Ordering::SeqCst),
            1,
            "451 must keep connection healthy"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn test_503_exhausted_retries_falls_over_to_backup_provider() {
    let mut bodies = HashMap::new();
    let ids: Vec<String> = (0..6).map(|i| format!("<fb{i}@test>")).collect();
    for (i, mid) in ids.iter().enumerate() {
        bodies.insert(mid.clone(), format!("backup-data-{i}\r\n").into_bytes());
    }

    let mut primary_st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
    primary_st.actions.insert(
        ids[3].clone(),
        MockAction::StatusAlways {
            code: 503,
            msg: "Server busy".into(),
        },
    );
    let primary_st = Arc::new(primary_st);
    let backup_st = MockServerState::new(bodies.clone());

    let (p_port, p_srv) = spawn_mock_nntp(Arc::clone(&primary_st)).await;
    let (b_port, b_srv) = spawn_mock_nntp(Arc::clone(&backup_st)).await;

    let pool = Arc::new(ProviderPool::new(
        vec![
            make_server_cfg("primary", p_port, 0, 1, 3),
            make_server_cfg("backup", b_port, 1, 1, 3),
        ],
        ProxyConfig::default(),
        3,
        2,
        0,
        &[],
    ));

    let items: Vec<FetchWorkItem> = ids
        .iter()
        .enumerate()
        .map(|(i, mid)| FetchWorkItem {
            id: i,
            message_id: mid.clone(),
            expected_bytes: 0,
        })
        .collect();
    let (tx, mut rx) = mpsc::channel(16);
    let _ = pool
        .fetch_stream(
            items,
            FetchStreamOptions::default(),
            tx,
            Arc::new(AtomicBool::new(false)),
        )
        .await;

    let mut providers = HashMap::new();
    while let Some(r) = rx.recv().await {
        let body = r.outcome.expect("article should succeed via failover");
        assert_eq!(body, bodies[&ids[r.id]]);
        providers.insert(r.id, r.provider_id);
    }
    assert_eq!(providers.len(), 6);
    assert_eq!(providers[&3], "backup");
    assert_eq!(primary_st.requests_per_id.lock()[&ids[3]], 2);
    assert_eq!(backup_st.requests_per_id.lock()[&ids[3]], 1);
    for i in [0, 1, 2, 4, 5] {
        assert_eq!(providers[&i], "primary");
    }

    p_srv.abort();
    b_srv.abort();
}

#[tokio::test]
async fn test_sliding_window_keeps_depth_in_flight_continuously() {
    let mut bodies = HashMap::new();
    let ids: Vec<String> = (0..24).map(|i| format!("<win{i}@test>")).collect();
    for (i, mid) in ids.iter().enumerate() {
        bodies.insert(
            mid.clone(),
            format!("line1\r\n.dotline-{i}\r\n..twodot\r\n").into_bytes(),
        );
    }

    let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
    st.proc_delay = Duration::from_millis(12);
    let st = Arc::new(st);
    let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let depth = 4;
    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("win_srv", port, 0, 1, depth)],
        ProxyConfig::default(),
        depth,
        3,
        0,
        &[],
    ));

    let items: Vec<FetchWorkItem> = ids
        .iter()
        .enumerate()
        .map(|(i, mid)| FetchWorkItem {
            id: i,
            message_id: mid.clone(),
            expected_bytes: bodies[mid].len(),
        })
        .collect();
    let (tx, mut rx) = mpsc::channel(32);
    let summary = pool
        .fetch_stream(
            items,
            FetchStreamOptions::default(),
            tx,
            Arc::new(AtomicBool::new(false)),
        )
        .await;
    assert!(summary.required_failure.is_none());

    let mut received = HashMap::new();
    while let Some(r) = rx.recv().await {
        let body = r.outcome.unwrap();
        assert!(r.wire_bytes >= body.len() as u64);
        received.insert(r.id, body);
    }
    assert_eq!(received.len(), 24);
    for (i, mid) in ids.iter().enumerate() {
        assert_eq!(&received[&i], &bodies[mid]);
    }

    let arrivals = st.in_flight_on_arrival.lock().clone();
    assert_eq!(arrivals.len(), 24);
    let zero_bucket = arrivals.iter().filter(|&&v| v == 0).count();
    let full_window = arrivals.iter().filter(|&&v| v == depth - 1).count();
    assert_eq!(
        zero_bucket, 1,
        "sliding window must never drain to 0 mid-stream; arrivals={arrivals:?}"
    );
    assert!(
        full_window >= 18,
        "expected at least 18 commands arriving with full window (depth-1=3), got {full_window}; arrivals={arrivals:?}"
    );
    srv.abort();
}

#[tokio::test]
async fn test_fetch_stream_cancellation_stops_new_commands_immediately() {
    let mut bodies = HashMap::new();
    let ids: Vec<String> = (0..20).map(|i| format!("<can{i}@test>")).collect();
    for (i, mid) in ids.iter().enumerate() {
        bodies.insert(mid.clone(), format!("cancel-body-{i}\r\n").into_bytes());
    }

    let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
    st.actions.insert(ids[2].clone(), MockAction::HoldForever);
    let st = Arc::new(st);
    let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("cancel_srv", port, 0, 1, 2)],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    ));

    let items: Vec<FetchWorkItem> = ids
        .iter()
        .enumerate()
        .map(|(i, mid)| FetchWorkItem {
            id: i,
            message_id: mid.clone(),
            expected_bytes: 0,
        })
        .collect();
    let (tx, mut rx) = mpsc::channel(32);
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel);

    let stream_task = tokio::spawn({
        let pool = Arc::clone(&pool);
        async move {
            pool.fetch_stream(items, FetchStreamOptions::default(), tx, cancel)
                .await
        }
    });

    let mut received_ids = HashSet::new();
    while let Some(r) = rx.recv().await {
        assert!(r.outcome.is_ok());
        received_ids.insert(r.id);
        if received_ids.len() == 2 {
            cancel_trigger.store(true, Ordering::Release);
            break;
        }
    }

    let started = Instant::now();
    let summary = tokio::time::timeout(Duration::from_secs(2), stream_task)
        .await
        .expect("cancellation must not hang on held article")
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "cancellation should complete promptly, took {:?}",
        started.elapsed()
    );

    // Drain any remaining buffered results
    while let Ok(r) = rx.try_recv() {
        if r.outcome.is_ok() {
            received_ids.insert(r.id);
        }
    }

    assert_eq!(received_ids.len(), 2);
    assert!(received_ids.contains(&0));
    assert!(received_ids.contains(&1));
    assert_eq!(
        received_ids.len() + summary.cancelled_items.len(),
        20,
        "no work items may be lost on cancellation"
    );
    // Server must NOT have received requests for articles far beyond the depth=2 window
    let total_sent: usize = st.requests_per_id.lock().values().sum();
    assert!(
        total_sent <= 4,
        "cancellation must stop issuing new BODY commands immediately; total_sent={total_sent}"
    );
    srv.abort();
}

#[tokio::test]
async fn test_fetch_stream_dynamic_stop_sending_drains_inflight_with_zero_new_commands() {
    let mut bodies = HashMap::new();
    let ids: Vec<String> = (0..12).map(|i| format!("<pause{i}@test>")).collect();
    for (i, mid) in ids.iter().enumerate() {
        bodies.insert(mid.clone(), format!("pause-body-{i}\r\n").into_bytes());
    }

    let arrived = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());

    let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
    st.actions.insert(
        ids[0].clone(),
        MockAction::HoldUntil {
            arrived: Arc::clone(&arrived),
            release: Arc::clone(&release),
        },
    );
    let st = Arc::new(st);
    let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    // 1 connection, pipeline depth 1 -> only ids[0] is in flight when held.
    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("pause_srv", port, 0, 1, 1)],
        ProxyConfig::default(),
        1,
        3,
        0,
        &[],
    ));

    let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(16);
    let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(16);
    let control = StreamControl::new();

    for (i, mid) in ids.iter().enumerate() {
        work_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: i,
                    message_id: mid.clone(),
                    expected_bytes: 0,
                },
                group: None,
            })
            .await
            .unwrap();
    }
    drop(work_tx);

    let stream_task = tokio::spawn({
        let pool = Arc::clone(&pool);
        let control = control.clone();
        async move {
            pool.fetch_stream_dynamic(
                work_rx,
                FetchStreamOptions::default(),
                res_tx,
                control,
            )
            .await
        }
    });

    // Wait until BODY <pause0@test> has arrived at server and is held in flight.
    tokio::time::timeout(Duration::from_secs(2), arrived.notified())
        .await
        .expect("first BODY command must arrive");

    // Trigger stop_sending (simulating pause_global / pause_job).
    let sent_before_pause: usize = st.requests_per_id.lock().values().sum();
    assert_eq!(sent_before_pause, 1);
    control.request_stop_sending();

    // Release the held reply AFTER stop_sending is active.
    tokio::time::sleep(Duration::from_millis(20)).await;
    release.notify_waiters();

    let mut received = Vec::new();
    while let Some(r) = res_rx.recv().await {
        received.push((r.id, r.outcome.unwrap()));
    }

    let summary = tokio::time::timeout(Duration::from_secs(2), stream_task)
        .await
        .expect("stream must finish cleanly after draining in-flight reply")
        .unwrap();

    // ZERO new BODY commands issued during pause!
    let sent_after_pause: usize = st.requests_per_id.lock().values().sum();
    assert_eq!(
        sent_after_pause, sent_before_pause,
        "zero new BODY commands may be sent after request_stop_sending()"
    );
    // The already-in-flight reply must have drained cleanly (0 lost replies).
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].0, 0);
    assert_eq!(received[0].1, bodies[&ids[0]]);
    assert_eq!(received.len() + summary.cancelled_items.len(), 12);
    srv.abort();
}

#[tokio::test]
async fn test_fetch_stream_dynamic_multifile_saturates_multiple_connections() {
    let mut bodies = HashMap::new();
    let ids: Vec<String> = (0..16).map(|i| format!("<mf{i}@test>")).collect();
    for (i, mid) in ids.iter().enumerate() {
        bodies.insert(mid.clone(), format!("mf-body-{i}\r\n").into_bytes());
    }

    let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
    st.proc_delay = Duration::from_millis(25);
    let st = Arc::new(st);
    let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("mf_srv", port, 0, 4, 2)],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    ));

    let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(32);
    let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(32);
    let control = StreamControl::new();

    let stream_task = tokio::spawn({
        let pool = Arc::clone(&pool);
        async move {
            pool.fetch_stream_dynamic(
                work_rx,
                FetchStreamOptions::default(),
                res_tx,
                control,
            )
            .await
        }
    });

    for (i, mid) in ids.iter().enumerate() {
        work_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: i,
                    message_id: mid.clone(),
                    expected_bytes: 128,
                },
                group: None,
            })
            .await
            .unwrap();
    }
    drop(work_tx);

    let mut got = HashSet::new();
    while let Some(r) = res_rx.recv().await {
        assert_eq!(r.outcome.unwrap(), bodies[&ids[r.id]]);
        got.insert(r.id);
    }

    let summary = stream_task.await.unwrap();
    assert!(summary.cancelled_items.is_empty());
    assert_eq!(got.len(), 16);
    assert!(
        st.connections_accepted.load(Ordering::SeqCst) >= 2,
        "job-level dynamic stream must open multiple concurrent connections across small files, got {}",
        st.connections_accepted.load(Ordering::SeqCst)
    );
    srv.abort();
}

#[tokio::test]
async fn test_fetch_stream_dynamic_high_priority_preempts_normal_within_connection_cap() {
    let mut bodies = HashMap::new();
    let bg_ids: Vec<String> = (0..64).map(|i| format!("<bg{i}@test>")).collect();
    let hp_ids: Vec<String> = (0..8).map(|i| format!("<hp{i}@test>")).collect();
    for (i, mid) in bg_ids.iter().enumerate() {
        bodies.insert(mid.clone(), format!("bg-body-{i}\r\n").into_bytes());
    }
    for (i, mid) in hp_ids.iter().enumerate() {
        bodies.insert(mid.clone(), format!("hp-body-{i}\r\n").into_bytes());
    }

    let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
        .ok()
        .unwrap();
    st.proc_delay = Duration::from_millis(30);
    let st = Arc::new(st);
    let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let max_conns = 4usize;
    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("prio_srv", port, 0, max_conns, 2)],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    ));

    let (bg_tx, bg_rx) = mpsc::channel::<DynamicWorkItem>(128);
    let (bg_res_tx, mut bg_res_rx) = mpsc::channel::<FetchWorkResult>(128);
    let bg_control = StreamControl::new();

    for (i, mid) in bg_ids.iter().enumerate() {
        bg_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: i,
                    message_id: mid.clone(),
                    expected_bytes: 128,
                },
                group: None,
            })
            .await
            .unwrap();
    }
    drop(bg_tx);

    let bg_done_count = Arc::new(AtomicUsize::new(0));
    let bg_done_counter = Arc::clone(&bg_done_count);
    let bg_stream = tokio::spawn({
        let pool = Arc::clone(&pool);
        async move {
            pool.fetch_stream_dynamic(
                bg_rx,
                FetchStreamOptions::default(),
                bg_res_tx,
                bg_control,
            )
            .await
        }
    });
    let bg_consumer = tokio::spawn(async move {
        let mut got = HashSet::new();
        while let Some(r) = bg_res_rx.recv().await {
            assert!(r.outcome.is_ok());
            got.insert(r.id);
            bg_done_counter.fetch_add(1, Ordering::SeqCst);
        }
        got.len()
    });

    // Wait until background stream has saturated the provider and delivered a few articles.
    let wait_start = Instant::now();
    while bg_done_count.load(Ordering::SeqCst) < 4 {
        assert!(
            wait_start.elapsed() < Duration::from_secs(5),
            "background stream failed to start"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let bg_before_hp = bg_done_count.load(Ordering::SeqCst);
    assert!(
        bg_before_hp < bg_ids.len() / 2,
        "background stream should still be early in its download"
    );

    // Launch high-priority stream (e.g. on-demand PAR2 recovery volumes) on the SAME pool.
    let (hp_tx, hp_rx) = mpsc::channel::<DynamicWorkItem>(16);
    let (hp_res_tx, mut hp_res_rx) = mpsc::channel::<FetchWorkResult>(16);
    for (i, mid) in hp_ids.iter().enumerate() {
        hp_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: i,
                    message_id: mid.clone(),
                    expected_bytes: 128,
                },
                group: None,
            })
            .await
            .unwrap();
    }
    drop(hp_tx);

    let hp_opts = FetchStreamOptions {
        high_priority: true,
        max_connections: hp_ids.len(),
        ..FetchStreamOptions::default()
    };
    let hp_stream = tokio::spawn({
        let pool = Arc::clone(&pool);
        async move {
            pool.fetch_stream_dynamic(hp_rx, hp_opts, hp_res_tx, StreamControl::new())
                .await
        }
    });

    let mut hp_got = HashSet::new();
    while let Some(r) = hp_res_rx.recv().await {
        assert_eq!(r.outcome.unwrap(), bodies[&hp_ids[r.id]]);
        hp_got.insert(r.id);
    }
    let hp_summary = hp_stream.await.unwrap();
    assert!(hp_summary.cancelled_items.is_empty());
    assert_eq!(hp_got.len(), hp_ids.len());

    // High-priority stream MUST complete well before the large background stream finishes!
    let bg_at_hp_done = bg_done_count.load(Ordering::SeqCst);
    assert!(
        bg_at_hp_done < bg_ids.len(),
        "high-priority stream waited for background stream to finish ({bg_at_hp_done}/{})",
        bg_ids.len()
    );

    // Background stream must resume and finish all remaining articles cleanly.
    let bg_total = bg_consumer.await.unwrap();
    let bg_summary = bg_stream.await.unwrap();
    assert!(bg_summary.cancelled_items.is_empty());
    assert_eq!(bg_total, bg_ids.len());
    // Warm connections should be reused without exceeding the provider's connection cap.
    assert!(
        st.connections_accepted.load(Ordering::SeqCst) <= max_conns,
        "connection count {} exceeded provider cap {max_conns}",
        st.connections_accepted.load(Ordering::SeqCst)
    );
    srv.abort();
}

#[tokio::test]
async fn test_connection_limit_502_recovers_same_message_id_after_backoff() {
    let mut bodies = HashMap::new();
    let mid = "<same-id-502-recover@test>".to_string();
    bodies.insert(mid.clone(), b"recovered-after-502-limit\r\n".to_vec());

    let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
    st.auth_502_custom = Some((
        "max number of simultaneous IP addresses reached: 2".to_string(),
        Arc::new(AtomicUsize::new(2)),
    ));
    let st = Arc::new(st);
    let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let mut cfg = make_server_cfg("primary", port, 0, 4, 2);
    cfg.username = "user".into();
    cfg.password = "pass".into();
    let pool = Arc::new(ProviderPool::new(
        vec![cfg],
        ProxyConfig::default(),
        2,
        4,
        0,
        &[],
    ));
    pool.set_connection_limit_backoff_base(Duration::from_millis(15));

    let (work_tx, work_rx) = mpsc::channel(4);
    work_tx
        .send(DynamicWorkItem {
            item: FetchWorkItem {
                id: 0,
                message_id: mid.clone(),
                expected_bytes: 0,
            },
            group: None,
        })
        .await
        .unwrap();
    drop(work_tx);

    let (res_tx, mut res_rx) = mpsc::channel(4);
    let summary = pool
        .fetch_stream_dynamic(
            work_rx,
            FetchStreamOptions::default(),
            res_tx,
            StreamControl::new(),
        )
        .await;

    assert!(
        summary.temporary_unavailable.is_none(),
        "transient 502 IP limit should recover within retries"
    );
    assert!(summary.cancelled_items.is_empty());

    let res = res_rx.recv().await.expect("article result must arrive");
    assert_eq!(res.message_id, mid);
    assert_eq!(res.outcome.unwrap(), bodies[&mid]);
    assert_eq!(st.connections_accepted.load(Ordering::SeqCst), 3);

    let stats = pool.all_stats();
    assert_eq!(stats[0].articles_failed, 0);
    assert_eq!(stats[0].articles_success, 1);
    assert!(stats[0].last_error.is_none());
    srv.abort();
}

#[tokio::test]
async fn test_connection_limit_502_fails_over_to_available_provider() {
    let mut bodies = HashMap::new();
    let ids: Vec<String> = (0..3).map(|i| format!("<failover-{i}@test>")).collect();
    for (i, mid) in ids.iter().enumerate() {
        bodies.insert(mid.clone(), format!("backup-body-{i}\r\n").into_bytes());
    }

    let mut st_primary = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
    st_primary.auth_502_custom = Some((
        "max number of simultaneous IP addresses reached: 2".to_string(),
        Arc::new(AtomicUsize::new(usize::MAX)),
    ));
    let st_primary = Arc::new(st_primary);
    let (port_primary, srv_primary) = spawn_mock_nntp(Arc::clone(&st_primary)).await;

    let st_backup = MockServerState::new(bodies.clone());
    let (port_backup, srv_backup) = spawn_mock_nntp(Arc::clone(&st_backup)).await;

    let mut cfg_primary = make_server_cfg("primary", port_primary, 0, 2, 2);
    cfg_primary.username = "u".into();
    cfg_primary.password = "p".into();
    let cfg_backup = make_server_cfg("backup", port_backup, 1, 2, 2);

    let pool = Arc::new(ProviderPool::new(
        vec![cfg_primary, cfg_backup],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    ));
    pool.set_connection_limit_backoff_base(Duration::from_millis(15));

    let (work_tx, work_rx) = mpsc::channel(8);
    for (i, mid) in ids.iter().enumerate() {
        work_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: i,
                    message_id: mid.clone(),
                    expected_bytes: 0,
                },
                group: None,
            })
            .await
            .unwrap();
    }
    drop(work_tx);

    let (res_tx, mut res_rx) = mpsc::channel(8);
    let summary = pool
        .fetch_stream_dynamic(
            work_rx,
            FetchStreamOptions::default(),
            res_tx,
            StreamControl::new(),
        )
        .await;

    assert!(summary.temporary_unavailable.is_none());
    assert!(summary.cancelled_items.is_empty());

    let mut got = HashMap::new();
    while let Some(r) = res_rx.recv().await {
        assert_eq!(r.provider_id, "backup");
        got.insert(r.id, r.outcome.unwrap());
    }
    assert_eq!(got.len(), 3);
    assert!(
        st_primary.connections_accepted.load(Ordering::SeqCst) <= 2,
        "limited primary must not busy-loop reconnect when backup is available"
    );
    srv_primary.abort();
    srv_backup.abort();
}

#[tokio::test]
async fn test_connection_limit_502_exhausted_preserves_retryable_items_even_with_backup_430() {
    let mut bodies = HashMap::new();
    let mid = "<only-on-limited-primary@test>".to_string();
    bodies.insert(mid.clone(), b"secret-on-primary\r\n".to_vec());

    // Primary has the article but is persistently blocked by 502 simultaneous IP limit
    let mut st_primary = Arc::try_unwrap(MockServerState::new(bodies)).ok().unwrap();
    st_primary.auth_502_custom = Some((
        "max number of simultaneous IP addresses reached: 2".to_string(),
        Arc::new(AtomicUsize::new(usize::MAX)),
    ));
    let st_primary = Arc::new(st_primary);
    let (port_primary, srv_primary) = spawn_mock_nntp(Arc::clone(&st_primary)).await;

    // Backup does NOT have the article (returns 430)
    let st_backup = MockServerState::new(HashMap::new());
    let (port_backup, srv_backup) = spawn_mock_nntp(Arc::clone(&st_backup)).await;

    let mut cfg_primary = make_server_cfg("primary", port_primary, 0, 2, 2);
    cfg_primary.username = "u".into();
    cfg_primary.password = "p".into();
    let cfg_backup = make_server_cfg("backup", port_backup, 1, 1, 2);

    let pool = Arc::new(ProviderPool::new(
        vec![cfg_primary, cfg_backup],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    ));
    pool.set_connection_limit_backoff_base(Duration::from_millis(10));

    let (work_tx, work_rx) = mpsc::channel(4);
    work_tx
        .send(DynamicWorkItem {
            item: FetchWorkItem {
                id: 0,
                message_id: mid.clone(),
                expected_bytes: 0,
            },
            group: None,
        })
        .await
        .unwrap();
    drop(work_tx);

    let (res_tx, mut res_rx) = mpsc::channel(4);
    let summary = pool
        .fetch_stream_dynamic(
            work_rx,
            FetchStreamOptions::default(),
            res_tx,
            StreamControl::new(),
        )
        .await;

    let tu = summary
        .temporary_unavailable
        .expect("backup 430 after primary 502 limit must stay recoverable, NOT 430 missing");
    assert_eq!(tu.server_name, "primary");
    assert!(tu
        .reason
        .contains("max number of simultaneous IP addresses reached: 2"));
    assert_eq!(summary.cancelled_items.len(), 1);
    assert_eq!(summary.cancelled_items[0].message_id, mid);
    assert!(
        res_rx.try_recv().is_err(),
        "must NOT emit ArticleNotFound when primary was temporarily blocked by 502 limit"
    );
    srv_primary.abort();
    srv_backup.abort();
}

async fn spawn_concurrent_cap_mock_nntp(
    bodies: HashMap<String, Vec<u8>>,
    max_concurrent_sessions: usize,
    limit_greeting: String,
) -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let bodies = Arc::new(bodies);
    let active = Arc::new(AtomicUsize::new(0));
    let rejected = Arc::new(AtomicUsize::new(0));
    let rejected_ret = Arc::clone(&rejected);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let bodies = Arc::clone(&bodies);
            let active = Arc::clone(&active);
            let rejected = Arc::clone(&rejected);
            let limit_greeting = limit_greeting.clone();
            tokio::spawn(async move {
                let prev = active.fetch_add(1, Ordering::AcqRel);
                struct ActiveGuard(Arc<AtomicUsize>);
                impl Drop for ActiveGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                let _guard = ActiveGuard(active);
                let (r, mut w) = socket.into_split();
                if prev >= max_concurrent_sessions {
                    rejected.fetch_add(1, Ordering::Relaxed);
                    let _ = w.write_all(format!("{limit_greeting}\r\n").as_bytes()).await;
                    let _ = w.flush().await;
                    return;
                }
                if w.write_all(b"200 Mock Cap NNTP ready\r\n").await.is_err() {
                    return;
                }
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let trimmed = line.trim();
                    if trimmed.eq_ignore_ascii_case("QUIT") {
                        let _ = w.write_all(b"205 Bye\r\n").await;
                        break;
                    }
                    if let Some(rest) = trimmed.strip_prefix("BODY ") {
                        let mid = rest.trim();
                        if let Some(body) = bodies.get(mid) {
                            let hdr = format!("222 0 {mid} body\r\n");
                            let _ = w.write_all(hdr.as_bytes()).await;
                            let _ = w.write_all(body).await;
                            let _ = w.write_all(b".\r\n").await;
                        } else {
                            let _ = w.write_all(b"430 No such article\r\n").await;
                        }
                        let _ = w.flush().await;
                    } else {
                        let _ = w.write_all(b"200 OK\r\n").await;
                        let _ = w.flush().await;
                    }
                }
            });
        }
    });
    (port, rejected_ret, handle)
}

#[tokio::test]
async fn test_overprovisioned_connections_shrinks_excess_workers_without_pausing() {
    let total_items = 200usize;
    let mut bodies = HashMap::new();
    for i in 0..total_items {
        bodies.insert(
            format!("<cap-{i}@test>"),
            format!("payload-cap-{i}\r\n").into_bytes(),
        );
    }

    // Server allows 2 concurrent sessions; client is configured with 6 connections.
    let (port, rejected, srv) = spawn_concurrent_cap_mock_nntp(
        bodies,
        2,
        "502 Too many connections".to_string(),
    )
    .await;

    let cfg = make_server_cfg("capped_srv", port, 0, 6, 4);
    let pool = Arc::new(ProviderPool::new(
        vec![cfg],
        ProxyConfig::default(),
        4,
        3,
        0,
        &[],
    ));
    pool.set_connection_limit_backoff_base(Duration::from_millis(20));

    let (work_tx, work_rx) = mpsc::channel(4);
    let (res_tx, mut res_rx) = mpsc::channel(16);
    let feeder = tokio::spawn(async move {
        for i in 0..total_items {
            if work_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: i,
                        message_id: format!("<cap-{i}@test>"),
                        expected_bytes: 0,
                    },
                    group: None,
                })
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let pool_run = Arc::clone(&pool);
    let runner = tokio::spawn(async move {
        pool_run
            .fetch_stream_dynamic(
                work_rx,
                FetchStreamOptions::default(),
                res_tx,
                StreamControl::new(),
            )
            .await
    });

    let mut ok_ids = HashSet::new();
    while let Some(res) = res_rx.recv().await {
        assert!(
            res.outcome.is_ok(),
            "item {} must succeed via surviving connections: {:?}",
            res.id,
            res.outcome
        );
        ok_ids.insert(res.id);
    }

    feeder.await.unwrap();
    let summary = runner.await.unwrap();
    assert_eq!(ok_ids.len(), total_items);
    assert!(summary.temporary_unavailable.is_none());
    assert!(summary.cancelled_items.is_empty());
    assert!(
        rejected.load(Ordering::Relaxed) >= 1,
        "mock should have rejected at least one excess connection"
    );
    srv.abort();
}

#[tokio::test]
async fn test_backoff_window_next_stream_backup_430_stays_retryable() {
    let mut primary_bodies = HashMap::new();
    primary_bodies.insert("<only-primary-y@test>".to_string(), b"only-y\r\n".to_vec());
    let mut st_primary = Arc::try_unwrap(MockServerState::new(primary_bodies))
        .ok()
        .unwrap();
    st_primary.auth_502_custom = Some((
        "max number of simultaneous IP addresses reached: 2".to_string(),
        Arc::new(AtomicUsize::new(1)),
    ));
    let st_primary = Arc::new(st_primary);
    let (port_primary, srv_primary) = spawn_mock_nntp(Arc::clone(&st_primary)).await;

    let mut backup_bodies = HashMap::new();
    backup_bodies.insert("<shared-x@test>".to_string(), b"from-backup-x\r\n".to_vec());
    let st_backup = MockServerState::new(backup_bodies);
    let (port_backup, srv_backup) = spawn_mock_nntp(Arc::clone(&st_backup)).await;

    let mut cfg_primary = make_server_cfg("primary", port_primary, 0, 1, 2);
    cfg_primary.username = "u".into();
    cfg_primary.password = "p".into();
    let cfg_backup = make_server_cfg("backup", port_backup, 1, 1, 2);

    let pool = Arc::new(ProviderPool::new(
        vec![cfg_primary, cfg_backup],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    ));
    // Long enough that stream 2 starts squarely inside primary's backoff window.
    pool.set_connection_limit_backoff_base(Duration::from_secs(2));

    // Stream 1: primary hits 502 IP limit -> enters backoff; backup serves <shared-x@test>.
    let (wtx1, wrx1) = mpsc::channel(4);
    wtx1.send(DynamicWorkItem {
        item: FetchWorkItem {
            id: 0,
            message_id: "<shared-x@test>".into(),
            expected_bytes: 0,
        },
        group: None,
    })
    .await
    .unwrap();
    drop(wtx1);
    let (rtx1, mut rrx1) = mpsc::channel(4);
    let sum1 = pool
        .fetch_stream_dynamic(wrx1, FetchStreamOptions::default(), rtx1, StreamControl::new())
        .await;
    assert!(sum1.temporary_unavailable.is_none());
    let r1 = rrx1.recv().await.unwrap();
    assert_eq!(r1.provider_id, "backup");
    assert!(r1.outcome.is_ok());

    // Stream 2 starts immediately while primary is skipped due to active backoff.
    // Backup returns 430 for <only-primary-y@test>; this MUST remain recoverable, NOT 430 missing!
    let (wtx2, wrx2) = mpsc::channel(4);
    wtx2.send(DynamicWorkItem {
        item: FetchWorkItem {
            id: 1,
            message_id: "<only-primary-y@test>".into(),
            expected_bytes: 0,
        },
        group: None,
    })
    .await
    .unwrap();
    drop(wtx2);
    let (rtx2, mut rrx2) = mpsc::channel(4);
    let sum2 = pool
        .fetch_stream_dynamic(wrx2, FetchStreamOptions::default(), rtx2, StreamControl::new())
        .await;

    let tu = sum2
        .temporary_unavailable
        .expect("backup 430 during primary backoff window must stay recoverable");
    assert_eq!(tu.server_name, "primary");
    assert_eq!(sum2.cancelled_items.len(), 1);
    assert_eq!(sum2.cancelled_items[0].message_id, "<only-primary-y@test>");
    assert!(
        rrx2.try_recv().is_err(),
        "must NOT emit terminal ArticleNotFound while higher-priority provider is backing off"
    );

    srv_primary.abort();
    srv_backup.abort();
}

#[tokio::test]
async fn test_dynamic_stream_late_items_failover_after_primary_group_dies() {
    let total_items = 60usize;
    let mut bodies = HashMap::new();
    for i in 0..total_items {
        bodies.insert(
            format!("<late-{i}@test>"),
            format!("backup-late-{i}\r\n").into_bytes(),
        );
    }

    let mut st_primary = Arc::try_unwrap(MockServerState::new(bodies.clone()))
        .ok()
        .unwrap();
    st_primary.auth_502_custom = Some((
        "max number of simultaneous IP addresses reached: 2".to_string(),
        Arc::new(AtomicUsize::new(usize::MAX)),
    ));
    let st_primary = Arc::new(st_primary);
    let (port_primary, srv_primary) = spawn_mock_nntp(Arc::clone(&st_primary)).await;

    let st_backup = MockServerState::new(bodies);
    let (port_backup, srv_backup) = spawn_mock_nntp(Arc::clone(&st_backup)).await;

    let mut cfg_primary = make_server_cfg("primary", port_primary, 0, 2, 2);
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
    pool.set_connection_limit_backoff_base(Duration::from_millis(15));

    // Feed incrementally via a small bounded channel (cap=4) so later items arrive
    // AFTER primary group 0 has already been marked dead.
    let (work_tx, work_rx) = mpsc::channel(4);
    let (res_tx, mut res_rx) = mpsc::channel(16);
    let feeder = tokio::spawn(async move {
        for i in 0..total_items {
            if i == 2 {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            if work_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: i,
                        message_id: format!("<late-{i}@test>"),
                        expected_bytes: 0,
                    },
                    group: None,
                })
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let pool_run = Arc::clone(&pool);
    let runner = tokio::spawn(async move {
        pool_run
            .fetch_stream_dynamic(
                work_rx,
                FetchStreamOptions::default(),
                res_tx,
                StreamControl::new(),
            )
            .await
    });

    let mut ok_ids = HashSet::new();
    while let Some(res) = res_rx.recv().await {
        assert_eq!(res.provider_id, "backup");
        assert!(res.outcome.is_ok());
        ok_ids.insert(res.id);
    }

    feeder.await.unwrap();
    let summary = runner.await.unwrap();
    assert_eq!(ok_ids.len(), total_items);
    assert!(summary.cancelled_items.is_empty());
    assert!(summary.temporary_unavailable.is_none());

    srv_primary.abort();
    srv_backup.abort();
}

#[tokio::test]
async fn test_overprovisioned_connections_ramps_up_when_server_frees_slots() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let total_items = 200usize;
    let mut bodies = HashMap::new();
    for i in 0..total_items {
        bodies.insert(
            format!("<ramp-{i}@test>"),
            format!("payload-ramp-{i}\r\n").into_bytes(),
        );
    }
    let bodies = Arc::new(bodies);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cap = Arc::new(AtomicUsize::new(2));
    let active = Arc::new(AtomicUsize::new(0));
    let peak_active = Arc::new(AtomicUsize::new(0));
    let served = Arc::new(AtomicUsize::new(0));

    let cap_srv = Arc::clone(&cap);
    let active_srv = Arc::clone(&active);
    let peak_srv = Arc::clone(&peak_active);
    let served_srv = Arc::clone(&served);
    let srv = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let bodies = Arc::clone(&bodies);
            let cap = Arc::clone(&cap_srv);
            let active = Arc::clone(&active_srv);
            let peak = Arc::clone(&peak_srv);
            let served = Arc::clone(&served_srv);
            tokio::spawn(async move {
                let prev = active.fetch_add(1, Ordering::AcqRel);
                struct ActiveGuard(Arc<AtomicUsize>);
                impl Drop for ActiveGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                let _guard = ActiveGuard(Arc::clone(&active));
                let (r, mut w) = socket.into_split();
                if prev >= cap.load(Ordering::Acquire) {
                    let _ = w.write_all(b"502 Too many connections\r\n").await;
                    let _ = w.flush().await;
                    return;
                }
                let cur = prev + 1;
                peak.fetch_max(cur, Ordering::AcqRel);
                if w.write_all(b"200 Mock Ramp NNTP ready\r\n").await.is_err() {
                    return;
                }
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let trimmed = line.trim();
                    if trimmed.eq_ignore_ascii_case("QUIT") {
                        let _ = w.write_all(b"205 Bye\r\n").await;
                        break;
                    }
                    if let Some(rest) = trimmed.strip_prefix("BODY ") {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                        let mid = rest.trim();
                        if let Some(body) = bodies.get(mid) {
                            let hdr = format!("222 0 {mid} body\r\n");
                            let _ = w.write_all(hdr.as_bytes()).await;
                            let _ = w.write_all(body).await;
                            let _ = w.write_all(b".\r\n").await;
                            let done = served.fetch_add(1, Ordering::AcqRel) + 1;
                            if done == 20 {
                                // Free up extra server connection slots mid-stream!
                                cap.store(4, Ordering::Release);
                            }
                        } else {
                            let _ = w.write_all(b"430 No such article\r\n").await;
                        }
                        let _ = w.flush().await;
                    }
                }
            });
        }
    });

    let cfg = make_server_cfg("ramp_srv", port, 0, 6, 2);
    let pool = Arc::new(ProviderPool::new(
        vec![cfg],
        ProxyConfig::default(),
        2,
        3,
        0,
        &[],
    ));
    pool.set_connection_limit_backoff_base(Duration::from_millis(15));

    let (work_tx, work_rx) = mpsc::channel(16);
    let (res_tx, mut res_rx) = mpsc::channel(32);
    let feeder = tokio::spawn(async move {
        for i in 0..total_items {
            if work_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: i,
                        message_id: format!("<ramp-{i}@test>"),
                        expected_bytes: 0,
                    },
                    group: None,
                })
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let pool_run = Arc::clone(&pool);
    let runner = tokio::spawn(async move {
        pool_run
            .fetch_stream_dynamic(
                work_rx,
                FetchStreamOptions::default(),
                res_tx,
                StreamControl::new(),
            )
            .await
    });

    let mut ok_ids = HashSet::new();
    while let Some(res) = res_rx.recv().await {
        assert!(res.outcome.is_ok());
        ok_ids.insert(res.id);
    }

    feeder.await.unwrap();
    let summary = runner.await.unwrap();
    assert_eq!(ok_ids.len(), total_items);
    assert!(summary.temporary_unavailable.is_none());
    assert!(summary.cancelled_items.is_empty());
    assert!(
        peak_active.load(Ordering::Acquire) >= 3,
        "parked excess workers should ramp up 1-by-1 in the same stream once server frees slots (peak={})",
        peak_active.load(Ordering::Acquire)
    );

    srv.abort();
}
