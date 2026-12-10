use super::*;
use crate::protocol::dot_stuff_body;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

#[derive(Clone)]
enum MockAction {
    Ok,
    StatusOnce {
        code: u16,
        msg: String,
        remaining: Arc<AtomicUsize>,
    },
    StatusAlways {
        code: u16,
        msg: String,
    },
    HoldForever,
    HoldUntil {
        arrived: Arc<Notify>,
        release: Arc<Notify>,
    },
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
                if write_half
                    .write_all(b"200 Mock NNTP Ready\r\n")
                    .await
                    .is_err()
                {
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
                                    let prior = reader_in_flight.fetch_add(1, Ordering::SeqCst);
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
                        let custom_err = st.auth_502_custom.as_ref().and_then(|(msg, rem)| loop {
                            let cur = rem.load(Ordering::SeqCst);
                            if cur == 0 {
                                return None;
                            }
                            if cur == usize::MAX {
                                return Some(msg.clone());
                            }
                            if rem
                                .compare_exchange(cur, cur - 1, Ordering::SeqCst, Ordering::SeqCst)
                                .is_ok()
                            {
                                return Some(msg.clone());
                            }
                        });
                        if let Some(msg) = custom_err {
                            let resp = format!("502 {msg}\r\n");
                            let _ = write_half.write_all(resp.as_bytes()).await;
                            let _ = write_half.flush().await;
                            break;
                        } else if st.auth_fail_502 {
                            let _ = write_half.write_all(b"502 Authentication failed\r\n").await;
                            let _ = write_half.flush().await;
                            break;
                        } else {
                            let _ = write_half.write_all(b"281 Ok\r\n").await;
                            let _ = write_half.flush().await;
                        }
                    } else if let Some(mid) = cmd.strip_prefix("STAT ") {
                        let mid = mid.trim();
                        if st.bodies.contains_key(mid) {
                            let resp = format!("223 0 {mid}\r\n");
                            if write_half.write_all(resp.as_bytes()).await.is_err() {
                                break;
                            }
                        } else if write_half
                            .write_all(b"430 No such article\r\n")
                            .await
                            .is_err()
                        {
                            break;
                        }
                        let _ = write_half.flush().await;
                    } else if let Some(mid) = cmd.strip_prefix("BODY ") {
                        let mid = mid.trim().to_string();
                        *st.requests_per_id.lock().entry(mid.clone()).or_insert(0) += 1;

                        if !st.proc_delay.is_zero() {
                            tokio::time::sleep(st.proc_delay).await;
                        }

                        let action = st.actions.get(&mid).cloned().unwrap_or(MockAction::Ok);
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
                                    let _ = write_half.write_all(b"430 No such article\r\n").await;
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
                                    let _ = write_half.write_all(b"430 No such article\r\n").await;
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

fn make_server_cfg(
    name: &str,
    port: u16,
    priority: u8,
    connections: usize,
    depth: usize,
) -> ServerConfig {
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
        let body =
            format!("=ybegin line=128 size=16 name=f.bin\r\n.body_{i}\r\n=yend\r\n").into_bytes();
        bodies.insert(mid.clone(), body);
        ids.push(mid);
    }

    // 1) Verify `fetch_batch` recovers cleanly from mid-pipeline 503
    {
        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
            .ok()
            .unwrap();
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
        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
            .ok()
            .unwrap();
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
        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
            .ok()
            .unwrap();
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
        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
            .ok()
            .unwrap();
        st.auth_fail_502 = true;
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;
        let mut cfg = make_server_cfg("auth_srv", port, 0, 1, 2);
        cfg.username = "alice".into();
        cfg.password = "wrong".into();
        let pool = Arc::new(ProviderPool::new(
            vec![cfg],
            ProxyConfig::default(),
            2,
            3,
            0,
            &[],
        ));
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
        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
            .ok()
            .unwrap();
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
        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
            .ok()
            .unwrap();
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

    let mut primary_st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
        .ok()
        .unwrap();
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

    let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
        .ok()
        .unwrap();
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

    let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
        .ok()
        .unwrap();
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

    let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
        .ok()
        .unwrap();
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
                excluded_servers: Vec::new(),
            })
            .await
            .unwrap();
    }
    drop(work_tx);

    let stream_task = tokio::spawn({
        let pool = Arc::clone(&pool);
        let control = control.clone();
        async move {
            pool.fetch_stream_dynamic(work_rx, FetchStreamOptions::default(), res_tx, control)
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

    let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
        .ok()
        .unwrap();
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
            pool.fetch_stream_dynamic(work_rx, FetchStreamOptions::default(), res_tx, control)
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
                excluded_servers: Vec::new(),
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
                excluded_servers: Vec::new(),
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
            pool.fetch_stream_dynamic(bg_rx, FetchStreamOptions::default(), bg_res_tx, bg_control)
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
                excluded_servers: Vec::new(),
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

    let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
        .ok()
        .unwrap();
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
            excluded_servers: Vec::new(),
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

    let mut st_primary = Arc::try_unwrap(MockServerState::new(bodies.clone()))
        .ok()
        .unwrap();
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
                excluded_servers: Vec::new(),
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
            excluded_servers: Vec::new(),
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
                    let _ = w
                        .write_all(format!("{limit_greeting}\r\n").as_bytes())
                        .await;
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
    let (port, rejected, srv) =
        spawn_concurrent_cap_mock_nntp(bodies, 2, "502 Too many connections".to_string()).await;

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
                    excluded_servers: Vec::new(),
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
        excluded_servers: Vec::new(),
    })
    .await
    .unwrap();
    drop(wtx1);
    let (rtx1, mut rrx1) = mpsc::channel(4);
    let sum1 = pool
        .fetch_stream_dynamic(
            wrx1,
            FetchStreamOptions::default(),
            rtx1,
            StreamControl::new(),
        )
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
        excluded_servers: Vec::new(),
    })
    .await
    .unwrap();
    drop(wtx2);
    let (rtx2, mut rrx2) = mpsc::channel(4);
    let sum2 = pool
        .fetch_stream_dynamic(
            wrx2,
            FetchStreamOptions::default(),
            rtx2,
            StreamControl::new(),
        )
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
                    excluded_servers: Vec::new(),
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
                    excluded_servers: Vec::new(),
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
    use super::dynamic_stream::allocate_group_workers;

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
    use super::dynamic_stream::{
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
async fn test_dynamic_stream_same_tier_small_max_connections_serves_430_and_never_hangs() {
    let total_items = 6usize;
    let mut bodies_b = HashMap::new();
    let mut bodies_a = HashMap::new();
    for i in 0..total_items {
        let mid = format!("<same-tier-mc-{i}@test>");
        let body = format!("payload-same-tier-{i}\r\n").into_bytes();
        bodies_b.insert(mid.clone(), body.clone());
        // prov_a misses article 0 (returns 430) and serves articles 1..6.
        if i > 0 {
            bodies_a.insert(mid, body);
        }
    }

    let st_a = MockServerState::new(bodies_a);
    let st_b = MockServerState::new(bodies_b.clone());
    let (port_a, srv_a) = spawn_mock_nntp(Arc::clone(&st_a)).await;
    let (port_b, srv_b) = spawn_mock_nntp(Arc::clone(&st_b)).await;

    let cfg_a = make_server_cfg("prov_a", port_a, 0, 2, 2);
    let cfg_b = make_server_cfg("prov_b", port_b, 0, 2, 2);
    let pool = Arc::new(ProviderPool::new(
        vec![cfg_a, cfg_b],
        ProxyConfig::default(),
        4,
        2,
        0,
        &[],
    ));

    // Subcases (a) max_connections = 2 and (b) max_connections = 1 with work_tx kept OPEN.
    for max_connections in [2usize, 1usize] {
        let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(16);
        let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(16);
        for i in 0..total_items {
            work_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: i,
                        message_id: format!("<same-tier-mc-{i}@test>"),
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
                    FetchStreamOptions {
                        max_connections,
                        ..Default::default()
                    },
                    res_tx,
                    StreamControl::new(),
                )
                .await
            }
        });

        let mut got = HashMap::new();
        tokio::time::timeout(Duration::from_secs(5), async {
            while got.len() < total_items {
                let res = res_rx
                    .recv()
                    .await
                    .expect("result channel closed before all items arrived");
                assert_eq!(
                    res.outcome.as_ref().expect("article delivery must succeed"),
                    &bodies_b[&res.message_id]
                );
                got.insert(res.id, res);
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!("open-input dynamic stream hung with max_connections={max_connections}")
        });
        assert_eq!(
            got[&0].provider_id, "prov_b",
            "article 0 (430 on prov_a) must be served by same-tier prov_b"
        );

        drop(work_tx);
        assert!(tokio::time::timeout(Duration::from_secs(5), res_rx.recv())
            .await
            .expect("result channel must close promptly after work_tx drop")
            .is_none());
        let summary = tokio::time::timeout(Duration::from_secs(5), stream_task)
            .await
            .expect("stream task must finish promptly")
            .unwrap();
        assert!(summary.cancelled_items.is_empty());
    }

    // Subcase (c): max_connections = 2 with work_tx dropped immediately (bounded/PAR2 mode), 10x.
    for iter in 0..10usize {
        let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(16);
        let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(16);
        for i in 0..total_items {
            work_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: i,
                        message_id: format!("<same-tier-mc-{i}@test>"),
                        expected_bytes: 0,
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
                    FetchStreamOptions {
                        max_connections: 2,
                        ..Default::default()
                    },
                    res_tx,
                    StreamControl::new(),
                )
                .await
            }
        });

        let mut got = HashMap::new();
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(res) = res_rx.recv().await {
                assert_eq!(
                    res.outcome.as_ref().unwrap_or_else(|e| panic!(
                        "iter {iter}: unexpected error on {}: {e}",
                        res.id
                    )),
                    &bodies_b[&res.message_id]
                );
                got.insert(res.id, res);
            }
        })
        .await
        .unwrap_or_else(|_| panic!("iter {iter}: bounded dynamic stream hung"));
        assert_eq!(got.len(), total_items, "iter {iter}: missing articles");
        assert_eq!(got[&0].provider_id, "prov_b");

        let summary = tokio::time::timeout(Duration::from_secs(5), stream_task)
            .await
            .expect("bounded stream task must finish promptly")
            .unwrap();
        assert!(summary.cancelled_items.is_empty());
    }

    // Also verify bounded `fetch_stream` (`stream.rs`) with max_connections = 1 and 2.
    for max_connections in [1usize, 2usize] {
        let items: Vec<FetchWorkItem> = (0..total_items)
            .map(|i| FetchWorkItem {
                id: i,
                message_id: format!("<same-tier-mc-{i}@test>"),
                expected_bytes: 0,
            })
            .collect();
        let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(16);
        let cancel = Arc::new(AtomicBool::new(false));
        let stream_task = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move {
                pool.fetch_stream(
                    items,
                    FetchStreamOptions {
                        max_connections,
                        ..Default::default()
                    },
                    res_tx,
                    cancel,
                )
                .await
            }
        });

        let mut got = HashMap::new();
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(res) = res_rx.recv().await {
                assert_eq!(
                    res.outcome.as_ref().expect("fetch_stream must succeed"),
                    &bodies_b[&res.message_id]
                );
                got.insert(res.id, res);
            }
        })
        .await
        .unwrap_or_else(|_| panic!("fetch_stream hung with max_connections={max_connections}"));
        assert_eq!(got.len(), total_items);
        assert_eq!(got[&0].provider_id, "prov_b");

        let summary = tokio::time::timeout(Duration::from_secs(5), stream_task)
            .await
            .expect("fetch_stream task must finish promptly")
            .unwrap();
        assert!(summary.cancelled_items.is_empty());
    }

    srv_a.abort();
    srv_b.abort();
}

#[tokio::test]
async fn test_dynamic_stream_hp_preemption_flap_deterministic_keeps_idle_worker_alive() {
    use super::runtime::HpPreemptTestHook;

    let mut bodies_a = HashMap::new();
    let mut bodies_b = HashMap::new();
    for i in 0..4usize {
        let mid = format!("<hp-flap-warm-{i}@test>");
        let body = format!("warm-{i}\r\n").into_bytes();
        bodies_a.insert(mid.clone(), body.clone());
        bodies_b.insert(mid, body);
    }
    for i in 1000..1004usize {
        bodies_b.insert(
            format!("<hp-flap-b-only-{i}@test>"),
            format!("b-only-{i}\r\n").into_bytes(),
        );
    }

    let st_a = MockServerState::new(bodies_a);
    let st_b = MockServerState::new(bodies_b.clone());
    let (port_a, srv_a) = spawn_mock_nntp(st_a).await;
    let (port_b, srv_b) = spawn_mock_nntp(st_b).await;

    let cfg_a = make_server_cfg("prov_a", port_a, 0, 4, 2);
    let cfg_b = make_server_cfg("prov_b", port_b, 0, 4, 2);
    let pool = Arc::new(ProviderPool::new(
        vec![cfg_a, cfg_b],
        ProxyConfig::default(),
        4,
        2,
        0,
        &[],
    ));
    let b_rt = pool
        .providers
        .lock()
        .iter()
        .find(|p| p.name() == "prov_b")
        .expect("prov_b must exist")
        .clone();

    let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(16);
    let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(16);

    let stream_task = tokio::spawn(async move {
        pool.fetch_stream_dynamic(
            work_rx,
            FetchStreamOptions {
                max_connections: 2,
                ..Default::default()
            },
            res_tx,
            StreamControl::new(),
        )
        .await
    });

    // Warm up both providers (directing items 2..4 specifically to prov_b so prov_b's sole worker
    // is guaranteed to acquire its permit and park idle in `select!(wait_high_priority_start, ...)`).
    for i in 0..4usize {
        let excluded_servers = if i < 2 {
            vec!["prov_b".to_string()]
        } else {
            vec!["prov_a".to_string()]
        };
        work_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: i,
                    message_id: format!("<hp-flap-warm-{i}@test>"),
                    expected_bytes: 0,
                },
                group: None,
                excluded_servers,
            })
            .await
            .unwrap();
    }

    let mut warmed = HashSet::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while warmed.len() < 4 {
            let res = res_rx
                .recv()
                .await
                .expect("result channel closed during warm-up");
            assert!(res.outcome.is_ok(), "warm-up item {} failed", res.id);
            if res.id >= 2 {
                assert_eq!(res.provider_id, "prov_b");
            }
            warmed.insert(res.id);
        }
    })
    .await
    .expect("warm-up articles must complete promptly");

    // Let prov_b's idle worker return to the top of its loop and park holding its permit.
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Deterministically force the exact flap window: worker observes `wait_high_priority_start()`
    // and pauses on the hook; we drop `hp_guard` so `has_high_priority_waiters()` is guaranteed
    // `false`, then release the worker into the post-fill check.
    let hook = HpPreemptTestHook::new();
    b_rt.set_hp_preempt_hook(Some(Arc::clone(&hook)));
    let hp_guard = b_rt.enter_high_priority();
    tokio::time::timeout(Duration::from_secs(3), hook.wait_hit())
        .await
        .expect("prov_b idle worker must hit wait_high_priority_start hook");
    drop(hp_guard);
    hook.release();
    b_rt.set_hp_preempt_hook(None);

    // Send prov_b-only articles on the still-open stream: prov_b's worker must still be alive.
    for i in 1000..1004usize {
        work_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: i,
                    message_id: format!("<hp-flap-b-only-{i}@test>"),
                    expected_bytes: 0,
                },
                group: None,
                excluded_servers: Vec::new(),
            })
            .await
            .unwrap();
    }

    let mut got = HashMap::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while got.len() < 4 {
            let res = res_rx
                .recv()
                .await
                .expect("result channel closed before prov_b-only articles completed");
            let body = res.outcome.as_ref().unwrap_or_else(|e| {
                panic!(
                    "prov_b-only article {} must not fail after HP flap (got {e})",
                    res.id
                )
            });
            assert_eq!(res.provider_id, "prov_b");
            assert_eq!(body, &bodies_b[&res.message_id]);
            got.insert(res.id, res);
        }
    })
    .await
    .expect("prov_b-only articles must succeed promptly after HP preemption flap");

    drop(work_tx);
    assert!(tokio::time::timeout(Duration::from_secs(5), res_rx.recv())
        .await
        .expect("result channel must close promptly after work_tx drop")
        .is_none());
    let summary = tokio::time::timeout(Duration::from_secs(5), stream_task)
        .await
        .expect("stream task must finish promptly")
        .unwrap();
    assert!(summary.cancelled_items.is_empty());
    assert!(summary.auth_failure.is_none());
    assert!(summary.temporary_unavailable.is_none());

    srv_a.abort();
    srv_b.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_dynamic_stream_hp_preemption_flap_stress_both_budgets() {
    let mut bodies_a = HashMap::new();
    let mut bodies_b = HashMap::new();
    for i in 0..4usize {
        let mid = format!("<hp-stress-warm-{i}@test>");
        let body = format!("stress-warm-{i}\r\n").into_bytes();
        bodies_a.insert(mid.clone(), body.clone());
        bodies_b.insert(mid, body);
    }
    for round in 0..4usize {
        for j in 0..4usize {
            let id = 1000 + round * 10 + j;
            bodies_b.insert(
                format!("<hp-stress-b-{id}@test>"),
                format!("stress-b-only-{id}\r\n").into_bytes(),
            );
        }
    }

    let st_a = MockServerState::new(bodies_a);
    let st_b = MockServerState::new(bodies_b.clone());
    let (port_a, srv_a) = spawn_mock_nntp(st_a).await;
    let (port_b, srv_b) = spawn_mock_nntp(st_b).await;

    for (max_connections, prov_b_conns) in [(2usize, 4usize), (0usize, 1usize)] {
        let cfg_a = make_server_cfg("prov_a", port_a, 0, 4, 2);
        let cfg_b = make_server_cfg("prov_b", port_b, 0, prov_b_conns, 2);
        let pool = Arc::new(ProviderPool::new(
            vec![cfg_a, cfg_b],
            ProxyConfig::default(),
            4,
            2,
            0,
            &[],
        ));
        let b_rt = pool
            .providers
            .lock()
            .iter()
            .find(|p| p.name() == "prov_b")
            .expect("prov_b must exist")
            .clone();

        let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(16);
        let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(16);

        let stream_task = tokio::spawn(async move {
            pool.fetch_stream_dynamic(
                work_rx,
                FetchStreamOptions {
                    max_connections,
                    ..Default::default()
                },
                res_tx,
                StreamControl::new(),
            )
            .await
        });

        // Warm up both providers so prov_b's sole worker holds a permit.
        for i in 0..4usize {
            let excluded_servers = if i < 2 {
                vec!["prov_b".to_string()]
            } else {
                vec!["prov_a".to_string()]
            };
            work_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: i,
                        message_id: format!("<hp-stress-warm-{i}@test>"),
                        expected_bytes: 0,
                    },
                    group: None,
                    excluded_servers,
                })
                .await
                .unwrap();
        }
        let mut warmed = 0usize;
        tokio::time::timeout(Duration::from_secs(5), async {
            while warmed < 4 {
                let res = res_rx
                    .recv()
                    .await
                    .expect("result channel closed during stress warm-up");
                assert!(res.outcome.is_ok());
                warmed += 1;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "warm-up hung for max_connections={max_connections}, prov_b_conns={prov_b_conns}"
            )
        });

        for round in 0..4usize {
            tokio::time::sleep(Duration::from_millis(10)).await;
            for k in 0..400usize {
                let hp = b_rt.enter_high_priority();
                for _ in 0..(k % 32) {
                    std::hint::spin_loop();
                }
                if k % 8 == 7 {
                    tokio::task::yield_now().await;
                }
                drop(hp);
                if k % 16 == 15 {
                    tokio::task::yield_now().await;
                }
            }

            let base = 1000 + round * 10;
            for j in 0..4usize {
                let id = base + j;
                work_tx
                    .send(DynamicWorkItem {
                        item: FetchWorkItem {
                            id,
                            message_id: format!("<hp-stress-b-{id}@test>"),
                            expected_bytes: 0,
                        },
                        group: None,
                        excluded_servers: Vec::new(),
                    })
                    .await
                    .unwrap();
            }

            let mut round_got = HashSet::new();
            tokio::time::timeout(Duration::from_secs(5), async {
                while round_got.len() < 4 {
                    let res = res_rx.recv().await.unwrap_or_else(|| {
                        panic!(
                            "result channel closed early in round {round} (max_connections={max_connections}, prov_b_conns={prov_b_conns})"
                        )
                    });
                    let body = res.outcome.as_ref().unwrap_or_else(|e| {
                        panic!(
                            "round {round} item {} failed (max_connections={max_connections}, prov_b_conns={prov_b_conns}): {e}",
                            res.id
                        )
                    });
                    assert_eq!(res.provider_id, "prov_b");
                    assert_eq!(body, &bodies_b[&res.message_id]);
                    round_got.insert(res.id);
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "round {round} hung (max_connections={max_connections}, prov_b_conns={prov_b_conns})"
                )
            });
        }

        drop(work_tx);
        assert!(tokio::time::timeout(Duration::from_secs(5), res_rx.recv())
            .await
            .expect("result channel must close promptly after work_tx drop")
            .is_none());
        let summary = tokio::time::timeout(Duration::from_secs(5), stream_task)
            .await
            .expect("stream task must finish promptly")
            .unwrap();
        assert!(summary.cancelled_items.is_empty());
    }

    srv_a.abort();
    srv_b.abort();
}

#[tokio::test]
async fn test_dynamic_and_static_worker_notify_on_in_flight_zero_with_nonempty_queue() {
    use super::dynamic_stream::{DynamicGroupState, DynamicQueuedItem, NextDynamicGroup};
    use super::stream::{GroupQueueState, QueuedItem};
    use std::collections::VecDeque;

    // ── Part A: dynamic_worker.rs (`run_dynamic_stream_worker`) ───────────────
    {
        let mid = "<n2-dyn-0@test>".to_string();
        let body = b"n2-dyn-body-0\r\n".to_vec();
        let arrived = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let mut bodies = HashMap::new();
        bodies.insert(mid.clone(), body.clone());
        let mut st_mock = Arc::try_unwrap(MockServerState::new(bodies)).ok().unwrap();
        st_mock.actions.insert(
            mid.clone(),
            MockAction::HoldUntil {
                arrived: Arc::clone(&arrived),
                release: Arc::clone(&release),
            },
        );
        let (port_a, srv_a) = spawn_mock_nntp(Arc::new(st_mock)).await;

        let cfg_a = make_server_cfg("prov_a", port_a, 0, 2, 1);
        let pool = Arc::new(ProviderPool::new(
            vec![cfg_a],
            ProxyConfig::default(),
            1,
            2,
            0,
            &[],
        ));
        let prov_a = pool.providers.lock()[0].clone();

        let item0 = DynamicQueuedItem {
            item: FetchWorkItem {
                id: 0,
                message_id: mid,
                expected_bytes: 0,
            },
            group: None,
            attempts_by_provider: vec![0, 0],
            done_providers: vec![false, true],
            tried_providers: Vec::new(),
            last_error: None,
            corrupt_payload_err: None,
            connection_limit_hit: None,
            primary_auth_hit: None,
            saw_healthy_430: false,
            from_corrupt_failover: false,
        };
        // Straggler item already done on prov_a keeps `st.queue` NON-EMPTY when `in_flight_total`
        // drops to 0.
        let item1_straggler = DynamicQueuedItem {
            item: FetchWorkItem {
                id: 1,
                message_id: "<n2-dyn-straggler@test>".to_string(),
                expected_bytes: 0,
            },
            group: None,
            attempts_by_provider: vec![1, 0],
            done_providers: vec![true, false],
            tried_providers: vec!["prov_a".to_string()],
            last_error: None,
            corrupt_payload_err: None,
            connection_limit_hit: None,
            primary_auth_hit: None,
            saw_healthy_430: false,
            from_corrupt_failover: false,
        };

        let shared = Arc::new(Mutex::new(DynamicGroupState {
            queue: VecDeque::from([item0, item1_straggler]),
            in_flight_total: 0,
            input_closed: true,
            provider_names: vec!["prov_a".to_string(), "prov_b".to_string()],
            alive_providers: vec![true, false],
            live_workers_by_provider: vec![2, 0],
            excess_parked_by_provider: vec![0, 0],
            ramp_permit_tokens: vec![0, 0],
            ramp_success_counter: vec![0, 0],
            ramp_success_threshold: vec![16, 16],
            cancelled_out: Vec::new(),
            required_failure: None,
            temporary_unavailable: None,
            auth_failure: None,
            group_limit_hit: None,
            group_auth_hit: None,
            provider_warnings: Vec::new(),
            quota_alerts: Vec::new(),
        }));
        let work_notify = Arc::new(Notify::new());
        let downstream_groups: Arc<[NextDynamicGroup]> = Arc::from([]);
        let control = StreamControl::new();
        let internal_stop = Arc::new(AtomicBool::new(false));
        let feeder_done = Arc::new(AtomicBool::new(true));

        // Pre-fill capacity-1 `result_tx` so after decrementing `in_flight_total` to 0 the worker
        // blocks in `result_tx.send(...)` BEFORE exiting or dropping `DynamicLiveWorkerGuard`.
        let (result_tx, mut result_rx) = mpsc::channel::<FetchWorkResult>(1);
        result_tx
            .try_send(FetchWorkResult {
                id: usize::MAX,
                message_id: "<n2-dyn-blocker@test>".to_string(),
                provider_id: "blocker".to_string(),
                outcome: Ok(Vec::new()),
                decoded: None,
                wire_bytes: 0,
                tried_providers: Vec::new(),
            })
            .unwrap();

        let arrived_fut = arrived.notified();
        tokio::pin!(arrived_fut);
        arrived_fut.as_mut().enable();

        let worker_handle = tokio::spawn({
            let shared = Arc::clone(&shared);
            let work_notify = Arc::clone(&work_notify);
            async move {
                pool.run_dynamic_stream_worker(
                    prov_a,
                    0,
                    0,
                    2,
                    ArticleProviderContext::default(),
                    shared,
                    work_notify,
                    downstream_groups,
                    result_tx,
                    control,
                    internal_stop,
                    feeder_done,
                    false,
                    false,
                )
                .await;
            }
        });

        tokio::time::timeout(Duration::from_secs(2), arrived_fut)
            .await
            .expect("dynamic worker must send BODY for item 0");
        assert_eq!(shared.lock().in_flight_total, 1);

        let woke = work_notify.notified();
        tokio::pin!(woke);
        woke.as_mut().enable();
        release.notify_one();

        // Must wake while `result_tx` is still full and `st.queue` still holds the straggler.
        tokio::time::timeout(Duration::from_secs(2), woke)
            .await
            .expect("dynamic worker must notify work_notify when in_flight_total drops to 0 even with non-empty queue");
        {
            let st = shared.lock();
            assert_eq!(st.in_flight_total, 0);
            assert_eq!(st.queue.len(), 1);
        }

        let dummy = result_rx.recv().await.expect("dummy blocker must arrive");
        assert_eq!(dummy.id, usize::MAX);
        let res0 = tokio::time::timeout(Duration::from_secs(2), result_rx.recv())
            .await
            .expect("item 0 result must arrive after unblocking channel")
            .expect("item 0 result must be Some");
        assert_eq!(res0.id, 0);
        assert_eq!(res0.outcome.unwrap(), body);

        tokio::time::timeout(Duration::from_secs(2), worker_handle)
            .await
            .expect("dynamic worker must exit cleanly")
            .unwrap();
        srv_a.abort();
    }

    // ── Part B: stream.rs (`run_stream_worker`) ──────────────────────────────
    {
        let mid = "<n2-static-0@test>".to_string();
        let body = b"n2-static-body-0\r\n".to_vec();
        let arrived = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let mut bodies = HashMap::new();
        bodies.insert(mid.clone(), body.clone());
        let mut st_mock = Arc::try_unwrap(MockServerState::new(bodies)).ok().unwrap();
        st_mock.actions.insert(
            mid.clone(),
            MockAction::HoldUntil {
                arrived: Arc::clone(&arrived),
                release: Arc::clone(&release),
            },
        );
        let (port_a, srv_a) = spawn_mock_nntp(Arc::new(st_mock)).await;

        let cfg_a = make_server_cfg("prov_a", port_a, 0, 2, 1);
        let pool = Arc::new(ProviderPool::new(
            vec![cfg_a],
            ProxyConfig::default(),
            1,
            2,
            0,
            &[],
        ));
        let prov_a = pool.providers.lock()[0].clone();

        let item0 = QueuedItem {
            item: FetchWorkItem {
                id: 0,
                message_id: mid,
                expected_bytes: 0,
            },
            attempts_by_provider: vec![0, 0],
            done_providers: vec![false, true],
            last_error: None,
            connection_limit_hit: None,
            primary_auth_hit: None,
            saw_healthy_430: false,
        };
        let item1_straggler = QueuedItem {
            item: FetchWorkItem {
                id: 1,
                message_id: "<n2-static-straggler@test>".to_string(),
                expected_bytes: 0,
            },
            attempts_by_provider: vec![1, 0],
            done_providers: vec![true, false],
            last_error: None,
            connection_limit_hit: None,
            primary_auth_hit: None,
            saw_healthy_430: false,
        };

        let shared = Arc::new(Mutex::new(GroupQueueState {
            queue: VecDeque::from([item0, item1_straggler]),
            in_flight_total: 0,
            alive_providers: vec![true, false],
            live_workers_by_provider: vec![2, 0],
            fallthrough: Vec::new(),
            cancelled_out: Vec::new(),
            required_failure: None,
            temporary_unavailable: None,
            group_limit_hit: None,
            auth_failure: None,
            provider_warnings: Vec::new(),
            quota_alerts: Vec::new(),
        }));
        let work_notify = Arc::new(Notify::new());
        let cancel = Arc::new(AtomicBool::new(false));
        let internal_stop = Arc::new(AtomicBool::new(false));
        let stop_notify = Arc::new(Notify::new());

        let (result_tx, mut result_rx) = mpsc::channel::<FetchWorkResult>(1);
        result_tx
            .try_send(FetchWorkResult {
                id: usize::MAX,
                message_id: "<n2-static-blocker@test>".to_string(),
                provider_id: "blocker".to_string(),
                outcome: Ok(Vec::new()),
                decoded: None,
                wire_bytes: 0,
                tried_providers: Vec::new(),
            })
            .unwrap();

        let arrived_fut = arrived.notified();
        tokio::pin!(arrived_fut);
        arrived_fut.as_mut().enable();

        let worker_handle = tokio::spawn({
            let shared = Arc::clone(&shared);
            let work_notify = Arc::clone(&work_notify);
            async move {
                pool.run_stream_worker(
                    prov_a,
                    0,
                    0,
                    false,
                    2,
                    None,
                    ArticleProviderContext::default(),
                    shared,
                    work_notify,
                    result_tx,
                    cancel,
                    internal_stop,
                    stop_notify,
                )
                .await;
            }
        });

        tokio::time::timeout(Duration::from_secs(2), arrived_fut)
            .await
            .expect("static stream worker must send BODY for item 0");
        assert_eq!(shared.lock().in_flight_total, 1);

        let woke = work_notify.notified();
        tokio::pin!(woke);
        woke.as_mut().enable();
        release.notify_one();

        tokio::time::timeout(Duration::from_secs(2), woke)
            .await
            .expect("static stream worker must notify work_notify when in_flight_total drops to 0 even with non-empty queue");
        {
            let st = shared.lock();
            assert_eq!(st.in_flight_total, 0);
            assert_eq!(st.queue.len(), 1);
        }

        let dummy = result_rx.recv().await.expect("dummy blocker must arrive");
        assert_eq!(dummy.id, usize::MAX);
        let res0 = tokio::time::timeout(Duration::from_secs(2), result_rx.recv())
            .await
            .expect("item 0 result must arrive after unblocking channel")
            .expect("item 0 result must be Some");
        assert_eq!(res0.id, 0);
        assert_eq!(res0.outcome.unwrap(), body);

        tokio::time::timeout(Duration::from_secs(2), worker_handle)
            .await
            .expect("static stream worker must exit cleanly")
            .unwrap();
        srv_a.abort();
    }
}

#[tokio::test]
async fn test_dynamic_live_worker_guard_drop_marks_exhausted_dead_and_wakes() {
    use super::dynamic_stream::{DynamicGroupState, NextDynamicGroup};
    use std::collections::VecDeque;

    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("prov_a", 1, 0, 2, 2)],
        ProxyConfig::default(),
        2,
        2,
        0,
        &[],
    ));
    let prov_a = pool.providers.lock()[0].clone();

    let make_group = |live_workers: usize, input_closed: bool| {
        Arc::new(Mutex::new(DynamicGroupState {
            queue: VecDeque::new(),
            in_flight_total: 0,
            input_closed,
            provider_names: vec!["prov_a".to_string()],
            alive_providers: vec![true],
            live_workers_by_provider: vec![live_workers],
            excess_parked_by_provider: vec![0],
            ramp_permit_tokens: vec![0],
            ramp_success_counter: vec![0],
            ramp_success_threshold: vec![16],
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

    // Subcase A: last live worker exits with closed input -> provider marked dead and notified.
    {
        let shared = make_group(1, true);
        let work_notify = Arc::new(Notify::new());
        let woke = work_notify.notified();
        tokio::pin!(woke);
        woke.as_mut().enable();

        let (result_tx, _result_rx) = mpsc::channel::<FetchWorkResult>(4);
        let downstream_groups: Arc<[NextDynamicGroup]> = Arc::from([]);
        pool.run_dynamic_stream_worker(
            Arc::clone(&prov_a),
            0,
            0,
            2,
            ArticleProviderContext::default(),
            Arc::clone(&shared),
            Arc::clone(&work_notify),
            downstream_groups,
            result_tx,
            StreamControl::new(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            false,
            false,
        )
        .await;

        {
            let st = shared.lock();
            assert_eq!(st.live_workers_by_provider[0], 0);
            assert!(!st.alive_providers[0]);
        }
        tokio::time::timeout(Duration::from_millis(200), woke)
            .await
            .expect("guard drop must wake work_notify when provider is exhausted");
    }

    // Subcase B: non-last live worker exits with closed input and in_flight_total == 0 -> provider
    // remains alive and `work_notify` is still woken.
    {
        let shared = make_group(2, true);
        let work_notify = Arc::new(Notify::new());
        let woke = work_notify.notified();
        tokio::pin!(woke);
        woke.as_mut().enable();

        let (result_tx, _result_rx) = mpsc::channel::<FetchWorkResult>(4);
        let downstream_groups: Arc<[NextDynamicGroup]> = Arc::from([]);
        pool.run_dynamic_stream_worker(
            Arc::clone(&prov_a),
            0,
            0,
            2,
            ArticleProviderContext::default(),
            Arc::clone(&shared),
            Arc::clone(&work_notify),
            downstream_groups,
            result_tx,
            StreamControl::new(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            false,
            false,
        )
        .await;

        {
            let st = shared.lock();
            assert_eq!(st.live_workers_by_provider[0], 1);
            assert!(st.alive_providers[0]);
        }
        tokio::time::timeout(Duration::from_millis(200), woke)
            .await
            .expect(
                "guard drop must still wake work_notify when input_closed && in_flight_total == 0",
            );
    }

    // Subcase C: last live worker exits while `input_closed == false` -> provider_exhausted alone
    // must mark provider dead and wake `work_notify`.
    {
        let shared = make_group(1, false);
        let work_notify = Arc::new(Notify::new());
        let woke = work_notify.notified();
        tokio::pin!(woke);
        woke.as_mut().enable();

        let control = StreamControl::new();
        control.request_stop_sending();
        let (result_tx, _result_rx) = mpsc::channel::<FetchWorkResult>(4);
        let downstream_groups: Arc<[NextDynamicGroup]> = Arc::from([]);
        pool.run_dynamic_stream_worker(
            prov_a,
            0,
            0,
            2,
            ArticleProviderContext::default(),
            Arc::clone(&shared),
            Arc::clone(&work_notify),
            downstream_groups,
            result_tx,
            control,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            false,
            false,
        )
        .await;

        {
            let st = shared.lock();
            assert_eq!(st.live_workers_by_provider[0], 0);
            assert!(!st.alive_providers[0]);
        }
        tokio::time::timeout(Duration::from_millis(200), woke)
            .await
            .expect(
                "guard drop must wake work_notify on provider_exhausted even when input is open",
            );
    }
}

#[tokio::test]
async fn test_handle_dynamic_conn_error_dead_provider_connect_limit_exits_cleanly() {
    use super::dynamic_stream::{
        DynamicGroupState, DynamicQueuedItem, NextDynamicGroup, TerminalErrorEntry,
    };
    use std::collections::VecDeque;

    let pool = Arc::new(ProviderPool::new(
        vec![
            make_server_cfg("prov_a", 1, 0, 2, 2),
            make_server_cfg("backup", 2, 1, 2, 2),
        ],
        ProxyConfig::default(),
        2,
        2,
        0,
        &[],
    ));
    let prov_a = pool
        .providers
        .lock()
        .iter()
        .find(|p| p.name() == "prov_a")
        .expect("prov_a must exist")
        .clone();

    let shared = Mutex::new(DynamicGroupState {
        queue: VecDeque::new(),
        in_flight_total: 1,
        input_closed: false,
        provider_names: vec!["prov_a".to_string()],
        alive_providers: vec![false],
        live_workers_by_provider: vec![2],
        excess_parked_by_provider: vec![0],
        ramp_permit_tokens: vec![0],
        ramp_success_counter: vec![0],
        ramp_success_threshold: vec![16],
        cancelled_out: Vec::new(),
        required_failure: None,
        temporary_unavailable: None,
        auth_failure: None,
        group_limit_hit: None,
        group_auth_hit: None,
        provider_warnings: Vec::new(),
        quota_alerts: Vec::new(),
    });
    let downstream_backup = Arc::new(Mutex::new(DynamicGroupState {
        queue: VecDeque::new(),
        in_flight_total: 0,
        input_closed: false,
        provider_names: vec!["backup".to_string()],
        alive_providers: vec![true],
        live_workers_by_provider: vec![1],
        excess_parked_by_provider: vec![0],
        ramp_permit_tokens: vec![0],
        ramp_success_counter: vec![0],
        ramp_success_threshold: vec![16],
        cancelled_out: Vec::new(),
        required_failure: None,
        temporary_unavailable: None,
        auth_failure: None,
        group_limit_hit: None,
        group_auth_hit: None,
        provider_warnings: Vec::new(),
        quota_alerts: Vec::new(),
    }));
    let downstream_notify = Arc::new(Notify::new());
    let downstream_woke = downstream_notify.notified();
    tokio::pin!(downstream_woke);
    downstream_woke.as_mut().enable();
    let downstream_groups: Vec<NextDynamicGroup> = vec![(
        Arc::clone(&downstream_backup),
        Arc::clone(&downstream_notify),
        1usize,
    )];

    let item = DynamicQueuedItem {
        item: FetchWorkItem {
            id: 7,
            message_id: "<n4-dead-limit@test>".to_string(),
            expected_bytes: 0,
        },
        group: None,
        attempts_by_provider: vec![1],
        done_providers: vec![false],
        tried_providers: Vec::new(),
        last_error: None,
        corrupt_payload_err: None,
        connection_limit_hit: None,
        primary_auth_hit: None,
        saw_healthy_430: false,
        from_corrupt_failover: false,
    };

    let mut local_in_flight = VecDeque::new();
    let mut to_send = Vec::new();
    let work_notify = Notify::new();
    let control = StreamControl::new();
    let internal_stop = AtomicBool::new(false);
    let mut terminal_errors: Vec<TerminalErrorEntry> = Vec::new();

    let should_exit = pool.handle_dynamic_conn_error(
        &shared,
        &downstream_groups,
        &prov_a,
        &ArticleProviderContext::default(),
        0,
        0,
        "prov_a",
        false,
        false,
        2,
        true,
        NntpError::ConnectionLimit("502 Too many connections".into()),
        Some(item),
        &mut local_in_flight,
        &mut to_send,
        &work_notify,
        &control,
        &internal_stop,
        &mut terminal_errors,
    );

    assert!(
        should_exit,
        "dead provider connect-phase ConnectionLimit must exit worker cleanly"
    );
    assert!(terminal_errors.is_empty());
    assert!(
        prov_a.remaining_backoff().is_none(),
        "dead provider connect-phase ConnectionLimit must not apply spurious backoff"
    );
    {
        let st = shared.lock();
        assert_eq!(st.live_workers_by_provider[0], 1);
        assert_eq!(st.excess_parked_by_provider[0], 0);
        assert_eq!(st.in_flight_total, 0);
        assert!(st.queue.is_empty());
        assert!(
            st.group_limit_hit.is_none(),
            "dead provider connect-phase ConnectionLimit must not set group_limit_hit"
        );
    }
    {
        let dst = downstream_backup.lock();
        assert_eq!(dst.queue.len(), 1);
        assert_eq!(dst.queue[0].item.id, 7);
        assert!(
            dst.queue[0].connection_limit_hit.is_none(),
            "forwarded item must not carry spurious connection_limit_hit"
        );
        assert!(
            dst.queue[0].tried_providers.is_empty(),
            "forwarded item must not record dead untried provider in tried_providers"
        );
    }
    tokio::time::timeout(Duration::from_millis(200), downstream_woke)
        .await
        .expect("downstream backup tier must be notified on routed item");
}

#[tokio::test]
async fn test_parked_excess_dynamic_worker_exits_when_only_done_items_remain_in_queue() {
    use super::dynamic_stream::{DynamicGroupState, DynamicQueuedItem, NextDynamicGroup};
    use std::collections::VecDeque;

    // Listener immediately rejects every connect attempt with 502 Too many connections.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_a = listener.local_addr().unwrap().port();
    let srv_handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = socket.write_all(b"502 Too many connections\r\n").await;
                let _ = socket.flush().await;
            });
        }
    });

    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("prov_a", port_a, 0, 2, 1)],
        ProxyConfig::default(),
        1,
        2,
        0,
        &[],
    ));
    let prov_a = pool.providers.lock()[0].clone();
    // Simulate a healthy sibling active connection so `prov_a.has_active_or_connecting() == true`
    // and connect-phase `ConnectionLimit` parks this excess worker in the ramp loop.
    prov_a.on_connect_success();

    let item_for_a = DynamicQueuedItem {
        item: FetchWorkItem {
            id: 0,
            message_id: "<n5-trigger-park@test>".to_string(),
            expected_bytes: 0,
        },
        group: None,
        attempts_by_provider: vec![0, 0],
        done_providers: vec![false, true],
        tried_providers: Vec::new(),
        last_error: None,
        corrupt_payload_err: None,
        connection_limit_hit: None,
        primary_auth_hit: None,
        saw_healthy_430: false,
        from_corrupt_failover: false,
    };

    let shared = Arc::new(Mutex::new(DynamicGroupState {
        queue: VecDeque::from([item_for_a]),
        in_flight_total: 0,
        input_closed: false,
        provider_names: vec!["prov_a".to_string(), "prov_b".to_string()],
        alive_providers: vec![true, false],
        live_workers_by_provider: vec![2, 0],
        excess_parked_by_provider: vec![0, 0],
        ramp_permit_tokens: vec![0, 0],
        ramp_success_counter: vec![0, 0],
        ramp_success_threshold: vec![16, 16],
        cancelled_out: Vec::new(),
        required_failure: None,
        temporary_unavailable: None,
        auth_failure: None,
        group_limit_hit: None,
        group_auth_hit: None,
        provider_warnings: Vec::new(),
        quota_alerts: Vec::new(),
    }));
    let work_notify = Arc::new(Notify::new());
    let downstream_groups: Arc<[NextDynamicGroup]> = Arc::from([]);
    let (result_tx, _result_rx) = mpsc::channel::<FetchWorkResult>(4);
    let control = StreamControl::new();
    let internal_stop = Arc::new(AtomicBool::new(false));
    let feeder_done = Arc::new(AtomicBool::new(false));

    let worker_handle = tokio::spawn({
        let prov_a = Arc::clone(&prov_a);
        let shared = Arc::clone(&shared);
        let work_notify = Arc::clone(&work_notify);
        let feeder_done = Arc::clone(&feeder_done);
        async move {
            pool.run_dynamic_stream_worker(
                prov_a,
                0,
                0,
                2,
                ArticleProviderContext::default(),
                shared,
                work_notify,
                downstream_groups,
                result_tx,
                control,
                internal_stop,
                feeder_done,
                false,
                false,
            )
            .await;
        }
    });

    // Wait until the excess worker hits 502 ConnectionLimit and parks in the ramp-wait loop.
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if shared.lock().excess_parked_by_provider[0] == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("excess worker must park on connect-phase ConnectionLimit");

    // Replace `st.queue` with a single straggler already done on `prov_a` (keeping `st.queue`
    // non-empty) and close input + mark feeder done while `in_flight_total == 0`.
    {
        let mut st = shared.lock();
        assert_eq!(st.in_flight_total, 0);
        st.queue.clear();
        st.queue.push_back(DynamicQueuedItem {
            item: FetchWorkItem {
                id: 1,
                message_id: "<n5-done-straggler@test>".to_string(),
                expected_bytes: 0,
            },
            group: None,
            attempts_by_provider: vec![1, 0],
            done_providers: vec![true, false],
            tried_providers: vec!["prov_a".to_string()],
            last_error: None,
            corrupt_payload_err: None,
            connection_limit_hit: None,
            primary_auth_hit: None,
            saw_healthy_430: false,
            from_corrupt_failover: false,
        });
        st.input_closed = true;
        feeder_done.store(true, Ordering::Release);
    }
    work_notify.notify_waiters();

    tokio::time::timeout(Duration::from_secs(2), worker_handle)
        .await
        .expect(
            "parked excess worker must exit when only done_providers[p_idx] == true items remain",
        )
        .unwrap();
    assert_eq!(shared.lock().excess_parked_by_provider[0], 0);

    prov_a.record_conn_closed();
    srv_handle.abort();
}

#[tokio::test]
async fn test_dynamic_worker_hp_yield_exits_immediately_when_provider_dead() {
    use super::dynamic_stream::{DynamicGroupState, NextDynamicGroup};
    use std::collections::VecDeque;

    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("prov_a", 1, 0, 2, 2)],
        ProxyConfig::default(),
        2,
        2,
        0,
        &[],
    ));
    let prov_a = pool.providers.lock()[0].clone();

    // Hold a high-priority waiter indefinitely across the entire worker invocation.
    let hp_guard = prov_a.enter_high_priority();

    let shared = Arc::new(Mutex::new(DynamicGroupState {
        queue: VecDeque::new(),
        in_flight_total: 0,
        input_closed: false,
        provider_names: vec!["prov_a".to_string()],
        alive_providers: vec![false],
        live_workers_by_provider: vec![1],
        excess_parked_by_provider: vec![0],
        ramp_permit_tokens: vec![0],
        ramp_success_counter: vec![0],
        ramp_success_threshold: vec![16],
        cancelled_out: Vec::new(),
        required_failure: None,
        temporary_unavailable: None,
        auth_failure: None,
        group_limit_hit: None,
        group_auth_hit: None,
        provider_warnings: Vec::new(),
        quota_alerts: Vec::new(),
    }));
    let work_notify = Arc::new(Notify::new());
    let downstream_groups: Arc<[NextDynamicGroup]> = Arc::from([]);
    let (result_tx, _result_rx) = mpsc::channel::<FetchWorkResult>(4);

    tokio::time::timeout(
        Duration::from_secs(1),
        pool.run_dynamic_stream_worker(
            prov_a,
            0,
            0,
            2,
            ArticleProviderContext::default(),
            Arc::clone(&shared),
            work_notify,
            downstream_groups,
            result_tx,
            StreamControl::new(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            false,
            false,
        ),
    )
    .await
    .expect(
        "dead provider worker must exit immediately instead of waiting on wait_high_priority_done",
    );

    assert_eq!(shared.lock().live_workers_by_provider[0], 0);
    drop(hp_guard);
}

#[tokio::test]
async fn test_requeue_dynamic_unsent_routes_immediately_when_group_dead() {
    use super::dynamic_stream::{
        requeue_dynamic_unsent, DynamicGroupState, DynamicQueuedItem, NextDynamicGroup,
        TerminalErrorEntry,
    };
    use std::collections::VecDeque;

    let upstream = Mutex::new(DynamicGroupState {
        queue: VecDeque::new(),
        in_flight_total: 1,
        input_closed: false,
        provider_names: vec!["prov_a".to_string()],
        alive_providers: vec![false],
        live_workers_by_provider: vec![1],
        excess_parked_by_provider: vec![0],
        ramp_permit_tokens: vec![0],
        ramp_success_counter: vec![0],
        ramp_success_threshold: vec![16],
        cancelled_out: Vec::new(),
        required_failure: None,
        temporary_unavailable: None,
        auth_failure: None,
        group_limit_hit: None,
        group_auth_hit: None,
        provider_warnings: Vec::new(),
        quota_alerts: Vec::new(),
    });
    let backup = Arc::new(Mutex::new(DynamicGroupState {
        queue: VecDeque::new(),
        in_flight_total: 0,
        input_closed: false,
        provider_names: vec!["backup".to_string()],
        alive_providers: vec![true],
        live_workers_by_provider: vec![1],
        excess_parked_by_provider: vec![0],
        ramp_permit_tokens: vec![0],
        ramp_success_counter: vec![0],
        ramp_success_threshold: vec![16],
        cancelled_out: Vec::new(),
        required_failure: None,
        temporary_unavailable: None,
        auth_failure: None,
        group_limit_hit: None,
        group_auth_hit: None,
        provider_warnings: Vec::new(),
        quota_alerts: Vec::new(),
    }));
    let backup_notify = Arc::new(Notify::new());
    let backup_woke = backup_notify.notified();
    tokio::pin!(backup_woke);
    backup_woke.as_mut().enable();

    let downstream_groups: Vec<NextDynamicGroup> =
        vec![(Arc::clone(&backup), Arc::clone(&backup_notify), 1usize)];

    let mut to_send = vec![DynamicQueuedItem {
        item: FetchWorkItem {
            id: 42,
            message_id: "<m3-unsent-dead-group@test>".to_string(),
            expected_bytes: 0,
        },
        group: None,
        attempts_by_provider: vec![1],
        done_providers: vec![false],
        tried_providers: Vec::new(),
        last_error: None,
        corrupt_payload_err: None,
        connection_limit_hit: None,
        primary_auth_hit: None,
        saw_healthy_430: false,
        from_corrupt_failover: false,
    }];
    let work_notify = Notify::new();
    let control = StreamControl::new();
    let internal_stop = AtomicBool::new(false);
    let mut terminal_errors: Vec<TerminalErrorEntry> = Vec::new();

    requeue_dynamic_unsent(
        &upstream,
        0,
        &mut to_send,
        &work_notify,
        &downstream_groups,
        &control,
        &internal_stop,
        &mut terminal_errors,
    );

    assert!(to_send.is_empty());
    assert!(terminal_errors.is_empty());
    {
        let up = upstream.lock();
        assert!(
            up.queue.is_empty(),
            "dead upstream group must not strand unsent item in st.queue"
        );
        assert_eq!(up.in_flight_total, 0);
    }
    {
        let dst = backup.lock();
        assert_eq!(dst.queue.len(), 1);
        assert_eq!(dst.queue[0].item.id, 42);
        assert!(
            dst.queue[0].tried_providers.is_empty(),
            "untried dead upstream provider must not be added to tried_providers"
        );
        assert_eq!(dst.queue[0].done_providers, vec![false]);
    }
    tokio::time::timeout(Duration::from_millis(200), backup_woke)
        .await
        .expect("downstream backup tier must be notified");
}

#[tokio::test]
async fn test_static_stream_transient_disconnect_after_provider_death_fails_over_cleanly() {
    let total_items = 8usize;
    let mut bodies = HashMap::new();
    for i in 0..total_items {
        bodies.insert(
            format!("<static-trans-dead-{i}@test>"),
            format!("backup-static-trans-dead-{i}\r\n").into_bytes(),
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

    let srv0 = tokio::spawn(async move {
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
    });

    let st_backup = MockServerState::new(bodies.clone());
    let (port_backup, srv_backup) = spawn_mock_nntp(st_backup).await;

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

    let items: Vec<FetchWorkItem> = (0..total_items)
        .map(|i| FetchWorkItem {
            id: i,
            message_id: format!("<static-trans-dead-{i}@test>"),
            expected_bytes: 0,
        })
        .collect();
    let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(16);
    let cancel = Arc::new(AtomicBool::new(false));

    let stream_task = tokio::spawn(async move {
        pool.fetch_stream(items, FetchStreamOptions::default(), res_tx, cancel)
            .await
    });

    let mut got = HashMap::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(res) = res_rx.recv().await {
            assert_eq!(res.provider_id, "backup");
            assert_eq!(
                res.outcome.as_ref().expect("backup delivery must succeed"),
                &bodies[&res.message_id]
            );
            got.insert(res.id, res);
        }
    })
    .await
    .expect("fetch_stream must deliver all articles promptly via backup");

    assert_eq!(
        got.len(),
        total_items,
        "fetch_stream must not silently drop articles on transient disconnect after provider death"
    );

    let summary = tokio::time::timeout(Duration::from_secs(5), stream_task)
        .await
        .expect("fetch_stream task must finish promptly")
        .unwrap();
    assert!(summary.cancelled_items.is_empty());
    assert!(summary.auth_failure.is_none());
    assert!(summary.temporary_unavailable.is_none());

    srv0.abort();
    srv_backup.abort();
}

#[tokio::test]
async fn test_stream_live_worker_guard_drop_marks_exhausted_dead_and_wakes() {
    use super::stream::GroupQueueState;
    use std::collections::VecDeque;

    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("prov_a", 1, 0, 2, 2)],
        ProxyConfig::default(),
        2,
        2,
        0,
        &[],
    ));
    let prov_a = pool.providers.lock()[0].clone();

    let make_group = |live_workers: usize, in_flight_total: usize| {
        Arc::new(Mutex::new(GroupQueueState {
            queue: VecDeque::new(),
            in_flight_total,
            alive_providers: vec![true],
            live_workers_by_provider: vec![live_workers],
            fallthrough: Vec::new(),
            cancelled_out: Vec::new(),
            required_failure: None,
            temporary_unavailable: None,
            group_limit_hit: None,
            auth_failure: None,
            provider_warnings: Vec::new(),
            quota_alerts: Vec::new(),
        }))
    };

    // Subcase A: last live worker exits with empty queue and in_flight_total == 0 -> provider
    // marked dead and work_notify fired.
    {
        let shared = make_group(1, 0);
        let work_notify = Arc::new(Notify::new());
        let woke = work_notify.notified();
        tokio::pin!(woke);
        woke.as_mut().enable();

        let (result_tx, _result_rx) = mpsc::channel::<FetchWorkResult>(4);
        pool.run_stream_worker(
            Arc::clone(&prov_a),
            0,
            0,
            false,
            2,
            None,
            ArticleProviderContext::default(),
            Arc::clone(&shared),
            Arc::clone(&work_notify),
            result_tx,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            Arc::new(Notify::new()),
        )
        .await;

        {
            let st = shared.lock();
            assert_eq!(st.live_workers_by_provider[0], 0);
            assert!(!st.alive_providers[0]);
        }
        tokio::time::timeout(Duration::from_millis(200), woke)
            .await
            .expect("guard drop must wake work_notify when provider is exhausted");
    }

    // Subcase B: non-last live worker exits with empty queue and in_flight_total == 0 -> provider
    // stays alive and work_notify still fires.
    {
        let shared = make_group(2, 0);
        let work_notify = Arc::new(Notify::new());
        let woke = work_notify.notified();
        tokio::pin!(woke);
        woke.as_mut().enable();

        let (result_tx, _result_rx) = mpsc::channel::<FetchWorkResult>(4);
        pool.run_stream_worker(
            Arc::clone(&prov_a),
            0,
            0,
            false,
            2,
            None,
            ArticleProviderContext::default(),
            Arc::clone(&shared),
            Arc::clone(&work_notify),
            result_tx,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            Arc::new(Notify::new()),
        )
        .await;

        {
            let st = shared.lock();
            assert_eq!(st.live_workers_by_provider[0], 1);
            assert!(st.alive_providers[0]);
        }
        tokio::time::timeout(Duration::from_millis(200), woke)
            .await
            .expect("guard drop must still wake work_notify when in_flight_total == 0");
    }

    // Subcase C: last live worker exits while in_flight_total > 0 -> provider_exhausted alone
    // must mark provider dead and wake work_notify.
    {
        let shared = make_group(1, 1);
        let work_notify = Arc::new(Notify::new());
        let woke = work_notify.notified();
        tokio::pin!(woke);
        woke.as_mut().enable();

        let (result_tx, _result_rx) = mpsc::channel::<FetchWorkResult>(4);
        pool.run_stream_worker(
            prov_a,
            0,
            0,
            false,
            2,
            None,
            ArticleProviderContext::default(),
            Arc::clone(&shared),
            Arc::clone(&work_notify),
            result_tx,
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(false)),
            Arc::new(Notify::new()),
        )
        .await;

        {
            let st = shared.lock();
            assert_eq!(st.live_workers_by_provider[0], 0);
            assert!(!st.alive_providers[0]);
        }
        tokio::time::timeout(Duration::from_millis(200), woke)
            .await
            .expect("guard drop must wake work_notify on provider_exhausted even when in_flight_total > 0");
    }
}

#[tokio::test]
async fn test_handle_stream_conn_error_dead_provider_connect_limit_exits_and_preserves_limit() {
    use super::stream::{GroupQueueState, QueuedItem};
    use std::collections::VecDeque;

    let pool = Arc::new(ProviderPool::new(
        vec![
            make_server_cfg("prov_a", 1, 0, 2, 2),
            make_server_cfg("backup", 2, 1, 2, 2),
        ],
        ProxyConfig::default(),
        2,
        2,
        0,
        &[],
    ));
    let prov_a = pool
        .providers
        .lock()
        .iter()
        .find(|p| p.name() == "prov_a")
        .expect("prov_a must exist")
        .clone();

    // Mark an active sibling connection so `prov_a.has_active_or_connecting() == true`
    // (ensures S4 would falsely enter excess-worker drop if `st.alive_providers[p_idx]` were removed).
    prov_a.on_connect_success();
    assert!(prov_a.has_active_or_connecting());

    let group_tu = TemporaryProviderUnavailable {
        server_name: "prov_a".to_string(),
        reason: "502 Too many connections".to_string(),
        retry_after_secs: 30,
        manual_resume_required: false,
        scope: ProviderWaitScope::GlobalQueue,
        wave_id: 0,
        from_active_backoff: false,
        success_epoch_at_failure: 0,
        single_retry_only: false,
    };

    {
        let shared = Mutex::new(GroupQueueState {
            queue: VecDeque::new(),
            in_flight_total: 1,
            alive_providers: vec![false],
            live_workers_by_provider: vec![2],
            fallthrough: Vec::new(),
            cancelled_out: Vec::new(),
            required_failure: None,
            temporary_unavailable: None,
            group_limit_hit: Some(group_tu.clone()),
            auth_failure: None,
            provider_warnings: Vec::new(),
            quota_alerts: Vec::new(),
        });

        let item = QueuedItem {
            item: FetchWorkItem {
                id: 11,
                message_id: "<s3-s4-dead-limit@test>".to_string(),
                expected_bytes: 0,
            },
            attempts_by_provider: vec![1],
            done_providers: vec![false],
            last_error: None,
            connection_limit_hit: None,
            primary_auth_hit: None,
            saw_healthy_430: false,
        };

        let mut local_in_flight = VecDeque::new();
        let mut to_send = Vec::new();
        let work_notify = Notify::new();
        let internal_stop = AtomicBool::new(false);
        let stop_notify = Notify::new();

        let should_exit = pool.handle_stream_conn_error(
            &shared,
            &prov_a,
            &ArticleProviderContext::default(),
            0,
            0,
            true,
            "prov_a",
            false,
            false,
            2,
            true,
            NntpError::ConnectionLimit("502 Too many connections".into()),
            Some(item),
            &mut local_in_flight,
            &mut to_send,
            &work_notify,
            &internal_stop,
            &stop_notify,
        );

        assert!(
            should_exit,
            "dead provider connect-phase ConnectionLimit must exit worker cleanly"
        );
        assert!(
            prov_a.remaining_backoff().is_none(),
            "dead provider connect-phase ConnectionLimit must not fall through into FailoverCarryingLimit backoff"
        );
        let st = shared.lock();
        assert_eq!(st.live_workers_by_provider[0], 1);
        assert_eq!(st.in_flight_total, 0);
        assert!(st.queue.is_empty());
        assert_eq!(st.fallthrough.len(), 1);
        assert_eq!(
            st.fallthrough[0]
                .connection_limit_hit
                .as_ref()
                .map(|tu| tu.server_name.as_str()),
            Some("prov_a"),
            "fallthrough item must inherit group_limit_hit from GroupQueueState"
        );
        assert_eq!(st.fallthrough[0].attempts_by_provider[0], 0);
    }

    // Also verify the alive-provider excess-worker drop branch routes already-done items via
    // `requeue_or_fallthrough` (rather than blindly pushing back onto `st.queue`).
    {
        let shared = Mutex::new(GroupQueueState {
            queue: VecDeque::new(),
            in_flight_total: 2,
            alive_providers: vec![true],
            live_workers_by_provider: vec![2],
            fallthrough: Vec::new(),
            cancelled_out: Vec::new(),
            required_failure: None,
            temporary_unavailable: None,
            group_limit_hit: Some(group_tu),
            auth_failure: None,
            provider_warnings: Vec::new(),
            quota_alerts: Vec::new(),
        });

        let head_item = QueuedItem {
            item: FetchWorkItem {
                id: 12,
                message_id: "<s4-excess-head@test>".to_string(),
                expected_bytes: 0,
            },
            attempts_by_provider: vec![1],
            done_providers: vec![true],
            last_error: None,
            connection_limit_hit: None,
            primary_auth_hit: None,
            saw_healthy_430: false,
        };
        let collateral_item = QueuedItem {
            item: FetchWorkItem {
                id: 13,
                message_id: "<s4-excess-collateral@test>".to_string(),
                expected_bytes: 0,
            },
            attempts_by_provider: vec![1],
            done_providers: vec![true],
            last_error: None,
            connection_limit_hit: None,
            primary_auth_hit: None,
            saw_healthy_430: false,
        };

        let mut local_in_flight = VecDeque::from([collateral_item]);
        let mut to_send = Vec::new();
        let work_notify = Notify::new();
        let internal_stop = AtomicBool::new(false);
        let stop_notify = Notify::new();

        let should_exit = pool.handle_stream_conn_error(
            &shared,
            &prov_a,
            &ArticleProviderContext::default(),
            0,
            0,
            true,
            "prov_a",
            false,
            false,
            2,
            true,
            NntpError::ConnectionLimit("502 Too many connections".into()),
            Some(head_item),
            &mut local_in_flight,
            &mut to_send,
            &work_notify,
            &internal_stop,
            &stop_notify,
        );

        assert!(should_exit);
        assert!(prov_a.remaining_backoff().is_none());
        let st = shared.lock();
        assert_eq!(st.live_workers_by_provider[0], 1);
        assert_eq!(st.in_flight_total, 0);
        assert!(st.queue.is_empty());
        assert_eq!(st.fallthrough.len(), 2);
        assert!(st.fallthrough.iter().all(|q| {
            q.attempts_by_provider[0] == 0
                && q.connection_limit_hit
                    .as_ref()
                    .map(|tu| tu.server_name.as_str())
                    == Some("prov_a")
        }));
    }

    prov_a.record_conn_closed();
}

#[test]
fn test_stream_requeue_or_fallthrough_routes_and_inherits_group_limit_when_dead() {
    use super::stream::{GroupQueueState, QueuedItem};
    use std::collections::VecDeque;

    let group_tu = TemporaryProviderUnavailable {
        server_name: "prov_a".to_string(),
        reason: "502 Too many connections".to_string(),
        retry_after_secs: 30,
        manual_resume_required: false,
        scope: ProviderWaitScope::GlobalQueue,
        wave_id: 0,
        from_active_backoff: false,
        success_epoch_at_failure: 0,
        single_retry_only: false,
    };

    // Dead provider: item must route to `fallthrough` and inherit `group_limit_hit`.
    {
        let mut st = GroupQueueState {
            queue: VecDeque::new(),
            in_flight_total: 0,
            alive_providers: vec![false],
            live_workers_by_provider: vec![0],
            fallthrough: Vec::new(),
            cancelled_out: Vec::new(),
            required_failure: None,
            temporary_unavailable: None,
            group_limit_hit: Some(group_tu),
            auth_failure: None,
            provider_warnings: Vec::new(),
            quota_alerts: Vec::new(),
        };
        let item = QueuedItem {
            item: FetchWorkItem {
                id: 21,
                message_id: "<s5-dead-requeue@test>".to_string(),
                expected_bytes: 0,
            },
            attempts_by_provider: vec![0],
            done_providers: vec![false],
            last_error: None,
            connection_limit_hit: None,
            primary_auth_hit: None,
            saw_healthy_430: false,
        };

        st.requeue_or_fallthrough(item);

        assert!(st.queue.is_empty());
        assert_eq!(st.fallthrough.len(), 1);
        assert_eq!(st.fallthrough[0].item.id, 21);
        assert_eq!(
            st.fallthrough[0]
                .connection_limit_hit
                .as_ref()
                .map(|tu| tu.server_name.as_str()),
            Some("prov_a")
        );
    }

    // Alive untried provider: item must be pushed to the front of `st.queue`, leaving `fallthrough` empty.
    {
        let existing = QueuedItem {
            item: FetchWorkItem {
                id: 99,
                message_id: "<s5-existing@test>".to_string(),
                expected_bytes: 0,
            },
            attempts_by_provider: vec![0],
            done_providers: vec![false],
            last_error: None,
            connection_limit_hit: None,
            primary_auth_hit: None,
            saw_healthy_430: false,
        };
        let mut st = GroupQueueState {
            queue: VecDeque::from([existing]),
            in_flight_total: 0,
            alive_providers: vec![true],
            live_workers_by_provider: vec![1],
            fallthrough: Vec::new(),
            cancelled_out: Vec::new(),
            required_failure: None,
            temporary_unavailable: None,
            group_limit_hit: None,
            auth_failure: None,
            provider_warnings: Vec::new(),
            quota_alerts: Vec::new(),
        };
        let item = QueuedItem {
            item: FetchWorkItem {
                id: 22,
                message_id: "<s5-alive-requeue@test>".to_string(),
                expected_bytes: 0,
            },
            attempts_by_provider: vec![1],
            done_providers: vec![false],
            last_error: None,
            connection_limit_hit: None,
            primary_auth_hit: None,
            saw_healthy_430: false,
        };

        st.requeue_or_fallthrough(item);

        assert_eq!(st.queue.len(), 2);
        assert_eq!(st.queue[0].item.id, 22);
        assert_eq!(st.queue[1].item.id, 99);
        assert!(st.fallthrough.is_empty());
    }
}

#[tokio::test]
async fn test_handle_stream_conn_error_transient_exits_when_provider_dead() {
    use super::stream::{GroupQueueState, QueuedItem};
    use std::collections::VecDeque;

    let pool = Arc::new(ProviderPool::new(
        vec![
            make_server_cfg("prov_a", 1, 0, 2, 2),
            make_server_cfg("backup", 2, 1, 2, 2),
        ],
        ProxyConfig::default(),
        2,
        2,
        0,
        &[],
    ));
    let prov_a = pool
        .providers
        .lock()
        .iter()
        .find(|p| p.name() == "prov_a")
        .expect("prov_a must exist")
        .clone();

    let shared = Mutex::new(GroupQueueState {
        queue: VecDeque::new(),
        in_flight_total: 1,
        alive_providers: vec![false],
        live_workers_by_provider: vec![2],
        fallthrough: Vec::new(),
        cancelled_out: Vec::new(),
        required_failure: None,
        temporary_unavailable: None,
        group_limit_hit: None,
        auth_failure: None,
        provider_warnings: Vec::new(),
        quota_alerts: Vec::new(),
    });

    let item_with_attempts_1 = QueuedItem {
        item: FetchWorkItem {
            id: 31,
            message_id: "<s6-transient-dead@test>".to_string(),
            expected_bytes: 0,
        },
        attempts_by_provider: vec![1],
        done_providers: vec![false],
        last_error: None,
        connection_limit_hit: None,
        primary_auth_hit: None,
        saw_healthy_430: false,
    };

    let mut local_in_flight = VecDeque::new();
    let mut to_send = Vec::new();
    let work_notify = Notify::new();
    let internal_stop = AtomicBool::new(false);
    let stop_notify = Notify::new();

    let should_exit = pool.handle_stream_conn_error(
        &shared,
        &prov_a,
        &ArticleProviderContext::default(),
        0,
        0,
        true,
        "prov_a",
        false,
        false,
        2,
        false,
        NntpError::ConnectionClosed,
        Some(item_with_attempts_1),
        &mut local_in_flight,
        &mut to_send,
        &work_notify,
        &internal_stop,
        &stop_notify,
    );

    assert!(
        should_exit,
        "transient disconnect on already-dead provider must exit worker immediately"
    );
    let st = shared.lock();
    assert_eq!(st.in_flight_total, 0);
    assert!(st.queue.is_empty());
    assert_eq!(st.fallthrough.len(), 1);
    assert_eq!(st.fallthrough[0].item.id, 31);
}
