mod adaptive_pipeline;
mod connection_limits;
mod dynamic_failover;
mod dynamic_workers;
mod retention_and_proxy;
mod retry_and_pipeline;
mod static_stream;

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
