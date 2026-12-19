mod adaptive_pipeline;
mod connection_limits;
mod dynamic_failover;
mod dynamic_workers;
mod fair_share_and_shrink;
mod retention_and_proxy;
mod retry_and_pipeline;
mod shrink_open_input;
mod static_stream;

use super::dynamic_queue::{DynamicGroupState, DynamicQueuedItem};
use super::*;
use crate::protocol::dot_stuff_body;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

pub(super) struct MockNntpHandle(tokio::task::JoinHandle<()>);

impl Drop for MockNntpHandle {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone)]
pub(super) enum MockAction {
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
    StatusWhileFlag {
        code: u16,
        msg: String,
        flag: Arc<AtomicBool>,
    },
    RawBytesOnce {
        raw: Vec<u8>,
        remaining: Arc<AtomicUsize>,
    },
    HoldForever,
    HoldUntil {
        arrived: Arc<Notify>,
        release: Arc<Notify>,
    },
}

#[derive(Clone, Default)]
pub(super) enum MockStatAction {
    #[default]
    Default,
    Close,
    Reply(String),
    OkCountThenClose(usize),
}

#[derive(Clone, Default)]
pub(super) enum MockGroupAction {
    #[default]
    Default,
    RejectWith(String),
}

type BodyServedHook = Arc<dyn Fn(usize) + Send + Sync>;

pub(super) struct MockServerState {
    pub(super) bodies: HashMap<String, Vec<u8>>,
    pub(super) actions: HashMap<String, MockAction>,
    pub(super) default_action: Option<MockAction>,
    pub(super) stat_action: MockStatAction,
    pub(super) group_action: MockGroupAction,
    pub(super) missing_groups: HashSet<String>,
    pub(super) close_before_greeting: bool,
    pub(super) max_concurrent: Option<(Arc<AtomicUsize>, String)>,
    pub(super) auth_fail_502: bool,
    pub(super) auth_502_custom: Option<(String, Arc<AtomicUsize>)>,
    pub(super) proc_delay: Duration,
    pub(super) on_body_served: Option<BodyServedHook>,
    pub(super) connections_accepted: AtomicUsize,
    pub(super) active_sessions: AtomicUsize,
    pub(super) peak_active_sessions: AtomicUsize,
    pub(super) rejected_sessions: AtomicUsize,
    pub(super) stat_requests: AtomicUsize,
    pub(super) bodies_served: AtomicUsize,
    pub(super) group_cmds: Mutex<Vec<String>>,
    pub(super) requests_per_id: Mutex<HashMap<String, usize>>,
    pub(super) in_flight_on_arrival: Mutex<Vec<usize>>,
}

impl MockServerState {
    pub(super) fn raw(bodies: HashMap<String, Vec<u8>>) -> Self {
        Self {
            bodies,
            actions: HashMap::new(),
            default_action: None,
            stat_action: MockStatAction::Default,
            group_action: MockGroupAction::Default,
            missing_groups: HashSet::new(),
            close_before_greeting: false,
            max_concurrent: None,
            auth_fail_502: false,
            auth_502_custom: None,
            proc_delay: Duration::ZERO,
            on_body_served: None,
            connections_accepted: AtomicUsize::new(0),
            active_sessions: AtomicUsize::new(0),
            peak_active_sessions: AtomicUsize::new(0),
            rejected_sessions: AtomicUsize::new(0),
            stat_requests: AtomicUsize::new(0),
            bodies_served: AtomicUsize::new(0),
            group_cmds: Mutex::new(Vec::new()),
            requests_per_id: Mutex::new(HashMap::new()),
            in_flight_on_arrival: Mutex::new(Vec::new()),
        }
    }

    pub(super) fn new(bodies: HashMap<String, Vec<u8>>) -> Arc<Self> {
        Arc::new(Self::raw(bodies))
    }

    pub(super) fn empty() -> Self {
        Self::raw(HashMap::new())
    }

    pub(super) fn with_delay(mut self, delay: Duration) -> Self {
        self.proc_delay = delay;
        self
    }

    pub(super) fn with_action(mut self, mid: impl Into<String>, action: MockAction) -> Self {
        self.actions.insert(mid.into(), action);
        self
    }

    pub(super) fn with_default_action(mut self, action: MockAction) -> Self {
        self.default_action = Some(action);
        self
    }

    pub(super) fn with_auth_fail_502(mut self, fail: bool) -> Self {
        self.auth_fail_502 = fail;
        self
    }

    pub(super) fn with_auth_502_custom(mut self, msg: impl Into<String>, count: usize) -> Self {
        self.auth_502_custom = Some((msg.into(), Arc::new(AtomicUsize::new(count))));
        self
    }

    pub(super) fn with_close_before_greeting(mut self) -> Self {
        self.close_before_greeting = true;
        self
    }

    pub(super) fn with_stat_action(mut self, action: MockStatAction) -> Self {
        self.stat_action = action;
        self
    }

    pub(super) fn with_missing_group(mut self, group: impl Into<String>) -> Self {
        self.missing_groups.insert(group.into());
        self
    }

    pub(super) fn with_group_reject(mut self, reply: impl Into<String>) -> Self {
        self.group_action = MockGroupAction::RejectWith(reply.into());
        self
    }

    pub(super) fn with_max_concurrent(
        mut self,
        cap: Arc<AtomicUsize>,
        banner: impl Into<String>,
    ) -> Self {
        self.max_concurrent = Some((cap, banner.into()));
        self
    }

    pub(super) fn with_on_body_served(
        mut self,
        hook: impl Fn(usize) + Send + Sync + 'static,
    ) -> Self {
        self.on_body_served = Some(Arc::new(hook));
        self
    }

    pub(super) fn into_arc(self) -> Arc<Self> {
        Arc::new(self)
    }

    pub(super) fn total_body_requests(&self) -> usize {
        self.requests_per_id.lock().values().sum()
    }
}

fn decrement_counter(rem: &AtomicUsize) -> bool {
    loop {
        let cur = rem.load(Ordering::SeqCst);
        if cur == 0 {
            return false;
        }
        if cur == usize::MAX {
            return true;
        }
        if rem
            .compare_exchange(cur, cur - 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return true;
        }
    }
}

async fn write_body_or_430(
    write_half: &mut tokio::net::tcp::OwnedWriteHalf,
    st: &MockServerState,
    mid: &str,
) -> bool {
    if let Some(body) = st.bodies.get(mid) {
        let mut resp = format!("222 0 {mid}\r\n").into_bytes();
        resp.extend_from_slice(&dot_stuff_body(body));
        if write_half.write_all(&resp).await.is_err() {
            return false;
        }
        let _ = write_half.flush().await;
        let done = st.bodies_served.fetch_add(1, Ordering::AcqRel) + 1;
        if let Some(ref hook) = st.on_body_served {
            hook(done);
        }
        true
    } else {
        if write_half
            .write_all(b"430 No such article\r\n")
            .await
            .is_err()
        {
            return false;
        }
        let _ = write_half.flush().await;
        true
    }
}

pub(super) async fn spawn_mock_nntp(state: Arc<MockServerState>) -> (u16, MockNntpHandle) {
    spawn_mock_nntp_with_first(state, None).await
}

async fn spawn_mock_nntp_with_first(
    state: Arc<MockServerState>,
    mut first: Option<Arc<MockServerState>>,
) -> (u16, MockNntpHandle) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let _ = socket.set_nodelay(true);
            let st = first.take().unwrap_or_else(|| Arc::clone(&state));
            st.connections_accepted.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let prev_active = st.active_sessions.fetch_add(1, Ordering::AcqRel);
                struct SessionGuard(Arc<MockServerState>);
                impl Drop for SessionGuard {
                    fn drop(&mut self) {
                        self.0.active_sessions.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                let _session_guard = SessionGuard(Arc::clone(&st));

                if st.close_before_greeting {
                    drop(socket);
                    return;
                }

                let (read_half, mut write_half) = socket.into_split();
                if let Some((ref cap, ref limit_banner)) = st.max_concurrent {
                    if prev_active >= cap.load(Ordering::Acquire) {
                        st.rejected_sessions.fetch_add(1, Ordering::Relaxed);
                        let _ = write_half
                            .write_all(format!("{limit_banner}\r\n").as_bytes())
                            .await;
                        let _ = write_half.flush().await;
                        return;
                    }
                }
                st.peak_active_sessions
                    .fetch_max(prev_active + 1, Ordering::AcqRel);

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
                    if cmd.eq_ignore_ascii_case("QUIT") || cmd.starts_with("QUIT") {
                        let _ = write_half.write_all(b"205 Bye\r\n").await;
                        let _ = write_half.flush().await;
                        break;
                    } else if cmd.starts_with("AUTHINFO USER ") {
                        let _ = write_half.write_all(b"381 Password required\r\n").await;
                        let _ = write_half.flush().await;
                    } else if cmd.starts_with("AUTHINFO PASS ") {
                        let custom_err = st
                            .auth_502_custom
                            .as_ref()
                            .and_then(|(msg, rem)| decrement_counter(rem).then(|| msg.clone()));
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
                    } else if let Some(grp) = cmd.strip_prefix("GROUP ") {
                        let grp = grp.trim();
                        st.group_cmds.lock().push(grp.to_string());
                        let line = match &st.group_action {
                            MockGroupAction::Default => {
                                if st.missing_groups.contains(grp) {
                                    "411 No such newsgroup\r\n".to_string()
                                } else {
                                    format!("211 1 1 1 {grp}\r\n")
                                }
                            }
                            MockGroupAction::RejectWith(reply) => format!("{reply}\r\n"),
                        };
                        if write_half.write_all(line.as_bytes()).await.is_err() {
                            break;
                        }
                        let _ = write_half.flush().await;
                    } else if let Some(mid) = cmd.strip_prefix("STAT ") {
                        let mid = mid.trim();
                        let call_idx = st.stat_requests.fetch_add(1, Ordering::SeqCst);
                        match &st.stat_action {
                            MockStatAction::Close => break,
                            MockStatAction::Reply(resp) => {
                                let trimmed = resp.trim_end_matches(['\r', '\n']);
                                let _ = write_half
                                    .write_all(format!("{trimmed}\r\n").as_bytes())
                                    .await;
                                let _ = write_half.flush().await;
                                break;
                            }
                            MockStatAction::OkCountThenClose(ok_count) => {
                                if call_idx < *ok_count {
                                    let resp = format!("223 0 {mid}\r\n");
                                    if write_half.write_all(resp.as_bytes()).await.is_err() {
                                        break;
                                    }
                                    let _ = write_half.flush().await;
                                } else {
                                    break;
                                }
                            }
                            MockStatAction::Default => {
                                let resp = if st.bodies.contains_key(mid) {
                                    format!("223 0 {mid}\r\n")
                                } else {
                                    "430 No such article\r\n".to_string()
                                };
                                if write_half.write_all(resp.as_bytes()).await.is_err() {
                                    break;
                                }
                                let _ = write_half.flush().await;
                            }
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
                            .or_else(|| st.default_action.clone())
                            .unwrap_or(MockAction::Ok);
                        match action {
                            MockAction::HoldForever => {
                                tokio::time::sleep(Duration::from_secs(30)).await;
                                break;
                            }
                            MockAction::HoldUntil { arrived, release } => {
                                arrived.notify_waiters();
                                release.notified().await;
                                if !write_body_or_430(&mut write_half, &st, &mid).await {
                                    break;
                                }
                            }
                            MockAction::StatusOnce {
                                code,
                                msg,
                                remaining,
                            } => {
                                if decrement_counter(&remaining) {
                                    let resp = format!("{code} {msg}\r\n");
                                    let _ = write_half.write_all(resp.as_bytes()).await;
                                    let _ = write_half.flush().await;
                                    conn_in_flight.fetch_sub(1, Ordering::SeqCst);
                                    continue;
                                }
                                if !write_body_or_430(&mut write_half, &st, &mid).await {
                                    break;
                                }
                            }
                            MockAction::StatusAlways { code, msg } => {
                                let resp = format!("{code} {msg}\r\n");
                                if write_half.write_all(resp.as_bytes()).await.is_err() {
                                    break;
                                }
                                let _ = write_half.flush().await;
                            }
                            MockAction::StatusWhileFlag { code, msg, flag } => {
                                if flag.load(Ordering::SeqCst) {
                                    let resp = format!("{code} {msg}\r\n");
                                    let _ = write_half.write_all(resp.as_bytes()).await;
                                    let _ = write_half.flush().await;
                                    break;
                                }
                                if !write_body_or_430(&mut write_half, &st, &mid).await {
                                    break;
                                }
                            }
                            MockAction::RawBytesOnce { raw, remaining } => {
                                if decrement_counter(&remaining) {
                                    if write_half.write_all(&raw).await.is_err() {
                                        break;
                                    }
                                    let _ = write_half.flush().await;
                                } else if !write_body_or_430(&mut write_half, &st, &mid).await {
                                    break;
                                }
                            }
                            MockAction::Ok => {
                                if !write_body_or_430(&mut write_half, &st, &mid).await {
                                    break;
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
    (port, MockNntpHandle(handle))
}

pub(super) async fn unused_local_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

pub(super) async fn spawn_raw_tcp_mock<F, Fut>(handler: F) -> (SocketAddr, MockNntpHandle)
where
    F: Fn(TcpStream, usize) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    let seq = Arc::new(AtomicUsize::new(0));
    let handle = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let _ = socket.set_nodelay(true);
            let idx = seq.fetch_add(1, Ordering::SeqCst);
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                h(socket, idx).await;
            });
        }
    });
    (addr, MockNntpHandle(handle))
}

/// Two-connection race mock:
/// - Conn #0 authenticates, receives `BODY`, waits until Conn #1 rejects `AUTHINFO PASS` with `502`
///   (killing the provider in the group state), then abruptly drops mid-body.
/// - Conn #1 waits until Conn #0 has received `BODY`, then rejects `AUTHINFO PASS` with `502`.
pub(super) async fn spawn_auth_kill_then_mid_body_drop_mock() -> (u16, MockNntpHandle) {
    let body_arrived = Arc::new(Notify::new());
    let body_arrived_flag = Arc::new(AtomicBool::new(false));
    let auth_failed = Arc::new(Notify::new());
    let auth_failed_flag = Arc::new(AtomicBool::new(false));

    let (addr, handle) = spawn_raw_tcp_mock(move |socket, idx| {
        let body_arrived = Arc::clone(&body_arrived);
        let body_arrived_flag = Arc::clone(&body_arrived_flag);
        let auth_failed = Arc::clone(&auth_failed);
        let auth_failed_flag = Arc::clone(&auth_failed_flag);
        async move {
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
                        wait_flag(&body_arrived, &body_arrived_flag).await;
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
                    wait_flag(&auth_failed, &auth_failed_flag).await;
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    break;
                }
            }
        }
    })
    .await;
    (addr.port(), handle)
}

async fn wait_flag(notify: &Notify, flag: &AtomicBool) {
    loop {
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if flag.load(Ordering::Acquire) {
            return;
        }
        notified.await;
    }
}

pub(super) fn make_server_cfg(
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

pub(super) fn make_auth_server_cfg(
    name: &str,
    port: u16,
    priority: u8,
    connections: usize,
    depth: usize,
    user: &str,
    pass: &str,
) -> ServerConfig {
    let mut cfg = make_server_cfg(name, port, priority, connections, depth);
    cfg.username = user.to_string();
    cfg.password = pass.to_string();
    cfg
}

pub(super) fn make_work_item(
    id: usize,
    message_id: impl Into<String>,
    expected_bytes: usize,
) -> FetchWorkItem {
    FetchWorkItem {
        id,
        message_id: message_id.into(),
        expected_bytes,
    }
}

pub(super) fn make_work_items(ids: &[String], expected_bytes: usize) -> Vec<FetchWorkItem> {
    ids.iter()
        .enumerate()
        .map(|(i, mid)| make_work_item(i, mid.clone(), expected_bytes))
        .collect()
}

pub(super) fn make_dyn_item(id: usize, message_id: impl Into<String>) -> DynamicWorkItem {
    DynamicWorkItem {
        item: make_work_item(id, message_id, 0),
        group: None,
        excluded_servers: Vec::new(),
    }
}

pub(super) fn make_dyn_item_with_hint(
    id: usize,
    message_id: impl Into<String>,
    expected_bytes: usize,
) -> DynamicWorkItem {
    DynamicWorkItem {
        item: make_work_item(id, message_id, expected_bytes),
        group: None,
        excluded_servers: Vec::new(),
    }
}

pub(super) fn make_dyn_item_excluding(
    id: usize,
    message_id: impl Into<String>,
    excluded_servers: Vec<String>,
) -> DynamicWorkItem {
    DynamicWorkItem {
        item: make_work_item(id, message_id, 0),
        group: None,
        excluded_servers,
    }
}

pub(super) fn make_dyn_items(ids: &[String], expected_bytes: usize) -> Vec<DynamicWorkItem> {
    ids.iter()
        .enumerate()
        .map(|(i, mid)| make_dyn_item_with_hint(i, mid.clone(), expected_bytes))
        .collect()
}

pub(super) fn make_numbered_bodies(
    count: usize,
    id_fmt: impl Fn(usize) -> String,
    body_fmt: impl Fn(usize) -> String,
) -> (Vec<String>, HashMap<String, Vec<u8>>) {
    let mut ids = Vec::with_capacity(count);
    let mut bodies = HashMap::with_capacity(count);
    for i in 0..count {
        let mid = id_fmt(i);
        bodies.insert(mid.clone(), body_fmt(i).into_bytes());
        ids.push(mid);
    }
    (ids, bodies)
}

pub(super) struct DynamicStreamHarness {
    pub(super) work_tx: Option<mpsc::Sender<DynamicWorkItem>>,
    pub(super) res_rx: mpsc::Receiver<FetchWorkResult>,
    pub(super) control: StreamControl,
    pub(super) stream_task: tokio::task::JoinHandle<FetchStreamSummary>,
}

impl DynamicStreamHarness {
    pub(super) fn spawn(
        pool: &Arc<ProviderPool>,
        options: FetchStreamOptions,
        chan_cap: usize,
    ) -> Self {
        let cap = chan_cap.max(1);
        let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(cap);
        let (res_tx, res_rx) = mpsc::channel::<FetchWorkResult>(cap);
        let control = StreamControl::new();
        let pool = Arc::clone(pool);
        let ctrl = control.clone();
        let stream_task = tokio::spawn(async move {
            pool.fetch_stream_dynamic(work_rx, options, res_tx, ctrl)
                .await
        });
        Self {
            work_tx: Some(work_tx),
            res_rx,
            control,
            stream_task,
        }
    }

    pub(super) async fn send(&self, item: DynamicWorkItem) {
        self.work_tx
            .as_ref()
            .expect("work_tx still open")
            .send(item)
            .await
            .unwrap();
    }

    pub(super) async fn send_all(&self, items: impl IntoIterator<Item = DynamicWorkItem>) {
        let tx = self.work_tx.as_ref().expect("work_tx still open");
        for item in items {
            tx.send(item).await.unwrap();
        }
    }

    pub(super) fn close_input(&mut self) {
        self.work_tx = None;
    }

    pub(super) async fn recv_exact(
        &mut self,
        count: usize,
        timeout_dur: Duration,
        ctx: &str,
    ) -> Vec<FetchWorkResult> {
        let mut out = Vec::with_capacity(count);
        tokio::time::timeout(timeout_dur, async {
            while out.len() < count {
                let res = self
                    .res_rx
                    .recv()
                    .await
                    .unwrap_or_else(|| panic!("{ctx}: result channel closed early"));
                out.push(res);
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{ctx}: timed out waiting for {count} results"));
        out
    }

    pub(super) async fn close_and_finish(
        mut self,
        timeout_dur: Duration,
        ctx: &str,
    ) -> FetchStreamSummary {
        self.work_tx = None;
        assert!(
            tokio::time::timeout(timeout_dur, self.res_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("{ctx}: result channel did not close promptly"))
                .is_none(),
            "{ctx}: unexpected extra result after work_tx drop"
        );
        tokio::time::timeout(timeout_dur, self.stream_task)
            .await
            .unwrap_or_else(|_| panic!("{ctx}: stream task did not finish promptly"))
            .unwrap()
    }

    pub(super) async fn collect_all_and_finish(
        mut self,
        timeout_dur: Duration,
    ) -> (Vec<FetchWorkResult>, FetchStreamSummary) {
        self.work_tx = None;
        let mut out = Vec::new();
        tokio::time::timeout(timeout_dur, async {
            while let Some(res) = self.res_rx.recv().await {
                out.push(res);
            }
        })
        .await
        .expect("timed out draining dynamic stream results");
        let summary = tokio::time::timeout(timeout_dur, self.stream_task)
            .await
            .expect("dynamic stream task must finish promptly")
            .unwrap();
        (out, summary)
    }
}

pub(super) async fn collect_dynamic_stream(
    pool: &Arc<ProviderPool>,
    items: Vec<DynamicWorkItem>,
    options: FetchStreamOptions,
) -> (Vec<FetchWorkResult>, FetchStreamSummary) {
    let cap = items.len().max(4) + 4;
    let harness = DynamicStreamHarness::spawn(pool, options, cap);
    harness.send_all(items).await;
    harness.collect_all_and_finish(Duration::from_secs(5)).await
}

pub(super) async fn collect_dynamic_by_file(
    pool: &Arc<ProviderPool>,
    items: Vec<(DynamicWorkItem, Option<i64>)>,
    options: FetchStreamOptions,
) -> (Vec<FetchWorkResult>, FetchStreamSummary) {
    let cap = items.len().max(4) + 4;
    let (work_tx, work_rx) = mpsc::channel(cap);
    let (res_tx, mut res_rx) = mpsc::channel(cap);
    for entry in items {
        work_tx.send(entry).await.unwrap();
    }
    drop(work_tx);
    let pool = Arc::clone(pool);
    let task = tokio::spawn(async move {
        pool.fetch_stream_by_file(work_rx, options, res_tx, StreamControl::new())
            .await
    });
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(r) = res_rx.recv().await {
            out.push(r);
        }
    })
    .await
    .expect("timed out draining fetch_stream_by_file results");
    let summary = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("fetch_stream_by_file must finish promptly")
        .unwrap();
    (out, summary)
}

pub(super) async fn collect_static_stream(
    pool: &Arc<ProviderPool>,
    items: Vec<FetchWorkItem>,
    options: FetchStreamOptions,
) -> (Vec<FetchWorkResult>, FetchStreamSummary) {
    let cap = items.len().max(4) + 4;
    let (res_tx, mut res_rx) = mpsc::channel(cap);
    let cancel = Arc::new(AtomicBool::new(false));
    let pool = Arc::clone(pool);
    let task = tokio::spawn(async move { pool.fetch_stream(items, options, res_tx, cancel).await });
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(r) = res_rx.recv().await {
            out.push(r);
        }
    })
    .await
    .expect("timed out draining fetch_stream results");
    let summary = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("fetch_stream must finish promptly")
        .unwrap();
    (out, summary)
}

pub(super) fn make_test_group_state(
    names: &[&str],
    alive: &[bool],
    live_workers: &[usize],
) -> DynamicGroupState {
    let n = names.len();
    DynamicGroupState {
        queue: VecDeque::new(),
        in_flight_total: 0,
        idle_waiters: 0,
        permit_waiters: 0,
        idle_waiters_by_provider: vec![0; n],
        permit_idle_waiters_by_provider: vec![0; n],
        tier_activated: true,
        input_closed: false,
        provider_names: names.iter().map(|s| (*s).to_string()).collect(),
        alive_providers: alive.to_vec(),
        live_workers_by_provider: live_workers.to_vec(),
        excess_parked_by_provider: vec![0; n],
        ramp_permit_tokens: vec![0; n],
        ramp_success_counter: vec![0; n],
        ramp_success_threshold: vec![16; n],
        quality: vec![Default::default(); n],
        cancelled_out: Vec::new(),
        required_failure: None,
        temporary_unavailable: None,
        auth_failure: None,
        group_limit_hit: None,
        group_auth_hit: None,
        provider_warnings: Vec::new(),
        quota_alerts: Vec::new(),
    }
}

pub(super) fn make_test_queued_item(
    id: usize,
    message_id: &str,
    num_providers: usize,
) -> DynamicQueuedItem {
    DynamicQueuedItem {
        order_hint: None,
        item: make_work_item(id, message_id, 0),
        group: None,
        post_date: None,
        retention_excluded: Vec::new(),
        attempts_by_provider: vec![0; num_providers],
        done_providers: vec![false; num_providers],
        tried_providers: Vec::new(),
        last_error: None,
        corrupt_payload_err: None,
        connection_limit_hit: None,
        primary_auth_hit: None,
        saw_healthy_430: false,
        from_corrupt_failover: false,
        retry_guard: None,
    }
}
