use super::*;
use nzbrush_nntp::protocol::dot_stuff_body;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, Notify};

#[derive(Clone, Copy)]
pub(in crate::engine) enum MockStatMode {
    Ok223,
    Missing430,
    DropConnection,
    ReplyAndClose(&'static str),
}

pub(in crate::engine) enum MockNntpHookOutcome {
    Continue,
    ReplyAndClose(Vec<u8>),
    MissingAfter(Arc<Notify>),
    Hold {
        arrived: Arc<Notify>,
        release: Arc<Notify>,
    },
}

pub(in crate::engine) struct MockNntpHookCtx<'a> {
    conn_idx: usize,
    cmd_upper: &'a str,
}

impl<'a> MockNntpHookCtx<'a> {
    pub(in crate::engine) fn conn_idx(&self) -> usize {
        self.conn_idx
    }

    pub(in crate::engine) fn cmd_upper(&self) -> &'a str {
        self.cmd_upper
    }
}

type MockNntpHook = dyn Fn(&MockNntpHookCtx<'_>) -> MockNntpHookOutcome + Send + Sync + 'static;

struct MidGate {
    once: bool,
    arrived: AtomicBool,
    tx: watch::Sender<bool>,
    rx: watch::Receiver<bool>,
}

impl MidGate {
    fn new(once: bool) -> Arc<Self> {
        let (tx, rx) = watch::channel(false);
        Arc::new(Self {
            once,
            arrived: AtomicBool::new(false),
            tx,
            rx,
        })
    }
}

struct MockNntpState {
    articles: Mutex<HashMap<String, Vec<u8>>>,
    stat_mode: MockStatMode,
    global_delay: Duration,
    mid_delays: HashMap<String, Duration>,
    hook: Option<Arc<MockNntpHook>>,
    connections_accepted: AtomicUsize,
    stat_calls: AtomicUsize,
    body_calls: AtomicUsize,
    body_transition: Mutex<()>,
    in_flight_bodies: AtomicUsize,
    peak_concurrent_bodies: AtomicUsize,
    req_counts: Mutex<HashMap<String, usize>>,
    served_counts: Mutex<HashMap<String, usize>>,
    requested_mids: Mutex<Vec<String>>,
    gates: Mutex<HashMap<String, Arc<MidGate>>>,
    pending_once_gates: Mutex<Vec<Arc<MidGate>>>,
    stat_gate: Mutex<Option<Arc<MidGate>>>,
    hit_notify: Notify,
    served_notify: Notify,
    conn_aborts: Mutex<Vec<tokio::task::AbortHandle>>,
}

pub(in crate::engine) struct MockNntpBuilder {
    articles: HashMap<String, Vec<u8>>,
    stat_mode: MockStatMode,
    global_delay: Duration,
    mid_delays: HashMap<String, Duration>,
    hook: Option<Arc<MockNntpHook>>,
    initial_gates: Vec<(String, bool)>,
    gate_stat_once: bool,
}

impl MockNntpBuilder {
    pub(in crate::engine) fn stat_mode(mut self, mode: MockStatMode) -> Self {
        self.stat_mode = mode;
        self
    }

    pub(in crate::engine) fn delay(mut self, delay: Duration) -> Self {
        self.global_delay = delay;
        self
    }

    pub(in crate::engine) fn mid_delays(mut self, delays: HashMap<String, Duration>) -> Self {
        self.mid_delays = delays;
        self
    }

    pub(in crate::engine) fn on_command<F>(mut self, hook: F) -> Self
    where
        F: Fn(&MockNntpHookCtx<'_>) -> MockNntpHookOutcome + Send + Sync + 'static,
    {
        self.hook = Some(Arc::new(hook));
        self
    }

    pub(in crate::engine) fn gate_mid(mut self, mid: impl Into<String>) -> Self {
        self.initial_gates.push((mid.into(), false));
        self
    }

    pub(in crate::engine) fn gate_mid_once(mut self, mid: impl Into<String>) -> Self {
        self.initial_gates.push((mid.into(), true));
        self
    }

    pub(in crate::engine) fn gate_mids(mut self, mids: impl IntoIterator<Item = String>) -> Self {
        for mid in mids {
            self.initial_gates.push((mid, false));
        }
        self
    }

    pub(in crate::engine) fn gate_stat_once(mut self) -> Self {
        self.gate_stat_once = true;
        self
    }

    pub(in crate::engine) async fn spawn(self) -> MockNntpTestServer {
        let mut gates = HashMap::new();
        for (mid, once) in self.initial_gates {
            gates.insert(mid, MidGate::new(once));
        }
        let stat_gate = self.gate_stat_once.then(|| MidGate::new(true));
        let state = Arc::new(MockNntpState {
            articles: Mutex::new(self.articles),
            stat_mode: self.stat_mode,
            global_delay: self.global_delay,
            mid_delays: self.mid_delays,
            hook: self.hook,
            connections_accepted: AtomicUsize::new(0),
            stat_calls: AtomicUsize::new(0),
            body_calls: AtomicUsize::new(0),
            body_transition: Mutex::new(()),
            in_flight_bodies: AtomicUsize::new(0),
            peak_concurrent_bodies: AtomicUsize::new(0),
            req_counts: Mutex::new(HashMap::new()),
            served_counts: Mutex::new(HashMap::new()),
            requested_mids: Mutex::new(Vec::new()),
            gates: Mutex::new(gates),
            pending_once_gates: Mutex::new(Vec::new()),
            stat_gate: Mutex::new(stat_gate),
            hit_notify: Notify::new(),
            served_notify: Notify::new(),
            conn_aborts: Mutex::new(Vec::new()),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let _ = socket.set_nodelay(true);
                let conn_idx = accept_state
                    .connections_accepted
                    .fetch_add(1, Ordering::SeqCst);
                let conn_state = Arc::clone(&accept_state);
                let jh = tokio::spawn(async move {
                    handle_mock_nntp_conn(socket, conn_idx, conn_state).await;
                });
                accept_state.conn_aborts.lock().push(jh.abort_handle());
            }
        });

        MockNntpTestServer {
            port,
            state,
            accept_abort: accept_task.abort_handle(),
        }
    }
}

struct InFlightBodyGuard {
    state: Arc<MockNntpState>,
}

impl InFlightBodyGuard {
    fn acquire(state: &Arc<MockNntpState>) -> Self {
        let _sync = state.body_transition.lock();
        let cur = state.in_flight_bodies.fetch_add(1, Ordering::SeqCst) + 1;
        state
            .peak_concurrent_bodies
            .fetch_max(cur, Ordering::SeqCst);
        Self {
            state: Arc::clone(state),
        }
    }
}

// A peer can submit a new BODY as soon as the final response byte reaches TCP.
// Linearize the counter decrement with that write, before any flush or bookkeeping.
// Never lock while waiting for socket capacity.
async fn reply_body(
    w: &mut tokio::net::tcp::OwnedWriteHalf,
    mut data: &[u8],
    mut guard: Option<InFlightBodyGuard>,
    state: &MockNntpState,
) -> std::io::Result<()> {
    while !data.is_empty() {
        w.writable().await?;
        let _sync = state.body_transition.lock();
        match w.try_write(data) {
            Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                data = &data[n..];
                if data.is_empty() {
                    drop(guard.take());
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

impl Drop for InFlightBodyGuard {
    fn drop(&mut self) {
        self.state.in_flight_bodies.fetch_sub(1, Ordering::SeqCst);
    }
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn handle_mock_nntp_conn(
    socket: tokio::net::TcpStream,
    conn_idx: usize,
    state: Arc<MockNntpState>,
) {
    let (r, mut w) = socket.into_split();
    if w.write_all(b"200 Mock NNTP Ready\r\n").await.is_err() {
        return;
    }
    let _ = w.flush().await;

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<(String, Option<InFlightBodyGuard>)>();
    let reader_state = Arc::clone(&state);
    let reader_task = tokio::spawn(async move {
        let mut br = BufReader::new(r);
        let mut line = String::new();
        loop {
            line.clear();
            let Ok(n) = br.read_line(&mut line).await else {
                break;
            };
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let upper = trimmed.to_ascii_uppercase();
            let is_quit = upper.starts_with("QUIT");
            let body_guard = (upper.starts_with("BODY ") || upper.starts_with("ARTICLE "))
                .then(|| InFlightBodyGuard::acquire(&reader_state));
            if cmd_tx.send((trimmed.to_string(), body_guard)).is_err() {
                break;
            }
            if is_quit {
                break;
            }
        }
    });
    let reader_abort = AbortOnDrop(reader_task.abort_handle());

    while let Some((trimmed_owned, body_guard)) = cmd_rx.recv().await {
        let trimmed = trimmed_owned.as_str();
        let upper = trimmed.to_ascii_uppercase();

        if let Some(ref hook) = state.hook {
            let ctx = MockNntpHookCtx {
                conn_idx,
                cmd_upper: &upper,
            };
            match hook(&ctx) {
                MockNntpHookOutcome::Continue => {}
                MockNntpHookOutcome::ReplyAndClose(bytes) => {
                    let _ = w.write_all(&bytes).await;
                    let _ = w.flush().await;
                    break;
                }
                MockNntpHookOutcome::MissingAfter(release) => {
                    release.notified().await;
                    w.write_all(b"430 No such article\r\n").await.unwrap();
                    w.flush().await.unwrap();
                    continue;
                }
                MockNntpHookOutcome::Hold { arrived, release } => {
                    arrived.notify_waiters();
                    release.notified().await;
                }
            }
        }

        if upper.starts_with("QUIT") {
            let _ = w.write_all(b"205 Bye\r\n").await;
            let _ = w.flush().await;
            break;
        } else if upper.starts_with("CAPABILITIES") {
            if w.write_all(b"101 Capability list:\r\nVERSION 2\r\n.\r\n")
                .await
                .is_err()
            {
                break;
            }
            let _ = w.flush().await;
        } else if upper.starts_with("MODE READER") {
            if w.write_all(b"200 Reader mode\r\n").await.is_err() {
                break;
            }
            let _ = w.flush().await;
        } else if upper.starts_with("AUTHINFO USER ") {
            if w.write_all(b"381 Password required\r\n").await.is_err() {
                break;
            }
            let _ = w.flush().await;
        } else if upper.starts_with("AUTHINFO PASS ") {
            if w.write_all(b"281 Authentication accepted\r\n")
                .await
                .is_err()
            {
                break;
            }
            let _ = w.flush().await;
        } else if upper.starts_with("GROUP ") {
            let grp = trimmed[6..].trim();
            let resp = format!("211 1 1 1 {grp}\r\n");
            if w.write_all(resp.as_bytes()).await.is_err() {
                break;
            }
            let _ = w.flush().await;
        } else if upper.starts_with("STAT ") {
            state.stat_calls.fetch_add(1, Ordering::SeqCst);
            let mid = trimmed[5..].trim().to_string();
            let maybe_gate = {
                let mut guard = state.stat_gate.lock();
                match guard.as_ref() {
                    Some(g) if g.once => {
                        let taken = guard.take().unwrap();
                        state.pending_once_gates.lock().push(Arc::clone(&taken));
                        Some(taken)
                    }
                    Some(g) => Some(Arc::clone(g)),
                    None => None,
                }
            };
            state.hit_notify.notify_waiters();
            if let Some(gate) = maybe_gate {
                gate.arrived.store(true, Ordering::Release);
                state.hit_notify.notify_waiters();
                let mut rx = gate.rx.clone();
                let _ = rx.wait_for(|&open| open).await;
            }
            match state.stat_mode {
                MockStatMode::DropConnection => break,
                MockStatMode::ReplyAndClose(resp) => {
                    let _ = w.write_all(resp.as_bytes()).await;
                    let _ = w.flush().await;
                    break;
                }
                MockStatMode::Missing430 => {
                    if w.write_all(b"430 No such article\r\n").await.is_err() {
                        break;
                    }
                    let _ = w.flush().await;
                }
                MockStatMode::Ok223 => {
                    let exists = state.articles.lock().contains_key(&mid);
                    let resp = if exists {
                        format!("223 0 {mid} article exists\r\n")
                    } else {
                        "430 No such article\r\n".to_string()
                    };
                    if w.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                    let _ = w.flush().await;
                }
            }
        } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
            let is_article = upper.starts_with("ARTICLE ");
            let mid = trimmed[if is_article { 8 } else { 5 }..].trim().to_string();
            state.body_calls.fetch_add(1, Ordering::SeqCst);
            {
                let mut counts = state.req_counts.lock();
                *counts.entry(mid.clone()).or_insert(0) += 1;
            }
            state.requested_mids.lock().push(mid.clone());

            let maybe_gate = {
                let mut gates = state.gates.lock();
                if let Some(g) = gates.get(&mid) {
                    let g = Arc::clone(g);
                    if g.once {
                        gates.remove(&mid);
                        state.pending_once_gates.lock().push(Arc::clone(&g));
                    }
                    Some(g)
                } else if let Some(g) = gates.get("*") {
                    let g = Arc::clone(g);
                    if g.once {
                        gates.remove("*");
                        state.pending_once_gates.lock().push(Arc::clone(&g));
                    }
                    Some(g)
                } else {
                    None
                }
            };
            if let Some(ref gate) = maybe_gate {
                gate.arrived.store(true, Ordering::Release);
            }
            state.hit_notify.notify_waiters();
            if let Some(gate) = maybe_gate {
                let mut rx = gate.rx.clone();
                let _ = rx.wait_for(|&open| open).await;
            }

            let delay = state
                .mid_delays
                .get(&mid)
                .copied()
                .unwrap_or(state.global_delay);
            if !delay.is_zero() {
                nzbrush_test_support::Pacer::latency(delay).await;
            }

            let maybe_body = state.articles.lock().get(&mid).cloned();
            if let Some(raw) = maybe_body {
                let mut resp = if is_article {
                    format!("220 0 {mid}\r\nMessage-ID: {mid}\r\n\r\n").into_bytes()
                } else {
                    format!("222 0 {mid}\r\n").into_bytes()
                };
                resp.extend_from_slice(&dot_stuff_body(&raw));
                if reply_body(&mut w, &resp, body_guard, &state).await.is_err() {
                    break;
                }
                let _ = w.flush().await;
                {
                    let mut served = state.served_counts.lock();
                    *served.entry(mid).or_insert(0) += 1;
                }
                state.served_notify.notify_waiters();
            } else {
                if reply_body(&mut w, b"430 No such article\r\n", body_guard, &state)
                    .await
                    .is_err()
                {
                    break;
                }
                let _ = w.flush().await;
            }
        } else {
            if w.write_all(b"500 Unknown command\r\n").await.is_err() {
                break;
            }
            let _ = w.flush().await;
        }
    }
    reader_abort.0.abort();
    cmd_rx.close();
    while cmd_rx.try_recv().is_ok() {}
    drop(w);
}

pub(in crate::engine) struct MockNntpTestServer {
    port: u16,
    state: Arc<MockNntpState>,
    accept_abort: tokio::task::AbortHandle,
}

impl MockNntpTestServer {
    pub(in crate::engine) fn builder(articles: HashMap<String, Vec<u8>>) -> MockNntpBuilder {
        MockNntpBuilder {
            articles,
            stat_mode: MockStatMode::Ok223,
            global_delay: Duration::ZERO,
            mid_delays: HashMap::new(),
            hook: None,
            initial_gates: Vec::new(),
            gate_stat_once: false,
        }
    }

    pub(in crate::engine) async fn spawn(articles: HashMap<String, Vec<u8>>) -> Self {
        Self::builder(articles).spawn().await
    }

    pub(in crate::engine) fn sim_server(
        &self,
        name: &str,
        priority: u8,
        connections: usize,
    ) -> ServerConfig {
        make_sim_server(name, self.port, priority, connections)
    }

    pub(in crate::engine) fn connections_accepted(&self) -> usize {
        self.state.connections_accepted.load(Ordering::SeqCst)
    }

    pub(in crate::engine) fn stat_calls(&self) -> usize {
        self.state.stat_calls.load(Ordering::SeqCst)
    }

    pub(in crate::engine) fn body_calls(&self) -> usize {
        self.state.body_calls.load(Ordering::SeqCst)
    }

    pub(in crate::engine) fn in_flight_bodies(&self) -> usize {
        self.state.in_flight_bodies.load(Ordering::SeqCst)
    }

    pub(in crate::engine) fn peak_concurrent_bodies(&self) -> usize {
        self.state.peak_concurrent_bodies.load(Ordering::SeqCst)
    }

    pub(in crate::engine) fn request_count_for(&self, mid: &str) -> usize {
        self.state.req_counts.lock().get(mid).copied().unwrap_or(0)
    }

    pub(in crate::engine) fn served_count_for(&self, mid: &str) -> usize {
        self.state
            .served_counts
            .lock()
            .get(mid)
            .copied()
            .unwrap_or(0)
    }

    pub(in crate::engine) fn requested_mids(&self) -> Vec<String> {
        self.state.requested_mids.lock().clone()
    }

    pub(in crate::engine) fn clear_requested_mids(&self) {
        self.state.requested_mids.lock().clear();
    }

    pub(in crate::engine) fn gate_mid(&self, mid: impl Into<String>) {
        self.state
            .gates
            .lock()
            .insert(mid.into(), MidGate::new(false));
    }

    pub(in crate::engine) fn gate_mid_once(&self, mid: impl Into<String>) {
        self.state
            .gates
            .lock()
            .insert(mid.into(), MidGate::new(true));
    }

    pub(in crate::engine) fn release_mid(&self, mid: &str) {
        if let Some(gate) = self.state.gates.lock().remove(mid) {
            let _ = gate.tx.send(true);
        }
    }

    pub(in crate::engine) fn release_all(&self) {
        let drained: Vec<Arc<MidGate>> = self
            .state
            .gates
            .lock()
            .drain()
            .map(|(_, gate)| gate)
            .collect();
        for gate in drained {
            let _ = gate.tx.send(true);
        }
        let once_drained: Vec<Arc<MidGate>> =
            self.state.pending_once_gates.lock().drain(..).collect();
        for gate in once_drained {
            let _ = gate.tx.send(true);
        }
        if let Some(stat_gate) = self.state.stat_gate.lock().take() {
            let _ = stat_gate.tx.send(true);
        }
    }

    pub(in crate::engine) async fn wait_for_hit(&self, mid: &str) {
        loop {
            let notified = self.state.hit_notify.notified();
            if self.request_count_for(mid) > 0 {
                return;
            }
            notified.await;
        }
    }

    pub(in crate::engine) async fn wait_for_body_calls_at_least(&self, min_calls: usize) {
        loop {
            let notified = self.state.hit_notify.notified();
            if self.body_calls() >= min_calls {
                return;
            }
            notified.await;
        }
    }

    pub(in crate::engine) async fn wait_for_stat_calls_at_least(&self, min_calls: usize) {
        loop {
            let notified = self.state.hit_notify.notified();
            if self.stat_calls() >= min_calls {
                return;
            }
            notified.await;
        }
    }

    pub(in crate::engine) async fn wait_until_served(&self, mid: &str, min_count: usize) {
        loop {
            let notified = self.state.served_notify.notified();
            if self.served_count_for(mid) >= min_count {
                return;
            }
            notified.await;
        }
    }

    pub(in crate::engine) fn abort(&self) {
        self.accept_abort.abort();
        for h in self.state.conn_aborts.lock().drain(..) {
            h.abort();
        }
    }
}

impl Drop for MockNntpTestServer {
    fn drop(&mut self) {
        self.abort();
    }
}

pub(in crate::engine) struct MockHttpRequest {
    raw: String,
    path: String,
}

impl MockHttpRequest {
    pub(in crate::engine) fn raw(&self) -> &str {
        &self.raw
    }

    pub(in crate::engine) fn path(&self) -> &str {
        &self.path
    }
}

pub(in crate::engine) enum MockHttpResponse {
    Reply {
        status: &'static str,
        extra_headers: String,
        content_type: &'static str,
        body: Vec<u8>,
    },
}

impl MockHttpResponse {
    pub(in crate::engine) fn ok(content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self::Reply {
            status: "200 OK",
            extra_headers: String::new(),
            content_type,
            body: body.into(),
        }
    }

    pub(in crate::engine) fn status(
        status: &'static str,
        content_type: &'static str,
        body: impl Into<Vec<u8>>,
    ) -> Self {
        Self::Reply {
            status,
            extra_headers: String::new(),
            content_type,
            body: body.into(),
        }
    }

    pub(in crate::engine) fn with_headers(
        status: &'static str,
        extra_headers: impl Into<String>,
        content_type: &'static str,
        body: impl Into<Vec<u8>>,
    ) -> Self {
        Self::Reply {
            status,
            extra_headers: extra_headers.into(),
            content_type,
            body: body.into(),
        }
    }
}

pub(in crate::engine) struct MockHttpTestServer {
    port: u16,
    accept_abort: tokio::task::AbortHandle,
    conn_aborts: Arc<Mutex<Vec<tokio::task::AbortHandle>>>,
}

impl MockHttpTestServer {
    pub(in crate::engine) async fn silent() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let conn_aborts = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });
        Self {
            port,
            accept_abort: task.abort_handle(),
            conn_aborts,
        }
    }

    pub(in crate::engine) async fn spawn<F>(handler: F) -> Self
    where
        F: Fn(&MockHttpRequest) -> MockHttpResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handler = Arc::new(handler);
        let conn_aborts = Arc::new(Mutex::new(Vec::new()));
        let conn_aborts_srv = Arc::clone(&conn_aborts);

        let task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let handler = Arc::clone(&handler);
                let jh = tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let path = raw
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_string();
                    let req = MockHttpRequest { raw, path };
                    let MockHttpResponse::Reply {
                        status,
                        extra_headers,
                        content_type,
                        body,
                    } = handler(&req);
                    let hdr = format!(
                        "HTTP/1.1 {status}\r\n{extra_headers}Content-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                    let _ = sock.flush().await;
                });
                conn_aborts_srv.lock().push(jh.abort_handle());
            }
        });

        Self {
            port,
            accept_abort: task.abort_handle(),
            conn_aborts,
        }
    }

    pub(in crate::engine) fn port(&self) -> u16 {
        self.port
    }

    pub(in crate::engine) fn url(&self, path: &str) -> String {
        if path.starts_with('/') {
            format!("http://127.0.0.1:{}{path}", self.port)
        } else {
            format!("http://127.0.0.1:{}/{path}", self.port)
        }
    }

    pub(in crate::engine) fn abort(&self) {
        self.accept_abort.abort();
        for h in self.conn_aborts.lock().drain(..) {
            h.abort();
        }
    }
}

impl Drop for MockHttpTestServer {
    fn drop(&mut self) {
        self.abort();
    }
}

pub(in crate::engine) fn make_sim_server(
    name: &str,
    port: u16,
    priority: u8,
    connections: usize,
) -> ServerConfig {
    ServerConfig {
        name: name.into(),
        display_name: name.into(),
        host: "127.0.0.1".into(),
        port,
        connections,
        priority,
        enabled: true,
        timeout_secs: 10,
        ..Default::default()
    }
}
