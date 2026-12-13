use nzbrush_nntp::protocol::dot_stuff_body;
use parking_lot::Mutex;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio_rustls::TlsAcceptor;

/// Scripted per-article response for deterministic NNTP simulation.
#[derive(Clone)]
pub enum ScriptedResponse {
    /// Normal 222 response with yEnc payload (automatically dot-stuffed).
    Body(Vec<u8>),
    /// Normal 222 response with raw pre-stuffed wire payload.
    RawBody(Vec<u8>),
    /// 430 No such article.
    NotFound430,
    /// Send `222` + first `cut_after_bytes` of dot-stuffed body, then immediately close TCP connection.
    DisconnectMidBody {
        body: Vec<u8>,
        cut_after_bytes: usize,
    },
    /// 502 Quota exceeded / limit response.
    Quota502(String),
    /// Delay before executing inner response (RTT simulation).
    DelayThen {
        delay: Duration,
        inner: Box<ScriptedResponse>,
    },
    /// Wait on an explicit synchronization barrier before sending inner response.
    BarrierThen {
        barrier: Arc<Notify>,
        inner: Box<ScriptedResponse>,
    },
}

#[derive(Debug)]
pub struct TlsTestCerts {
    pub ca_pem: String,
    pub server_cert_der: CertificateDer<'static>,
    pub server_key_der: PrivateKeyDer<'static>,
}

/// Generate a self-signed test CA and server certificate for `san_names`.
pub fn generate_test_tls_certs(san_names: &[&str]) -> TlsTestCerts {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "NZBrush Test CA");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();

    let srv_key = KeyPair::generate().unwrap();
    let mut srv_params = CertificateParams::default();
    srv_params.distinguished_name.push(
        DnType::CommonName,
        san_names.first().copied().unwrap_or("localhost"),
    );
    for &name in san_names {
        if let Ok(ip) = name.parse::<std::net::IpAddr>() {
            srv_params.subject_alt_names.push(SanType::IpAddress(ip));
        } else {
            srv_params
                .subject_alt_names
                .push(SanType::DnsName(name.try_into().unwrap()));
        }
    }
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    TlsTestCerts {
        ca_pem,
        server_cert_der: srv_cert.der().clone(),
        server_key_der: PrivateKeyDer::Pkcs8(srv_key.serialize_der().into()),
    }
}

/// Telemetry & scripted state for `MockNntpServer`.
pub struct MockNntpState {
    /// Static default articles: normalized message_id (no angle brackets) -> raw yEnc bytes.
    pub articles: Mutex<HashMap<String, Vec<u8>>>,
    /// Per-message-id FIFO scripted responses (consumed before falling back to `articles`).
    pub scripts: Mutex<HashMap<String, VecDeque<ScriptedResponse>>>,
    /// Optional TCP write chunk size to test arbitrary framing boundaries.
    pub chunk_size: Mutex<Option<usize>>,
    /// Optional required AUTHINFO `(username, password)`.
    pub auth: Mutex<Option<(String, String)>>,
    /// FIFO queue of raw status lines (e.g. `"502 max number of simultaneous IP addresses reached: 2"`)
    /// returned on `AUTHINFO PASS` before falling back to `auth_error_always` / normal auth.
    pub auth_error_queue: Mutex<VecDeque<String>>,
    /// Persistent raw status line returned on every `AUTHINFO PASS` when set.
    pub auth_error_always: Mutex<Option<String>>,
    /// If true, reject connections after greeting with 502 quota exceeded.
    pub force_quota_502: AtomicBool,
    /// If true, stall greeting (for timeout testing).
    pub stall_greeting: AtomicBool,
    /// Optional per-response artificial RTT delay .
    pub rtt_ms: AtomicUsize,

    // Observable logs
    pub sessions_opened: AtomicUsize,
    pub requested_ids: Mutex<Vec<String>>,
    pub commands_log: Mutex<Vec<String>>,
    pub bodies_completed: AtomicUsize,
}

impl Default for MockNntpState {
    fn default() -> Self {
        Self {
            articles: Mutex::new(HashMap::new()),
            scripts: Mutex::new(HashMap::new()),
            chunk_size: Mutex::new(None),
            auth: Mutex::new(None),
            auth_error_queue: Mutex::new(VecDeque::new()),
            auth_error_always: Mutex::new(None),
            force_quota_502: AtomicBool::new(false),
            stall_greeting: AtomicBool::new(false),
            rtt_ms: AtomicUsize::new(0),
            sessions_opened: AtomicUsize::new(0),
            requested_ids: Mutex::new(Vec::new()),
            commands_log: Mutex::new(Vec::new()),
            bodies_completed: AtomicUsize::new(0),
        }
    }
}

impl MockNntpState {
    pub fn insert_articles(&self, map: HashMap<String, Vec<u8>>) {
        self.articles.lock().extend(map);
    }

    pub fn push_script(&self, msg_id: &str, resp: ScriptedResponse) {
        let norm = msg_id.trim_matches(|c| c == '<' || c == '>').to_string();
        self.scripts.lock().entry(norm).or_default().push_back(resp);
    }

    pub fn requests_for(&self, msg_id: &str) -> usize {
        let norm = msg_id.trim_matches(|c| c == '<' || c == '>');
        self.requested_ids
            .lock()
            .iter()
            .filter(|id| id.as_str() == norm)
            .count()
    }
}

pub struct MockNntpServer {
    pub addr: SocketAddr,
    pub state: Arc<MockNntpState>,
    handle: tokio::task::JoinHandle<()>,
}

impl MockNntpServer {
    pub async fn start_plain(state: Arc<MockNntpState>) -> Self {
        nzbrush_nntp::client::ensure_rustls_crypto_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st = state.clone();
        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let s = st.clone();
                tokio::spawn(async move {
                    let _ = handle_session(stream, s).await;
                });
            }
        });
        Self {
            addr,
            state,
            handle,
        }
    }

    pub async fn start_tls(state: Arc<MockNntpState>, certs: &TlsTestCerts) -> Self {
        nzbrush_nntp::client::ensure_rustls_crypto_provider();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certs.server_cert_der.clone()],
                certs.server_key_der.clone_key(),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st = state.clone();
        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acc = acceptor.clone();
                let s = st.clone();
                tokio::spawn(async move {
                    if let Ok(tls_stream) = acc.accept(stream).await {
                        let _ = handle_session(tls_stream, s).await;
                    }
                });
            }
        });
        Self {
            addr,
            state,
            handle,
        }
    }

    pub fn shutdown(&self) {
        self.handle.abort();
    }
}

impl Drop for MockNntpServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn handle_session<S>(stream: S, state: Arc<MockNntpState>) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    state.sessions_opened.fetch_add(1, Ordering::SeqCst);
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::new(r);

    if state.stall_greeting.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_secs(30)).await;
        return Ok(());
    }

    if state.force_quota_502.load(Ordering::SeqCst) {
        write_chunked(&mut w, b"502 Download quota limit exceeded\r\n", &state).await?;
        return Ok(());
    }

    write_chunked(&mut w, b"200 NZBrush Mock NNTP Ready\r\n", &state).await?;

    let mut authed = state.auth.lock().is_none();
    let mut pending_user: Option<String> = None;

    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let cmd = line.trim_end_matches(['\r', '\n']);
        state.commands_log.lock().push(cmd.to_string());
        let mut parts = cmd.splitn(2, ' ');
        let verb = parts.next().unwrap_or("").to_ascii_uppercase();
        let arg = parts.next().unwrap_or("").trim();

        match verb.as_str() {
            "AUTHINFO" => {
                let mut ap = arg.splitn(2, ' ');
                let sub = ap.next().unwrap_or("").to_ascii_uppercase();
                let val = ap.next().unwrap_or("").trim();
                if sub == "USER" {
                    pending_user = Some(val.to_string());
                    write_chunked(&mut w, b"381 Password required\r\n", &state).await?;
                } else if sub == "PASS" {
                    let injected_err = state
                        .auth_error_queue
                        .lock()
                        .pop_front()
                        .or_else(|| state.auth_error_always.lock().clone());
                    if let Some(raw_err) = injected_err {
                        let line = format!("{}\r\n", raw_err.trim_end_matches(['\r', '\n']));
                        write_chunked(&mut w, line.as_bytes(), &state).await?;
                        break;
                    }
                    let expected = state.auth.lock().clone();
                    match expected {
                        Some((eu, ep))
                            if pending_user.as_deref() == Some(eu.as_str()) && val == ep =>
                        {
                            authed = true;
                            write_chunked(&mut w, b"281 Authentication accepted\r\n", &state)
                                .await?;
                        }
                        None => {
                            authed = true;
                            write_chunked(&mut w, b"281 Authentication accepted\r\n", &state)
                                .await?;
                        }
                        _ => {
                            write_chunked(&mut w, b"481 Authentication rejected\r\n", &state)
                                .await?;
                        }
                    }
                }
            }
            "GROUP" => {
                if !authed {
                    write_chunked(&mut w, b"480 Authentication required\r\n", &state).await?;
                } else {
                    write_chunked(
                        &mut w,
                        format!("211 100 1 100 {arg}\r\n").as_bytes(),
                        &state,
                    )
                    .await?;
                }
            }
            "STAT" => {
                let norm = arg.trim_matches(|c| c == '<' || c == '>').to_string();
                let exists = state.articles.lock().contains_key(&norm);
                if exists {
                    write_chunked(&mut w, format!("223 0 <{norm}>\r\n").as_bytes(), &state).await?;
                } else {
                    write_chunked(&mut w, b"430 No such article\r\n", &state).await?;
                }
            }
            "BODY" => {
                if !authed {
                    write_chunked(&mut w, b"480 Authentication required\r\n", &state).await?;
                    continue;
                }
                let norm = arg.trim_matches(|c| c == '<' || c == '>').to_string();
                state.requested_ids.lock().push(norm.clone());

                let rtt = state.rtt_ms.load(Ordering::Relaxed);
                if rtt > 0 {
                    tokio::time::sleep(Duration::from_millis(rtt as u64)).await;
                }

                let resp = {
                    let mut sc = state.scripts.lock();
                    if let Some(q) = sc.get_mut(&norm) {
                        q.pop_front()
                    } else {
                        None
                    }
                }
                .unwrap_or_else(|| {
                    if let Some(b) = state.articles.lock().get(&norm).cloned() {
                        ScriptedResponse::Body(b)
                    } else {
                        ScriptedResponse::NotFound430
                    }
                });

                let keep_going = execute_response(&mut w, &norm, resp, &state).await?;
                if !keep_going {
                    break;
                }
            }
            "QUIT" => {
                write_chunked(&mut w, b"205 Goodbye\r\n", &state).await?;
                break;
            }
            _ => {
                write_chunked(&mut w, b"500 Unknown command\r\n", &state).await?;
            }
        }
    }
    Ok(())
}

async fn execute_response<W: AsyncWrite + Unpin>(
    w: &mut W,
    norm_id: &str,
    mut resp: ScriptedResponse,
    state: &Arc<MockNntpState>,
) -> std::io::Result<bool> {
    loop {
        match resp {
            ScriptedResponse::DelayThen { delay, inner } => {
                tokio::time::sleep(delay).await;
                resp = *inner;
            }
            ScriptedResponse::BarrierThen { barrier, inner } => {
                barrier.notified().await;
                resp = *inner;
            }
            ScriptedResponse::Body(yenc) => {
                let mut wire = format!("222 0 <{norm_id}>\r\n").into_bytes();
                wire.extend_from_slice(&dot_stuff_body(&yenc));
                write_chunked(w, &wire, state).await?;
                state.bodies_completed.fetch_add(1, Ordering::SeqCst);
                return Ok(true);
            }
            ScriptedResponse::RawBody(raw) => {
                let mut wire = format!("222 0 <{norm_id}>\r\n").into_bytes();
                wire.extend_from_slice(&raw);
                write_chunked(w, &wire, state).await?;
                state.bodies_completed.fetch_add(1, Ordering::SeqCst);
                return Ok(true);
            }
            ScriptedResponse::NotFound430 => {
                write_chunked(w, b"430 No such article\r\n", state).await?;
                return Ok(true);
            }
            ScriptedResponse::Quota502(msg) => {
                write_chunked(w, format!("502 {msg}\r\n").as_bytes(), state).await?;
                return Ok(false);
            }
            ScriptedResponse::DisconnectMidBody {
                body,
                cut_after_bytes,
            } => {
                let mut wire = format!("222 0 <{norm_id}>\r\n").into_bytes();
                let stuffed = dot_stuff_body(&body);
                let cut = cut_after_bytes.min(stuffed.len().saturating_sub(5));
                wire.extend_from_slice(&stuffed[..cut]);
                write_chunked(w, &wire, state).await?;
                // Drop connection abruptly without terminator!
                return Ok(false);
            }
        }
    }
}

async fn write_chunked<W: AsyncWrite + Unpin>(
    w: &mut W,
    data: &[u8],
    state: &MockNntpState,
) -> std::io::Result<()> {
    let chunk_sz = *state.chunk_size.lock();
    if let Some(sz) = chunk_sz.filter(|&s| s > 0) {
        for chunk in data.chunks(sz) {
            w.write_all(chunk).await?;
            w.flush().await?;
        }
    } else {
        w.write_all(data).await?;
        w.flush().await?;
    }
    Ok(())
}
