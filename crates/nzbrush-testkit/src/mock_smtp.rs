use parking_lot::Mutex;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[derive(Debug, Clone)]
pub struct CapturedEmail {
    pub mail_from: String,
    pub rcpt_to: Vec<String>,
    pub data: String,
    pub used_tls: bool,
}

#[derive(Default)]
pub struct MockSmtpState {
    pub emails: Mutex<Vec<CapturedEmail>>,
    pub reject_data: AtomicBool,
    pub tls_handshakes: AtomicUsize,
}

pub struct MockSmtpServer {
    pub addr: SocketAddr,
    pub state: Arc<MockSmtpState>,
    handle: tokio::task::JoinHandle<()>,
}

impl MockSmtpServer {
    pub async fn start(state: Arc<MockSmtpState>) -> Self {
        Self::start_internal(state, None, false).await
    }

    pub async fn start_starttls(
        state: Arc<MockSmtpState>,
        certs: &crate::mock_nntp::TlsTestCerts,
    ) -> Self {
        let acceptor = make_acceptor(certs);
        Self::start_internal(state, Some(acceptor), false).await
    }

    pub async fn start_implicit_tls(
        state: Arc<MockSmtpState>,
        certs: &crate::mock_nntp::TlsTestCerts,
    ) -> Self {
        let acceptor = make_acceptor(certs);
        Self::start_internal(state, Some(acceptor), true).await
    }

    async fn start_internal(
        state: Arc<MockSmtpState>,
        acceptor: Option<TlsAcceptor>,
        implicit_tls: bool,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st = state.clone();
        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let s = st.clone();
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    if implicit_tls {
                        if let Some(a) = acc {
                            if let Ok(tls_stream) = a.accept(stream).await {
                                s.tls_handshakes.fetch_add(1, Ordering::SeqCst);
                                let _ = handle_smtp_io(tls_stream, s, None, true).await;
                            }
                        }
                    } else {
                        let _ = handle_smtp_plain_or_starttls(stream, s, acc).await;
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

impl Drop for MockSmtpServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn make_acceptor(certs: &crate::mock_nntp::TlsTestCerts) -> TlsAcceptor {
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
    TlsAcceptor::from(Arc::new(srv_cfg))
}

async fn handle_smtp_plain_or_starttls(
    mut stream: tokio::net::TcpStream,
    state: Arc<MockSmtpState>,
    acceptor: Option<TlsAcceptor>,
) -> std::io::Result<()> {
    if acceptor.is_none() {
        return handle_smtp_io(stream, state, None, false).await;
    }
    let acc = acceptor.unwrap();
    stream.write_all(b"220 nzbrush.mock.smtp ESMTP\r\n").await?;
    let mut buf = BufReader::new(stream);
    loop {
        let mut line = String::new();
        let n = buf.read_line(&mut line).await?;
        if n == 0 {
            return Ok(());
        }
        let upper = line.trim().to_ascii_uppercase();
        if upper.starts_with("EHLO") || upper.starts_with("HELO") {
            buf.get_mut()
                .write_all(b"250-nzbrush.mock.smtp\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n")
                .await?;
        } else if upper == "STARTTLS" {
            buf.get_mut()
                .write_all(b"220 Ready to start TLS\r\n")
                .await?;
            let raw = buf.into_inner();
            let tls_stream = acc.accept(raw).await?;
            state.tls_handshakes.fetch_add(1, Ordering::SeqCst);
            return handle_smtp_io(tls_stream, state, Some(false), true).await;
        } else if upper == "QUIT" {
            buf.get_mut().write_all(b"221 Bye\r\n").await?;
            return Ok(());
        } else {
            buf.get_mut().write_all(b"250 OK\r\n").await?;
        }
    }
}

async fn handle_smtp_io<S>(
    stream: S,
    state: Arc<MockSmtpState>,
    send_banner: Option<bool>,
    used_tls: bool,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(stream);
    if send_banner.unwrap_or(true) {
        reader
            .get_mut()
            .write_all(b"220 nzbrush.mock.smtp ESMTP\r\n")
            .await?;
    }

    let mut mail_from = String::new();
    let mut rcpt_to = Vec::new();
    let mut in_data = false;
    let mut data_buf = String::new();

    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if in_data {
            if trimmed == "." {
                in_data = false;
                if state.reject_data.load(Ordering::SeqCst) {
                    reader
                        .get_mut()
                        .write_all(b"554 Message rejected\r\n")
                        .await?;
                } else {
                    state.emails.lock().push(CapturedEmail {
                        mail_from: mail_from.clone(),
                        rcpt_to: rcpt_to.clone(),
                        data: data_buf.clone(),
                        used_tls,
                    });
                    reader.get_mut().write_all(b"250 OK queued\r\n").await?;
                }
                data_buf.clear();
            } else {
                let unstuffed = trimmed.strip_prefix("..").unwrap_or(trimmed);
                data_buf.push_str(unstuffed);
                data_buf.push('\n');
            }
            continue;
        }

        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("EHLO") || upper.starts_with("HELO") {
            reader
                .get_mut()
                .write_all(b"250-nzbrush.mock.smtp\r\n250 AUTH PLAIN\r\n")
                .await?;
        } else if upper.starts_with("AUTH") {
            reader
                .get_mut()
                .write_all(b"235 Authentication successful\r\n")
                .await?;
        } else if upper.starts_with("MAIL FROM:") {
            mail_from = trimmed[10..].trim().to_string();
            reader.get_mut().write_all(b"250 OK\r\n").await?;
        } else if upper.starts_with("RCPT TO:") {
            rcpt_to.push(trimmed[8..].trim().to_string());
            reader.get_mut().write_all(b"250 OK\r\n").await?;
        } else if upper == "DATA" {
            in_data = true;
            reader
                .get_mut()
                .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await?;
        } else if upper == "QUIT" {
            reader.get_mut().write_all(b"221 Bye\r\n").await?;
            break;
        } else {
            reader.get_mut().write_all(b"250 OK\r\n").await?;
        }
    }
    Ok(())
}
