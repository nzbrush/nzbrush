use parking_lot::Mutex;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
pub struct CapturedEmail {
    pub mail_from: String,
    pub rcpt_to: Vec<String>,
    pub data: String,
}

#[derive(Default)]
pub struct MockSmtpState {
    pub emails: Mutex<Vec<CapturedEmail>>,
    pub reject_data: AtomicBool,
}

pub struct MockSmtpServer {
    pub addr: SocketAddr,
    pub state: Arc<MockSmtpState>,
    handle: tokio::task::JoinHandle<()>,
}

impl MockSmtpServer {
    pub async fn start(state: Arc<MockSmtpState>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st = state.clone();
        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let s = st.clone();
                tokio::spawn(async move {
                    let _ = handle_smtp(stream, s).await;
                });
            }
        });
        Self {
            addr,
            state,
            handle,
        }
    }

    pub fn shutdown(self) {
        self.handle.abort();
    }
}

async fn handle_smtp(stream: tokio::net::TcpStream, state: Arc<MockSmtpState>) -> std::io::Result<()> {
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    w.write_all(b"220 nzbrush.mock.smtp ESMTP\r\n").await?;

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
                    w.write_all(b"554 Message rejected\r\n").await?;
                } else {
                    state.emails.lock().push(CapturedEmail {
                        mail_from: mail_from.clone(),
                        rcpt_to: rcpt_to.clone(),
                        data: data_buf.clone(),
                    });
                    w.write_all(b"250 OK queued\r\n").await?;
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
            w.write_all(b"250-nzbrush.mock.smtp\r\n250 AUTH PLAIN\r\n")
                .await?;
        } else if upper.starts_with("AUTH") {
            w.write_all(b"235 Authentication successful\r\n").await?;
        } else if upper.starts_with("MAIL FROM:") {
            mail_from = trimmed[10..].trim().to_string();
            w.write_all(b"250 OK\r\n").await?;
        } else if upper.starts_with("RCPT TO:") {
            rcpt_to.push(trimmed[8..].trim().to_string());
            w.write_all(b"250 OK\r\n").await?;
        } else if upper == "DATA" {
            in_data = true;
            w.write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n").await?;
        } else if upper == "QUIT" {
            w.write_all(b"221 Bye\r\n").await?;
            break;
        } else {
            w.write_all(b"250 OK\r\n").await?;
        }
    }
    Ok(())
}
