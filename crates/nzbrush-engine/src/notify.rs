use crate::http_client::build_http_client;
use crate::scripts::run_notification_script;
use base64::Engine;
use chrono::Utc;
use nzbrush_core::config::{Config, NotificationChannelKind, NotifyEvent};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

/// Auditable delivery record for every notification attempt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationDeliveryRecord {
    pub event: NotifyEvent,
    pub channel: String,
    pub category: String,
    pub nzo_id: Option<String>,
    pub title: String,
    pub message: String,
    pub success: bool,
    pub error: Option<String>,
    pub timestamp: i64,
}

/// Multi-channel notification dispatcher with per-channel event/category filtering
/// and fault isolation.
#[derive(Default)]
pub struct Notifier {
    deliveries: Mutex<Vec<NotificationDeliveryRecord>>,
}

impl Notifier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn records(&self) -> Vec<NotificationDeliveryRecord> {
        self.deliveries.lock().clone()
    }

    pub fn clear_records(&self) {
        self.deliveries.lock().clear();
    }

    /// Dispatch an event to all matching channels independently (failure on one channel
    /// NEVER prevents delivery on other channels).
    pub async fn dispatch(
        &self,
        cfg: &Config,
        event: NotifyEvent,
        title: &str,
        message: &str,
        category: Option<&str>,
        nzo_id: Option<&str>,
    ) -> Vec<NotificationDeliveryRecord> {
        let cat = category.unwrap_or("*");
        let mut results = Vec::new();

        for ch in &cfg.notifications {
            if !ch.enabled {
                continue;
            }
            if !ch.events.is_empty() && !ch.events.contains(&event) {
                continue;
            }
            // Category filter applies to job-scoped events
            if is_job_event(event)
                && !ch.categories.is_empty()
                && !ch
                    .categories
                    .iter()
                    .any(|c| c == "*" || c.eq_ignore_ascii_case(cat))
            {
                continue;
            }

            let res: Result<(), String> = match &ch.kind {
                NotificationChannelKind::Smtp {
                    host,
                    port,
                    username,
                    password,
                    from,
                    to,
                    template,
                } => {
                    let body = if let Some(tmpl) = template {
                        tmpl.replace("{title}", title)
                            .replace("{message}", message)
                            .replace("{category}", cat)
                            .replace("{event}", event.as_str())
                    } else {
                        format!("{title}\r\n\r\n{message}")
                    };
                    send_smtp_email(host, *port, username, password, from, to, title, &body).await
                }
                NotificationChannelKind::Webhook { url, headers } => {
                    send_webhook(cfg, url, headers, event, title, message, cat, nzo_id).await
                }
                NotificationChannelKind::Script { script_name } => {
                    match run_notification_script(
                        cfg,
                        script_name,
                        event.as_str(),
                        title,
                        message,
                        cat,
                        nzo_id,
                        &[&cfg.api_key, &cfg.nzb_key],
                    )
                    .await
                    {
                        Ok(r) if r.exit_code == 0 && !r.timed_out => Ok(()),
                        Ok(r) => Err(format!(
                            "Notification script '{}' exited with code {}",
                            script_name, r.exit_code
                        )),
                        Err(e) => Err(e.to_string()),
                    }
                }
                NotificationChannelKind::Desktop => Ok(()),
            };

            let rec = NotificationDeliveryRecord {
                event,
                channel: ch.name.clone(),
                category: cat.to_string(),
                nzo_id: nzo_id.map(String::from),
                title: title.to_string(),
                message: message.to_string(),
                success: res.is_ok(),
                error: res.err(),
                timestamp: Utc::now().timestamp(),
            };
            self.deliveries.lock().push(rec.clone());
            results.push(rec);
        }

        results
    }
}

fn is_job_event(event: NotifyEvent) -> bool {
    matches!(
        event,
        NotifyEvent::NzbAdded
            | NotifyEvent::PostProcessStart
            | NotifyEvent::Complete
            | NotifyEvent::Failed
    )
}

async fn send_webhook(
    cfg: &Config,
    url: &str,
    headers: &std::collections::HashMap<String, String>,
    event: NotifyEvent,
    title: &str,
    message: &str,
    category: &str,
    nzo_id: Option<&str>,
) -> Result<(), String> {
    let client = build_http_client(&cfg.proxy, url, 15).map_err(|e| e.to_string())?;
    let mut req = client.post(url).json(&serde_json::json!({
        "event": event.as_str(),
        "title": title,
        "message": message,
        "category": category,
        "nzo_id": nzo_id,
    }));
    for (k, v) in headers {
        req = req.header(k, v);
    }
    let resp = req.send().await.map_err(|e| e.to_string())?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(format!("Webhook returned HTTP {}", resp.status()))
    }
}

/// Self-contained pure-Rust async SMTP client.
async fn send_smtp_email(
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    from: &str,
    to: &[String],
    subject: &str,
    body: &str,
) -> Result<(), String> {
    let stream = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect((host, port)),
    )
    .await
    .map_err(|_| "SMTP connect timeout".to_string())?
    .map_err(|e| format!("SMTP connect failed: {e}"))?;

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let (code, msg) = read_smtp_reply(&mut reader).await?;
    if code != 220 {
        return Err(format!("Unexpected SMTP greeting: {msg}"));
    }

    write_half
        .write_all(b"EHLO nzbrush.local\r\n")
        .await
        .map_err(|e| e.to_string())?;
    let (code, msg) = read_smtp_reply(&mut reader).await?;
    if code != 250 {
        return Err(format!("SMTP EHLO failed: {msg}"));
    }

    if !username.is_empty() {
        let auth_raw = format!("\0{username}\0{password}");
        let encoded = base64::engine::general_purpose::STANDARD.encode(auth_raw);
        write_half
            .write_all(format!("AUTH PLAIN {encoded}\r\n").as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let (code, msg) = read_smtp_reply(&mut reader).await?;
        if code != 235 {
            return Err(format!("SMTP AUTH failed: {msg}"));
        }
    }

    write_half
        .write_all(format!("MAIL FROM:<{from}>\r\n").as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let (code, msg) = read_smtp_reply(&mut reader).await?;
    if code != 250 {
        return Err(format!("SMTP MAIL FROM failed: {msg}"));
    }

    for rcpt in to {
        write_half
            .write_all(format!("RCPT TO:<{rcpt}>\r\n").as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let (code, msg) = read_smtp_reply(&mut reader).await?;
        if code != 250 && code != 251 {
            return Err(format!("SMTP RCPT TO failed: {msg}"));
        }
    }

    write_half
        .write_all(b"DATA\r\n")
        .await
        .map_err(|e| e.to_string())?;
    let (code, msg) = read_smtp_reply(&mut reader).await?;
    if code != 354 {
        return Err(format!("SMTP DATA rejected: {msg}"));
    }

    let to_hdr = to.join(", ");
    let mut payload = format!(
        "From: {from}\r\nTo: {to_hdr}\r\nSubject: {subject}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
    );
    for line in body.lines() {
        if line.starts_with('.') {
            payload.push('.');
        }
        payload.push_str(line);
        payload.push_str("\r\n");
    }
    payload.push_str(".\r\n");

    write_half
        .write_all(payload.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let (code, msg) = read_smtp_reply(&mut reader).await?;
    if code != 250 {
        return Err(format!("SMTP DATA delivery failed: {msg}"));
    }

    let _ = write_half.write_all(b"QUIT\r\n").await;
    Ok(())
}

async fn read_smtp_reply(
    r: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> Result<(u16, String), String> {
    let mut last;
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(10), r.read_line(&mut line))
            .await
            .map_err(|_| "SMTP read timeout".to_string())?
            .map_err(|e| format!("SMTP read error: {e}"))?;
        if n == 0 {
            return Err("SMTP connection closed unexpectedly".to_string());
        }
        last = line.trim().to_string();
        if last.len() < 4 || last.as_bytes()[3] != b'-' {
            break;
        }
    }
    let code = last
        .get(..3)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((code, last))
}
