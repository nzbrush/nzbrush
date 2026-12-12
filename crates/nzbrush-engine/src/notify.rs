use crate::http_client::build_http_client;
use crate::scripts::run_notification_script;
use base64::Engine;
use jiff::Timestamp;
use nzbrush_core::config::{Config, NotificationChannelKind, NotifyEvent, SmtpTlsMode};
use parking_lot::Mutex;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::broadcast;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use url::Url;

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

/// One dispatched notification, as published to in-process subscribers (see
/// [`Notifier::subscribe`]) before channel filtering.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Notice {
    pub event: NotifyEvent,
    pub title: String,
    pub message: String,
    pub category: Option<String>,
    pub nzo_id: Option<String>,
    pub timestamp: i64,
}

/// Notices a slow subscriber may fall behind by before it misses the oldest ones.
const NOTICE_BACKLOG: usize = 256;

/// Multi-channel notification dispatcher with per-channel event/category filtering
/// and fault isolation.
pub struct Notifier {
    deliveries: Mutex<Vec<NotificationDeliveryRecord>>,
    notices: broadcast::Sender<Notice>,
}

impl Default for Notifier {
    fn default() -> Self {
        nzbrush_nntp::client::ensure_rustls_crypto_provider();
        Self {
            deliveries: Mutex::new(Vec::new()),
            notices: broadcast::channel(NOTICE_BACKLOG).0,
        }
    }
}

impl Notifier {
    pub fn new() -> Self {
        Self::default()
    }

    /// Receive every notification the engine dispatches from now on, whatever the
    /// configured channels. An embedding host uses it for desktop notifications.
    pub fn subscribe(&self) -> broadcast::Receiver<Notice> {
        self.notices.subscribe()
    }

    pub fn records(&self) -> Vec<NotificationDeliveryRecord> {
        self.deliveries.lock().clone()
    }

    pub fn clear_records(&self) {
        self.deliveries.lock().clear();
    }

    /// Publish an event to subscribers and dispatch it to all matching channels
    /// independently (failure on one channel NEVER prevents delivery on other channels).
    pub async fn dispatch(
        &self,
        cfg: &Config,
        event: NotifyEvent,
        title: &str,
        message: &str,
        category: Option<&str>,
        nzo_id: Option<&str>,
    ) -> Vec<NotificationDeliveryRecord> {
        // A send error only means nobody is subscribed.
        let _ = self.notices.send(Notice {
            event,
            title: title.to_string(),
            message: message.to_string(),
            category: category.map(String::from),
            nzo_id: nzo_id.map(String::from),
            timestamp: Timestamp::now().as_second(),
        });
        self.deliver(cfg, event, title, message, category, nzo_id)
            .await
    }

    /// Deliver an event to the matching channels of `cfg` without publishing it to
    /// subscribers (used for channel tests).
    pub(crate) async fn deliver(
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
            let event_matches = ch.events.is_empty()
                || ch.events.contains(&event)
                || (event == NotifyEvent::Shutdown && ch.events.contains(&NotifyEvent::Startup));
            if !event_matches {
                continue;
            }
            if is_job_event(event)
                && !ch.categories.is_empty()
                && !ch
                    .categories
                    .iter()
                    .any(|c| c == "*" || c.eq_ignore_ascii_case(cat))
            {
                continue;
            }

            if let NotificationChannelKind::Apprise { urls } = &ch.kind {
                // Dispatch each Apprise target URL independently with isolated error tracking
                for (idx, raw_url) in urls.iter().enumerate() {
                    let res =
                        send_apprise_url(cfg, raw_url, event, title, message, cat, nzo_id).await;
                    let rec = NotificationDeliveryRecord {
                        event,
                        channel: format!("{}[{}]", ch.name, idx),
                        category: cat.to_string(),
                        nzo_id: nzo_id.map(String::from),
                        title: title.to_string(),
                        message: message.to_string(),
                        success: res.is_ok(),
                        error: res
                            .err()
                            .map(|e| nzbrush_core::config::redact_urls_in_text(&e)),
                        timestamp: Timestamp::now().as_second(),
                    };
                    self.deliveries.lock().push(rec.clone());
                    results.push(rec);
                }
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
                    tls_mode,
                    custom_ca_pem,
                } => {
                    let body = if let Some(tmpl) = template {
                        tmpl.replace("{title}", title)
                            .replace("{message}", message)
                            .replace("{category}", cat)
                            .replace("{event}", wire_event_type(event))
                    } else {
                        format!("{title}\r\n\r\n{message}")
                    };
                    send_smtp_email(
                        host,
                        *port,
                        username,
                        password,
                        from,
                        to,
                        title,
                        &body,
                        *tls_mode,
                        custom_ca_pem.as_deref(),
                    )
                    .await
                }
                NotificationChannelKind::Webhook { url, headers } => {
                    send_webhook(cfg, url, headers, event, title, message, cat, nzo_id).await
                }
                NotificationChannelKind::Apprise { .. } => unreachable!(),
                NotificationChannelKind::Script { script_name } => {
                    match run_notification_script(
                        cfg,
                        script_name,
                        wire_event_type(event),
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
                NotificationChannelKind::Desktop => send_desktop_notification(title, message).await,
            };

            let rec = NotificationDeliveryRecord {
                event,
                channel: ch.name.clone(),
                category: cat.to_string(),
                nzo_id: nzo_id.map(String::from),
                title: title.to_string(),
                message: message.to_string(),
                success: res.is_ok(),
                error: res
                    .err()
                    .map(|e| nzbrush_core::config::redact_urls_in_text(&e)),
                timestamp: Timestamp::now().as_second(),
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

/// Wire event category string emitted to notification channels.
/// Shutdown notifications belong to the Startup/Shutdown (`"startup"`) category.
fn wire_event_type(event: NotifyEvent) -> &'static str {
    match event {
        NotifyEvent::Shutdown => "startup",
        other => other.as_str(),
    }
}

const INVALID_TGRAM_TOKEN_ERR: &str =
    "Invalid Telegram bot token format in tgram:// URL (expected <digits>:<token>)";

fn percent_decode_utf8(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(());
            }
            let hi = (bytes[i + 1] as char).to_digit(16).ok_or(())? as u8;
            let lo = (bytes[i + 2] as char).to_digit(16).ok_or(())? as u8;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

/// Parse a Telegram Apprise URL (`tgram://<bot_token>/<chat_id>[/<chat_id>...]`) without going
/// through `url::Url::parse`, because real Telegram Bot API tokens contain a colon
/// (`<bot_id>:<secret>`) that generic URL parsers reject as an invalid port number.
fn parse_tgram_apprise_url(raw: &str) -> Result<(String, Vec<String>), String> {
    let trimmed = raw.trim();
    if !trimmed
        .as_bytes()
        .get(..8)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"tgram://"))
    {
        return Err("tgram URL must start with tgram://".to_string());
    }
    let after_scheme = &trimmed[8..];
    let without_frag = after_scheme
        .split_once('#')
        .map_or(after_scheme, |(before, _)| before);
    let (path_part, query_part) = match without_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (without_frag, None),
    };

    let mut segments = path_part.split('/').filter(|s| !s.is_empty());
    let raw_token = segments.next().ok_or_else(|| {
        "tgram URL missing bot token (expected tgram://<bot_token>/<chat_id>)".to_string()
    })?;

    let decoded_token =
        percent_decode_utf8(raw_token).map_err(|()| INVALID_TGRAM_TOKEN_ERR.to_string())?;

    // Strip an optional case-insensitive `bot` prefix when followed by `<digits>:`.
    let token = if decoded_token
        .as_bytes()
        .get(..3)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"bot"))
    {
        let rest = &decoded_token[3..];
        if rest
            .split_once(':')
            .is_some_and(|(id, _)| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
        {
            rest
        } else {
            decoded_token.as_str()
        }
    } else {
        decoded_token.as_str()
    };

    let Some((bot_id, secret)) = token.split_once(':') else {
        return Err(INVALID_TGRAM_TOKEN_ERR.to_string());
    };
    let valid_bot_id = !bot_id.is_empty() && bot_id.bytes().all(|b| b.is_ascii_digit());
    let valid_secret = !secret.is_empty()
        && secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !valid_bot_id || !valid_secret {
        return Err(INVALID_TGRAM_TOKEN_ERR.to_string());
    }

    let mut chat_ids: Vec<String> = segments.map(str::to_string).collect();
    if chat_ids.is_empty() {
        if let Some(q) = query_part {
            for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
                if k.eq_ignore_ascii_case("chat_id") {
                    for cid in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        chat_ids.push(cid.to_string());
                    }
                }
            }
        }
    }

    if chat_ids.is_empty() {
        return Err(
            "tgram URL missing chat_id (expected tgram://<bot_token>/<chat_id>)".to_string(),
        );
    }

    Ok((token.to_string(), chat_ids))
}

/// Pure-Rust Apprise URL dispatcher supporting `json://`, `jsons://`, `webhook://`, `webhooks://`,
/// `tgram://`, `pover://`, `gotify://`, `gotifys://`, `bark://`, `barks://`, `pbul://`,
/// `ntfy://`, `ntfys://`, `discord://`, `slack://`, `mailto://`, and `mailtos://`.
async fn send_apprise_url(
    cfg: &Config,
    raw_url: &str,
    event: NotifyEvent,
    title: &str,
    message: &str,
    category: &str,
    nzo_id: Option<&str>,
) -> Result<(), String> {
    let trimmed = raw_url.trim();
    if trimmed
        .as_bytes()
        .get(..8)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"tgram://"))
    {
        let (token, chat_ids) = parse_tgram_apprise_url(trimmed)?;
        let target = format!("https://api.telegram.org/bot{token}/sendMessage");
        let client = build_http_client(&cfg.proxy, &target, 15).map_err(|e| e.to_string())?;
        let text = format!("{title}\n{message}");
        let mut errors = Vec::new();
        let multi = chat_ids.len() > 1;
        for chat_id in &chat_ids {
            let err_msg = match client
                .post(&target)
                .json(&serde_json::json!({
                    "chat_id": chat_id,
                    "text": &text,
                }))
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => None,
                Ok(resp) => Some(format!("Telegram API returned HTTP {}", resp.status())),
                Err(e) => Some(e.without_url().to_string()),
            };
            if let Some(msg) = err_msg {
                if multi {
                    errors.push(format!("chat_id {chat_id}: {msg}"));
                } else {
                    errors.push(msg);
                }
            }
        }
        if errors.is_empty() {
            return Ok(());
        }
        return Err(errors.join("; "));
    }

    let parsed = Url::parse(trimmed).map_err(|e| format!("Invalid Apprise URL: {e}"))?;
    let scheme = parsed.scheme().to_ascii_lowercase();

    match scheme.as_str() {
        "http" | "https" | "json" | "jsons" | "webhook" | "webhooks" | "post" | "posts" => {
            let http_scheme = if scheme == "https" || scheme.ends_with('s') {
                "https"
            } else {
                "http"
            };
            let rest = trimmed.split_once("://").map(|(_, r)| r).unwrap_or("");
            let target = format!("{http_scheme}://{rest}");
            send_webhook(
                cfg,
                &target,
                &std::collections::HashMap::new(),
                event,
                title,
                message,
                category,
                nzo_id,
            )
            .await
        }
        "tgram" => Err("tgram URL must be tgram://<bot_token>/<chat_id>".to_string()),
        "pover" => {
            // pover://user_key@app_token
            let user = parsed.username();
            let token = parsed.host_str().ok_or("pover URL missing app token")?;
            let target = "https://api.pushover.net/1/messages.json";
            let client = build_http_client(&cfg.proxy, target, 15).map_err(|e| e.to_string())?;
            let resp = client
                .post(target)
                .form(&[
                    ("token", token),
                    ("user", user),
                    ("title", title),
                    ("message", message),
                ])
                .send()
                .await
                .map_err(|e| e.without_url().to_string())?;
            if resp.status().is_success() {
                Ok(())
            } else {
                Err(format!("Pushover API returned HTTP {}", resp.status()))
            }
        }
        "gotify" | "gotifys" => {
            // gotify[s]://host[:port]/token
            let http_scheme = if scheme == "gotifys" { "https" } else { "http" };
            let host = parsed.host_str().ok_or("gotify URL missing host")?;
            let port_s = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
            let token = parsed.path().trim_matches('/');
            let target = format!("{http_scheme}://{host}{port_s}/message?token={token}");
            let client = build_http_client(&cfg.proxy, &target, 15).map_err(|e| e.to_string())?;
            let resp = client
                .post(&target)
                .json(&serde_json::json!({ "title": title, "message": message, "priority": 5 }))
                .send()
                .await
                .map_err(|e| e.without_url().to_string())?;
            if resp.status().is_success() {
                Ok(())
            } else {
                Err(format!("Gotify returned HTTP {}", resp.status()))
            }
        }
        "bark" | "barks" => {
            // bark[s]://host[:port]/device_key
            let http_scheme = if scheme == "barks" { "https" } else { "http" };
            let host = parsed.host_str().ok_or("bark URL missing host")?;
            let port_s = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
            let key = parsed.path().trim_matches('/');
            let target = format!("{http_scheme}://{host}{port_s}/push");
            let client = build_http_client(&cfg.proxy, &target, 15).map_err(|e| e.to_string())?;
            let resp = client
                .post(&target)
                .json(&serde_json::json!({ "device_key": key, "title": title, "body": message }))
                .send()
                .await
                .map_err(|e| e.without_url().to_string())?;
            if resp.status().is_success() {
                Ok(())
            } else {
                Err(format!("Bark returned HTTP {}", resp.status()))
            }
        }
        "pbul" => {
            // pbul://access_token
            let token = parsed.host_str().ok_or("pbul URL missing access token")?;
            let target = "https://api.pushbullet.com/v2/pushes";
            let client = build_http_client(&cfg.proxy, target, 15).map_err(|e| e.to_string())?;
            let resp = client
                .post(target)
                .header("Access-Token", token)
                .json(&serde_json::json!({ "type": "note", "title": title, "body": message }))
                .send()
                .await
                .map_err(|e| e.without_url().to_string())?;
            if resp.status().is_success() {
                Ok(())
            } else {
                Err(format!("Pushbullet returned HTTP {}", resp.status()))
            }
        }
        "ntfy" | "ntfys" => {
            let http_scheme = if scheme == "ntfys" { "https" } else { "http" };
            let host = parsed.host_str().ok_or("ntfy URL missing host")?;
            let port_s = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
            let target = format!("{http_scheme}://{host}{port_s}{}", parsed.path());
            let client = build_http_client(&cfg.proxy, &target, 15).map_err(|e| e.to_string())?;
            let resp = client
                .post(&target)
                .header("Title", title)
                .body(message.to_string())
                .send()
                .await
                .map_err(|e| e.without_url().to_string())?;
            if resp.status().is_success() {
                Ok(())
            } else {
                Err(format!("ntfy returned HTTP {}", resp.status()))
            }
        }
        "discord" => {
            let wid = parsed.host_str().ok_or("discord URL missing webhook_id")?;
            let wtok = parsed.path().trim_start_matches('/');
            let target = format!("https://discord.com/api/webhooks/{wid}/{wtok}");
            let client = build_http_client(&cfg.proxy, &target, 15).map_err(|e| e.to_string())?;
            let resp = client
                .post(&target)
                .json(&serde_json::json!({ "content": format!("**{title}**\n{message}") }))
                .send()
                .await
                .map_err(|e| e.without_url().to_string())?;
            if resp.status().is_success() {
                Ok(())
            } else {
                Err(format!("Discord webhook returned HTTP {}", resp.status()))
            }
        }
        "slack" => {
            let a = parsed.host_str().ok_or("slack URL missing tokenA")?;
            let rest = parsed.path().trim_start_matches('/');
            let target = format!("https://hooks.slack.com/services/{a}/{rest}");
            let client = build_http_client(&cfg.proxy, &target, 15).map_err(|e| e.to_string())?;
            let resp = client
                .post(&target)
                .json(&serde_json::json!({ "text": format!("*{title}*\n{message}") }))
                .send()
                .await
                .map_err(|e| e.without_url().to_string())?;
            if resp.status().is_success() {
                Ok(())
            } else {
                Err(format!("Slack webhook returned HTTP {}", resp.status()))
            }
        }
        "mailto" | "mailtos" => {
            let host = parsed.host_str().ok_or("mailto URL missing host")?;
            let tls_mode = if scheme == "mailtos" {
                SmtpTlsMode::StartTls
            } else {
                SmtpTlsMode::Plain
            };
            let port = parsed
                .port()
                .unwrap_or(if scheme == "mailtos" { 587 } else { 25 });
            let user = parsed.username();
            let pass = parsed.password().unwrap_or("");
            let q: std::collections::HashMap<_, _> = parsed.query_pairs().collect();
            let to_addr = q
                .get("to")
                .map(|v| v.to_string())
                .unwrap_or_else(|| format!("{user}@{host}"));
            let from_addr = q
                .get("from")
                .map(|v| v.to_string())
                .unwrap_or_else(|| format!("nzbrush@{host}"));
            send_smtp_email(
                host,
                port,
                user,
                pass,
                &from_addr,
                &[to_addr],
                title,
                message,
                tls_mode,
                None,
            )
            .await
        }
        other => Err(format!("Unsupported Apprise URL scheme '{other}'")),
    }
}

/// Real OS desktop notification delivery — returns explicit error if no desktop session/notifier is available
/// instead of silently faking success.
async fn send_desktop_notification(title: &str, message: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let safe_title = title.replace(['"', '\\'], " ");
        let safe_msg = message.replace(['"', '\\'], " ");
        let script = format!("display notification \"{safe_msg}\" with title \"{safe_title}\"");
        let out = tokio::process::Command::new("/usr/bin/osascript")
            .args(["-e", &script])
            .output()
            .await
            .map_err(|e| format!("Desktop notifier unavailable: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "Desktop notification failed (exit {:?}): {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
            return Err("No active desktop display session (DISPLAY/WAYLAND_DISPLAY unset)".into());
        }
        let out = tokio::process::Command::new("notify-send")
            .args([title, message])
            .output()
            .await
            .map_err(|e| format!("Desktop notifier (notify-send) unavailable: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "notify-send failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }
    #[cfg(target_os = "windows")]
    {
        let safe_title = title.replace('\'', "''");
        let safe_msg = message.replace('\'', "''");
        let ps = format!(
            "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null; \
             $t = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02); \
             $n = $t.GetElementsByTagName('text'); $n[0].AppendChild($t.CreateTextNode('{safe_title}')) > $null; \
             $n[1].AppendChild($t.CreateTextNode('{safe_msg}')) > $null; \
             [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('NZBrush').Show([Windows.UI.Notifications.ToastNotification]::new($t))"
        );
        let out = tokio::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .output()
            .await
            .map_err(|e| format!("Windows desktop notifier unavailable: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "Windows toast notification failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (title, message);
        Err("Desktop notifications are not supported on this platform".into())
    }
}

#[allow(clippy::too_many_arguments)]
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
        "event": wire_event_type(event),
        "title": title,
        "message": message,
        "category": category,
        "nzo_id": nzo_id,
    }));
    for (k, v) in headers {
        req = req.header(k, v);
    }
    let resp = req.send().await.map_err(|e| e.without_url().to_string())?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(format!("Webhook returned HTTP {}", resp.status()))
    }
}

enum SmtpStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for SmtpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for SmtpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

fn build_smtp_tls_connector(custom_ca_pem: Option<&str>) -> Result<TlsConnector, String> {
    nzbrush_nntp::client::ensure_rustls_crypto_provider();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut root_store = RootCertStore::empty();
    if let Some(pem) = custom_ca_pem {
        let mut cursor = std::io::Cursor::new(pem.as_bytes());
        for cert in rustls_pemfile::certs(&mut cursor) {
            let der = cert.map_err(|e| format!("Invalid SMTP CA PEM: {e}"))?;
            root_store
                .add(der)
                .map_err(|e| format!("Failed adding SMTP CA: {e}"))?;
        }
    } else {
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

/// Self-contained pure-Rust async SMTP client supporting Plain, STARTTLS, and Implicit TLS.
#[allow(clippy::too_many_arguments)]
async fn send_smtp_email(
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    from: &str,
    to: &[String],
    subject: &str,
    body: &str,
    tls_mode: SmtpTlsMode,
    custom_ca_pem: Option<&str>,
) -> Result<(), String> {
    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host, port)))
        .await
        .map_err(|_| "SMTP connect timeout".to_string())?
        .map_err(|e| format!("SMTP connect failed: {e}"))?;

    let mut reader = match tls_mode {
        SmtpTlsMode::ImplicitTls => {
            let connector = build_smtp_tls_connector(custom_ca_pem)?;
            let sni = ServerName::try_from(host.to_string())
                .map_err(|_| format!("Invalid SMTP TLS hostname '{host}'"))?;
            let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(sni, tcp))
                .await
                .map_err(|_| "SMTP TLS handshake timeout".to_string())?
                .map_err(|e| format!("SMTP TLS handshake failed: {e}"))?;
            BufReader::new(SmtpStream::Tls(Box::new(tls)))
        }
        SmtpTlsMode::Plain | SmtpTlsMode::StartTls => BufReader::new(SmtpStream::Plain(tcp)),
    };

    let (code, msg) = read_smtp_reply(&mut reader).await?;
    if code != 220 {
        return Err(format!("Unexpected SMTP greeting: {msg}"));
    }

    reader
        .get_mut()
        .write_all(b"EHLO nzbrush.local\r\n")
        .await
        .map_err(|e| e.to_string())?;
    reader.get_mut().flush().await.map_err(|e| e.to_string())?;
    let (code, ehlo_lines) = read_smtp_reply_lines(&mut reader).await?;
    if code != 250 {
        return Err(format!(
            "SMTP EHLO failed: {}",
            ehlo_lines.last().map(String::as_str).unwrap_or("")
        ));
    }
    let mut supports_8bitmime = ehlo_supports_8bitmime(&ehlo_lines);

    if tls_mode == SmtpTlsMode::StartTls {
        reader
            .get_mut()
            .write_all(b"STARTTLS\r\n")
            .await
            .map_err(|e| e.to_string())?;
        reader.get_mut().flush().await.map_err(|e| e.to_string())?;
        let (code, msg) = read_smtp_reply(&mut reader).await?;
        if code != 220 {
            return Err(format!("SMTP STARTTLS rejected: {msg}"));
        }
        let inner = reader.into_inner();
        let tcp_stream = match inner {
            SmtpStream::Plain(t) => t,
            SmtpStream::Tls(_) => unreachable!(),
        };
        let connector = build_smtp_tls_connector(custom_ca_pem)?;
        let sni = ServerName::try_from(host.to_string())
            .map_err(|_| format!("Invalid SMTP TLS hostname '{host}'"))?;
        let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(sni, tcp_stream))
            .await
            .map_err(|_| "SMTP STARTTLS handshake timeout".to_string())?
            .map_err(|e| format!("SMTP STARTTLS handshake failed: {e}"))?;
        reader = BufReader::new(SmtpStream::Tls(Box::new(tls)));

        // Re-issue EHLO over TLS per RFC 3207
        reader
            .get_mut()
            .write_all(b"EHLO nzbrush.local\r\n")
            .await
            .map_err(|e| e.to_string())?;
        reader.get_mut().flush().await.map_err(|e| e.to_string())?;
        let (code, tls_ehlo_lines) = read_smtp_reply_lines(&mut reader).await?;
        if code != 250 {
            return Err(format!(
                "SMTP post-STARTTLS EHLO failed: {}",
                tls_ehlo_lines.last().map(String::as_str).unwrap_or("")
            ));
        }
        supports_8bitmime = ehlo_supports_8bitmime(&tls_ehlo_lines);
    }

    if !username.is_empty() {
        let auth_raw = format!("\0{username}\0{password}");
        let encoded = base64::engine::general_purpose::STANDARD.encode(auth_raw);
        reader
            .get_mut()
            .write_all(format!("AUTH PLAIN {encoded}\r\n").as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        reader.get_mut().flush().await.map_err(|e| e.to_string())?;
        let (code, msg) = read_smtp_reply(&mut reader).await?;
        if code != 235 {
            return Err(format!("SMTP AUTH failed: {msg}"));
        }
    }

    reader
        .get_mut()
        .write_all(format!("MAIL FROM:<{from}>\r\n").as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    reader.get_mut().flush().await.map_err(|e| e.to_string())?;
    let (code, msg) = read_smtp_reply(&mut reader).await?;
    if code != 250 {
        return Err(format!("SMTP MAIL FROM failed: {msg}"));
    }

    for rcpt in to {
        reader
            .get_mut()
            .write_all(format!("RCPT TO:<{rcpt}>\r\n").as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        reader.get_mut().flush().await.map_err(|e| e.to_string())?;
        let (code, msg) = read_smtp_reply(&mut reader).await?;
        if code != 250 && code != 251 {
            return Err(format!("SMTP RCPT TO failed: {msg}"));
        }
    }

    reader
        .get_mut()
        .write_all(b"DATA\r\n")
        .await
        .map_err(|e| e.to_string())?;
    reader.get_mut().flush().await.map_err(|e| e.to_string())?;
    let (code, msg) = read_smtp_reply(&mut reader).await?;
    if code != 354 {
        return Err(format!("SMTP DATA rejected: {msg}"));
    }

    let to_hdr = to.join(", ");
    let date_hdr = format_rfc5322_utc(Timestamp::now());
    let subject_hdr = encode_rfc2047_subject(subject);
    let use_quoted_printable = !body.is_ascii() && !supports_8bitmime;
    let cte = if use_quoted_printable {
        "quoted-printable"
    } else {
        "8bit"
    };
    let encoded_body = if use_quoted_printable {
        encode_quoted_printable(body)
    } else {
        body.to_string()
    };

    let mut payload = format!(
        "Date: {date_hdr}\r\nFrom: {from}\r\nTo: {to_hdr}\r\nSubject: {subject_hdr}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: {cte}\r\n\r\n"
    );
    for line in encoded_body.lines() {
        let clean_line = line.strip_suffix('\r').unwrap_or(line);
        if clean_line.starts_with('.') {
            payload.push('.');
        }
        payload.push_str(clean_line);
        payload.push_str("\r\n");
    }
    payload.push_str(".\r\n");

    reader
        .get_mut()
        .write_all(payload.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    reader.get_mut().flush().await.map_err(|e| e.to_string())?;
    let (code, msg) = read_smtp_reply(&mut reader).await?;
    if code != 250 {
        return Err(format!("SMTP DATA delivery failed: {msg}"));
    }

    let _ = reader.get_mut().write_all(b"QUIT\r\n").await;
    Ok(())
}

async fn read_smtp_reply(r: &mut BufReader<SmtpStream>) -> Result<(u16, String), String> {
    let (code, lines) = read_smtp_reply_lines(r).await?;
    let last = lines.into_iter().last().unwrap_or_default();
    Ok((code, last))
}

async fn read_smtp_reply_lines(
    r: &mut BufReader<SmtpStream>,
) -> Result<(u16, Vec<String>), String> {
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(10), r.read_line(&mut line))
            .await
            .map_err(|_| "SMTP read timeout".to_string())?
            .map_err(|e| format!("SMTP read error: {e}"))?;
        if n == 0 {
            return Err("SMTP connection closed unexpectedly".to_string());
        }
        let trimmed = line.trim().to_string();
        let is_cont = trimmed.len() >= 4 && trimmed.as_bytes()[3] == b'-';
        lines.push(trimmed);
        if !is_cont {
            break;
        }
    }
    let code = lines
        .last()
        .and_then(|l| l.get(..3))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((code, lines))
}

fn ehlo_supports_8bitmime(lines: &[String]) -> bool {
    lines.iter().any(|line| {
        let rest = line.get(4..).unwrap_or("");
        rest.split_whitespace()
            .any(|tok| tok.eq_ignore_ascii_case("8BITMIME"))
    })
}

/// Encode non-ASCII email Subject headers as folded RFC 2047 UTF-8 Base64 encoded-words
/// (`=?UTF-8?B?...?=`), splitting on UTF-8 character boundaries so every encoded-word is
/// at most 75 bytes and every folded header line stays within 78 bytes.
fn encode_rfc2047_subject(subject: &str) -> String {
    const MAX_CHUNK_BYTES: usize = 42; // 42 raw bytes -> 56 b64 chars -> 68-byte encoded-word (<= 75; with "Subject: " = 77 <= 78)
    let clean = subject.replace(['\r', '\n'], " ");
    if clean.is_ascii() {
        return clean;
    }

    let mut words = Vec::new();
    let mut chunk_start = 0usize;
    let mut chunk_bytes = 0usize;

    for (idx, ch) in clean.char_indices() {
        let ch_len = ch.len_utf8();
        if chunk_bytes > 0 && chunk_bytes + ch_len > MAX_CHUNK_BYTES {
            let b64 = base64::engine::general_purpose::STANDARD
                .encode(&clean.as_bytes()[chunk_start..idx]);
            words.push(format!("=?UTF-8?B?{b64}?="));
            chunk_start = idx;
            chunk_bytes = 0;
        }
        chunk_bytes += ch_len;
    }
    if chunk_start < clean.len() {
        let b64 =
            base64::engine::general_purpose::STANDARD.encode(&clean.as_bytes()[chunk_start..]);
        words.push(format!("=?UTF-8?B?{b64}?="));
    }

    words.join("\r\n ")
}

/// Encode UTF-8 text body into RFC 2045 `quoted-printable` (pure 7-bit ASCII, max 76 chars/line).
fn encode_quoted_printable(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + input.len() / 3);
    let mut first_line = true;
    for raw_line in input.split('\n') {
        if !first_line {
            out.push_str("\r\n");
        }
        first_line = false;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let bytes = line.as_bytes();
        let mut col = 0usize;
        for (idx, &b) in bytes.iter().enumerate() {
            let is_last = idx + 1 == bytes.len();
            let literal = match b {
                33..=60 | 62..=126 => true,
                b' ' | b'\t' => !is_last,
                _ => false,
            };
            if literal {
                if col + 1 >= 76 {
                    out.push_str("=\r\n");
                    col = 0;
                }
                out.push(b as char);
                col += 1;
            } else {
                if col + 3 >= 76 {
                    out.push_str("=\r\n");
                    col = 0;
                }
                out.push('=');
                let hi = HEX_UPPER[(b >> 4) as usize] as char;
                let lo = HEX_UPPER[(b & 0x0F) as usize] as char;
                out.push(hi);
                out.push(lo);
                col += 3;
            }
        }
    }
    out
}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

fn format_rfc5322_utc(ts: Timestamp) -> String {
    let dt = jiff::tz::Offset::UTC.to_datetime(ts);
    let dow = match dt.weekday() {
        jiff::civil::Weekday::Monday => "Mon",
        jiff::civil::Weekday::Tuesday => "Tue",
        jiff::civil::Weekday::Wednesday => "Wed",
        jiff::civil::Weekday::Thursday => "Thu",
        jiff::civil::Weekday::Friday => "Fri",
        jiff::civil::Weekday::Saturday => "Sat",
        jiff::civil::Weekday::Sunday => "Sun",
    };
    let mon = match dt.month() {
        1 => "Jan",
        2 => "Feb",
        3 => "Mar",
        4 => "Apr",
        5 => "May",
        6 => "Jun",
        7 => "Jul",
        8 => "Aug",
        9 => "Sep",
        10 => "Oct",
        11 => "Nov",
        12 => "Dec",
        _ => "Jan",
    };
    format!(
        "{dow}, {:02} {mon} {:04} {:02}:{:02}:{:02} +0000",
        dt.day(),
        dt.year(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// Subscribers get every dispatched notification, even with no channel configured;
    /// channel tests (`deliver`) are not published.
    #[tokio::test]
    async fn subscribers_receive_dispatched_notices_without_channels() {
        let notifier = Notifier::new();
        let mut rx = notifier.subscribe();
        let cfg = Config::with_base_dir(std::env::temp_dir().join("nzbrush-notice-test"));
        assert!(cfg.notifications.is_empty());

        let delivered = notifier
            .dispatch(
                &cfg,
                NotifyEvent::Complete,
                "Job done",
                "Downloaded 1 file",
                Some("tv"),
                Some("NZB_1"),
            )
            .await;
        assert!(delivered.is_empty());
        let notice = rx.try_recv().unwrap();
        assert_eq!(notice.event, NotifyEvent::Complete);
        assert_eq!(notice.title, "Job done");
        assert_eq!(notice.message, "Downloaded 1 file");
        assert_eq!(notice.category.as_deref(), Some("tv"));
        assert_eq!(notice.nzo_id.as_deref(), Some("NZB_1"));

        notifier
            .deliver(&cfg, NotifyEvent::Other, "Test", "Test", None, None)
            .await;
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn rfc5322_utc_date_formatting() {
        // 2026-12-03T16:00:00Z -> Thu, 03 Dec 2026 16:00:00 +0000
        let ts = "2026-12-03T16:00:00Z".parse::<Timestamp>().unwrap();
        assert_eq!(format_rfc5322_utc(ts), "Thu, 03 Dec 2026 16:00:00 +0000");
    }

    #[tokio::test]
    async fn smtp_email_contains_rfc5322_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            reader
                .get_mut()
                .write_all(b"220 local.test ESMTP\r\n")
                .await
                .unwrap();
            let mut captured_data = String::new();
            let mut in_data = false;
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).await.unwrap();
                if n == 0 {
                    break;
                }
                if in_data {
                    if line == ".\r\n" {
                        in_data = false;
                        reader.get_mut().write_all(b"250 OK\r\n").await.unwrap();
                    } else {
                        captured_data.push_str(&line);
                    }
                    continue;
                }
                let upper = line.trim().to_ascii_uppercase();
                if upper.starts_with("EHLO")
                    || upper.starts_with("MAIL FROM")
                    || upper.starts_with("RCPT TO")
                {
                    reader.get_mut().write_all(b"250 OK\r\n").await.unwrap();
                } else if upper == "DATA" {
                    in_data = true;
                    reader
                        .get_mut()
                        .write_all(b"354 Go ahead\r\n")
                        .await
                        .unwrap();
                } else if upper == "QUIT" {
                    reader.get_mut().write_all(b"221 Bye\r\n").await.unwrap();
                    break;
                }
            }
            captured_data
        });

        send_smtp_email(
            "127.0.0.1",
            addr.port(),
            "",
            "",
            "sender@local",
            &["rcpt@local".to_string()],
            "Test Subject",
            "Hello body",
            SmtpTlsMode::Plain,
            None,
        )
        .await
        .unwrap();

        let raw = server.await.unwrap();
        assert!(raw.contains("Date: "), "Missing Date header: {raw}");
        assert!(raw.contains(" +0000\r\n"), "Missing UTC offset: {raw}");
        assert!(
            raw.contains("MIME-Version: 1.0\r\n"),
            "Missing MIME-Version: {raw}"
        );
        assert!(
            raw.contains("Content-Type: text/plain; charset=UTF-8\r\n"),
            "Missing Content-Type: {raw}"
        );
        assert!(
            raw.contains("Content-Transfer-Encoding: 8bit\r\n"),
            "Missing Content-Transfer-Encoding: {raw}"
        );
    }

    #[test]
    fn rfc2047_subject_and_quoted_printable_helpers() {
        assert_eq!(encode_rfc2047_subject("Plain ASCII"), "Plain ASCII");
        let encoded = encode_rfc2047_subject("Completed: Café 日本語");
        assert!(encoded.starts_with("=?UTF-8?B?"));
        assert!(encoded.ends_with("?="));
        let inner = &encoded["=?UTF-8?B?".len()..encoded.len() - 2];
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(inner)
            .unwrap();
        assert_eq!(
            String::from_utf8(decoded).unwrap(),
            "Completed: Café 日本語"
        );

        let qp = encode_quoted_printable("Hello Café=100% \n日本語");
        assert!(qp.is_ascii(), "quoted-printable must be 7-bit ASCII: {qp}");
        assert!(qp.contains("=3D"), "must escape '=': {qp}");
        assert!(qp.contains("=C3=A9"), "must encode UTF-8 bytes: {qp}");
        assert!(qp.contains("=20\r\n"), "must encode trailing space: {qp}");
    }

    #[test]
    fn rfc2047_long_cjk_subject_folds_within_75_bytes_per_word() {
        let subject: String = "日本語テスト件名完成通知".repeat(9); // 108 CJK chars (324 UTF-8 bytes)
        assert!(subject.chars().count() >= 100);
        let encoded = encode_rfc2047_subject(&subject);
        let words: Vec<&str> = encoded.split("\r\n ").collect();
        assert!(
            words.len() > 1,
            "100+ char CJK subject must fold into multiple RFC 2047 encoded-words"
        );

        let mut reconstructed = String::new();
        for (idx, word) in words.iter().enumerate() {
            assert!(
                word.len() <= 75,
                "encoded-word #{idx} exceeds 75 bytes ({}): {word}",
                word.len()
            );
            let line_len = if idx == 0 {
                "Subject: ".len() + word.len()
            } else {
                1 + word.len()
            };
            assert!(
                line_len <= 78,
                "folded header line #{idx} exceeds 78 bytes ({line_len}): {word}"
            );
            assert!(word.starts_with("=?UTF-8?B?"));
            assert!(word.ends_with("?="));
            let b64 = &word["=?UTF-8?B?".len()..word.len() - 2];
            let raw = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .unwrap();
            let piece = String::from_utf8(raw)
                .expect("each encoded-word must split cleanly on UTF-8 char boundaries");
            reconstructed.push_str(&piece);
        }
        assert_eq!(reconstructed, subject);
    }

    #[tokio::test]
    async fn smtp_uses_rfc2047_subject_and_quoted_printable_without_8bitmime() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            reader
                .get_mut()
                .write_all(b"220 local.test ESMTP\r\n")
                .await
                .unwrap();
            let mut captured_data = String::new();
            let mut in_data = false;
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).await.unwrap();
                if n == 0 {
                    break;
                }
                if in_data {
                    if line == ".\r\n" {
                        in_data = false;
                        reader.get_mut().write_all(b"250 OK\r\n").await.unwrap();
                    } else {
                        captured_data.push_str(&line);
                    }
                    continue;
                }
                let upper = line.trim().to_ascii_uppercase();
                if upper.starts_with("EHLO") {
                    // Explicitly advertise extensions WITHOUT 8BITMIME
                    reader
                        .get_mut()
                        .write_all(b"250-local.test\r\n250 SIZE 10485760\r\n")
                        .await
                        .unwrap();
                } else if upper.starts_with("MAIL FROM") || upper.starts_with("RCPT TO") {
                    reader.get_mut().write_all(b"250 OK\r\n").await.unwrap();
                } else if upper == "DATA" {
                    in_data = true;
                    reader
                        .get_mut()
                        .write_all(b"354 Go ahead\r\n")
                        .await
                        .unwrap();
                } else if upper == "QUIT" {
                    reader.get_mut().write_all(b"221 Bye\r\n").await.unwrap();
                    break;
                }
            }
            captured_data
        });

        send_smtp_email(
            "127.0.0.1",
            addr.port(),
            "",
            "",
            "sender@local",
            &["rcpt@local".to_string()],
            "完成: Café",
            "Downloaded Café — 日本語",
            SmtpTlsMode::Plain,
            None,
        )
        .await
        .unwrap();

        let raw = server.await.unwrap();
        assert!(
            raw.is_ascii(),
            "Wire SMTP DATA must be 7-bit ASCII without 8BITMIME: {raw}"
        );
        assert!(
            raw.contains("Subject: =?UTF-8?B?"),
            "Non-ASCII subject must use RFC 2047 UTF-8 Base64: {raw}"
        );
        assert!(
            raw.contains("Content-Transfer-Encoding: quoted-printable\r\n"),
            "Non-ASCII body without 8BITMIME must use quoted-printable: {raw}"
        );
        assert!(
            raw.contains("Caf=C3=A9"),
            "Body must be quoted-printable encoded: {raw}"
        );
    }

    #[tokio::test]
    async fn smtp_uses_8bit_when_ehlo_advertises_8bitmime() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            reader
                .get_mut()
                .write_all(b"220 local.test ESMTP\r\n")
                .await
                .unwrap();
            let mut captured_data = String::new();
            let mut in_data = false;
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).await.unwrap();
                if n == 0 {
                    break;
                }
                if in_data {
                    if line == ".\r\n" {
                        in_data = false;
                        reader.get_mut().write_all(b"250 OK\r\n").await.unwrap();
                    } else {
                        captured_data.push_str(&line);
                    }
                    continue;
                }
                let upper = line.trim().to_ascii_uppercase();
                if upper.starts_with("EHLO") {
                    reader
                        .get_mut()
                        .write_all(b"250-local.test\r\n250-8BITMIME\r\n250 OK\r\n")
                        .await
                        .unwrap();
                } else if upper.starts_with("MAIL FROM") || upper.starts_with("RCPT TO") {
                    reader.get_mut().write_all(b"250 OK\r\n").await.unwrap();
                } else if upper == "DATA" {
                    in_data = true;
                    reader
                        .get_mut()
                        .write_all(b"354 Go ahead\r\n")
                        .await
                        .unwrap();
                } else if upper == "QUIT" {
                    reader.get_mut().write_all(b"221 Bye\r\n").await.unwrap();
                    break;
                }
            }
            captured_data
        });

        send_smtp_email(
            "127.0.0.1",
            addr.port(),
            "",
            "",
            "sender@local",
            &["rcpt@local".to_string()],
            "完成: Café",
            "Downloaded Café",
            SmtpTlsMode::Plain,
            None,
        )
        .await
        .unwrap();

        let raw = server.await.unwrap();
        assert!(
            raw.contains("Subject: =?UTF-8?B?"),
            "Non-ASCII subject must still use RFC 2047: {raw}"
        );
        assert!(
            raw.contains("Content-Transfer-Encoding: 8bit\r\n"),
            "Server advertising 8BITMIME should use 8bit: {raw}"
        );
        assert!(
            raw.contains("Downloaded Café"),
            "Body should remain UTF-8: {raw}"
        );
    }

    #[test]
    fn notification_error_redacts_telegram_discord_and_slack_urls() {
        let tg_err = "error sending request for url (https://api.telegram.org/bot123456:TG_SUPER_SECRET/sendMessage): connection refused";
        let tg_redacted = nzbrush_core::config::redact_urls_in_text(tg_err);
        assert!(
            !tg_redacted.contains("TG_SUPER_SECRET"),
            "Telegram bot secret leaked: {tg_redacted}"
        );
        assert!(
            tg_redacted.contains("api.telegram.org") && tg_redacted.contains("**********"),
            "Telegram host/mask missing: {tg_redacted}"
        );

        let discord_err = "error sending request for url (https://discord.com/api/webhooks/111222333/DISCORD_WEBHOOK_SECRET): timed out";
        let discord_redacted = nzbrush_core::config::redact_urls_in_text(discord_err);
        assert!(
            !discord_redacted.contains("DISCORD_WEBHOOK_SECRET"),
            "Discord webhook secret leaked: {discord_redacted}"
        );
        assert!(
            discord_redacted.contains("discord.com/api/webhooks/")
                && discord_redacted.contains("**********"),
            "Discord webhook prefix/mask missing: {discord_redacted}"
        );

        let slack_err = "error sending request for url (https://hooks.slack.com/services/T1/B2/SLACK_WEBHOOK_SECRET): dns error";
        let slack_redacted = nzbrush_core::config::redact_urls_in_text(slack_err);
        assert!(
            !slack_redacted.contains("SLACK_WEBHOOK_SECRET"),
            "Slack webhook secret leaked: {slack_redacted}"
        );
        assert!(
            slack_redacted.contains("hooks.slack.com/services/")
                && slack_redacted.contains("**********"),
            "Slack host/path prefix or mask missing: {slack_redacted}"
        );
    }

    #[tokio::test]
    async fn delivery_record_redacts_webhook_error_urls() {
        // Bind and immediately drop a local listener to obtain a closed port for deterministic failure.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);

        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path().join("notify_test"));
        cfg.proxy.no_proxy = vec!["127.0.0.1".into()];
        cfg.notifications
            .push(nzbrush_core::config::NotificationChannel {
                name: "test-webhook".into(),
                enabled: true,
                events: vec![NotifyEvent::Warning],
                categories: Vec::new(),
                kind: NotificationChannelKind::Webhook {
                    url: format!(
                        "http://user:TOP_PASS@127.0.0.1:{closed_port}/hook?apikey=SECRET_KEY_99"
                    ),
                    headers: std::collections::HashMap::new(),
                },
            });

        let notifier = Notifier::new();
        let records = notifier
            .deliver(&cfg, NotifyEvent::Warning, "Warn", "Body", None, None)
            .await;
        assert_eq!(records.len(), 1);
        assert!(!records[0].success);
        let err = records[0].error.as_deref().unwrap_or("");
        assert!(!err.contains("TOP_PASS"), "userinfo password leaked: {err}");
        assert!(!err.contains("SECRET_KEY_99"), "query apikey leaked: {err}");
    }

    #[test]
    fn parse_tgram_apprise_url_handles_real_bot_tokens_and_chat_ids() {
        let (tok, chats) =
            parse_tgram_apprise_url("tgram://123456789:AAH_RealBotToken-XYZ_01/987654321").unwrap();
        assert_eq!(tok, "123456789:AAH_RealBotToken-XYZ_01");
        assert_eq!(chats, vec!["987654321"]);

        let (tok, chats) =
            parse_tgram_apprise_url("tgram://bot123456789:AAH_RealBotToken/-1001234567890/111222")
                .unwrap();
        assert_eq!(tok, "123456789:AAH_RealBotToken");
        assert_eq!(chats, vec!["-1001234567890", "111222"]);

        // Query fallback + fragment stripping + case-insensitive scheme.
        let (tok, chats) = parse_tgram_apprise_url(
            "TGRAM://bot123456789:AAH_RealBotToken?chat_id=987654321&format=markdown#section",
        )
        .unwrap();
        assert_eq!(tok, "123456789:AAH_RealBotToken");
        assert_eq!(chats, vec!["987654321"]);

        // Case-insensitive `bot` prefix stripping and percent-decoded `%3A`/`%3a` colons.
        for raw in [
            "tgram://BOT123456789:AAH_SecretToken-1/987654321",
            "tgram://Bot123456789:AAH_SecretToken-1/987654321",
            "tgram://123456789%3AAAH_SecretToken-1/987654321",
            "tgram://123456789%3aAAH_SecretToken-1/987654321",
            "tgram://BOT123456789%3AAAH_SecretToken-1/987654321",
            "tgram://Bot123456789%3aAAH_SecretToken-1/987654321",
        ] {
            let (tok, chats) = parse_tgram_apprise_url(raw).unwrap_or_else(|e| {
                panic!("expected valid tgram URL '{raw}' to parse, got error: {e}")
            });
            assert_eq!(tok, "123456789:AAH_SecretToken-1", "for input {raw}");
            assert_eq!(chats, vec!["987654321"], "for input {raw}");
        }

        // Malformed tokens return a descriptive error that never echoes the raw token.
        let err = parse_tgram_apprise_url("tgram://bad_secret_token_999/987654321").unwrap_err();
        assert!(
            !err.contains("bad_secret_token_999"),
            "malformed bot token leaked in parse error: {err}"
        );
        for (bad_url, secret_marker) in [
            (
                "tgram://123456789:AAH_ExtraColon:99/987654321",
                "AAH_ExtraColon",
            ),
            (
                "tgram://123456789:AAH_Slash%2FInject/987654321",
                "AAH_Slash",
            ),
            ("tgram://123456789%3/987654321", "123456789"),
            ("tgram://notdigits:AAH_BadBotId/987654321", "AAH_BadBotId"),
            (
                "tgram://bot:AAH_MissingDigits/987654321",
                "AAH_MissingDigits",
            ),
        ] {
            let err = parse_tgram_apprise_url(bad_url).unwrap_err();
            assert!(
                !err.contains(secret_marker),
                "secret marker '{secret_marker}' leaked for '{bad_url}': {err}"
            );
        }

        // Missing chat_id returns a descriptive error without leaking the bot token.
        let err = parse_tgram_apprise_url("tgram://123456789:AAH_RealBotToken").unwrap_err();
        assert!(
            !err.contains("AAH_RealBotToken") && !err.contains("123456789"),
            "bot token leaked in parse error: {err}"
        );
        assert!(
            !err.to_ascii_lowercase().contains("invalid port"),
            "unexpected URL port error: {err}"
        );
    }

    #[tokio::test]
    async fn deliver_tgram_apprise_handles_colon_tokens_without_port_error_or_token_leak() {
        // 1. Missing chat_id should fail cleanly in tgram parser (not `invalid port number`)
        //    and never leak the token.
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path().join("tgram_missing_chat"));
        cfg.notifications
            .push(nzbrush_core::config::NotificationChannel {
                name: "tg-bad".into(),
                enabled: true,
                events: vec![NotifyEvent::Warning],
                categories: Vec::new(),
                kind: NotificationChannelKind::Apprise {
                    urls: vec!["tgram://123456789:AAH_RealBotToken".into()],
                },
            });

        let notifier = Notifier::new();
        let records = notifier
            .deliver(&cfg, NotifyEvent::Warning, "Warn", "Body", None, None)
            .await;
        assert_eq!(records.len(), 1);
        assert!(!records[0].success);
        let err = records[0].error.as_deref().unwrap_or("");
        assert!(
            !err.to_ascii_lowercase().contains("invalid port"),
            "tgram URL should not hit generic URL port parsing: {err}"
        );
        assert!(
            !err.contains("AAH_RealBotToken"),
            "Telegram bot token leaked in delivery error: {err}"
        );

        // 2. Valid `tgram://` variants routed to a closed local loopback `https_proxy`
        //    (no external network) must pass URL parsing and strip the URL/token from
        //    reqwest transport errors.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);

        let variants = [
            "tgram://123456789:AAH_SecretToken-1/987654321",
            "tgram://BOT123456789:AAH_SecretToken-1/987654321",
            "tgram://Bot123456789:AAH_SecretToken-1/987654321",
            "tgram://123456789%3AAAH_SecretToken-1/987654321",
            "tgram://BOT123456789%3AAAH_SecretToken-1/987654321",
        ];

        for (idx, url) in variants.iter().enumerate() {
            let mut cfg_proxy =
                Config::with_base_dir(tmp.path().join(format!("tgram_proxy_{idx}")));
            cfg_proxy.proxy.https_proxy = Some(format!("http://127.0.0.1:{closed_port}"));
            cfg_proxy
                .notifications
                .push(nzbrush_core::config::NotificationChannel {
                    name: format!("tg-valid-{idx}"),
                    enabled: true,
                    events: vec![NotifyEvent::Warning],
                    categories: Vec::new(),
                    kind: NotificationChannelKind::Apprise {
                        urls: vec![(*url).into()],
                    },
                });

            let records = notifier
                .deliver(&cfg_proxy, NotifyEvent::Warning, "Warn", "Body", None, None)
                .await;
            assert_eq!(records.len(), 1, "for variant {url}");
            assert!(!records[0].success, "for variant {url}");
            let err = records[0].error.as_deref().unwrap_or("");
            assert!(!err.is_empty(), "expected transport error for {url}");
            assert!(
                !err.to_ascii_lowercase().contains("invalid port"),
                "valid tgram URL failed with port parse error ({url}): {err}"
            );
            assert!(
                !err.contains("Invalid Telegram"),
                "valid tgram URL failed token validation ({url}): {err}"
            );
            assert!(
                !err.contains("AAH_SecretToken"),
                "Telegram bot token leaked in transport error ({url}): {err}"
            );
            assert!(
                !err.contains("api.telegram.org/bot"),
                "Telegram bot URL leaked in transport error ({url}): {err}"
            );
        }

        // 3. Multiple chat_ids attempt delivery to ALL targets and report every failure
        //    without leaking the bot URL or token.
        let mut cfg_multi = Config::with_base_dir(tmp.path().join("tgram_multi_chat"));
        cfg_multi.proxy.https_proxy = Some(format!("http://127.0.0.1:{closed_port}"));
        cfg_multi
            .notifications
            .push(nzbrush_core::config::NotificationChannel {
                name: "tg-multi".into(),
                enabled: true,
                events: vec![NotifyEvent::Warning],
                categories: Vec::new(),
                kind: NotificationChannelKind::Apprise {
                    urls: vec!["tgram://BOT123456789%3AAAH_SecretToken-1/111111/222222".into()],
                },
            });
        let records = notifier
            .deliver(&cfg_multi, NotifyEvent::Warning, "Warn", "Body", None, None)
            .await;
        assert_eq!(records.len(), 1);
        assert!(!records[0].success);
        let err = records[0].error.as_deref().unwrap_or("");
        assert!(
            err.contains("111111") && err.contains("222222"),
            "expected delivery attempts for all chat_ids, got: {err}"
        );
        assert!(
            !err.contains("AAH_SecretToken") && !err.contains("api.telegram.org/bot"),
            "Telegram secret or bot URL leaked in multi-chat error: {err}"
        );
    }
}
