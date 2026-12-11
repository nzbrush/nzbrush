mod helpers;
mod integrations;

pub(crate) use helpers::{
    matches_history_search, matches_queue_search, parse_ip_version, rehydrate_masked_url,
};
use helpers::{parse_bool_opt, resolve_path_within_roots};
use integrations::{
    handle_del_indexer, handle_del_notification, handle_del_rss, handle_del_schedule,
    handle_del_sorting, handle_preview_sorting, handle_reorder_sorting,
    handle_rss_clear_downloaded, handle_rss_items, handle_rss_preview, handle_rss_read,
    handle_set_indexer, handle_set_notification, handle_set_rss, handle_set_schedule,
    handle_set_sorting, handle_test_indexer, handle_test_notification,
};

use crate::auth::{constant_time_eq, extract_session_id, ClientAccess};
use crate::{ApiState, WebSession};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use jiff::Timestamp;
use nzbrush_core::config::{
    redact_url_secrets, redact_urls_in_text, Config, ProxyConfig, ServerConfig, TlsVerifyLevel,
    SECRET_MASK,
};
use nzbrush_engine::engine::NzbEngine;
use nzbrush_engine::http_client::build_http_client;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const SESSION_TTL_SECS: i64 = 7 * 24 * 3600;
const LOGIN_MAX_FAILURES: u32 = 5;
const LOGIN_WINDOW_SECS: i64 = 300;
const LOGIN_LOCKOUT_SECS: i64 = 300;

/// Route web-UI management, integration, and backup/restore API modes through a single facade.
pub(crate) async fn dispatch_web_api(
    mode: &str,
    state: &ApiState,
    cfg: &Config,
    params: &HashMap<String, String>,
    headers: &HeaderMap,
) -> Option<(StatusCode, Value)> {
    let engine = &state.engine;
    let res = match mode {
        "sessions" => handle_list_sessions(state, headers),
        "revoke_session" => handle_revoke_session(state, params),
        "reset_server_stats" => handle_reset_server_stats(engine, params),
        "test_server" => handle_test_server(engine, params).await,
        "set_sorting" => handle_set_sorting(engine, params),
        "del_sorting" => handle_del_sorting(engine, params),
        "reorder_sorting" => handle_reorder_sorting(engine, params),
        "preview_sorting" => handle_preview_sorting(engine, params),
        "set_notification" => handle_set_notification(engine, params),
        "del_notification" => handle_del_notification(engine, params),
        "test_notification" => handle_test_notification(engine, params).await,
        "set_schedule" => handle_set_schedule(engine, params),
        "del_schedule" => handle_del_schedule(engine, params),
        "set_rss" => handle_set_rss(engine, params),
        "del_rss" => handle_del_rss(engine, params),
        "rss_preview" => handle_rss_preview(engine, params).await,
        "rss_read" => handle_rss_read(engine, params, false).await,
        "rss_force_download" => handle_rss_read(engine, params, true).await,
        "rss_clear_downloaded" => handle_rss_clear_downloaded(engine, params),
        "rss_items" => handle_rss_items(engine, params),
        "set_indexer" => handle_set_indexer(engine, params),
        "del_indexer" => handle_del_indexer(engine, params),
        "test_indexer" => handle_test_indexer(engine, params).await,
        "set_proxy" => handle_set_proxy(engine, params),
        "proxy_explain" => handle_proxy_explain(engine, params),
        "proxy_test" => handle_proxy_test(engine, params).await,
        "special_meta" => handle_special_meta(cfg),
        "reset_special" => handle_reset_special(engine, params),
        "browse_dir" => handle_browse_dir(engine, params),
        "get_ui_prefs" => handle_get_ui_prefs(engine),
        "set_ui_prefs" => handle_set_ui_prefs(engine, params),
        "backup" => handle_backup_state_db(engine, cfg, params),
        "restore" => handle_restore_state_db(engine, cfg, params),
        "backup_config" => handle_backup_config(engine, params),
        "restore_config" => handle_restore_config(state, params),
        _ => return None,
    };
    Some(res)
}

fn is_https_request(headers: &HeaderMap, client: &ClientAccess) -> bool {
    if client.peer_is_trusted_proxy {
        if let Some(proto) = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
        {
            if proto
                .split(',')
                .next()
                .map(|s| s.trim().eq_ignore_ascii_case("https"))
                .unwrap_or(false)
            {
                return true;
            }
        }
        if let Some(fwd) = headers.get("forwarded").and_then(|v| v.to_str().ok()) {
            if fwd.to_ascii_lowercase().contains("proto=https") {
                return true;
            }
        }
    }
    headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|o| o.trim().to_ascii_lowercase().starts_with("https://"))
        .unwrap_or(false)
}

/// Optional username/password web login creating an HttpOnly SameSite=Strict session cookie.
pub(crate) fn handle_login(
    state: &ApiState,
    params: &HashMap<String, String>,
    headers: &HeaderMap,
    client: &ClientAccess,
) -> (StatusCode, Value, Option<String>) {
    let cfg = state.engine.config_snapshot();
    if cfg.web_username.trim().is_empty() || cfg.web_password.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            json!({
                "status": false,
                "error": "Web username/password login is not configured on this instance. Use an API key instead."
            }),
            None,
        );
    }

    let now = Timestamp::now().as_second();
    {
        let mut failures = state.login_failures.lock();
        if failures.len() > 1024 {
            failures.retain(|_, (_, ts)| now.saturating_sub(*ts) < LOGIN_LOCKOUT_SECS);
        }
        if let Some(&(count, last_ts)) = failures.get(&client.effective_ip) {
            let elapsed = now.saturating_sub(last_ts);
            if count >= LOGIN_MAX_FAILURES && elapsed < LOGIN_LOCKOUT_SECS {
                let retry_after = LOGIN_LOCKOUT_SECS - elapsed;
                tracing::warn!(
                    component = "api",
                    mode = "login",
                    status = StatusCode::TOO_MANY_REQUESTS.as_u16(),
                    client_ip = %client.effective_ip,
                    retry_after_secs = retry_after,
                    "Web login rate-limited"
                );
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    json!({
                        "status": false,
                        "error": format!("Too many failed login attempts; retry after {retry_after}s"),
                        "retry_after_secs": retry_after,
                    }),
                    None,
                );
            }
        }
    }

    let user = params.get("username").map(|s| s.trim()).unwrap_or("");
    let pass = params.get("password").map(|s| s.as_str()).unwrap_or("");
    let ok = constant_time_eq(user.as_bytes(), cfg.web_username.trim().as_bytes())
        && constant_time_eq(pass.as_bytes(), cfg.web_password.as_bytes());
    if !ok {
        let mut failures = state.login_failures.lock();
        let entry = failures.entry(client.effective_ip).or_insert((0, now));
        if now.saturating_sub(entry.1) >= LOGIN_WINDOW_SECS {
            entry.0 = 1;
        } else {
            entry.0 = entry.0.saturating_add(1);
        }
        entry.1 = now;
        tracing::warn!(
            component = "api",
            mode = "login",
            status = StatusCode::UNAUTHORIZED.as_u16(),
            client_ip = %client.effective_ip,
            "Web login rejected: invalid credentials"
        );
        return (
            StatusCode::UNAUTHORIZED,
            json!({ "status": false, "error": "Invalid username or password" }),
            None,
        );
    }

    state.login_failures.lock().remove(&client.effective_ip);

    let sid = format!("nzbs_{}", Uuid::new_v4().simple());
    let revoke_id = format!("sid_{}", &Uuid::new_v4().simple().to_string()[..16]);
    let csrf_token = format!("csrf_{}", Uuid::new_v4().simple());
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown")
        .chars()
        .take(120)
        .collect();
    {
        let mut sessions = state.sessions.lock();
        sessions.retain(|_, s| now < s.expires_at);
        sessions.insert(
            sid.clone(),
            WebSession {
                id: sid.clone(),
                revoke_id: revoke_id.clone(),
                csrf_token: csrf_token.clone(),
                username: cfg.web_username.clone(),
                created_at: now,
                last_seen: now,
                expires_at: now.saturating_add(SESSION_TTL_SECS),
                remote_ip: client.effective_ip.to_string(),
                user_agent: ua,
            },
        );
    }
    let base = crate::ui::normalize_url_base(&cfg.url_base);
    let cookie_path = if base.is_empty() {
        "/".to_string()
    } else {
        base
    };
    let secure_attr = if is_https_request(headers, client) {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "nzbrush_session={sid}; Path={cookie_path}; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL_SECS}{secure_attr}"
    );
    (
        StatusCode::OK,
        json!({
            "status": true,
            "username": cfg.web_username,
            "session_id": revoke_id,
            "csrf_token": csrf_token,
        }),
        Some(cookie),
    )
}

pub(crate) fn handle_logout(
    state: &ApiState,
    headers: &HeaderMap,
    client: &ClientAccess,
) -> (StatusCode, Value, Option<String>) {
    if let Some(sid) = extract_session_id(headers) {
        state.sessions.lock().remove(sid);
    }
    let cfg = state.engine.config_snapshot();
    let base = crate::ui::normalize_url_base(&cfg.url_base);
    let cookie_path = if base.is_empty() {
        "/".to_string()
    } else {
        base
    };
    let secure_attr = if is_https_request(headers, client) {
        "; Secure"
    } else {
        ""
    };
    let clear = format!(
        "nzbrush_session=; Path={cookie_path}; HttpOnly; SameSite=Strict; Max-Age=0{secure_attr}"
    );
    (StatusCode::OK, json!({ "status": true }), Some(clear))
}

pub(crate) fn attach_set_cookie(mut resp: Response, cookie: Option<String>) -> Response {
    if let Some(c) = cookie {
        if let Ok(val) = HeaderValue::from_str(&c) {
            resp.headers_mut().append(header::SET_COOKIE, val);
        }
    }
    resp
}

fn handle_list_sessions(state: &ApiState, headers: &HeaderMap) -> (StatusCode, Value) {
    let current_sid = extract_session_id(headers);
    let now = Timestamp::now().as_second();
    let mut guard = state.sessions.lock();
    guard.retain(|_, s| now < s.expires_at);
    let sessions: Vec<Value> = guard
        .values()
        .map(|s| {
            json!({
                "id": s.revoke_id,
                "id_short": &s.revoke_id[..12.min(s.revoke_id.len())],
                "username": s.username,
                "created_at": s.created_at,
                "last_seen": s.last_seen,
                "expires_at": s.expires_at,
                "remote_ip": s.remote_ip,
                "user_agent": s.user_agent,
                "current": current_sid == Some(s.id.as_str()),
            })
        })
        .collect();
    (
        StatusCode::OK,
        json!({ "status": true, "sessions": sessions }),
    )
}

fn handle_revoke_session(
    state: &ApiState,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let target = params
        .get("id")
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .unwrap_or("");
    if target == "all" {
        let count = {
            let mut g = state.sessions.lock();
            let n = g.len();
            g.clear();
            n
        };
        return (StatusCode::OK, json!({ "status": true, "revoked": count }));
    }
    let mut guard = state.sessions.lock();
    let key_to_remove = guard
        .iter()
        .find(|(_, s)| s.revoke_id == target)
        .map(|(k, _)| k.clone());
    let removed = key_to_remove.and_then(|k| guard.remove(&k)).is_some();
    (StatusCode::OK, json!({ "status": removed }))
}

/// Test NNTP server connectivity without modifying saved config.
/// Prevents credential exfiltration: if `host`, `port`, or `ssl` differs from the stored server,
/// stored username/password are never reused automatically.
async fn handle_test_server(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let cfg_snap = engine.config_snapshot();
    let name = params
        .get("name")
        .or_else(|| params.get("keyword"))
        .map(|s| s.trim())
        .unwrap_or("");
    let existing = if !name.is_empty() {
        cfg_snap.servers.iter().find(|s| s.name == name)
    } else {
        None
    };

    let mut candidate = existing.cloned().unwrap_or_else(|| ServerConfig {
        name: if name.is_empty() {
            "test-server".into()
        } else {
            name.to_string()
        },
        ..Default::default()
    });

    if let Some(h) = params.get("host").filter(|s| !s.trim().is_empty()) {
        candidate.host = h.trim().to_string();
    }
    if candidate.host.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing server host" }),
        );
    }
    if let Some(p) = params
        .get("port")
        .and_then(|s| s.trim().parse::<u16>().ok())
    {
        candidate.port = p;
    }
    if let Some(ssl) = parse_bool_opt(params.get("ssl")) {
        candidate.ssl = ssl;
    }
    if let Some(v) = params
        .get("ssl_verify")
        .and_then(|s| s.trim().parse::<u8>().ok())
    {
        candidate.ssl_verify = match v {
            0 => TlsVerifyLevel::Disabled,
            1 => TlsVerifyLevel::Minimal,
            3 => TlsVerifyLevel::Strict,
            _ => TlsVerifyLevel::Medium,
        };
    }

    let tls_verify_rank = |lvl: TlsVerifyLevel| -> u8 {
        match lvl {
            TlsVerifyLevel::Disabled => 0,
            TlsVerifyLevel::Minimal => 1,
            TlsVerifyLevel::Medium => 2,
            TlsVerifyLevel::Strict => 3,
        }
    };
    let target_changed = existing.is_some_and(|ex| {
        !candidate.host.trim().eq_ignore_ascii_case(ex.host.trim())
            || candidate.port != ex.port
            || candidate.ssl != ex.ssl
            || (ex.ssl
                && candidate.ssl
                && tls_verify_rank(candidate.ssl_verify) < tls_verify_rank(ex.ssl_verify))
    });

    if target_changed {
        if params.get("password").map(|p| p.as_str()) == Some(SECRET_MASK) {
            return (
                StatusCode::BAD_REQUEST,
                json!({
                    "status": false,
                    "error": "Cannot reuse stored server password when testing a different host, port, or weakened TLS verification; provide explicit credentials"
                }),
            );
        }
        candidate.username.clear();
        candidate.password.clear();
    }

    if parse_bool_opt(params.get("clear_username")).unwrap_or(false) {
        candidate.username.clear();
    } else if let Some(u) = params.get("username") {
        if existing.is_none() || target_changed || !u.is_empty() {
            candidate.username = u.clone();
        }
    }
    if parse_bool_opt(params.get("clear_password")).unwrap_or(false) {
        candidate.password.clear();
    } else if let Some(pw) = params.get("password") {
        if pw != SECRET_MASK && (existing.is_none() || target_changed || !pw.is_empty()) {
            candidate.password = pw.clone();
        }
    }
    if let Some(sc) = params.get("ssl_ciphers") {
        candidate.ssl_ciphers = sc.trim().to_string();
    }
    if let Some(t) = params
        .get("timeout")
        .or_else(|| params.get("timeout_secs"))
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        candidate.timeout_secs = t.clamp(2, 15);
    }

    let result = engine.test_server_connection(&candidate).await;
    (
        StatusCode::OK,
        json!({
            "status": result.ok,
            "result": result,
            "config_modified": false,
        }),
    )
}

fn handle_reset_server_stats(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let server = params
        .get("server")
        .or_else(|| params.get("name"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "all");
    let scope = params
        .get("scope")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| matches!(s.as_str(), "day" | "week" | "month" | "all"))
        .unwrap_or_else(|| "all".to_string());
    let _ = engine.reset_server_stats(server, &scope);
    (
        StatusCode::OK,
        json!({
            "status": true,
            "server": server.unwrap_or("all"),
            "scope": scope,
        }),
    )
}

pub(crate) fn validate_socks5_proxy_url(raw: &str) -> std::result::Result<(), String> {
    let trimmed = raw.trim();
    let Some((_, after_scheme)) = trimmed.split_once("://") else {
        return Err("Invalid SOCKS5 proxy URL: missing scheme".into());
    };
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("Invalid SOCKS5 proxy URL: missing host".into());
    }
    if authority.bytes().filter(|&b| b == b'@').count() > 1 {
        return Err(
            "Invalid SOCKS5 proxy URL: unencoded '@' in credentials (percent-encode as %40)".into(),
        );
    }
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    if host_port.is_empty() || host_port.starts_with(':') {
        return Err("Invalid SOCKS5 proxy URL: missing host".into());
    }
    let after_host = if let Some(rest) = host_port.strip_prefix('[') {
        let Some((_, after_bracket)) = rest.split_once(']') else {
            return Err("Invalid SOCKS5 proxy URL: malformed IPv6 host".into());
        };
        after_bracket
    } else {
        host_port.find(':').map(|idx| &host_port[idx..]).unwrap_or("")
    };
    if let Some(port_str) = after_host.strip_prefix(':') {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err("Invalid SOCKS5 proxy URL: invalid port".into());
        }
        match port_str.parse::<u16>() {
            Ok(p) if p > 0 => {}
            _ => return Err("Invalid SOCKS5 proxy URL: invalid port".into()),
        }
    } else if !after_host.is_empty() {
        return Err("Invalid SOCKS5 proxy URL: malformed host or port".into());
    }

    let parsed = url::Url::parse(trimmed)
        .map_err(|_| "Invalid SOCKS5 proxy URL".to_string())?;
    match parsed.scheme().to_ascii_lowercase().as_str() {
        "socks5" | "socks5h" => {}
        "socks4" | "socks4a" => {
            return Err("NNTP requires SOCKS5 or SOCKS5h, SOCKS4 is unsupported".into());
        }
        other => {
            return Err(format!(
                "Invalid SOCKS5 proxy URL: unsupported scheme '{other}' (expected socks5:// or socks5h://)"
            ));
        }
    }
    if parsed.host_str().filter(|h| !h.is_empty()).is_none() {
        return Err("Invalid SOCKS5 proxy URL: missing host".into());
    }
    if !parsed.path().is_empty() && parsed.path() != "/" {
        return Err("Invalid SOCKS5 proxy URL: unexpected path component".into());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("Invalid SOCKS5 proxy URL: unexpected query or fragment".into());
    }
    Ok(())
}

fn handle_set_proxy(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    let mut next_proxy = engine.config_snapshot().proxy;
    let update_url_field = |slot: &mut Option<String>,
                            key: &str,
                            clear_key: &str|
     -> std::result::Result<(), String> {
        if parse_bool_opt(params.get(clear_key)).unwrap_or(false) {
            *slot = None;
            return Ok(());
        }
        if let Some(raw) = params.get(key) {
            let t = raw.trim();
            if t.is_empty() {
                *slot = None;
            } else if t.contains(SECRET_MASK) {
                let rehydrated = rehydrate_masked_url(t, slot.as_deref(), false)?;
                if !rehydrated.contains("://") {
                    return Err(format!("Invalid proxy URL for '{key}': missing scheme"));
                }
                *slot = Some(rehydrated);
            } else {
                if !t.contains("://") {
                    return Err(format!("Invalid proxy URL for '{key}': missing scheme"));
                }
                *slot = Some(t.to_string());
            }
        }
        Ok(())
    };

    if let Err(e) = update_url_field(&mut next_proxy.socks5_url, "socks5_url", "clear_socks5") {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": e }),
        );
    }
    if let Err(e) = update_url_field(&mut next_proxy.http_proxy, "http_proxy", "clear_http_proxy") {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": e }),
        );
    }
    if let Err(e) = update_url_field(
        &mut next_proxy.https_proxy,
        "https_proxy",
        "clear_https_proxy",
    ) {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": e }),
        );
    }
    if let Some(np) = params.get("no_proxy") {
        next_proxy.no_proxy = np
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(nntp_conn) = parse_bool_opt(params.get("nntp_over_http_connect")) {
        next_proxy.nntp_over_http_connect = nntp_conn;
    }

    // Match NNTP routing precedence. HTTPS proxies are still valid for HTTP
    // downloads when NNTP uses SOCKS5 or CONNECT is disabled.
    if let Some(ref raw_socks) = next_proxy.socks5_url {
        if let Err(err) = validate_socks5_proxy_url(raw_socks) {
            return (
                StatusCode::BAD_REQUEST,
                json!({ "status": false, "error": err }),
            );
        }
    } else if next_proxy.nntp_over_http_connect {
        let selected = [
            next_proxy.https_proxy.as_deref(),
            next_proxy.http_proxy.as_deref(),
        ]
        .into_iter()
        .flatten()
        .find(|s| !s.trim().is_empty());
        if selected.is_some_and(|s| {
            !url::Url::parse(s.trim())
                .is_ok_and(|u| u.scheme() == "http" && u.host_str().filter(|h| !h.is_empty()).is_some())
        }) {
            return (
                StatusCode::BAD_REQUEST,
                json!({"status":false, "error":"NNTP HTTP CONNECT requires an http:// proxy URL"}),
            );
        }
    }

    engine.update_config(|cfg| {
        cfg.proxy = next_proxy;
    });

    let cfg = engine.config_snapshot();
    (
        StatusCode::OK,
        json!({
            "status": true,
            "proxy": proxy_to_safe_json(&cfg.proxy),
        }),
    )
}

pub(crate) fn proxy_to_safe_json(proxy: &ProxyConfig) -> Value {
    json!({
        "socks5_url": proxy.socks5_url.as_deref().map(redact_url_secrets),
        "http_proxy": proxy.http_proxy.as_deref().map(redact_url_secrets),
        "https_proxy": proxy.https_proxy.as_deref().map(redact_url_secrets),
        "no_proxy": proxy.no_proxy,
        "nntp_over_http_connect": proxy.nntp_over_http_connect,
    })
}

fn handle_proxy_explain(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let target_url = params
        .get("target_url")
        .or_else(|| params.get("url"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("https://indexer.example.test/api");
    let nntp_host = params
        .get("nntp_host")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("news.example.test");
    let nntp_port = params
        .get("nntp_port")
        .and_then(|s| s.trim().parse::<u16>().ok())
        .unwrap_or(563);
    let explained = engine.explain_proxy_routes(target_url, nntp_host, nntp_port);
    (
        StatusCode::OK,
        json!({ "status": true, "proxy": explained }),
    )
}

async fn handle_proxy_test(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let target_url = params
        .get("target_url")
        .or_else(|| params.get("url"))
        .map(|s| s.trim())
        .unwrap_or("");
    if target_url.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'target_url'" }),
        );
    }
    let cfg = engine.config_snapshot();
    let route = engine.explain_proxy_routes(target_url, "", 563);
    let started = std::time::Instant::now();
    match build_http_client(&cfg.proxy, target_url, 10) {
        Ok(client) => match client.get(target_url).send().await {
            Ok(resp) => (
                StatusCode::OK,
                json!({
                    "status": true,
                    "http_status": resp.status().as_u16(),
                    "latency_ms": started.elapsed().as_millis() as u64,
                    "route": route["routes"]["nzb_fetch"],
                }),
            ),
            Err(e) => (
                StatusCode::OK,
                json!({
                    "status": false,
                    "error": redact_urls_in_text(&e.without_url().to_string()),
                    "latency_ms": started.elapsed().as_millis() as u64,
                    "route": route["routes"]["nzb_fetch"],
                }),
            ),
        },
        Err(e) => (
            StatusCode::OK,
            json!({
                "status": false,
                "error": redact_urls_in_text(&e.to_string()),
                "route": route["routes"]["nzb_fetch"],
            }),
        ),
    }
}

/// Real Special configuration metadata derived from `Config` defaults and live snapshot.
fn handle_special_meta(cfg: &Config) -> (StatusCode, Value) {
    let def = Config::with_base_dir(&cfg.admin_dir);
    let items = vec![
        special_entry("articles_per_request", "integer", json!(def.articles_per_request), json!(cfg.articles_per_request), "hot", "NNTP pipelining depth (articles queued per connection before flushing)", "supported"),
        special_entry("article_cache_limit_bytes", "bytes", json!(def.article_cache_limit_bytes), json!(cfg.article_cache_limit_bytes), "hot", "In-memory article cache budget in bytes before spilling to disk", "supported"),
        special_entry("max_inflight_articles", "integer", json!(def.max_inflight_articles), json!(cfg.max_inflight_articles), "restart", "Maximum concurrent in-flight NNTP article requests across workers", "supported"),
        special_entry("max_open_file_handles", "integer", json!(def.max_open_file_handles), json!(cfg.max_open_file_handles), "restart", "Semaphore limit for simultaneously open partial output file descriptors", "supported"),
        special_entry("par2_streaming_verify", "boolean", json!(def.par2_streaming_verify), json!(cfg.par2_streaming_verify), "hot", "Verify PAR2 slices incrementally while downloading articles", "supported"),
        special_entry("par2_full_md5_verify", "boolean", json!(def.par2_full_md5_verify), json!(cfg.par2_full_md5_verify), "hot", "Require full MD5 + CRC32 verification on every PAR2 slice instead of CRC32-first quick check", "supported"),
        special_entry("par2_inplace", "boolean", json!(def.par2_inplace), json!(cfg.par2_inplace), "hot", "Repair damaged files in-place when safe", "supported"),
        special_entry("par2_threads", "integer", json!(def.par2_threads), json!(cfg.par2_threads), "hot", "PAR2 Reed-Solomon worker thread count (0 = automatic CPU count)", "supported"),
        special_entry("par2_memory_mb", "integer", json!(def.par2_memory_mb), json!(cfg.par2_memory_mb), "hot", "PAR2 repair stripe memory budget in MiB", "supported"),
        special_entry("quick_check_ext_ignore", "csv", json!(def.quick_check_ext_ignore.join(",")), json!(cfg.quick_check_ext_ignore.join(",")), "hot", "Comma-separated file extensions ignored during PAR2 quick-check when all non-ignored files are intact", "supported"),
        special_entry("rss_rate_mins", "integer", json!(def.rss_rate_mins), json!(cfg.rss_rate_mins), "hot", "Default RSS polling interval in minutes", "supported"),
        special_entry("rss_rate_secs", "optional_integer", json!(def.rss_rate_secs), json!(cfg.rss_rate_secs), "hot", "Optional sub-minute RSS poll override in seconds", "supported"),
        special_entry("schedule_poll_ms", "integer", json!(def.schedule_poll_ms), json!(cfg.schedule_poll_ms), "hot", "Schedule evaluation poll interval in milliseconds", "supported"),
        special_entry("watch_dir_scan_secs", "integer", json!(def.watch_dir_scan_secs), json!(cfg.watch_dir_scan_secs), "hot", "Watch directory scan cadence in seconds", "supported"),
        special_entry("script_timeout_secs", "integer", json!(def.script_timeout_secs), json!(cfg.script_timeout_secs), "hot", "Maximum runtime in seconds for pre-queue, post-processing, and notification scripts", "supported"),
        special_entry("script_env_prefixes", "csv", json!(def.script_env_prefixes.join(",")), json!(cfg.script_env_prefixes.join(",")), "hot", "Comma-separated environment variable prefixes exported to scripts", "supported"),
        special_entry("unrar_bin", "optional_path", json!(def.unrar_bin), json!(cfg.unrar_bin), "hot", "Optional external unrar binary path override (built-in native RAR4/RAR5 used by default)", "supported"),
        special_entry("sevenz_bin", "optional_path", json!(def.sevenz_bin), json!(cfg.sevenz_bin), "hot", "Optional external 7z binary path override (built-in native 7z used by default)", "supported"),
        special_entry("par2_bin", "optional_path", json!(def.par2_bin), json!(cfg.par2_bin), "hot", "Optional external par2 binary path override (built-in native PAR2 used by default)", "supported"),
        special_entry("allowed_root_dirs", "csv", json!(def.allowed_root_dirs.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>().join(",")), json!(cfg.allowed_root_dirs.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>().join(",")), "hot", "Explicit filesystem boundary roots permitted for writes and cleanup", "supported"),
        special_entry("api_logging", "boolean", json!(def.logging.api_logging), json!(cfg.logging.api_logging), "hot", "Emit per-request HTTP API audit logs at DEBUG level (TRACE for noisy polling modes)", "supported"),
    ];
    (StatusCode::OK, json!({ "status": true, "items": items }))
}

fn special_entry(
    key: &str,
    value_type: &str,
    default: Value,
    current: Value,
    effect: &str,
    description: &str,
    support: &str,
) -> Value {
    let is_default = default == current;
    json!({
        "key": key,
        "type": value_type,
        "default": default,
        "current": current,
        "is_default": is_default,
        "effect": effect,
        "description": description,
        "support": support,
    })
}

fn handle_reset_special(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let key = params
        .get("key")
        .or_else(|| params.get("keyword"))
        .or_else(|| params.get("value"))
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let cfg_now = engine.config_snapshot();
    let def = Config::with_base_dir(&cfg_now.admin_dir);
    let mut ok = true;
    engine.update_config(|cfg| match key.as_str() {
        "articles_per_request" => cfg.articles_per_request = def.articles_per_request,
        "article_cache_limit_bytes" => {
            cfg.article_cache_limit_bytes = def.article_cache_limit_bytes
        }
        "max_inflight_articles" => cfg.max_inflight_articles = def.max_inflight_articles,
        "max_open_file_handles" => cfg.max_open_file_handles = def.max_open_file_handles,
        "par2_streaming_verify" => cfg.par2_streaming_verify = def.par2_streaming_verify,
        "par2_full_md5_verify" => cfg.par2_full_md5_verify = def.par2_full_md5_verify,
        "par2_inplace" => cfg.par2_inplace = def.par2_inplace,
        "par2_threads" => cfg.par2_threads = def.par2_threads,
        "par2_memory_mb" => cfg.par2_memory_mb = def.par2_memory_mb,
        "quick_check_ext_ignore" => cfg.quick_check_ext_ignore = def.quick_check_ext_ignore,
        "rss_rate_mins" => cfg.rss_rate_mins = def.rss_rate_mins,
        "rss_rate_secs" => cfg.rss_rate_secs = def.rss_rate_secs,
        "schedule_poll_ms" => cfg.schedule_poll_ms = def.schedule_poll_ms,
        "watch_dir_scan_secs" => cfg.watch_dir_scan_secs = def.watch_dir_scan_secs,
        "script_timeout_secs" => cfg.script_timeout_secs = def.script_timeout_secs,
        "script_env_prefixes" => cfg.script_env_prefixes = def.script_env_prefixes,
        "unrar_bin" => cfg.unrar_bin = None,
        "sevenz_bin" => cfg.sevenz_bin = None,
        "par2_bin" => cfg.par2_bin = None,
        "allowed_root_dirs" => cfg.allowed_root_dirs = def.allowed_root_dirs,
        "api_logging" => cfg.logging.api_logging = def.logging.api_logging,
        _ => ok = false,
    });
    if ok {
        if key == "api_logging" {
            engine.apply_logging_config();
        }
        (StatusCode::OK, json!({ "status": true, "key": key }))
    } else {
        (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": format!("Unknown special key '{key}'") }),
        )
    }
}

/// Browse directories strictly within the server's configured allowed root directories.
fn handle_browse_dir(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    let cfg = engine.config_snapshot();
    let allowed_roots = cfg.effective_root_dirs();
    let canon_roots: Vec<PathBuf> = allowed_roots
        .iter()
        .filter_map(|r| std::fs::canonicalize(r).ok())
        .collect();
    if canon_roots.is_empty() {
        return (
            StatusCode::FORBIDDEN,
            json!({ "status": false, "error": "No existing allowed root directories available to browse" }),
        );
    }

    let requested = params
        .get("path")
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let target = match requested {
        Some(p) => PathBuf::from(p),
        None => std::fs::canonicalize(&cfg.complete_dir)
            .ok()
            .unwrap_or_else(|| canon_roots[0].clone()),
    };
    let canonical = match resolve_path_within_roots(&target, &allowed_roots, true) {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::FORBIDDEN,
                json!({ "status": false, "error": e }),
            );
        }
    };
    if !canonical.is_dir() {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": format!("Directory '{}' does not exist", canonical.display()) }),
        );
    }
    let parent = canonical
        .parent()
        .filter(|p| canon_roots.iter().any(|r| p.starts_with(r)))
        .map(|p| p.to_string_lossy().into_owned());
    let mut dirs = Vec::new();
    match std::fs::read_dir(&canonical) {
        Ok(rd) => {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    if let Ok(canon_child) = std::fs::canonicalize(&p) {
                        if !canon_roots.iter().any(|r| canon_child.starts_with(r)) {
                            continue;
                        }
                        let name = entry.file_name().to_string_lossy().into_owned();
                        dirs.push(json!({
                            "name": name,
                            "path": canon_child.to_string_lossy().into_owned(),
                        }));
                    }
                }
            }
        }
        Err(e) => {
            return (
                StatusCode::FORBIDDEN,
                json!({ "status": false, "error": format!("Cannot read '{}': {e}", canonical.display()) }),
            );
        }
    }
    dirs.sort_by(|a, b| {
        a["name"]
            .as_str()
            .unwrap_or("")
            .cmp(b["name"].as_str().unwrap_or(""))
    });
    let root_strings: Vec<String> = canon_roots
        .iter()
        .map(|r| r.to_string_lossy().into_owned())
        .collect();
    (
        StatusCode::OK,
        json!({
            "status": true,
            "current": canonical.to_string_lossy(),
            "parent": parent,
            "roots": root_strings,
            "directories": dirs,
        }),
    )
}

/// Backup TOML configuration file strictly inside `admin_dir` with `0600` permissions on Unix.
fn handle_backup_state_db(
    engine: &NzbEngine,
    cfg: &Config,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let _ = std::fs::create_dir_all(&cfg.admin_dir);
    let mut roots = vec![cfg.admin_dir.clone()];
    roots.extend(cfg.allowed_root_dirs.iter().cloned());
    let raw_dest = params
        .get("value")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| {
            let p = PathBuf::from(s);
            if p.is_relative() {
                cfg.admin_dir.join(p)
            } else {
                p
            }
        })
        .unwrap_or_else(|| cfg.admin_dir.join("manual_backup.db"));
    match resolve_path_within_roots(&raw_dest, &roots, false) {
        Err(e) => (
            StatusCode::FORBIDDEN,
            json!({ "status": false, "error": format!("Backup path rejected: {e}") }),
        ),
        Ok(dest) => match validate_backup_destination(&dest, engine, cfg) {
            Err(e) => (
                StatusCode::BAD_REQUEST,
                json!({ "status": false, "error": e }),
            ),
            Ok(()) => match engine.backup_state_db(&dest) {
                Ok(()) => (
                    StatusCode::OK,
                    json!({
                        "status": true,
                        "scope": "state_database",
                        "path": dest.to_string_lossy(),
                        "timestamp": Timestamp::now().as_second(),
                        "note": "Contains SQLite queue, history, server stats, RSS seen items, and warnings. Configuration TOML is backed up separately via mode=backup_config.",
                    }),
                ),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "status": false, "error": e.to_string() }),
                ),
            },
        },
    }
}

fn handle_restore_state_db(
    engine: &NzbEngine,
    cfg: &Config,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let mut roots = vec![cfg.admin_dir.clone()];
    roots.extend(cfg.allowed_root_dirs.iter().cloned());
    let raw_src = params
        .get("value")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| {
            let p = PathBuf::from(s);
            if p.is_relative() {
                cfg.admin_dir.join(p)
            } else {
                p
            }
        })
        .unwrap_or_else(|| cfg.admin_dir.join("manual_backup.db"));
    match resolve_path_within_roots(&raw_src, &roots, true) {
        Err(e) => (
            StatusCode::FORBIDDEN,
            json!({ "status": false, "error": format!("Restore path rejected: {e}") }),
        ),
        Ok(src) => match engine.restore_state_db(&src) {
            Ok(()) => (
                StatusCode::OK,
                json!({
                    "status": true,
                    "scope": "state_database",
                    "path": src.to_string_lossy(),
                    "restart_required": false,
                }),
            ),
            Err(e) => (
                StatusCode::BAD_REQUEST,
                json!({ "status": false, "error": e.to_string() }),
            ),
        },
    }
}

fn handle_backup_config(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let cfg = engine.config_snapshot();
    let _ = std::fs::create_dir_all(&cfg.admin_dir);
    let raw_dest = params
        .get("value")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| {
            let p = PathBuf::from(s);
            if p.is_relative() {
                cfg.admin_dir.join(p)
            } else {
                p
            }
        })
        .unwrap_or_else(|| cfg.admin_dir.join("nzbrush_config_backup.toml"));
    let dest = match resolve_path_within_roots(
        &raw_dest,
        std::slice::from_ref(&cfg.admin_dir),
        false,
    ) {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::FORBIDDEN,
                json!({ "status": false, "error": format!("Config backup path rejected: {e}") }),
            );
        }
    };
    if let Err(e) = validate_backup_destination(&dest, engine, &cfg) {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": e }),
        );
    }
    match cfg.save_toml(&dest) {
        Ok(()) => (
            StatusCode::OK,
            json!({
                "status": true,
                "scope": "config_toml",
                "path": dest.to_string_lossy(),
                "timestamp": Timestamp::now().as_second(),
                "note": "Contains NZBrush TOML configuration (servers, categories, sorting, RSS, schedules, notifications, indexers, proxy, keys). Queue and history records are backed up separately via mode=backup (SQLite state database).",
            }),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "status": false, "error": e.to_string() }),
        ),
    }
}

/// Reject backup destinations that would overwrite live daemon state/config files or any
/// preexisting file outside `admin_dir`.
fn validate_backup_destination(
    resolved_dest: &Path,
    engine: &NzbEngine,
    cfg: &Config,
) -> std::result::Result<(), String> {
    let norm = |p: &Path| -> PathBuf {
        if let Ok(c) = std::fs::canonicalize(p) {
            return c;
        }
        if let (Some(parent), Some(fname)) = (p.parent(), p.file_name()) {
            if let Ok(cp) = std::fs::canonicalize(parent) {
                return cp.join(fname);
            }
        }
        p.to_path_buf()
    };

    let live_db = norm(engine.state_db_path());
    let live_db_name = live_db
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut protected = vec![
        live_db.clone(),
        live_db.with_file_name(format!("{live_db_name}-wal")),
        live_db.with_file_name(format!("{live_db_name}-shm")),
        norm(&cfg.admin_dir.join("nzbrush.toml")),
        norm(&cfg.admin_dir.join("ui_prefs.json")),
        norm(&cfg.admin_dir.join("nzbrush.log")),
        norm(&cfg.log_file_path()),
    ];
    if let Some(cfg_path) = engine.config_path() {
        protected.push(norm(&cfg_path));
    }

    if protected.iter().any(|p| p == resolved_dest) {
        return Err(
            "Refusing to overwrite live daemon state database, configuration, or log file".into(),
        );
    }

    if resolved_dest.exists() {
        let canon_admin =
            std::fs::canonicalize(&cfg.admin_dir).unwrap_or_else(|_| cfg.admin_dir.clone());
        if !resolved_dest.starts_with(&canon_admin) {
            return Err(
                "Refusing to overwrite an existing file outside admin_dir; choose a new backup filename"
                    .into(),
            );
        }
    }

    Ok(())
}

/// Restore TOML configuration file strictly from `admin_dir`, optionally preserving current credentials.
fn handle_restore_config(
    state: &ApiState,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let engine = &state.engine;
    let cfg = engine.config_snapshot();
    let raw_src = params
        .get("value")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| {
            let p = PathBuf::from(s);
            if p.is_relative() {
                cfg.admin_dir.join(p)
            } else {
                p
            }
        })
        .unwrap_or_else(|| cfg.admin_dir.join("nzbrush_config_backup.toml"));
    let src = match resolve_path_within_roots(&raw_src, std::slice::from_ref(&cfg.admin_dir), true)
    {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::FORBIDDEN,
                json!({ "status": false, "error": format!("Config restore path rejected: {e}") }),
            );
        }
    };
    let preserve_keys = parse_bool_opt(params.get("preserve_keys")).unwrap_or(true);
    match Config::load_toml(&src) {
        Ok(mut loaded) => {
            if preserve_keys {
                loaded.api_key = cfg.api_key.clone();
                loaded.nzb_key = cfg.nzb_key.clone();
                loaded.web_username = cfg.web_username.clone();
                loaded.web_password = cfg.web_password.clone();
            }
            let web_creds_changed =
                loaded.web_username != cfg.web_username || loaded.web_password != cfg.web_password;
            let restart_needed = loaded.host != cfg.host
                || loaded.port != cfg.port
                || loaded.url_base != cfg.url_base;
            engine.update_config(|c| *c = loaded);
            engine.apply_logging_config();
            if web_creds_changed {
                state.sessions.lock().clear();
            }
            (
                StatusCode::OK,
                json!({
                    "status": true,
                    "scope": "config_toml",
                    "path": src.to_string_lossy(),
                    "preserved_credentials": preserve_keys,
                    "restart_required": restart_needed,
                }),
            )
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": e.to_string() }),
        ),
    }
}

fn handle_get_ui_prefs(engine: &NzbEngine) -> (StatusCode, Value) {
    let path = engine.config_snapshot().admin_dir.join("ui_prefs.json");
    let prefs: Value = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));
    (
        StatusCode::OK,
        json!({
            "status": true,
            "scope": "global_server",
            "path": path.to_string_lossy(),
            "prefs": prefs,
        }),
    )
}

fn handle_set_ui_prefs(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(raw) = params.get("prefs").or_else(|| params.get("value")) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'prefs' JSON payload" }),
        );
    };
    let parsed: Value = match serde_json::from_str::<Value>(raw) {
        Ok(v) if v.is_object() => v,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                json!({ "status": false, "error": "Invalid JSON object for 'prefs'" }),
            );
        }
    };
    let path = engine.config_snapshot().admin_dir.join("ui_prefs.json");
    match std::fs::write(
        &path,
        serde_json::to_string_pretty(&parsed).unwrap_or_default(),
    ) {
        Ok(()) => (
            StatusCode::OK,
            json!({ "status": true, "scope": "global_server", "prefs": parsed }),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "status": false, "error": e.to_string() }),
        ),
    }
}

#[cfg(test)]
mod set_proxy_tests {
    use super::*;

    #[test]
    fn validate_socks5_proxy_url_enforces_scheme_host_port_and_encoded_userinfo() {
        for valid in [
            "socks5://127.0.0.1:1080",
            "socks5://127.0.0.1",
            "socks5h://user:p%40ss@proxy.example.com:1080",
            "SOCKS5://[::1]:1080",
        ] {
            assert!(
                validate_socks5_proxy_url(valid).is_ok(),
                "expected {valid:?} to be accepted"
            );
        }

        for invalid in [
            "127.0.0.1:1080",
            "socks5://",
            "socks5://:1080",
            "socks5://user:p@ss@127.0.0.1:1080",
            "socks4://127.0.0.1:1080",
            "socks4a://127.0.0.1:1080",
            "socks://127.0.0.1:1080",
            "http://127.0.0.1:8080",
            "https://127.0.0.1:8443",
            "socks5://127.0.0.1:",
            "socks5://127.0.0.1:0",
            "socks5://127.0.0.1:70000",
            "socks5://127.0.0.1:abc",
        ] {
            let err = validate_socks5_proxy_url(invalid)
                .expect_err(&format!("expected {invalid:?} to fail validation"));
            assert!(!err.contains("p@ss"));
        }
    }

    #[tokio::test]
    async fn set_proxy_and_set_config_reject_malformed_socks5_urls_with_400() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config::with_base_dir(dir.path());
        let engine = NzbEngine::new(cfg).unwrap();
        let state = ApiState::new(engine.clone());

        for bad in [
            "socks5://user:p@ss@127.0.0.1:1080",
            "socks://127.0.0.1:1080",
            "socks4://127.0.0.1:1080",
            "socks5://:1080",
            "socks5://",
            "127.0.0.1:1080",
            "socks5://127.0.0.1:99999",
            "http://127.0.0.1:8080",
        ] {
            let mut params = HashMap::new();
            params.insert("socks5_url".to_string(), bad.to_string());
            let (code, body) = handle_set_proxy(&engine, &params);
            assert_eq!(code, StatusCode::BAD_REQUEST, "set_proxy accepted {bad:?}");
            assert_eq!(body["status"], false);
            assert!(engine.config_snapshot().proxy.socks5_url.is_none());

            let mut cfg_params = HashMap::new();
            cfg_params.insert("mode".to_string(), "set_config".to_string());
            cfg_params.insert("section".to_string(), "misc".to_string());
            cfg_params.insert("keyword".to_string(), "socks5_proxy_url".to_string());
            cfg_params.insert("value".to_string(), bad.to_string());
            let resp = crate::host::call_api(&state, cfg_params, None).await;
            assert_eq!(
                resp.status,
                StatusCode::BAD_REQUEST.as_u16(),
                "set_config socks5_proxy_url accepted {bad:?}"
            );
            assert_eq!(resp.body["status"], false);
            assert!(engine.config_snapshot().proxy.socks5_url.is_none());
        }

        let mut ok_params = HashMap::new();
        ok_params.insert(
            "socks5_url".to_string(),
            "socks5h://user:p%40ss@127.0.0.1:1080".to_string(),
        );
        let (code_ok, _) = handle_set_proxy(&engine, &ok_params);
        assert_eq!(code_ok, StatusCode::OK);
        assert_eq!(
            engine.config_snapshot().proxy.socks5_url.as_deref(),
            Some("socks5h://user:p%40ss@127.0.0.1:1080")
        );
    }
}
