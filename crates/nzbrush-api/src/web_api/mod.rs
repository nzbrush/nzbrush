mod compat;
mod helpers;
mod integrations;
mod migrate;
pub(crate) mod network_test;

use helpers::resolve_path_within_roots;
pub(crate) use helpers::{
    matches_queue_search, parse_bool_opt, parse_bool_param, parse_byte_size_with_units,
    parse_ip_version, refine_history_search, rehydrate_masked_url,
};
use integrations::{
    handle_del_indexer, handle_del_notification, handle_del_rss, handle_del_schedule,
    handle_del_sorting, handle_preview_sorting, handle_reorder_sorting,
    handle_rss_clear_downloaded, handle_rss_items, handle_rss_preview, handle_rss_read,
    handle_set_indexer, handle_set_notification, handle_set_rss, handle_set_schedule,
    handle_set_sorting, handle_test_indexer, handle_test_notification,
};

use crate::auth::{constant_time_eq, extract_session_id, ClientAccess};
use crate::sessions;
use crate::{ApiState, WebSession};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use jiff::Timestamp;
use nzbrush_core::config::{
    redact_url_secrets, redact_urls_in_text, Config, NntpHttpConnectMode, ProxyConfig,
    ServerConfig, TlsVerifyLevel, SECRET_MASK,
};
use nzbrush_engine::engine::NzbEngine;
use nzbrush_engine::http_client::build_http_client;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const LOGIN_MAX_FAILURES: u32 = 5;
const LOGIN_WINDOW_SECS: i64 = 300;
const LOGIN_LOCKOUT_SECS: i64 = 300;

/// Offload a synchronous SQLite or filesystem API handler onto Tokio's blocking pool.
///
/// Logs any `JoinError` and returns an HTTP 500 JSON payload instead of panicking or
/// swallowing task failures.
pub(crate) async fn run_blocking_api<F>(op: &'static str, f: F) -> (StatusCode, Value)
where
    F: FnOnce() -> (StatusCode, Value) + Send + 'static,
{
    match tokio::task::spawn_blocking(f).await {
        Ok(res) => res,
        Err(err) => {
            tracing::error!(
                component = "api",
                operation = op,
                error = %err,
                "Blocking API handler task failed"
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({
                    "status": false,
                    "error": format!("Internal server error during {op}")
                }),
            )
        }
    }
}

/// Route web-UI management, integration, and backup/restore API modes through a single facade.
pub(crate) async fn dispatch_web_api(
    mode: &str,
    state: &ApiState,
    cfg: Config,
    params: HashMap<String, String>,
    headers: &HeaderMap,
    uploaded: Option<&(String, Vec<u8>)>,
) -> Option<(StatusCode, Value)> {
    let engine = &state.engine;
    let res = match mode {
        "sessions" | "revoke_session" => {
            let state = state.clone();
            let headers = headers.clone();
            let legacy = mode == "sessions";
            run_blocking_api("sessions", move || {
                if legacy {
                    compat::sessions(&state, &headers, &params)
                } else {
                    handle_revoke_session(&state, &params)
                }
            })
            .await
        }
        "reset_server_stats" => {
            let engine = engine.clone();
            run_blocking_api("reset_server_stats", move || {
                handle_reset_server_stats(&engine, &params)
            })
            .await
        }
        "network_selftest" => {
            network_test::run(&cfg, params.get("bandwidth").map(String::as_str)).await
        }
        "test_server" => handle_test_server(engine, &params).await,
        "set_sorting" => handle_set_sorting(engine, &params),
        "del_sorting" => handle_del_sorting(engine, &params),
        "reorder_sorting" => handle_reorder_sorting(engine, &params),
        "eval_sort" => run_blocking_api("eval_sort", move || compat::eval_sort(cfg, &params)).await,
        "preview_sorting" => handle_preview_sorting(engine, &params),
        "set_notification" => handle_set_notification(engine, &params),
        "del_notification" => handle_del_notification(engine, &params),
        "test_notification" => handle_test_notification(engine, &params).await,
        "set_schedule" => {
            let engine = engine.clone();
            run_blocking_api("set_schedule", move || {
                handle_set_schedule(&engine, &params)
            })
            .await
        }
        "del_schedule" => handle_del_schedule(engine, &params),
        "set_rss" => handle_set_rss(engine, &params),
        "del_rss" => handle_del_rss(engine, &params),
        "rss_preview" => handle_rss_preview(engine, &params).await,
        "rss_read" => handle_rss_read(engine, &params, false).await,
        "rss_force_download" => handle_rss_read(engine, &params, true).await,
        "rss_clear_downloaded" => {
            let engine = engine.clone();
            run_blocking_api("rss_clear_downloaded", move || {
                handle_rss_clear_downloaded(&engine, &params)
            })
            .await
        }
        "rss_items" => {
            let engine = engine.clone();
            run_blocking_api("rss_items", move || handle_rss_items(&engine, &params)).await
        }
        "set_indexer" => handle_set_indexer(engine, &params),
        "del_indexer" => handle_del_indexer(engine, &params),
        "test_indexer" => handle_test_indexer(state, &params).await,
        "set_proxy" => handle_set_proxy(engine, &params),
        "proxy_explain" => handle_proxy_explain(engine, &params),
        "proxy_test" => handle_proxy_test(engine, &params).await,
        "special_meta" => {
            let engine = engine.clone();
            run_blocking_api("special_meta", move || handle_special_meta(&cfg, &engine)).await
        }
        "reset_special" => {
            let engine = engine.clone();
            run_blocking_api("reset_special", move || {
                handle_reset_special(&engine, &params)
            })
            .await
        }
        "browse" | "browse_dir" => {
            let legacy = mode == "browse";
            let engine = engine.clone();
            run_blocking_api("browse_dir", move || {
                compat::browse(&engine, &params, legacy)
            })
            .await
        }
        "get_ui_prefs" => {
            let engine = engine.clone();
            run_blocking_api("get_ui_prefs", move || handle_get_ui_prefs(&engine)).await
        }
        "set_ui_prefs" => {
            let engine = engine.clone();
            run_blocking_api("set_ui_prefs", move || {
                handle_set_ui_prefs(&engine, &params)
            })
            .await
        }
        "backup" => {
            let engine = engine.clone();
            run_blocking_api("backup", move || {
                handle_backup_state_db(&engine, &cfg, &params)
            })
            .await
        }
        "restore" => {
            let engine = engine.clone();
            run_blocking_api("restore", move || {
                handle_restore_state_db(&engine, &cfg, &params)
            })
            .await
        }
        "backup_config" => {
            let engine = engine.clone();
            run_blocking_api("backup_config", move || {
                handle_backup_config(&engine, &params)
            })
            .await
        }
        "restore_config" => {
            let state = state.clone();
            let uploaded = uploaded.cloned();
            run_blocking_api("restore_config", move || {
                handle_restore_config(&state, &params, uploaded.as_ref())
            })
            .await
        }
        "migrate_preview" => migrate::handle_migrate_preview(engine, &params, uploaded),
        "migrate_apply" => migrate::handle_migrate_apply(engine, &params, uploaded),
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
    let epoch = state.engine.auth_epoch();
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
        let mut failures = state.login_failures().lock();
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
        let mut failures = state.login_failures().lock();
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

    state.login_failures().lock().remove(&client.effective_ip);

    let sid = format!("nzbs_{}", Uuid::new_v4().simple());
    let revoke_id = format!("sid_{}", &Uuid::new_v4().simple().to_string()[..16]);
    let csrf_token = sessions::csrf(&sid);
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown")
        .chars()
        .take(120)
        .collect();
    use nzbrush_core::config::WebSessionLifetime;
    let lifetime_days = match cfg.web_session_lifetime {
        WebSessionLifetime::Browser => None,
        WebSessionLifetime::Week => Some(7),
        WebSessionLifetime::FifteenDays => Some(15),
        WebSessionLifetime::ThirtyDays => Some(30),
        WebSessionLifetime::Forever => Some(0),
    };
    let session = WebSession {
        lifetime_days,
        id: sessions::verifier(&cfg, &sid),
        revoke_id: revoke_id.clone(),
        username: cfg.web_username.clone(),
        created_at: now,
        last_seen: now,
        expires_at: sessions::expiry(now, lifetime_days),
        remote_ip: client.effective_ip.to_string(),
        user_agent: ua,
    };
    if state.register_session(session, epoch).is_err() {
        let (code, body) = session_error();
        return (code, body, None);
    }
    let cookie = format_session_cookie(&cfg, headers, client, Some((&sid, lifetime_days)));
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
    let cfg = state.engine.config_snapshot();
    if let Some(sid) = extract_session_id(headers) {
        let key = sessions::verifier(&cfg, sid);
        let active = state.sessions.lock().contains_key(&key);
        if active && state.revoke_sessions(Some(&key)).is_err() {
            let (code, body) = session_error();
            return (code, body, None);
        }
    }
    let clear = format_session_cookie(&cfg, headers, client, None);
    (StatusCode::OK, json!({ "status": true }), Some(clear))
}

pub(crate) async fn refresh_cookie(
    state: &ApiState,
    cfg: &Config,
    headers: &HeaderMap,
    client: &ClientAccess,
    bootstrap: bool,
) -> Option<String> {
    let sid = extract_session_id(headers)?;
    let days = sessions::renewal_days(state, cfg, sid, bootstrap).await?;
    Some(format_session_cookie(
        cfg,
        headers,
        client,
        Some((sid, Some(days))),
    ))
}

fn format_session_cookie(
    cfg: &Config,
    headers: &HeaderMap,
    client: &ClientAccess,
    session: Option<(&str, Option<i64>)>,
) -> String {
    let base = crate::ui::normalize_url_base(&cfg.url_base);
    let cookie_path = if base.is_empty() { "/" } else { base.as_str() };
    let secure_attr = if is_https_request(headers, client) {
        "; Secure"
    } else {
        ""
    };
    let (sid, lifetime) = session.unwrap_or(("", None));
    let age = match lifetime {
        _ if session.is_none() => "; Max-Age=0".to_string(),
        None => String::new(),
        // Browsers cap persistent cookies. Reissue on each authenticated UI bootstrap.
        Some(0) => format!("; Max-Age={}", 400 * 86400),
        Some(days) => format!("; Max-Age={}", days * 86400),
    };
    format!(
        "nzbrush_session={sid}; Path={cookie_path}; HttpOnly; SameSite=Strict{age}{secure_attr}"
    )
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
    let current_sid = extract_session_id(headers)
        .map(|sid| sessions::verifier(&state.engine.config_snapshot(), sid));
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
                "current": current_sid.as_deref() == Some(s.id.as_str()),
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
        return match state.revoke_sessions(None) {
            Ok(count) => (StatusCode::OK, json!({ "status": true, "revoked": count })),
            Err(_) => session_error(),
        };
    }
    match revoke_by_id(state, target) {
        Ok(removed) => (StatusCode::OK, json!({ "status": removed })),
        Err(_) => session_error(),
    }
}

fn session_error() -> (StatusCode, Value) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        json!({"status":false, "error":"Could not update web sessions"}),
    )
}

fn revoke_by_id(state: &ApiState, target: &str) -> nzbrush_core::error::Result<bool> {
    let key = state
        .sessions
        .lock()
        .iter()
        .find(|(_, s)| s.revoke_id == target)
        .map(|(k, _)| k.clone());
    match key {
        Some(k) => Ok(state.revoke_sessions(Some(&k))? > 0),
        None => Ok(false),
    }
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

    if params.contains_key("use_proxy") {
        let Some(enabled) = parse_bool_opt(params.get("use_proxy")) else {
            return (
                StatusCode::BAD_REQUEST,
                json!({"status":false,"error":"Invalid use_proxy"}),
            );
        };
        candidate.use_proxy = enabled;
    }
    if let Err(msg) = apply_server_proxy(&mut candidate, &cfg_snap, params) {
        return (StatusCode::BAD_REQUEST, json!({"status":false,"error":msg}));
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
            || candidate.use_proxy != ex.use_proxy
            || candidate.proxy_name != ex.proxy_name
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
    nzbrush_core::config::validate_socks5_proxy_url(raw).map(|_| ())
}

fn validate_http_proxy_url(key: &str, raw: &str) -> std::result::Result<(), String> {
    if raw.trim().is_empty() {
        return Ok(());
    }
    nzbrush_core::config::validate_http_proxy_url(raw)
        .map(|_| ())
        .map_err(|e| format!("Invalid proxy URL for '{key}': {e}"))
}

pub(crate) fn apply_server_proxy(
    server: &mut ServerConfig,
    cfg: &Config,
    params: &HashMap<String, String>,
) -> Result<(), &'static str> {
    if let Some(name) = params.get("proxy_name").map(|s| s.trim()) {
        // Empty is also the serialized name for a direct connection.
        // Preserve an explicit legacy flag on config round trips.
        server.use_proxy = if name.is_empty() {
            parse_bool_opt(params.get("use_proxy")).unwrap_or(server.use_proxy)
        } else {
            name != "direct"
        };
        server.proxy_name = match name {
            "global" | "direct" | "" => String::new(),
            _ if cfg.proxy.named_proxies.contains_key(name) => name.to_owned(),
            _ => return Err("Unknown NNTP proxy"),
        };
    } else if !server.use_proxy {
        server.proxy_name.clear();
    }
    Ok(())
}

fn save_named_proxy(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    use nzbrush_core::error::NzbError;
    let name = params
        .get("proxy_name")
        .map(|s| s.trim())
        .unwrap_or_default();
    let submitted = params
        .get("proxy_url")
        .map(|s| s.trim())
        .unwrap_or_default();
    // The editors show a saved endpoint with its password masked: put it back.
    let saved = engine
        .config_snapshot()
        .proxy
        .named_proxies
        .get(name)
        .cloned();
    let url = match rehydrate_masked_url(submitted, saved.as_deref(), false) {
        Ok(url) => url,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                json!({ "status": false, "error": msg }),
            )
        }
    };
    let url = url.as_str();
    let delete = parse_bool_opt(params.get("delete_named")).unwrap_or(false);
    if name.is_empty()
        || name.len() > 64
        || matches!(name, "global" | "direct")
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-'))
        || (!delete && (url.len() > 4096 || !ProxyConfig::valid_named_endpoint(url)))
    {
        return (
            StatusCode::BAD_REQUEST,
            json!({"status":false,"error":"Invalid NNTP proxy name or endpoint"}),
        );
    }
    let result = engine.try_update_config_with(|cfg| {
        if delete {
            if cfg.servers.iter().any(|s| s.proxy_name == name) {
                return Err(NzbError::Config("NNTP proxy is in use".into()));
            }
            cfg.proxy.named_proxies.remove(name);
        } else {
            cfg.proxy
                .named_proxies
                .insert(name.to_owned(), url.to_owned());
        }
        Ok::<_, NzbError>(proxy_to_safe_json(&cfg.proxy))
    });
    match result {
        Ok(proxy) => (StatusCode::OK, json!({"status":true,"proxy":proxy})),
        Err(NzbError::Config(msg)) if msg == "NNTP proxy is in use" => {
            (StatusCode::CONFLICT, json!({"status":false,"error":msg}))
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"status":false,"error":"Could not save proxy"}),
        ),
    }
}

fn handle_set_proxy(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    if params.contains_key("proxy_name")
        || params.contains_key("proxy_url")
        || params.contains_key("delete_named")
    {
        return save_named_proxy(engine, params);
    }
    let mut next_proxy = engine.config_snapshot().proxy;
    let normalize_empty = |slot: &mut Option<String>| {
        if slot.as_deref().is_some_and(|s| s.trim().is_empty()) {
            *slot = None;
        }
    };
    normalize_empty(&mut next_proxy.socks5_url);
    normalize_empty(&mut next_proxy.http_proxy);
    normalize_empty(&mut next_proxy.https_proxy);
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
    if let Some(raw_mode) = params.get("nntp_over_http_connect") {
        let trimmed = raw_mode.trim();
        if !trimmed.is_empty() {
            let Some(mode) = NntpHttpConnectMode::parse_str(trimmed) else {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({
                        "status": false,
                        "error": "Invalid nntp_over_http_connect value; expected auto, enabled, or disabled"
                    }),
                );
            };
            next_proxy.nntp_over_http_connect = mode;
        }
    }

    // Validate every configured proxy URL independently so typos (e.g. `htp://`) or hostless
    // URLs never save cleanly or trigger unintended Auto direct fallback.
    if let Some(ref raw_socks) = next_proxy.socks5_url {
        if let Err(err) = validate_socks5_proxy_url(raw_socks) {
            return (
                StatusCode::BAD_REQUEST,
                json!({ "status": false, "error": err }),
            );
        }
    }
    for (key, slot) in [
        ("http_proxy", next_proxy.http_proxy.as_deref()),
        ("https_proxy", next_proxy.https_proxy.as_deref()),
    ] {
        if let Some(raw_url) = slot {
            if let Err(err) = validate_http_proxy_url(key, raw_url) {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({ "status": false, "error": err }),
                );
            }
        }
    }
    if next_proxy.socks5_url.is_none() {
        if let Some(selected) = next_proxy.nntp_http_connect_proxy() {
            if let Err(err) = nzbrush_core::config::validate_nntp_http_connect_proxy_url(selected) {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({
                        "status": false,
                        "error": format!("NNTP HTTP CONNECT requires a valid http:// proxy URL: {err}")
                    }),
                );
            }
        }
    }

    engine.update_config(|cfg| {
        // Proxy form saves must not overwrite an independently updated trust bundle.
        next_proxy.https_ca_pem = std::mem::take(&mut cfg.proxy.https_ca_pem);
        next_proxy.named_proxies = std::mem::take(&mut cfg.proxy.named_proxies);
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
        "named_proxies": proxy.named_proxies.keys().collect::<Vec<_>>(),
        "socks5_url": proxy.socks5_url.as_deref().map(redact_url_secrets),
        "http_proxy": proxy.http_proxy.as_deref().map(redact_url_secrets),
        "https_proxy": proxy.https_proxy.as_deref().map(redact_url_secrets),
        "no_proxy": proxy.no_proxy,
        "nntp_over_http_connect": proxy.nntp_over_http_connect.as_str(),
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

struct SpecialSettingSpec {
    key: &'static str,
    value_type: &'static str,
    effect: &'static str,
    description: &'static str,
    project: fn(&Config) -> Value,
    reset: fn(&mut Config, &Config),
}

macro_rules! special_spec {
    ($key:expr, $vtype:expr, $effect:expr, $desc:expr, $field:ident) => {
        SpecialSettingSpec {
            key: $key,
            value_type: $vtype,
            effect: $effect,
            description: $desc,
            project: |c| json!(c.$field),
            reset: |c, d| c.$field = d.$field.clone(),
        }
    };
    (csv $key:expr, $effect:expr, $desc:expr, $field:ident) => {
        SpecialSettingSpec {
            key: $key,
            value_type: "csv",
            effect: $effect,
            description: $desc,
            project: |c| json!(c.$field.join(",")),
            reset: |c, d| c.$field = d.$field.clone(),
        }
    };
}

const SPECIAL_SETTINGS: &[SpecialSettingSpec] = &[
    special_spec!("hard_linking", "boolean", "next_use", "Preview downloads via hard links in the completed folder (Direct Write, same disk). Editing a preview changes the download.", hard_linking),
    special_spec!(csv "hard_linking_ignore_ext", "next_use", "Skip preview links for these extensions (comma-separated, # matches a digit)", hard_linking_ignore_ext),
    special_spec!("web_session_lifetime", "session_lifetime", "login", "Web login duration. While in use, timed sessions renew when less than half their lifetime remains.", web_session_lifetime),
    special_spec!("storage_io_profile", "profile", "next_use", "Storage type for download and extraction scheduling", storage_io_profile),
    special_spec!("adaptive_pipeline", "boolean", "hot", "Adapt NNTP pipeline depth to link speed and latency", adaptive_pipeline),
    special_spec!("max_concurrent_downloads", "integer", "hot", "Maximum simultaneous downloads", max_concurrent_downloads),
    special_spec!("max_pipeline_depth", "integer", "hot", "Maximum pipeline depth (0 = automatic)", max_pipeline_depth),
    special_spec!("adaptive_connections", "boolean", "hot", "Reduce connections when fewer deliver the same speed", adaptive_connections),
    special_spec!("watch_stable_secs", "integer", "next_cycle", "Wait for an unchanged file before automatic import (seconds)", watch_stable_secs),
    special_spec!("article_retry_ms", "integer", "hot", "NNTP reconnect delay (ms)", article_retry_ms),
    special_spec!("article_read_kib", "integer", "next_use", "Maximum NNTP read size (KiB, 0 = automatic)", article_read_kib),
    special_spec!("tail_hedging", "boolean", "next_use", "Retry stalled final articles in parallel (uses extra traffic)", tail_hedging),
    special_spec!("tail_hedge_delay_ms", "integer", "next_use", "Wait before duplicate requests (ms)", tail_hedge_delay_ms),
    special_spec!("max_concurrent_unpack", "integer", "hot", "Concurrent extractions per storage path (0 = automatic)", max_concurrent_unpack),
    special_spec!("download_timeline", "boolean", "next_use", "Save download timelines for troubleshooting", download_timeline),
    special_spec!("articles_per_request", "integer", "next_use", "NNTP pipelining depth (articles queued per connection before flushing)", articles_per_request),
    special_spec!("article_cache_limit_bytes", "bytes", "next_use", "In-memory article cache budget in bytes before spilling to disk", article_cache_limit_bytes),
    special_spec!("max_inflight_articles", "integer", "next_use", "Maximum concurrent in-flight NNTP article requests across workers", max_inflight_articles),
    special_spec!("max_open_file_handles", "integer", "restart_on_decrease", "Semaphore limit for simultaneously open partial output file descriptors", max_open_file_handles),
    special_spec!("par2_streaming_verify", "boolean", "next_use", "Verify PAR2 slices incrementally while downloading articles", par2_streaming_verify),
    special_spec!("par2_full_md5_verify", "boolean", "next_use", "Require full MD5 + CRC32 verification on every PAR2 slice instead of CRC32-first quick check", par2_full_md5_verify),
    special_spec!("par2_inplace", "boolean", "next_use", "Repair damaged files in-place when safe", par2_inplace),
    SpecialSettingSpec {
        key: "postproc_strategy",
        value_type: "strategy",
        effect: "next_use",
        description: "Post-processing concurrency",
        project: |c| json!(c.effective_postproc_strategy()),
        reset: |c, d| c.set_postproc_strategy(d.postproc_strategy),
    },
    SpecialSettingSpec {
        key: "sequential_postproc",
        value_type: "boolean",
        effect: "next_use",
        description: "Process one post-processing job at a time",
        project: |c| json!(c.effective_postproc_strategy() == nzbrush_core::config::PostprocStrategy::Serial),
        reset: |c, d| {
            if c.effective_postproc_strategy() == nzbrush_core::config::PostprocStrategy::Serial {
                c.set_postproc_strategy(d.postproc_strategy);
            }
        },
    },
    special_spec!("pause_on_repair", "boolean", "next_use", "Pause normal downloads during PAR2 repair", pause_on_repair),
    special_spec!("pause_on_unpack", "boolean", "next_use", "Pause normal downloads during post-download extraction", pause_on_unpack),
    special_spec!("pause_on_script", "boolean", "next_use", "Pause normal downloads during post-processing scripts", pause_on_script),
    special_spec!(csv "postproc_success_scripts", "next_use", "Scripts after successful processing in execution order (comma-separated)", postproc_success_scripts),
    special_spec!(csv "postproc_failure_scripts", "next_use", "Scripts after failed or partial processing in execution order (comma-separated)", postproc_failure_scripts),
    special_spec!("par2_time_limit_secs", "integer", "next_use", "Time limit per PAR2 repair in seconds (0 = unlimited)", par2_time_limit_secs),
    special_spec!("par2_threads", "integer", "next_use", "PAR2 Reed-Solomon worker thread count (0 = automatic CPU count)", par2_threads),
    special_spec!("par2_memory_mb", "integer", "next_use", "PAR2 repair stripe memory budget in MiB", par2_memory_mb),
    special_spec!(csv "quick_check_ext_ignore", "next_use", "Comma-separated file extensions ignored during PAR2 quick-check when all non-ignored files are intact", quick_check_ext_ignore),
    special_spec!("rss_rate_mins", "integer", "next_cycle", "Default RSS polling interval in minutes", rss_rate_mins),
    special_spec!("rss_rate_secs", "optional_integer", "next_cycle", "Optional sub-minute RSS poll override in seconds", rss_rate_secs),
    special_spec!("schedule_poll_ms", "integer", "next_cycle", "Schedule evaluation poll interval in milliseconds", schedule_poll_ms),
    special_spec!("watch_dir_scan_secs", "integer", "next_cycle", "Watch directory scan cadence in seconds", watch_dir_scan_secs),
    special_spec!("script_timeout_secs", "integer", "next_use", "Maximum runtime in seconds for pre-queue, post-processing, and notification scripts", script_timeout_secs),
    special_spec!(csv "script_env_prefixes", "next_use", "Comma-separated environment variable prefixes exported to scripts", script_env_prefixes),
    special_spec!("unrar_bin", "optional_path", "next_use", "unrar path for script environment variables only (*RAR_COMMAND). Extraction stays built in.", unrar_bin),
    special_spec!("sevenz_bin", "optional_path", "next_use", "7z path for script environment variables only (*7ZIP_COMMAND). Extraction stays built in.", sevenz_bin),
    SpecialSettingSpec {
        key: "allowed_root_dirs",
        value_type: "csv",
        effect: "hot",
        description: "Explicit filesystem boundary roots permitted for writes and cleanup",
        project: |c| {
            json!(c
                .allowed_root_dirs
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join(","))
        },
        reset: |c, d| c.allowed_root_dirs = d.allowed_root_dirs.clone(),
    },
    SpecialSettingSpec {
        key: "api_logging",
        value_type: "boolean",
        effect: "hot",
        description: "Emit per-request HTTP API audit logs at DEBUG level (TRACE for noisy polling modes)",
        project: |c| json!(c.logging.api_logging),
        reset: |c, d| c.logging.api_logging = d.logging.api_logging,
    },
];

pub(crate) fn setting_effect(key: &str, cfg: &Config, engine: &NzbEngine) -> Option<&'static str> {
    if key == "max_art_tries" {
        return Some("next_use");
    }
    let spec = SPECIAL_SETTINGS.iter().find(|s| s.key == key)?;
    Some(if spec.effect == "restart_on_decrease" {
        if cfg.max_open_file_handles < engine.live_open_handles_capacity() {
            "restart"
        } else {
            "hot"
        }
    } else {
        spec.effect
    })
}

pub(crate) fn special_range(key: &str) -> Option<(usize, usize)> {
    match key {
        "max_concurrent_downloads" => Some((1, Config::MAX_DOWNLOAD_JOBS)),
        "max_pipeline_depth" => Some((0, 64)),
        "watch_stable_secs" => Some((0, 86400)),
        "article_retry_ms" => Some((0, 5000)),
        "article_read_kib" => Some((0, 1024)),
        "tail_hedge_delay_ms" => Some((500, 30000)),
        "max_concurrent_unpack" => Some((0, 4)),
        "max_open_file_handles" => Some((4, 1024)),
        "articles_per_request" => Some((1, 64)),
        "max_inflight_articles" => Some((1, 4096)),
        _ => None,
    }
}

/// One Special setting as the native settings schema shows it.
pub(crate) struct SpecialField {
    pub value_type: &'static str,
    pub description: &'static str,
    pub current: Value,
    pub default: Value,
}

pub(crate) fn special_keys() -> impl Iterator<Item = &'static str> {
    SPECIAL_SETTINGS.iter().map(|spec| spec.key)
}

pub(crate) fn special_field(key: &str, cfg: &Config, defaults: &Config) -> Option<SpecialField> {
    let spec = SPECIAL_SETTINGS.iter().find(|spec| spec.key == key)?;
    Some(SpecialField {
        value_type: spec.value_type,
        description: spec.description,
        current: (spec.project)(cfg),
        default: (spec.project)(defaults),
    })
}

/// Real Special configuration metadata derived from `Config` defaults and live snapshot.
fn handle_special_meta(cfg: &Config, engine: &NzbEngine) -> (StatusCode, Value) {
    let def = Config::with_base_dir(&cfg.admin_dir);
    let hdd =
        nzbrush_core::storage::detect_storage_io_profile(&cfg.download_dir, cfg.storage_io_profile)
            .profile
            == nzbrush_core::storage::ResolvedStorageProfile::Hdd;
    let items: Vec<Value> = SPECIAL_SETTINGS
        .iter()
        .map(|spec| {
            let default = (spec.project)(&def);
            let current = (spec.project)(cfg);
            let is_default = default == current;
            let fixed_depth = spec.key == "max_pipeline_depth" && !cfg.adaptive_pipeline;
            let effective = match spec.key {
                "storage_io_profile" => json!(if hdd { "HDD" } else { "SSD" }),
                "max_concurrent_downloads" => json!(cfg.download_job_limit()),
                "max_concurrent_unpack" => json!(cfg.unpack_limit(hdd)),
                "max_pipeline_depth" => {
                    let (base, ceiling) = nzbrush_core::config::pipeline_depth_bounds(
                        cfg.articles_per_request, cfg.max_pipeline_depth,
                    );
                    json!(if fixed_depth { base } else { ceiling })
                }
                _ => Value::Null,
            };
            let range = special_range(spec.key);
            json!({
                "key": spec.key,
                "effective": effective,
                "fixed_depth": fixed_depth,
                "range": range,
                "type": spec.value_type,
                "default": default,
                "current": current,
                "is_default": is_default,
                "effect": if spec.effect == "restart_on_decrease" && cfg.max_open_file_handles < engine.live_open_handles_capacity() {
                    "restart"
                } else { spec.effect },
                "description": spec.description,
                "support": "supported",
            })
        })
        .collect();
    (StatusCode::OK, json!({ "status": true, "items": items }))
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
    let Some(spec) = SPECIAL_SETTINGS.iter().find(|s| s.key == key) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": format!("Unknown special key '{key}'") }),
        );
    };
    let Ok(effect) = engine.try_update_config_with(|cfg| {
        (spec.reset)(cfg, &Config::with_base_dir(&cfg.admin_dir));
        Ok::<_, nzbrush_core::error::NzbError>(setting_effect(&key, cfg, engine))
    }) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"status": false, "error": "Failed to persist configuration"}),
        );
    };
    if spec.key == "api_logging" {
        engine.apply_logging_config();
    }
    (
        StatusCode::OK,
        json!({ "status": true, "key": key, "effect": effect, "restart_required": effect == Some("restart") }),
    )
}

fn resolve_backup_or_restore_path(
    engine: &NzbEngine,
    cfg: &Config,
    params: &HashMap<String, String>,
    default_filename: &str,
    include_allowed_roots: bool,
    must_exist: bool,
    reject_label: &str,
) -> std::result::Result<PathBuf, (StatusCode, Value)> {
    if !must_exist {
        let _ = std::fs::create_dir_all(&cfg.admin_dir);
    }
    let raw = params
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
        .unwrap_or_else(|| cfg.admin_dir.join(default_filename));
    let mut roots = vec![cfg.admin_dir.clone()];
    if include_allowed_roots {
        roots.extend(cfg.allowed_root_dirs.iter().cloned());
    }
    let resolved = resolve_path_within_roots(&raw, &roots, must_exist).map_err(|e| {
        (
            StatusCode::FORBIDDEN,
            json!({ "status": false, "error": format!("{reject_label}: {e}") }),
        )
    })?;
    if is_path_inside_secret_store(&resolved, cfg) {
        return Err((
            StatusCode::BAD_REQUEST,
            json!({
                "status": false,
                "error": "Refusing to read or overwrite protected local secret store",
            }),
        ));
    }
    if !must_exist {
        validate_backup_destination(&resolved, engine, cfg).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                json!({ "status": false, "error": e }),
            )
        })?;
    }
    Ok(resolved)
}

fn normalize_guard_path(p: &Path) -> PathBuf {
    if let Ok(c) = std::fs::canonicalize(p) {
        return c;
    }
    if let (Some(parent), Some(fname)) = (p.parent(), p.file_name()) {
        if let Ok(cp) = std::fs::canonicalize(parent) {
            return cp.join(fname);
        }
    }
    p.to_path_buf()
}

fn is_path_inside_secret_store(resolved: &Path, cfg: &Config) -> bool {
    let secrets_dir = normalize_guard_path(&cfg.admin_dir.join("secrets"));
    let secrets_file =
        normalize_guard_path(&cfg.admin_dir.join("secrets").join("credentials.json"));
    let target = normalize_guard_path(resolved);
    target == secrets_dir || target == secrets_file || target.starts_with(&secrets_dir)
}

fn handle_backup_state_db(
    engine: &NzbEngine,
    cfg: &Config,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let dest = match resolve_backup_or_restore_path(
        engine,
        cfg,
        params,
        "manual_backup.db",
        true,
        false,
        "Backup path rejected",
    ) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    match engine.backup_state_db(&dest) {
        Ok(()) => (
            StatusCode::OK,
            json!({
                "status": true,
                "scope": "state_database",
                "redacted": true,
                "path": dest.to_string_lossy(),
                "timestamp": Timestamp::now().as_second(),
                "note": "Contains credential-redacted SQLite queue, history, server stats, RSS seen items, and warnings (secrets, signed URLs, and passwords are stripped and VACUUMed out; live DB is untouched). Configuration TOML is backed up separately via mode=backup_config.",
            }),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "status": false, "error": e.to_string() }),
        ),
    }
}

fn handle_restore_state_db(
    engine: &std::sync::Arc<NzbEngine>,
    cfg: &Config,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let src = match resolve_backup_or_restore_path(
        engine,
        cfg,
        params,
        "manual_backup.db",
        true,
        true,
        "Restore path rejected",
    ) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    match engine.restore_state_db(&src) {
        Ok(repair) => (
            StatusCode::OK,
            json!({
                "status": true,
                "scope": "state_database",
                "path": src.to_string_lossy(),
                "reset_jobs": repair.reset_jobs,
                "finalized_published_jobs": repair.finalized_published_jobs,
                "restart_required": false,
            }),
        ),
        Err(nzbrush_core::error::NzbError::Config(msg))
            if msg.starts_with("Pause or wait for active downloads") =>
        {
            (
                StatusCode::CONFLICT,
                json!({
                    "status": false,
                    "code": "restore_conflict",
                    "error": msg,
                }),
            )
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": e.to_string() }),
        ),
    }
}

/// Backup redacted TOML configuration strictly inside `admin_dir` with `0600` permissions on Unix.
fn handle_backup_config(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let cfg = engine.config_snapshot();
    let dest = match resolve_backup_or_restore_path(
        engine,
        &cfg,
        params,
        "nzbrush_config_backup.toml",
        false,
        false,
        "Config backup path rejected",
    ) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    match cfg.redacted_for_backup().save_toml(&dest) {
        Ok(()) => (
            StatusCode::OK,
            json!({
                "status": true,
                "scope": "config_toml",
                "redacted": true,
                "path": dest.to_string_lossy(),
                "timestamp": Timestamp::now().as_second(),
                "note": "Contains credential-redacted NZBrush TOML configuration (API keys, web/server/SMTP passwords, proxy userinfo, indexer keys, secret-bearing RSS/webhook/Apprise URLs, and local sec: refs are stripped by default). Re-enter credentials after restoring on a new instance; older pre-redaction backups and historical WAL files should be rotated or cleaned up manually. Queue and history records are backed up separately via mode=backup.",
            }),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "status": false, "error": e.to_string() }),
        ),
    }
}

/// Reject backup destinations that would overwrite live daemon state/config/secret files or any
/// preexisting file outside `admin_dir`.
fn validate_backup_destination(
    resolved_dest: &Path,
    engine: &NzbEngine,
    cfg: &Config,
) -> std::result::Result<(), String> {
    if is_path_inside_secret_store(resolved_dest, cfg) {
        return Err("Refusing to overwrite protected local secret store".into());
    }
    let norm = normalize_guard_path;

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
        norm(&cfg.admin_dir.join("secrets")),
        norm(&cfg.admin_dir.join("secrets").join("credentials.json")),
    ];
    if let Some(cfg_path) = engine.config_path() {
        protected.push(norm(&cfg_path));
    }

    if protected.iter().any(|p| p == resolved_dest) {
        return Err(
            "Refusing to overwrite live daemon state database, configuration, secret store, or log file"
                .into(),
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

/// Restore TOML configuration file strictly from `admin_dir`, optionally preserving instance
/// admin keys (`api_key`, `nzb_key`, `web_username`, `web_password`). Never accepts `SECRET_MASK`
/// or `sec:` placeholders as real credentials and never auto-reuses local indexer/RSS/server keys.
///
/// An uploaded TOML file (as an in-process host passes it) is read from a private temporary
/// file inside `admin_dir` in place of `value`, and the reply names the uploaded file.
fn handle_restore_config(
    state: &ApiState,
    params: &HashMap<String, String>,
    uploaded: Option<&(String, Vec<u8>)>,
) -> (StatusCode, Value) {
    let engine = &state.engine;
    let cfg = engine.config_snapshot();
    let staged = match uploaded {
        Some((name, bytes)) => match stage_uploaded_config(&cfg.admin_dir, bytes) {
            Ok(file) => Some((name.clone(), file)),
            Err(resp) => return resp,
        },
        None => None,
    };
    let src = match &staged {
        Some((_, file)) => file.path().to_path_buf(),
        None => match resolve_backup_or_restore_path(
            engine,
            &cfg,
            params,
            "nzbrush_config_backup.toml",
            false,
            true,
            "Config restore path rejected",
        ) {
            Ok(p) => p,
            Err(resp) => return resp,
        },
    };
    let shown_path = match &staged {
        Some((name, _)) => name.clone(),
        None => src.to_string_lossy().into_owned(),
    };
    let preserve_keys = parse_bool_opt(params.get("preserve_keys")).unwrap_or(true);
    match Config::load_toml(&src) {
        Ok(mut loaded) => {
            if preserve_keys {
                loaded.api_key = cfg.api_key.clone();
                loaded.scoped_api_keys.clone_from(&cfg.scoped_api_keys);
                loaded.nzb_key = cfg.nzb_key.clone();
                loaded.web_username = cfg.web_username.clone();
                loaded.web_password = cfg.web_password.clone();
            }
            let web_creds_changed =
                loaded.web_username != cfg.web_username || loaded.web_password != cfg.web_password;
            match engine.restore_config_atomic_with_report(loaded, preserve_keys) {
                Ok(report) => {
                    engine.apply_logging_config();
                    if web_creds_changed {
                        state.invalidate_web_logins();
                    }
                    let mut body = json!({
                        "status": true,
                        "scope": "config_toml",
                        "path": shown_path,
                        "preserved_credentials": preserve_keys,
                        "preserved_admin_dir": report.preserved_admin_dir,
                        "missing_credentials": report.missing_credentials,
                        "restart_required": !engine.pending_restart_fields().is_empty(),
                    });
                    if let Some(notice) = report.admin_dir_notice {
                        body["warning"] = json!(notice);
                    }
                    (StatusCode::OK, body)
                }
                Err(nzbrush_core::error::NzbError::Config(msg)) => (
                    StatusCode::BAD_REQUEST,
                    json!({ "status": false, "error": redact_urls_in_text(&msg) }),
                ),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "status": false, "error": redact_urls_in_text(&e.to_string()) }),
                ),
            }
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": e.to_string() }),
        ),
    }
}

/// Largest uploaded configuration file `restore_config` reads.
const MAX_UPLOADED_CONFIG_BYTES: usize = 4 * 1024 * 1024;

/// Write uploaded TOML bytes to a private temporary file inside `admin_dir`, removed on drop.
fn stage_uploaded_config(
    admin_dir: &Path,
    bytes: &[u8],
) -> std::result::Result<tempfile::NamedTempFile, (StatusCode, Value)> {
    use std::io::Write;

    if bytes.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "The uploaded configuration file is empty" }),
        ));
    }
    if bytes.len() > MAX_UPLOADED_CONFIG_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({ "status": false, "error": "The uploaded configuration file is too large" }),
        ));
    }
    let staged = std::fs::create_dir_all(admin_dir).and_then(|()| {
        let mut file = tempfile::Builder::new()
            .prefix(".nzbrush-upload-config-")
            .suffix(".toml")
            .tempfile_in(admin_dir)?;
        file.write_all(bytes)?;
        file.flush()?;
        Ok(file)
    });
    staged.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "status": false, "error": format!("Could not stage the uploaded configuration: {e}") }),
        )
    })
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
