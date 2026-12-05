use crate::auth::{constant_time_eq, extract_session_id, ClientAccess};
use crate::{ApiState, WebSession};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use jiff::Timestamp;
use nzbrush_core::config::{
    mask_secret, redact_url_secrets, redact_urls_in_text, Config, IndexerConfig, IpVersion,
    NotificationChannel, NotificationChannelKind, NotifyEvent, PostProcessLevel, Priority,
    ProxyConfig, RssFeedConfig, RssFilterAction, RssFilterRule, ScheduleAction, ScheduleItem,
    ServerConfig, SmtpTlsMode, SortType, SortingRule, TlsVerifyLevel, SECRET_MASK,
};
use nzbrush_core::sorting::{parse_media_name, plan_file_sort, ParsedMedia};
use nzbrush_core::state::{HistoryRecord, JobRecord};
use nzbrush_engine::engine::NzbEngine;
use nzbrush_engine::http_client::build_http_client;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Structured search matcher for active queue items.
/// Supports `cat:a,b` / `category:a,b`, `status:a,b`, `priority:a,b`, plus plain name substrings.
pub fn matches_queue_search(j: &JobRecord, raw_query: &str) -> bool {
    let mut text_terms: Vec<String> = Vec::new();
    let mut cats: Vec<String> = Vec::new();
    let mut statuses: Vec<String> = Vec::new();
    let mut priorities: Vec<String> = Vec::new();

    for token in raw_query.split_whitespace() {
        let tl = token.to_ascii_lowercase();
        if let Some(rest) = tl
            .strip_prefix("cat:")
            .or_else(|| tl.strip_prefix("category:"))
        {
            for v in rest.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                cats.push(v.to_string());
            }
        } else if let Some(rest) = tl.strip_prefix("status:") {
            for v in rest.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                statuses.push(v.to_string());
            }
        } else if let Some(rest) = tl
            .strip_prefix("priority:")
            .or_else(|| tl.strip_prefix("prio:"))
        {
            for v in rest.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                priorities.push(v.to_string());
            }
        } else if !tl.is_empty() {
            text_terms.push(tl);
        }
    }

    if !cats.is_empty() {
        let jcat = j.category.to_ascii_lowercase();
        if !cats.iter().any(|c| c == &jcat) {
            return false;
        }
    }
    if !statuses.is_empty() {
        let js = j.status.as_str().to_ascii_lowercase();
        let api_s = match j.status {
            nzbrush_core::state::JobStatus::Fetching => "grabbing",
            nzbrush_core::state::JobStatus::Unpacking => "extracting",
            nzbrush_core::state::JobStatus::RunningScript => "running",
            _ => js.as_str(),
        };
        if !statuses.iter().any(|s| s == &js || s == api_s) {
            return false;
        }
    }
    if !priorities.is_empty() {
        let jp_label = j.priority.label().to_ascii_lowercase();
        let jp_num = j.priority.as_i32().to_string();
        if !priorities.iter().any(|p| p == &jp_label || p == &jp_num) {
            return false;
        }
    }
    let name_l = j.name.to_ascii_lowercase();
    for term in &text_terms {
        if !name_l.contains(term) {
            return false;
        }
    }
    true
}

/// Structured search matcher for history records.
/// Supports `cat:a,b` / `category:a,b`, `status:completed,failed`, plus plain name/fail-message substrings.
pub fn matches_history_search(h: &HistoryRecord, raw_query: &str) -> bool {
    let mut text_terms: Vec<String> = Vec::new();
    let mut cats: Vec<String> = Vec::new();
    let mut statuses: Vec<String> = Vec::new();

    for token in raw_query.split_whitespace() {
        let tl = token.to_ascii_lowercase();
        if let Some(rest) = tl
            .strip_prefix("cat:")
            .or_else(|| tl.strip_prefix("category:"))
        {
            for v in rest.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                cats.push(v.to_string());
            }
        } else if let Some(rest) = tl.strip_prefix("status:") {
            for v in rest.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                statuses.push(v.to_string());
            }
        } else if !tl.is_empty() {
            text_terms.push(tl);
        }
    }

    if !cats.is_empty() {
        let hcat = h.category.to_ascii_lowercase();
        if !cats.iter().any(|c| c == &hcat) {
            return false;
        }
    }
    if !statuses.is_empty() {
        let hs = h.status.to_ascii_lowercase();
        if !statuses.iter().any(|s| s == &hs) {
            return false;
        }
    }
    let name_l = h.name.to_ascii_lowercase();
    let fail_l = h.fail_message.to_ascii_lowercase();
    for term in &text_terms {
        if !name_l.contains(term) && !fail_l.contains(term) {
            return false;
        }
    }
    true
}

pub const SESSION_TTL_SECS: i64 = 7 * 24 * 3600;
const LOGIN_MAX_FAILURES: u32 = 5;
const LOGIN_WINDOW_SECS: i64 = 300;
const LOGIN_LOCKOUT_SECS: i64 = 300;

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
pub fn handle_login(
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

pub fn handle_logout(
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

pub fn attach_set_cookie(mut resp: Response, cookie: Option<String>) -> Response {
    if let Some(c) = cookie {
        if let Ok(val) = HeaderValue::from_str(&c) {
            resp.headers_mut().append(header::SET_COOKIE, val);
        }
    }
    resp
}

pub fn handle_list_sessions(state: &ApiState, headers: &HeaderMap) -> (StatusCode, Value) {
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
    (StatusCode::OK, json!({ "status": true, "sessions": sessions }))
}

pub fn handle_revoke_session(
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
        return (
            StatusCode::OK,
            json!({ "status": true, "revoked": count }),
        );
    }
    let mut guard = state.sessions.lock();
    let key_to_remove = guard
        .iter()
        .find(|(_, s)| s.revoke_id == target)
        .map(|(k, _)| k.clone());
    let removed = key_to_remove
        .and_then(|k| guard.remove(&k))
        .is_some();
    (StatusCode::OK, json!({ "status": removed }))
}

/// Test NNTP server connectivity without modifying saved config.
/// Prevents credential exfiltration: if `host`, `port`, or `ssl` differs from the stored server,
/// stored username/password are never reused automatically.
pub async fn handle_test_server(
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
    if let Some(p) = params.get("port").and_then(|s| s.trim().parse::<u16>().ok()) {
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

pub fn handle_reset_server_stats(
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
    let updated = engine.pool.reset_server_stats(server, &scope);
    for st in &updated {
        let _ = engine.store.upsert_server_stats(st);
    }
    (
        StatusCode::OK,
        json!({
            "status": true,
            "server": server.unwrap_or("all"),
            "scope": scope,
        }),
    )
}

pub fn handle_set_sorting(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(name) = params
        .get("name")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing sorting rule 'name'" }),
        );
    };
    let template = params
        .get("template")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if template.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Sorting template cannot be empty" }),
        );
    }
    let sort_type = match params
        .get("sort_type")
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("movie") => SortType::Movie,
        Some("tv") => SortType::Tv,
        Some("date") => SortType::Date,
        _ => SortType::Generic,
    };
    let enabled = parse_bool_opt(params.get("enabled")).unwrap_or(true);
    let categories: Vec<String> = params
        .get("categories")
        .map(|c| {
            c.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let min_size_bytes = params
        .get("min_size_bytes")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let multipart_label = params
        .get("multipart_label")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    let rule = SortingRule {
        name: name.to_string(),
        enabled,
        sort_type,
        template,
        categories,
        min_size_bytes,
        multipart_label,
    };
    engine.upsert_sorting_rule(rule.clone());
    (StatusCode::OK, json!({ "status": true, "rule": rule }))
}

pub fn handle_del_sorting(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let name = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .unwrap_or("");
    let ok = engine.remove_sorting_rule(name);
    (StatusCode::OK, json!({ "status": ok }))
}

pub fn handle_reorder_sorting(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let order: Vec<String> = params
        .get("order")
        .or_else(|| params.get("value"))
        .map(|s| {
            s.split(',')
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if order.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'order' CSV of sorter names" }),
        );
    }
    engine.reorder_sorting_rules(&order);
    let cfg = engine.config_snapshot();
    (
        StatusCode::OK,
        json!({ "status": true, "sorting": cfg.sorting }),
    )
}

pub fn handle_preview_sorting(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let sample_name = params
        .get("sample")
        .or_else(|| params.get("name"))
        .map(|s| s.trim())
        .unwrap_or("");
    if sample_name.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'sample' filename or release name" }),
        );
    }
    let category = params
        .get("category")
        .or_else(|| params.get("cat"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("*");
    let ext = params
        .get("ext")
        .map(|s| s.trim().trim_start_matches('.'))
        .filter(|s| !s.is_empty())
        .unwrap_or("mkv");
    let size_bytes = params
        .get("size_bytes")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(1_500_000_000);

    let mut cfg = engine.config_snapshot();
    // Optional draft template preview without mutating config
    if let Some(draft_tpl) = params.get("template").filter(|s| !s.trim().is_empty()) {
        let draft_type = match params
            .get("sort_type")
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("movie") => SortType::Movie,
            Some("tv") => SortType::Tv,
            Some("date") => SortType::Date,
            _ => SortType::Generic,
        };
        let draft_cats: Vec<String> = params
            .get("categories")
            .map(|c| {
                c.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        cfg.sorting = vec![SortingRule {
            name: params
                .get("rule_name")
                .cloned()
                .unwrap_or_else(|| "Draft Rule".into()),
            enabled: true,
            sort_type: draft_type,
            template: draft_tpl.clone(),
            categories: draft_cats,
            min_size_bytes: 0,
            multipart_label: String::new(),
        }];
    }

    let parsed = parse_media_name(sample_name);
    let sample_file = PathBuf::from(format!("{sample_name}.{ext}"));
    let plan = plan_file_sort(sample_name, category, &sample_file, size_bytes, &cfg);
    let matched_rule = plan.matched_rule.clone();
    let planned_path = Some(plan.relative_output_path.to_string_lossy().into_owned());
    let reason = if matched_rule.is_some() {
        String::new()
    } else if cfg.sorting.iter().all(|r| !r.enabled) {
        "No enabled sorting rules configured".into()
    } else if parsed.is_none() {
        "Could not extract movie/TV/date metadata from sample name".into()
    } else {
        "No enabled sorting rule matched both category, media type, and minimum size (or template produced an unsafe path)".into()
    };

    let parsed_json = parsed.map(|p| match p {
        ParsedMedia::Tv {
            show,
            season,
            episode,
            ep_title,
        } => json!({
            "type": "tv",
            "show": show,
            "season": season,
            "episode": episode,
            "ep_title": ep_title,
        }),
        ParsedMedia::Date {
            show,
            year,
            month,
            day,
        } => json!({
            "type": "date",
            "show": show,
            "year": year,
            "month": month,
            "day": day,
        }),
        ParsedMedia::Movie { title, year } => json!({
            "type": "movie",
            "title": title,
            "year": year,
        }),
    });

    (
        StatusCode::OK,
        json!({
            "status": true,
            "matched": matched_rule.is_some(),
            "matched_rule": matched_rule,
            "preview_path": planned_path,
            "reason": reason,
            "parsed": parsed_json,
        }),
    )
}

pub fn handle_set_notification(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    match handle_set_notification_inner(engine, params) {
        Ok(ch) => {
            engine.upsert_notification(ch.clone());
            (StatusCode::OK, json!({ "status": true, "name": ch.name }))
        }
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": msg }),
        ),
    }
}

pub fn handle_del_notification(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let name = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .unwrap_or("");
    let ok = engine.remove_notification(name);
    (StatusCode::OK, json!({ "status": ok }))
}

pub async fn handle_test_notification(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let use_saved = parse_bool_opt(params.get("use_saved")).unwrap_or(false);
    let ch = if use_saved {
        let name = params
            .get("name")
            .or_else(|| params.get("value"))
            .map(|s| s.trim())
            .unwrap_or("");
        let cfg = engine.config_snapshot();
        match cfg
            .notifications
            .into_iter()
            .find(|c| c.name.eq_ignore_ascii_case(name))
        {
            Some(found) => found,
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({ "status": false, "error": format!("Saved notification channel '{name}' not found") }),
                );
            }
        }
    } else {
        match parse_notification_channel_from_params(engine, params, true) {
            Ok(draft) => draft,
            Err(msg) => {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({ "status": false, "error": msg }),
                );
            }
        }
    };

    let mut rec = engine.test_notification(&ch).await;
    rec.error = rec.error.map(|e| redact_urls_in_text(&e));
    (
        StatusCode::OK,
        json!({
            "status": rec.success,
            "tested_source": if use_saved { "saved" } else { "draft" },
            "record": rec,
        }),
    )
}

pub fn handle_set_notification_inner(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> std::result::Result<NotificationChannel, String> {
    parse_notification_channel_from_params(engine, params, false)
}

fn parse_notification_channel_from_params(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
    for_test: bool,
) -> std::result::Result<NotificationChannel, String> {
    let name = params
        .get("name")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing notification channel 'name'".to_string())?;
    let cfg_snap = engine.config_snapshot();
    let existing = cfg_snap
        .notifications
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(name));

    let kind_str = params
        .get("kind")
        .or_else(|| params.get("type"))
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "webhook".into());

    let enabled = parse_bool_opt(params.get("enabled")).unwrap_or(true);
    let mut events: Vec<NotifyEvent> = Vec::new();
    if let Some(ev_str) = params.get("events") {
        for raw_tok in ev_str.split(',') {
            let tok = raw_tok.trim();
            if tok.is_empty() {
                continue;
            }
            match parse_notify_event(tok) {
                Some(ev) => events.push(ev),
                None => {
                    return Err(format!("Unknown notification event '{tok}'"));
                }
            }
        }
    }
    let categories: Vec<String> = params
        .get("categories")
        .map(|s| {
            s.split(',')
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let kind = match kind_str.as_str() {
        "smtp" | "email" => {
            let prev = existing.and_then(|c| match &c.kind {
                NotificationChannelKind::Smtp {
                    host,
                    port,
                    password,
                    tls_mode,
                    custom_ca_pem,
                    ..
                } => Some((host.clone(), *port, password.clone(), *tls_mode, custom_ca_pem.clone())),
                _ => None,
            });
            let host = params
                .get("host")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "SMTP host is required".to_string())?;
            let port = params
                .get("port")
                .and_then(|s| s.trim().parse::<u16>().ok())
                .unwrap_or(25);
            let tls_mode = match params
                .get("tls_mode")
                .map(|s| s.trim().to_ascii_lowercase())
                .as_deref()
            {
                Some("starttls") => SmtpTlsMode::StartTls,
                Some("implicit_tls") => SmtpTlsMode::ImplicitTls,
                _ => SmtpTlsMode::Plain,
            };
            let target_changed = for_test
                && prev.as_ref().is_some_and(|(ph, pp, _, pt, _)| {
                    !ph.trim().eq_ignore_ascii_case(host.trim()) || *pp != port || *pt != tls_mode
                });
            let username = params.get("username").cloned().unwrap_or_default();
            let password = if parse_bool_opt(params.get("clear_password")).unwrap_or(false) {
                String::new()
            } else if target_changed {
                match params.get("password") {
                    Some(pw) if pw == SECRET_MASK => {
                        return Err("Cannot reuse stored SMTP password when testing a different host, port, or TLS mode".into());
                    }
                    Some(pw) => pw.clone(),
                    None => String::new(),
                }
            } else {
                match params.get("password") {
                    Some(pw) if pw == SECRET_MASK || (pw.is_empty() && prev.is_some()) => {
                        prev.as_ref().map(|(_, _, p, _, _)| p.clone()).unwrap_or_default()
                    }
                    Some(pw) => pw.clone(),
                    None => prev.as_ref().map(|(_, _, p, _, _)| p.clone()).unwrap_or_default(),
                }
            };
            let from = params
                .get("from")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "nzbrush@localhost".into());
            let to: Vec<String> = params
                .get("to")
                .map(|s| {
                    s.split(',')
                        .map(|t| t.trim().to_string())
                        .filter(|t| !t.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            if to.is_empty() {
                return Err("SMTP recipient ('to') is required".into());
            }
            NotificationChannelKind::Smtp {
                host,
                port,
                username,
                password,
                from,
                to,
                template: params.get("template").cloned().filter(|s| !s.is_empty()),
                tls_mode,
                custom_ca_pem: prev.and_then(|(_, _, _, _, ca)| ca),
            }
        }
        "apprise" => {
            let prev_urls = existing
                .and_then(|c| match &c.kind {
                    NotificationChannelKind::Apprise { urls } => Some(urls.clone()),
                    _ => None,
                })
                .unwrap_or_default();
            let raw = params.get("urls").map(|s| s.trim()).unwrap_or("");
            let urls: Vec<String> = if raw.is_empty() {
                prev_urls
            } else {
                let submitted: Vec<String> = raw
                    .split(['\n', ','])
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                rehydrate_masked_url_list(&submitted, &prev_urls, for_test)?
            };
            if urls.is_empty() {
                return Err("At least one Apprise URL is required".into());
            }
            NotificationChannelKind::Apprise { urls }
        }
        "script" => {
            let script_name = params
                .get("script_name")
                .or_else(|| params.get("script"))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Notification script name is required".to_string())?;
            NotificationChannelKind::Script { script_name }
        }
        "desktop" => NotificationChannelKind::Desktop,
        _ => {
            let prev_url = existing.and_then(|c| match &c.kind {
                NotificationChannelKind::Webhook { url, .. } => Some(url.clone()),
                _ => None,
            });
            let raw_url = params.get("url").map(|s| s.trim()).unwrap_or("");
            let url = if raw_url.is_empty() {
                prev_url.unwrap_or_default()
            } else if raw_url.contains(SECRET_MASK) {
                rehydrate_masked_url(raw_url, prev_url.as_deref(), for_test)?
            } else {
                raw_url.to_string()
            };
            if url.is_empty() {
                return Err("Webhook URL is required".into());
            }
            NotificationChannelKind::Webhook {
                url,
                headers: HashMap::new(),
            }
        }
    };

    Ok(NotificationChannel {
        name: name.to_string(),
        enabled,
        kind,
        events,
        categories,
    })
}

fn parse_notify_event(tok: &str) -> Option<NotifyEvent> {
    match tok.to_ascii_lowercase().as_str() {
        "startup" => Some(NotifyEvent::Startup),
        "shutdown" => Some(NotifyEvent::Shutdown),
        "pause_resume" => Some(NotifyEvent::PauseResume),
        "download" | "nzb_added" => Some(NotifyEvent::NzbAdded),
        "pp" | "post_process_start" => Some(NotifyEvent::PostProcessStart),
        "complete" => Some(NotifyEvent::Complete),
        "failed" => Some(NotifyEvent::Failed),
        "queue_done" => Some(NotifyEvent::QueueDone),
        "new_login" | "login_failed" => Some(NotifyEvent::LoginFailed),
        "warning" => Some(NotifyEvent::Warning),
        "error" => Some(NotifyEvent::Error),
        "disk_full" => Some(NotifyEvent::DiskFull),
        "quota" | "quota_reached" => Some(NotifyEvent::QuotaReached),
        "other" => Some(NotifyEvent::Other),
        _ => None,
    }
}

pub fn handle_set_schedule(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let id = params
        .get("id")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("sched_{}", &Uuid::new_v4().simple().to_string()[..8]));
    let enabled = parse_bool_opt(params.get("enabled")).unwrap_or(true);
    let hour = params
        .get("hour")
        .and_then(|s| s.trim().parse::<u8>().ok())
        .filter(|&h| h <= 23)
        .unwrap_or(0);
    let minute = params
        .get("minute")
        .and_then(|s| s.trim().parse::<u8>().ok())
        .filter(|&m| m <= 59)
        .unwrap_or(0);
    let days: Vec<u8> = params
        .get("days")
        .map(|s| {
            s.split(',')
                .filter_map(|d| d.trim().parse::<u8>().ok())
                .filter(|&d| (1..=7).contains(&d))
                .collect()
        })
        .unwrap_or_default();
    let action_name = params
        .get("action")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let arg = params
        .get("arg")
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .unwrap_or("");
    let arg2 = params
        .get("arg2")
        .or_else(|| params.get("value2"))
        .map(|s| s.trim())
        .unwrap_or("");

    let action = match action_name.as_str() {
        "pause_download" | "pause" => ScheduleAction::PauseDownload,
        "resume_download" | "resume" => ScheduleAction::ResumeDownload,
        "pause_post_proc" | "pause_pp" => ScheduleAction::PausePostProc,
        "resume_post_proc" | "resume_pp" => ScheduleAction::ResumePostProc,
        "speed_limit" | "speedlimit" => {
            let bps = arg.parse::<u64>().unwrap_or(0);
            ScheduleAction::SpeedLimit { bps }
        }
        "enable_server" => ScheduleAction::EnableServer {
            server: arg.to_string(),
        },
        "disable_server" => ScheduleAction::DisableServer {
            server: arg.to_string(),
        },
        "pause_category" => ScheduleAction::PauseCategory {
            category: arg.to_string(),
        },
        "resume_category" => ScheduleAction::ResumeCategory {
            category: arg.to_string(),
        },
        "set_priority" => {
            let prio = arg2
                .parse::<i32>()
                .ok()
                .and_then(Priority::from_i32)
                .unwrap_or(Priority::Normal);
            ScheduleAction::SetPriority {
                category: arg.to_string(),
                priority: prio,
            }
        }
        "scan_watch_dir" => ScheduleAction::ScanWatchDir,
        "read_rss" => ScheduleAction::ReadRss,
        "backup" => ScheduleAction::Backup,
        "purge_history" => ScheduleAction::PurgeHistory,
        "reset_quota" => ScheduleAction::ResetQuota,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                json!({ "status": false, "error": format!("Unknown schedule action '{action_name}'") }),
            );
        }
    };

    let item = ScheduleItem {
        id,
        enabled,
        days,
        hour,
        minute,
        priority: params
            .get("priority")
            .and_then(|s| s.trim().parse::<i32>().ok())
            .unwrap_or(0),
        action,
    };
    engine.upsert_schedule(item.clone());
    (StatusCode::OK, json!({ "status": true, "schedule": item }))
}

pub fn handle_del_schedule(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let id = params
        .get("id")
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .unwrap_or("");
    let ok = engine.remove_schedule(id);
    (StatusCode::OK, json!({ "status": ok }))
}

pub fn handle_set_rss(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    match parse_rss_feed_from_params(engine, params, false) {
        Ok(feed) => {
            engine.upsert_rss_feed(feed.clone());
            (
                StatusCode::OK,
                json!({
                    "status": true,
                    "feed": {
                        "name": feed.name,
                        "uri": redact_url_secrets(&feed.uri),
                        "uris": feed.uris.iter().map(|u| redact_url_secrets(u)).collect::<Vec<_>>(),
                        "enabled": feed.enabled,
                        "is_cart": feed.is_cart,
                        "allow_duplicates": feed.allow_duplicates,
                        "filters": feed.filters,
                    }
                }),
            )
        }
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": msg }),
        ),
    }
}

pub fn handle_del_rss(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let name = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .unwrap_or("");
    let ok = engine.remove_rss_feed(name);
    (StatusCode::OK, json!({ "status": ok }))
}

pub async fn handle_rss_preview(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let feed = if params.contains_key("uri")
        || params.contains_key("uris")
        || params.contains_key("filters_json")
    {
        match parse_rss_feed_from_params(engine, params, true) {
            Ok(f) => f,
            Err(msg) => {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({ "status": false, "error": msg }),
                );
            }
        }
    } else {
        let name = params
            .get("name")
            .or_else(|| params.get("value"))
            .map(|s| s.trim())
            .unwrap_or("");
        let cfg = engine.config_snapshot();
        match cfg
            .rss_feeds
            .into_iter()
            .find(|f| f.name.eq_ignore_ascii_case(name))
        {
            Some(f) => f,
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({ "status": false, "error": format!("RSS feed '{name}' not found") }),
                );
            }
        }
    };

    match engine.preview_rss_feed(&feed).await {
        Ok(mut report) => {
            report.url_errors = report
                .url_errors
                .into_iter()
                .map(|(u, e)| (redact_url_secrets(&u), redact_urls_in_text(&e)))
                .collect();
            (StatusCode::OK, json!({ "status": true, "preview": report }))
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "status": false, "error": redact_urls_in_text(&e.to_string()) }),
        ),
    }
}

pub async fn handle_rss_read(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
    force_download: bool,
) -> (StatusCode, Value) {
    let name = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .unwrap_or("");
    if name.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing RSS feed 'name'" }),
        );
    }
    match engine.poll_single_rss_feed(name, force_download).await {
        Ok(mut rep) => {
            rep.feeds_failed = rep
                .feeds_failed
                .into_iter()
                .map(|(n, e)| (n, redact_urls_in_text(&e)))
                .collect();
            rep.warnings = rep
                .warnings
                .into_iter()
                .map(|w| redact_urls_in_text(&w))
                .collect();
            (StatusCode::OK, json!({ "status": true, "report": rep }))
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": redact_urls_in_text(&e.to_string()) }),
        ),
    }
}

pub fn handle_rss_clear_downloaded(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let name = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .unwrap_or("");
    match engine.clear_rss_feed_history(name) {
        Ok(cleared) => (
            StatusCode::OK,
            json!({ "status": true, "feed": name, "cleared": cleared }),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "status": false, "error": e.to_string() }),
        ),
    }
}

pub fn handle_rss_items(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let name = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .unwrap_or("");
    match engine.store.list_rss_items(name) {
        Ok(items) => {
            let safe: Vec<Value> = items
                .into_iter()
                .map(|it| {
                    json!({
                        "feed_name": it.feed_name,
                        "guid": it.guid,
                        "title": it.title,
                        "url": redact_url_secrets(&it.url),
                        "pub_date": it.pub_date,
                        "size_bytes": it.size_bytes,
                        "category": it.category,
                        "status": it.status,
                        "nzo_id": it.nzo_id,
                    })
                })
                .collect();
            (StatusCode::OK, json!({ "status": true, "items": safe }))
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "status": false, "error": e.to_string() }),
        ),
    }
}

fn parse_rss_feed_from_params(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
    for_test: bool,
) -> std::result::Result<RssFeedConfig, String> {
    let name = params
        .get("name")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing RSS feed 'name'".to_string())?;
    let cfg_snap = engine.config_snapshot();
    let existing = cfg_snap
        .rss_feeds
        .iter()
        .find(|f| f.name.eq_ignore_ascii_case(name));
    let prev_uris: Vec<String> = existing.map(|f| f.effective_uris()).unwrap_or_default();

    let raw_uris = params
        .get("uris")
        .or_else(|| params.get("uri"))
        .map(|s| s.trim())
        .unwrap_or("");
    let mut url_list: Vec<String> = if raw_uris.is_empty() {
        prev_uris
    } else {
        let submitted: Vec<String> = raw_uris
            .split('\n')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        rehydrate_masked_url_list(&submitted, &prev_uris, for_test)?
    };
    if url_list.is_empty() {
        return Err("At least one RSS feed URL is required".into());
    }
    let primary_uri = url_list.remove(0);

    let filters: Vec<RssFilterRule> = if let Some(fj) = params.get("filters_json") {
        if fj.trim().is_empty() {
            Vec::new()
        } else {
            let parsed: Vec<Value> =
                serde_json::from_str(fj).map_err(|e| format!("Invalid filters_json: {e}"))?;
            let mut rules = Vec::with_capacity(parsed.len());
            for v in &parsed {
                rules.push(parse_rss_filter_value(v)?);
            }
            rules
        }
    } else {
        existing.map(|f| f.filters.clone()).unwrap_or_default()
    };

    Ok(RssFeedConfig {
        name: name.to_string(),
        uri: primary_uri,
        uris: url_list,
        enabled: parse_bool_opt(params.get("enabled"))
            .unwrap_or_else(|| existing.map(|f| f.enabled).unwrap_or(true)),
        category: params
            .get("category")
            .or_else(|| params.get("cat"))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s != "*")
            .or_else(|| {
                if params.contains_key("category") || params.contains_key("cat") {
                    None
                } else {
                    existing.and_then(|f| f.category.clone())
                }
            }),
        pp: params
            .get("pp")
            .and_then(|s| s.trim().parse::<i32>().ok())
            .and_then(PostProcessLevel::from_i32)
            .or_else(|| {
                if params.contains_key("pp") {
                    None
                } else {
                    existing.and_then(|f| f.pp)
                }
            }),
        script: params
            .get("script")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none") && !s.eq_ignore_ascii_case("default"))
            .or_else(|| {
                if params.contains_key("script") {
                    None
                } else {
                    existing.and_then(|f| f.script.clone())
                }
            }),
        priority: params
            .get("priority")
            .and_then(|s| s.trim().parse::<i32>().ok())
            .and_then(Priority::from_i32)
            .or_else(|| {
                if params.contains_key("priority") {
                    None
                } else {
                    existing.and_then(|f| f.priority)
                }
            }),
        filters,
        is_cart: parse_bool_opt(params.get("is_cart"))
            .unwrap_or_else(|| existing.map(|f| f.is_cart).unwrap_or(false)),
        allow_duplicates: parse_bool_opt(params.get("allow_duplicates"))
            .unwrap_or_else(|| existing.map(|f| f.allow_duplicates).unwrap_or(false)),
    })
}

fn parse_rss_filter_value(v: &Value) -> std::result::Result<RssFilterRule, String> {
    let action_s = v
        .get("action")
        .and_then(|x| x.as_str())
        .ok_or_else(|| "RSS filter rule missing string 'action'".to_string())?
        .trim()
        .to_ascii_lowercase();
    let action = match action_s.as_str() {
        "accept" => RssFilterAction::Accept,
        "reject" => RssFilterAction::Reject,
        "requires" => RssFilterAction::Requires,
        "requires_cat" => RssFilterAction::RequiresCat,
        "min_size" => RssFilterAction::MinSize,
        "max_size" => RssFilterAction::MaxSize,
        "max_age" => RssFilterAction::MaxAge,
        "from_season_episode" => RssFilterAction::FromSeasonEpisode,
        _ => {
            return Err(format!(
                "Unknown RSS filter action '{action_s}' (expected accept, reject, requires, requires_cat, min_size, max_size, max_age, or from_season_episode)"
            ));
        }
    };
    let pattern = v
        .get("pattern")
        .and_then(|x| x.as_str())
        .ok_or_else(|| "RSS filter rule missing string 'pattern'".to_string())?
        .to_string();
    Ok(RssFilterRule {
        action,
        pattern,
        category: v
            .get("category")
            .and_then(|x| x.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s != "*"),
        pp: v
            .get("pp")
            .and_then(|x| x.as_i64())
            .and_then(|n| PostProcessLevel::from_i32(n as i32)),
        script: v
            .get("script")
            .and_then(|x| x.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        priority: v
            .get("priority")
            .and_then(|x| x.as_i64())
            .and_then(|n| Priority::from_i32(n as i32)),
        enabled: v.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true),
    })
}

pub fn handle_set_indexer(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    match parse_indexer_from_params(engine, params, false) {
        Ok(idx) => {
            engine.upsert_indexer(idx.clone());
            (
                StatusCode::OK,
                json!({
                    "status": true,
                    "indexer": {
                        "name": idx.name,
                        "url": redact_url_secrets(&idx.url),
                        "api_key": mask_secret(&idx.api_key),
                        "enabled": idx.enabled,
                        "categories": idx.categories,
                    }
                }),
            )
        }
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": msg }),
        ),
    }
}

pub fn handle_del_indexer(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let name = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .unwrap_or("");
    let ok = engine.remove_indexer(name);
    (StatusCode::OK, json!({ "status": ok }))
}

pub async fn handle_test_indexer(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let idx = match parse_indexer_from_params(engine, params, true) {
        Ok(i) => i,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                json!({ "status": false, "error": msg }),
            );
        }
    };
    match engine.test_indexer_config(&idx).await {
        Ok((count, latency_ms)) => (
            StatusCode::OK,
            json!({
                "status": true,
                "items_found": count,
                "latency_ms": latency_ms,
                "message": format!("Indexer '{}' reachable ({count} sample items in {latency_ms} ms)", idx.name),
            }),
        ),
        Err(err) => (
            StatusCode::OK,
            json!({
                "status": false,
                "error": redact_urls_in_text(&err),
            }),
        ),
    }
}

fn parse_indexer_from_params(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
    for_test: bool,
) -> std::result::Result<IndexerConfig, String> {
    let name = params
        .get("name")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing indexer 'name'".to_string())?;
    let cfg_snap = engine.config_snapshot();
    let existing = cfg_snap
        .indexers
        .iter()
        .find(|i| i.name.eq_ignore_ascii_case(name));
    let raw_url = params.get("url").map(|s| s.trim()).unwrap_or("");
    let url = if raw_url.is_empty() {
        existing.map(|i| i.url.clone()).unwrap_or_default()
    } else if raw_url.contains(SECRET_MASK) {
        rehydrate_masked_url(raw_url, existing.map(|i| i.url.as_str()), for_test)?
    } else {
        raw_url.to_string()
    };
    if url.is_empty() {
        return Err("Indexer URL is required".into());
    }

    let url_target_changed = for_test
        && existing.is_some_and(|ex| url_target_identity(&url) != url_target_identity(&ex.url));

    let api_key = if parse_bool_opt(params.get("clear_api_key")).unwrap_or(false) {
        String::new()
    } else if url_target_changed {
        match params.get("api_key").or_else(|| params.get("key")) {
            Some(k) if k == SECRET_MASK => {
                return Err(
                    "Cannot reuse stored indexer API key when testing a different URL; provide explicit api_key"
                        .into(),
                );
            }
            Some(k) => k.trim().to_string(),
            None => String::new(),
        }
    } else {
        match params.get("api_key").or_else(|| params.get("key")) {
            Some(k) if k == SECRET_MASK || (k.is_empty() && existing.is_some()) => {
                existing.map(|i| i.api_key.clone()).unwrap_or_default()
            }
            Some(k) => k.trim().to_string(),
            None => existing.map(|i| i.api_key.clone()).unwrap_or_default(),
        }
    };
    let enabled = parse_bool_opt(params.get("enabled"))
        .unwrap_or_else(|| existing.map(|i| i.enabled).unwrap_or(true));
    let categories: Vec<String> = params
        .get("categories")
        .map(|s| {
            s.split(',')
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty())
                .collect()
        })
        .unwrap_or_else(|| existing.map(|i| i.categories.clone()).unwrap_or_default());

    Ok(IndexerConfig {
        name: name.to_string(),
        url,
        api_key,
        enabled,
        categories,
    })
}

pub fn handle_set_proxy(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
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

pub fn proxy_to_safe_json(proxy: &ProxyConfig) -> Value {
    json!({
        "socks5_url": proxy.socks5_url.as_deref().map(redact_url_secrets),
        "http_proxy": proxy.http_proxy.as_deref().map(redact_url_secrets),
        "https_proxy": proxy.https_proxy.as_deref().map(redact_url_secrets),
        "no_proxy": proxy.no_proxy,
        "nntp_over_http_connect": proxy.nntp_over_http_connect,
    })
}

pub fn handle_proxy_explain(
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
    (StatusCode::OK, json!({ "status": true, "proxy": explained }))
}

pub async fn handle_proxy_test(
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
pub fn handle_special_meta(cfg: &Config) -> (StatusCode, Value) {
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

pub fn handle_reset_special(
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
        "article_cache_limit_bytes" => cfg.article_cache_limit_bytes = def.article_cache_limit_bytes,
        "max_inflight_articles" => cfg.max_inflight_articles = def.max_inflight_articles,
        "max_open_file_handles" => cfg.max_open_file_handles = def.max_open_file_handles,
        "par2_streaming_verify" => cfg.par2_streaming_verify = def.par2_streaming_verify,
        "par2_full_md5_verify" => cfg.par2_full_md5_verify = def.par2_full_md5_verify,
        "par2_inplace" => cfg.par2_inplace = def.par2_inplace,
        "par2_threads" => cfg.par2_threads = def.par2_threads,
        "par2_memory_mb" => cfg.par2_memory_mb = def.par2_memory_mb,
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
        _ => ok = false,
    });
    if ok {
        (StatusCode::OK, json!({ "status": true, "key": key }))
    } else {
        (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": format!("Unknown special key '{key}'") }),
        )
    }
}

/// Browse directories strictly within the server's configured allowed root directories.
pub fn handle_browse_dir(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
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
pub fn handle_backup_config(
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
    let dest = match resolve_path_within_roots(&raw_dest, std::slice::from_ref(&cfg.admin_dir), false) {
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
pub fn validate_backup_destination(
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

    let live_db = norm(engine.store.db_path());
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
        let canon_admin = std::fs::canonicalize(&cfg.admin_dir).unwrap_or_else(|_| cfg.admin_dir.clone());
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
pub fn handle_restore_config(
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
    let src = match resolve_path_within_roots(&raw_src, std::slice::from_ref(&cfg.admin_dir), true) {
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
            let web_creds_changed = loaded.web_username != cfg.web_username
                || loaded.web_password != cfg.web_password;
            let restart_needed = loaded.host != cfg.host
                || loaded.port != cfg.port
                || loaded.url_base != cfg.url_base;
            engine.update_config(|c| *c = loaded);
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

/// Normalize a URL to `(scheme, host, effective_port, path)` for comparing whether a test request
/// changed the destination away from a previously stored endpoint.
pub fn url_target_identity(raw: &str) -> String {
    if let Ok(u) = url::Url::parse(raw.trim()) {
        let scheme = u.scheme().to_ascii_lowercase();
        let host = u.host_str().unwrap_or("").to_ascii_lowercase();
        let port = u.port_or_known_default().unwrap_or(0);
        let path = u.path().trim_end_matches('/');
        format!("{scheme}://{host}:{port}{path}")
    } else {
        raw.trim().to_ascii_lowercase()
    }
}

/// Rehydrate masked secret placeholders (`SECRET_MASK`) inside a submitted URL using the
/// previously stored URL's userinfo password and/or sensitive query parameter values.
///
/// When `for_test` is true, refuses to rehydrate secrets into a URL targeting a different
/// scheme/host/port/path than `existing` (preventing credential exfiltration during draft tests).
pub fn rehydrate_masked_url(
    submitted: &str,
    existing: Option<&str>,
    for_test: bool,
) -> std::result::Result<String, String> {
    let sub = submitted.trim();
    if !sub.contains(SECRET_MASK) {
        return Ok(sub.to_string());
    }
    let Some(ex) = existing.map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        return Err(
            "Masked secret placeholder cannot be used without an existing stored URL; enter the full URL"
                .into(),
        );
    };
    if sub == SECRET_MASK {
        return Ok(ex.to_string());
    }
    if redact_url_secrets(ex) == sub {
        return Ok(ex.to_string());
    }

    let mut sub_url = url::Url::parse(sub)
        .map_err(|_| "Invalid URL containing masked secret placeholder; enter the full URL".to_string())?;
    let ex_url = url::Url::parse(ex)
        .map_err(|_| "Stored URL cannot be parsed to restore masked secret; enter the full URL".to_string())?;

    if for_test && url_target_identity(sub) != url_target_identity(ex) {
        return Err(
            "Cannot reuse stored URL credentials when testing a different host, port, or path; provide the full URL"
                .into(),
        );
    }

    if sub_url.password() == Some(SECRET_MASK) {
        match ex_url.password() {
            Some(real_pw) if !real_pw.is_empty() => {
                let _ = sub_url.set_password(Some(real_pw));
            }
            _ => {
                return Err("No stored password available to restore masked URL password".into());
            }
        }
    }

    if sub_url.query().map(|q| q.contains(SECRET_MASK)).unwrap_or(false) {
        let mut stored_q: HashMap<String, Vec<String>> = HashMap::new();
        for (k, v) in ex_url.query_pairs() {
            stored_q
                .entry(k.to_ascii_lowercase())
                .or_default()
                .push(v.into_owned());
        }
        let mut used_idx: HashMap<String, usize> = HashMap::new();
        let pairs: Vec<(String, String)> = sub_url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let mut rebuilt: Vec<(String, String)> = Vec::with_capacity(pairs.len());
        for (k, v) in pairs {
            if v == SECRET_MASK {
                let kl = k.to_ascii_lowercase();
                let idx = used_idx.entry(kl.clone()).or_insert(0);
                let real_val = stored_q
                    .get(&kl)
                    .and_then(|vals| vals.get(*idx).or_else(|| vals.first()))
                    .cloned();
                *idx += 1;
                match real_val {
                    Some(rv) => rebuilt.push((k, rv)),
                    None => {
                        return Err(format!(
                            "No stored secret found for query parameter '{k}'; enter the full URL"
                        ));
                    }
                }
            } else {
                rebuilt.push((k, v));
            }
        }
        {
            let mut qp = sub_url.query_pairs_mut();
            qp.clear();
            for (k, v) in &rebuilt {
                qp.append_pair(k, v);
            }
        }
    }

    let result = sub_url.to_string();
    if result.contains(SECRET_MASK) {
        return Err(
            "Unable to resolve masked secret placeholder in URL; enter the full URL without masks"
                .into(),
        );
    }
    Ok(result)
}

/// Rehydrate a list of submitted URLs line-by-line against previously stored URLs so users can
/// append new URLs or edit non-secret parts without losing stored secrets or silently dropping lines.
pub fn rehydrate_masked_url_list(
    submitted: &[String],
    existing: &[String],
    for_test: bool,
) -> std::result::Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(submitted.len());
    for (idx, line) in submitted.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !trimmed.contains(SECRET_MASK) {
            out.push(trimmed.to_string());
            continue;
        }
        if let Some(exact) = existing.iter().find(|ex| redact_url_secrets(ex) == trimmed) {
            out.push(exact.clone());
            continue;
        }
        if let Some(same_pos) = existing.get(idx) {
            if let Ok(rehydrated) = rehydrate_masked_url(trimmed, Some(same_pos), for_test) {
                out.push(rehydrated);
                continue;
            }
        }
        let mut matched = None;
        for ex in existing {
            if let Ok(rehydrated) = rehydrate_masked_url(trimmed, Some(ex), for_test) {
                matched = Some(rehydrated);
                break;
            }
        }
        match matched {
            Some(m) => out.push(m),
            None => {
                return Err(format!(
                    "Unable to restore masked secret for URL on line {}; enter the full URL",
                    idx + 1
                ));
            }
        }
    }
    Ok(out)
}

/// Resolve and validate that `raw_path` resides strictly within one of `roots`.
/// Rejects `..` components, symlink escapes, and paths outside the allowed roots.
pub fn resolve_path_within_roots(
    raw_path: &Path,
    roots: &[PathBuf],
    must_exist: bool,
) -> std::result::Result<PathBuf, String> {
    use std::path::Component;
    if raw_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("Path traversal ('..') is not allowed".into());
    }
    let canon_roots: Vec<PathBuf> = roots
        .iter()
        .filter_map(|r| std::fs::canonicalize(r).ok())
        .collect();
    if canon_roots.is_empty() {
        return Err("No valid allowed root directories configured".into());
    }

    if must_exist {
        let canon = std::fs::canonicalize(raw_path)
            .map_err(|_| format!("Path '{}' does not exist", raw_path.display()))?;
        if canon_roots.iter().any(|r| canon.starts_with(r)) {
            Ok(canon)
        } else {
            Err(format!(
                "Path '{}' is outside allowed root directories",
                raw_path.display()
            ))
        }
    } else {
        let fname = raw_path
            .file_name()
            .filter(|n| *n != "." && *n != "..")
            .ok_or_else(|| "Target path must include a valid file name".to_string())?;
        let parent = raw_path
            .parent()
            .ok_or_else(|| "Target path must include a parent directory".to_string())?;
        let canon_parent = std::fs::canonicalize(parent).map_err(|_| {
            format!(
                "Parent directory '{}' does not exist",
                parent.display()
            )
        })?;
        if !canon_roots.iter().any(|r| canon_parent.starts_with(r)) {
            return Err(format!(
                "Path '{}' is outside allowed root directories",
                raw_path.display()
            ));
        }
        let target = canon_parent.join(fname);
        if let Ok(meta) = std::fs::symlink_metadata(&target) {
            if meta.file_type().is_symlink() {
                return Err("Refusing to write through a symbolic link".into());
            }
        }
        Ok(target)
    }
}

/// Restrict file permissions to owner read/write (`0o600`) on Unix systems.
pub fn set_private_file_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Load/save optional global UI preferences JSON stored in `admin_dir/ui_prefs.json`.
pub fn handle_get_ui_prefs(engine: &NzbEngine) -> (StatusCode, Value) {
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

pub fn handle_set_ui_prefs(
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
    match std::fs::write(&path, serde_json::to_string_pretty(&parsed).unwrap_or_default()) {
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

pub fn parse_bool_opt(val: Option<&String>) -> Option<bool> {
    match val?.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

pub fn parse_ip_version(val: &str) -> IpVersion {
    match val.trim().to_ascii_lowercase().as_str() {
        "v4" | "v4_only" | "ipv4" => IpVersion::V4Only,
        "v6" | "v6_only" | "ipv6" => IpVersion::V6Only,
        _ => IpVersion::Auto,
    }
}
