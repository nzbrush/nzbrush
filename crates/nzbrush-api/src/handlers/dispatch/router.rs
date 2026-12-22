use super::auth_log::{auth_error_response, emit_api_audit_log};
use crate::auth::{
    auth_failure_status, authorize_api_action, authorize_api_call, evaluate_key,
    extract_provided_key, has_usable_credentials, is_config_pause, is_session_readonly_mode,
    resolve_client_access, resolve_session_scope, verify_session_csrf, ClientAccess, KeyScope,
    NO_CREDENTIALS_CONFIGURED_MSG,
};
use crate::format::format_api_response;
use crate::handlers::backups;
use crate::handlers::config::{
    handle_del_category, handle_del_config, handle_del_server, handle_get_config,
    handle_set_category, handle_set_config, handle_set_server, handle_settings_schema,
    list_scripts,
};
use crate::handlers::formatting::{
    parse_log_level_param, parse_pause_duration_secs, API_VERSION, MAX_PAUSE_SECS,
};
use crate::handlers::history::{
    self, handle_cancel_pp, handle_history, handle_retry, handle_scriptlog, handle_warnings,
};
use crate::handlers::queue::{handle_get_files, handle_move_nzf_bulk, handle_queue, handle_switch};
use crate::handlers::search::{
    handle_addurl_download_token, handle_indexer_caps, handle_nzbsearch, handle_search_indexers,
    NZBSEARCH_TOKEN_PREFIX,
};
use crate::handlers::status::{handle_server_stats, handle_status, handle_telemetry_history};
use crate::handlers::upload::{
    handle_addfile, handle_addlocalfile, handle_addurl, AsyncStagedUploadFile,
};
use crate::web_api::{self, run_blocking_api};
use crate::ApiState;
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use nzbrush_core::config::{redact_url_secrets, redact_urls_in_text, Config};
use nzbrush_engine::engine::LogQuery;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Instant;

fn is_multipart_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.trim()
                .to_ascii_lowercase()
                .starts_with("multipart/form-data")
        })
        .unwrap_or(false)
}

pub(super) async fn dispatch_api(
    state: ApiState,
    peer: Option<SocketAddr>,
    headers: HeaderMap,
    params: HashMap<String, String>,
    uploaded: Option<(String, Vec<u8>)>,
    staged_backup: Option<(String, AsyncStagedUploadFile)>,
    is_post: bool,
) -> Response {
    let req_start = Instant::now();
    let engine = state.engine.clone();
    let output_fmt = params
        .get("output")
        .cloned()
        .unwrap_or_else(|| "json".to_string());
    let mode = params
        .get("mode")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let auth_epoch = engine.auth_epoch();
    let cfg = engine.config_snapshot();
    let api_logging = cfg.logging.api_logging;
    let client = resolve_client_access(&cfg, peer, &headers);
    let provided_key = extract_provided_key(&params, &headers);
    let key_scope = evaluate_key(&cfg, provided_key);
    let session_info = if key_scope == KeyScope::None {
        resolve_session_scope(&state, &cfg, &headers)
    } else {
        None
    };
    let (session_user, session_csrf) = match session_info {
        Some((u, c)) => (Some(u), Some(c)),
        None => (None, None),
    };
    let (scope, auth_via) = if session_user.is_some() {
        (KeyScope::ApiKey, "session")
    } else {
        match key_scope {
            KeyScope::ApiKey => (KeyScope::ApiKey, "apikey"),
            KeyScope::Scoped(_) => (key_scope, "client"),
            KeyScope::NzbKey => (KeyScope::NzbKey, "nzbkey"),
            KeyScope::Invalid => (KeyScope::Invalid, "invalid"),
            KeyScope::None => (KeyScope::None, "none"),
        }
    };

    if mode == "login" {
        if !is_post {
            emit_api_audit_log(
                api_logging,
                &mode,
                StatusCode::METHOD_NOT_ALLOWED,
                req_start,
            );
            return auth_error_response(
                cfg.api_warnings.then_some(&engine),
                &params,
                &client,
                StatusCode::METHOD_NOT_ALLOWED,
                "Web login requires HTTP POST",
            );
        }
        let (st, payload, cookie) = tokio::task::spawn_blocking(move || {
            web_api::handle_login(&state, &params, &headers, &client)
        })
        .await
        .unwrap_or_else(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"status":false,"error":"Session operation failed"}),
                None,
            )
        });
        emit_api_audit_log(api_logging, &mode, st, req_start);
        let resp = format_api_response(st, &output_fmt, payload);
        return web_api::attach_set_cookie(resp, cookie);
    }
    if mode == "logout" {
        if let Some(ref csrf_tok) = session_csrf {
            if !is_post {
                emit_api_audit_log(
                    api_logging,
                    &mode,
                    StatusCode::METHOD_NOT_ALLOWED,
                    req_start,
                );
                return auth_error_response(
                    cfg.api_warnings.then_some(&engine),
                    &params,
                    &client,
                    StatusCode::METHOD_NOT_ALLOWED,
                    "Session logout requires HTTP POST",
                );
            }
            if let Err(msg) = verify_session_csrf(&headers, csrf_tok, client.peer_is_trusted_proxy)
            {
                emit_api_audit_log(api_logging, &mode, StatusCode::FORBIDDEN, req_start);
                return auth_error_response(
                    cfg.api_warnings.then_some(&engine),
                    &params,
                    &client,
                    StatusCode::FORBIDDEN,
                    msg,
                );
            }
        }
        let (st, payload, cookie) =
            tokio::task::spawn_blocking(move || web_api::handle_logout(&state, &headers, &client))
                .await
                .unwrap_or_else(|_| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        json!({"status":false,"error":"Session operation failed"}),
                        None,
                    )
                });
        emit_api_audit_log(api_logging, &mode, st, req_start);
        let resp = format_api_response(st, &output_fmt, payload);
        return web_api::attach_set_cookie(resp, cookie);
    }

    // Enforce method + CSRF protection for cookie-authenticated web sessions on all non-readonly modes.
    if auth_via == "session" && !is_session_readonly_mode(&mode, &params) {
        if !is_post {
            emit_api_audit_log(
                api_logging,
                &mode,
                StatusCode::METHOD_NOT_ALLOWED,
                req_start,
            );
            return auth_error_response(
                cfg.api_warnings.then_some(&engine),
                &params,
                &client,
                StatusCode::METHOD_NOT_ALLOWED,
                "Session-authenticated state-changing requests require HTTP POST",
            );
        }
        let csrf_tok = session_csrf.as_deref().unwrap_or("");
        if let Err(msg) = verify_session_csrf(&headers, csrf_tok, client.peer_is_trusted_proxy) {
            emit_api_audit_log(api_logging, &mode, StatusCode::FORBIDDEN, req_start);
            return auth_error_response(
                cfg.api_warnings.then_some(&engine),
                &params,
                &client,
                StatusCode::FORBIDDEN,
                msg,
            );
        }
    }

    let action_name = params.get("name").map(String::as_str);
    if let Err(err_msg) = authorize_api_action(&cfg, &mode, action_name, scope, &client) {
        let code = if !has_usable_credentials(&cfg) {
            StatusCode::UNAUTHORIZED
        } else {
            auth_failure_status(scope)
        };
        emit_api_audit_log(api_logging, &mode, code, req_start);
        return auth_error_response(
            cfg.api_warnings.then_some(&engine),
            &params,
            &client,
            code,
            err_msg,
        );
    }

    let file_edit = mode == "queue"
        && params.get("name").is_some_and(|name| {
            matches!(
                name.to_ascii_lowercase().as_str(),
                "pause_nzf" | "resume_nzf" | "retry_nzf"
            )
        });
    if !is_post
        && (file_edit
            || matches!(
                mode.as_str(),
                "create_client"
                    | "update_client"
                    | "revoke_client"
                    | "reshape_queue"
                    | "nntp_benchmark"
                    | "migrate_preview"
                    | "migrate_apply"
                    | "preflight_https"
                    | "set_https"
                    | "reload_https"
            ))
    {
        emit_api_audit_log(
            api_logging,
            &mode,
            StatusCode::METHOD_NOT_ALLOWED,
            req_start,
        );
        return auth_error_response(
            cfg.api_warnings.then_some(&engine),
            &params,
            &client,
            StatusCode::METHOD_NOT_ALLOWED,
            if mode.ends_with("_client") {
                "Client changes require HTTP POST"
            } else if mode == "nntp_benchmark" {
                "NNTP benchmarks require HTTP POST"
            } else if file_edit || mode == "reshape_queue" {
                "Queue changes require HTTP POST"
            } else if mode.starts_with("migrate_") {
                "Migration endpoints require HTTP POST"
            } else {
                "HTTPS settings require HTTP POST"
            },
        );
    }

    if matches!(
        mode.as_str(),
        "run_auto_backup"
            | "download_auto_backup"
            | "restore_auto_backup"
            | "restore_uploaded_backup"
            | "preview_backup_restore"
            | "network_selftest"
            | "release_metadata"
            | "sqlite_maintenance"
    ) {
        if !is_post {
            emit_api_audit_log(
                api_logging,
                &mode,
                StatusCode::METHOD_NOT_ALLOWED,
                req_start,
            );
            let err_msg = if mode == "release_metadata" {
                "Release metadata requires HTTP POST"
            } else if mode == "network_selftest" {
                "Network diagnostics require HTTP POST"
            } else if mode == "sqlite_maintenance" {
                "SQLite maintenance actions require HTTP POST"
            } else {
                "Auto-backup actions require HTTP POST"
            };
            return auth_error_response(
                cfg.api_warnings.then_some(&engine),
                &params,
                &client,
                StatusCode::METHOD_NOT_ALLOWED,
                err_msg,
            );
        }
        if mode == "download_auto_backup" {
            let response = backups::download_auto_backup(
                engine,
                params.get("value").cloned().unwrap_or_default(),
                &output_fmt,
            )
            .await;
            emit_api_audit_log(api_logging, &mode, response.status(), req_start);
            return response;
        }
    }

    if matches!(mode.as_str(), "addurl" | "addfile" | "addlocalfile")
        && (params
            .get("dupemode")
            .is_some_and(|m| nzbrush_core::config::DupeMode::parse(m).is_none())
            || params
                .get("dupekey")
                .is_some_and(|s| s.len() > 256 || s.chars().any(char::is_control))
            || params.get("dupescore").is_some_and(|s| {
                s.parse::<i32>().is_err()
                    || params.get("dupekey").is_none_or(|k| k.trim().is_empty())
            }))
    {
        return format_api_response(
            StatusCode::BAD_REQUEST,
            &output_fmt,
            json!({"status":false,"error":"Invalid candidate group or score"}),
        );
    }
    if matches!(
        mode.as_str(),
        "history_rerun" | "history_export_nzb" | "mark_bad"
    ) {
        if !is_post {
            emit_api_audit_log(
                api_logging,
                &mode,
                StatusCode::METHOD_NOT_ALLOWED,
                req_start,
            );
            return auth_error_response(
                cfg.api_warnings.then_some(&engine),
                &params,
                &client,
                StatusCode::METHOD_NOT_ALLOWED,
                "History NZB actions require HTTP POST",
            );
        }
        if mode == "history_export_nzb" {
            let response = history::export_nzb(
                engine,
                params.get("value").cloned().unwrap_or_default(),
                &output_fmt,
            )
            .await;
            emit_api_audit_log(api_logging, &mode, response.status(), req_start);
            return response;
        }
    }

    if mode == "search_indexers" && output_fmt == "ndjson" {
        let response = crate::handlers::search::stream_search(state, cfg, params, auth_epoch);
        emit_api_audit_log(api_logging, &mode, response.status(), req_start);
        return response;
    }

    let renewal = if auth_via == "session" {
        web_api::refresh_cookie(&state, &cfg, &headers, &client, mode == "auth").await
    } else {
        None
    };
    let caller = ApiCaller {
        scope,
        auth_via,
        session_user,
        session_csrf,
        client,
        headers,
    };
    let version_request = mode == "version";
    let audit_mode = api_logging.then(|| mode.clone());
    let (status, mut payload) =
        route_api_mode_inner(state, cfg, mode, params, uploaded, staged_backup, caller).await;
    if matches!(scope, KeyScope::Scoped(_)) {
        project_client_response(&mut payload);
    }
    if let Some(ref logged_mode) = audit_mode {
        emit_api_audit_log(true, logged_mode, status, req_start);
    }
    let mut response = format_api_response(status, &output_fmt, payload);
    if version_request {
        response.headers_mut().append(
            axum::http::header::VARY,
            axum::http::HeaderValue::from_static("User-Agent"),
        );
    }
    web_api::attach_set_cookie(response, renewal)
}

/// An authenticated caller, as resolved by [`dispatch_api`] or the in-process host path.
pub(crate) struct ApiCaller {
    pub(crate) scope: KeyScope,
    pub(crate) auth_via: &'static str,
    pub(crate) session_user: Option<String>,
    pub(crate) session_csrf: Option<String>,
    pub(crate) client: ClientAccess,
    pub(crate) headers: HeaderMap,
}

/// Run an already authorized API `mode` and return its status and JSON payload.
pub(crate) async fn route_api_mode(
    state: ApiState,
    cfg: Config,
    mode: String,
    params: HashMap<String, String>,
    uploaded: Option<(String, Vec<u8>)>,
    caller: ApiCaller,
) -> (StatusCode, Value) {
    route_api_mode_inner(state, cfg, mode, params, uploaded, None, caller).await
}

async fn route_api_mode_inner(
    state: ApiState,
    cfg: Config,
    mode: String,
    params: HashMap<String, String>,
    uploaded: Option<(String, Vec<u8>)>,
    staged_backup: Option<(String, AsyncStagedUploadFile)>,
    caller: ApiCaller,
) -> (StatusCode, Value) {
    let engine = state.engine.clone();
    let ApiCaller {
        scope,
        auth_via,
        session_user,
        session_csrf,
        client,
        headers,
    } = caller;
    let action_name = params.get("name").map(String::as_str);
    match mode.as_str() {
        "version" => {
            // These clients compare the SAB protocol version against a minimum
            // before accepting a downloader. Keep our own release number separate.
            let arr_client = headers
                .get(axum::http::header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .and_then(|ua| ua.split_once('/'))
                .is_some_and(|(app, version)| {
                    ["Sonarr", "Radarr", "Lidarr", "Readarr", "Prowlarr"]
                        .iter()
                        .any(|name| app.eq_ignore_ascii_case(name))
                        && version.starts_with(|c: char| c.is_ascii_digit())
                });
            let body = if arr_client {
                json!({"version":"5.2.0", "implementation":"NZBrush", "nzbrush_version":API_VERSION})
            } else {
                json!({"version":API_VERSION})
            };
            (StatusCode::OK, body)
        }
        "auth" => {
            let credentials_configured = has_usable_credentials(&cfg);
            let has_web_login = !cfg.web_username.trim().is_empty() && !cfg.web_password.is_empty();
            let scope_label = match scope {
                KeyScope::ApiKey => "api",
                KeyScope::Scoped(_) => "client",
                KeyScope::NzbKey => "nzb",
                KeyScope::Invalid => "invalid",
                KeyScope::None => "none",
            };
            let auth_mode = if has_web_login { "login" } else { "apikey" };
            let url_base = crate::ui::normalize_url_base(&cfg.url_base);
            if matches!(scope, KeyScope::None | KeyScope::Invalid) {
                let mut payload = json!({
                    "auth": auth_mode,
                    "auth_enabled": credentials_configured,
                    "credentials_configured": credentials_configured,
                    "has_web_login": has_web_login,
                    "scope": scope_label,
                    "url_base": url_base,
                    "language": cfg.language,
                    "color_scheme": cfg.ui_color_scheme,
                    "ui_theme": cfg.ui_theme,
                    "version": API_VERSION,
                });
                if !credentials_configured {
                    payload["init_hint"] = json!(NO_CREDENTIALS_CONFIGURED_MSG);
                }
                return (StatusCode::OK, payload);
            }
            let can_add_nzb = authorize_api_call(&cfg, "addfile", scope, &client).is_ok();
            let can_manage_queue =
                authorize_api_action(&cfg, "queue", Some("pause"), scope, &client).is_ok();
            let can_write_config = authorize_api_call(&cfg, "set_config", scope, &client).is_ok();
            if matches!(scope, KeyScope::NzbKey | KeyScope::Scoped(_)) {
                return (
                    StatusCode::OK,
                    json!({
                        "auth": auth_mode,
                        "auth_enabled": credentials_configured,
                        "credentials_configured": credentials_configured,
                        "has_web_login": has_web_login,
                        "scope": scope_label,
                        "authenticated_via": auth_via,
                        "can_add_nzb": can_add_nzb,
                        "can_manage_queue": can_manage_queue,
                        "can_write_config": can_write_config,
                        "url_base": url_base,
                        "language": cfg.language,
                        "color_scheme": cfg.ui_color_scheme,
                        "ui_theme": cfg.ui_theme,
                        "version": API_VERSION,
                    }),
                );
            }
            (
                StatusCode::OK,
                json!({
                    "auth": auth_mode,
                    "auth_enabled": credentials_configured,
                    "credentials_configured": credentials_configured,
                    "has_web_login": has_web_login,
                    "scope": scope_label,
                    "authenticated_via": auth_via,
                    "username": session_user,
                    "csrf_token": session_csrf,
                    "client_local": client.is_local,
                    "via_trusted_proxy": client.via_trusted_proxy,
                    "config_lock": cfg.config_lock,
                    "inet_exposure": cfg.inet_exposure as u8,
                    "can_add_nzb": can_add_nzb,
                    "can_manage_queue": can_manage_queue,
                    "can_write_config": can_write_config,
                    "needs_setup": cfg.servers.is_empty(),
                    "url_base": url_base,
                    "language": cfg.language,
                    "color_scheme": cfg.ui_color_scheme,
                    "ui_theme": cfg.ui_theme,
                    "ui_refresh_secs": cfg.ui_refresh_secs,
                    "search_enabled": cfg.search_enabled,
                    "version": API_VERSION,
                }),
            )
        }
        "addfile" => handle_addfile(&engine, &params, uploaded).await,
        "addurl" => {
            // SAB clients pass the search result's opaque URL back as name.
            // Resolve it through the same single-use path as the native UI.
            if let Some(tok) = params
                .get("download_token")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    params
                        .get("name")?
                        .trim()
                        .strip_prefix(NZBSEARCH_TOKEN_PREFIX)
                })
            {
                return handle_addurl_download_token(&state, &params, scope, tok);
            }
            handle_addurl(&engine, &params)
        }
        "addlocalfile" => handle_addlocalfile(&engine, &params).await,
        "queue" => handle_queue(engine, params, state.sabconnect_compat).await,
        "change_cat" | "change_opts" | "change_script" => {
            // These top-level modes are writes, even if a caller supplies an empty name.
            // Overwrite any caller action only after normal authorization and CSRF checks.
            let mut params = params;
            params.insert("name".into(), mode);
            handle_queue(engine, params, state.sabconnect_compat).await
        }
        "get_files" => handle_get_files(engine, params).await,
        "reshape_queue" => crate::handlers::queue::handle_reshape_queue(engine, params).await,
        "move_nzf_bulk" => handle_move_nzf_bulk(engine, params).await,
        "switch" => handle_switch(engine, params).await,
        "pause" => match parse_pause_duration_secs(params.get("value")) {
            Ok(Some(secs)) => {
                engine.pause_global_for(secs, None).await;
                (
                    StatusCode::OK,
                    json!({ "status": true, "pause_secs": secs }),
                )
            }
            Ok(None) => {
                engine.pause_global(Some("Manual pause".into())).await;
                (StatusCode::OK, json!({ "status": true }))
            }
            Err(msg) => (
                StatusCode::BAD_REQUEST,
                json!({ "status": false, "error": msg }),
            ),
        },
        "resume" => {
            engine.resume_global().await;
            (
                StatusCode::OK,
                json!({ "status": true, "quota_paused": engine.is_quota_paused() }),
            )
        }
        "pause_all" => {
            engine.pause_global(Some("Manual pause all".into())).await;
            engine.pause_pp();
            (StatusCode::OK, json!({ "status": true }))
        }
        "resume_all" => {
            engine.resume_global().await;
            engine.resume_pp();
            (
                StatusCode::OK,
                json!({ "status": true, "quota_paused": engine.is_quota_paused() }),
            )
        }
        "pause_pp" => {
            engine.pause_pp();
            (StatusCode::OK, json!({ "status": true }))
        }
        "resume_pp" => {
            engine.resume_pp();
            (StatusCode::OK, json!({ "status": true }))
        }
        "warnings" => handle_warnings(engine, params).await,
        "history" => handle_history(engine, params, state.sabconnect_compat).await,
        "mark_bad" => {
            run_blocking_api("mark_bad", move || {
                match engine
                    .reject_candidate(params.get("value").map(String::as_str).unwrap_or_default())
                {
                    Ok(true) => (StatusCode::OK, json!({"status":true})),
                    _ => (
                        StatusCode::CONFLICT,
                        json!({"status":false,"error":"No eligible candidate"}),
                    ),
                }
            })
            .await
        }
        "history_rerun" => {
            history::rerun(
                &engine,
                params.get("value").map(String::as_str).unwrap_or_default(),
            )
            .await
        }
        "retry" => handle_retry(&engine, &params, uploaded).await,
        "cancel_pp" => handle_cancel_pp(&engine, &params),
        // RC3 answers with the list of new attempt IDs as `status` (`[]` when none).
        "retry_all" => {
            run_blocking_api("retry_all", move || match engine.retry_all_failed() {
                Ok(ids) => (StatusCode::OK, json!({ "status": ids })),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "status": false, "error": e.to_string() }),
                ),
            })
            .await
        }
        "history_inspect" => {
            run_blocking_api("history_inspect", move || {
                history::inspect(&engine, &params)
            })
            .await
        }
        "scriptlog" => handle_scriptlog(engine, params).await,
        "status" | "fullstatus" => {
            handle_status(engine, mode == "fullstatus", state.uptime().as_secs()).await
        }
        "server_stats" => {
            handle_server_stats(engine, params.get("series").is_some_and(|v| v == "1")).await
        }
        "telemetry_history" => handle_telemetry_history(&engine),
        "disconnect" => {
            engine.disconnect_idle_connections().await;
            (StatusCode::OK, json!({ "status": true }))
        }
        "get_cats" => {
            let cats: Vec<String> = cfg.categories.iter().map(|c| c.name.clone()).collect();
            (StatusCode::OK, json!({ "categories": cats }))
        }
        "get_scripts" => {
            run_blocking_api("get_scripts", move || {
                let scripts = list_scripts(&cfg);
                (StatusCode::OK, json!({ "scripts": scripts }))
            })
            .await
        }
        "create_client" | "update_client" | "revoke_client" => {
            run_blocking_api("clients", move || {
                crate::handlers::config::clients::change(&engine, &mode, &params)
            })
            .await
        }
        "get_config" => handle_get_config(&engine, &cfg, &params, client.is_local),
        "settings_schema" => {
            let local = client.is_local;
            run_blocking_api("settings_schema", move || {
                handle_settings_schema(&engine, &cfg, local)
            })
            .await
        }
        "config" if is_config_pause(&mode, action_name) => {
            let value = params.get("value").map(String::as_str).unwrap_or("").trim();
            match value.parse::<u64>() {
                Ok(0) => engine.clear_queue_pause().await,
                Ok(minutes) if minutes <= MAX_PAUSE_SECS / 60 => {
                    engine.pause_global_for(minutes * 60, None).await;
                }
                Err(e) if *e.kind() != std::num::IntErrorKind::PosOverflow => {
                    // RC3 clears the user pause on an empty, negative or non-integer value.
                    engine.clear_queue_pause().await;
                }
                _ => {
                    return (
                        StatusCode::BAD_REQUEST,
                        json!({ "status": false, "error": "Pause exceeds 365 days" }),
                    )
                }
            }
            (StatusCode::OK, json!({ "status": true }))
        }
        "set_config" | "config" => {
            run_blocking_api("set_config", move || {
                handle_set_config(&state, &params, client.is_local)
            })
            .await
        }
        "del_config" => handle_del_config(&engine, &params),
        "set_server" => handle_set_server(&engine, &params),
        "del_server" => handle_del_server(&engine, &params),
        "set_category" => handle_set_category(&engine, &params),
        "del_category" => handle_del_category(&engine, &params),
        "notification_records" => {
            let mut records = engine.notification_records();
            for r in &mut records {
                r.error = r.error.as_deref().map(redact_urls_in_text);
            }
            (
                StatusCode::OK,
                json!({ "status": true, "records": records }),
            )
        }
        "get_rss" => {
            let feeds: Vec<_> = cfg
                .rss_feeds
                .iter()
                .map(|f| {
                    let mut safe = f.clone();
                    safe.uri = redact_url_secrets(&f.uri);
                    safe.uris = f.uris.iter().map(|u| redact_url_secrets(u)).collect();
                    safe
                })
                .collect();
            (StatusCode::OK, json!({ "status": true, "feeds": feeds }))
        }
        "nntp_benchmark" => super::benchmark::dispatch(&engine, &params).await,
        "benchmark" => {
            let target = params
                .get("target")
                .or_else(|| params.get("value"))
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_else(|| "download".into());
            run_blocking_api("benchmark", move || match target.as_str() {
                "both" => {
                    let d = engine.benchmark_directory("download");
                    let c = engine.benchmark_directory("complete");
                    match (d, c) {
                        (Ok(dr), Ok(cr)) => (
                            StatusCode::OK,
                            json!({ "status": true, "download": dr, "complete": cr }),
                        ),
                        (Err(e), _) | (_, Err(e)) => (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            json!({ "status": false, "error": e.to_string() }),
                        ),
                    }
                }
                other => match engine.benchmark_directory(other) {
                    Ok(res) => (StatusCode::OK, json!({ "status": true, "benchmark": res })),
                    Err(e) => (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        json!({ "status": false, "error": e.to_string() }),
                    ),
                },
            })
            .await
        }
        "orphans" => {
            run_blocking_api("orphans", move || match engine.list_orphans() {
                Ok(list) => (StatusCode::OK, json!({ "status": true, "orphans": list })),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "status": false, "error": e.to_string() }),
                ),
            })
            .await
        }
        "orphan_action" => {
            let folder = params
                .get("folder")
                .or_else(|| params.get("value"))
                .map(|s| s.as_str())
                .unwrap_or("");
            let action = params
                .get("action")
                .or_else(|| params.get("name"))
                .map(|s| s.as_str())
                .unwrap_or("");
            match engine.handle_orphan(folder, action).await {
                Ok(res) => (StatusCode::OK, json!({ "status": res.ok, "result": res })),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "status": false, "error": e.to_string() }),
                ),
            }
        }
        "set_loglevel" => {
            let lvl = params
                .get("level")
                .or_else(|| params.get("value"))
                .and_then(|s| parse_log_level_param(s))
                .unwrap_or(1)
                .min(3);
            engine.set_log_level(lvl);
            (
                StatusCode::OK,
                json!({ "status": true, "loglevel": engine.log_level() }),
            )
        }
        "get_logs" => {
            let lvl = params
                .get("level")
                .or_else(|| params.get("loglevel"))
                .and_then(|s| parse_log_level_param(s))
                .unwrap_or_else(|| engine.log_level())
                .min(3);
            let limit = params
                .get("limit")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(100)
                .clamp(1, 2000);
            let nzo_id = params
                .get("nzo_id")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let component = params
                .get("component")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let search = params
                .get("q")
                .or_else(|| params.get("search"))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let logs = engine.query_logs(&LogQuery {
                max_level: lvl,
                limit,
                component,
                nzo_id,
                search,
            });
            (
                StatusCode::OK,
                json!({
                    "status": true,
                    "loglevel": engine.log_level(),
                    "output_mode": engine.log_output_mode(),
                    "logfile": cfg.log_file_path().to_string_lossy(),
                    "log_to_file": cfg.logging.log_to_file,
                    "log_format": cfg.logging.log_format.as_str(),
                    "max_log_size": cfg.logging.clamped_max_log_size(),
                    "log_backups": cfg.logging.clamped_log_backups(),
                    "entries": logs,
                }),
            )
        }
        "get_schedules" => (
            StatusCode::OK,
            json!({
                "status": true,
                "timezone": nzbrush_core::schedule::local_timezone().iana_name().unwrap_or("Local"),
                "schedules": cfg.schedules,
            }),
        ),
        "queue_repair" => {
            run_blocking_api("queue_repair", move || match engine.queue_repair() {
                Ok(rep) => (StatusCode::OK, json!({ "status": true, "report": rep })),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "status": false, "error": e.to_string() }),
                ),
            })
            .await
        }
        "restart" => {
            engine.request_restart();
            (StatusCode::OK, json!({ "status": true }))
        }
        "shutdown" => {
            engine.request_shutdown();
            (StatusCode::OK, json!({ "status": true }))
        }
        "rss_now" => match engine.poll_rss(false).await {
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
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "status": false, "error": redact_urls_in_text(&e.to_string()) }),
            ),
        },
        "watched_now" => match engine.scan_watch_dir(false).await {
            Ok(rep) => (StatusCode::OK, json!({ "status": true, "report": rep })),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "status": false, "error": e.to_string() }),
            ),
        },
        "https_status" | "preflight_https" | "set_https" | "reload_https" => {
            crate::https::handle(state, &mode, params).await
        }
        "auto_backup_status" => backups::auto_backup_status(engine, &cfg, &client).await,
        "run_auto_backup" => backups::run_auto_backup(engine, &cfg, &client).await,
        "restore_auto_backup" => {
            backups::restore_auto_backup(
                engine,
                &cfg,
                &client,
                params.get("value").cloned().unwrap_or_default(),
            )
            .await
        }
        "restore_uploaded_backup" => {
            if staged_backup.is_some() {
                backups::restore_uploaded_backup_file(engine, &cfg, &client, staged_backup).await
            } else if uploaded.is_some() {
                backups::restore_uploaded_backup(engine, &cfg, &client, uploaded).await
            } else {
                backups::restore_uploaded_backup_file(engine, &cfg, &client, None).await
            }
        }
        "preview_backup_restore" => {
            if staged_backup.is_some() {
                backups::preview_uploaded_backup_file(engine, &cfg, &client, staged_backup).await
            } else if uploaded.is_some() {
                backups::preview_uploaded_backup(engine, &cfg, &client, uploaded).await
            } else if let Some(filename) = params
                .get("value")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                backups::preview_auto_backup(engine, &cfg, &client, filename.to_string()).await
            } else if is_multipart_content_type(&headers) {
                backups::preview_uploaded_backup_file(engine, &cfg, &client, None).await
            } else {
                backups::preview_auto_backup(engine, &cfg, &client, String::new()).await
            }
        }
        "sqlite_maintenance" => {
            let action = params
                .get("action")
                .or_else(|| params.get("value"))
                .cloned()
                .unwrap_or_default();
            backups::sqlite_maintenance(engine, &cfg, &client, action).await
        }
        "release_metadata" => {
            super::super::search::handle_release_metadata(&state, &params, scope).await
        }
        "indexer_caps" => handle_indexer_caps(&state, &cfg, &params).await,
        "nzbsearch" => handle_nzbsearch(&state, &cfg, &params).await,
        "search_indexers" => handle_search_indexers(&state, &cfg, &params).await,
        _ => {
            if let Some(res) =
                web_api::dispatch_web_api(&mode, &state, cfg, params, &headers, uploaded.as_ref())
                    .await
            {
                res
            } else {
                (
                    StatusCode::BAD_REQUEST,
                    json!({ "status": false, "error": format!("not implemented: '{mode}'") }),
                )
            }
        }
    }
}

// Scoped clients never receive archive passwords, paths, script output or source URLs.
fn project_client_response(body: &mut Value) {
    for field in ["queue", "history"] {
        if let Some(obj) = body.get_mut(field).and_then(Value::as_object_mut) {
            obj.retain(|k, _| {
                matches!(
                    k.as_str(),
                    "slots"
                        | "status"
                        | "paused"
                        | "noofslots"
                        | "noofslots_total"
                        | "kbpersec"
                        | "speed"
                        | "timeleft"
                )
            });
            if let Some(slots) = obj.get_mut("slots").and_then(Value::as_array_mut) {
                for slot in slots {
                    if let Some(row) = slot.as_object_mut() {
                        for field in ["name", "filename"] {
                            if let Some(Value::String(title)) = row.get_mut(field) {
                                *title = nzbrush_core::logging::redact_braced_passwords(title);
                            }
                        }
                        row.retain(|k, _| {
                            matches!(
                                k.as_str(),
                                "nzo_id"
                                    | "filename"
                                    | "name"
                                    | "status"
                                    | "category"
                                    | "cat"
                                    | "priority"
                                    | "bytes"
                                    | "bytes_total"
                                    | "bytes_left"
                                    | "percentage"
                                    | "completed"
                            )
                        });
                    }
                }
            }
        }
    }
}

#[test]
fn restricted_slots_do_not_expose_secrets() {
    let mut v = json!({"queue":{"slots":[{"password":"private","filename":"Movie {{private}}","nzo_id":"id","work_dir":"private"}]},"history":{"slots":[{"stage_log":"private","url":"private"}]}});
    project_client_response(&mut v);
    assert!(!v.to_string().contains("private"));
    assert_eq!(v["queue"]["slots"][0]["nzo_id"], "id");
}
