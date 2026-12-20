use super::auth_log::auth_error_response;
use super::router::dispatch_api;
use crate::auth::{
    authorize_api_call, authorize_file_upload, extract_provided_key, resolve_client_access,
    resolve_session_scope, validate_early_request_auth, verify_session_csrf, KeyScope,
};
use crate::format::format_api_response;
use crate::handlers::upload::{
    acquire_upload_permit, multipart_error_response, too_many_uploads_response,
    upload_timeout_response, AsyncStagedUploadFile, AsyncStagedUploadWriter, StreamedUpload,
    UploadMemoryReliefGuard, UploadRateTracker,
};
use crate::{ApiState, MAX_FORM_TEXT_BYTES, MAX_MIGRATE_INI_BYTES, MAX_UPLOAD_FILE_BYTES};
use axum::body::to_bytes;
use axum::extract::{ConnectInfo, FromRequest, Multipart, Query, Request, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use nzbrush_core::config::redact_urls_in_text;
use nzbrush_engine::engine::NzbEngine;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

fn is_migrate_mode(params: &HashMap<String, String>) -> bool {
    params.get("mode").is_some_and(|m| {
        m.eq_ignore_ascii_case("migrate_preview") || m.eq_ignore_ascii_case("migrate_apply")
    })
}

fn is_backup_upload_mode(params: &HashMap<String, String>) -> bool {
    params.get("mode").is_some_and(|m| {
        m.eq_ignore_ascii_case("restore_uploaded_backup")
            || m.eq_ignore_ascii_case("preview_backup_restore")
    })
}

fn backup_upload_error_response(
    params: &HashMap<String, String>,
    status: StatusCode,
    code: &str,
    msg: &str,
) -> Response {
    let output_fmt = params.get("output").map(|s| s.as_str()).unwrap_or("json");
    format_api_response(
        status,
        output_fmt,
        json!({
            "status": false,
            "code": code,
            "error": msg,
        }),
    )
}

fn migrate_body_error_response(
    params: &HashMap<String, String>,
    status: StatusCode,
    msg: &str,
) -> Response {
    let output_fmt = params.get("output").map(|s| s.as_str()).unwrap_or("json");
    format_api_response(
        status,
        output_fmt,
        json!({
            "status": false,
            "error": msg,
        }),
    )
}

fn has_nonempty_apikey(params: &HashMap<String, String>) -> bool {
    params
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("apikey") && !v.trim().is_empty())
}

fn merge_form_param(
    params: &mut HashMap<String, String>,
    key: String,
    value: String,
    query_has_apikey: bool,
) {
    if key.eq_ignore_ascii_case("apikey") && query_has_apikey {
        return;
    }
    params.insert(key, value);
}

/// Unified POST `/api` handler supporting three request body modes:
///
/// 1. `multipart/form-data` (case-insensitive): validates query/`X-Api-Key` credentials before
///    consuming the body, enforces a 30s per-chunk/per-field idle read timeout
///    (`UPLOAD_CHUNK_IDLE_TIMEOUT`), a minimum sustained transfer rate of 64 KiB per 30s window
///    (`UPLOAD_MIN_RATE_BYTES` / `UPLOAD_MIN_RATE_WINDOW`), and an 1800s total upload timeout
///    (`UPLOAD_TOTAL_TIMEOUT`, returning HTTP 408 on expiration), streams non-file form fields up
///    to `MAX_FORM_TEXT_BYTES` (64 KiB cumulative) with form parameters overriding query
///    parameters (except a non-empty query `apikey`), re-validates authorization before reading
///    any file field (`name`, `nzbfile`, or any field with a filename), bounds concurrent
///    in-flight streams via privilege-isolated pools (`MAX_CONCURRENT_UPLOAD_STREAMS` = 24 for
///    full API key / UI and `MAX_CONCURRENT_NZB_UPLOAD_STREAMS` = 8 for NZB key), streams file
///    bytes up to `MAX_UPLOAD_FILE_BYTES` (256 MiB) keeping payloads `<= 2 MiB` in memory and
///    spilling larger files to temporary files inside `<admin_dir>/upload_tmp`, and acquires a
///    queued parse-phase concurrency permit (`MAX_CONCURRENT_UPLOADS` = 2, waiting up to 60s
///    before returning HTTP 503) only after streaming finishes and right before materialization
///    and dispatch.
/// 2. `application/x-www-form-urlencoded` (case-insensitive): validates any query/`X-Api-Key`
///    credentials early, reads the body up to `MAX_FORM_TEXT_BYTES` (64 KiB) within
///    `UPLOAD_CHUNK_IDLE_TIMEOUT` (30s, returning HTTP 408 on timeout), parses form parameters
///    so form fields override query parameters (except a non-empty query `apikey`), and
///    dispatches.
/// 3. Any other `Content-Type`, empty body, or missing `Content-Type` (e.g., `application/json`
///    or query-only POST such as `POST /api?mode=pause&apikey=...`): dispatches directly using
///    query parameters and headers without reading the request body.
pub async fn api_post_handler(
    State(state): State<ApiState>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Query(mut params): Query<HashMap<String, String>>,
    req: Request,
) -> Response {
    let engine = state.engine.clone();
    let peer = connect_info.map(|c| c.0);
    let content_type_lower = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    if content_type_lower.starts_with("multipart/form-data") {
        let cfg = engine.config_snapshot();
        let client = resolve_client_access(&cfg, peer, &headers);
        let has_explicit_key = extract_provided_key(&params, &headers).is_some();
        let session_info = if has_explicit_key {
            None
        } else {
            resolve_session_scope(&state, &cfg, &headers)
        };
        let session_authed = session_info.is_some();
        if let Some((_, ref csrf_tok)) = session_info {
            if let Err(msg) = verify_session_csrf(&headers, csrf_tok, client.peer_is_trusted_proxy)
            {
                return auth_error_response(
                    cfg.api_warnings.then_some(&engine),
                    &params,
                    &client,
                    StatusCode::FORBIDDEN,
                    msg,
                );
            }
        }
        let mut authenticated = if session_authed {
            true
        } else {
            match validate_early_request_auth(&cfg, &params, &headers, &client) {
                Ok(is_authed) => is_authed,
                Err((code, msg)) => {
                    return auth_error_response(
                        cfg.api_warnings.then_some(&engine),
                        &params,
                        &client,
                        code,
                        msg,
                    )
                }
            }
        };
        if authenticated && is_backup_upload_mode(&params) {
            if let Err(msg) =
                authorize_api_call(&cfg, "restore_uploaded_backup", KeyScope::ApiKey, &client)
            {
                return auth_error_response(
                    cfg.api_warnings.then_some(&engine),
                    &params,
                    &client,
                    StatusCode::FORBIDDEN,
                    msg,
                );
            }
        }

        let query_has_apikey = has_nonempty_apikey(&params);
        let upload_tmp_dir = cfg.admin_dir.join("upload_tmp");
        let upload_start = tokio::time::Instant::now();
        let upload_deadline = upload_start + state.upload_total_timeout;
        let mut rate_tracker = UploadRateTracker::new(
            state.upload_min_rate_window,
            state.upload_min_rate_bytes,
            upload_start,
        );

        let mut multipart = match Multipart::from_request(req, &state).await {
            Ok(mp) => mp,
            Err(e) => return multipart_error_response(&engine, &params, e, authenticated),
        };

        let mut _stream_permit: Option<tokio::sync::SemaphorePermit<'_>> = None;
        let mut streamed_file: Option<(String, StreamedUpload)> = None;
        let mut staged_backup: Option<(String, AsyncStagedUploadFile)> = None;
        let mut text_bytes_total: usize = 0;

        loop {
            let Some(wait) =
                rate_tracker.next_read_timeout(state.upload_chunk_idle_timeout, upload_deadline)
            else {
                drop(streamed_file);
                drop(staged_backup);
                return upload_timeout_response(&params);
            };
            let mut field = match tokio::time::timeout(wait, multipart.next_field()).await {
                Err(_) => {
                    drop(streamed_file);
                    drop(staged_backup);
                    return upload_timeout_response(&params);
                }
                Ok(Ok(Some(f))) => f,
                Ok(Ok(None)) => break,
                Ok(Err(e)) => {
                    drop(streamed_file);
                    drop(staged_backup);
                    return multipart_error_response(&engine, &params, e, authenticated);
                }
            };
            let field_name = field.name().unwrap_or("").to_string();
            let file_name = field.file_name().map(String::from);
            let is_file_field = file_name.is_some()
                || field_name.eq_ignore_ascii_case("nzbfile")
                || (field_name.eq_ignore_ascii_case("name")
                    && params
                        .get("mode")
                        .map(|m| {
                            m.eq_ignore_ascii_case("addfile") || m.eq_ignore_ascii_case("retry")
                        })
                        .unwrap_or(false));

            if is_file_field {
                let key_scope = if session_authed {
                    let mode_l = params
                        .get("mode")
                        .map(|s| s.to_ascii_lowercase())
                        .unwrap_or_else(|| "addfile".into());
                    let eff_mode = if mode_l.is_empty() {
                        "addfile"
                    } else if mode_l == "preview_backup_restore" {
                        "restore_uploaded_backup"
                    } else {
                        mode_l.as_str()
                    };
                    match authorize_api_call(&cfg, eff_mode, KeyScope::ApiKey, &client) {
                        Ok(()) => KeyScope::ApiKey,
                        Err(msg) => {
                            return auth_error_response(
                                cfg.api_warnings.then_some(&engine),
                                &params,
                                &client,
                                StatusCode::FORBIDDEN,
                                msg,
                            )
                        }
                    }
                } else {
                    match authorize_file_upload(&cfg, &params, &headers, &client) {
                        Ok(scope) => scope,
                        Err((code, msg)) => {
                            return auth_error_response(
                                cfg.api_warnings.then_some(&engine),
                                &params,
                                &client,
                                code,
                                msg,
                            )
                        }
                    }
                };
                authenticated = true;

                if _stream_permit.is_none() {
                    let stream_sem = match key_scope {
                        KeyScope::NzbKey | KeyScope::Scoped(_) => {
                            &state.nzb_upload_stream_semaphore
                        }
                        _ => &state.upload_stream_semaphore,
                    };
                    match acquire_upload_permit(stream_sem, state.upload_permit_wait_timeout).await
                    {
                        Ok(permit) => {
                            _stream_permit = Some(permit);
                            rate_tracker.reset(tokio::time::Instant::now());
                        }
                        Err(()) => {
                            drop(streamed_file);
                            drop(staged_backup);
                            return too_many_uploads_response(&params);
                        }
                    }
                }

                let cur_is_migrate = is_migrate_mode(&params);
                let cur_is_backup_upload = is_backup_upload_mode(&params);
                if cur_is_backup_upload {
                    streamed_file = None;
                    drop(staged_backup.take());
                    let staged = match read_backup_field_to_staged_file(
                        &mut field,
                        &mut rate_tracker,
                        state.upload_chunk_idle_timeout,
                        upload_deadline,
                        &upload_tmp_dir,
                        NzbEngine::MAX_UPLOADED_BACKUP_RESTORE_BYTES,
                    )
                    .await
                    {
                        Ok(file) => file,
                        Err(FieldReadError::Timeout) => return upload_timeout_response(&params),
                        Err(FieldReadError::Multipart(msg)) => {
                            if msg.contains("exceeds maximum size") {
                                return backup_upload_error_response(
                                    &params,
                                    StatusCode::PAYLOAD_TOO_LARGE,
                                    "backup_too_large",
                                    "Uploaded backup exceeds maximum restore size",
                                );
                            }
                            tracing::warn!(
                                component = "api",
                                error = %redact_urls_in_text(&msg),
                                "Uploaded SQLite backup multipart read failed"
                            );
                            return backup_upload_error_response(
                                &params,
                                StatusCode::BAD_REQUEST,
                                "invalid_backup_upload",
                                "Failed reading uploaded SQLite backup file",
                            );
                        }
                        Err(FieldReadError::Io(msg)) => {
                            tracing::warn!(
                                component = "api",
                                error = %redact_urls_in_text(&msg),
                                "Failed staging uploaded SQLite backup file"
                            );
                            return backup_upload_error_response(
                                &params,
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "backup_io_error",
                                "Failed staging uploaded SQLite backup file",
                            );
                        }
                    };
                    let fname = file_name.unwrap_or_else(|| "uploaded_backup.db".to_string());
                    staged_backup = Some((fname, staged));
                } else {
                    let max_file_bytes = if cur_is_migrate {
                        MAX_MIGRATE_INI_BYTES
                    } else {
                        MAX_UPLOAD_FILE_BYTES
                    };
                    let mut streamed: Option<StreamedUpload> = None;
                    let read_res = read_field_chunks_timed(
                        &mut field,
                        &mut rate_tracker,
                        state.upload_chunk_idle_timeout,
                        upload_deadline,
                        |chunk| {
                            let target = streamed.get_or_insert_with(|| {
                                streamed_file = None;
                                staged_backup = None;
                                StreamedUpload::new()
                            });
                            target.append(chunk, max_file_bytes, &upload_tmp_dir)
                        },
                    )
                    .await;
                    if let Err(err) = read_res {
                        drop(streamed);
                        drop(streamed_file);
                        drop(staged_backup);
                        return match err {
                            FieldReadError::Timeout => upload_timeout_response(&params),
                            FieldReadError::Multipart(msg) | FieldReadError::Io(msg) => {
                                if cur_is_migrate {
                                    let status = if msg.contains("exceeds maximum size") {
                                        StatusCode::PAYLOAD_TOO_LARGE
                                    } else {
                                        StatusCode::BAD_REQUEST
                                    };
                                    migrate_body_error_response(
                                        &params,
                                        status,
                                        &redact_urls_in_text(&msg),
                                    )
                                } else {
                                    multipart_error_response(&engine, &params, msg, authenticated)
                                }
                            }
                        };
                    }

                    let fname = file_name.unwrap_or_else(|| "upload.nzb".to_string());
                    if let Some(s) = streamed {
                        streamed_file = Some((fname, s));
                    } else if streamed_file.is_none() {
                        streamed_file = Some((fname, StreamedUpload::new()));
                    }
                }
            } else {
                let cur_is_migrate = is_migrate_mode(&params);
                let text_limit = if cur_is_migrate && authenticated {
                    MAX_MIGRATE_INI_BYTES + MAX_FORM_TEXT_BYTES
                } else {
                    MAX_FORM_TEXT_BYTES
                };
                let mut text_buf = Vec::new();
                let read_res = read_field_chunks_timed(
                    &mut field,
                    &mut rate_tracker,
                    state.upload_chunk_idle_timeout,
                    upload_deadline,
                    |chunk| {
                        text_bytes_total = text_bytes_total
                            .checked_add(chunk.len())
                            .filter(|&n| n <= text_limit)
                            .ok_or_else(|| {
                                format!(
                                    "Form fields exceed maximum cumulative size of {text_limit} bytes"
                                )
                            })?;
                        text_buf.extend_from_slice(chunk);
                        Ok(())
                    },
                )
                .await;
                if let Err(err) = read_res {
                    drop(streamed_file);
                    drop(staged_backup);
                    return match err {
                        FieldReadError::Timeout => upload_timeout_response(&params),
                        FieldReadError::Multipart(msg) | FieldReadError::Io(msg) => {
                            if cur_is_migrate {
                                let status = if msg.contains("exceed maximum cumulative size") {
                                    StatusCode::PAYLOAD_TOO_LARGE
                                } else {
                                    StatusCode::BAD_REQUEST
                                };
                                migrate_body_error_response(
                                    &params,
                                    status,
                                    &redact_urls_in_text(&msg),
                                )
                            } else {
                                multipart_error_response(&engine, &params, msg, authenticated)
                            }
                        }
                    };
                }
                let text = match String::from_utf8(text_buf) {
                    Ok(s) => s,
                    Err(e) => {
                        drop(streamed_file);
                        drop(staged_backup);
                        return multipart_error_response(&engine, &params, e, authenticated);
                    }
                };
                merge_form_param(&mut params, field_name, text, query_has_apikey);
                if !authenticated && authorize_file_upload(&cfg, &params, &headers, &client).is_ok()
                {
                    authenticated = true;
                }
            }
        }

        // Drop order (reverse of declaration): `uploaded`/`staged_backup` are moved into
        // `dispatch_api` and dropped before `relief_guard` runs OS memory relief, and
        // `_parse_permit` is released last so concurrent parse/restore memory remains bounded.
        let _parse_permit: Option<tokio::sync::SemaphorePermit<'_>>;
        let mut relief_guard = UploadMemoryReliefGuard::new();
        let (uploaded, staged_backup) = if let Some(staged) = staged_backup {
            match acquire_upload_permit(&state.upload_semaphore, state.upload_permit_wait_timeout)
                .await
            {
                Ok(permit) => _parse_permit = Some(permit),
                Err(()) => {
                    drop(staged);
                    return too_many_uploads_response(&params);
                }
            }
            drop(_stream_permit);
            (None, Some(staged))
        } else if let Some((fname, streamed)) = streamed_file {
            match acquire_upload_permit(&state.upload_semaphore, state.upload_permit_wait_timeout)
                .await
            {
                Ok(permit) => _parse_permit = Some(permit),
                Err(()) => {
                    drop(streamed);
                    return too_many_uploads_response(&params);
                }
            }
            if is_backup_upload_mode(&params) {
                let mode_label = params
                    .get("mode")
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_else(|| "restore_uploaded_backup".to_string());
                drop(streamed);
                drop(_stream_permit);
                return backup_upload_error_response(
                    &params,
                    StatusCode::BAD_REQUEST,
                    "invalid_upload_order",
                    &format!(
                        "mode={mode_label} must be specified in the query string or before the uploaded file field"
                    ),
                );
            } else {
                let bytes = match streamed.into_bytes(&fname) {
                    Ok(bytes) => {
                        relief_guard.note_bytes(bytes.capacity().max(bytes.len()));
                        bytes
                    }
                    Err(e) => {
                        return multipart_error_response(&engine, &params, e, authenticated);
                    }
                };
                drop(_stream_permit);
                (Some((fname, bytes)), None)
            }
        } else {
            _parse_permit = None;
            drop(_stream_permit);
            (None, None)
        };

        return dispatch_api(
            state.clone(),
            peer,
            headers,
            params,
            uploaded,
            staged_backup,
            true,
        )
        .await;
    }

    if content_type_lower.starts_with("application/x-www-form-urlencoded") {
        let cfg = engine.config_snapshot();
        let client = resolve_client_access(&cfg, peer, &headers);
        let early_authed = match validate_early_request_auth(&cfg, &params, &headers, &client) {
            Ok(ok) => ok,
            Err((code, msg)) => {
                return auth_error_response(
                    cfg.api_warnings.then_some(&engine),
                    &params,
                    &client,
                    code,
                    msg,
                )
            }
        };
        let session_authed_migrate = if !early_authed && is_migrate_mode(&params) {
            let mode_l = params
                .get("mode")
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if let Some((_, ref csrf_tok)) = resolve_session_scope(&state, &cfg, &headers) {
                if let Err(msg) =
                    verify_session_csrf(&headers, csrf_tok, client.peer_is_trusted_proxy)
                {
                    return auth_error_response(
                        cfg.api_warnings.then_some(&engine),
                        &params,
                        &client,
                        StatusCode::FORBIDDEN,
                        msg,
                    );
                }
                if let Err(msg) = authorize_api_call(&cfg, &mode_l, KeyScope::ApiKey, &client) {
                    return auth_error_response(
                        cfg.api_warnings.then_some(&engine),
                        &params,
                        &client,
                        StatusCode::FORBIDDEN,
                        msg,
                    );
                }
                true
            } else {
                false
            }
        } else {
            false
        };

        let query_has_apikey = has_nonempty_apikey(&params);
        let body_limit = if is_migrate_mode(&params) && (early_authed || session_authed_migrate) {
            MAX_MIGRATE_INI_BYTES * 3 + MAX_FORM_TEXT_BYTES
        } else {
            MAX_FORM_TEXT_BYTES
        };

        let body_bytes = match tokio::time::timeout(
            state.upload_chunk_idle_timeout,
            to_bytes(req.into_body(), body_limit),
        )
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => {
                let err_str = redact_urls_in_text(&e.to_string());
                let status = if err_str.contains("length limit exceeded") {
                    StatusCode::PAYLOAD_TOO_LARGE
                } else {
                    StatusCode::BAD_REQUEST
                };
                let output_fmt = params.get("output").map(|s| s.as_str()).unwrap_or("json");
                return format_api_response(
                    status,
                    output_fmt,
                    json!({
                        "status": false,
                        "error": format!("Form body error: {err_str}"),
                    }),
                );
            }
            Err(_) => return upload_timeout_response(&params),
        };

        for (k, v) in url::form_urlencoded::parse(&body_bytes) {
            merge_form_param(
                &mut params,
                k.into_owned(),
                v.into_owned(),
                query_has_apikey,
            );
        }

        return dispatch_api(state, peer, headers, params, None, None, true).await;
    }

    if content_type_lower.starts_with("application/json") && is_migrate_mode(&params) {
        let cfg = engine.config_snapshot();
        let client = resolve_client_access(&cfg, peer, &headers);
        let has_explicit_key = extract_provided_key(&params, &headers).is_some();
        let mode_l = params
            .get("mode")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if has_explicit_key {
            if let Err((code, msg)) = validate_early_request_auth(&cfg, &params, &headers, &client)
            {
                return auth_error_response(
                    cfg.api_warnings.then_some(&engine),
                    &params,
                    &client,
                    code,
                    msg,
                );
            }
        } else if let Some((_, ref csrf_tok)) = resolve_session_scope(&state, &cfg, &headers) {
            if let Err(msg) = verify_session_csrf(&headers, csrf_tok, client.peer_is_trusted_proxy)
            {
                return auth_error_response(
                    cfg.api_warnings.then_some(&engine),
                    &params,
                    &client,
                    StatusCode::FORBIDDEN,
                    msg,
                );
            }
            if let Err(msg) = authorize_api_call(&cfg, &mode_l, KeyScope::ApiKey, &client) {
                return auth_error_response(
                    cfg.api_warnings.then_some(&engine),
                    &params,
                    &client,
                    StatusCode::FORBIDDEN,
                    msg,
                );
            }
        } else {
            return auth_error_response(
                cfg.api_warnings.then_some(&engine),
                &params,
                &client,
                StatusCode::UNAUTHORIZED,
                "API Key Required",
            );
        }

        let query_has_apikey = has_nonempty_apikey(&params);
        let json_limit = MAX_MIGRATE_INI_BYTES * 2 + MAX_FORM_TEXT_BYTES;
        let body_bytes = match tokio::time::timeout(
            state.upload_chunk_idle_timeout,
            to_bytes(req.into_body(), json_limit),
        )
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => {
                let err_str = redact_urls_in_text(&e.to_string());
                let status = if err_str.contains("length limit exceeded") {
                    StatusCode::PAYLOAD_TOO_LARGE
                } else {
                    StatusCode::BAD_REQUEST
                };
                return migrate_body_error_response(
                    &params,
                    status,
                    &format!("JSON body error: {err_str}"),
                );
            }
            Err(_) => return upload_timeout_response(&params),
        };
        let parsed_json: Value = match serde_json::from_slice::<Value>(&body_bytes) {
            Ok(v) if v.is_object() => v,
            _ => {
                return migrate_body_error_response(
                    &params,
                    StatusCode::BAD_REQUEST,
                    "Invalid JSON object payload",
                );
            }
        };
        if let Some(obj) = parsed_json.as_object() {
            for (k, v) in obj {
                let val_str = match v {
                    Value::String(s) => s.clone(),
                    Value::Bool(b) => {
                        if *b {
                            "1".to_string()
                        } else {
                            "0".to_string()
                        }
                    }
                    Value::Number(n) => n.to_string(),
                    _ => continue,
                };
                merge_form_param(&mut params, k.clone(), val_str, query_has_apikey);
            }
        }
        return dispatch_api(state, peer, headers, params, None, None, true).await;
    }

    // Any other Content-Type, empty body, or missing Content-Type: do not read the body.
    drop(req);
    dispatch_api(state, peer, headers, params, None, None, true).await
}

enum FieldReadError {
    Timeout,
    Multipart(String),
    Io(String),
}

async fn read_backup_field_to_staged_file(
    field: &mut axum::extract::multipart::Field<'_>,
    rate_tracker: &mut UploadRateTracker,
    chunk_idle_timeout: Duration,
    upload_deadline: tokio::time::Instant,
    upload_tmp_dir: &std::path::Path,
    max_bytes: usize,
) -> Result<AsyncStagedUploadFile, FieldReadError> {
    let mut writer = AsyncStagedUploadWriter::create_in(upload_tmp_dir.to_path_buf())
        .await
        .map_err(FieldReadError::Io)?;
    loop {
        let Some(wait) = rate_tracker.next_read_timeout(chunk_idle_timeout, upload_deadline) else {
            return Err(FieldReadError::Timeout);
        };
        match tokio::time::timeout(wait, field.chunk()).await {
            Err(_) => return Err(FieldReadError::Timeout),
            Ok(Ok(Some(chunk))) => {
                if chunk.is_empty() {
                    continue;
                }
                if !rate_tracker.record_bytes(chunk.len(), tokio::time::Instant::now()) {
                    return Err(FieldReadError::Timeout);
                }
                if let Err(msg) = writer.write_chunk(&chunk, max_bytes).await {
                    return Err(if msg.contains("exceeds maximum size") {
                        FieldReadError::Multipart(msg)
                    } else {
                        FieldReadError::Io(msg)
                    });
                }
            }
            Ok(Ok(None)) => return writer.finish().await.map_err(FieldReadError::Io),
            Ok(Err(e)) => return Err(FieldReadError::Multipart(e.to_string())),
        }
    }
}

async fn read_field_chunks_timed(
    field: &mut axum::extract::multipart::Field<'_>,
    rate_tracker: &mut UploadRateTracker,
    chunk_idle_timeout: Duration,
    upload_deadline: tokio::time::Instant,
    mut on_chunk: impl FnMut(&[u8]) -> Result<(), String>,
) -> Result<(), FieldReadError> {
    loop {
        let Some(wait) = rate_tracker.next_read_timeout(chunk_idle_timeout, upload_deadline) else {
            return Err(FieldReadError::Timeout);
        };
        match tokio::time::timeout(wait, field.chunk()).await {
            Err(_) => return Err(FieldReadError::Timeout),
            Ok(Ok(Some(chunk))) => {
                if chunk.is_empty() {
                    continue;
                }
                if !rate_tracker.record_bytes(chunk.len(), tokio::time::Instant::now()) {
                    return Err(FieldReadError::Timeout);
                }
                on_chunk(&chunk).map_err(FieldReadError::Multipart)?;
            }
            Ok(Ok(None)) => return Ok(()),
            Ok(Err(e)) => return Err(FieldReadError::Multipart(e.to_string())),
        }
    }
}
