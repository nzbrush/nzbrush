macro_rules! json_map {
    ($($k:literal : $v:expr),* $(,)?) => {
        serde_json::Map::from_iter([
            $(($k.to_string(), serde_json::json!($v)),)*
        ])
    };
}

mod backups;
mod config;
mod formatting;
mod history;
mod queue;
mod search;
mod status;
#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
mod tests_indexer_hardening;
#[cfg(test)]
mod tests_observability;
#[cfg(test)]
mod tests_retry;
#[cfg(test)]
mod tests_sabconnect;
#[cfg(test)]
mod tests_upload;
mod upload;

pub(crate) use formatting::query_disk_space_bytes;
pub use formatting::API_VERSION;
pub use upload::{
    MAX_CONCURRENT_NZB_UPLOAD_STREAMS, MAX_CONCURRENT_UPLOADS, MAX_CONCURRENT_UPLOAD_STREAMS,
    UPLOAD_CHUNK_IDLE_TIMEOUT, UPLOAD_MIN_RATE_BYTES, UPLOAD_MIN_RATE_WINDOW,
    UPLOAD_PERMIT_WAIT_TIMEOUT, UPLOAD_TOTAL_TIMEOUT,
};

use config::{
    handle_del_category, handle_del_config, handle_del_server, handle_get_config,
    handle_set_category, handle_set_config, handle_set_server, list_scripts,
};
use history::{handle_cancel_pp, handle_history, handle_retry, handle_scriptlog, handle_warnings};
use queue::{handle_get_files, handle_move_nzf_bulk, handle_queue, handle_switch};
use status::{handle_server_stats, handle_status, handle_telemetry_history};
use upload::{
    acquire_upload_permit, handle_addfile, handle_addlocalfile, handle_addurl,
    multipart_error_response, too_many_uploads_response, upload_timeout_response,
    AsyncStagedUploadFile, AsyncStagedUploadWriter, StreamedUpload, UploadMemoryReliefGuard,
    UploadRateTracker,
};

use formatting::{
    build_shared_runtime_fields, format_bandwidth_max, format_mb, format_short_bytes, format_speed,
    parse_byte_size_with_units, parse_log_level_param, parse_pause_duration_secs,
    parse_speed_limit_spec, process_uptime, run_batch_delete, MAX_PAUSE_SECS,
};
use search::{handle_addurl_download_token, handle_indexer_caps, handle_search_indexers};

use crate::auth::{
    auth_failure_status, authorize_api_action, authorize_api_call, authorize_file_upload,
    evaluate_key, extract_provided_key, has_usable_credentials, is_config_pause,
    is_session_readonly_mode, resolve_client_access, resolve_session_scope,
    validate_early_request_auth, verify_session_csrf, ClientAccess, KeyScope,
    NO_CREDENTIALS_CONFIGURED_MSG,
};
use crate::format::format_api_response;
use crate::web_api::{self, run_blocking_api};
use crate::{ApiState, MAX_FORM_TEXT_BYTES, MAX_MIGRATE_INI_BYTES, MAX_UPLOAD_FILE_BYTES};
use axum::body::to_bytes;
use axum::extract::{ConnectInfo, FromRequest, Multipart, Query, Request, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use nzbrush_core::config::{redact_url_secrets, redact_urls_in_text, Config};
use nzbrush_engine::engine::{LogQuery, NzbEngine};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const AUTH_LOG_MAX_MODE_CHARS: usize = 64;
const AUTH_LOG_WINDOW: Duration = Duration::from_secs(60);
const AUTH_LOG_MAX_WARNS_PER_WINDOW: u32 = 5;
const AUTH_LOG_GLOBAL_MAX_WARNS_PER_WINDOW: u32 = 50;
const AUTH_LOG_MAX_TRACKED_IPS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthLogDecision {
    EmitWarn {
        per_ip_suppressed_prior: u64,
        global_suppressed_prior: u64,
    },
    EmitGlobalCapSummary {
        global_cap: u32,
        window_secs: u64,
    },
    Throttled {
        suppressed: u64,
    },
}

struct AuthLogBucket {
    window_start: Instant,
    emitted: u32,
    suppressed: u64,
}

struct AuthLogThrottle {
    per_ip: HashMap<String, AuthLogBucket>,
    global_window_start: Instant,
    global_emitted: u32,
    global_suppressed: u64,
    pending_global_suppressed: u64,
    global_summary_emitted: bool,
}

impl AuthLogThrottle {
    fn new(now: Instant) -> Self {
        Self {
            per_ip: HashMap::new(),
            global_window_start: now,
            global_emitted: 0,
            global_suppressed: 0,
            pending_global_suppressed: 0,
            global_summary_emitted: false,
        }
    }

    fn check(&mut self, client_ip: &str, now: Instant) -> AuthLogDecision {
        // 1. Reset the global 60s window on expiration, carrying any prior suppressed count
        //    into the next emitted WARN so operators see what was throttled.
        if now.saturating_duration_since(self.global_window_start) >= AUTH_LOG_WINDOW {
            self.global_window_start = now;
            self.global_emitted = 0;
            self.global_summary_emitted = false;
            self.pending_global_suppressed = self
                .pending_global_suppressed
                .saturating_add(std::mem::take(&mut self.global_suppressed));
        }

        // 2. If this IP already exhausted its per-IP window budget, throttle immediately.
        if let Some(bucket) = self.per_ip.get_mut(client_ip) {
            if now.saturating_duration_since(bucket.window_start) < AUTH_LOG_WINDOW
                && bucket.emitted >= AUTH_LOG_MAX_WARNS_PER_WINDOW
            {
                bucket.suppressed = bucket.suppressed.saturating_add(1);
                return AuthLogDecision::Throttled {
                    suppressed: bucket.suppressed,
                };
            }
        }

        // 3. Per-IP allows emitting a WARN; enforce the global 60s WARN budget so rotating
        //    IP floods cannot drown `nzbrush.log` or `LogRing`.
        if self.global_emitted >= AUTH_LOG_GLOBAL_MAX_WARNS_PER_WINDOW {
            self.global_suppressed = self.global_suppressed.saturating_add(1);
            if !self.global_summary_emitted {
                self.global_summary_emitted = true;
                return AuthLogDecision::EmitGlobalCapSummary {
                    global_cap: AUTH_LOG_GLOBAL_MAX_WARNS_PER_WINDOW,
                    window_secs: AUTH_LOG_WINDOW.as_secs(),
                };
            }
            return AuthLogDecision::Throttled {
                suppressed: self.global_suppressed,
            };
        }

        // 4. Both per-IP and global budgets allow emitting a WARN.
        if !self.per_ip.contains_key(client_ip) && self.per_ip.len() >= AUTH_LOG_MAX_TRACKED_IPS {
            self.per_ip
                .retain(|_, b| now.saturating_duration_since(b.window_start) < AUTH_LOG_WINDOW);
            if self.per_ip.len() >= AUTH_LOG_MAX_TRACKED_IPS {
                if let Some(oldest_key) = self
                    .per_ip
                    .iter()
                    .min_by_key(|(_, b)| b.window_start)
                    .map(|(k, _)| k.clone())
                {
                    self.per_ip.remove(&oldest_key);
                }
            }
        }

        let per_ip_prior = match self.per_ip.get_mut(client_ip) {
            Some(bucket)
                if now.saturating_duration_since(bucket.window_start) < AUTH_LOG_WINDOW =>
            {
                bucket.emitted += 1;
                0
            }
            Some(bucket) => {
                let prior = bucket.suppressed;
                bucket.window_start = now;
                bucket.emitted = 1;
                bucket.suppressed = 0;
                prior
            }
            None => {
                self.per_ip.insert(
                    client_ip.to_string(),
                    AuthLogBucket {
                        window_start: now,
                        emitted: 1,
                        suppressed: 0,
                    },
                );
                0
            }
        };

        self.global_emitted += 1;
        let prior_global = std::mem::take(&mut self.pending_global_suppressed);
        AuthLogDecision::EmitWarn {
            per_ip_suppressed_prior: per_ip_prior,
            global_suppressed_prior: prior_global,
        }
    }
}

static AUTH_LOG_THROTTLE: OnceLock<Mutex<AuthLogThrottle>> = OnceLock::new();

/// Sanitize and bound untrusted `mode` parameter values before logging so unauthenticated callers
/// cannot inject newlines, whitespace-delimited fields, or oversized strings into logs.
fn sanitize_api_log_mode(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut out = String::with_capacity(trimmed.len().min(AUTH_LOG_MAX_MODE_CHARS + 3));
    let mut truncated = false;
    for (count, ch) in trimmed.chars().enumerate() {
        if count >= AUTH_LOG_MAX_MODE_CHARS {
            truncated = true;
            break;
        }
        if ch.is_control() || ch.is_whitespace() {
            out.push('_');
        } else {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
        }
    }
    if truncated {
        out.push_str("...");
    }
    out
}

/// Bounded per-IP and global throttle for unauthenticated API auth failure WARN logs.
fn check_auth_log_throttle(client_ip: &str, now: Instant) -> AuthLogDecision {
    let lock = AUTH_LOG_THROTTLE.get_or_init(|| Mutex::new(AuthLogThrottle::new(now)));
    let mut throttle = lock.lock().unwrap_or_else(|e| e.into_inner());
    throttle.check(client_ip, now)
}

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

/// Unified GET `/api` handler.
pub async fn api_get_handler(
    State(state): State<ApiState>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    dispatch_api(
        state,
        connect_info.map(|c| c.0),
        headers,
        params,
        None,
        None,
        false,
    )
    .await
}

fn is_noisy_polling_mode(mode: &str) -> bool {
    matches!(
        mode,
        "queue"
            | "qstatus"
            | "status"
            | "fullstatus"
            | "get_logs"
            | "history"
            | "warnings"
            | "server_stats"
            | "version"
    )
}

fn emit_api_audit_log(enabled: bool, mode: &str, status: StatusCode, started: Instant) {
    if !enabled {
        return;
    }
    let duration_ms = started.elapsed().as_millis() as u64;
    let status_code = status.as_u16();
    let safe_mode = sanitize_api_log_mode(mode);
    if is_noisy_polling_mode(safe_mode.as_str()) {
        tracing::trace!(
            component = "api",
            mode = %safe_mode,
            status = status_code,
            duration_ms,
            "API request"
        );
    } else {
        tracing::debug!(
            component = "api",
            mode = %safe_mode,
            status = status_code,
            duration_ms,
            "API request"
        );
    }
}

fn auth_error_response(
    params: &HashMap<String, String>,
    client: &ClientAccess,
    code: StatusCode,
    err_msg: &str,
) -> Response {
    let mode = params
        .get("mode")
        .map(|s| sanitize_api_log_mode(s))
        .unwrap_or_default();
    let client_ip = client.effective_ip.to_string();
    match check_auth_log_throttle(&client_ip, Instant::now()) {
        AuthLogDecision::EmitWarn {
            per_ip_suppressed_prior,
            global_suppressed_prior,
        } => {
            if global_suppressed_prior > 0 {
                tracing::warn!(
                    component = "api",
                    global_suppressed_prior,
                    window_secs = AUTH_LOG_WINDOW.as_secs(),
                    "Global API auth-failure WARN window reset after suppressing prior warnings"
                );
            }
            if per_ip_suppressed_prior > 0 {
                tracing::warn!(
                    component = "api",
                    client_ip = %client_ip,
                    mode = %mode,
                    status = code.as_u16(),
                    suppressed_prior = per_ip_suppressed_prior,
                    reason = %err_msg,
                    "API authentication or authorization rejected"
                );
            } else {
                tracing::warn!(
                    component = "api",
                    client_ip = %client_ip,
                    mode = %mode,
                    status = code.as_u16(),
                    reason = %err_msg,
                    "API authentication or authorization rejected"
                );
            }
        }
        AuthLogDecision::EmitGlobalCapSummary {
            global_cap,
            window_secs,
        } => {
            tracing::warn!(
                component = "api",
                client_ip = %client_ip,
                mode = %mode,
                status = code.as_u16(),
                global_cap,
                window_secs,
                reason = %err_msg,
                "API authentication failure warning budget reached; suppressing further warnings for this window"
            );
        }
        AuthLogDecision::Throttled { suppressed } => {
            tracing::debug!(
                component = "api",
                client_ip = %client_ip,
                mode = %mode,
                status = code.as_u16(),
                suppressed,
                reason = %err_msg,
                "API authentication or authorization rejected (throttled)"
            );
        }
    }
    let output_fmt = params.get("output").map(|s| s.as_str()).unwrap_or("json");
    let payload = match err_msg {
        "Configuration is locked" => json!({
            "status": false,
            "code": "config_locked",
            "error": err_msg,
        }),
        "External configuration modification denied" => json!({
            "status": false,
            "code": "forbidden",
            "error": err_msg,
        }),
        _ => json!({
            "status": false,
            "error": err_msg,
        }),
    };
    format_api_response(code, output_fmt, payload)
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
                return auth_error_response(&params, &client, StatusCode::FORBIDDEN, msg);
            }
        }
        let mut authenticated = if session_authed {
            if is_backup_upload_mode(&params) {
                let mode_l = params
                    .get("mode")
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                if let Err(msg) = authorize_api_call(&cfg, &mode_l, KeyScope::ApiKey, &client) {
                    return auth_error_response(&params, &client, StatusCode::FORBIDDEN, msg);
                }
            }
            true
        } else {
            match validate_early_request_auth(&cfg, &params, &headers, &client) {
                Ok(is_authed) => is_authed,
                Err((code, msg)) => return auth_error_response(&params, &client, code, msg),
            }
        };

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
                            return auth_error_response(&params, &client, code, msg)
                        }
                    }
                };
                authenticated = true;

                if _stream_permit.is_none() {
                    let stream_sem = match key_scope {
                        KeyScope::NzbKey => &state.nzb_upload_stream_semaphore,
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
            Err((code, msg)) => return auth_error_response(&params, &client, code, msg),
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
                    return auth_error_response(&params, &client, StatusCode::FORBIDDEN, msg);
                }
                if let Err(msg) = authorize_api_call(&cfg, &mode_l, KeyScope::ApiKey, &client) {
                    return auth_error_response(&params, &client, StatusCode::FORBIDDEN, msg);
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
                return auth_error_response(&params, &client, code, msg);
            }
        } else if let Some((_, ref csrf_tok)) = resolve_session_scope(&state, &cfg, &headers) {
            if let Err(msg) = verify_session_csrf(&headers, csrf_tok, client.peer_is_trusted_proxy)
            {
                return auth_error_response(&params, &client, StatusCode::FORBIDDEN, msg);
            }
            if let Err(msg) = authorize_api_call(&cfg, &mode_l, KeyScope::ApiKey, &client) {
                return auth_error_response(&params, &client, StatusCode::FORBIDDEN, msg);
            }
        } else {
            return auth_error_response(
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

async fn dispatch_api(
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
                &params,
                &client,
                StatusCode::METHOD_NOT_ALLOWED,
                "Web login requires HTTP POST",
            );
        }
        let (st, payload, cookie) = web_api::handle_login(&state, &params, &headers, &client);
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
                    &params,
                    &client,
                    StatusCode::METHOD_NOT_ALLOWED,
                    "Session logout requires HTTP POST",
                );
            }
            if let Err(msg) = verify_session_csrf(&headers, csrf_tok, client.peer_is_trusted_proxy)
            {
                emit_api_audit_log(api_logging, &mode, StatusCode::FORBIDDEN, req_start);
                return auth_error_response(&params, &client, StatusCode::FORBIDDEN, msg);
            }
        }
        let (st, payload, cookie) = web_api::handle_logout(&state, &headers, &client);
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
                &params,
                &client,
                StatusCode::METHOD_NOT_ALLOWED,
                "Session-authenticated state-changing requests require HTTP POST",
            );
        }
        let csrf_tok = session_csrf.as_deref().unwrap_or("");
        if let Err(msg) = verify_session_csrf(&headers, csrf_tok, client.peer_is_trusted_proxy) {
            emit_api_audit_log(api_logging, &mode, StatusCode::FORBIDDEN, req_start);
            return auth_error_response(&params, &client, StatusCode::FORBIDDEN, msg);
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
        return auth_error_response(&params, &client, code, err_msg);
    }

    if !is_post && matches!(mode.as_str(), "migrate_preview" | "migrate_apply") {
        emit_api_audit_log(
            api_logging,
            &mode,
            StatusCode::METHOD_NOT_ALLOWED,
            req_start,
        );
        return auth_error_response(
            &params,
            &client,
            StatusCode::METHOD_NOT_ALLOWED,
            "Migration endpoints require HTTP POST",
        );
    }

    if matches!(
        mode.as_str(),
        "run_auto_backup"
            | "download_auto_backup"
            | "restore_auto_backup"
            | "restore_uploaded_backup"
            | "preview_backup_restore"
            | "sqlite_maintenance"
    ) {
        if !is_post {
            emit_api_audit_log(
                api_logging,
                &mode,
                StatusCode::METHOD_NOT_ALLOWED,
                req_start,
            );
            let err_msg = if mode == "sqlite_maintenance" {
                "SQLite maintenance actions require HTTP POST"
            } else {
                "Auto-backup actions require HTTP POST"
            };
            return auth_error_response(&params, &client, StatusCode::METHOD_NOT_ALLOWED, err_msg);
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

    if matches!(mode.as_str(), "history_rerun" | "history_export_nzb") {
        if !is_post {
            emit_api_audit_log(
                api_logging,
                &mode,
                StatusCode::METHOD_NOT_ALLOWED,
                req_start,
            );
            return auth_error_response(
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

    let caller = ApiCaller {
        scope,
        auth_via,
        session_user,
        session_csrf,
        client,
        headers,
    };
    let audit_mode = api_logging.then(|| mode.clone());
    let (status, payload) =
        route_api_mode_inner(state, cfg, mode, params, uploaded, staged_backup, caller).await;
    if let Some(ref logged_mode) = audit_mode {
        emit_api_audit_log(true, logged_mode, status, req_start);
    }
    format_api_response(status, &output_fmt, payload)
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
        "version" => (StatusCode::OK, json!({ "version": API_VERSION })),
        "auth" => {
            let credentials_configured = has_usable_credentials(&cfg);
            let has_web_login = !cfg.web_username.trim().is_empty() && !cfg.web_password.is_empty();
            let scope_label = match scope {
                KeyScope::ApiKey => "api",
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
            let can_manage_queue = authorize_api_call(&cfg, "queue", scope, &client).is_ok();
            let can_write_config = authorize_api_call(&cfg, "set_config", scope, &client).is_ok();
            if scope == KeyScope::NzbKey {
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
            if let Some(tok) = params
                .get("download_token")
                .cloned()
                .filter(|s| !s.trim().is_empty())
            {
                return handle_addurl_download_token(&state, &params, scope, &tok);
            }
            handle_addurl(&engine, &params)
        }
        "addlocalfile" => handle_addlocalfile(&engine, &params).await,
        "queue" => handle_queue(engine, params, state.sabconnect_compat).await,
        "get_files" => handle_get_files(engine, params).await,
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
        "scriptlog" => handle_scriptlog(engine, params).await,
        "status" | "fullstatus" => handle_status(engine, mode == "fullstatus").await,
        "server_stats" => handle_server_stats(engine).await,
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
        "get_config" => handle_get_config(&engine, &cfg, &params),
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
        "set_config" | "config" => handle_set_config(&state, &params),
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
        "indexer_caps" => handle_indexer_caps(&state, &cfg, &params).await,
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
