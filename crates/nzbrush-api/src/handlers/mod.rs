macro_rules! json_map {
    ($($k:literal : $v:expr),* $(,)?) => {
        serde_json::Map::from_iter([
            $(($k.to_string(), serde_json::json!($v)),)*
        ])
    };
}

mod config;
mod history;
mod queue;
mod status;
#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
mod tests_auth_and_tokens;
#[cfg(test)]
mod tests_indexer_hardening;
#[cfg(test)]
mod tests_observability;
#[cfg(test)]
mod tests_retry;
#[cfg(test)]
mod tests_sabconnect;
#[cfg(test)]
mod tests_secrets_and_backups;
#[cfg(test)]
mod tests_upload;
mod upload;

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
    acquire_upload_permit, handle_add_managed_indexer_url, handle_addfile, handle_addlocalfile,
    handle_addurl, multipart_error_response, too_many_uploads_response, upload_timeout_response,
    StreamedUpload, UploadMemoryReliefGuard, UploadRateTracker,
};

use crate::auth::{
    auth_failure_status, authorize_api_action, authorize_api_call, authorize_file_upload,
    evaluate_key, extract_provided_key, has_usable_credentials, is_config_pause,
    is_session_readonly_mode, resolve_client_access, resolve_session_scope,
    validate_early_request_auth, verify_session_csrf, ClientAccess, KeyScope,
    NO_CREDENTIALS_CONFIGURED_MSG,
};
use crate::format::format_api_response;
use crate::search_cache::{
    scrub_indexer_caps, CachedIndexerCaps, CachedSearchItem, IndexerCapsCacheKey, SearchCacheKey,
    SEARCH_CACHE_TTL_SECS,
};
use crate::search_tokens::{
    collect_indexer_secrets, find_valid_indexer_for_entry, is_token_still_valid_in_config,
    sanitize_search_display_url, sanitize_search_guid, sanitize_thumbnail_url,
    sanitize_upstream_field, scrub_secrets_in_text, TokenResourceRef, SEARCH_TOKEN_INVALID_MSG,
};
use crate::web_api;
use crate::{ApiState, MAX_FORM_TEXT_BYTES, MAX_MIGRATE_INI_BYTES, MAX_UPLOAD_FILE_BYTES};
use axum::body::to_bytes;
use axum::extract::{ConnectInfo, FromRequest, Multipart, Query, Request, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use nzbrush_core::config::{
    collect_url_secret_values, redact_url_secrets, redact_urls_in_text, Config, IndexerConfig,
};
use nzbrush_engine::engine::LogQuery;
use nzbrush_engine::indexer::{
    IndexerCaps, IndexerCategoryCap, IndexerSearchQuery, DEFAULT_SEARCH_BUDGET,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

static PROCESS_START: OnceLock<Instant> = OnceLock::new();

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

pub const API_VERSION: &str = env!("CARGO_PKG_VERSION");

fn is_migrate_mode(params: &HashMap<String, String>) -> bool {
    params.get("mode").is_some_and(|m| {
        m.eq_ignore_ascii_case("migrate_preview") || m.eq_ignore_ascii_case("migrate_apply")
    })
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

fn process_uptime() -> String {
    let start = PROCESS_START.get_or_init(Instant::now);
    let secs = start.elapsed().as_secs();
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3600;
    let mins = (secs % 3600) / 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m")
    }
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
    format_api_response(
        code,
        output_fmt,
        json!({
            "status": false,
            "error": err_msg,
        }),
    )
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
        let mut text_bytes_total: usize = 0;

        loop {
            let Some(wait) =
                rate_tracker.next_read_timeout(state.upload_chunk_idle_timeout, upload_deadline)
            else {
                drop(streamed_file);
                return upload_timeout_response(&params);
            };
            let mut field = match tokio::time::timeout(wait, multipart.next_field()).await {
                Err(_) => {
                    drop(streamed_file);
                    return upload_timeout_response(&params);
                }
                Ok(Ok(Some(f))) => f,
                Ok(Ok(None)) => break,
                Ok(Err(e)) => return multipart_error_response(&engine, &params, e, authenticated),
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
                            return too_many_uploads_response(&params);
                        }
                    }
                }

                let cur_is_migrate = is_migrate_mode(&params);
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
                            StreamedUpload::new()
                        });
                        target.append(chunk, max_file_bytes, &upload_tmp_dir)
                    },
                )
                .await;
                if let Err(err) = read_res {
                    drop(streamed);
                    drop(streamed_file);
                    return match err {
                        FieldReadError::Timeout => upload_timeout_response(&params),
                        FieldReadError::Multipart(msg) => {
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
                    return match err {
                        FieldReadError::Timeout => upload_timeout_response(&params),
                        FieldReadError::Multipart(msg) => {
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

        // Drop order (reverse of declaration): `uploaded` is moved into `dispatch_api` and
        // dropped before `relief_guard` runs OS memory relief, and `_parse_permit` is released
        // last so concurrent parse-phase memory remains bounded.
        let _parse_permit: Option<tokio::sync::SemaphorePermit<'_>>;
        let mut relief_guard = UploadMemoryReliefGuard::new();
        let uploaded = if let Some((fname, streamed)) = streamed_file {
            match acquire_upload_permit(&state.upload_semaphore, state.upload_permit_wait_timeout)
                .await
            {
                Ok(permit) => _parse_permit = Some(permit),
                Err(()) => {
                    drop(streamed);
                    return too_many_uploads_response(&params);
                }
            }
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
            Some((fname, bytes))
        } else {
            _parse_permit = None;
            drop(_stream_permit);
            None
        };

        return dispatch_api(state.clone(), peer, headers, params, uploaded, true).await;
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

        return dispatch_api(state, peer, headers, params, None, true).await;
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
        return dispatch_api(state, peer, headers, params, None, true).await;
    }

    // Any other Content-Type, empty body, or missing Content-Type: do not read the body.
    drop(req);
    dispatch_api(state, peer, headers, params, None, true).await
}

enum FieldReadError {
    Timeout,
    Multipart(String),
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

    if !is_post && mode == "run_auto_backup" {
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
            "run_auto_backup requires HTTP POST",
        );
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
    let (status, payload) = route_api_mode(state, cfg, mode, params, uploaded, caller).await;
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
                if scope != KeyScope::ApiKey {
                    return (
                        StatusCode::FORBIDDEN,
                        json!({
                            "status": false,
                            "error": "download_token requires full API key or web session",
                        }),
                    );
                }
                let now_ts = jiff::Timestamp::now().as_second();
                let entry = {
                    let mut store = state.search_tokens.lock();
                    store.take_valid(&tok, now_ts)
                };
                let Some(entry) = entry else {
                    return (
                        StatusCode::BAD_REQUEST,
                        json!({ "status": false, "error": SEARCH_TOKEN_INVALID_MSG }),
                    );
                };
                let live_cfg = engine.config_snapshot();
                let Some(live_idx) = find_valid_indexer_for_entry(&entry, &live_cfg) else {
                    return (
                        StatusCode::BAD_REQUEST,
                        json!({ "status": false, "error": SEARCH_TOKEN_INVALID_MSG }),
                    );
                };
                // Re-verify indexer id, enabled state, and credential version immediately prior to enqueue.
                let verify_cfg = engine.config_snapshot();
                if !is_token_still_valid_in_config(&entry, &verify_cfg) {
                    return (
                        StatusCode::BAD_REQUEST,
                        json!({ "status": false, "error": SEARCH_TOKEN_INVALID_MSG }),
                    );
                }
                let mut secrets = collect_indexer_secrets(&verify_cfg.indexers);
                let (resource_url_without_key, key_param) = match &entry.resource {
                    TokenResourceRef::KeylessIndexerResource {
                        base_url_without_key,
                        key_param,
                    } => {
                        if key_param.is_some() && live_idx.api_key.is_empty() {
                            return (
                                StatusCode::BAD_REQUEST,
                                json!({ "status": false, "error": SEARCH_TOKEN_INVALID_MSG }),
                            );
                        }
                        (base_url_without_key.clone(), key_param.clone())
                    }
                    TokenResourceRef::ExternalUrl(raw_url) => (raw_url.clone(), None),
                };
                secrets.extend(collect_url_secret_values(&resource_url_without_key));
                let display_url = sanitize_search_display_url(
                    &live_idx.name,
                    &resource_url_without_key,
                    &secrets,
                );
                let fetch = nzbrush_engine::engine::ManagedIndexerFetch {
                    indexer_id: entry.indexer_id.clone(),
                    credential_version: entry.credential_version,
                    resource_url_without_key,
                    key_param,
                    display_url,
                };
                let (status, mut body) = handle_add_managed_indexer_url(&engine, &params, fetch);
                if let Some(err_str) = body.get("error").and_then(|v| v.as_str()) {
                    body["error"] = json!(scrub_secrets_in_text(err_str, &secrets));
                }
                return (status, body);
            }
            handle_addurl(&engine, &params)
        }
        "addlocalfile" => handle_addlocalfile(&engine, &params).await,
        "queue" => handle_queue(&engine, &params, state.sabconnect_compat).await,
        "get_files" => handle_get_files(&engine, &params),
        "move_nzf_bulk" => handle_move_nzf_bulk(&engine, &params),
        "switch" => handle_switch(&engine, &params),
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
        "warnings" => handle_warnings(&engine, &params),
        "history" => handle_history(&engine, &params, state.sabconnect_compat),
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
        "retry_all" => match engine.retry_all_failed() {
            Ok(ids) => (StatusCode::OK, json!({ "status": ids })),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "status": false, "error": e.to_string() }),
            ),
        },
        "scriptlog" => handle_scriptlog(&engine, &params),
        "status" | "fullstatus" => handle_status(&engine, mode == "fullstatus"),
        "server_stats" => handle_server_stats(&engine),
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
            let scripts = list_scripts(&cfg);
            (StatusCode::OK, json!({ "scripts": scripts }))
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
            match target.as_str() {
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
            }
        }
        "orphans" => match engine.list_orphans() {
            Ok(list) => (StatusCode::OK, json!({ "status": true, "orphans": list })),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "status": false, "error": e.to_string() }),
            ),
        },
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
        "queue_repair" => match engine.queue_repair() {
            Ok(rep) => (StatusCode::OK, json!({ "status": true, "report": rep })),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "status": false, "error": e.to_string() }),
            ),
        },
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
        "indexer_caps" => handle_indexer_caps(&state, &cfg, &params).await,
        "search_indexers" => {
            let search_query = match IndexerSearchQuery::from_raw_params(
                params
                    .get("search_type")
                    .or_else(|| params.get("t"))
                    .map(|s| s.as_str()),
                params.get("q").map(|s| s.as_str()),
                params.get("cat").map(|s| s.as_str()),
                params.get("season").map(|s| s.as_str()),
                params.get("ep").map(|s| s.as_str()),
                params.get("imdbid").map(|s| s.as_str()),
                params.get("tvdbid").map(|s| s.as_str()),
                params.get("tmdbid").map(|s| s.as_str()),
            ) {
                Ok(sq) => sq,
                Err(msg) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        json!({ "status": false, "error": msg }),
                    );
                }
            };
            if let Err(msg) = search_query.validate_executable() {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({ "status": false, "error": msg }),
                );
            }
            let offset = params
                .get("offset")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let limit = params
                .get("limit")
                .and_then(|s| s.parse().ok())
                .unwrap_or(50);
            let is_truthy = |v: &String| {
                let s = v.trim();
                s == "1" || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("yes")
            };
            let nocache = params.get("nocache").is_some_and(is_truthy)
                || params.get("bypass_cache").is_some_and(is_truthy);
            let pre_indexers: HashMap<String, IndexerConfig> = cfg
                .indexers
                .iter()
                .filter(|i| i.enabled)
                .map(|i| (i.name.to_ascii_lowercase(), i.clone()))
                .collect();
            let enabled_count = pre_indexers.len();
            let pre_cache_key =
                SearchCacheKey::from_structured_request(&search_query, offset, limit, &cfg);

            if !nocache && cfg.search_enabled && enabled_count > 0 {
                let cached_hit = {
                    let mut cache = state.search_cache.lock();
                    cache.get(&pre_cache_key)
                };
                if let Some((cached_items, cache_age_secs)) = cached_hit {
                    let live_by_id: HashMap<&str, &IndexerConfig> = cfg
                        .indexers
                        .iter()
                        .filter(|i| i.enabled && !i.id.is_empty())
                        .map(|i| (i.id.as_str(), i))
                        .collect();
                    let now_ts = jiff::Timestamp::now().as_second();
                    let mut safe_items: Vec<Value> = Vec::with_capacity(cached_items.len());
                    {
                        let mut token_store = state.search_tokens.lock();
                        token_store.prune_expired(now_ts);
                        for item in cached_items {
                            let Some(&live_idx) = live_by_id.get(item.indexer_id.as_str()) else {
                                continue;
                            };
                            if live_idx.credential_version != item.credential_version {
                                continue;
                            }
                            let tok = token_store.mint_from_resource(
                                &item.indexer_id,
                                item.credential_version,
                                item.resource,
                                now_ts,
                            );
                            safe_items.push(json!({
                                "indexer": item.indexer,
                                "guid": item.guid,
                                "title": item.title,
                                "download_url": item.download_url,
                                "download_token": tok,
                                "thumbnail_url": item.thumbnail_url,
                                "category": item.category,
                                "size_bytes": item.size_bytes,
                                "pub_date": item.pub_date,
                            }));
                        }
                    }
                    return (
                        StatusCode::OK,
                        json!({
                            "status": true,
                            "search": {
                                "enabled": cfg.search_enabled,
                                "enabled_indexers": enabled_count,
                                "items": safe_items,
                                "errors": [],
                                "quota_skipped": [],
                                "cached": true,
                                "cache_age_secs": cache_age_secs,
                                "cache_ttl_secs": SEARCH_CACHE_TTL_SECS,
                            }
                        }),
                    );
                }
            }

            let mut all_secrets = collect_indexer_secrets(&cfg.indexers);
            let res = engine
                .search_indexers_query(&search_query, offset, limit)
                .await;

            // Slow-search race guard: capture a fresh config snapshot after the network calls
            // complete and only mint tokens for indexers whose id, enabled state, and
            // credential_version remained unchanged throughout the search.
            let post_cfg = engine.config_snapshot();
            all_secrets.extend(collect_indexer_secrets(&post_cfg.indexers));
            all_secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
            all_secrets.dedup();
            let post_by_id: HashMap<&str, &IndexerConfig> = post_cfg
                .indexers
                .iter()
                .filter(|i| i.enabled && !i.id.is_empty())
                .map(|i| (i.id.as_str(), i))
                .collect();

            let now_ts = jiff::Timestamp::now().as_second();
            let mut safe_items: Vec<Value> = Vec::with_capacity(res.items.len());
            let mut cacheable_items: Vec<CachedSearchItem> = Vec::with_capacity(res.items.len());
            let mut all_items_cache_safe = true;
            {
                let mut token_store = state.search_tokens.lock();
                token_store.prune_expired(now_ts);
                for it in res.items {
                    let Some(pre_idx) = pre_indexers.get(&it.indexer.to_ascii_lowercase()) else {
                        continue;
                    };
                    let Some(&live_idx) = post_by_id.get(pre_idx.id.as_str()) else {
                        continue;
                    };
                    if live_idx.credential_version != pre_idx.credential_version {
                        continue;
                    }
                    let resource = TokenResourceRef::from_download_url(live_idx, &it.download_url);
                    let mut item_secrets = all_secrets.clone();
                    item_secrets.extend(collect_url_secret_values(&it.download_url));
                    if !resource.is_cache_safe(&item_secrets) {
                        all_items_cache_safe = false;
                    }
                    let tok = token_store.mint_from_resource(
                        &live_idx.id,
                        live_idx.credential_version,
                        resource.clone(),
                        now_ts,
                    );
                    let safe_indexer = sanitize_upstream_field(&it.indexer, &item_secrets);
                    let safe_guid = sanitize_search_guid(&it.guid, &item_secrets);
                    let safe_title = sanitize_upstream_field(&it.title, &item_secrets);
                    let safe_url =
                        sanitize_search_display_url(&it.indexer, &it.download_url, &item_secrets);
                    let thumb = it
                        .thumbnail_candidates
                        .iter()
                        .find_map(|c| sanitize_thumbnail_url(Some(c.as_str()), &item_secrets))
                        .or_else(|| {
                            sanitize_thumbnail_url(it.thumbnail_url.as_deref(), &item_secrets)
                        });
                    let safe_category = sanitize_upstream_field(&it.category, &item_secrets);
                    safe_items.push(json!({
                        "indexer": safe_indexer,
                        "guid": safe_guid,
                        "title": safe_title,
                        "download_url": safe_url,
                        "download_token": tok,
                        "thumbnail_url": thumb,
                        "category": safe_category,
                        "size_bytes": it.size_bytes,
                        "pub_date": it.pub_date,
                    }));
                    if all_items_cache_safe {
                        cacheable_items.push(CachedSearchItem {
                            indexer_id: live_idx.id.clone(),
                            credential_version: live_idx.credential_version,
                            resource,
                            indexer: safe_indexer,
                            guid: safe_guid,
                            title: safe_title,
                            download_url: safe_url,
                            thumbnail_url: thumb,
                            category: safe_category,
                            size_bytes: it.size_bytes,
                            pub_date: it.pub_date,
                        });
                    }
                }
            }
            let safe_errors: Vec<(String, String)> = res
                .errors
                .into_iter()
                .map(|(n, e)| {
                    (
                        sanitize_upstream_field(&n, &all_secrets),
                        scrub_secrets_in_text(&e, &all_secrets),
                    )
                })
                .collect();
            let safe_quota_skipped: Vec<Value> = res
                .quota_skipped
                .into_iter()
                .map(|s| {
                    json!({
                        "indexer": sanitize_upstream_field(&s.indexer, &all_secrets),
                        "used": s.used,
                        "limit": s.limit,
                        "window_hours": s.window_hours,
                        "retry_after_secs": s.retry_after_secs,
                    })
                })
                .collect();

            if all_items_cache_safe
                && safe_errors.is_empty()
                && safe_quota_skipped.is_empty()
                && enabled_count > 0
                && post_cfg.search_enabled
            {
                let post_cache_key = SearchCacheKey::from_structured_request(
                    &search_query,
                    offset,
                    limit,
                    &post_cfg,
                );
                if post_cache_key == pre_cache_key {
                    let mut cache = state.search_cache.lock();
                    cache.insert(post_cache_key, cacheable_items);
                }
            }

            (
                StatusCode::OK,
                json!({
                    "status": true,
                    "search": {
                        "enabled": post_cfg.search_enabled,
                        "enabled_indexers": enabled_count,
                        "items": safe_items,
                        "errors": safe_errors,
                        "quota_skipped": safe_quota_skipped,
                        "cached": false,
                        "cache_age_secs": 0,
                        "cache_ttl_secs": SEARCH_CACHE_TTL_SECS,
                    }
                }),
            )
        }
        _ => {
            if let Some(res) =
                web_api::dispatch_web_api(&mode, &state, &cfg, &params, &headers, uploaded.as_ref())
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

const MAX_PAUSE_SECS: u64 = 365 * 24 * 3600;

fn default_newznab_categories() -> Vec<IndexerCategoryCap> {
    [
        ("1000", "Console"),
        ("2000", "Movies"),
        ("3000", "Audio"),
        ("4000", "PC"),
        ("5000", "TV"),
        ("7000", "Books"),
        ("8000", "Other"),
    ]
    .into_iter()
    .map(|(id, name)| IndexerCategoryCap {
        id: id.to_string(),
        name: name.to_string(),
        parent_id: None,
    })
    .collect()
}

fn push_unique_param(
    target: &mut Vec<String>,
    seen: &mut std::collections::HashSet<String>,
    p: &str,
) {
    if seen.insert(p.to_string()) {
        target.push(p.to_string());
    }
}

async fn handle_indexer_caps(
    state: &ApiState,
    cfg: &Config,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let refresh = params.get("refresh").is_some_and(|v| {
        let s = v.trim();
        s == "1" || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("yes")
    });

    let enabled: Vec<IndexerConfig> = cfg.indexers.iter().filter(|i| i.enabled).cloned().collect();
    let enabled_count = enabled.len();

    if !cfg.search_enabled || enabled.is_empty() {
        let defaults = default_newznab_categories();
        return (
            StatusCode::OK,
            json!({
                "status": true,
                "enabled": cfg.search_enabled,
                "enabled_indexers": enabled_count,
                "detected": false,
                "source": "default",
                "categories": defaults,
                "modes": {
                    "search": true,
                    "tvsearch": true,
                    "movie": true,
                },
                "supported_params": {
                    "tvsearch": ["q", "season", "ep", "tvdbid", "imdbid", "tmdbid"],
                    "movie": ["q", "imdbid", "tmdbid"],
                    "all": ["q", "season", "ep", "tvdbid", "imdbid", "tmdbid"],
                },
                "max_limit": Value::Null,
                "indexers": [],
            }),
        );
    }

    struct ResolvedIndexerCaps {
        order_idx: usize,
        name: String,
        cached: bool,
        caps: Option<IndexerCaps>,
    }

    let mut resolved: Vec<ResolvedIndexerCaps> = Vec::with_capacity(enabled.len());
    let mut to_probe: Vec<(usize, IndexerConfig)> = Vec::new();

    if !refresh {
        let mut cache = state.indexer_caps_cache().lock();
        for (order_idx, idx) in enabled.iter().enumerate() {
            if !idx.id.is_empty() {
                let key = IndexerCapsCacheKey {
                    indexer_id: idx.id.clone(),
                    revision: idx.revision,
                    credential_version: idx.credential_version,
                };
                if let Some((entry, _age)) = cache.get(&key) {
                    resolved.push(ResolvedIndexerCaps {
                        order_idx,
                        name: idx.name.clone(),
                        cached: true,
                        caps: entry.caps,
                    });
                    continue;
                }
            }
            to_probe.push((order_idx, idx.clone()));
        }
    } else {
        for (order_idx, idx) in enabled.iter().enumerate() {
            to_probe.push((order_idx, idx.clone()));
        }
    }

    let mut all_secrets = collect_indexer_secrets(&cfg.indexers);
    let mut probed_entries: Vec<(usize, IndexerConfig, Option<IndexerCaps>, bool)> = Vec::new();
    if !to_probe.is_empty() {
        let mut pending: std::collections::BTreeMap<usize, IndexerConfig> =
            std::collections::BTreeMap::new();
        let mut join_set = tokio::task::JoinSet::new();
        for (order_idx, idx) in to_probe {
            pending.insert(order_idx, idx.clone());
            let engine = std::sync::Arc::clone(&state.engine);
            join_set.spawn(async move {
                let res = engine.probe_indexer_caps(&idx).await;
                (order_idx, idx, res)
            });
        }
        let deadline = tokio::time::Instant::now() + DEFAULT_SEARCH_BUDGET;
        while !join_set.is_empty() {
            match tokio::time::timeout_at(deadline, join_set.join_next()).await {
                Ok(Some(Ok((order_idx, idx, res)))) => {
                    pending.remove(&order_idx);
                    match res {
                        Ok(test_res) => probed_entries.push((order_idx, idx, test_res.caps, true)),
                        Err(_) => probed_entries.push((order_idx, idx, None, false)),
                    }
                }
                Ok(Some(Err(_))) => {}
                Ok(None) => break,
                Err(_elapsed) => {
                    join_set.abort_all();
                    while join_set.join_next().await.is_some() {}
                    for (order_idx, idx) in pending {
                        probed_entries.push((order_idx, idx, None, false));
                    }
                    break;
                }
            }
        }
    }

    let post_cfg = state.engine.config_snapshot();
    all_secrets.extend(collect_indexer_secrets(&post_cfg.indexers));
    all_secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    all_secrets.dedup();

    let mut cache_updates: Vec<(IndexerCapsCacheKey, CachedIndexerCaps)> = Vec::new();
    for (order_idx, idx, raw_caps, probe_ok) in probed_entries {
        let scrubbed = raw_caps.map(|c| scrub_indexer_caps(c, &all_secrets));
        if probe_ok && !idx.id.is_empty() && post_cfg.search_enabled {
            let still_matches = post_cfg.indexers.iter().any(|cur| {
                cur.enabled
                    && cur.id == idx.id
                    && cur.revision == idx.revision
                    && cur.credential_version == idx.credential_version
                    && cur.url == idx.url
                    && cur.api_key == idx.api_key
            });
            if still_matches {
                cache_updates.push((
                    IndexerCapsCacheKey {
                        indexer_id: idx.id.clone(),
                        revision: idx.revision,
                        credential_version: idx.credential_version,
                    },
                    CachedIndexerCaps {
                        caps: scrubbed.clone(),
                    },
                ));
            }
        }
        resolved.push(ResolvedIndexerCaps {
            order_idx,
            name: idx.name,
            cached: false,
            caps: scrubbed,
        });
    }

    if !cache_updates.is_empty() {
        let mut cache = state.indexer_caps_cache().lock();
        for (key, value) in cache_updates {
            cache.insert(key, value);
        }
    }

    resolved.sort_by_key(|r| r.order_idx);

    let mut any_caps = false;
    let mut mode_search = false;
    let mut mode_tvsearch = false;
    let mut mode_movie = false;
    let mut max_limit: Option<usize> = None;

    let mut tv_params: Vec<String> = Vec::new();
    let mut tv_seen = std::collections::HashSet::new();
    let mut movie_params: Vec<String> = Vec::new();
    let mut movie_seen = std::collections::HashSet::new();
    let mut all_params: Vec<String> = Vec::new();
    let mut all_seen = std::collections::HashSet::new();

    let mut cat_map: HashMap<String, IndexerCategoryCap> = HashMap::new();
    let mut indexer_summaries: Vec<Value> = Vec::with_capacity(resolved.len());

    for item in resolved {
        let safe_name = sanitize_upstream_field(&item.name, &all_secrets);
        if let Some(caps) = item.caps {
            any_caps = true;
            let idx_search = caps.search_available
                || (!caps.tv_search_available && !caps.movie_search_available);
            let idx_tv = caps.tv_search_available;
            let idx_movie = caps.movie_search_available;
            mode_search |= idx_search;
            mode_tvsearch |= idx_tv;
            mode_movie |= idx_movie;

            if let Some(m) = caps.max_limit {
                max_limit = Some(max_limit.map_or(m, |cur| cur.max(m)));
            }
            for p in &caps.tv_supported_params {
                push_unique_param(&mut tv_params, &mut tv_seen, p);
            }
            for p in &caps.movie_supported_params {
                push_unique_param(&mut movie_params, &mut movie_seen, p);
            }
            for p in &caps.supported_params {
                push_unique_param(&mut all_params, &mut all_seen, p);
            }
            let cats_count = caps.categories.len();
            for cat in caps.categories {
                cat_map.entry(cat.id.clone()).or_insert(cat);
            }
            indexer_summaries.push(json!({
                "name": safe_name,
                "has_caps": true,
                "cached": item.cached,
                "modes": {
                    "search": idx_search,
                    "tvsearch": idx_tv,
                    "movie": idx_movie,
                },
                "categories_count": cats_count,
            }));
        } else {
            indexer_summaries.push(json!({
                "name": safe_name,
                "has_caps": false,
                "cached": item.cached,
                "modes": {
                    "search": false,
                    "tvsearch": false,
                    "movie": false,
                },
                "categories_count": 0,
            }));
        }
    }

    let (categories, detected, source) = if !cat_map.is_empty() {
        let mut cats: Vec<IndexerCategoryCap> = cat_map.into_values().collect();
        cats.sort_by(|a, b| {
            let an = a.id.parse::<u64>().unwrap_or(u64::MAX);
            let bn = b.id.parse::<u64>().unwrap_or(u64::MAX);
            an.cmp(&bn).then_with(|| a.id.cmp(&b.id))
        });
        (cats, true, "detected")
    } else {
        (default_newznab_categories(), false, "default")
    };

    let (modes_json, supported_params_json) = if any_caps {
        (
            json!({
                "search": mode_search,
                "tvsearch": mode_tvsearch,
                "movie": mode_movie,
            }),
            json!({
                "tvsearch": tv_params,
                "movie": movie_params,
                "all": all_params,
            }),
        )
    } else {
        (
            json!({
                "search": true,
                "tvsearch": true,
                "movie": true,
            }),
            json!({
                "tvsearch": ["q", "season", "ep", "tvdbid", "imdbid", "tmdbid"],
                "movie": ["q", "imdbid", "tmdbid"],
                "all": ["q", "season", "ep", "tvdbid", "imdbid", "tmdbid"],
            }),
        )
    };

    (
        StatusCode::OK,
        json!({
            "status": true,
            "enabled": post_cfg.search_enabled,
            "enabled_indexers": enabled_count,
            "detected": detected,
            "source": source,
            "categories": categories,
            "modes": modes_json,
            "supported_params": supported_params_json,
            "max_limit": max_limit,
            "indexers": indexer_summaries,
        }),
    )
}

fn parse_pause_duration_secs(raw: Option<&String>) -> Result<Option<u64>, String> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let s = val.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Ok(None);
    }
    let parsed: Option<u64> = if let Some(num) = s.strip_suffix('s') {
        num.trim().parse::<u64>().ok()
    } else if let Some(num) = s.strip_suffix('m') {
        num.trim()
            .parse::<u64>()
            .ok()
            .and_then(|m| m.checked_mul(60))
    } else if let Some(num) = s.strip_suffix('h') {
        num.trim()
            .parse::<u64>()
            .ok()
            .and_then(|h| h.checked_mul(3600))
    } else {
        // Plain number follows minutes convention
        s.parse::<u64>().ok().and_then(|m| m.checked_mul(60))
    };
    match parsed {
        Some(secs) if secs > 0 && secs <= MAX_PAUSE_SECS => Ok(Some(secs)),
        _ => Err(format!(
            "Invalid pause duration '{val}' (use positive minutes or suffix s/m/h, e.g. 15, 30s, 2h)"
        )),
    }
}

fn format_pause_int(remaining_secs: u64) -> String {
    if remaining_secs == 0 {
        return "0".to_string();
    }
    let h = remaining_secs / 3600;
    let m = (remaining_secs % 3600) / 60;
    let s = remaining_secs % 60;
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m}:{s:02}")
    }
}

pub(super) fn run_batch_delete<E: std::fmt::Display>(
    target_ids: Vec<String>,
    del_files: bool,
    record_kind: &str,
    mut delete_one: impl FnMut(&str, bool) -> Result<nzbrush_engine::engine::DeleteItemReport, E>,
) -> Value {
    let mut results = Vec::with_capacity(target_ids.len());
    let mut failed_ids = Vec::new();
    let mut errors = Vec::new();
    for id in target_ids {
        match delete_one(&id, del_files) {
            Ok(rep) => {
                let item_ok = rep.record_removed && (!del_files || rep.files_deleted);
                if !item_ok {
                    failed_ids.push(id.clone());
                    if let Some(ref fe) = rep.file_error {
                        let label = if rep.name.is_empty() {
                            id.as_str()
                        } else {
                            rep.name.as_str()
                        };
                        errors.push(format!("{label}: {fe}"));
                    } else {
                        errors.push(format!("{id}: failed to remove {record_kind} record"));
                    }
                }
                results.push(rep);
            }
            Err(e) => {
                failed_ids.push(id.clone());
                errors.push(format!("{id}: {e}"));
                results.push(nzbrush_engine::engine::DeleteItemReport {
                    nzo_id: id,
                    name: String::new(),
                    record_removed: false,
                    files_requested: del_files,
                    files_deleted: false,
                    target_path: None,
                    file_error: Some(e.to_string()),
                });
            }
        }
    }
    let all_ok = failed_ids.is_empty();
    let mut body = json!({
        "status": all_ok,
        "del_files": del_files,
        "results": results,
        "failed_ids": failed_ids,
    });
    if !errors.is_empty() {
        body["error"] = json!(errors.join("; "));
    }
    body
}

pub(super) fn build_shared_runtime_fields(
    cfg: &Config,
    diag: &nzbrush_engine::engine::EngineDiagnostics,
    warnings_count: usize,
) -> (u64, serde_json::Map<String, Value>) {
    let (free1_gb, total1_gb) = query_disk_space_gb(&cfg.download_dir);
    let (free2_gb, total2_gb) = if cfg.complete_dir == cfg.download_dir {
        (free1_gb, total1_gb)
    } else {
        query_disk_space_gb(&cfg.complete_dir)
    };
    let effective_limit_bps = effective_speedlimit_bps(cfg, diag.bandwidth_limit_bps);
    let speedlimit_display = compute_speedlimit_display(cfg, effective_limit_bps);
    let have_quota = cfg.download_quota_limit() > 0;
    let left_quota_bytes = if have_quota {
        cfg.download_quota_limit()
            .saturating_sub(diag.quota_bytes_used)
    } else {
        0
    };
    let map = json_map! {
        "version": API_VERSION,
        "paused": diag.global_paused,
        "pause_int": format_pause_int(diag.pause_remaining_secs),
        "pause_until": diag.pause_until_ts,
        "paused_all": diag.global_paused && diag.pp_paused,
        "pp_paused": diag.pp_paused,
        "diskspace1": format!("{free1_gb:.2}"),
        "diskspace1_norm": format_disk_norm(free1_gb),
        "diskspace2": format!("{free2_gb:.2}"),
        "diskspace2_norm": format_disk_norm(free2_gb),
        "diskspacetotal1": format!("{total1_gb:.2}"),
        "diskspacetotal2": format!("{total2_gb:.2}"),
        "download_dir": cfg.download_dir.to_string_lossy(),
        "complete_dir": cfg.complete_dir.to_string_lossy(),
        "speedlimit": speedlimit_display,
        "speedlimit_abs": effective_limit_bps.to_string(),
        "have_warnings": warnings_count.to_string(),
        "finishaction": Value::Null,
        "quota": format_short_bytes(cfg.download_quota_limit()),
        "have_quota": have_quota,
        "left_quota": format_short_bytes(left_quota_bytes),
        "cache_art": estimate_cache_art(diag.current_cache_bytes),
        "cache_size": format_short_bytes(diag.current_cache_bytes as u64),
        "kbpersec": format!("{:.2}", diag.current_bytes_per_sec / 1024.0),
    };
    (left_quota_bytes, map)
}

pub(super) fn parse_log_level_param(raw: &str) -> Option<u8> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(n) = trimmed.parse::<u8>() {
        return Some(n.min(3));
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "error" | "err" | "warn" | "warning" => Some(0),
        "info" => Some(1),
        "debug" => Some(2),
        "trace" => Some(3),
        _ => None,
    }
}

const BYTE_UNIT_MULTIPLIERS: [(&str, u64); 9] = [
    ("GIB", 1024 * 1024 * 1024),
    ("GB", 1024 * 1024 * 1024),
    ("G", 1024 * 1024 * 1024),
    ("MIB", 1024 * 1024),
    ("MB", 1024 * 1024),
    ("M", 1024 * 1024),
    ("KIB", 1024),
    ("KB", 1024),
    ("K", 1024),
];

/// Parse a non-negative integer or unit-suffixed byte count (`K`/`KB`/`KiB`/`M`/`MB`/`MiB`/`G`/`GB`/`GiB`,
/// plus optional trailing `B`). Rejects empty, negative, or `%` inputs.
pub(super) fn parse_byte_size_with_units(raw: &str, allow_b_suffix: bool) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') || s.ends_with('%') {
        return None;
    }
    if let Ok(bytes) = s.parse::<u64>() {
        return Some(bytes);
    }
    let up = s.to_ascii_uppercase();
    for (suffix, mult) in BYTE_UNIT_MULTIPLIERS {
        if let Some(num) = up.strip_suffix(suffix) {
            let v: f64 = num.trim().parse().ok()?;
            if !v.is_finite() || v < 0.0 {
                return None;
            }
            let scaled = (v * mult as f64).round();
            return Some(if scaled >= u64::MAX as f64 {
                u64::MAX
            } else {
                scaled as u64
            });
        }
    }
    if allow_b_suffix {
        if let Some(num) = up.strip_suffix('B') {
            return num.trim().parse::<u64>().ok();
        }
    }
    None
}

/// Parse speedlimit value into `(effective_bps, optional_percent)`:
/// - `"0"` or `"0%"` -> `(0, Some(0))` (unlimited)
/// - `<N>%` or bare `1..=100` (when `allow_bare_percent`) -> percentage of `bandwidth_max_bps`
/// - `<N>K/M/G` or bare `> 100` -> absolute bytes/sec
fn parse_speed_limit_spec(
    raw: &str,
    bandwidth_max_bps: u64,
    allow_bare_percent: bool,
) -> Option<(u64, Option<u8>)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(num) = s.strip_suffix('%') {
        let pct_f: f64 = num.trim().parse().ok()?;
        let pct = pct_f.round().clamp(0.0, 100.0) as u8;
        if pct == 0 {
            return Some((0, Some(0)));
        }
        let eff = if bandwidth_max_bps > 0 {
            ((bandwidth_max_bps as u128 * pct as u128) / 100) as u64
        } else {
            0
        };
        return Some((eff, Some(pct)));
    }
    if let Ok(n) = s.parse::<u64>() {
        if n == 0 {
            return Some((0, Some(0)));
        }
        if allow_bare_percent && n <= 100 {
            let pct = n as u8;
            let eff = if bandwidth_max_bps > 0 {
                ((bandwidth_max_bps as u128 * pct as u128) / 100) as u64
            } else {
                0
            };
            return Some((eff, Some(pct)));
        }
        return Some((n, None));
    }
    parse_byte_size_with_units(s, false).map(|b| (b, None))
}

fn format_speed(bps: f64) -> String {
    if bps >= 1_048_576.0 {
        format!("{:.2} M", bps / 1_048_576.0)
    } else if bps >= 1024.0 {
        format!("{:.1} K", bps / 1024.0)
    } else {
        format!("{:.0} B", bps)
    }
}

fn format_mb(bytes: u64) -> String {
    let mb = bytes as f64 / 1_048_576.0;
    format!("{mb:.2} MB")
}

fn format_short_bytes(bytes: u64) -> String {
    if bytes == 0 {
        "0 B".to_string()
    } else if bytes >= 1_073_741_824 {
        format!("{:.1} G", bytes as f64 / 1_073_741_824.0)
    } else if bytes >= 1_048_576 {
        format!("{:.1} M", bytes as f64 / 1_048_576.0)
    } else if bytes >= 1024 {
        format!("{:.0} K", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn format_bandwidth_max(bps: u64) -> String {
    if bps == 0 {
        String::new()
    } else if bps.is_multiple_of(1024 * 1024 * 1024) {
        format!("{}G", bps / (1024 * 1024 * 1024))
    } else if bps.is_multiple_of(1024 * 1024) {
        format!("{}M", bps / (1024 * 1024))
    } else if bps.is_multiple_of(1024) {
        format!("{}K", bps / 1024)
    } else {
        bps.to_string()
    }
}

fn format_disk_norm(gb: f64) -> String {
    if gb >= 1024.0 {
        format!("{:.1} T", gb / 1024.0)
    } else {
        format!("{gb:.1} G")
    }
}

fn estimate_cache_art(cache_bytes: usize) -> String {
    if cache_bytes == 0 {
        "0".to_string()
    } else {
        cache_bytes.div_ceil(768_000).to_string()
    }
}

fn effective_speedlimit_bps(cfg: &Config, diag_bandwidth_limit_bps: u64) -> u64 {
    if diag_bandwidth_limit_bps > 0 {
        diag_bandwidth_limit_bps
    } else if cfg.speedlimit_percent.is_none() && cfg.bandwidth_max_bps > 0 {
        cfg.bandwidth_max_bps
    } else {
        0
    }
}

fn compute_speedlimit_display(cfg: &Config, effective_limit_bps: u64) -> String {
    if let Some(p) = cfg.speedlimit_percent {
        p.to_string()
    } else if effective_limit_bps == 0 {
        "0".to_string()
    } else if cfg.bandwidth_max_bps > 0 {
        let pct =
            ((effective_limit_bps as u128 * 100) / cfg.bandwidth_max_bps as u128).clamp(1, 100);
        pct.to_string()
    } else {
        effective_limit_bps.to_string()
    }
}

/// Query filesystem free and total space in bytes for `path` (falling back to nearest existing ancestor).
pub(crate) fn query_disk_space_bytes(path: &Path) -> (u64, u64) {
    #[cfg(unix)]
    {
        let mut probe = path;
        while !probe.exists() {
            match probe.parent() {
                Some(p) => probe = p,
                None => return (0, 0),
            }
        }
        let Ok(out) = std::process::Command::new("df")
            .args(["-Pk"])
            .arg(probe)
            .output()
        else {
            return (0, 0);
        };
        if !out.status.success() {
            return (0, 0);
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if let Some(pct_idx) = cols.iter().position(|c| c.ends_with('%')) {
                if pct_idx >= 3 {
                    let total_kib = cols[pct_idx - 3].parse::<u64>().unwrap_or(0);
                    let avail_kib = cols[pct_idx - 1].parse::<u64>().unwrap_or(0);
                    return (
                        avail_kib.saturating_mul(1024),
                        total_kib.saturating_mul(1024),
                    );
                }
            }
        }
        (0, 0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        (0, 0)
    }
}

/// Query filesystem free and total space in GiB for `path` (falling back to nearest existing ancestor).
fn query_disk_space_gb(path: &Path) -> (f64, f64) {
    let (avail_bytes, total_bytes) = query_disk_space_bytes(path);
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    (avail_bytes as f64 / GIB, total_bytes as f64 / GIB)
}
