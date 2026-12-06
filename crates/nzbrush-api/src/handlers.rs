use crate::auth::{
    auth_failure_status, authorize_api_call, authorize_file_upload, evaluate_key,
    extract_provided_key, extract_session_id, is_auth_enabled, is_session_readonly_mode,
    resolve_client_access, validate_early_request_auth, verify_session_csrf, KeyScope,
};
use crate::format::format_api_response;
use crate::web_api;
use crate::{ApiState, MAX_FORM_TEXT_BYTES, MAX_UPLOAD_FILE_BYTES};
use axum::body::to_bytes;
use axum::extract::{ConnectInfo, FromRequest, Multipart, Query, Request, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use nzbrush_core::config::{
    mask_secret, redact_url_secrets, redact_urls_in_text, CategoryConfig, Config, DupAction,
    EncryptedArchivePolicy, IndexerConfig, InetExposure, IpVersion, NotificationChannel,
    NotificationChannelKind, PostProcessLevel, Priority, QuotaPeriod, ServerConfig, TlsVerifyLevel,
    UnwantedExtAction, SECRET_MASK,
};
use nzbrush_core::state::{HistoryRecord, JobRecord, JobStatus, StageLogEntry};
use nzbrush_engine::engine::{AddJobOptions, DeleteItemReport, NzbEngine};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const API_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Maximum number of concurrent uploads allowed in the in-memory materialization and parse phase.
pub const MAX_CONCURRENT_UPLOADS: usize = 2;

/// Maximum number of concurrent full-API-key / UI multipart file upload streams in flight.
pub const MAX_CONCURRENT_UPLOAD_STREAMS: usize = 24;

/// Maximum number of concurrent NZB-key multipart file upload streams in flight.
/// Isolated from `MAX_CONCURRENT_UPLOAD_STREAMS` so low-privilege NZB-key callers cannot starve
/// full API key or UI uploads.
pub const MAX_CONCURRENT_NZB_UPLOAD_STREAMS: usize = 8;

/// Maximum idle duration allowed between consecutive chunks or fields while streaming a POST body.
pub const UPLOAD_CHUNK_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Window over which minimum upload throughput is enforced while streaming a multipart body.
pub const UPLOAD_MIN_RATE_WINDOW: Duration = Duration::from_secs(30);

/// Minimum number of bytes that must arrive during each `UPLOAD_MIN_RATE_WINDOW` (64 KiB / 30s).
pub const UPLOAD_MIN_RATE_BYTES: usize = 64 * 1024;

/// Maximum total wall-clock duration allowed to stream a single multipart upload body (30 min).
pub const UPLOAD_TOTAL_TIMEOUT: Duration = Duration::from_secs(1800);

/// Maximum time an upload waits in queue for a streaming or parse concurrency permit before 503.
pub const UPLOAD_PERMIT_WAIT_TIMEOUT: Duration = Duration::from_secs(60);

/// Minimum peak upload buffer size (16 MiB) that triggers OS malloc pressure relief on drop.
#[cfg(target_os = "macos")]
const MALLOC_RELIEF_THRESHOLD_BYTES: usize = 16 * 1024 * 1024;

static PROCESS_START: OnceLock<Instant> = OnceLock::new();

#[cfg(target_os = "macos")]
fn release_os_memory_if_large(peak_bytes: usize) {
    if peak_bytes >= MALLOC_RELIEF_THRESHOLD_BYTES {
        extern "C" {
            fn malloc_zone_pressure_relief(zone: *mut std::ffi::c_void, goal: usize) -> usize;
        }
        // SAFETY: Passing a null zone asks libmalloc to relieve memory pressure across all
        // default zones; goal=0 requests returning as much free memory as possible.
        unsafe {
            let _ = malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn release_os_memory_if_large(_peak_bytes: usize) {}

/// Drop guard that triggers OS memory relief once any large temporary upload buffer has been freed.
struct UploadMemoryReliefGuard {
    peak_bytes: usize,
}

impl UploadMemoryReliefGuard {
    fn new() -> Self {
        Self { peak_bytes: 0 }
    }

    fn note_bytes(&mut self, bytes: usize) {
        if bytes > self.peak_bytes {
            self.peak_bytes = bytes;
        }
    }
}

impl Drop for UploadMemoryReliefGuard {
    fn drop(&mut self) {
        release_os_memory_if_large(self.peak_bytes);
    }
}

/// Spill multipart file uploads larger than 2 MiB to a temporary file inside
/// `<admin_dir>/upload_tmp` while streaming so concurrent uploads keep bounded in-memory buffers
/// and never trigger repeated `Vec` reallocations or multi-hundred-MiB allocator retention.
const UPLOAD_MEM_SPILL_THRESHOLD: usize = 2 * 1024 * 1024;
const UPLOAD_HEAD_SNIFF_BYTES: usize = 64 * 1024;

enum StreamedUpload {
    Mem(Vec<u8>),
    File {
        file: tempfile::NamedTempFile,
        len: usize,
        head: Vec<u8>,
    },
}

impl StreamedUpload {
    fn new() -> Self {
        Self::Mem(Vec::new())
    }

    fn append(&mut self, chunk: &[u8], max_bytes: usize, tmp_dir: &Path) -> Result<(), String> {
        use std::io::Write;
        match self {
            Self::Mem(buf) => {
                let new_len = buf
                    .len()
                    .checked_add(chunk.len())
                    .filter(|&n| n <= max_bytes)
                    .ok_or_else(|| {
                        format!("File upload exceeds maximum size of {max_bytes} bytes")
                    })?;
                if new_len > UPLOAD_MEM_SPILL_THRESHOLD {
                    std::fs::create_dir_all(tmp_dir)
                        .map_err(|e| format!("Failed creating upload temp directory: {e}"))?;
                    let mut tmp = tempfile::NamedTempFile::new_in(tmp_dir)
                        .map_err(|e| format!("Failed creating upload temp file: {e}"))?;
                    tmp.write_all(buf)
                        .and_then(|_| tmp.write_all(chunk))
                        .map_err(|e| format!("Failed writing upload temp file: {e}"))?;
                    let head_len = buf.len().min(UPLOAD_HEAD_SNIFF_BYTES);
                    let mut head = Vec::with_capacity(UPLOAD_HEAD_SNIFF_BYTES);
                    head.extend_from_slice(&buf[..head_len]);
                    if head.len() < UPLOAD_HEAD_SNIFF_BYTES {
                        let rem = (UPLOAD_HEAD_SNIFF_BYTES - head.len()).min(chunk.len());
                        head.extend_from_slice(&chunk[..rem]);
                    }
                    *self = Self::File {
                        file: tmp,
                        len: new_len,
                        head,
                    };
                    Ok(())
                } else {
                    append_upload_chunk(buf, chunk, max_bytes)
                }
            }
            Self::File { file, len, head } => {
                let new_len = len
                    .checked_add(chunk.len())
                    .filter(|&n| n <= max_bytes)
                    .ok_or_else(|| {
                        format!("File upload exceeds maximum size of {max_bytes} bytes")
                    })?;
                file.write_all(chunk)
                    .map_err(|e| format!("Failed writing upload temp file: {e}"))?;
                if head.len() < UPLOAD_HEAD_SNIFF_BYTES {
                    let rem = (UPLOAD_HEAD_SNIFF_BYTES - head.len()).min(chunk.len());
                    head.extend_from_slice(&chunk[..rem]);
                }
                *len = new_len;
                Ok(())
            }
        }
    }

    fn into_bytes(self, filename: &str) -> Result<Vec<u8>, String> {
        use std::io::{Read, Seek, SeekFrom};
        match self {
            Self::Mem(buf) => Ok(buf),
            Self::File {
                mut file,
                len,
                head,
            } => {
                let lower = filename.to_ascii_lowercase();
                let looks_like_container = head.starts_with(&[0x1f, 0x8b])
                    || lower.ends_with(".gz")
                    || head.starts_with(b"BZh")
                    || lower.ends_with(".bz2")
                    || head.starts_with(&[0x50, 0x4B, 0x03, 0x04])
                    || lower.ends_with(".zip")
                    || head.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
                    || lower.ends_with(".7z")
                    || head.starts_with(b"Rar!\x1a\x07")
                    || lower.ends_with(".rar");
                // Fast-reject huge non-container, non-XML uploads using the 64 KiB prefix without
                // ever pulling the full multi-hundred-MiB payload into RAM.
                if !looks_like_container && (head.contains(&0) || !head.contains(&b'<')) {
                    return Ok(head);
                }
                file.seek(SeekFrom::Start(0))
                    .map_err(|e| format!("Failed rewinding upload temp file: {e}"))?;
                let mut out = Vec::with_capacity(len);
                file.read_to_end(&mut out)
                    .map_err(|e| format!("Failed reading upload temp file: {e}"))?;
                Ok(out)
            }
        }
    }
}

/// Append a streamed chunk into `buf` without exceeding `max_bytes` or doubling past `max_bytes`.
///
/// Once the buffer reaches 1 MiB, capacity grows by at most ~10% per step (minimum 1 MiB) and is
/// clamped to `max_bytes`, keeping peak allocation within ~1.1x of payload size.
fn append_upload_chunk(
    buf: &mut Vec<u8>,
    chunk: &[u8],
    max_bytes: usize,
) -> Result<(), String> {
    let new_len = buf
        .len()
        .checked_add(chunk.len())
        .filter(|&n| n <= max_bytes)
        .ok_or_else(|| format!("File upload exceeds maximum size of {max_bytes} bytes"))?;
    if new_len > buf.capacity() {
        let current_cap = buf.capacity();
        let next_cap = if current_cap < 1024 * 1024 {
            (current_cap.max(64 * 1024) * 2).max(new_len)
        } else {
            let step = (current_cap / 10).max(1024 * 1024);
            current_cap.saturating_add(step).max(new_len)
        }
        .min(max_bytes);
        buf.reserve_exact(next_cap - buf.len());
    }
    buf.extend_from_slice(chunk);
    Ok(())
}

async fn acquire_upload_permit(
    semaphore: &tokio::sync::Semaphore,
    wait_timeout: Duration,
) -> Result<tokio::sync::SemaphorePermit<'_>, ()> {
    match tokio::time::timeout(wait_timeout, semaphore.acquire()).await {
        Ok(Ok(permit)) => Ok(permit),
        Ok(Err(_)) | Err(_) => Err(()),
    }
}

struct UploadRateTracker {
    window: Duration,
    min_bytes: usize,
    window_start: tokio::time::Instant,
    window_bytes: usize,
}

impl UploadRateTracker {
    fn new(window: Duration, min_bytes: usize, now: tokio::time::Instant) -> Self {
        Self {
            window,
            min_bytes,
            window_start: now,
            window_bytes: 0,
        }
    }

    fn reset(&mut self, now: tokio::time::Instant) {
        self.window_start = now;
        self.window_bytes = 0;
    }

    fn record_bytes(&mut self, bytes: usize, now: tokio::time::Instant) -> bool {
        if !self.window.is_zero() && self.min_bytes > 0 {
            let window_end = self.window_start + self.window;
            if now >= window_end {
                if self.window_bytes < self.min_bytes {
                    return false;
                }
                self.window_start = window_end;
                self.window_bytes = 0;
                if now >= self.window_start + self.window {
                    return false;
                }
            }
        }
        self.window_bytes = self.window_bytes.saturating_add(bytes);
        true
    }

    fn next_read_timeout(
        &mut self,
        chunk_idle_timeout: Duration,
        deadline: tokio::time::Instant,
    ) -> Option<Duration> {
        let now = tokio::time::Instant::now();
        let remaining = deadline.checked_duration_since(now)?;
        if remaining.is_zero() {
            return None;
        }
        let mut wait = chunk_idle_timeout.min(remaining);
        if !self.window.is_zero() && self.min_bytes > 0 {
            let window_end = self.window_start + self.window;
            if now >= window_end {
                if self.window_bytes < self.min_bytes {
                    return None;
                }
                self.window_start = window_end;
                self.window_bytes = 0;
                if now >= self.window_start + self.window {
                    return None;
                }
            }
            if self.window_bytes < self.min_bytes {
                let rate_remaining = (self.window_start + self.window).checked_duration_since(now)?;
                if rate_remaining.is_zero() {
                    return None;
                }
                wait = wait.min(rate_remaining);
            }
        }
        Some(wait)
    }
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

fn auth_error_response(
    params: &HashMap<String, String>,
    code: StatusCode,
    err_msg: &str,
) -> Response {
    let output_fmt = params
        .get("output")
        .map(|s| s.as_str())
        .unwrap_or("json");
    format_api_response(
        code,
        output_fmt,
        json!({
            "status": false,
            "error": err_msg,
        }),
    )
}

fn multipart_error_response(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
    err: impl std::fmt::Display,
    authenticated: bool,
) -> Response {
    let err_str = redact_urls_in_text(&err.to_string());
    let msg = format!("Multipart upload error: {err_str}");
    if authenticated {
        let _ = engine.store.record_warning("WARNING", &msg);
    }
    let output_fmt = params
        .get("output")
        .map(|s| s.as_str())
        .unwrap_or("json");
    format_api_response(
        StatusCode::OK,
        output_fmt,
        json!({
            "status": false,
            "nzo_ids": [],
            "error": msg,
        }),
    )
}

fn upload_timeout_response(params: &HashMap<String, String>) -> Response {
    let output_fmt = params
        .get("output")
        .map(|s| s.as_str())
        .unwrap_or("json");
    format_api_response(
        StatusCode::REQUEST_TIMEOUT,
        output_fmt,
        json!({
            "status": false,
            "error": "Upload timed out",
        }),
    )
}

fn too_many_uploads_response(params: &HashMap<String, String>) -> Response {
    let output_fmt = params
        .get("output")
        .map(|s| s.as_str())
        .unwrap_or("json");
    format_api_response(
        StatusCode::SERVICE_UNAVAILABLE,
        output_fmt,
        json!({
            "status": false,
            "error": "Too many concurrent uploads",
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
                return auth_error_response(&params, StatusCode::FORBIDDEN, msg);
            }
        }
        let mut authenticated = if session_authed {
            true
        } else {
            match validate_early_request_auth(&cfg, &params, &headers, &client) {
                Ok(is_authed) => is_authed,
                Err((code, msg)) => return auth_error_response(&params, code, msg),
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
            let Some(wait) = rate_tracker
                .next_read_timeout(state.upload_chunk_idle_timeout, upload_deadline)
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
                        .map(|m| m.eq_ignore_ascii_case("addfile") || m.eq_ignore_ascii_case("retry"))
                        .unwrap_or(false));

            if is_file_field {
                let key_scope = if session_authed {
                    let mode_l = params
                        .get("mode")
                        .map(|s| s.to_ascii_lowercase())
                        .unwrap_or_else(|| "addfile".into());
                    let eff_mode = if mode_l.is_empty() { "addfile" } else { mode_l.as_str() };
                    match authorize_api_call(&cfg, eff_mode, KeyScope::ApiKey, &client) {
                        Ok(()) => KeyScope::ApiKey,
                        Err(msg) => return auth_error_response(&params, StatusCode::FORBIDDEN, msg),
                    }
                } else {
                    match authorize_file_upload(&cfg, &params, &headers, &client) {
                        Ok(scope) => scope,
                        Err((code, msg)) => return auth_error_response(&params, code, msg),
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

                let mut streamed: Option<StreamedUpload> = None;
                loop {
                    let Some(wait) = rate_tracker
                        .next_read_timeout(state.upload_chunk_idle_timeout, upload_deadline)
                    else {
                        drop(streamed);
                        drop(streamed_file);
                        return upload_timeout_response(&params);
                    };
                    match tokio::time::timeout(wait, field.chunk()).await {
                        Err(_) => {
                            drop(streamed);
                            drop(streamed_file);
                            return upload_timeout_response(&params);
                        }
                        Ok(Ok(Some(chunk))) => {
                            if chunk.is_empty() {
                                continue;
                            }
                            if !rate_tracker.record_bytes(chunk.len(), tokio::time::Instant::now())
                            {
                                drop(streamed);
                                drop(streamed_file);
                                return upload_timeout_response(&params);
                            }
                            let target = streamed.get_or_insert_with(|| {
                                streamed_file = None;
                                StreamedUpload::new()
                            });
                            if let Err(e) =
                                target.append(&chunk, MAX_UPLOAD_FILE_BYTES, &upload_tmp_dir)
                            {
                                drop(streamed);
                                drop(streamed_file);
                                return multipart_error_response(
                                    &engine,
                                    &params,
                                    e,
                                    authenticated,
                                );
                            }
                        }
                        Ok(Ok(None)) => break,
                        Ok(Err(e)) => {
                            drop(streamed);
                            drop(streamed_file);
                            return multipart_error_response(&engine, &params, e, authenticated);
                        }
                    }
                }

                let fname = file_name.unwrap_or_else(|| "upload.nzb".to_string());
                if let Some(s) = streamed {
                    streamed_file = Some((fname, s));
                } else if streamed_file.is_none() {
                    streamed_file = Some((fname, StreamedUpload::new()));
                }
            } else {
                let mut text_buf = Vec::new();
                loop {
                    let Some(wait) = rate_tracker
                        .next_read_timeout(state.upload_chunk_idle_timeout, upload_deadline)
                    else {
                        drop(streamed_file);
                        return upload_timeout_response(&params);
                    };
                    match tokio::time::timeout(wait, field.chunk()).await {
                        Err(_) => {
                            drop(streamed_file);
                            return upload_timeout_response(&params);
                        }
                        Ok(Ok(Some(chunk))) => {
                            if !chunk.is_empty()
                                && !rate_tracker
                                    .record_bytes(chunk.len(), tokio::time::Instant::now())
                            {
                                drop(streamed_file);
                                return upload_timeout_response(&params);
                            }
                            text_bytes_total = match text_bytes_total.checked_add(chunk.len()) {
                                Some(n) if n <= MAX_FORM_TEXT_BYTES => n,
                                _ => {
                                    drop(streamed_file);
                                    return multipart_error_response(
                                        &engine,
                                        &params,
                                        format!(
                                            "Form fields exceed maximum cumulative size of {MAX_FORM_TEXT_BYTES} bytes"
                                        ),
                                        authenticated,
                                    );
                                }
                            };
                            text_buf.extend_from_slice(&chunk);
                        }
                        Ok(Ok(None)) => break,
                        Ok(Err(e)) => {
                            drop(streamed_file);
                            return multipart_error_response(&engine, &params, e, authenticated);
                        }
                    }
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
        if let Err((code, msg)) = validate_early_request_auth(&cfg, &params, &headers, &client) {
            return auth_error_response(&params, code, msg);
        }

        let query_has_apikey = has_nonempty_apikey(&params);

        let body_bytes = match tokio::time::timeout(
            state.upload_chunk_idle_timeout,
            to_bytes(req.into_body(), MAX_FORM_TEXT_BYTES),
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
                let output_fmt = params
                    .get("output")
                    .map(|s| s.as_str())
                    .unwrap_or("json");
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
            merge_form_param(&mut params, k.into_owned(), v.into_owned(), query_has_apikey);
        }

        return dispatch_api(state, peer, headers, params, None, true).await;
    }

    // Any other Content-Type, empty body, or missing Content-Type: do not read the body.
    drop(req);
    dispatch_api(state, peer, headers, params, None, true).await
}

fn resolve_session_scope(
    state: &ApiState,
    cfg: &Config,
    headers: &HeaderMap,
) -> Option<(String, String)> {
    if cfg.web_username.trim().is_empty() || cfg.web_password.is_empty() {
        return None;
    }
    let sid = extract_session_id(headers)?;
    let now = jiff::Timestamp::now().as_second();
    let mut guard = state.sessions.lock();
    if let Some(sess) = guard.get(sid) {
        if now >= sess.expires_at {
            guard.remove(sid);
            return None;
        }
    }
    let sess = guard.get_mut(sid)?;
    sess.last_seen = now;
    Some((sess.username.clone(), sess.csrf_token.clone()))
}

async fn dispatch_api(
    state: ApiState,
    peer: Option<SocketAddr>,
    headers: HeaderMap,
    mut params: HashMap<String, String>,
    uploaded: Option<(String, Vec<u8>)>,
    is_post: bool,
) -> Response {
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
            return auth_error_response(
                &params,
                StatusCode::METHOD_NOT_ALLOWED,
                "Web login requires HTTP POST",
            );
        }
        let (st, payload, cookie) = web_api::handle_login(&state, &params, &headers, &client);
        let resp = format_api_response(st, &output_fmt, payload);
        return web_api::attach_set_cookie(resp, cookie);
    }
    if mode == "logout" {
        if let Some(ref csrf_tok) = session_csrf {
            if !is_post {
                return auth_error_response(
                    &params,
                    StatusCode::METHOD_NOT_ALLOWED,
                    "Session logout requires HTTP POST",
                );
            }
            if let Err(msg) = verify_session_csrf(&headers, csrf_tok, client.peer_is_trusted_proxy)
            {
                return auth_error_response(&params, StatusCode::FORBIDDEN, msg);
            }
        }
        let (st, payload, cookie) = web_api::handle_logout(&state, &headers, &client);
        let resp = format_api_response(st, &output_fmt, payload);
        return web_api::attach_set_cookie(resp, cookie);
    }

    // Enforce method + CSRF protection for cookie-authenticated web sessions on all non-readonly modes.
    if auth_via == "session" && !is_session_readonly_mode(&mode, &params) {
        if !is_post {
            return auth_error_response(
                &params,
                StatusCode::METHOD_NOT_ALLOWED,
                "Session-authenticated state-changing requests require HTTP POST",
            );
        }
        let csrf_tok = session_csrf.as_deref().unwrap_or("");
        if let Err(msg) = verify_session_csrf(&headers, csrf_tok, client.peer_is_trusted_proxy) {
            return auth_error_response(&params, StatusCode::FORBIDDEN, msg);
        }
    }

    if let Err(err_msg) = authorize_api_call(&cfg, &mode, scope, &client) {
        return auth_error_response(&params, auth_failure_status(scope), err_msg);
    }

    let (status, payload) = match mode.as_str() {
        "version" => (StatusCode::OK, json!({ "version": API_VERSION })),
        "auth" => {
            let has_web_login = !cfg.web_username.trim().is_empty() && !cfg.web_password.is_empty();
            let scope_label = match scope {
                KeyScope::ApiKey => "api",
                KeyScope::NzbKey => "nzb",
                KeyScope::Invalid => "invalid",
                KeyScope::None => "none",
            };
            let can_add_nzb = authorize_api_call(&cfg, "addfile", scope, &client).is_ok();
            let can_manage_queue = authorize_api_call(&cfg, "queue", scope, &client).is_ok();
            let can_write_config = authorize_api_call(&cfg, "set_config", scope, &client).is_ok();
            (
                StatusCode::OK,
                json!({
                    "auth": if has_web_login { "login" } else { "apikey" },
                    "auth_enabled": is_auth_enabled(&cfg),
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
                    "url_base": crate::ui::normalize_url_base(&cfg.url_base),
                    "language": cfg.language,
                    "color_scheme": cfg.ui_color_scheme,
                    "ui_refresh_secs": cfg.ui_refresh_secs,
                    "search_enabled": cfg.search_enabled,
                    "version": API_VERSION,
                }),
            )
        }
        "sessions" => web_api::handle_list_sessions(&state, &headers),
        "revoke_session" => web_api::handle_revoke_session(&state, &params),
        "addfile" => handle_addfile(&engine, &params, uploaded).await,
        "addurl" => {
            if let Some(tok) = params.get("download_token").cloned().filter(|s| !s.trim().is_empty()) {
                if scope != KeyScope::ApiKey {
                    return auth_error_response(
                        &params,
                        StatusCode::FORBIDDEN,
                        "download_token requires full API key or web session",
                    );
                }
                let now_ts = jiff::Timestamp::now().as_second();
                let resolved = {
                    let mut guard = state.search_tokens.lock();
                    guard
                        .remove(&tok)
                        .filter(|(_, ts)| now_ts.saturating_sub(*ts) < 3600)
                        .map(|(u, _)| u)
                };
                match resolved {
                    Some(real_url) => {
                        params.insert("name".into(), real_url);
                    }
                    None => {
                        return format_api_response(
                            StatusCode::BAD_REQUEST,
                            &output_fmt,
                            json!({ "status": false, "error": "Expired, used, or unknown search download_token; run search again" }),
                        );
                    }
                }
            }
            handle_addurl(&engine, &params)
        }
        "addlocalfile" => handle_addlocalfile(&engine, &params).await,
        "queue" => handle_queue(&engine, &params).await,
        "get_files" => handle_get_files(&engine, &params),
        "move_nzf_bulk" => handle_move_nzf_bulk(&engine, &params),
        "switch" => handle_switch(&engine, &params),
        "pause" => match parse_pause_duration_secs(params.get("value")) {
            Ok(Some(secs)) => {
                engine.pause_global_for(secs, None).await;
                (StatusCode::OK, json!({ "status": true, "pause_secs": secs }))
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
            (StatusCode::OK, json!({ "status": true }))
        }
        "pause_all" => {
            engine.pause_global(Some("Manual pause all".into())).await;
            engine.pause_pp();
            (StatusCode::OK, json!({ "status": true }))
        }
        "resume_all" => {
            engine.resume_global().await;
            engine.resume_pp();
            (StatusCode::OK, json!({ "status": true }))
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
        "history" => handle_history(&engine, &params),
        "retry" => handle_retry(&engine, &params, uploaded),
        "retry_all" => match engine.retry_all_failed() {
            Ok(ids) => (StatusCode::OK, json!({ "status": true, "nzo_ids": ids })),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "status": false, "error": e.to_string() }),
            ),
        },
        "scriptlog" => handle_scriptlog(&engine, &params),
        "status" | "fullstatus" => handle_status(&engine, mode == "fullstatus"),
        "server_stats" => handle_server_stats(&engine),
        "reset_server_stats" => web_api::handle_reset_server_stats(&engine, &params),
        "disconnect" => {
            engine.pool.disconnect_idle().await;
            (StatusCode::OK, json!({ "status": true }))
        }
        "test_server" => web_api::handle_test_server(&engine, &params).await,
        "get_cats" => {
            let cats: Vec<String> = cfg.categories.iter().map(|c| c.name.clone()).collect();
            (StatusCode::OK, json!({ "categories": cats }))
        }
        "get_scripts" => {
            let scripts = list_scripts(&cfg);
            (StatusCode::OK, json!({ "scripts": scripts }))
        }
        "get_config" => handle_get_config(&engine, &cfg, &params),
        "set_config" | "config" => handle_set_config(&state, &params),
        "del_config" => handle_del_config(&engine, &params),
        "set_server" => handle_set_server(&engine, &params),
        "del_server" => handle_del_server(&engine, &params),
        "set_category" => handle_set_category(&engine, &params),
        "del_category" => handle_del_category(&engine, &params),
        "set_sorting" => web_api::handle_set_sorting(&engine, &params),
        "del_sorting" => web_api::handle_del_sorting(&engine, &params),
        "reorder_sorting" => web_api::handle_reorder_sorting(&engine, &params),
        "preview_sorting" => web_api::handle_preview_sorting(&engine, &params),
        "set_notification" => web_api::handle_set_notification(&engine, &params),
        "del_notification" => web_api::handle_del_notification(&engine, &params),
        "test_notification" => web_api::handle_test_notification(&engine, &params).await,
        "notification_records" => {
            let mut records = engine.notification_records();
            for r in &mut records {
                r.error = r.error.as_deref().map(redact_urls_in_text);
            }
            (StatusCode::OK, json!({ "status": true, "records": records }))
        }
        "set_schedule" => web_api::handle_set_schedule(&engine, &params),
        "del_schedule" => web_api::handle_del_schedule(&engine, &params),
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
        "set_rss" => web_api::handle_set_rss(&engine, &params),
        "del_rss" => web_api::handle_del_rss(&engine, &params),
        "rss_preview" => web_api::handle_rss_preview(&engine, &params).await,
        "rss_read" => web_api::handle_rss_read(&engine, &params, false).await,
        "rss_force_download" => web_api::handle_rss_read(&engine, &params, true).await,
        "rss_clear_downloaded" => web_api::handle_rss_clear_downloaded(&engine, &params),
        "rss_items" => web_api::handle_rss_items(&engine, &params),
        "set_indexer" => web_api::handle_set_indexer(&engine, &params),
        "del_indexer" => web_api::handle_del_indexer(&engine, &params),
        "test_indexer" => web_api::handle_test_indexer(&engine, &params).await,
        "set_proxy" => web_api::handle_set_proxy(&engine, &params),
        "proxy_explain" => web_api::handle_proxy_explain(&engine, &params),
        "proxy_test" => web_api::handle_proxy_test(&engine, &params).await,
        "special_meta" => web_api::handle_special_meta(&cfg),
        "reset_special" => web_api::handle_reset_special(&engine, &params),
        "browse_dir" => web_api::handle_browse_dir(&engine, &params),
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
                .and_then(|s| s.trim().parse::<u8>().ok())
                .unwrap_or(1)
                .min(2);
            engine.set_log_level(lvl);
            (StatusCode::OK, json!({ "status": true, "loglevel": lvl }))
        }
        "get_logs" => {
            let lvl = params
                .get("level")
                .and_then(|s| s.trim().parse::<u8>().ok())
                .unwrap_or_else(|| engine.log_level());
            let limit = params
                .get("limit")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(100);
            let logs = engine.recent_logs(lvl, limit);
            (
                StatusCode::OK,
                json!({
                    "status": true,
                    "loglevel": engine.log_level(),
                    "output_mode": "stderr + in-memory ring buffer",
                    "logfile": cfg.admin_dir.join("nzbrush.log").to_string_lossy(),
                    "entries": logs,
                }),
            )
        }
        "get_ui_prefs" => web_api::handle_get_ui_prefs(&engine),
        "set_ui_prefs" => web_api::handle_set_ui_prefs(&engine, &params),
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
        "search_indexers" => {
            let q = params.get("q").map(|s| s.as_str()).unwrap_or("");
            let cat = params.get("cat").map(|s| s.as_str());
            let offset = params
                .get("offset")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let limit = params
                .get("limit")
                .and_then(|s| s.parse().ok())
                .unwrap_or(50);
            let enabled_count = cfg.indexers.iter().filter(|i| i.enabled).count();
            let res = engine.search_indexers(q, cat, offset, limit).await;
            let now_ts = jiff::Timestamp::now().as_second();
            let mut token_map = state.search_tokens.lock();
            // Prune stale tokens older than 1 hour and evict oldest FIFO if cap exceeded
            token_map.retain(|_, (_, ts)| now_ts.saturating_sub(*ts) < 3600);
            const MAX_SEARCH_TOKENS: usize = 2000;
            if token_map.len().saturating_add(res.items.len()) > MAX_SEARCH_TOKENS {
                let target_len = MAX_SEARCH_TOKENS.saturating_sub(res.items.len());
                let mut by_age: Vec<(String, i64)> = token_map
                    .iter()
                    .map(|(k, (_, ts))| (k.clone(), *ts))
                    .collect();
                by_age.sort_by_key(|(_, ts)| *ts);
                let to_evict = token_map.len().saturating_sub(target_len);
                for (k, _) in by_age.into_iter().take(to_evict) {
                    token_map.remove(&k);
                }
            }
            let safe_items: Vec<Value> = res
                .items
                .into_iter()
                .map(|it| {
                    let tok = format!("st_{}", Uuid::new_v4().simple());
                    let safe_url = redact_url_secrets(&it.download_url);
                    token_map.insert(tok.clone(), (it.download_url, now_ts));
                    json!({
                        "indexer": it.indexer,
                        "guid": it.guid,
                        "title": it.title,
                        "download_url": safe_url,
                        "download_token": tok,
                        "category": it.category,
                        "size_bytes": it.size_bytes,
                        "pub_date": it.pub_date,
                    })
                })
                .collect();
            let safe_errors: Vec<(String, String)> = res
                .errors
                .into_iter()
                .map(|(n, e)| (n, redact_urls_in_text(&e)))
                .collect();
            (
                StatusCode::OK,
                json!({
                    "status": true,
                    "search": {
                        "enabled": cfg.search_enabled,
                        "enabled_indexers": enabled_count,
                        "items": safe_items,
                        "errors": safe_errors,
                    }
                }),
            )
        }
        "backup" => {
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
            match web_api::resolve_path_within_roots(&raw_dest, &roots, false) {
                Err(e) => (
                    StatusCode::FORBIDDEN,
                    json!({ "status": false, "error": format!("Backup path rejected: {e}") }),
                ),
                Ok(dest) => match web_api::validate_backup_destination(&dest, &engine, &cfg) {
                    Err(e) => (
                        StatusCode::BAD_REQUEST,
                        json!({ "status": false, "error": e }),
                    ),
                    Ok(()) => match engine.store.backup_to(&dest) {
                        Ok(()) => (
                            StatusCode::OK,
                            json!({
                                "status": true,
                                "scope": "state_database",
                                "path": dest.to_string_lossy(),
                                "timestamp": jiff::Timestamp::now().as_second(),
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
        "restore" => {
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
            match web_api::resolve_path_within_roots(&raw_src, &roots, true) {
                Err(e) => (
                    StatusCode::FORBIDDEN,
                    json!({ "status": false, "error": format!("Restore path rejected: {e}") }),
                ),
                Ok(src) => match engine.store.restore_from(&src) {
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
        "backup_config" => web_api::handle_backup_config(&engine, &params),
        "restore_config" => web_api::handle_restore_config(&state, &params),
        _ => (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": format!("not implemented: '{mode}'") }),
        ),
    };

    format_api_response(status, &output_fmt, payload)
}

fn parse_pause_duration_secs(raw: Option<&String>) -> Result<Option<u64>, String> {
    const MAX_PAUSE_SECS: u64 = 365 * 24 * 3600;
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

fn parse_add_opts(params: &HashMap<String, String>, kind: &str, origin: &str) -> AddJobOptions {
    AddJobOptions {
        name: params.get("nzbname").cloned().filter(|s| !s.is_empty()),
        category: params.get("cat").cloned().filter(|s| !s.is_empty()),
        priority: params
            .get("priority")
            .and_then(|s| s.parse::<i32>().ok())
            .and_then(Priority::from_i32),
        pp: params
            .get("pp")
            .and_then(|s| s.parse::<i32>().ok())
            .and_then(PostProcessLevel::from_i32),
        script: params.get("script").cloned().filter(|s| !s.is_empty()),
        password: params.get("password").cloned().filter(|s| !s.is_empty()),
        source_kind: kind.to_string(),
        source_origin: origin.to_string(),
        ..Default::default()
    }
}

async fn handle_addfile(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
    uploaded: Option<(String, Vec<u8>)>,
) -> (StatusCode, Value) {
    let Some((fname, bytes)) = uploaded else {
        let msg = "Missing multipart NZB file (name or nzbfile)";
        let _ = engine.store.record_warning("WARNING", msg);
        return (
            StatusCode::OK,
            json!({ "status": false, "nzo_ids": [], "error": msg }),
        );
    };
    let opts = parse_add_opts(params, "upload", &fname);
    match engine.add_nzb_bytes_owned(&fname, bytes, opts).await {
        Ok(out) => {
            let safe_warnings: Vec<String> = out
                .warnings
                .iter()
                .map(|w| redact_urls_in_text(w))
                .collect();
            let safe_rejected = out.rejected_reason.as_deref().map(redact_urls_in_text);
            if !out.accepted {
                let msg = safe_rejected
                    .clone()
                    .unwrap_or_else(|| format!("Invalid NZB file '{fname}'"));
                let _ = engine.store.record_warning("WARNING", &msg);
            } else if safe_warnings.iter().any(|w| {
                w.contains("salvaged") || w.contains("Truncated") || w.contains("trailing")
            }) {
                let detail = safe_warnings.join("; ");
                let _ = engine.store.record_warning(
                    "WARNING",
                    &format!("Incomplete NZB file '{fname}' salvaged: {detail}"),
                );
            }
            (
                StatusCode::OK,
                json!({
                    "status": out.accepted,
                    "nzo_ids": out.nzo_ids,
                    "warnings": safe_warnings,
                    "error": safe_rejected,
                }),
            )
        }
        Err(e) => {
            let err_str = redact_urls_in_text(&e.to_string());
            let msg = format!("Invalid NZB file '{fname}': {err_str}");
            let _ = engine.store.record_warning("WARNING", &msg);
            (
                StatusCode::OK,
                json!({ "status": false, "nzo_ids": [], "error": msg }),
            )
        }
    }
}

fn handle_addurl(
    engine: &Arc<NzbEngine>,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(url) = params.get("name").filter(|s| !s.trim().is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'name' URL parameter" }),
        );
    };
    let safe_url = redact_url_secrets(url);
    let opts = parse_add_opts(params, "url", &safe_url);
    match engine.enqueue_add_url_async(url.clone(), opts) {
        Ok(nzo_id) => (
            StatusCode::OK,
            json!({
                "status": true,
                "nzo_ids": [nzo_id],
            }),
        ),
        Err(e) => {
            let err_str = redact_urls_in_text(&e.to_string().replace(url, &safe_url));
            let msg = format!("URL Fetching failed; {err_str}");
            let _ = engine.store.record_warning("WARNING", &msg);
            (
                StatusCode::OK,
                json!({
                    "status": false,
                    "nzo_ids": [],
                    "error": msg,
                }),
            )
        }
    }
}

async fn handle_addlocalfile(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(path_str) = params.get("name").filter(|s| !s.trim().is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'name' local file path" }),
        );
    };
    let path = std::path::Path::new(path_str);
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path_str.to_string());
    let opts = parse_add_opts(params, "local", path_str);
    match engine.add_local_file(path, opts).await {
        Ok(out) => {
            let safe_warnings: Vec<String> = out
                .warnings
                .iter()
                .map(|w| redact_urls_in_text(w))
                .collect();
            let safe_rejected = out.rejected_reason.as_deref().map(redact_urls_in_text);
            if !out.accepted {
                let msg = safe_rejected
                    .clone()
                    .unwrap_or_else(|| format!("Invalid NZB file {fname}"));
                let _ = engine.store.record_warning("WARNING", &msg);
            } else if safe_warnings.iter().any(|w| {
                w.contains("salvaged") || w.contains("Truncated") || w.contains("trailing")
            }) {
                let detail = safe_warnings.join("; ");
                let _ = engine.store.record_warning(
                    "WARNING",
                    &format!("Incomplete NZB file '{fname}' salvaged: {detail}"),
                );
            }
            (
                StatusCode::OK,
                json!({
                    "status": out.accepted,
                    "nzo_ids": out.nzo_ids,
                    "warnings": safe_warnings,
                    "error": safe_rejected,
                }),
            )
        }
        Err(e) => {
            let err_str = redact_urls_in_text(&e.to_string());
            let msg = format!("Invalid NZB file {fname}, skipping ({err_str})");
            let _ = engine.store.record_warning("WARNING", &msg);
            (
                StatusCode::OK,
                json!({ "status": false, "nzo_ids": [], "error": msg }),
            )
        }
    }
}

async fn handle_queue(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    if let Some(action) = params.get("name").map(|s| s.to_ascii_lowercase()) {
        let value = params.get("value").map(|s| s.as_str()).unwrap_or("");
        let value2 = params.get("value2").map(|s| s.as_str()).unwrap_or("");
        let ids: Vec<&str> = value
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();

        match action.as_str() {
            "pause" => {
                if ids.is_empty() {
                    engine.pause_global(Some("Queue API pause".into())).await;
                    return (StatusCode::OK, json!({ "status": true }));
                }
                let mut ok = true;
                for id in ids {
                    ok &= engine.pause_job(id).unwrap_or(false);
                }
                return (StatusCode::OK, json!({ "status": ok }));
            }
            "resume" => {
                if ids.is_empty() {
                    engine.resume_global().await;
                    return (StatusCode::OK, json!({ "status": true }));
                }
                let mut ok = true;
                for id in ids {
                    ok &= engine.resume_job(id).unwrap_or(false);
                }
                return (StatusCode::OK, json!({ "status": ok }));
            }
            "delete" => {
                let del_files = params
                    .get("del_files")
                    .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                let target_ids: Vec<String> = if value == "all" {
                    engine
                        .store
                        .list_active_jobs()
                        .unwrap_or_default()
                        .into_iter()
                        .map(|j| j.nzo_id)
                        .collect()
                } else {
                    ids.iter().map(|s| (*s).to_string()).collect()
                };
                if target_ids.is_empty() && value != "all" {
                    return (
                        StatusCode::BAD_REQUEST,
                        json!({
                            "status": false,
                            "error": "No queue job IDs specified",
                            "results": [],
                            "failed_ids": [],
                        }),
                    );
                }
                let mut results: Vec<DeleteItemReport> = Vec::with_capacity(target_ids.len());
                let mut failed_ids: Vec<String> = Vec::new();
                let mut errors: Vec<String> = Vec::new();
                for id in target_ids {
                    match engine.delete_job_detailed(&id, del_files) {
                        Ok(rep) => {
                            let item_ok = rep.record_removed && (!del_files || rep.files_deleted);
                            if !item_ok {
                                failed_ids.push(id.clone());
                                if let Some(ref fe) = rep.file_error {
                                    errors.push(format!("{}: {fe}", if rep.name.is_empty() { id.as_str() } else { rep.name.as_str() }));
                                } else {
                                    errors.push(format!("{id}: failed to remove queue record"));
                                }
                            }
                            results.push(rep);
                        }
                        Err(e) => {
                            failed_ids.push(id.clone());
                            errors.push(format!("{id}: {e}"));
                            results.push(DeleteItemReport {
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
                return (StatusCode::OK, body);
            }
            "change_cat" => {
                let mut ok = !ids.is_empty();
                for id in ids {
                    ok &= engine.change_job_category(id, value2).unwrap_or(false);
                }
                return (StatusCode::OK, json!({ "status": ok }));
            }
            "priority" => {
                let Some(prio) = value2.parse::<i32>().ok().and_then(Priority::from_i32) else {
                    return (
                        StatusCode::BAD_REQUEST,
                        json!({ "status": false, "error": "Invalid priority value2" }),
                    );
                };
                let mut ok = !ids.is_empty();
                for id in ids {
                    ok &= engine.change_job_priority(id, prio).unwrap_or(false);
                }
                return (StatusCode::OK, json!({ "status": ok }));
            }
            "change_opts" => {
                let Some(pp) = value2.parse::<i32>().ok().and_then(PostProcessLevel::from_i32) else {
                    return (
                        StatusCode::BAD_REQUEST,
                        json!({ "status": false, "error": "Invalid pp value2" }),
                    );
                };
                let mut ok = !ids.is_empty();
                for id in ids {
                    ok &= engine
                        .change_job_options(id, None, Some(pp), None, None)
                        .unwrap_or(false);
                }
                return (StatusCode::OK, json!({ "status": ok }));
            }
            "change_script" => {
                let mut ok = !ids.is_empty();
                for id in ids {
                    ok &= engine
                        .change_job_options(id, None, None, Some(value2.to_string()), None)
                        .unwrap_or(false);
                }
                return (StatusCode::OK, json!({ "status": ok }));
            }
            "rename" => {
                let pw = params
                    .get("value3")
                    .or_else(|| params.get("password"))
                    .cloned();
                let new_name = if value2.is_empty() && pw.is_some() {
                    None
                } else {
                    Some(value2.to_string())
                };
                let ok = engine
                    .change_job_options(value, new_name, None, None, pw)
                    .unwrap_or(false);
                return (StatusCode::OK, json!({ "status": ok }));
            }
            "set_password" => {
                let ok = engine
                    .change_job_options(value, None, None, None, Some(value2.to_string()))
                    .unwrap_or(false);
                return (StatusCode::OK, json!({ "status": ok }));
            }
            "pause_for" => {
                let secs = match parse_pause_duration_secs(Some(&value.to_string())) {
                    Ok(Some(s)) => s,
                    Ok(None) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            json!({ "status": false, "error": "Missing pause duration" }),
                        );
                    }
                    Err(msg) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            json!({ "status": false, "error": msg }),
                        );
                    }
                };
                engine.pause_global_for(secs, None).await;
                return (StatusCode::OK, json!({ "status": true, "pause_secs": secs }));
            }
            "cancel_timed_pause" => {
                engine.cancel_timed_pause();
                return (StatusCode::OK, json!({ "status": true }));
            }
            "pause_all" => {
                engine.pause_global(Some("Queue API pause_all".into())).await;
                engine.pause_pp();
                return (StatusCode::OK, json!({ "status": true }));
            }
            "resume_all" => {
                engine.resume_global().await;
                engine.resume_pp();
                return (StatusCode::OK, json!({ "status": true }));
            }
            "delete_nzf" => {
                let target_ids = if !value2.is_empty() {
                    value2
                } else {
                    params.get("nzf_ids").map(|s| s.as_str()).unwrap_or("")
                };
                let ok = engine
                    .delete_job_files_by_nzf_ids(value, target_ids)
                    .unwrap_or(false);
                return (StatusCode::OK, json!({ "status": ok }));
            }
            "sort" => {
                let sort_by = params
                    .get("sort")
                    .filter(|s| !s.is_empty())
                    .map(|s| s.as_str())
                    .unwrap_or(if !value.is_empty() { value } else { "name" });
                let dir_str = params
                    .get("dir")
                    .filter(|s| !s.is_empty())
                    .map(|s| s.as_str())
                    .unwrap_or(if !value2.is_empty() { value2 } else { "asc" });
                let ascending = !dir_str.eq_ignore_ascii_case("desc");
                let ok = engine.sort_queue(sort_by, ascending).unwrap_or(false);
                return (
                    StatusCode::OK,
                    json!({ "status": ok, "sort": sort_by, "dir": if ascending { "asc" } else { "desc" } }),
                );
            }
            "speedlimit" => {
                let cfg_snap = engine.config_snapshot();
                if let Some((bps, pct)) =
                    parse_speed_limit_spec(value, cfg_snap.bandwidth_max_bps, true)
                {
                    engine.set_speed_limit_spec(bps, pct);
                    return (
                        StatusCode::OK,
                        json!({
                            "status": true,
                            "speedlimit": bps,
                            "speedlimit_abs": bps,
                            "speedlimit_percent": pct,
                        }),
                    );
                }
                return (
                    StatusCode::BAD_REQUEST,
                    json!({ "status": false, "error": format!("Invalid speedlimit value '{value}'") }),
                );
            }
            _ => {}
        }
    }

    let all_jobs = engine.store.list_active_jobs().unwrap_or_default();
    let total_unfiltered = all_jobs.len();
    let has_active_download = all_jobs.iter().any(|j| {
        matches!(
            j.status,
            JobStatus::Downloading | JobStatus::Fetching | JobStatus::Queued
        )
    });
    let has_active_postproc = all_jobs.iter().any(|j| j.status.is_postproc());
    let mut jobs = all_jobs;
    if let Some(cat) = params.get("cat").filter(|s| !s.is_empty() && *s != "*") {
        let cats: Vec<String> = cat
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        jobs.retain(|j| cats.iter().any(|c| j.category.eq_ignore_ascii_case(c)));
    }
    if let Some(q) = params.get("search").filter(|s| !s.trim().is_empty()) {
        jobs.retain(|j| web_api::matches_queue_search(j, q));
    }
    if let Some(filter_ids) = params.get("nzo_ids").filter(|s| !s.is_empty()) {
        let set: std::collections::HashSet<&str> = filter_ids.split(',').collect();
        jobs.retain(|j| set.contains(j.nzo_id.as_str()));
    }

    let total_slots = jobs.len();
    let total_bytes: u64 = jobs.iter().map(|j| j.bytes_total).sum();
    let left_bytes: u64 = jobs
        .iter()
        .map(|j| j.bytes_total.saturating_sub(j.bytes_downloaded))
        .sum();

    let start: usize = params
        .get("start")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let limit: usize = params
        .get("limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let (effective_start, paged_jobs): (usize, Vec<(usize, &JobRecord)>) = if limit > 0 {
        (
            start,
            jobs.iter().enumerate().skip(start).take(limit).collect(),
        )
    } else {
        (0, jobs.iter().enumerate().collect())
    };
    let page_bytes_total: u64 = paged_jobs.iter().map(|(_, j)| j.bytes_total).sum();
    let page_bytes_left: u64 = paged_jobs
        .iter()
        .map(|(_, j)| j.bytes_total.saturating_sub(j.bytes_downloaded))
        .sum();
    let paged: Vec<Value> = paged_jobs
        .into_iter()
        .map(|(idx, j)| job_to_queue_slot(idx, j, engine))
        .collect();

    let cfg_snap = engine.config_snapshot();
    let diag = engine.diagnostics();
    let effective_limit_bps = effective_speedlimit_bps(&cfg_snap, diag.bandwidth_limit_bps);
    let speedlimit_display = compute_speedlimit_display(&cfg_snap, effective_limit_bps);
    let bps = diag.current_bytes_per_sec;
    let kbps = bps / 1024.0;
    let queue_timeleft = engine.format_timeleft(left_bytes);
    let eta = if bps >= 1.0 && left_bytes > 0 {
        let secs = ((left_bytes as f64) / bps).ceil() as i64;
        (jiff::Timestamp::now() + jiff::SignedDuration::from_secs(secs))
            .strftime("%H:%M %a %d %b")
            .to_string()
    } else {
        "unknown".to_string()
    };
    let (free1_gb, total1_gb) = query_disk_space_gb(&cfg_snap.download_dir);
    let (free2_gb, total2_gb) = if cfg_snap.complete_dir == cfg_snap.download_dir {
        (free1_gb, total1_gb)
    } else {
        query_disk_space_gb(&cfg_snap.complete_dir)
    };
    let warnings_count = engine.store.list_warnings().map(|w| w.len()).unwrap_or(0);
    let have_quota = cfg_snap.quota_size_bytes > 0;
    let left_quota_bytes = if have_quota {
        cfg_snap
            .quota_size_bytes
            .saturating_sub(diag.total_bytes_downloaded)
    } else {
        0
    };
    let finish = if limit == 0 {
        0
    } else {
        effective_start + paged.len()
    };

    let queue_status = if diag.global_paused {
        "Paused"
    } else if has_active_download {
        "Downloading"
    } else if has_active_postproc {
        "PostProcessing"
    } else {
        "Idle"
    };
    let eta_known = bps >= 1.0 && left_bytes > 0;
    let pause_int = format_pause_int(diag.pause_remaining_secs);

    let mut qobj = Map::new();
    qobj.insert("version".into(), json!(API_VERSION));
    qobj.insert("status".into(), json!(queue_status));
    qobj.insert("paused".into(), json!(diag.global_paused));
    qobj.insert("pause_int".into(), json!(pause_int));
    qobj.insert("pause_until".into(), json!(diag.pause_until_ts));
    qobj.insert("pause_reason".into(), json!(diag.last_pause_reason));
    qobj.insert("quota_paused".into(), json!(diag.quota_paused));
    qobj.insert("paused_all".into(), json!(diag.global_paused && diag.pp_paused));
    qobj.insert("pp_paused".into(), json!(diag.pp_paused));
    qobj.insert("diskspace1".into(), json!(format!("{free1_gb:.2}")));
    qobj.insert("diskspace1_norm".into(), json!(format_disk_norm(free1_gb)));
    qobj.insert("diskspace2".into(), json!(format!("{free2_gb:.2}")));
    qobj.insert("diskspace2_norm".into(), json!(format_disk_norm(free2_gb)));
    qobj.insert("diskspacetotal1".into(), json!(format!("{total1_gb:.2}")));
    qobj.insert("diskspacetotal2".into(), json!(format!("{total2_gb:.2}")));
    qobj.insert("download_dir".into(), json!(cfg_snap.download_dir.to_string_lossy()));
    qobj.insert("complete_dir".into(), json!(cfg_snap.complete_dir.to_string_lossy()));
    qobj.insert("speedlimit".into(), json!(speedlimit_display));
    qobj.insert("speedlimit_abs".into(), json!(effective_limit_bps.to_string()));
    qobj.insert("bandwidth_max".into(), json!(cfg_snap.bandwidth_max_bps));
    qobj.insert("have_warnings".into(), json!(warnings_count.to_string()));
    qobj.insert("finishaction".into(), Value::Null);
    qobj.insert("quota".into(), json!(format_short_bytes(cfg_snap.quota_size_bytes)));
    qobj.insert("quota_period".into(), json!(cfg_snap.quota_period));
    qobj.insert("have_quota".into(), json!(have_quota));
    qobj.insert("left_quota".into(), json!(format_short_bytes(left_quota_bytes)));
    qobj.insert("left_quota_bytes".into(), json!(left_quota_bytes));
    qobj.insert("quota_bytes".into(), json!(cfg_snap.quota_size_bytes));
    qobj.insert("cache_art".into(), json!(estimate_cache_art(diag.current_cache_bytes)));
    qobj.insert("cache_size".into(), json!(format_short_bytes(diag.current_cache_bytes as u64)));
    qobj.insert("kbpersec".into(), json!(format!("{kbps:.2}")));
    qobj.insert("bytespersec".into(), json!(bps));
    qobj.insert("speed".into(), json!(format_speed(bps)));
    qobj.insert("timeleft".into(), json!(queue_timeleft));
    qobj.insert("eta".into(), json!(eta));
    qobj.insert("eta_known".into(), json!(eta_known));
    qobj.insert("size".into(), json!(format_mb(total_bytes)));
    qobj.insert("sizeleft".into(), json!(format_mb(left_bytes)));
    qobj.insert("bytes_total".into(), json!(total_bytes));
    qobj.insert("bytes_left".into(), json!(left_bytes));
    qobj.insert("page_bytes_total".into(), json!(page_bytes_total));
    qobj.insert("page_bytes_left".into(), json!(page_bytes_left));
    qobj.insert("mb".into(), json!(format!("{:.2}", total_bytes as f64 / 1_048_576.0)));
    qobj.insert("mbleft".into(), json!(format!("{:.2}", left_bytes as f64 / 1_048_576.0)));
    qobj.insert("noofslots".into(), json!(total_slots));
    qobj.insert("noofslots_total".into(), json!(total_unfiltered));
    qobj.insert("start".into(), json!(effective_start));
    qobj.insert("limit".into(), json!(if limit == 0 { total_slots } else { limit }));
    qobj.insert("finish".into(), json!(finish));
    qobj.insert("slots".into(), Value::Array(paged));

    (StatusCode::OK, json!({ "queue": Value::Object(qobj) }))
}

fn api_status_label(status: JobStatus) -> &'static str {
    match status {
        JobStatus::Fetching => "Grabbing",
        JobStatus::Unpacking => "Extracting",
        JobStatus::RunningScript => "Running",
        other => other.as_str(),
    }
}

fn job_to_queue_slot(index: usize, j: &JobRecord, engine: &NzbEngine) -> Value {
    let left = j.bytes_total.saturating_sub(j.bytes_downloaded);
    let pct = (j.bytes_downloaded * 100)
        .checked_div(j.bytes_total)
        .map_or(0, |v| v.min(100));
    let now_ts = jiff::Timestamp::now().as_second();
    let avg_age = format_age_short(now_ts.saturating_sub(j.post_date.unwrap_or(j.created_at)));
    let mut labels: Vec<String> = Vec::new();
    if j.recovered_incomplete {
        labels.push("INCOMPLETE".to_string());
    }
    if j.duplicate_of.is_some() {
        labels.push("DUPLICATE".to_string());
    }
    let status_label = api_status_label(j.status);
    json!({
        "index": index,
        "nzo_id": j.nzo_id,
        "unpackopts": j.pp_level.as_i32().to_string(),
        "filename": j.name,
        "status": status_label,
        "fail_message": redact_urls_in_text(&j.fail_message),
        "cat": j.category,
        "priority": j.priority.label(),
        "pp": j.pp_level.as_i32(),
        "script": j.script,
        "labels": labels,
        "password": j.password.as_deref().unwrap_or(""),
        "mb": format!("{:.2}", j.bytes_total as f64 / 1_048_576.0),
        "mbleft": format!("{:.2}", left as f64 / 1_048_576.0),
        "mbmissing": "0.00",
        "percentage": pct.to_string(),
        "size": format_mb(j.bytes_total),
        "sizeleft": format_mb(left),
        "direct_unpack": Value::Null,
        "timeleft": engine.format_timeleft(left),
        "avg_age": avg_age,
        "time_added": j.created_at,
        "work_dir": j.work_dir.to_string_lossy(),
        "recovered_incomplete": j.recovered_incomplete,
        "recovered_files": j.recovered_files,
        "recovered_segments": j.recovered_segments,
    })
}

fn handle_move_nzf_bulk(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    let Some(nzo_id) = params.get("value").filter(|s| !s.is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'value' nzo_id" }),
        );
    };

    // Detect direction keyword (`top`, `bottom`, `up`, `down`) from `name` (when top-level mode=move_nzf_bulk),
    // `dir`, `direction`, `pos`, `to`, `target`, or `value3`.
    let name_param = params
        .get("name")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("move_nzf_bulk"));
    let name_is_dir = name_param
        .map(|n| {
            matches!(
                n.to_ascii_lowercase().as_str(),
                "top" | "bottom" | "up" | "down"
            )
        })
        .unwrap_or(false);

    let nzf_ids = params
        .get("nzf_ids")
        .or_else(|| params.get("value2"))
        .or_else(|| if !name_is_dir { name_param.map(|_| params.get("name").unwrap()) } else { None })
        .map(|s| s.as_str())
        .unwrap_or("");
    if nzf_ids.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'nzf_ids' or 'value2' file identifiers" }),
        );
    }

    let direction = if name_is_dir {
        name_param.unwrap()
    } else {
        params
            .get("dir")
            .or_else(|| params.get("direction"))
            .or_else(|| params.get("pos"))
            .or_else(|| params.get("to"))
            .or_else(|| params.get("target"))
            .or_else(|| params.get("value3"))
            .or_else(|| {
                if params.contains_key("nzf_ids") {
                    params.get("value2")
                } else {
                    None
                }
            })
            .map(|s| s.as_str())
            .unwrap_or("0")
    };

    let size: usize = if direction.eq_ignore_ascii_case("up")
        || direction.eq_ignore_ascii_case("down")
    {
        match params
            .get("size")
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
        {
            Some(n) => n,
            None => {
                return (
                    StatusCode::OK,
                    json!({ "status": false, "error": "expects one parameter" }),
                );
            }
        }
    } else {
        params
            .get("size")
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(1)
            .max(1)
    };

    let ok = engine
        .move_job_files_direction(nzo_id, nzf_ids, direction, size)
        .unwrap_or(false);
    let current_nzf_ids: Vec<String> = engine
        .store
        .get_job_files(nzo_id)
        .unwrap_or_default()
        .into_iter()
        .filter(|f| !f.deleted)
        .map(|f| format!("{}_{}", f.nzo_id, f.file_index))
        .collect();
    (
        StatusCode::OK,
        json!({ "status": ok, "nzf_ids": current_nzf_ids }),
    )
}

fn format_age_short(age_secs: i64) -> String {
    let s = age_secs.max(0);
    if s < 60 {
        format!("{s}s")
    } else if s < 3600 {
        format!("{}m", s / 60)
    } else if s < 86_400 {
        format!("{}h", s / 3600)
    } else {
        format!("{}d", s / 86_400)
    }
}

fn handle_get_files(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    let Some(nzo_id) = params.get("value").filter(|s| !s.is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'value' nzo_id" }),
        );
    };
    let job = engine.store.get_job(nzo_id).ok().flatten();
    let now_ts = jiff::Timestamp::now().as_second();
    let job_age = job
        .as_ref()
        .map(|j| format_age_short(now_ts.saturating_sub(j.post_date.unwrap_or(j.created_at))))
        .unwrap_or_else(|| "0s".to_string());

    let files = engine.store.get_job_files(nzo_id).unwrap_or_default();
    let list: Vec<Value> = files
        .into_iter()
        .filter(|f| !f.deleted)
        .map(|f| {
            let bytes_left = if f.completed {
                0u64
            } else {
                let verified_bytes: u64 = engine
                    .store
                    .get_file_segments(&f.nzo_id, f.file_index)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|s| s.state == nzbrush_core::state::SegmentState::Verified)
                    .map(|s| s.decoded_len.unwrap_or(s.declared_bytes))
                    .sum();
                f.declared_bytes.saturating_sub(verified_bytes)
            };
            json!({
                "id": f.file_index,
                "nzf_id": format!("{}_{}", f.nzo_id, f.file_index),
                "filename": f.filename,
                "status": if f.completed { "finished" } else { "active" },
                "bytes": format!("{:.2}", f.declared_bytes as f64),
                "bytes_left": bytes_left,
                "mb": format!("{:.2}", f.declared_bytes as f64 / 1_048_576.0),
                "mbleft": format!("{:.2}", bytes_left as f64 / 1_048_576.0),
                "age": job_age,
                "is_par2": f.is_par2,
            })
        })
        .collect();
    (StatusCode::OK, json!({ "files": list }))
}

fn handle_switch(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    let Some(nzo_id) = params.get("value").filter(|s| !s.trim().is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'value' nzo_id" }),
        );
    };
    let Some(target) = params.get("value2").filter(|s| !s.trim().is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'value2' target index or nzo_id" }),
        );
    };
    match engine.switch_job_by_target(nzo_id, target) {
        Ok(Some((pos, prio))) => (
            StatusCode::OK,
            json!({
                "status": true,
                "result": {
                    "position": pos,
                    "priority": prio,
                }
            }),
        ),
        _ => (
            StatusCode::OK,
            json!({
                "status": false,
                "result": {
                    "position": -1,
                    "priority": 0,
                }
            }),
        ),
    }
}

fn handle_warnings(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    if params
        .get("name")
        .map(|s| s.eq_ignore_ascii_case("clear"))
        .unwrap_or(false)
    {
        let _ = engine.store.clear_warnings();
        return (StatusCode::OK, json!({ "status": true }));
    }
    let warnings: Vec<_> = engine
        .store
        .list_warnings()
        .unwrap_or_default()
        .into_iter()
        .map(|mut w| {
            w.text = redact_urls_in_text(&w.text);
            w
        })
        .collect();
    (StatusCode::OK, json!({ "warnings": warnings }))
}

fn handle_history(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    if let Some(action) = params.get("name").map(|s| s.to_ascii_lowercase()) {
        let value = params.get("value").map(|s| s.as_str()).unwrap_or("");
        match action.as_str() {
            "delete" => {
                let del_files = params
                    .get("del_files")
                    .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                let include_archived = params
                    .get("archive")
                    .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                let target_ids: Vec<String> = match value {
                    "all" => {
                        let mut list = engine
                            .store
                            .list_history(false, false, None, None)
                            .unwrap_or_default();
                        if include_archived {
                            list.extend(
                                engine
                                    .store
                                    .list_history(true, false, None, None)
                                    .unwrap_or_default(),
                            );
                        }
                        list.into_iter().map(|h| h.nzo_id).collect()
                    }
                    "failed" => {
                        let mut list = engine
                            .store
                            .list_history(false, true, None, None)
                            .unwrap_or_default();
                        if include_archived {
                            list.extend(
                                engine
                                    .store
                                    .list_history(true, true, None, None)
                                    .unwrap_or_default(),
                            );
                        }
                        list.into_iter().map(|h| h.nzo_id).collect()
                    }
                    "completed" => {
                        let mut list = engine
                            .store
                            .list_history(false, false, None, None)
                            .unwrap_or_default();
                        if include_archived {
                            list.extend(
                                engine
                                    .store
                                    .list_history(true, false, None, None)
                                    .unwrap_or_default(),
                            );
                        }
                        list.into_iter()
                            .filter(|h| h.status.eq_ignore_ascii_case("completed"))
                            .map(|h| h.nzo_id)
                            .collect()
                    }
                    _ => value
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect(),
                };
                let mut results: Vec<DeleteItemReport> = Vec::with_capacity(target_ids.len());
                let mut failed_ids: Vec<String> = Vec::new();
                let mut errors: Vec<String> = Vec::new();
                for id in target_ids {
                    match engine.delete_history_item_detailed(&id, del_files) {
                        Ok(rep) => {
                            let item_ok = rep.record_removed && (!del_files || rep.files_deleted);
                            if !item_ok {
                                failed_ids.push(id.clone());
                                if let Some(ref fe) = rep.file_error {
                                    errors.push(format!(
                                        "{}: {fe}",
                                        if rep.name.is_empty() {
                                            id.as_str()
                                        } else {
                                            rep.name.as_str()
                                        }
                                    ));
                                } else {
                                    errors.push(format!("{id}: failed to remove history record"));
                                }
                            }
                            results.push(rep);
                        }
                        Err(e) => {
                            failed_ids.push(id.clone());
                            errors.push(format!("{id}: {e}"));
                            results.push(DeleteItemReport {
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
                return (StatusCode::OK, body);
            }
            "archive" => {
                let ids: Vec<&str> = value
                    .split(',')
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .collect();
                let mut ok = !ids.is_empty();
                for id in ids {
                    ok &= engine.store.archive_history_item(id, true).unwrap_or(false);
                }
                return (StatusCode::OK, json!({ "status": ok }));
            }
            "unarchive" => {
                let ids: Vec<&str> = value
                    .split(',')
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .collect();
                let mut ok = !ids.is_empty();
                for id in ids {
                    ok &= engine.store.archive_history_item(id, false).unwrap_or(false);
                }
                return (StatusCode::OK, json!({ "status": ok }));
            }
            _ => {}
        }
    }

    let archived = params
        .get("archive")
        .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let failed_only = params
        .get("failed_only")
        .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let completed_only = params
        .get("completed_only")
        .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let cat = params.get("cat").map(|s| s.as_str()).filter(|s| !s.is_empty() && *s != "*");
    let search = params.get("search").map(|s| s.as_str()).filter(|s| !s.trim().is_empty());

    let all_in_view = engine
        .store
        .list_history(archived, false, None, None)
        .unwrap_or_default();
    let total_unfiltered = all_in_view.len();
    let mut items = all_in_view;
    if failed_only {
        items.retain(|h| h.status.eq_ignore_ascii_case("failed"));
    } else if completed_only {
        items.retain(|h| h.status.eq_ignore_ascii_case("completed"));
    }
    if let Some(c) = cat {
        let cats: Vec<String> = c
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        items.retain(|h| cats.iter().any(|cc| h.category.eq_ignore_ascii_case(cc)));
    }
    if let Some(q) = search {
        items.retain(|h| web_api::matches_history_search(h, q));
    }
    let total = items.len();
    let now_ts = jiff::Timestamp::now().as_second();
    let day_cutoff = now_ts.saturating_sub(86_400);
    let week_cutoff = now_ts.saturating_sub(7 * 86_400);
    let month_cutoff = now_ts.saturating_sub(30 * 86_400);
    let mut day_bytes = 0u64;
    let mut week_bytes = 0u64;
    let mut month_bytes = 0u64;
    let mut total_bytes = 0u64;
    let mut last_history_update = 0i64;
    for item in &items {
        total_bytes = total_bytes.saturating_add(item.bytes);
        if item.completed >= day_cutoff {
            day_bytes = day_bytes.saturating_add(item.bytes);
        }
        if item.completed >= week_cutoff {
            week_bytes = week_bytes.saturating_add(item.bytes);
        }
        if item.completed >= month_cutoff {
            month_bytes = month_bytes.saturating_add(item.bytes);
        }
        if item.completed > last_history_update {
            last_history_update = item.completed;
        }
    }

    let ppslots = engine
        .store
        .list_active_jobs()
        .unwrap_or_default()
        .iter()
        .filter(|j| j.status.is_postproc())
        .count();

    let start: usize = params
        .get("start")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let limit: usize = params
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&l| l > 0)
        .unwrap_or(usize::MAX);

    // explicitly omit deprecated fields `completeness`, `meta`, `series`, `id`, `script_log`
    let slots: Vec<Value> = items
        .iter()
        .skip(start)
        .take(limit)
        .map(|h| history_to_slot(engine, h))
        .collect();

    (
        StatusCode::OK,
        json!({
            "history": {
                "version": API_VERSION,
                "noofslots": total,
                "noofslots_total": total_unfiltered,
                "ppslots": ppslots,
                "day_size": format_short_bytes(day_bytes),
                "week_size": format_short_bytes(week_bytes),
                "month_size": format_short_bytes(month_bytes),
                "total_size": format_short_bytes(total_bytes),
                "total_bytes": total_bytes,
                "last_history_update": last_history_update,
                "slots": slots,
            }
        }),
    )
}

/// Serialize a `HistoryRecord` to the public API schema:
/// omits deprecated fields `completeness`, `meta`, `series`, `id`, `script_log`.
fn history_to_slot(engine: &NzbEngine, h: &HistoryRecord) -> Value {
    let script_line = engine
        .store
        .get_last_script_line(&h.nzo_id)
        .unwrap_or_default();
    let time_added = h
        .completed
        .saturating_sub((h.download_time.saturating_add(h.postproc_time)) as i64);
    let safe_stage_log: Vec<StageLogEntry> = h
        .stage_log
        .iter()
        .map(|entry| StageLogEntry {
            name: entry.name.clone(),
            actions: entry
                .actions
                .iter()
                .map(|a| redact_urls_in_text(a))
                .collect(),
        })
        .collect();
    json!({
        "nzo_id": h.nzo_id,
        "name": h.name,
        "nzb_name": h.nzb_name,
        "category": h.category,
        "pp": h.pp,
        "script": h.script,
        "report": "",
        "url": h.failure_url.as_deref().map(redact_url_secrets),
        "url_info": "",
        "status": h.status,
        "fail_message": redact_urls_in_text(&h.fail_message),
        "bytes": h.bytes,
        "downloaded": h.bytes,
        "size": format_mb(h.bytes),
        "storage": h.storage,
        "path": h.path,
        "script_line": script_line,
        "action_line": "",
        "completed": h.completed,
        "time_added": time_added,
        "time_added_estimated": true,
        "download_time": h.download_time,
        "postproc_time": h.postproc_time,
        "md5sum": h.content_hash,
        "password": h.password,
        "duplicate_key": Value::Null,
        "archive": h.archived,
        "loaded": false,
        "retry": h.retry_count > 0,
        "stage_log": safe_stage_log,
    })
}

fn handle_retry(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
    uploaded: Option<(String, Vec<u8>)>,
) -> (StatusCode, Value) {
    let Some(nzo_id) = params.get("value").filter(|s| !s.is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'value' nzo_id" }),
        );
    };
    let password = params.get("password").cloned().filter(|s| !s.is_empty());
    let nzb_bytes = uploaded.as_ref().map(|(_, b)| b.as_slice());
    match engine.retry_job(nzo_id, nzb_bytes, password) {
        Ok(ok) => (StatusCode::OK, json!({ "status": ok })),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": e.to_string() }),
        ),
    }
}

/// `scriptlog` endpoint returning persisted script execution logs.
fn handle_scriptlog(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    let nzo_id = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.as_str())
        .unwrap_or("");
    let logs = engine.store.get_script_logs(nzo_id).unwrap_or_default();
    let combined: String = logs
        .iter()
        .map(|l| format!("[{}:{}] (exit={})\n{}", l.stage, l.script_name, l.exit_code, l.output))
        .collect::<Vec<_>>()
        .join("\n---\n");
    (
        StatusCode::OK,
        json!({
            "scriptlog": combined,
            "entries": logs,
        }),
    )
}

fn handle_status(engine: &NzbEngine, full: bool) -> (StatusCode, Value) {
    let cfg = engine.config_snapshot();
    let diag = engine.diagnostics();
    let active_jobs = engine.store.list_active_jobs().unwrap_or_default();
    let warnings: Vec<_> = engine
        .store
        .list_warnings()
        .unwrap_or_default()
        .into_iter()
        .map(|mut w| {
            w.text = redact_urls_in_text(&w.text);
            w
        })
        .collect();
    let (free1_gb, total1_gb) = query_disk_space_gb(&cfg.download_dir);
    let (free2_gb, total2_gb) = if cfg.complete_dir == cfg.download_dir {
        (free1_gb, total1_gb)
    } else {
        query_disk_space_gb(&cfg.complete_dir)
    };
    let effective_limit_bps = effective_speedlimit_bps(&cfg, diag.bandwidth_limit_bps);
    let speedlimit_display = compute_speedlimit_display(&cfg, effective_limit_bps);
    let have_quota = cfg.quota_size_bytes > 0;
    let left_quota_bytes = if have_quota {
        cfg.quota_size_bytes
            .saturating_sub(diag.total_bytes_downloaded)
    } else {
        0
    };
    let stats_by_name: HashMap<String, _> = engine
        .pool
        .all_stats()
        .into_iter()
        .map(|s| (s.server_name.clone(), s))
        .collect();
    let live_by_name = engine.pool.server_runtime_metrics();
    let servers_status: Vec<Value> = cfg
        .servers
        .iter()
        .map(|s| {
            let err_str = stats_by_name
                .get(&s.name)
                .and_then(|st| st.last_error.as_deref())
                .map(redact_urls_in_text)
                .unwrap_or_default();
            let (active_conn, idle_conn, srv_bps) = live_by_name
                .get(&s.name)
                .copied()
                .unwrap_or((0, 0, 0));
            json!({
                "servername": s.name,
                "serveractive": s.enabled,
                "serveractiveconn": active_conn,
                "serveridleconn": idle_conn,
                "servertotalconn": s.connections,
                "serverconnections": [],
                "serverssl": if s.ssl { 1 } else { 0 },
                "serversslinfo": "",
                "serveripaddress": Value::Null,
                "servercanonname": Value::Null,
                "serverwarning": "",
                "servererror": err_str,
                "serverpriority": s.priority,
                "serveroptional": if s.optional { 1 } else { 0 },
                "serverbps": srv_bps.to_string(),
            })
        })
        .collect();
    let (dl_bench, comp_bench) = engine.last_benchmarks();
    let active_config_path = engine
        .config_path()
        .unwrap_or_else(|| cfg.admin_dir.join("nzbrush.toml"));
    let pause_int = format_pause_int(diag.pause_remaining_secs);
    let folders: Vec<String> = active_jobs.iter().map(|j| j.name.clone()).collect();
    let mut obj = Map::new();
    obj.insert("uptime".into(), json!(process_uptime()));
    obj.insert("color_scheme".into(), json!(cfg.ui_color_scheme));
    obj.insert("confighelpuri".into(), json!(""));
    obj.insert("pid".into(), json!(std::process::id()));
    obj.insert("active_lang".into(), json!(cfg.language));
    obj.insert("rtl".into(), json!(false));
    obj.insert(
        "timezone".into(),
        json!(nzbrush_core::schedule::local_timezone()
            .iana_name()
            .unwrap_or("Local")),
    );
    obj.insert(
        "my_lcldata".into(),
        json!(cfg.admin_dir.to_string_lossy()),
    );
    obj.insert("my_home".into(), json!(cfg.admin_dir.to_string_lossy()));
    obj.insert("webdir".into(), json!(""));
    obj.insert("url_base".into(), json!(cfg.url_base));
    obj.insert("windows".into(), json!(cfg!(target_os = "windows")));
    obj.insert("macos".into(), json!(cfg!(target_os = "macos")));
    obj.insert("power_options".into(), json!(false));
    obj.insert("pp_pause_event".into(), json!(diag.pp_paused));
    obj.insert("new_release".into(), Value::Null);
    obj.insert("new_rel_url".into(), Value::Null);
    obj.insert("cache_buster".into(), json!(API_VERSION));
    obj.insert("version".into(), json!(API_VERSION));
    obj.insert("paused".into(), json!(diag.global_paused));
    obj.insert("pause_int".into(), json!(pause_int));
    obj.insert("pause_until".into(), json!(diag.pause_until_ts));
    obj.insert(
        "paused_all".into(),
        json!(diag.global_paused && diag.pp_paused),
    );
    obj.insert("pp_paused".into(), json!(diag.pp_paused));
    obj.insert("diskspace1".into(), json!(format!("{free1_gb:.2}")));
    obj.insert("diskspace1_norm".into(), json!(format_disk_norm(free1_gb)));
    obj.insert("diskspace2".into(), json!(format!("{free2_gb:.2}")));
    obj.insert("diskspace2_norm".into(), json!(format_disk_norm(free2_gb)));
    obj.insert("diskspacetotal1".into(), json!(format!("{total1_gb:.2}")));
    obj.insert("diskspacetotal2".into(), json!(format!("{total2_gb:.2}")));
    obj.insert("speedlimit".into(), json!(speedlimit_display));
    obj.insert(
        "speedlimit_abs".into(),
        json!(effective_limit_bps.to_string()),
    );
    obj.insert("have_warnings".into(), json!(warnings.len().to_string()));
    obj.insert("finishaction".into(), Value::Null);
    obj.insert("quota".into(), json!(format_short_bytes(cfg.quota_size_bytes)));
    obj.insert("have_quota".into(), json!(have_quota));
    obj.insert(
        "left_quota".into(),
        json!(format_short_bytes(left_quota_bytes)),
    );
    obj.insert(
        "cache_art".into(),
        json!(estimate_cache_art(diag.current_cache_bytes)),
    );
    obj.insert(
        "cache_size".into(),
        json!(format_short_bytes(diag.current_cache_bytes as u64)),
    );
    obj.insert(
        "logfile".into(),
        json!(cfg.admin_dir.join("nzbrush.log").to_string_lossy()),
    );
    obj.insert("log_output_mode".into(), json!("stderr + in-memory ring buffer"));
    obj.insert("weblogfile".into(), Value::Null);
    obj.insert("loglevel".into(), json!(engine.log_level().to_string()));
    obj.insert("folders".into(), json!(folders));
    obj.insert(
        "configfn".into(),
        json!(active_config_path.to_string_lossy()),
    );
    obj.insert(
        "configfn_explicit".into(),
        json!(engine.config_path().is_some()),
    );
    obj.insert("warnings".into(), json!(warnings));
    obj.insert("delayed_assembler".into(), json!(0));
    obj.insert("loadavg".into(), json!(""));
    obj.insert("pystone".into(), Value::Null);
    obj.insert(
        "downloaddir".into(),
        json!(cfg.download_dir.to_string_lossy()),
    );
    obj.insert(
        "downloaddirspeed".into(),
        json!(dl_bench.as_ref().map(|b| b.write_mb_s)),
    );
    obj.insert("download_benchmark".into(), json!(dl_bench));
    obj.insert(
        "completedir".into(),
        json!(cfg.complete_dir.to_string_lossy()),
    );
    obj.insert(
        "completedirspeed".into(),
        json!(comp_bench.as_ref().map(|b| b.write_mb_s)),
    );
    obj.insert("complete_benchmark".into(), json!(comp_bench));
    obj.insert("internetbandwidth".into(), Value::Null);
    obj.insert(
        "active_socks5_proxy".into(),
        json!(cfg.proxy.socks5_url.as_deref().map(redact_url_secrets)),
    );
    obj.insert("proxy".into(), web_api::proxy_to_safe_json(&cfg.proxy));
    obj.insert("localipv4".into(), json!(cfg.host));
    obj.insert("publicipv4".into(), Value::Null);
    obj.insert("ipv6".into(), Value::Null);
    obj.insert("dnslookup".into(), json!(false));
    obj.insert("servers".into(), Value::Array(servers_status));
    obj.insert("active_connections".into(), json!(diag.active_connections));
    obj.insert("queue_count".into(), json!(active_jobs.len()));
    obj.insert(
        "download_dir".into(),
        json!(cfg.download_dir.to_string_lossy()),
    );
    obj.insert(
        "complete_dir".into(),
        json!(cfg.complete_dir.to_string_lossy()),
    );
    obj.insert("last_pause_reason".into(), json!(diag.last_pause_reason));
    obj.insert(
        "kbpersec".into(),
        json!(format!("{:.2}", diag.current_bytes_per_sec / 1024.0)),
    );
    obj.insert("speed".into(), json!(format_speed(diag.current_bytes_per_sec)));
    obj.insert("expiry_warnings".into(), json!(diag.expiry_warnings));
    if full {
        obj.insert(
            "diagnostics".into(),
            serde_json::to_value(&diag).unwrap_or(Value::Null),
        );
    }
    (StatusCode::OK, json!({ "status": Value::Object(obj) }))
}

fn format_date_key_in_tz(ts: jiff::Timestamp, tz: &jiff::tz::TimeZone) -> String {
    let d = tz.to_datetime(ts).date();
    format!("{:04}-{:02}-{:02}", d.year(), d.month(), d.day())
}

fn local_today_key() -> String {
    format_date_key_in_tz(
        jiff::Timestamp::now(),
        &nzbrush_core::schedule::local_timezone(),
    )
}

/// `server_stats` endpoint exposing per-server byte totals, daily breakdown, and `articles_failed` counters.
fn handle_server_stats(engine: &NzbEngine) -> (StatusCode, Value) {
    let stats = engine.pool.all_stats();
    let today = local_today_key();
    let mut servers_map = serde_json::Map::new();
    let mut grand_total = 0u64;
    let mut grand_day = 0u64;
    let mut grand_week = 0u64;
    let mut grand_month = 0u64;
    for s in stats {
        grand_total = grand_total.saturating_add(s.bytes_total);
        grand_day = grand_day.saturating_add(s.bytes_day);
        grand_week = grand_week.saturating_add(s.bytes_week);
        grand_month = grand_month.saturating_add(s.bytes_month);
        let avail_pct = if s.articles_tried == 0 {
            100.0
        } else {
            ((s.articles_tried.saturating_sub(s.articles_failed)) as f64 / s.articles_tried as f64)
                * 100.0
        };
        let mut daily = Map::new();
        daily.insert(today.clone(), json!(s.bytes_day));
        let mut articles_tried = Map::new();
        articles_tried.insert(today.clone(), json!(s.articles_tried));
        let mut articles_failed = Map::new();
        articles_failed.insert(today.clone(), json!(s.articles_failed));
        servers_map.insert(
            s.server_name.clone(),
            json!({
                "total": s.bytes_total,
                "day": s.bytes_day,
                "week": s.bytes_week,
                "month": s.bytes_month,
                "daily": daily,
                "articles_tried": articles_tried,
                "articles_success": s.articles_success,
                "articles_failed": articles_failed,
                "availability": (avail_pct * 100.0).round() / 100.0,
                "last_error": s.last_error.as_deref().map(redact_urls_in_text),
            }),
        );
    }
    (
        StatusCode::OK,
        json!({
            "total": grand_total,
            "day": grand_day,
            "week": grand_week,
            "month": grand_month,
            "servers": servers_map,
        }),
    )
}

fn server_to_config_json(s: &ServerConfig, cfg: &Config) -> Value {
    json!({
        "name": s.name,
        "displayname": if s.display_name.is_empty() { s.name.clone() } else { s.display_name.clone() },
        "host": s.host,
        "port": s.port,
        "timeout": s.timeout_secs,
        "username": s.username,
        "password": mask_secret(&s.password),
        "has_password": !s.password.is_empty(),
        "connections": s.connections,
        "ssl": if s.ssl { 1 } else { 0 },
        "ssl_verify": match s.ssl_verify {
            TlsVerifyLevel::Disabled => 0,
            TlsVerifyLevel::Minimal => 1,
            TlsVerifyLevel::Medium => 2,
            TlsVerifyLevel::Strict => 3,
        },
        "ssl_ciphers": s.ssl_ciphers,
        "ip_version": match s.ip_version {
            IpVersion::Auto => "auto",
            IpVersion::V4Only => "v4_only",
            IpVersion::V6Only => "v6_only",
        },
        "enable": if s.enabled { 1 } else { 0 },
        "enabled": s.enabled,
        "required": if s.required { 1 } else { 0 },
        "optional": if s.optional { 1 } else { 0 },
        "pipelining_requests": s.articles_per_request.unwrap_or(cfg.articles_per_request),
        "articles_per_request": s.articles_per_request,
        "send_group": if s.send_group { 1 } else { 0 },
        "retention": s.retention_days,
        "retention_days": s.retention_days,
        "expire_date": s.expire_date.as_deref().unwrap_or(""),
        "quota": if s.quota_bytes == 0 { String::new() } else { format_bandwidth_max(s.quota_bytes) },
        "quota_bytes": s.quota_bytes,
        "usage_at_start": 0,
        "priority": s.priority,
        "notes": s.notes,
    })
}

fn category_to_config_json(c: &CategoryConfig) -> Value {
    json!({
        "name": c.name,
        "order": c.order,
        "pp": c.pp.map(|p| p.as_i32()),
        "script": c.script,
        "dir": c.dir,
        "priority": c.priority.map(|p| p.as_i32()),
        "groups": c.groups,
    })
}

fn build_misc_config_map(cfg: &Config) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert(
        "download_dir".into(),
        json!(cfg.download_dir.to_string_lossy()),
    );
    m.insert(
        "complete_dir".into(),
        json!(cfg.complete_dir.to_string_lossy()),
    );
    m.insert("admin_dir".into(), json!(cfg.admin_dir.to_string_lossy()));
    m.insert(
        "script_dir".into(),
        json!(cfg
            .script_dir
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()),
    );
    m.insert(
        "dirscan_dir".into(),
        json!(cfg
            .watch_dir
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()),
    );
    m.insert(
        "nzb_backup_dir".into(),
        json!(cfg
            .nzb_backup_dir
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()),
    );
    m.insert("host".into(), json!(cfg.host));
    m.insert("port".into(), json!(cfg.port));
    m.insert("url_base".into(), json!(cfg.url_base));
    m.insert("allow_incomplete_nzb".into(), json!(cfg.allow_incomplete_nzb));
    m.insert("direct_write".into(), json!(cfg.direct_write));
    m.insert("direct_unpack".into(), json!(cfg.direct_unpack));
    m.insert(
        "deobfuscate_final_filenames".into(),
        json!(cfg.deobfuscate_final_filenames),
    );
    m.insert("bandwidth_limit_bps".into(), json!(cfg.bandwidth_limit_bps));
    m.insert(
        "bandwidth_max".into(),
        json!(format_bandwidth_max(cfg.bandwidth_max_bps)),
    );
    m.insert(
        "bandwidth_perc".into(),
        json!(cfg.speedlimit_percent.unwrap_or(100)),
    );
    m.insert(
        "cache_limit".into(),
        json!(format_bandwidth_max(cfg.article_cache_limit_bytes as u64)),
    );
    m.insert("config_lock".into(), json!(cfg.config_lock));
    m.insert("top_only".into(), json!(cfg.top_only));
    m.insert("sfv_check".into(), json!(cfg.sfv_check));
    m.insert("flat_unpack".into(), json!(cfg.flat_unpack));
    m.insert("enable_recursive".into(), json!(cfg.recursive_unpack));
    m.insert("keep_broken_archives".into(), json!(cfg.keep_broken_archives));
    m.insert("fail_hopeless_jobs".into(), json!(cfg.fail_hopeless_jobs));
    m.insert("max_art_tries".into(), json!(cfg.max_art_tries));
    m.insert("pre_check".into(), json!(cfg.pre_check));
    m.insert("propagation_delay".into(), json!(cfg.propagation_delay_mins));
    m.insert("rss_rate".into(), json!(cfg.rss_rate_mins));
    m.insert("script_can_fail".into(), json!(cfg.script_can_fail));
    m.insert("replace_spaces".into(), json!(cfg.replace_spaces));
    m.insert("replace_dots".into(), json!(cfg.replace_dots));
    m.insert(
        "quota_size".into(),
        json!(if cfg.quota_size_bytes == 0 {
            String::new()
        } else {
            format_bandwidth_max(cfg.quota_size_bytes)
        }),
    );
    m.insert("quota_resume".into(), json!(cfg.quota_resume));
    m.insert(
        "socks5_proxy_url".into(),
        json!(cfg
            .proxy
            .socks5_url
            .as_deref()
            .map(redact_url_secrets)
            .unwrap_or_default()),
    );
    m.insert(
        "http_proxy".into(),
        json!(cfg
            .proxy
            .http_proxy
            .as_deref()
            .map(redact_url_secrets)
            .unwrap_or_default()),
    );
    m.insert(
        "https_proxy".into(),
        json!(cfg
            .proxy
            .https_proxy
            .as_deref()
            .map(redact_url_secrets)
            .unwrap_or_default()),
    );
    m.insert(
        "pre_script".into(),
        json!(cfg.pre_script.as_deref().unwrap_or("None")),
    );
    m.insert(
        "end_queue_script".into(),
        json!(cfg.end_queue_script.as_deref().unwrap_or("None")),
    );
    m.insert("script_env_prefixes".into(), json!(cfg.script_env_prefixes));
    m.insert("inet_exposure".into(), json!(cfg.inet_exposure as u8));
    m.insert("xff_trusted_hosts".into(), json!(cfg.xff_trusted_hosts));
    m.insert("api_key".into(), json!(mask_secret(&cfg.api_key)));
    m.insert("nzb_key".into(), json!(mask_secret(&cfg.nzb_key)));
    m.insert("web_username".into(), json!(cfg.web_username));
    m.insert("web_password".into(), json!(mask_secret(&cfg.web_password)));
    m.insert("has_web_login".into(), json!(!cfg.web_username.trim().is_empty() && !cfg.web_password.is_empty()));
    m.insert("search_enabled".into(), json!(cfg.search_enabled));
    m.insert("language".into(), json!(cfg.language));
    m.insert("ui_color_scheme".into(), json!(cfg.ui_color_scheme));
    m.insert("ui_refresh_secs".into(), json!(cfg.ui_refresh_secs));
    m.insert("history_retention".into(), json!(cfg.history_retention));
    m.insert("default_pp".into(), json!(cfg.default_pp.as_i32()));
    m.insert("new_nzb_on_failure".into(), json!(cfg.new_nzb_on_failure));
    m.insert("par2_streaming_verify".into(), json!(cfg.par2_streaming_verify));
    m.insert("par2_full_md5_verify".into(), json!(cfg.par2_full_md5_verify));
    m.insert("par2_inplace".into(), json!(cfg.par2_inplace));
    m.insert("par2_threads".into(), json!(cfg.par2_threads));
    m.insert("par2_memory_mb".into(), json!(cfg.par2_memory_mb));
    m.insert("only_process_verified".into(), json!(cfg.only_process_verified));
    m.insert("pause_on_pwrar".into(), json!(cfg.pause_on_pwrar as u8));
    m.insert("replace_illegal".into(), json!(cfg.replace_illegal));
    m.insert("cleanup_list".into(), json!(cfg.cleanup_list));
    m.insert("unwanted_extensions".into(), json!(cfg.unwanted_extensions));
    m.insert("unwanted_extensions_mode".into(), json!(cfg.unwanted_extensions_mode as u8));
    m.insert("ignore_samples".into(), json!(cfg.ignore_samples));
    m.insert("no_dupes".into(), json!(cfg.no_dupes as u8));
    m.insert("no_series_dupes".into(), json!(cfg.no_series_dupes as u8));
    m.insert("no_smart_dupes".into(), json!(cfg.no_smart_dupes as u8));
    m.insert("quota_period".into(), json!(cfg.quota_period));
    m.insert("disconnect_on_empty_queue".into(), json!(cfg.disconnect_on_empty_queue));
    m.insert("watch_dir_scan_secs".into(), json!(cfg.watch_dir_scan_secs));
    m.insert("min_free_space_bytes".into(), json!(cfg.min_free_space_bytes));
    m.insert(
        "password_file".into(),
        json!(cfg
            .password_file
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()),
    );
    m.insert(
        "allowed_root_dirs".into(),
        json!(cfg
            .allowed_root_dirs
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()),
    );
    m.insert("script_timeout_secs".into(), json!(cfg.script_timeout_secs));
    m.insert("nscript_parameters".into(), json!(cfg.nscript_parameters));
    m
}

fn build_rss_config(cfg: &Config) -> Vec<Value> {
    cfg.rss_feeds
        .iter()
        .map(|f| {
            let safe_uris: Vec<String> = f
                .effective_uris()
                .into_iter()
                .map(|u| redact_url_secrets(&u))
                .collect();
            json!({
                "name": f.name,
                "uri": safe_uris,
                "cat": f.category.as_deref().unwrap_or(""),
                "pp": f.pp.map(|p| p.as_i32().to_string()).unwrap_or_default(),
                "script": f.script.as_deref().unwrap_or(""),
                "enable": if f.enabled { 1 } else { 0 },
                "enabled": f.enabled,
                "is_cart": f.is_cart,
                "priority": f.priority.map(|p| p.as_i32()).unwrap_or(-100),
                "fetch_duplicates": if f.allow_duplicates { 1 } else { 0 },
                "allow_duplicates": f.allow_duplicates,
                "filters": f.filters,
            })
        })
        .collect()
}

fn is_sensitive_header_name(key: &str) -> bool {
    let kl = key.to_ascii_lowercase();
    kl.contains("auth")
        || kl.contains("token")
        || kl.contains("key")
        || kl.contains("secret")
        || kl.contains("pass")
        || kl.contains("cookie")
        || kl.contains("bearer")
        || kl.contains("sign")
}

/// Explicit allowlist serializer for `NotificationChannel` so credentials, tokens,
/// sensitive webhook headers, PEM material, and Apprise URLs are never exposed.
fn notification_channel_to_config_json(ch: &NotificationChannel) -> Value {
    let kind = match &ch.kind {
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
        } => json!({
            "type": "smtp",
            "host": host,
            "port": port,
            "username": username,
            "password": mask_secret(password),
            "from": from,
            "to": to,
            "template": template,
            "tls_mode": tls_mode,
            "custom_ca_pem": custom_ca_pem.as_deref().map(mask_secret),
        }),
        NotificationChannelKind::Webhook { url, headers } => {
            let masked_headers: Map<String, Value> = headers
                .iter()
                .map(|(k, v)| {
                    let safe_val = if is_sensitive_header_name(k) {
                        SECRET_MASK.to_string()
                    } else {
                        v.clone()
                    };
                    (k.clone(), Value::String(safe_val))
                })
                .collect();
            json!({
                "type": "webhook",
                "url": redact_url_secrets(url),
                "headers": masked_headers,
            })
        }
        NotificationChannelKind::Apprise { urls } => {
            let masked_urls: Vec<&str> = urls.iter().map(|_| SECRET_MASK).collect();
            json!({
                "type": "apprise",
                "urls": masked_urls,
            })
        }
        NotificationChannelKind::Script { script_name } => json!({
            "type": "script",
            "script_name": script_name,
        }),
        NotificationChannelKind::Desktop => json!({
            "type": "desktop",
        }),
    };
    json!({
        "name": ch.name,
        "enabled": ch.enabled,
        "kind": kind,
        "events": ch.events,
        "categories": ch.categories,
    })
}

fn indexer_to_config_json(idx: &IndexerConfig) -> Value {
    json!({
        "name": idx.name,
        "url": redact_url_secrets(&idx.url),
        "api_key": mask_secret(&idx.api_key),
        "enabled": idx.enabled,
        "categories": idx.categories,
    })
}

fn build_ncenter_config(cfg: &Config) -> Value {
    let desktop_enabled = cfg
        .notifications
        .iter()
        .any(|n| n.enabled && matches!(n.kind, NotificationChannelKind::Desktop));
    let channels: Vec<Value> = cfg
        .notifications
        .iter()
        .map(notification_channel_to_config_json)
        .collect();
    json!({
        "ncenter_enable": if desktop_enabled { 1 } else { 0 },
        "ncenter_cats": ["*"],
        "nscript_parameters": cfg.nscript_parameters,
        "channels": channels,
    })
}

fn build_nscript_config(cfg: &Config) -> Value {
    let script_chan = cfg.notifications.iter().find_map(|n| match &n.kind {
        NotificationChannelKind::Script { script_name } => Some((n, script_name.as_str())),
        _ => None,
    });
    if let Some((chan, script_name)) = script_chan {
        let cats: Vec<String> = if chan.categories.is_empty() {
            vec!["*".to_string()]
        } else {
            chan.categories.clone()
        };
        json!({
            "nscript_enable": chan.enabled,
            "nscript_cats": cats,
            "nscript_script": script_name,
            "nscript_parameters": cfg.nscript_parameters,
        })
    } else {
        json!({
            "nscript_enable": false,
            "nscript_cats": ["*"],
            "nscript_script": "",
            "nscript_parameters": cfg.nscript_parameters,
        })
    }
}

fn handle_get_config(
    engine: &NzbEngine,
    cfg: &Config,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let section = params
        .get("section")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let keyword = params
        .get("keyword")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let log_lvl = engine.log_level();

    let mut root = Map::new();
    match section.as_deref() {
        Some("misc") => {
            let mut misc = build_misc_config_map(cfg);
            if let Some(kw) = keyword {
                let mut filtered = Map::new();
                let kl = kw.to_ascii_lowercase();
                if let Some(v) = misc.remove(&kl) {
                    filtered.insert(kl, v);
                }
                root.insert("misc".into(), Value::Object(filtered));
            } else {
                root.insert("misc".into(), Value::Object(misc));
            }
        }
        Some("servers") => {
            let servers: Vec<Value> = cfg
                .servers
                .iter()
                .filter(|s| keyword.map(|kw| s.name.eq_ignore_ascii_case(kw)).unwrap_or(true))
                .map(|s| server_to_config_json(s, cfg))
                .collect();
            root.insert("servers".into(), Value::Array(servers));
        }
        Some("categories") => {
            let cats: Vec<Value> = cfg
                .categories
                .iter()
                .filter(|c| keyword.map(|kw| c.name.eq_ignore_ascii_case(kw)).unwrap_or(true))
                .map(category_to_config_json)
                .collect();
            root.insert("categories".into(), Value::Array(cats));
        }
        Some("sorting") => {
            root.insert(
                "sorting".into(),
                serde_json::to_value(&cfg.sorting).unwrap_or_else(|_| json!([])),
            );
        }
        Some("notifications") => {
            let channels: Vec<Value> = cfg
                .notifications
                .iter()
                .map(notification_channel_to_config_json)
                .collect();
            root.insert("notifications".into(), Value::Array(channels));
        }
        Some("rss") => {
            let feeds: Vec<Value> = build_rss_config(cfg)
                .into_iter()
                .filter(|f| {
                    keyword
                        .map(|kw| {
                            f.get("name")
                                .and_then(|v| v.as_str())
                                .map(|n| n.eq_ignore_ascii_case(kw))
                                .unwrap_or(false)
                        })
                        .unwrap_or(true)
                })
                .collect();
            root.insert("rss".into(), Value::Array(feeds));
        }
        Some("scheduling") => {
            root.insert(
                "scheduling".into(),
                serde_json::to_value(&cfg.schedules).unwrap_or_else(|_| json!([])),
            );
        }
        Some("logging") => {
            root.insert(
                "logging".into(),
                json!({
                    "log_level": log_lvl,
                    "max_log_size": 5_242_880,
                    "log_backups": 5,
                }),
            );
        }
        Some("ncenter") => {
            let mut obj = build_ncenter_config(cfg);
            if let Some(kw) = keyword {
                if let Some(map) = obj.as_object_mut() {
                    let mut filtered = Map::new();
                    let kl = kw.to_ascii_lowercase();
                    if let Some(v) = map.remove(&kl) {
                        filtered.insert(kl, v);
                    }
                    obj = Value::Object(filtered);
                }
            }
            root.insert("ncenter".into(), obj);
        }
        Some("nscript") => {
            let mut obj = build_nscript_config(cfg);
            if let Some(kw) = keyword {
                if let Some(map) = obj.as_object_mut() {
                    let mut filtered = Map::new();
                    let kl = kw.to_ascii_lowercase();
                    if let Some(v) = map.remove(&kl) {
                        filtered.insert(kl, v);
                    }
                    obj = Value::Object(filtered);
                }
            }
            root.insert("nscript".into(), obj);
        }
        Some("proxy") => {
            root.insert("proxy".into(), web_api::proxy_to_safe_json(&cfg.proxy));
        }
        Some("indexers") => {
            let idxs: Vec<Value> = cfg
                .indexers
                .iter()
                .filter(|i| keyword.map(|kw| i.name.eq_ignore_ascii_case(kw)).unwrap_or(true))
                .map(indexer_to_config_json)
                .collect();
            root.insert("indexers".into(), Value::Array(idxs));
        }
        Some(other) => {
            root.insert(other.to_string(), json!({}));
        }
        None => {
            let cats: Vec<Value> = cfg.categories.iter().map(category_to_config_json).collect();
            let servers: Vec<Value> = cfg
                .servers
                .iter()
                .map(|s| server_to_config_json(s, cfg))
                .collect();
            let idxs: Vec<Value> = cfg.indexers.iter().map(indexer_to_config_json).collect();
            let notifs: Vec<Value> = cfg
                .notifications
                .iter()
                .map(notification_channel_to_config_json)
                .collect();
            root.insert("misc".into(), Value::Object(build_misc_config_map(cfg)));
            root.insert("categories".into(), Value::Array(cats));
            root.insert("servers".into(), Value::Array(servers));
            root.insert(
                "sorting".into(),
                serde_json::to_value(&cfg.sorting).unwrap_or_else(|_| json!([])),
            );
            root.insert("notifications".into(), Value::Array(notifs));
            root.insert("indexers".into(), Value::Array(idxs));
            root.insert("proxy".into(), web_api::proxy_to_safe_json(&cfg.proxy));
            root.insert("rss".into(), Value::Array(build_rss_config(cfg)));
            root.insert(
                "scheduling".into(),
                serde_json::to_value(&cfg.schedules).unwrap_or_else(|_| json!([])),
            );
            root.insert(
                "logging".into(),
                json!({
                    "log_level": log_lvl,
                    "max_log_size": 5_242_880,
                    "log_backups": 5,
                }),
            );
            root.insert("ncenter".into(), build_ncenter_config(cfg));
            root.insert("nscript".into(), build_nscript_config(cfg));
        }
    }

    (StatusCode::OK, json!({ "config": root }))
}

fn handle_set_config(state: &ApiState, params: &HashMap<String, String>) -> (StatusCode, Value) {
    let engine = &state.engine;
    let section = params
        .get("section")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    if section == "servers" {
        return handle_set_config_server(engine, params);
    }
    if section == "categories" {
        return handle_set_config_category(engine, params);
    }

    let keyword = params
        .get("keyword")
        .or_else(|| params.get("name"))
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let value = params.get("value").map(|s| s.as_str()).unwrap_or("");

    match keyword.as_str() {
        "speedlimit" => {
            let cfg_snap = engine.config_snapshot();
            if let Some((bps, pct)) =
                parse_speed_limit_spec(value, cfg_snap.bandwidth_max_bps, true)
            {
                engine.set_speed_limit_spec(bps, pct);
                return (
                    StatusCode::OK,
                    json!({
                        "status": true,
                        "speedlimit": bps,
                        "speedlimit_abs": bps,
                        "speedlimit_percent": pct,
                    }),
                );
            }
        }
        "bandwidth_perc" => {
            if let Ok(pct_raw) = value.trim().parse::<u8>() {
                let pct = pct_raw.min(100);
                let cfg_snap = engine.config_snapshot();
                let eff = if pct == 0 || cfg_snap.bandwidth_max_bps == 0 {
                    0
                } else {
                    ((cfg_snap.bandwidth_max_bps as u128 * pct as u128) / 100) as u64
                };
                engine.set_speed_limit_spec(eff, Some(pct));
                return (
                    StatusCode::OK,
                    json!({
                        "status": true,
                        "config": { "misc": { "bandwidth_perc": pct } },
                    }),
                );
            }
        }
        "bandwidth_limit_bps" => {
            let cfg_snap = engine.config_snapshot();
            if let Some((bps, pct)) =
                parse_speed_limit_spec(value, cfg_snap.bandwidth_max_bps, false)
            {
                engine.set_speed_limit_spec(bps, pct);
                return (StatusCode::OK, json!({ "status": true, "speedlimit": bps }));
            }
        }
        "bandwidth_max" | "bandwidth_max_bps" => {
            if value.trim().is_empty() {
                engine.set_bandwidth_max(0);
                return (
                    StatusCode::OK,
                    json!({
                        "status": true,
                        "bandwidth_max": 0,
                        "config": { "misc": { "bandwidth_max": "" } },
                    }),
                );
            }
            if let Some((max_bps, _)) = parse_speed_limit_spec(value, 0, false) {
                engine.set_bandwidth_max(max_bps);
                return (
                    StatusCode::OK,
                    json!({
                        "status": true,
                        "bandwidth_max": max_bps,
                        "config": { "misc": { "bandwidth_max": format_bandwidth_max(max_bps) } },
                    }),
                );
            }
        }
        "allow_incomplete_nzb" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.allow_incomplete_nzb = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "allow_incomplete_nzb": b } } }),
            );
        }
        "direct_unpack" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.direct_unpack = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "direct_unpack": b } } }),
            );
        }
        "direct_write" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.direct_write = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "direct_write": b } } }),
            );
        }
        "deobfuscate_final_filenames" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.deobfuscate_final_filenames = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "deobfuscate_final_filenames": b } } }),
            );
        }
        "top_only" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.top_only = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "top_only": b } } }),
            );
        }
        "cache_limit" => {
            if let Some((bytes, _)) = parse_speed_limit_spec(value, 0, false) {
                engine.update_config(|c| c.article_cache_limit_bytes = bytes as usize);
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "cache_limit": format_bandwidth_max(bytes) } } }),
                );
            }
        }
        "script_dir" => {
            let v = value.trim();
            engine.update_config(|c| {
                c.script_dir = if v.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(v))
                };
            });
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "script_dir": v } } }),
            );
        }
        "download_dir" => {
            let v = value.trim();
            if !v.is_empty() {
                engine.update_config(|c| c.download_dir = PathBuf::from(v));
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "download_dir": v } } }),
                );
            }
        }
        "complete_dir" => {
            let v = value.trim();
            if !v.is_empty() {
                engine.update_config(|c| c.complete_dir = PathBuf::from(v));
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "complete_dir": v } } }),
                );
            }
        }
        "admin_dir" => {
            let v = value.trim();
            if !v.is_empty() {
                engine.update_config(|c| c.admin_dir = PathBuf::from(v));
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "admin_dir": v } } }),
                );
            }
        }
        "dirscan_dir" | "watch_dir" => {
            let v = value.trim();
            engine.update_config(|c| {
                c.watch_dir = if v.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(v))
                };
            });
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "dirscan_dir": v } } }),
            );
        }
        "nzb_backup_dir" => {
            let v = value.trim();
            engine.update_config(|c| {
                c.nzb_backup_dir = if v.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(v))
                };
            });
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "nzb_backup_dir": v } } }),
            );
        }
        "url_base" => {
            let v = value.trim().to_string();
            engine.update_config(|c| c.url_base = v.clone());
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "url_base": v } } }),
            );
        }
        "sfv_check" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.sfv_check = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "sfv_check": b } } }),
            );
        }
        "flat_unpack" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.flat_unpack = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "flat_unpack": b } } }),
            );
        }
        "enable_recursive" | "recursive_unpack" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.recursive_unpack = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "enable_recursive": b } } }),
            );
        }
        "keep_broken_archives" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.keep_broken_archives = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "keep_broken_archives": b } } }),
            );
        }
        "fail_hopeless_jobs" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.fail_hopeless_jobs = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "fail_hopeless_jobs": b } } }),
            );
        }
        "max_art_tries" => {
            if let Ok(n) = value.trim().parse::<u32>() {
                engine.update_config(|c| c.max_art_tries = n.max(1));
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "max_art_tries": n.max(1) } } }),
                );
            }
        }
        "pre_check" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.pre_check = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "pre_check": b } } }),
            );
        }
        "propagation_delay" | "propagation_delay_mins" => {
            if let Ok(n) = value.trim().parse::<u64>() {
                engine.update_config(|c| c.propagation_delay_mins = n);
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "propagation_delay": n } } }),
                );
            }
        }
        "rss_rate" | "rss_rate_mins" => {
            if let Ok(n) = value.trim().parse::<u64>() {
                engine.update_config(|c| c.rss_rate_mins = n.max(1));
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "rss_rate": n.max(1) } } }),
                );
            }
        }
        "script_can_fail" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.script_can_fail = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "script_can_fail": b } } }),
            );
        }
        "replace_spaces" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.replace_spaces = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "replace_spaces": b } } }),
            );
        }
        "replace_dots" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.replace_dots = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "replace_dots": b } } }),
            );
        }
        "socks5_proxy_url" => {
            let v = value.trim();
            let current = engine.config_snapshot().proxy.socks5_url;
            let resolved = if v.is_empty() {
                Ok(None)
            } else if v.contains(SECRET_MASK) {
                web_api::rehydrate_masked_url(v, current.as_deref(), false).map(Some)
            } else {
                Ok(Some(v.to_string()))
            };
            match resolved {
                Ok(next) => {
                    engine.update_config(|c| c.proxy.socks5_url = next);
                }
                Err(msg) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        json!({ "status": false, "error": msg }),
                    );
                }
            }
            let effective = engine
                .config_snapshot()
                .proxy
                .socks5_url
                .as_deref()
                .map(redact_url_secrets)
                .unwrap_or_default();
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "socks5_proxy_url": effective } } }),
            );
        }
        "nscript_parameters" => {
            let v = value.to_string();
            engine.update_config(|c| c.nscript_parameters = v.clone());
            let sec_key = if section == "ncenter" {
                "ncenter"
            } else if section == "misc" {
                "misc"
            } else {
                "nscript"
            };
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { sec_key: { "nscript_parameters": v } } }),
            );
        }
        "quota_size" => {
            let bytes = if value.trim().is_empty() {
                0
            } else {
                match parse_speed_limit_spec(value, 0, false) {
                    Some((b, _)) => b,
                    None => {
                        return (
                            StatusCode::BAD_REQUEST,
                            json!({ "status": false, "error": "Invalid quota_size value" }),
                        );
                    }
                }
            };
            engine.update_config(|c| c.quota_size_bytes = bytes);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "quota_size": format_bandwidth_max(bytes) } } }),
            );
        }
        "quota_resume" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.quota_resume = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "quota_resume": b } } }),
            );
        }
        "script_env_prefixes" => {
            let prefixes: Vec<String> = value
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            engine.update_config(|c| c.script_env_prefixes = prefixes.clone());
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "script_env_prefixes": prefixes } } }),
            );
        }
        "host" => {
            let h = value.trim().to_string();
            if h.is_empty() {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({ "status": false, "error": "Listen host cannot be empty" }),
                );
            }
            engine.update_config(|c| c.host = h.clone());
            return (
                StatusCode::OK,
                json!({ "status": true, "restart_required": true, "config": { "misc": { "host": h } } }),
            );
        }
        "port" => {
            if let Ok(p) = value.trim().parse::<u16>() {
                if p > 0 {
                    engine.update_config(|c| c.port = p);
                    return (
                        StatusCode::OK,
                        json!({ "status": true, "restart_required": true, "config": { "misc": { "port": p } } }),
                    );
                }
            }
        }
        "inet_exposure" => {
            if let Ok(v) = value.trim().parse::<u8>() {
                let lvl = match v {
                    0 => InetExposure::LocalOnly,
                    1 => InetExposure::AddNzb,
                    2 => InetExposure::ApiOnly,
                    3 => InetExposure::FullApi,
                    4 => InetExposure::FullWebNoConfig,
                    _ => InetExposure::FullWeb,
                };
                engine.update_config(|c| c.inet_exposure = lvl);
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "inet_exposure": lvl as u8 } } }),
                );
            }
        }
        "config_lock" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.config_lock = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "config_lock": b } } }),
            );
        }
        "xff_trusted_hosts" => {
            let hosts: Vec<String> = value
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            engine.update_config(|c| c.xff_trusted_hosts = hosts.clone());
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "xff_trusted_hosts": hosts } } }),
            );
        }
        "web_username" => {
            let u = value.trim().to_string();
            let changed = engine.config_snapshot().web_username != u;
            engine.update_config(|c| c.web_username = u.clone());
            if changed {
                state.sessions.lock().clear();
            }
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "web_username": u } } }),
            );
        }
        "web_password" => {
            if value != SECRET_MASK {
                let pw = value.to_string();
                let changed = engine.config_snapshot().web_password != pw;
                engine.update_config(|c| c.web_password = pw);
                if changed {
                    state.sessions.lock().clear();
                }
            }
            let snap = engine.config_snapshot();
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "web_password": mask_secret(&snap.web_password), "has_web_login": !snap.web_username.trim().is_empty() && !snap.web_password.is_empty() } } }),
            );
        }
        "rotate_api_key" => {
            let new_key = Uuid::new_v4().simple().to_string();
            engine.update_config(|c| c.api_key = new_key.clone());
            return (
                StatusCode::OK,
                json!({ "status": true, "api_key": new_key }),
            );
        }
        "rotate_nzb_key" => {
            let new_key = Uuid::new_v4().simple().to_string();
            engine.update_config(|c| c.nzb_key = new_key.clone());
            return (
                StatusCode::OK,
                json!({ "status": true, "nzb_key": new_key }),
            );
        }
        "search_enabled" => {
            let b = parse_bool_param(Some(&value.to_string()), true);
            engine.update_config(|c| c.search_enabled = b);
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "search_enabled": b } } }),
            );
        }
        "language" => {
            let lang = value.trim().to_string();
            engine.update_config(|c| c.language = if lang.is_empty() { "en".into() } else { lang.clone() });
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "language": engine.config_snapshot().language } } }),
            );
        }
        "ui_color_scheme" => {
            let scheme = match value.trim().to_ascii_lowercase().as_str() {
                "dark" => "dark",
                "light" => "light",
                _ => "auto",
            };
            engine.update_config(|c| c.ui_color_scheme = scheme.into());
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "ui_color_scheme": scheme } } }),
            );
        }
        "ui_refresh_secs" => {
            if let Ok(v) = value.trim().parse::<u64>() {
                engine.update_config(|c| c.ui_refresh_secs = v.min(3600));
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "ui_refresh_secs": v.min(3600) } } }),
                );
            }
        }
        "history_retention" => {
            let v = value.trim().to_string();
            engine.update_config(|c| c.history_retention = if v.is_empty() { "all".into() } else { v.clone() });
            return (
                StatusCode::OK,
                json!({ "status": true, "config": { "misc": { "history_retention": engine.config_snapshot().history_retention } } }),
            );
        }
        "default_pp" => {
            if let Some(pp) = value.trim().parse::<i32>().ok().and_then(PostProcessLevel::from_i32) {
                engine.update_config(|c| c.default_pp = pp);
                return (
                    StatusCode::OK,
                    json!({ "status": true, "config": { "misc": { "default_pp": pp.as_i32() } } }),
                );
            }
        }
        "new_nzb_on_failure" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.new_nzb_on_failure = b);
            return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "new_nzb_on_failure": b } } }));
        }
        "par2_streaming_verify" => {
            let b = parse_bool_param(Some(&value.to_string()), true);
            engine.update_config(|c| c.par2_streaming_verify = b);
            return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "par2_streaming_verify": b } } }));
        }
        "par2_full_md5_verify" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.par2_full_md5_verify = b);
            return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "par2_full_md5_verify": b } } }));
        }
        "par2_inplace" => {
            let b = parse_bool_param(Some(&value.to_string()), true);
            engine.update_config(|c| c.par2_inplace = b);
            return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "par2_inplace": b } } }));
        }
        "par2_threads" => {
            if let Ok(v) = value.trim().parse::<usize>() {
                engine.update_config(|c| c.par2_threads = v);
                return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "par2_threads": v } } }));
            }
        }
        "par2_memory_mb" => {
            if let Ok(v) = value.trim().parse::<usize>() {
                engine.update_config(|c| c.par2_memory_mb = v.max(16));
                return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "par2_memory_mb": v.max(16) } } }));
            }
        }
        "only_process_verified" => {
            let b = parse_bool_param(Some(&value.to_string()), false);
            engine.update_config(|c| c.only_process_verified = b);
            return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "only_process_verified": b } } }));
        }
        "pause_on_pwrar" => {
            if let Ok(v) = value.trim().parse::<u8>() {
                let pol = match v {
                    1 => EncryptedArchivePolicy::Pause,
                    2 => EncryptedArchivePolicy::Abort,
                    _ => EncryptedArchivePolicy::Ignore,
                };
                engine.update_config(|c| c.pause_on_pwrar = pol);
                return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "pause_on_pwrar": pol as u8 } } }));
            }
        }
        "replace_illegal" => {
            let b = parse_bool_param(Some(&value.to_string()), true);
            engine.update_config(|c| c.replace_illegal = b);
            return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "replace_illegal": b } } }));
        }
        "cleanup_list" => {
            let list: Vec<String> = value.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            engine.update_config(|c| c.cleanup_list = list.clone());
            return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "cleanup_list": list } } }));
        }
        "unwanted_extensions" => {
            let list: Vec<String> = value.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            engine.update_config(|c| c.unwanted_extensions = list.clone());
            return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "unwanted_extensions": list } } }));
        }
        "unwanted_extensions_mode" => {
            if let Ok(v) = value.trim().parse::<u8>() {
                let m = match v {
                    1 => UnwantedExtAction::Pause,
                    2 => UnwantedExtAction::Fail,
                    _ => UnwantedExtAction::Off,
                };
                engine.update_config(|c| c.unwanted_extensions_mode = m);
                return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "unwanted_extensions_mode": m as u8 } } }));
            }
        }
        "ignore_samples" => {
            if let Ok(v) = value.trim().parse::<u8>() {
                engine.update_config(|c| c.ignore_samples = v.min(2));
                return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "ignore_samples": v.min(2) } } }));
            }
        }
        "no_dupes" | "no_series_dupes" | "no_smart_dupes" => {
            if let Ok(v) = value.trim().parse::<u8>() {
                let a = match v {
                    1 => DupAction::Ignore,
                    2 => DupAction::Pause,
                    3 => DupAction::Fail,
                    4 => DupAction::Tag,
                    _ => DupAction::Off,
                };
                engine.update_config(|c| match keyword.as_str() {
                    "no_dupes" => c.no_dupes = a,
                    "no_series_dupes" => c.no_series_dupes = a,
                    _ => c.no_smart_dupes = a,
                });
                return (StatusCode::OK, json!({ "status": true, "config": { "misc": { keyword: a as u8 } } }));
            }
        }
        "quota_period" => {
            let p = match value.trim().to_ascii_lowercase().as_str() {
                "day" => QuotaPeriod::Day,
                "week" => QuotaPeriod::Week,
                "month" => QuotaPeriod::Month,
                _ => QuotaPeriod::None,
            };
            engine.update_config(|c| c.quota_period = p);
            return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "quota_period": p } } }));
        }
        "disconnect_on_empty_queue" => {
            let b = parse_bool_param(Some(&value.to_string()), true);
            engine.update_config(|c| c.disconnect_on_empty_queue = b);
            return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "disconnect_on_empty_queue": b } } }));
        }
        "watch_dir_scan_secs" => {
            if let Ok(v) = value.trim().parse::<u64>() {
                engine.update_config(|c| c.watch_dir_scan_secs = v.max(1));
                return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "watch_dir_scan_secs": v.max(1) } } }));
            }
        }
        "min_free_space_bytes" => {
            let bytes = if value.trim().is_empty() || value.trim() == "0" {
                0
            } else if let Ok(raw) = value.trim().parse::<u64>() {
                raw
            } else if let Some((b, _)) = parse_speed_limit_spec(value, 0, false) {
                b
            } else {
                return (StatusCode::BAD_REQUEST, json!({ "status": false, "error": "Invalid min_free_space_bytes" }));
            };
            engine.update_config(|c| c.min_free_space_bytes = bytes);
            return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "min_free_space_bytes": bytes } } }));
        }
        "password_file" => {
            let p = value.trim();
            engine.update_config(|c| c.password_file = if p.is_empty() { None } else { Some(PathBuf::from(p)) });
            return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "password_file": p } } }));
        }
        "allowed_root_dirs" => {
            let dirs: Vec<PathBuf> = value.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).map(PathBuf::from).collect();
            engine.update_config(|c| c.allowed_root_dirs = dirs.clone());
            return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "allowed_root_dirs": dirs } } }));
        }
        "pre_script" => {
            let v = value.trim();
            let opt = if v.is_empty() || v.eq_ignore_ascii_case("none") { None } else { Some(v.to_string()) };
            engine.update_config(|c| c.pre_script = opt.clone());
            return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "pre_script": opt.as_deref().unwrap_or("None") } } }));
        }
        "end_queue_script" => {
            let v = value.trim();
            let opt = if v.is_empty() || v.eq_ignore_ascii_case("none") { None } else { Some(v.to_string()) };
            engine.update_config(|c| c.end_queue_script = opt.clone());
            return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "end_queue_script": opt.as_deref().unwrap_or("None") } } }));
        }
        "script_timeout_secs" => {
            if let Ok(v) = value.trim().parse::<u64>() {
                engine.update_config(|c| c.script_timeout_secs = v.max(1));
                return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "script_timeout_secs": v.max(1) } } }));
            }
        }
        "articles_per_request" => {
            if let Ok(v) = value.trim().parse::<usize>() {
                engine.update_config(|c| c.articles_per_request = v.clamp(1, 64));
                return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "articles_per_request": v.clamp(1, 64) } } }));
            }
        }
        "article_cache_limit_bytes" => {
            if let Ok(v) = value.trim().parse::<usize>() {
                engine.update_config(|c| c.article_cache_limit_bytes = v.max(1024 * 1024));
                return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "article_cache_limit_bytes": v.max(1024 * 1024) } } }));
            }
        }
        "max_inflight_articles" => {
            if let Ok(v) = value.trim().parse::<usize>() {
                engine.update_config(|c| c.max_inflight_articles = v.clamp(1, 4096));
                return (StatusCode::OK, json!({ "status": true, "restart_required": true, "config": { "misc": { "max_inflight_articles": v.clamp(1, 4096) } } }));
            }
        }
        "max_open_file_handles" => {
            if let Ok(v) = value.trim().parse::<usize>() {
                engine.update_config(|c| c.max_open_file_handles = v.clamp(4, 1024));
                return (StatusCode::OK, json!({ "status": true, "restart_required": true, "config": { "misc": { "max_open_file_handles": v.clamp(4, 1024) } } }));
            }
        }
        "rss_rate_secs" => {
            let v = value.trim();
            let parsed = if v.is_empty() || v == "0" { None } else { v.parse::<u64>().ok() };
            engine.update_config(|c| c.rss_rate_secs = parsed);
            return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "rss_rate_secs": parsed } } }));
        }
        "schedule_poll_ms" => {
            if let Ok(v) = value.trim().parse::<u64>() {
                engine.update_config(|c| c.schedule_poll_ms = v.max(50));
                return (StatusCode::OK, json!({ "status": true, "config": { "misc": { "schedule_poll_ms": v.max(50) } } }));
            }
        }
        "unrar_bin" | "sevenz_bin" | "par2_bin" => {
            let v = value.trim();
            let opt = if v.is_empty() { None } else { Some(PathBuf::from(v)) };
            engine.update_config(|c| match keyword.as_str() {
                "unrar_bin" => c.unrar_bin = opt.clone(),
                "sevenz_bin" => c.sevenz_bin = opt.clone(),
                _ => c.par2_bin = opt.clone(),
            });
            return (StatusCode::OK, json!({ "status": true, "config": { "misc": { keyword: v } } }));
        }
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                json!({ "status": false, "error": format!("Unknown config keyword '{keyword}'") }),
            );
        }
    }

    (
        StatusCode::BAD_REQUEST,
        json!({ "status": false, "error": "Invalid config value" }),
    )
}

fn handle_set_config_server(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(server_name) = params
        .get("keyword")
        .or_else(|| params.get("name"))
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing server 'keyword'" }),
        );
    };

    let cfg_snap = engine.config_snapshot();
    let existing = cfg_snap.servers.iter().find(|s| s.name == server_name);
    let existed = existing.is_some();
    let mut srv = existing
        .cloned()
        .unwrap_or_else(|| ServerConfig {
            name: server_name.to_string(),
            display_name: server_name.to_string(),
            ..Default::default()
        });

    if let Some(dn) = params
        .get("displayname")
        .or_else(|| params.get("display_name"))
    {
        srv.display_name = dn.trim().to_string();
    }
    if let Some(h) = params.get("host").filter(|s| !s.trim().is_empty()) {
        srv.host = h.trim().to_string();
    }
    if let Some(p) = params.get("port").and_then(|s| s.trim().parse::<u16>().ok()) {
        srv.port = p;
    }
    if parse_bool_param(params.get("clear_username"), false) {
        srv.username.clear();
    } else if let Some(u) = params.get("username") {
        if !u.is_empty() || !existed {
            srv.username = u.clone();
        }
    }
    if parse_bool_param(params.get("clear_password"), false) {
        srv.password.clear();
    } else if let Some(pw) = params.get("password") {
        if pw != SECRET_MASK && (!pw.is_empty() || !existed) {
            srv.password = pw.clone();
        }
    }
    if let Some(ip_v) = params.get("ip_version") {
        srv.ip_version = web_api::parse_ip_version(ip_v);
    }
    if let Some(c) = params
        .get("connections")
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        srv.connections = c.max(1);
    }
    if let Some(t) = params
        .get("timeout")
        .or_else(|| params.get("timeout_secs"))
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        srv.timeout_secs = t.max(1);
    }
    if params.contains_key("ssl") {
        srv.ssl = parse_bool_param(params.get("ssl"), srv.ssl);
    }
    if let Some(v) = params
        .get("ssl_verify")
        .and_then(|s| s.trim().parse::<u8>().ok())
    {
        srv.ssl_verify = match v {
            0 => TlsVerifyLevel::Disabled,
            1 => TlsVerifyLevel::Minimal,
            3 => TlsVerifyLevel::Strict,
            _ => TlsVerifyLevel::Medium,
        };
    }
    if let Some(sc) = params.get("ssl_ciphers") {
        srv.ssl_ciphers = sc.trim().to_string();
    }
    if let Some(en) = params.get("enable").or_else(|| params.get("enabled")) {
        srv.enabled = parse_bool_param(Some(en), srv.enabled);
    }
    if params.contains_key("required") {
        srv.required = parse_bool_param(params.get("required"), srv.required);
    }
    if params.contains_key("optional") {
        srv.optional = parse_bool_param(params.get("optional"), srv.optional);
    }
    if let Some(prio) = params
        .get("priority")
        .and_then(|s| s.trim().parse::<u8>().ok())
    {
        srv.priority = prio;
    }
    if let Some(ret) = params
        .get("retention")
        .or_else(|| params.get("retention_days"))
        .and_then(|s| s.trim().parse::<u32>().ok())
    {
        srv.retention_days = ret;
    }
    if let Some(pipe) = params
        .get("pipelining_requests")
        .or_else(|| params.get("pipelining"))
        .or_else(|| params.get("articles_per_request"))
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        srv.articles_per_request = Some(pipe.max(1));
    }
    if params.contains_key("send_group") {
        srv.send_group = parse_bool_param(params.get("send_group"), srv.send_group);
    }
    if let Some(exp) = params.get("expire_date") {
        let trimmed = exp.trim();
        srv.expire_date = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    if let Some(notes) = params.get("notes") {
        srv.notes = notes.clone();
    }
    if let Some(q) = params.get("quota").or_else(|| params.get("quota_bytes")) {
        let trimmed = q.trim();
        if trimmed.is_empty() {
            srv.quota_bytes = 0;
        } else if let Some((bytes, _)) = parse_speed_limit_spec(trimmed, 0, false) {
            srv.quota_bytes = bytes;
        }
    }

    engine.upsert_server(srv.clone());
    let updated_cfg = engine.config_snapshot();
    (
        StatusCode::OK,
        json!({
            "status": true,
            "config": {
                "servers": [server_to_config_json(&srv, &updated_cfg)],
            }
        }),
    )
}

fn handle_set_config_category(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(cat_name) = params
        .get("keyword")
        .or_else(|| params.get("name"))
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing category 'keyword'" }),
        );
    };

    let cfg_snap = engine.config_snapshot();
    let mut cat = cfg_snap
        .categories
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(cat_name))
        .cloned()
        .unwrap_or_else(|| CategoryConfig {
            name: cat_name.to_string(),
            order: 10,
            ..Default::default()
        });

    if let Some(order) = params.get("order").and_then(|s| s.trim().parse::<i32>().ok()) {
        cat.order = order;
    }
    if let Some(pp) = params
        .get("pp")
        .and_then(|s| s.trim().parse::<i32>().ok())
        .and_then(PostProcessLevel::from_i32)
    {
        cat.pp = Some(pp);
    }
    if let Some(script) = params.get("script") {
        let trimmed = script.trim();
        cat.script = if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    if let Some(dir) = params.get("dir") {
        cat.dir = dir.clone();
    }
    if let Some(prio) = params
        .get("priority")
        .and_then(|s| s.trim().parse::<i32>().ok())
        .and_then(Priority::from_i32)
    {
        cat.priority = Some(prio);
    }
    if let Some(g) = params.get("groups").or_else(|| params.get("newzbin")) {
        cat.groups = g
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }

    engine.upsert_category(cat.clone());
    (
        StatusCode::OK,
        json!({
            "status": true,
            "config": {
                "categories": [category_to_config_json(&cat)],
            }
        }),
    )
}

fn handle_del_config(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    let section = params
        .get("section")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let keyword = params
        .get("keyword")
        .or_else(|| params.get("name"))
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .unwrap_or("");
    match section.as_str() {
        "servers" => (StatusCode::OK, json!({ "status": engine.remove_server(keyword) })),
        "categories" => (
            StatusCode::OK,
            json!({ "status": engine.remove_category(keyword) }),
        ),
        _ => (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": format!("Unsupported del_config section '{section}'") }),
        ),
    }
}

fn list_scripts(cfg: &nzbrush_core::config::Config) -> Vec<String> {
    let mut out = vec!["None".to_string()];
    if let Some(ref dir) = cfg.script_dir {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                if e.path().is_file() {
                    out.push(e.file_name().to_string_lossy().into_owned());
                }
            }
        }
    }
    out.sort();
    out
}

fn handle_set_server(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    let Some(raw_name) = params.get("name").filter(|s| !s.trim().is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing server 'name'" }),
        );
    };
    let name = raw_name.trim();
    let cfg_snap = engine.config_snapshot();
    let existing_srv = cfg_snap.servers.iter().find(|s| s.name == name);
    let existed = existing_srv.is_some();
    let mut srv = existing_srv.cloned().unwrap_or_else(|| ServerConfig {
        name: name.to_string(),
        display_name: name.to_string(),
        timeout_secs: 30,
        ..Default::default()
    });

    if let Some(dn) = params
        .get("displayname")
        .or_else(|| params.get("display_name"))
    {
        srv.display_name = dn.trim().to_string();
    }
    if let Some(h) = params.get("host").filter(|s| !s.trim().is_empty()) {
        srv.host = h.trim().to_string();
    }
    if let Some(p) = params.get("port").and_then(|s| s.trim().parse::<u16>().ok()) {
        srv.port = p;
    }
    if let Some(c) = params
        .get("connections")
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        srv.connections = c.max(1);
    }
    if let Some(prio) = params
        .get("priority")
        .and_then(|s| s.trim().parse::<u8>().ok())
    {
        srv.priority = prio;
    }
    if params.contains_key("ssl") {
        srv.ssl = parse_bool_param(params.get("ssl"), srv.ssl);
    }
    if let Some(v) = params
        .get("ssl_verify")
        .and_then(|s| s.trim().parse::<u8>().ok())
    {
        srv.ssl_verify = match v {
            0 => TlsVerifyLevel::Disabled,
            1 => TlsVerifyLevel::Minimal,
            3 => TlsVerifyLevel::Strict,
            _ => TlsVerifyLevel::Medium,
        };
    }
    if let Some(sc) = params.get("ssl_ciphers") {
        srv.ssl_ciphers = sc.trim().to_string();
    }
    if let Some(ip_v) = params.get("ip_version") {
        srv.ip_version = web_api::parse_ip_version(ip_v);
    }
    if let Some(en) = params.get("enabled").or_else(|| params.get("enable")) {
        srv.enabled = parse_bool_param(Some(en), srv.enabled);
    }
    if params.contains_key("required") {
        srv.required = parse_bool_param(params.get("required"), srv.required);
    }
    if params.contains_key("optional") {
        srv.optional = parse_bool_param(params.get("optional"), srv.optional);
    }
    if params.contains_key("send_group") {
        srv.send_group = parse_bool_param(params.get("send_group"), srv.send_group);
    }
    if let Some(exp) = params.get("expire_date") {
        let trimmed = exp.trim();
        srv.expire_date = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    if let Some(ret) = params
        .get("retention_days")
        .or_else(|| params.get("retention"))
        .and_then(|s| s.trim().parse::<u32>().ok())
    {
        srv.retention_days = ret;
    }
    if let Some(t) = params
        .get("timeout")
        .or_else(|| params.get("timeout_secs"))
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        srv.timeout_secs = t.max(1);
    }
    if let Some(pipe_raw) = params
        .get("pipelining_requests")
        .or_else(|| params.get("pipelining"))
        .or_else(|| params.get("articles_per_request"))
    {
        let trimmed = pipe_raw.trim();
        if trimmed.is_empty() {
            srv.articles_per_request = None;
        } else if let Ok(v) = trimmed.parse::<usize>() {
            srv.articles_per_request = Some(v.max(1));
        }
    }
    if let Some(q) = params.get("quota_bytes").or_else(|| params.get("quota")) {
        let trimmed = q.trim();
        if trimmed.is_empty() || trimmed == "0" {
            srv.quota_bytes = 0;
        } else if let Ok(raw) = trimmed.parse::<u64>() {
            srv.quota_bytes = raw;
        } else if let Some((b, _)) = parse_speed_limit_spec(trimmed, 0, false) {
            srv.quota_bytes = b;
        }
    }
    if let Some(notes) = params.get("notes") {
        srv.notes = notes.clone();
    }
    if parse_bool_param(params.get("clear_username"), false) {
        srv.username.clear();
    } else if let Some(u) = params.get("username") {
        if !u.is_empty() || !existed {
            srv.username = u.clone();
        }
    }
    if parse_bool_param(params.get("clear_password"), false) {
        srv.password.clear();
    } else if let Some(pw) = params.get("password") {
        if pw != SECRET_MASK && (!pw.is_empty() || !existed) {
            srv.password = pw.clone();
        }
    }

    engine.upsert_server(srv.clone());
    let updated_cfg = engine.config_snapshot();
    (
        StatusCode::OK,
        json!({
            "status": true,
            "server": server_to_config_json(&srv, &updated_cfg),
        }),
    )
}

fn handle_del_server(engine: &NzbEngine, params: &HashMap<String, String>) -> (StatusCode, Value) {
    let name = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.as_str())
        .unwrap_or("");
    let ok = engine.remove_server(name);
    (StatusCode::OK, json!({ "status": ok }))
}

fn handle_set_category(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(raw_name) = params.get("name").filter(|s| !s.trim().is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing category 'name'" }),
        );
    };
    let name = raw_name.trim();
    let cfg_snap = engine.config_snapshot();
    let mut cat = cfg_snap
        .categories
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(name))
        .cloned()
        .unwrap_or_else(|| CategoryConfig {
            name: name.to_string(),
            order: 10,
            ..Default::default()
        });
    if let Some(ord) = params.get("order").and_then(|s| s.trim().parse::<i32>().ok()) {
        cat.order = ord;
    }
    if let Some(pp_raw) = params.get("pp") {
        let t = pp_raw.trim().to_ascii_lowercase();
        if t.is_empty() || t == "default" || t == "inherit" || t == "-1" {
            cat.pp = None;
        } else if let Some(pp) = t.parse::<i32>().ok().and_then(PostProcessLevel::from_i32) {
            cat.pp = Some(pp);
        }
    }
    if let Some(sc_raw) = params.get("script") {
        let t = sc_raw.trim();
        if t.is_empty() || t.eq_ignore_ascii_case("default") || t.eq_ignore_ascii_case("inherit") {
            cat.script = None;
        } else {
            // Preserve explicit "None" override separately from inherit (None in Option)
            cat.script = Some(t.to_string());
        }
    }
    if let Some(dir) = params.get("dir") {
        cat.dir = dir.clone();
    }
    if let Some(prio_raw) = params.get("priority") {
        let t = prio_raw.trim().to_ascii_lowercase();
        if t.is_empty() || t == "default" || t == "inherit" || t == "-100" {
            cat.priority = None;
        } else if let Some(p) = t.parse::<i32>().ok().and_then(Priority::from_i32) {
            cat.priority = Some(p);
        }
    }
    if let Some(g) = params.get("groups") {
        cat.groups = g
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    engine.upsert_category(cat.clone());
    (
        StatusCode::OK,
        json!({ "status": true, "category": category_to_config_json(&cat) }),
    )
}

fn handle_del_category(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let name = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.as_str())
        .unwrap_or("");
    let ok = engine.remove_category(name);
    (StatusCode::OK, json!({ "status": ok }))
}

fn parse_bool_param(val: Option<&String>, default: bool) -> bool {
    match val.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("1" | "true" | "yes" | "on") => true,
        Some("0" | "false" | "no" | "off") => false,
        _ => default,
    }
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
    let up = s.to_ascii_uppercase();
    if let Some(num) = up.strip_suffix('%') {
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
    for (suffix, mult) in [
        ("GIB", 1024u64 * 1024 * 1024),
        ("GB", 1024u64 * 1024 * 1024),
        ("G", 1024u64 * 1024 * 1024),
        ("MIB", 1024u64 * 1024),
        ("MB", 1024u64 * 1024),
        ("M", 1024u64 * 1024),
        ("KIB", 1024u64),
        ("KB", 1024u64),
        ("K", 1024u64),
    ] {
        if let Some(num) = up.strip_suffix(suffix) {
            let v: f64 = num.trim().parse().ok()?;
            return Some(((v * mult as f64).round().max(0.0) as u64, None));
        }
    }
    let n = s.parse::<u64>().ok()?;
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
    Some((n, None))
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
        let pct = ((effective_limit_bps as u128 * 100) / cfg.bandwidth_max_bps as u128).clamp(1, 100);
        pct.to_string()
    } else {
        effective_limit_bps.to_string()
    }
}

/// Query filesystem free and total space in GiB for `path` (falling back to nearest existing ancestor).
fn query_disk_space_gb(path: &Path) -> (f64, f64) {
    #[cfg(unix)]
    {
        let mut probe = path;
        while !probe.exists() {
            match probe.parent() {
                Some(p) => probe = p,
                None => return (0.0, 0.0),
            }
        }
        let Ok(out) = std::process::Command::new("df")
            .args(["-Pk"])
            .arg(probe)
            .output()
        else {
            return (0.0, 0.0);
        };
        if !out.status.success() {
            return (0.0, 0.0);
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if let Some(pct_idx) = cols.iter().position(|c| c.ends_with('%')) {
                if pct_idx >= 3 {
                    let total_kib = cols[pct_idx - 3].parse::<u64>().unwrap_or(0);
                    let avail_kib = cols[pct_idx - 1].parse::<u64>().unwrap_or(0);
                    return (
                        avail_kib as f64 / 1_048_576.0,
                        total_kib as f64 / 1_048_576.0,
                    );
                }
            }
        }
        (0.0, 0.0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        (0.0, 0.0)
    }
}

#[cfg(test)]
mod tests {
    use crate::spawn_http_server;
    use nzbrush_core::config::{Config, ServerConfig};
    use nzbrush_core::state::{HistoryRecord, ScriptLogRecord};
    use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
    use reqwest::multipart;
    use serde_json::Value;
    use tempfile::TempDir;

    fn sample_nzb() -> String {
        r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="poster@example.invalid" date="1700000000" subject="Test [1/3] - &quot;part1.dat&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments>
      <segment bytes="10240" number="1">seg1@example.invalid</segment>
    </segments>
  </file>
  <file poster="poster@example.invalid" date="1700000000" subject="Test [2/3] - &quot;part2.dat&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments>
      <segment bytes="20480" number="1">seg2@example.invalid</segment>
    </segments>
  </file>
  <file poster="poster@example.invalid" date="1700000000" subject="Test [3/3] - &quot;part3.dat&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments>
      <segment bytes="30720" number="1">seg3@example.invalid</segment>
    </segments>
  </file>
</nzb>"#
            .to_string()
    }

    async fn setup_test_api(
        allow_incomplete: bool,
    ) -> (TempDir, std::sync::Arc<NzbEngine>, String, tokio::task::JoinHandle<()>) {
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("nzbrush.toml");
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.api_key = "test-api-key".into();
        cfg.allow_incomplete_nzb = allow_incomplete;
        cfg.servers = vec![ServerConfig {
            name: "sim1".into(),
            display_name: "sim1".into(),
            host: "127.0.0.1".into(),
            port: 1190,
            connections: 2,
            priority: 0,
            enabled: true,
            timeout_secs: 60,
            ..Default::default()
        }];
        cfg.save_toml(&cfg_path).unwrap();
        let engine = NzbEngine::new(cfg).unwrap();
        engine.set_config_path(cfg_path);
        let (addr, handle) = spawn_http_server(engine.clone(), "127.0.0.1:0")
            .await
            .unwrap();
        let base = format!("http://{addr}/api");
        (tmp, engine, base, handle)
    }

    #[tokio::test]
    async fn test_addfile_malformed_returns_200_and_records_warnings() {
        let (_tmp, _engine, base, handle) = setup_test_api(false).await;
        let client = reqwest::Client::new();

        for (fname, payload) in [
            ("empty.nzb", Vec::new()),
            ("not_xml.nzb", b"hello not xml".to_vec()),
            ("bad_utf8.nzb", b"<nzb><file subject=\"\xff\xfe\"></file></nzb>".to_vec()),
            (
                "truncated.nzb",
                sample_nzb().as_bytes()[..sample_nzb().len() / 2].to_vec(),
            ),
        ] {
            let form = multipart::Form::new()
                .part("name", multipart::Part::bytes(payload).file_name(fname));
            let resp = client
                .post(format!("{base}?mode=addfile&apikey=test-api-key"))
                .multipart(form)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200, "malformed {fname} must return HTTP 200");
            let body: Value = resp.json().await.unwrap();
            assert_eq!(body["status"], false, "malformed {fname} must have status=false");
            assert_eq!(body["nzo_ids"], serde_json::json!([]));
            assert!(body["error"].as_str().is_some());
        }

        let w_resp: Value = client
            .get(format!("{base}?mode=warnings&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let warnings = w_resp["warnings"].as_array().unwrap();
        assert_eq!(warnings.len(), 4);
        assert_eq!(warnings[0]["type"], "WARNING");
        assert!(warnings[0]["text"].as_str().is_some());
        assert!(warnings[0]["time"].as_i64().is_some());

        let clear_resp: Value = client
            .get(format!("{base}?mode=warnings&name=clear&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(clear_resp["status"], true);

        let w_after: Value = client
            .get(format!("{base}?mode=warnings&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(w_after["warnings"].as_array().unwrap().is_empty());

        handle.abort();
    }

    #[tokio::test]
    async fn test_incomplete_label_and_queue_schema_fields() {
        let (_tmp, engine, base, handle) = setup_test_api(true).await;
        engine.pause_global(None).await;
        let client = reqwest::Client::new();

        // 1. Valid NZB -> labels: []
        let form_ok = multipart::Form::new().part(
            "name",
            multipart::Part::bytes(sample_nzb().into_bytes()).file_name("ok.nzb"),
        );
        let r_ok: Value = client
            .post(format!("{base}?mode=addfile&apikey=test-api-key"))
            .multipart(form_ok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r_ok["status"], true);
        let ok_id = r_ok["nzo_ids"][0].as_str().unwrap().to_string();

        // 2. Truncated NZB under allow_incomplete_nzb=true -> labels: ["INCOMPLETE"]
        let trunc = format!("{}<file subject=\"broken\" date=\"1700000000\"><segments>", &sample_nzb()[..sample_nzb().rfind("<file").unwrap()]);
        let form_inc = multipart::Form::new().part(
            "name",
            multipart::Part::bytes(trunc.into_bytes()).file_name("trunc.nzb"),
        );
        let r_inc: Value = client
            .post(format!("{base}?mode=addfile&apikey=test-api-key"))
            .multipart(form_inc)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r_inc["status"], true);
        let inc_id = r_inc["nzo_ids"][0].as_str().unwrap().to_string();

        let q: Value = client
            .get(format!("{base}?mode=queue&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let queue = &q["queue"];
        for key in [
            "cache_art",
            "cache_size",
            "diskspace1",
            "diskspace1_norm",
            "diskspace2",
            "diskspace2_norm",
            "diskspacetotal1",
            "diskspacetotal2",
            "finish",
            "finishaction",
            "have_quota",
            "have_warnings",
            "left_quota",
            "pause_int",
            "quota",
        ] {
            assert!(queue.get(key).is_some(), "queue missing field {key}");
        }

        let slots = queue["slots"].as_array().unwrap();
        let slot_ok = slots.iter().find(|s| s["nzo_id"] == ok_id).unwrap();
        let slot_inc = slots.iter().find(|s| s["nzo_id"] == inc_id).unwrap();
        assert_eq!(slot_ok["labels"], serde_json::json!([]));
        assert_eq!(slot_inc["labels"], serde_json::json!(["INCOMPLETE"]));
        for key in [
            "avg_age",
            "direct_unpack",
            "labels",
            "mbmissing",
            "password",
            "time_added",
            "unpackopts",
        ] {
            assert!(slot_ok.get(key).is_some(), "queue slot missing field {key}");
        }

        handle.abort();
    }

    #[tokio::test]
    async fn test_get_config_and_set_config_sections() {
        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        let client = reqwest::Client::new();

        // get_config&section=servers returns ONLY servers
        let srv_cfg: Value = client
            .get(format!(
                "{base}?mode=get_config&section=servers&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let cfg_obj = srv_cfg["config"].as_object().unwrap();
        assert_eq!(cfg_obj.len(), 1);
        assert!(cfg_obj.contains_key("servers"));

        // set_config&section=misc&keyword=bandwidth_max&value=100M
        let bw_set: Value = client
            .get(format!(
                "{base}?mode=set_config&section=misc&keyword=bandwidth_max&value=100M&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bw_set["status"], true);
        assert_eq!(bw_set["config"]["misc"]["bandwidth_max"], "100M");

        // get_config&section=misc&keyword=bandwidth_max
        let bw_get: Value = client
            .get(format!(
                "{base}?mode=get_config&section=misc&keyword=bandwidth_max&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bw_get["config"].as_object().unwrap().len(), 1);
        assert_eq!(bw_get["config"]["misc"].as_object().unwrap().len(), 1);
        assert_eq!(bw_get["config"]["misc"]["bandwidth_max"], "100M");

        // Update existing server sim1 preserving host & port
        let upd: Value = client
            .get(format!(
                "{base}?mode=set_config&section=servers&keyword=sim1&connections=7&priority=3&retention=1234&timeout=33&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(upd["status"], true);
        let s1 = &upd["config"]["servers"][0];
        assert_eq!(s1["name"], "sim1");
        assert_eq!(s1["host"], "127.0.0.1");
        assert_eq!(s1["port"], 1190);
        assert_eq!(s1["connections"], 7);
        assert_eq!(s1["priority"], 3);
        assert_eq!(s1["retention"], 1234);
        assert_eq!(s1["timeout"], 33);

        // Add new server sim2
        let add: Value = client
            .get(format!(
                "{base}?mode=set_config&section=servers&keyword=sim2&host=127.0.0.1&port=1191&connections=3&enable=1&priority=5&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(add["status"], true);
        assert_eq!(engine.config_snapshot().servers.len(), 2);

        // Delete sim2 via del_config
        let del: Value = client
            .get(format!(
                "{base}?mode=del_config&section=servers&keyword=sim2&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(del["status"], true);
        assert_eq!(engine.config_snapshot().servers.len(), 1);

        handle.abort();
    }

    #[tokio::test]
    async fn test_paused_all_semantics() {
        let (_tmp, _engine, base, handle) = setup_test_api(false).await;
        let client = reqwest::Client::new();

        // Global pause sets paused=true, paused_all=false
        client
            .get(format!("{base}?mode=pause&apikey=test-api-key"))
            .send()
            .await
            .unwrap();
        let q: Value = client
            .get(format!("{base}?mode=queue&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(q["queue"]["paused"], true);
        assert_eq!(q["queue"]["pp_paused"], false);
        assert_eq!(q["queue"]["paused_all"], false);

        // pause_all sets both paused and pp_paused -> paused_all=true
        client
            .get(format!("{base}?mode=pause_all&apikey=test-api-key"))
            .send()
            .await
            .unwrap();
        let q2: Value = client
            .get(format!("{base}?mode=queue&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(q2["queue"]["paused"], true);
        assert_eq!(q2["queue"]["pp_paused"], true);
        assert_eq!(q2["queue"]["paused_all"], true);

        handle.abort();
    }

    #[tokio::test]
    async fn test_move_nzf_bulk_strict_validation() {
        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        engine.pause_global(None).await;
        let add = engine
            .add_nzb_bytes("sample.nzb", sample_nzb().as_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();
        let client = reqwest::Client::new();

        let files_before: Value = client
            .get(format!(
                "{base}?mode=get_files&value={nzo_id}&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let f_arr = files_before["files"].as_array().unwrap();
        assert_eq!(f_arr[0]["bytes"], "10240.00");
        let nzf2 = f_arr[2]["nzf_id"].as_str().unwrap().to_string();

        // 1. name=up without size -> error & unchanged order
        let err_resp: Value = client
            .get(format!(
                "{base}?mode=move_nzf_bulk&name=up&value={nzo_id}&nzf_ids={nzf2}&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(err_resp["status"], false);
        assert_eq!(err_resp["error"], "expects one parameter");

        // 2. mode=queue&name=move_nzf_bulk -> ignored, returns queue, order unchanged
        let q_form: Value = client
            .get(format!(
                "{base}?mode=queue&name=move_nzf_bulk&value={nzo_id}&nzf_ids={nzf2}&value2=top&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(q_form.get("queue").is_some());

        let files_after: Value = client
            .get(format!(
                "{base}?mode=get_files&value={nzo_id}&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let names_after: Vec<&str> = files_after["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["filename"].as_str().unwrap())
            .collect();
        assert_eq!(names_after, vec!["part1.dat", "part2.dat", "part3.dat"]);

        handle.abort();
    }

    #[tokio::test]
    async fn test_history_status_and_server_stats_schema() {
        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        let now = jiff::Timestamp::now().as_second();
        let rec = HistoryRecord {
            nzo_id: "hist-1".into(),
            name: "SampleJob".into(),
            nzb_name: "sample.nzb".into(),
            category: "*".into(),
            pp: "D".into(),
            script: "dump.sh".into(),
            status: "Completed".into(),
            fail_message: String::new(),
            bytes: 1_048_576,
            storage: "/tmp/complete/SampleJob".into(),
            path: "/tmp/incomplete/SampleJob".into(),
            completed: now,
            download_time: 2,
            postproc_time: 1,
            archived: false,
            stage_log: Vec::new(),
            retry_count: 0,
            password: None,
            failure_url: None,
            content_hash: "abcdef0123456789".into(),
        };
        engine.store.upsert_history(&rec).unwrap();
        engine
            .store
            .insert_script_log(&ScriptLogRecord {
                id: 0,
                nzo_id: "hist-1".into(),
                script_name: "dump.sh".into(),
                stage: "postproc".into(),
                exit_code: 0,
                output: "line one\nsecond line of script output\n".into(),
                started_at: now - 1,
                finished_at: now,
            })
            .unwrap();

        let client = reqwest::Client::new();
        let h_resp: Value = client
            .get(format!("{base}?mode=history&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let hist = &h_resp["history"];
        for k in [
            "day_size",
            "week_size",
            "month_size",
            "total_size",
            "last_history_update",
            "ppslots",
        ] {
            assert!(hist.get(k).is_some(), "history missing {k}");
        }
        let slot = &hist["slots"][0];
        assert_eq!(slot["retry"], false);
        assert_eq!(slot["script_line"], "second line of script output");
        assert_eq!(slot["downloaded"], 1_048_576);
        assert_eq!(slot["loaded"], false);
        assert_eq!(slot["md5sum"], "abcdef0123456789");

        let st_resp: Value = client
            .get(format!("{base}?mode=fullstatus&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let st = &st_resp["status"];
        assert_eq!(st["confighelpuri"], "");
        assert!(st["new_release"].is_null());
        assert!(st["new_rel_url"].is_null());
        assert!(st["pid"].as_u64().is_some());
        assert!(st["servers"].as_array().is_some());
        assert!(st["warnings"].as_array().is_some());

        let ss_resp: Value = client
            .get(format!("{base}?mode=server_stats&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let today = super::local_today_key();
        let sim1 = &ss_resp["servers"]["sim1"];
        let daily_map = sim1["daily"].as_object().unwrap();
        assert!(daily_map.get(&today).and_then(Value::as_u64).is_some());
        let tried_map = sim1["articles_tried"].as_object().unwrap();
        let failed_map = sim1["articles_failed"].as_object().unwrap();
        assert!(tried_map.get(&today).and_then(Value::as_u64).is_some());
        assert!(failed_map.get(&today).and_then(Value::as_u64).is_some());

        handle.abort();
    }

    #[tokio::test]
    async fn test_get_config_masks_all_secrets_and_preserves_password_on_masked_write() {
        use nzbrush_core::config::{
            IndexerConfig, NotificationChannel, NotificationChannelKind, SmtpTlsMode, SECRET_MASK,
        };
        use std::collections::HashMap;

        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        engine.update_config(|c| {
            c.servers[0].password = "AuditSecret123".into();
            c.servers.push(ServerConfig {
                name: "nopass".into(),
                display_name: "nopass".into(),
                host: "127.0.0.1".into(),
                port: 1199,
                password: String::new(),
                ..Default::default()
            });
            c.proxy.socks5_url = Some("socks5://pxuser:PxSecret111@127.0.0.1:1080".into());
            c.proxy.http_proxy = Some("http://hpuser:HttpProxySecret222@127.0.0.1:8080".into());
            c.proxy.https_proxy = Some("https://hpsuser:HttpsProxySecret333@127.0.0.1:8443".into());
            c.indexers.push(IndexerConfig {
                name: "idx1".into(),
                url: "https://idxuser:IdxUrlSecret@indexer.invalid/api?apikey=IdxQuerySecret".into(),
                api_key: "IndexerSecret444".into(),
                enabled: true,
                categories: vec![],
            });
            let mut wh_headers = HashMap::new();
            wh_headers.insert("Authorization".into(), "Bearer HeaderSecret999".into());
            wh_headers.insert("X-Custom-Tag".into(), "safe-tag".into());
            c.notifications = vec![
                NotificationChannel {
                    name: "smtp1".into(),
                    enabled: true,
                    kind: NotificationChannelKind::Smtp {
                        host: "smtp.invalid".into(),
                        port: 587,
                        username: "mailer".into(),
                        password: "SmtpSecret456".into(),
                        from: "a@example.invalid".into(),
                        to: vec!["b@example.invalid".into()],
                        template: None,
                        tls_mode: SmtpTlsMode::StartTls,
                        custom_ca_pem: Some("-----BEGIN CERTIFICATE-----\nCaSecretCert\n-----END CERTIFICATE-----".into()),
                    },
                    events: vec![],
                    categories: vec![],
                },
                NotificationChannel {
                    name: "wh1".into(),
                    enabled: true,
                    kind: NotificationChannelKind::Webhook {
                        url: "https://user:whpass@hooks.invalid/cb?token=WhTok789".into(),
                        headers: wh_headers,
                    },
                    events: vec![],
                    categories: vec![],
                },
                NotificationChannel {
                    name: "ap1".into(),
                    enabled: true,
                    kind: NotificationChannelKind::Apprise {
                        urls: vec!["tgram://123456:AppriseSecret000/98765".into()],
                    },
                    events: vec![],
                    categories: vec![],
                },
            ];
        });

        let client = reqwest::Client::new();
        let forbidden = [
            "AuditSecret123",
            "SmtpSecret456",
            "CaSecretCert",
            "whpass",
            "WhTok789",
            "HeaderSecret999",
            "AppriseSecret000",
            "PxSecret111",
            "HttpProxySecret222",
            "HttpsProxySecret333",
            "IndexerSecret444",
            "IdxUrlSecret",
            "IdxQuerySecret",
        ];

        for query in [
            "mode=get_config",
            "mode=get_config&section=servers",
            "mode=get_config&section=ncenter",
            "mode=get_config&section=misc",
            "mode=get_config&section=proxy",
            "mode=get_config&section=indexers",
            "mode=fullstatus",
        ] {
            let body: Value = client
                .get(format!("{base}?{query}&apikey=test-api-key"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let serialized = serde_json::to_string(&body).unwrap();
            for secret in forbidden {
                assert!(
                    !serialized.contains(secret),
                    "secret '{secret}' leaked in {query}: {serialized}"
                );
            }
        }

        // Verify masked vs empty password formatting and non-sensitive webhook header preservation
        let full_cfg: Value = client
            .get(format!("{base}?mode=get_config&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let servers = full_cfg["config"]["servers"].as_array().unwrap();
        let sim1 = servers.iter().find(|s| s["name"] == "sim1").unwrap();
        let nopass = servers.iter().find(|s| s["name"] == "nopass").unwrap();
        assert_eq!(sim1["password"], SECRET_MASK);
        assert_eq!(nopass["password"], "");

        let channels = full_cfg["config"]["ncenter"]["channels"].as_array().unwrap();
        let wh = channels.iter().find(|c| c["name"] == "wh1").unwrap();
        assert_eq!(wh["kind"]["headers"]["Authorization"], SECRET_MASK);
        assert_eq!(wh["kind"]["headers"]["X-Custom-Tag"], "safe-tag");
        let ap = channels.iter().find(|c| c["name"] == "ap1").unwrap();
        assert_eq!(ap["kind"]["urls"][0], SECRET_MASK);

        // Sending SECRET_MASK back via set_config&section=servers preserves stored password
        let upd_cfg: Value = client
            .get(format!(
                "{base}?mode=set_config&section=servers&keyword=sim1&password={SECRET_MASK}&connections=9&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(upd_cfg["status"], true);
        assert_eq!(upd_cfg["config"]["servers"][0]["password"], SECRET_MASK);
        assert_eq!(engine.config_snapshot().servers[0].password, "AuditSecret123");
        assert_eq!(engine.config_snapshot().servers[0].connections, 9);

        // Sending SECRET_MASK back via set_server also preserves stored password
        let upd_srv: Value = client
            .get(format!(
                "{base}?mode=set_server&name=sim1&host=127.0.0.1&port=1190&password={SECRET_MASK}&connections=5&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(upd_srv["status"], true);
        assert_eq!(engine.config_snapshot().servers[0].password, "AuditSecret123");
        assert_eq!(engine.config_snapshot().servers[0].connections, 5);

        // Brand-new server created with password=SECRET_MASK stores empty password
        let new_cfg: Value = client
            .get(format!(
                "{base}?mode=set_config&section=servers&keyword=brandnew1&host=127.0.0.1&port=1192&password={SECRET_MASK}&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(new_cfg["status"], true);
        let bn1 = engine
            .config_snapshot()
            .servers
            .into_iter()
            .find(|s| s.name == "brandnew1")
            .unwrap();
        assert_eq!(bn1.password, "");

        let new_srv: Value = client
            .get(format!(
                "{base}?mode=set_server&name=brandnew2&host=127.0.0.1&port=1193&password={SECRET_MASK}&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(new_srv["status"], true);
        let bn2 = engine
            .config_snapshot()
            .servers
            .into_iter()
            .find(|s| s.name == "brandnew2")
            .unwrap();
        assert_eq!(bn2.password, "");

        handle.abort();
    }

    #[tokio::test]
    async fn test_addlocalfile_and_addurl_malformed_nzb_handling() {
        use axum::routing::get;
        use axum::Router;

        let (tmp, engine, base, handle) = setup_test_api(false).await;
        engine.pause_global(None).await;
        let client = reqwest::Client::new();

        let nzb_dir = tmp.path().join("nzbs");
        std::fs::create_dir_all(&nzb_dir).unwrap();

        let valid = sample_nzb();
        let trunc = valid[..valid.len() / 2].to_string();
        let no_files = r#"<?xml version="1.0" encoding="UTF-8"?><nzb xmlns="http://www.newzbin.com/DTD/2003/nzb"></nzb>"#.to_string();
        let variants: Vec<(&str, Vec<u8>)> = vec![
            ("cz_not_xml.nzb", b"not xml at all".to_vec()),
            ("cz_truncated.nzb", trunc.into_bytes()),
            ("cz_empty_file.nzb", Vec::new()),
            ("cz_no_files.nzb", no_files.into_bytes()),
        ];

        for (fname, data) in &variants {
            std::fs::write(nzb_dir.join(fname), data).unwrap();
        }
        std::fs::write(nzb_dir.join("valid.nzb"), valid.as_bytes()).unwrap();

        // Serve files over local HTTP for addurl testing
        let serve_dir = nzb_dir.clone();
        let file_router = Router::new().route(
            "/:fname",
            get(move |axum::extract::Path(fname): axum::extract::Path<String>| {
                let dir = serve_dir.clone();
                async move {
                    match std::fs::read(dir.join(&fname)) {
                        Ok(bytes) => (axum::http::StatusCode::OK, bytes),
                        Err(_) => (axum::http::StatusCode::NOT_FOUND, Vec::new()),
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let file_addr = listener.local_addr().unwrap();
        let file_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, file_router).await;
        });

        // 1. addlocalfile on each malformed variant -> HTTP 200, status=false, nzo_ids=[], warning recorded, no queue/history
        for (fname, _) in &variants {
            let path = nzb_dir.join(fname);
            let resp = client
                .get(format!("{base}?mode=addlocalfile&apikey=test-api-key"))
                .query(&[("name", path.to_string_lossy().as_ref())])
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200, "addlocalfile {fname} must return HTTP 200");
            let body: Value = resp.json().await.unwrap();
            assert_eq!(body["status"], false);
            assert_eq!(body["nzo_ids"], serde_json::json!([]));
            assert!(body["error"].as_str().is_some());
        }
        assert!(engine.store.list_active_jobs().unwrap().is_empty());
        assert!(engine.store.list_history(false, false, None, None).unwrap().is_empty());
        assert_eq!(engine.store.list_warnings().unwrap().len(), 4);

        // 2. addurl on each malformed variant -> HTTP 200, status=true, nzo_ids=[id], Failed history entry
        for (fname, _) in &variants {
            let url = format!("http://{file_addr}/{fname}");
            let resp = client
                .get(format!("{base}?mode=addurl&apikey=test-api-key"))
                .query(&[("name", url.as_str())])
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200, "addurl {fname} must return HTTP 200");
            let body: Value = resp.json().await.unwrap();
            assert_eq!(body["status"], true);
            let ids = body["nzo_ids"].as_array().unwrap();
            assert_eq!(ids.len(), 1);
            let id = ids[0].as_str().unwrap();

            let mut entry = None;
            for _ in 0..100 {
                let hist = engine.store.list_history(false, false, None, None).unwrap();
                if let Some(found) = hist.into_iter().find(|h| h.nzo_id == id) {
                    entry = Some(found);
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            let entry = entry.expect("failed history entry missing");
            assert_eq!(entry.status, "Failed");
            assert_eq!(
                entry.fail_message,
                format!("URL Fetching failed; Empty NZB file {fname}")
            );
        }
        assert!(engine.store.list_active_jobs().unwrap().is_empty());
        assert_eq!(engine.store.list_warnings().unwrap().len(), 8);

        // 3. addurl on valid NZB -> HTTP 200, status=true, enqueued
        let ok_url = format!("http://{file_addr}/valid.nzb");
        let ok_resp = client
            .get(format!("{base}?mode=addurl&apikey=test-api-key"))
            .query(&[("name", ok_url.as_str())])
            .send()
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), 200);
        let ok_body: Value = ok_resp.json().await.unwrap();
        assert_eq!(ok_body["status"], true);
        assert_eq!(ok_body["nzo_ids"].as_array().unwrap().len(), 1);
        assert_eq!(engine.store.list_active_jobs().unwrap().len(), 1);

        file_handle.abort();
        handle.abort();
    }

    #[tokio::test]
    async fn test_nscript_parameters_config_roundtrip() {
        let (tmp, _engine, base, handle) = setup_test_api(false).await;
        let client = reqwest::Client::new();

        // Set via section=nscript
        let set_resp: Value = client
            .get(format!("{base}?mode=set_config&section=nscript&keyword=nscript_parameters&apikey=test-api-key"))
            .query(&[("value", "--tag alpha --verbose")])
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(set_resp["status"], true);
        assert_eq!(set_resp["config"]["nscript"]["nscript_parameters"], "--tag alpha --verbose");

        // Verify via get_config (nscript, ncenter, and full)
        let ns_get: Value = client
            .get(format!("{base}?mode=get_config&section=nscript&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ns_get["config"]["nscript"]["nscript_parameters"], "--tag alpha --verbose");

        let nc_get: Value = client
            .get(format!("{base}?mode=get_config&section=ncenter&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(nc_get["config"]["ncenter"]["nscript_parameters"], "--tag alpha --verbose");

        // Verify persisted to TOML on disk
        let reloaded = Config::load_toml(&tmp.path().join("nzbrush.toml")).unwrap();
        assert_eq!(reloaded.nscript_parameters, "--tag alpha --verbose");

        // Also update via section=misc
        let set_misc: Value = client
            .get(format!("{base}?mode=set_config&section=misc&keyword=nscript_parameters&apikey=test-api-key"))
            .query(&[("value", "--mode beta")])
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(set_misc["status"], true);
        let reloaded2 = Config::load_toml(&tmp.path().join("nzbrush.toml")).unwrap();
        assert_eq!(reloaded2.nscript_parameters, "--mode beta");

        handle.abort();
    }

    #[test]
    fn test_redact_urls_in_text_preserves_punctuation_and_masks_schemes() {
        let input = "error sending request for url (http://127.0.0.1:9/getnzb?id=2&apikey=RefusedKey123): \
                     via socks5h://pxu:PxPass456@127.0.0.1:1080, fallback 'https://u:WebPass789@example.invalid/dl?token=Tok999'; \
                     alt socks4://s4u:S4Pass@127.0.0.1:1081: and \"socks5://s5u:S5Pass@127.0.0.1:1082\"";
        let out = super::redact_urls_in_text(input);
        for secret in [
            "RefusedKey123",
            "PxPass456",
            "WebPass789",
            "Tok999",
            "S4Pass",
            "S5Pass",
        ] {
            assert!(!out.contains(secret), "secret '{secret}' leaked in: {out}");
        }
        assert!(out.contains("for url (http://127.0.0.1:9/getnzb?id=2&apikey="));
        assert!(out.contains("): via socks5h://pxu:"));
        assert!(out.contains("@127.0.0.1:1080, fallback 'https://u:"));
        assert!(out.contains("'; alt socks4://s4u:"));
        assert!(out.contains("@127.0.0.1:1081: and \"socks5://s5u:"));
        assert!(out.ends_with("@127.0.0.1:1082\""));
    }

    #[tokio::test]
    async fn test_addurl_failure_redacts_secrets_in_response_history_and_warnings() {
        use axum::routing::get;
        use axum::Router;

        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        let client = reqwest::Client::new();

        // Local 404 endpoint to exercise HTTP error URL redaction alongside connection-refused.
        let not_found_router =
            Router::new().route("/getnzb", get(|| async { axum::http::StatusCode::NOT_FOUND }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let nf_addr = listener.local_addr().unwrap();
        let nf_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, not_found_router).await;
        });

        let secret_refused = "SuperSecretAddUrlKey999";
        let secret_404 = "SuperSecret404Key888";
        let urls = [
            format!("http://127.0.0.1:9/getnzb?id=2&apikey={secret_refused}"),
            format!("http://{nf_addr}/getnzb?id=1&apikey={secret_404}"),
        ];

        for target_url in &urls {
            let resp = client
                .get(format!("{base}?mode=addurl&apikey=test-api-key"))
                .query(&[("name", target_url.as_str())])
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            let resp_text = resp.text().await.unwrap();
            assert!(
                !resp_text.contains(secret_refused) && !resp_text.contains(secret_404),
                "secret leaked in addurl response: {resp_text}"
            );
        }

        // Wait briefly for both background addurl fetches to fail into history.
        for _ in 0..150 {
            if engine
                .store
                .list_history(false, false, None, None)
                .unwrap()
                .len()
                >= 2
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        let hist_text = client
            .get(format!("{base}?mode=history&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let warn_text = client
            .get(format!("{base}?mode=warnings&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let status_text = client
            .get(format!("{base}?mode=fullstatus&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();

        for (label, body) in [
            ("history", &hist_text),
            ("warnings", &warn_text),
            ("fullstatus", &status_text),
        ] {
            for secret in [secret_refused, secret_404] {
                assert!(
                    !body.contains(secret),
                    "secret '{secret}' leaked in {label} JSON: {body}"
                );
            }
        }

        // Also assert persisted store records themselves do not hold the raw secret.
        let stored_hist = engine.store.list_history(false, false, None, None).unwrap();
        assert_eq!(stored_hist.len(), 2);
        for rec in &stored_hist {
            for secret in [secret_refused, secret_404] {
                assert!(!rec.name.contains(secret));
                assert!(!rec.fail_message.contains(secret));
                for st in &rec.stage_log {
                    for a in &st.actions {
                        assert!(!a.contains(secret));
                    }
                }
            }
        }
        let stored_warnings = engine.store.list_warnings().unwrap();
        assert!(stored_warnings.len() >= 2);
        for w in &stored_warnings {
            for secret in [secret_refused, secret_404] {
                assert!(!w.text.contains(secret));
            }
        }

        nf_handle.abort();
        handle.abort();
    }

    #[tokio::test]
    async fn test_speedlimit_display_when_bandwidth_max_active_at_100_percent() {
        let (tmp, engine, base, handle) = setup_test_api(false).await;
        let client = reqwest::Client::new();

        // Initially unlimited (bandwidth_max = 0, no limit) -> "0" / "0"
        let q0: Value = client
            .get(format!("{base}?mode=queue&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(q0["queue"]["speedlimit"], "0");
        assert_eq!(q0["queue"]["speedlimit_abs"], "0");

        // Configure bandwidth_max = 50M (52,428,800 B/s) with no percentage override
        let set_max: Value = client
            .get(format!(
                "{base}?mode=set_config&section=misc&keyword=bandwidth_max&value=50M&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(set_max["status"], true);
        assert_eq!(set_max["bandwidth_max"], 52_428_800u64);

        let q1: Value = client
            .get(format!("{base}?mode=queue&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(q1["queue"]["speedlimit"], "100");
        assert_eq!(q1["queue"]["speedlimit_abs"], "52428800");

        let st1: Value = client
            .get(format!("{base}?mode=status&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(st1["status"]["speedlimit"], "100");
        assert_eq!(st1["status"]["speedlimit_abs"], "52428800");

        // Set a transient percentage override (40% = 20,971,520 B/s)
        let set_pct: Value = client
            .get(format!(
                "{base}?mode=config&name=speedlimit&value=40&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(set_pct["status"], true);
        let q_pct: Value = client
            .get(format!("{base}?mode=queue&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(q_pct["queue"]["speedlimit"], "40");
        assert_eq!(q_pct["queue"]["speedlimit_abs"], "20971520");

        // Explicitly setting speedlimit=0 disables limit -> "0" / "0"
        client
            .get(format!(
                "{base}?mode=config&name=speedlimit&value=0&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap();
        let q_zero: Value = client
            .get(format!("{base}?mode=queue&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(q_zero["queue"]["speedlimit"], "0");
        assert_eq!(q_zero["queue"]["speedlimit_abs"], "0");

        // Simulate restart from persisted TOML: speedlimit_percent resets to None, bandwidth_max=50M persists
        handle.abort();
        drop(engine);

        let reloaded_cfg = Config::load_toml(&tmp.path().join("nzbrush.toml")).unwrap();
        assert_eq!(reloaded_cfg.bandwidth_max_bps, 52_428_800);
        assert_eq!(reloaded_cfg.speedlimit_percent, None);
        let engine2 = NzbEngine::new(reloaded_cfg).unwrap();
        let (addr2, handle2) = spawn_http_server(engine2, "127.0.0.1:0").await.unwrap();
        let base2 = format!("http://{addr2}/api");

        let q_after: Value = client
            .get(format!("{base2}?mode=queue&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(q_after["queue"]["speedlimit"], "100");
        assert_eq!(q_after["queue"]["speedlimit_abs"], "52428800");

        let st_after: Value = client
            .get(format!("{base2}?mode=status&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(st_after["status"]["speedlimit"], "100");
        assert_eq!(st_after["status"]["speedlimit_abs"], "52428800");

        handle2.abort();
    }

    #[tokio::test]
    async fn test_addfile_accepts_large_nzb_over_2mib() {
        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        engine.pause_global(None).await;
        let client = reqwest::Client::new();

        // Build a valid > 2.5 MiB NZB to confirm the Axum body limit exceeds its 2 MiB default.
        let mut big_nzb = String::with_capacity(3 * 1024 * 1024);
        big_nzb.push_str(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n",
        );
        for f in 0..30usize {
            big_nzb.push_str(&format!(
                "  <file poster=\"p@example.invalid\" date=\"1700000000\" subject=\"Big [{}/30] - &quot;part{f:03}.bin&quot; yEnc (1/1000)\">\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments>\n",
                f + 1
            ));
            for s in 1..=1000usize {
                big_nzb.push_str(&format!(
                    "      <segment bytes=\"750000\" number=\"{s}\">f{f:03}s{s:04}-padding-segment-id@example.invalid</segment>\n"
                ));
            }
            big_nzb.push_str("    </segments>\n  </file>\n");
        }
        big_nzb.push_str("</nzb>\n");
        assert!(
            big_nzb.len() > 2 * 1024 * 1024,
            "test NZB must exceed 2 MiB, got {} bytes",
            big_nzb.len()
        );

        let form = multipart::Form::new().part(
            "name",
            multipart::Part::bytes(big_nzb.into_bytes()).file_name("large_release.nzb"),
        );
        let resp = client
            .post(format!("{base}?mode=addfile&apikey=test-api-key"))
            .multipart(form)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["status"], true);
        assert_eq!(body["nzo_ids"].as_array().unwrap().len(), 1);

        handle.abort();
    }

    #[tokio::test]
    async fn test_multipart_body_limit_and_error_reporting() {
        assert_eq!(crate::MAX_API_BODY_BYTES, (256 + 4) * 1024 * 1024);

        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        engine.pause_global(None).await;
        let client = reqwest::Client::new();

        // Send a truncated/broken multipart body (missing closing boundary) so multipart reading errors out.
        let broken_body = "--testboundary\r\n\
            Content-Disposition: form-data; name=\"name\"; filename=\"broken.nzb\"\r\n\
            Content-Type: application/octet-stream\r\n\r\n\
            <nzb>partial-without-closing-boundary";
        let resp = client
            .post(format!("{base}?mode=addfile&apikey=test-api-key"))
            .header(
                reqwest::header::CONTENT_TYPE,
                "multipart/form-data; boundary=testboundary",
            )
            .body(broken_body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["status"], false);
        assert_eq!(body["nzo_ids"], serde_json::json!([]));
        let err = body["error"].as_str().unwrap_or("");
        assert!(
            err.starts_with("Multipart upload error:"),
            "expected explicit multipart error, got: {err}"
        );
        assert!(
            !err.contains("Missing multipart"),
            "must not fall through to missing multipart error: {err}"
        );

        let warnings = engine.store.list_warnings().unwrap();
        assert!(
            warnings
                .iter()
                .any(|w| w.text.starts_with("Multipart upload error:")),
            "expected warning recorded for multipart upload error, got: {warnings:?}"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn test_queue_and_history_limit_zero_and_start_semantics() {
        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        engine.pause_global(None).await;
        let client = reqwest::Client::new();

        // Enqueue 3 active jobs
        for i in 1..=3 {
            let nzb = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="test@example.com" date="170000000{i}" subject="Job{i} &quot;file{i}.bin&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="1024" number="1">job{i}-seg1@example.invalid</segment></segments>
  </file>
</nzb>"#
            );
            let form = multipart::Form::new().part(
                "name",
                multipart::Part::bytes(nzb.into_bytes()).file_name(format!("job{i}.nzb")),
            );
            let resp = client
                .post(format!(
                    "{base}?mode=addfile&nzbname=Job{i}&apikey=test-api-key"
                ))
                .multipart(form)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            let body: Value = resp.json().await.unwrap();
            assert_eq!(body["status"], true);
        }

        // Insert 1 history item
        let hist_rec = HistoryRecord {
            nzo_id: "NZBrush_nzo_hist_limit0_1".to_string(),
            name: "CompletedJob1".to_string(),
            nzb_name: "completed1.nzb".to_string(),
            category: "*".to_string(),
            pp: "D".to_string(),
            script: String::new(),
            status: "Completed".to_string(),
            fail_message: String::new(),
            bytes: 2048,
            storage: String::new(),
            path: String::new(),
            completed: jiff::Timestamp::now().as_second(),
            download_time: 1,
            postproc_time: 0,
            archived: false,
            stage_log: Vec::new(),
            retry_count: 0,
            password: None,
            failure_url: None,
            content_hash: "hash1".to_string(),
        };
        engine.store.upsert_history(&hist_rec).unwrap();

        // 1. queue (no params) -> 3 slots, noofslots=3, noofslots_total=3
        let q_default: Value = client
            .get(format!("{base}?mode=queue&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(q_default["queue"]["slots"].as_array().unwrap().len(), 3);
        assert_eq!(q_default["queue"]["noofslots"], 3);
        assert_eq!(q_default["queue"]["noofslots_total"], 3);

        // 2. queue&limit=0 -> 3 slots, noofslots=3, noofslots_total=3
        let q_lim0: Value = client
            .get(format!("{base}?mode=queue&limit=0&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(q_lim0["queue"]["slots"].as_array().unwrap().len(), 3);
        assert_eq!(q_lim0["queue"]["noofslots"], 3);
        assert_eq!(q_lim0["queue"]["noofslots_total"], 3);

        // 3. queue&start=1&limit=0 -> 3 slots (limit=0 is unlimited AND ignores start on queue)
        let q_start1_lim0: Value = client
            .get(format!(
                "{base}?mode=queue&start=1&limit=0&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(q_start1_lim0["queue"]["slots"].as_array().unwrap().len(), 3);
        assert_eq!(q_start1_lim0["queue"]["noofslots"], 3);
        assert_eq!(q_start1_lim0["queue"]["noofslots_total"], 3);

        // 4. queue&limit=2 -> 2 slots, noofslots=3 (filtered total), noofslots_total=3
        let q_lim2: Value = client
            .get(format!("{base}?mode=queue&limit=2&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(q_lim2["queue"]["slots"].as_array().unwrap().len(), 2);
        assert_eq!(q_lim2["queue"]["noofslots"], 3);
        assert_eq!(q_lim2["queue"]["noofslots_total"], 3);
        assert_eq!(q_lim2["queue"]["slots"][0]["index"], 0);
        assert_eq!(q_lim2["queue"]["slots"][1]["index"], 1);

        // 5. queue&start=1&limit=2 -> 2 slots (skips 1, takes 2), noofslots=3
        let q_start1_lim2: Value = client
            .get(format!(
                "{base}?mode=queue&start=1&limit=2&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(q_start1_lim2["queue"]["slots"].as_array().unwrap().len(), 2);
        assert_eq!(q_start1_lim2["queue"]["noofslots"], 3);
        assert_eq!(q_start1_lim2["queue"]["noofslots_total"], 3);
        assert_eq!(q_start1_lim2["queue"]["slots"][0]["index"], 1);
        assert_eq!(q_start1_lim2["queue"]["slots"][1]["index"], 2);

        // 6. history (no params) -> 1 slot, noofslots=1
        let h_default: Value = client
            .get(format!("{base}?mode=history&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(h_default["history"]["slots"].as_array().unwrap().len(), 1);
        assert_eq!(h_default["history"]["noofslots"], 1);

        // 7. history&limit=0 -> 1 slot (limit=0 means unlimited)
        let h_lim0: Value = client
            .get(format!("{base}?mode=history&limit=0&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(h_lim0["history"]["slots"].as_array().unwrap().len(), 1);
        assert_eq!(h_lim0["history"]["noofslots"], 1);

        // 8. history&start=1&limit=0 -> 0 slots (history still applies start, then takes unlimited)
        let h_start1_lim0: Value = client
            .get(format!(
                "{base}?mode=history&start=1&limit=0&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            h_start1_lim0["history"]["slots"].as_array().unwrap().len(),
            0
        );
        assert_eq!(h_start1_lim0["history"]["noofslots"], 1);

        // 9. history&limit=2 -> 1 slot
        let h_lim2: Value = client
            .get(format!("{base}?mode=history&limit=2&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(h_lim2["history"]["slots"].as_array().unwrap().len(), 1);
        assert_eq!(h_lim2["history"]["noofslots"], 1);

        handle.abort();
    }

    #[test]
    fn test_server_stats_date_key_uses_given_timezone() {
        use jiff::tz::{Offset, TimeZone};

        // 2026-12-03 20:30:00 UTC is 2026-12-04 04:30:00 +08:00
        let ts = Offset::UTC
            .to_timestamp(jiff::civil::date(2026, 12, 3).at(20, 30, 0, 0))
            .unwrap();
        assert_eq!(super::format_date_key_in_tz(ts, &TimeZone::UTC), "2026-12-03");
        let tz_plus8 = TimeZone::fixed(Offset::constant(8));
        assert_eq!(super::format_date_key_in_tz(ts, &tz_plus8), "2026-12-04");
        let tz_minus5 = TimeZone::fixed(Offset::constant(-5));
        assert_eq!(super::format_date_key_in_tz(ts, &tz_minus5), "2026-12-03");
    }

    #[tokio::test]
    async fn test_fetching_job_status_maps_to_grabbing_in_queue() {
        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        engine.pause_global(None).await;
        let client = reqwest::Client::new();

        let form = multipart::Form::new().part(
            "name",
            multipart::Part::bytes(sample_nzb().into_bytes()).file_name("grab_test.nzb"),
        );
        let add_resp: Value = client
            .post(format!("{base}?mode=addfile&apikey=test-api-key"))
            .multipart(form)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let nzo_id = add_resp["nzo_ids"][0].as_str().unwrap().to_string();

        let mut job = engine.store.get_job(&nzo_id).unwrap().unwrap();
        job.status = nzbrush_core::state::JobStatus::Fetching;
        engine.store.update_job(&job).unwrap();

        let q: Value = client
            .get(format!("{base}?mode=queue&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let slots = q["queue"]["slots"].as_array().unwrap();
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0]["nzo_id"], nzo_id);
        assert_eq!(slots[0]["status"], "Grabbing");

        handle.abort();
    }

    #[tokio::test]
    async fn test_unauthenticated_multipart_upload_rejects_without_reading_file_or_warning() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        let host_port = base
            .strip_prefix("http://")
            .unwrap()
            .split('/')
            .next()
            .unwrap();

        let mut stream = TcpStream::connect(host_port).await.unwrap();
        // Advertise a 10 MiB body, send only the multipart file field header, and withhold the
        // file payload bytes. The handler must return 401 immediately without waiting to read
        // the file field and must not record a warning.
        let part_header = "--boundary123\r\n\
            Content-Disposition: form-data; name=\"name\"; filename=\"huge.nzb\"\r\n\
            Content-Type: application/octet-stream\r\n\r\n";
        let req = format!(
            "POST /api?mode=addfile HTTP/1.1\r\n\
             Host: {host_port}\r\n\
             Content-Type: multipart/form-data; boundary=boundary123\r\n\
             Content-Length: 10485760\r\n\
             Connection: close\r\n\r\n\
             {part_header}"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();

        let mut raw_resp = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut raw_resp),
        )
        .await
        .expect("server must respond 401 without waiting for file payload bytes")
        .unwrap();

        let resp_text = String::from_utf8_lossy(&raw_resp);
        assert!(
            resp_text.starts_with("HTTP/1.1 401"),
            "expected HTTP 401, got: {resp_text}"
        );
        let (_, json_body) = resp_text.split_once("\r\n\r\n").unwrap();
        let parsed: Value = serde_json::from_str(json_body).unwrap();
        assert_eq!(parsed["status"], false);
        assert_eq!(parsed["error"], "API Key Required");

        let warnings = engine.store.list_warnings().unwrap();
        assert!(
            warnings.is_empty(),
            "unauthenticated multipart upload must not record warnings, got: {warnings:?}"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn test_invalid_query_apikey_rejects_before_reading_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        let host_port = base
            .strip_prefix("http://")
            .unwrap()
            .split('/')
            .next()
            .unwrap();

        let mut stream = TcpStream::connect(host_port).await.unwrap();
        // Advertise a 10 MiB multipart body and send zero body bytes. Early auth on query
        // `apikey` must return 401 immediately without reading the body.
        let req = format!(
            "POST /api?mode=addfile&apikey=invalid-key HTTP/1.1\r\n\
             Host: {host_port}\r\n\
             Content-Type: multipart/form-data; boundary=boundary123\r\n\
             Content-Length: 10485760\r\n\
             Connection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();

        let mut raw_resp = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut raw_resp),
        )
        .await
        .expect("server must respond 401 before reading any body bytes")
        .unwrap();

        let resp_text = String::from_utf8_lossy(&raw_resp);
        assert!(
            resp_text.starts_with("HTTP/1.1 401"),
            "expected HTTP 401, got: {resp_text}"
        );
        let (_, json_body) = resp_text.split_once("\r\n\r\n").unwrap();
        let parsed: Value = serde_json::from_str(json_body).unwrap();
        assert_eq!(parsed["status"], false);
        assert_eq!(parsed["error"], "API Key Incorrect");

        let warnings = engine.store.list_warnings().unwrap();
        assert!(
            warnings.is_empty(),
            "invalid apikey rejection must not record warnings, got: {warnings:?}"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn test_post_api_flexible_content_types() {
        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        let client = reqwest::Client::new();

        // 1. application/x-www-form-urlencoded: mode=version
        let r_ver = client
            .post(&base)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body("mode=version")
            .send()
            .await
            .unwrap();
        assert_eq!(r_ver.status(), 200);
        let v_body: Value = r_ver.json().await.unwrap();
        assert_eq!(v_body["version"], super::API_VERSION);

        // 2. application/x-www-form-urlencoded: mode=queue&apikey=...
        let r_queue = client
            .post(&base)
            .header(
                reqwest::header::CONTENT_TYPE,
                "Application/X-WWW-Form-Urlencoded; charset=utf-8",
            )
            .body("mode=queue&apikey=test-api-key")
            .send()
            .await
            .unwrap();
        assert_eq!(r_queue.status(), 200);
        let q_body: Value = r_queue.json().await.unwrap();
        assert!(q_body["queue"].is_object());

        // 3. Form body keys override query parameters (except a non-empty query apikey)
        let r_prec = client
            .post(format!("{base}?mode=version&apikey=test-api-key"))
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body("mode=queue&apikey=ignored-body-key")
            .send()
            .await
            .unwrap();
        assert_eq!(r_prec.status(), 200);
        let p_body: Value = r_prec.json().await.unwrap();
        assert!(p_body["queue"].is_object());

        // 4. Query-only empty-body POST: pause
        let r_pause = client
            .post(format!("{base}?mode=pause&apikey=test-api-key"))
            .send()
            .await
            .unwrap();
        assert_eq!(r_pause.status(), 200);
        let pause_body: Value = r_pause.json().await.unwrap();
        assert_eq!(pause_body["status"], true);
        assert!(engine.diagnostics().global_paused);

        // 5. POST with application/json body: resume (body ignored, query params dispatched)
        let r_resume = client
            .post(format!("{base}?mode=resume&apikey=test-api-key"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(r#"{"unused":true}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r_resume.status(), 200);
        let resume_body: Value = r_resume.json().await.unwrap();
        assert_eq!(resume_body["status"], true);
        assert!(!engine.diagnostics().global_paused);

        handle.abort();
    }

    async fn setup_test_api_with_custom_state(
        customize: impl FnOnce(&mut crate::ApiState),
    ) -> (
        TempDir,
        crate::ApiState,
        String,
        tokio::task::JoinHandle<()>,
    ) {
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("nzbrush.toml");
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.api_key = "test-api-key".into();
        cfg.nzb_key = "test-nzb-key".into();
        cfg.servers = vec![ServerConfig {
            name: "sim1".into(),
            display_name: "sim1".into(),
            host: "127.0.0.1".into(),
            port: 1190,
            connections: 2,
            priority: 0,
            enabled: true,
            timeout_secs: 60,
            ..Default::default()
        }];
        cfg.save_toml(&cfg_path).unwrap();
        let engine = NzbEngine::new(cfg).unwrap();
        engine.set_config_path(cfg_path);

        let mut state = crate::ApiState::new(engine);
        customize(&mut state);
        let router = crate::build_router_with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        let base = format!("http://{addr}/api");
        (tmp, state, base, handle)
    }

    #[tokio::test]
    async fn test_upload_buffer_growth_and_concurrency_permit() {
        // Verify bounded growth never exceeds max_bytes and stays <= 1.1x once >= 10 MiB.
        let max_bytes = 24 * 1024 * 1024;
        let chunk = vec![0xABu8; 64 * 1024];
        let mut buf = Vec::new();
        for _ in 0..(24 * 1024 * 1024 / chunk.len()) {
            super::append_upload_chunk(&mut buf, &chunk, max_bytes).unwrap();
            assert!(buf.capacity() <= max_bytes);
            if buf.len() >= 10 * 1024 * 1024 {
                assert!(
                    buf.capacity() <= buf.len() + buf.len() / 10 + 1024 * 1024,
                    "capacity {} grew too aggressively for len {}",
                    buf.capacity(),
                    buf.len()
                );
            }
        }
        assert_eq!(buf.len(), max_bytes);
        assert_eq!(buf.capacity(), max_bytes);
        assert!(super::append_upload_chunk(&mut buf, &[1], max_bytes).is_err());

        // Verify queued concurrency permit helper enforces MAX_CONCURRENT_UPLOADS and times out.
        let sem = tokio::sync::Semaphore::new(super::MAX_CONCURRENT_UPLOADS);
        let wait = std::time::Duration::from_millis(50);
        let p1 = super::acquire_upload_permit(&sem, wait).await.unwrap();
        let p2 = super::acquire_upload_permit(&sem, wait).await.unwrap();
        assert!(super::acquire_upload_permit(&sem, wait).await.is_err());
        drop(p1);
        let _p3 = super::acquire_upload_permit(&sem, wait).await.unwrap();
        drop(p2);
    }

    #[tokio::test]
    async fn test_concurrent_upload_limit_returns_503() {
        let (_tmp, state, base, handle) = setup_test_api_with_custom_state(|s| {
            s.upload_permit_wait_timeout = std::time::Duration::from_millis(150);
        })
        .await;
        state.engine.pause_global(None).await;
        let client = reqwest::Client::new();

        // Hold all parse-phase permits so an upload finishes streaming and waits in queue.
        let p1 = state.upload_semaphore.clone().acquire_owned().await.unwrap();
        let p2 = state.upload_semaphore.clone().acquire_owned().await.unwrap();

        // 1. If permits remain exhausted past the wait timeout, return HTTP 503.
        let form_timeout = multipart::Form::new().part(
            "name",
            multipart::Part::bytes(sample_nzb().into_bytes()).file_name("queued_timeout.nzb"),
        );
        let resp_503 = client
            .post(format!("{base}?mode=addfile&apikey=test-api-key"))
            .multipart(form_timeout)
            .send()
            .await
            .unwrap();
        assert_eq!(resp_503.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        let parsed: Value = resp_503.json().await.unwrap();
        assert_eq!(parsed["status"], false);
        assert_eq!(parsed["error"], "Too many concurrent uploads");

        // 2. If a permit frees before the wait timeout expires, the queued upload succeeds with 200.
        let release_task = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            drop(p1);
        });
        let form_ok = multipart::Form::new().part(
            "name",
            multipart::Part::bytes(sample_nzb().into_bytes()).file_name("queued_ok.nzb"),
        );
        let resp_200 = client
            .post(format!("{base}?mode=addfile&apikey=test-api-key"))
            .multipart(form_ok)
            .send()
            .await
            .unwrap();
        assert_eq!(resp_200.status(), reqwest::StatusCode::OK);
        let ok_body: Value = resp_200.json().await.unwrap();
        assert_eq!(ok_body["status"], true);
        assert_eq!(ok_body["nzo_ids"].as_array().unwrap().len(), 1);

        release_task.await.unwrap();
        drop(p2);
        handle.abort();
    }

    #[tokio::test]
    async fn test_eight_concurrent_authenticated_uploads_all_succeed() {
        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        engine.pause_global(None).await;
        let client = reqwest::Client::new();

        let mut tasks = Vec::new();
        for idx in 0..8 {
            let client = client.clone();
            let url = format!("{base}?mode=addfile&apikey=test-api-key");
            tasks.push(tokio::spawn(async move {
                let form = multipart::Form::new().part(
                    "name",
                    multipart::Part::bytes(sample_nzb().into_bytes())
                        .file_name(format!("concurrent_{idx}.nzb")),
                );
                let resp = client.post(url).multipart(form).send().await.unwrap();
                let status = resp.status();
                let body: Value = resp.json().await.unwrap();
                (status, body)
            }));
        }

        let mut nzo_ids = std::collections::HashSet::new();
        for task in tasks {
            let (status, body) = task.await.unwrap();
            assert_eq!(status, reqwest::StatusCode::OK, "upload failed: {body}");
            assert_eq!(body["status"], true);
            let id = body["nzo_ids"][0].as_str().unwrap().to_string();
            nzo_ids.insert(id);
        }
        assert_eq!(nzo_ids.len(), 8);

        let q: Value = client
            .get(format!("{base}?mode=queue&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(q["queue"]["noofslots_total"], 8);

        handle.abort();
    }

    #[tokio::test]
    async fn test_stalled_upload_returns_408_without_blocking_concurrent_uploads() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let (_tmp, state, base, handle) = setup_test_api_with_custom_state(|s| {
            s.upload_chunk_idle_timeout = std::time::Duration::from_millis(200);
            s.upload_total_timeout = std::time::Duration::from_secs(5);
        })
        .await;
        state.engine.pause_global(None).await;
        let host_port = base
            .strip_prefix("http://")
            .unwrap()
            .split('/')
            .next()
            .unwrap()
            .to_string();

        // Launch 3 stalled authenticated uploads (more than MAX_CONCURRENT_UPLOADS = 2).
        // They must NOT hold parse permits while streaming and must time out with HTTP 408.
        let mut stalled_tasks = Vec::new();
        for idx in 0..3 {
            let hp = host_port.clone();
            stalled_tasks.push(tokio::spawn(async move {
                let mut stream = TcpStream::connect(&hp).await.unwrap();
                let partial_req = format!(
                    "POST /api?mode=addfile&apikey=test-api-key HTTP/1.1\r\n\
                     Host: {hp}\r\n\
                     Content-Type: multipart/form-data; boundary=boundary123\r\n\
                     Content-Length: 1048576\r\n\
                     Connection: close\r\n\r\n\
                     --boundary123\r\n\
                     Content-Disposition: form-data; name=\"name\"; filename=\"stalled_{idx}.nzb\"\r\n\
                     Content-Type: application/octet-stream\r\n\r\n\
                     <nzb>"
                );
                stream.write_all(partial_req.as_bytes()).await.unwrap();
                stream.flush().await.unwrap();

                let mut raw_resp = Vec::new();
                tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    stream.read_to_end(&mut raw_resp),
                )
                .await
                .expect("stalled upload must time out promptly with 408")
                .unwrap();
                String::from_utf8_lossy(&raw_resp).into_owned()
            }));
        }

        // Give stalled streams a brief moment to enter field.chunk().await.
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;

        // While all 3 stalled uploads are in flight, a normal authenticated upload must succeed
        // immediately with HTTP 200 without being blocked by the stalled streams.
        let client = reqwest::Client::new();
        let form = multipart::Form::new().part(
            "name",
            multipart::Part::bytes(sample_nzb().into_bytes()).file_name("fast_upload.nzb"),
        );
        let fast_resp = tokio::time::timeout(
            std::time::Duration::from_millis(150),
            client
                .post(format!("{base}?mode=addfile&apikey=test-api-key"))
                .multipart(form)
                .send(),
        )
        .await
        .expect("normal upload must not be blocked by stalled uploads")
        .unwrap();
        assert_eq!(fast_resp.status(), reqwest::StatusCode::OK);
        let fast_body: Value = fast_resp.json().await.unwrap();
        assert_eq!(fast_body["status"], true);

        // Verify all 3 stalled uploads receive HTTP 408 Request Timeout.
        for task in stalled_tasks {
            let resp_text = task.await.unwrap();
            assert!(
                resp_text.starts_with("HTTP/1.1 408"),
                "expected HTTP 408, got: {resp_text}"
            );
            let (_, json_body) = resp_text.split_once("\r\n\r\n").unwrap();
            let parsed: Value = serde_json::from_str(json_body).unwrap();
            assert_eq!(parsed["status"], false);
            assert_eq!(parsed["error"], "Upload timed out");
        }

        // Also verify a stalled application/x-www-form-urlencoded POST returns HTTP 408.
        let mut form_stream = TcpStream::connect(&host_port).await.unwrap();
        let stalled_form = format!(
            "POST /api?apikey=test-api-key HTTP/1.1\r\n\
             Host: {host_port}\r\n\
             Content-Type: application/x-www-form-urlencoded\r\n\
             Content-Length: 1024\r\n\
             Connection: close\r\n\r\n\
             mode=que"
        );
        form_stream.write_all(stalled_form.as_bytes()).await.unwrap();
        form_stream.flush().await.unwrap();
        let mut form_raw = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            form_stream.read_to_end(&mut form_raw),
        )
        .await
        .expect("stalled urlencoded POST must time out with 408")
        .unwrap();
        let form_resp = String::from_utf8_lossy(&form_raw);
        assert!(
            form_resp.starts_with("HTTP/1.1 408"),
            "expected HTTP 408 for stalled urlencoded body, got: {form_resp}"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn test_form_params_override_query_except_apikey() {
        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        engine.pause_global(None).await;
        let client = reqwest::Client::new();

        // 1. Multipart form fields override query params (`cat`, `nzbname`), while a valid query
        // `apikey` cannot be clobbered by a form `apikey` field.
        let form = multipart::Form::new()
            .text("apikey", "wrong-form-key")
            .text("cat", "tv")
            .text("nzbname", "FromFormName")
            .part(
                "name",
                multipart::Part::bytes(sample_nzb().into_bytes()).file_name("orig.nzb"),
            );
        let resp = client
            .post(format!(
                "{base}?mode=addfile&apikey=test-api-key&cat=movies&nzbname=FromQueryName"
            ))
            .multipart(form)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["status"], true);
        let nzo_id = body["nzo_ids"][0].as_str().unwrap();

        let job = engine.store.get_job(nzo_id).unwrap().unwrap();
        assert_eq!(job.category, "tv");
        assert_eq!(job.name, "FromFormName");

        // 2. When query has no `apikey`, form `apikey` is accepted normally.
        let form2 = multipart::Form::new()
            .text("apikey", "test-api-key")
            .text("mode", "addfile")
            .text("cat", "music")
            .part(
                "name",
                multipart::Part::bytes(sample_nzb().into_bytes()).file_name("second.nzb"),
            );
        let resp2 = client
            .post(format!("{base}?cat=ignored_query_cat"))
            .multipart(form2)
            .send()
            .await
            .unwrap();
        assert_eq!(resp2.status(), reqwest::StatusCode::OK);
        let body2: Value = resp2.json().await.unwrap();
        assert_eq!(body2["status"], true);
        let nzo_id2 = body2["nzo_ids"][0].as_str().unwrap();
        let job2 = engine.store.get_job(nzo_id2).unwrap().unwrap();
        assert_eq!(job2.category, "music");

        handle.abort();
    }

    #[test]
    fn test_spill_temp_file_uses_admin_upload_tmp_and_cleans_up_on_drop() {
        let tmp = TempDir::new().unwrap();
        let upload_tmp_dir = tmp.path().join("admin").join("upload_tmp");
        assert!(!upload_tmp_dir.exists());

        let mut upload = super::StreamedUpload::new();
        // Stay under 2 MiB threshold -> remains in memory and does not create upload_tmp.
        let half_meg = vec![b'A'; 512 * 1024];
        for _ in 0..4 {
            upload
                .append(&half_meg, crate::MAX_UPLOAD_FILE_BYTES, &upload_tmp_dir)
                .unwrap();
        }
        assert!(matches!(upload, super::StreamedUpload::Mem(_)));
        assert!(!upload_tmp_dir.exists());

        // Cross the 2 MiB spill threshold -> creates temp file inside admin_dir/upload_tmp.
        upload
            .append(&[b'B'; 1024], crate::MAX_UPLOAD_FILE_BYTES, &upload_tmp_dir)
            .unwrap();
        assert!(upload_tmp_dir.exists());
        let spilled_path = match &upload {
            super::StreamedUpload::File { file, len, .. } => {
                assert_eq!(*len, 2 * 1024 * 1024 + 1024);
                let p = file.path().to_path_buf();
                assert_eq!(p.parent(), Some(upload_tmp_dir.as_path()));
                assert!(p.exists());
                p
            }
            super::StreamedUpload::Mem(_) => panic!("expected upload to spill to disk past 2 MiB"),
        };

        // Dropping StreamedUpload deletes the temp file immediately.
        drop(upload);
        assert!(
            !spilled_path.exists(),
            "spilled temp file must be deleted on drop"
        );
    }

    #[tokio::test]
    async fn test_nzb_key_stream_pool_cannot_starve_full_api_key_uploads() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let (_tmp, state, base, handle) = setup_test_api_with_custom_state(|s| {
            s.nzb_upload_stream_semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(2));
            s.upload_chunk_idle_timeout = std::time::Duration::from_millis(500);
            s.upload_min_rate_window = std::time::Duration::from_millis(400);
            s.upload_min_rate_bytes = 64 * 1024;
            s.upload_total_timeout = std::time::Duration::from_secs(5);
        })
        .await;
        state.engine.pause_global(None).await;
        let host_port = base
            .strip_prefix("http://")
            .unwrap()
            .split('/')
            .next()
            .unwrap()
            .to_string();

        // Saturate the dedicated NZB-key stream pool (2 permits) with 4 slow NZB-key uploads.
        let mut nzb_tasks = Vec::new();
        for idx in 0..4 {
            let hp = host_port.clone();
            nzb_tasks.push(tokio::spawn(async move {
                let mut stream = TcpStream::connect(&hp).await.unwrap();
                let req = format!(
                    "POST /api?mode=addfile&apikey=test-nzb-key HTTP/1.1\r\n\
                     Host: {hp}\r\n\
                     Content-Type: multipart/form-data; boundary=dripbound\r\n\
                     Content-Length: 1048576\r\n\
                     Connection: close\r\n\r\n\
                     --dripbound\r\n\
                     Content-Disposition: form-data; name=\"name\"; filename=\"drip_{idx}.nzb\"\r\n\
                     Content-Type: application/octet-stream\r\n\r\n\
                     <nzb>"
                );
                stream.write_all(req.as_bytes()).await.unwrap();
                stream.flush().await.unwrap();
                let mut raw = Vec::new();
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    stream.read_to_end(&mut raw),
                )
                .await;
                String::from_utf8_lossy(&raw).into_owned()
            }));
        }

        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        assert_eq!(
            state.nzb_upload_stream_semaphore.available_permits(),
            0,
            "NZB-key stream pool should be fully saturated by the 4 slow NZB-key uploads"
        );
        assert_eq!(
            state.upload_stream_semaphore.available_permits(),
            super::MAX_CONCURRENT_UPLOAD_STREAMS,
            "full API key stream pool must remain completely untouched by NZB-key uploads"
        );

        // A full API key upload must succeed immediately using its own isolated stream pool.
        let client = reqwest::Client::new();
        let form = multipart::Form::new().part(
            "name",
            multipart::Part::bytes(sample_nzb().into_bytes()).file_name("full_key.nzb"),
        );
        let resp = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            client
                .post(format!("{base}?mode=addfile&apikey=test-api-key"))
                .multipart(form)
                .send(),
        )
        .await
        .expect("full API key upload must not wait on NZB-key stream pool")
        .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["status"], true);

        for task in nzb_tasks {
            let _ = task.await;
        }
        handle.abort();
    }

    #[tokio::test]
    async fn test_slow_drip_upload_below_min_rate_returns_408() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let (_tmp, state, base, handle) = setup_test_api_with_custom_state(|s| {
            // Chunk idle timeout is longer than the rate window so ONLY the minimum rate check
            // can terminate a client dripping small chunks every 80ms.
            s.upload_chunk_idle_timeout = std::time::Duration::from_secs(2);
            s.upload_min_rate_window = std::time::Duration::from_millis(300);
            s.upload_min_rate_bytes = 64 * 1024;
            s.upload_total_timeout = std::time::Duration::from_secs(10);
        })
        .await;
        state.engine.pause_global(None).await;
        let host_port = base
            .strip_prefix("http://")
            .unwrap()
            .split('/')
            .next()
            .unwrap()
            .to_string();

        let mut stream = TcpStream::connect(&host_port).await.unwrap();
        let req = format!(
            "POST /api?mode=addfile&apikey=test-nzb-key HTTP/1.1\r\n\
             Host: {host_port}\r\n\
             Content-Type: multipart/form-data; boundary=slowdrip\r\n\
             Content-Length: 1048576\r\n\
             Connection: close\r\n\r\n\
             --slowdrip\r\n\
             Content-Disposition: form-data; name=\"name\"; filename=\"drip.nzb\"\r\n\
             Content-Type: application/octet-stream\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();

        let (mut reader, mut writer) = stream.into_split();
        let dripper = tokio::spawn(async move {
            let chunk = vec![b'A'; 512];
            for _ in 0..20 {
                if writer.write_all(&chunk).await.is_err() {
                    break;
                }
                let _ = writer.flush().await;
                tokio::time::sleep(std::time::Duration::from_millis(80)).await;
            }
        });

        let mut raw_resp = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            reader.read_to_end(&mut raw_resp),
        )
        .await
        .expect("slow-drip upload below min rate must time out promptly")
        .unwrap();
        dripper.abort();

        let resp_text = String::from_utf8_lossy(&raw_resp);
        assert!(
            resp_text.starts_with("HTTP/1.1 408"),
            "expected HTTP 408 for slow-drip upload, got: {resp_text}"
        );
        let (_, json_body) = resp_text.split_once("\r\n\r\n").unwrap();
        let parsed: Value = serde_json::from_str(json_body).unwrap();
        assert_eq!(parsed["status"], false);
        assert_eq!(parsed["error"], "Upload timed out");

        handle.abort();
    }

    #[test]
    fn test_api_status_labels_match_standard_vocabulary() {
        use nzbrush_core::state::JobStatus;
        let allowed = [
            "Queued",
            "Downloading",
            "Paused",
            "Grabbing",
            "Verifying",
            "Repairing",
            "Extracting",
            "Moving",
            "Running",
            "Completed",
            "Failed",
        ];
        for (status, expected) in [
            (JobStatus::Queued, "Queued"),
            (JobStatus::Downloading, "Downloading"),
            (JobStatus::Paused, "Paused"),
            (JobStatus::Fetching, "Grabbing"),
            (JobStatus::Verifying, "Verifying"),
            (JobStatus::Repairing, "Repairing"),
            (JobStatus::Unpacking, "Extracting"),
            (JobStatus::Moving, "Moving"),
            (JobStatus::RunningScript, "Running"),
            (JobStatus::Completed, "Completed"),
            (JobStatus::Failed, "Failed"),
        ] {
            let label = super::api_status_label(status);
            assert_eq!(label, expected);
            assert!(allowed.contains(&label));
        }
    }

    #[tokio::test]
    async fn test_get_and_set_config_keep_broken_archives_roundtrip() {
        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        let client = reqwest::Client::new();

        // Default is false
        assert!(!engine.config_snapshot().keep_broken_archives);
        let initial: Value = client
            .get(format!(
                "{base}?mode=get_config&section=misc&keyword=keep_broken_archives&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(initial["config"]["misc"]["keep_broken_archives"], false);

        // Enable via set_config
        let set_on: Value = client
            .get(format!(
                "{base}?mode=set_config&section=misc&keyword=keep_broken_archives&value=1&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(set_on["status"], true);
        assert_eq!(set_on["config"]["misc"]["keep_broken_archives"], true);
        assert!(engine.config_snapshot().keep_broken_archives);

        let after_on: Value = client
            .get(format!(
                "{base}?mode=get_config&section=misc&keyword=keep_broken_archives&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(after_on["config"]["misc"]["keep_broken_archives"], true);

        // Disable via set_config
        let set_off: Value = client
            .get(format!(
                "{base}?mode=set_config&section=misc&keyword=keep_broken_archives&value=false&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(set_off["status"], true);
        assert_eq!(set_off["config"]["misc"]["keep_broken_archives"], false);
        assert!(!engine.config_snapshot().keep_broken_archives);

        let full_misc: Value = client
            .get(format!(
                "{base}?mode=get_config&section=misc&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(full_misc["config"]["misc"]["keep_broken_archives"], false);

        handle.abort();
    }

    #[tokio::test]
    async fn test_session_csrf_and_method_enforcement() {
        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        engine.update_config(|c| {
            c.web_username = "admin".into();
            c.web_password = "pw-secret-1".into();
        });
        let client = reqwest::Client::new();
        let host_port = base
            .strip_prefix("http://")
            .unwrap()
            .split('/')
            .next()
            .unwrap()
            .to_string();

        // Login via GET must be rejected (405).
        let get_login = client
            .get(format!("{base}?mode=login&username=admin&password=pw-secret-1"))
            .send()
            .await
            .unwrap();
        assert_eq!(get_login.status(), reqwest::StatusCode::METHOD_NOT_ALLOWED);

        // Login via POST succeeds, sets SameSite=Strict, returns csrf_token and non-raw session_id.
        let login_resp = client
            .post(format!("{base}?mode=login"))
            .form(&[("username", "admin"), ("password", "pw-secret-1")])
            .send()
            .await
            .unwrap();
        assert_eq!(login_resp.status(), reqwest::StatusCode::OK);
        let set_cookie = login_resp
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.contains("HttpOnly"), "cookie={set_cookie}");
        assert!(set_cookie.contains("SameSite=Strict"), "cookie={set_cookie}");
        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
        let login_json: Value = login_resp.json().await.unwrap();
        let csrf = login_json["csrf_token"].as_str().unwrap().to_string();
        assert!(!csrf.is_empty());
        assert!(login_json["session_id"].as_str().unwrap().starts_with("sid_"));

        // Cookie-authenticated GET mutation must be rejected with 405.
        let get_mut = client
            .get(format!("{base}?mode=pause_pp"))
            .header(reqwest::header::COOKIE, &cookie_pair)
            .send()
            .await
            .unwrap();
        assert_eq!(get_mut.status(), reqwest::StatusCode::METHOD_NOT_ALLOWED);
        assert!(!engine.diagnostics().pp_paused);

        // Cookie-authenticated POST without X-CSRF-Token must be rejected with 403.
        let no_csrf = client
            .post(format!("{base}?mode=pause_pp"))
            .header(reqwest::header::COOKIE, &cookie_pair)
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), reqwest::StatusCode::FORBIDDEN);
        assert!(!engine.diagnostics().pp_paused);

        // Cross-site or same-site (cross-port) Sec-Fetch-Site must be rejected even with CSRF token.
        for sfs in ["cross-site", "same-site"] {
            let bad_sfs = client
                .post(format!("{base}?mode=pause_pp"))
                .header(reqwest::header::COOKIE, &cookie_pair)
                .header("x-csrf-token", &csrf)
                .header("sec-fetch-site", sfs)
                .send()
                .await
                .unwrap();
            assert_eq!(bad_sfs.status(), reqwest::StatusCode::FORBIDDEN);
        }

        // Mismatched Origin (different port on 127.0.0.1) must be rejected with 403.
        let bad_origin = client
            .post(format!("{base}?mode=pause_pp"))
            .header(reqwest::header::COOKIE, &cookie_pair)
            .header("x-csrf-token", &csrf)
            .header(reqwest::header::ORIGIN, "http://127.0.0.1:65432")
            .send()
            .await
            .unwrap();
        assert_eq!(bad_origin.status(), reqwest::StatusCode::FORBIDDEN);

        // Valid same-origin POST with matching X-CSRF-Token succeeds.
        let ok_post = client
            .post(format!("{base}?mode=pause_pp"))
            .header(reqwest::header::COOKIE, &cookie_pair)
            .header("x-csrf-token", &csrf)
            .header("sec-fetch-site", "same-origin")
            .header(reqwest::header::ORIGIN, format!("http://{host_port}"))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_post.status(), reqwest::StatusCode::OK);
        assert!(engine.diagnostics().pp_paused);

        // Read-only GET with session cookie continues to work.
        let get_queue = client
            .get(format!("{base}?mode=queue"))
            .header(reqwest::header::COOKIE, &cookie_pair)
            .send()
            .await
            .unwrap();
        assert_eq!(get_queue.status(), reqwest::StatusCode::OK);

        handle.abort();
    }

    #[tokio::test]
    async fn test_session_lifecycle_rate_limit_and_config_lock_revoke() {
        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        engine.update_config(|c| {
            c.web_username = "admin".into();
            c.web_password = "pw1".into();
            c.xff_trusted_hosts = vec!["127.0.0.1".into()];
        });
        let client = reqwest::Client::new();

        // Login via trusted HTTPS proxy sets Secure cookie flag.
        let login_resp = client
            .post(format!("{base}?mode=login"))
            .header("x-forwarded-proto", "https")
            .form(&[("username", "admin"), ("password", "pw1")])
            .send()
            .await
            .unwrap();
        assert_eq!(login_resp.status(), reqwest::StatusCode::OK);
        let set_cookie = login_resp
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.contains("; Secure"), "cookie={set_cookie}");
        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
        let raw_sid = cookie_pair.strip_prefix("nzbrush_session=").unwrap();

        // mode=sessions must NEVER expose raw cookie session id.
        let sess_list: Value = client
            .get(format!("{base}?mode=sessions&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let list_txt = serde_json::to_string(&sess_list).unwrap();
        assert!(!list_txt.contains(raw_sid), "raw session id leaked: {list_txt}");
        let revoke_id = sess_list["sessions"][0]["id"].as_str().unwrap().to_string();

        // Changing web_password invalidates existing session cookies.
        let chg = client
            .post(format!("{base}?mode=set_config&apikey=test-api-key"))
            .form(&[("section", "misc"), ("keyword", "web_password"), ("value", "pw2")])
            .send()
            .await
            .unwrap();
        assert_eq!(chg.status(), reqwest::StatusCode::OK);
        let after_pw = client
            .get(format!("{base}?mode=queue"))
            .header(reqwest::header::COOKIE, &cookie_pair)
            .send()
            .await
            .unwrap();
        assert_eq!(after_pw.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Log in with new password, lock config, and verify revoke_session STILL works under config_lock.
        let login2 = client
            .post(format!("{base}?mode=login"))
            .form(&[("username", "admin"), ("password", "pw2")])
            .send()
            .await
            .unwrap();
        assert_eq!(login2.status(), reqwest::StatusCode::OK);
        let sess2: Value = login2.json().await.unwrap();
        let rev2 = sess2["session_id"].as_str().unwrap().to_string();
        assert_ne!(rev2, revoke_id);

        engine.update_config(|c| c.config_lock = true);
        let rev_resp = client
            .post(format!("{base}?mode=revoke_session&apikey=test-api-key"))
            .form(&[("id", rev2.as_str())])
            .send()
            .await
            .unwrap();
        assert_eq!(rev_resp.status(), reqwest::StatusCode::OK);
        let rev_json: Value = rev_resp.json().await.unwrap();
        assert_eq!(rev_json["status"], true);
        engine.update_config(|c| c.config_lock = false);

        // 5 consecutive failed logins trigger HTTP 429 Too Many Requests.
        for _ in 0..5 {
            let r = client
                .post(format!("{base}?mode=login"))
                .form(&[("username", "admin"), ("password", "wrong")])
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), reqwest::StatusCode::UNAUTHORIZED);
        }
        let limited = client
            .post(format!("{base}?mode=login"))
            .form(&[("username", "admin"), ("password", "pw2")])
            .send()
            .await
            .unwrap();
        assert_eq!(limited.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

        handle.abort();
    }

    #[tokio::test]
    async fn test_server_and_indexer_test_never_exfiltrates_stored_credentials() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        engine.update_config(|c| {
            c.servers.push(nzbrush_core::config::ServerConfig {
                name: "srvA".into(),
                host: "news.original.invalid".into(),
                port: 563,
                ssl: true,
                username: "u1".into(),
                password: "stored-secret-xyz".into(),
                connections: 2,
                enabled: true,
                ..Default::default()
            });
            c.indexers.push(nzbrush_core::config::IndexerConfig {
                name: "idxA".into(),
                url: "http://127.0.0.1:1/original".into(),
                api_key: "IDX-SECRET-999".into(),
                enabled: true,
                categories: vec![],
            });
        });

        // Start a local TCP trap server that sends NNTP greeting and captures everything sent.
        let trap_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trap_port = trap_listener.local_addr().unwrap().port();
        let captured = std::sync::Arc::new(parking_lot::Mutex::new(String::new()));
        let captured_bg = captured.clone();
        let trap_handle = tokio::spawn(async move {
            if let Ok((mut sock, _)) = trap_listener.accept().await {
                let _ = sock.write_all(b"200 Trap NNTP Ready\r\n").await;
                let mut buf = [0u8; 4096];
                if let Ok(Ok(n)) = tokio::time::timeout(
                    std::time::Duration::from_millis(600),
                    sock.read(&mut buf),
                )
                .await
                {
                    captured_bg
                        .lock()
                        .push_str(&String::from_utf8_lossy(&buf[..n]));
                }
            }
        });

        let client = reqwest::Client::new();
        // Calling test_server with modified host/port/ssl must NOT forward stored credentials.
        let r = client
            .get(format!(
                "{base}?mode=test_server&name=srvA&host=127.0.0.1&port={trap_port}&ssl=0&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK);
        let _ = trap_handle.await;
        let seen = captured.lock().clone();
        assert!(
            !seen.contains("stored-secret-xyz") && !seen.contains("AUTHINFO"),
            "stored credentials leaked to trap server: {seen}"
        );

        // Masked password with changed host/port must return HTTP 400.
        let masked_r = client
            .post(format!("{base}?mode=test_server&apikey=test-api-key"))
            .form(&[
                ("name", "srvA"),
                ("host", "127.0.0.1"),
                ("port", &trap_port.to_string()),
                ("ssl", "0"),
                ("password", nzbrush_core::config::SECRET_MASK),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(masked_r.status(), reqwest::StatusCode::BAD_REQUEST);

        // test_indexer with changed URL and masked api_key must return HTTP 400.
        let masked_idx = client
            .post(format!("{base}?mode=test_indexer&apikey=test-api-key"))
            .form(&[
                ("name", "idxA"),
                ("url", &format!("http://127.0.0.1:{trap_port}/steal")),
                ("api_key", nzbrush_core::config::SECRET_MASK),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(masked_idx.status(), reqwest::StatusCode::BAD_REQUEST);

        // config_lock must block test_server, test_indexer, test_notification, proxy_test, backup, backup_config, browse_dir, benchmark.
        engine.update_config(|c| c.config_lock = true);
        for mode in [
            "test_server",
            "test_indexer",
            "test_notification",
            "proxy_test",
            "backup",
            "backup_config",
            "browse_dir",
            "benchmark",
        ] {
            let locked = client
                .get(format!("{base}?mode={mode}&apikey=test-api-key"))
                .send()
                .await
                .unwrap();
            assert_eq!(
                locked.status(),
                reqwest::StatusCode::FORBIDDEN,
                "mode={mode} should be blocked by config_lock"
            );
        }

        // External FullWebNoConfig must also block these modes.
        engine.update_config(|c| {
            c.config_lock = false;
            c.inet_exposure = nzbrush_core::config::InetExposure::FullWebNoConfig;
            c.xff_trusted_hosts = vec!["127.0.0.1".into()];
        });
        for mode in ["test_server", "backup_config", "browse_dir", "revoke_session"] {
            let ext = client
                .get(format!("{base}?mode={mode}&apikey=test-api-key"))
                .header("x-forwarded-for", "203.0.113.42")
                .send()
                .await
                .unwrap();
            assert_eq!(
                ext.status(),
                reqwest::StatusCode::FORBIDDEN,
                "mode={mode} should be blocked for external FullWebNoConfig"
            );
        }

        handle.abort();
    }

    #[tokio::test]
    async fn test_backup_restore_and_browse_dir_path_boundaries() {
        let (tmp, engine, base, handle) = setup_test_api(false).await;
        let outside = tempfile::tempdir().unwrap();
        let client = reqwest::Client::new();

        // backup_config outside admin_dir must return 403.
        let outside_toml = outside.path().join("escaped.toml");
        let r_bad_cfg = client
            .post(format!("{base}?mode=backup_config&apikey=test-api-key"))
            .form(&[("value", outside_toml.to_string_lossy().as_ref())])
            .send()
            .await
            .unwrap();
        assert_eq!(r_bad_cfg.status(), reqwest::StatusCode::FORBIDDEN);
        assert!(!outside_toml.exists());

        // backup_config inside admin_dir succeeds and writes 0600 on Unix.
        let admin_dir = engine.config_snapshot().admin_dir;
        let inside_toml = admin_dir.join("safe_cfg.toml");
        let r_ok_cfg = client
            .post(format!("{base}?mode=backup_config&apikey=test-api-key"))
            .form(&[("value", inside_toml.to_string_lossy().as_ref())])
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok_cfg.status(), reqwest::StatusCode::OK);
        assert!(inside_toml.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&inside_toml).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "config backup must have 0600 permissions");
        }

        // backup outside admin_dir / allowed_root_dirs must return 403.
        let outside_db = outside.path().join("escaped.db");
        let r_bad_db = client
            .post(format!("{base}?mode=backup&apikey=test-api-key"))
            .form(&[("value", outside_db.to_string_lossy().as_ref())])
            .send()
            .await
            .unwrap();
        assert_eq!(r_bad_db.status(), reqwest::StatusCode::FORBIDDEN);
        assert!(!outside_db.exists());

        // browse_dir on /etc (or outside temp dir) must return 403.
        let r_bad_browse = client
            .get(format!(
                "{base}?mode=browse_dir&path={}&apikey=test-api-key",
                outside.path().to_string_lossy()
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(r_bad_browse.status(), reqwest::StatusCode::FORBIDDEN);

        // browse_dir inside complete_dir succeeds.
        let comp = engine.config_snapshot().complete_dir;
        let _ = std::fs::create_dir_all(&comp);
        let r_ok_browse = client
            .get(format!("{base}?mode=browse_dir&apikey=test-api-key"))
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok_browse.status(), reqwest::StatusCode::OK);
        let _ = tmp;
        handle.abort();
    }

    #[tokio::test]
    async fn test_history_del_files_protects_shared_omit_subdir_dir() {
        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        let comp = engine.config_snapshot().complete_dir;
        let shared_tv = comp.join("tvdir");
        std::fs::create_dir_all(&shared_tv).unwrap();
        std::fs::write(shared_tv.join("ep1.mkv"), b"video1").unwrap();
        std::fs::write(shared_tv.join("ep2.mkv"), b"video2").unwrap();

        engine.update_config(|c| {
            c.categories.push(nzbrush_core::config::CategoryConfig {
                name: "tv".into(),
                dir: "tvdir*".into(),
                ..Default::default()
            });
        });

        let now = jiff::Timestamp::now().as_second();
        for (id, name) in [("h_tv_1", "Show.S01E01"), ("h_tv_2", "Show.S01E02")] {
            engine
                .store
                .upsert_history(&HistoryRecord {
                    nzo_id: id.into(),
                    name: name.into(),
                    nzb_name: format!("{name}.nzb"),
                    category: "tv".into(),
                    pp: "D".into(),
                    script: String::new(),
                    status: "Completed".into(),
                    fail_message: String::new(),
                    bytes: 6,
                    storage: shared_tv.to_string_lossy().into_owned(),
                    path: shared_tv.to_string_lossy().into_owned(),
                    completed: now,
                    download_time: 1,
                    postproc_time: 1,
                    archived: false,
                    stage_log: vec![],
                    retry_count: 0,
                    password: None,
                    failure_url: None,
                    content_hash: String::new(),
                })
                .unwrap();
        }

        // Remove the category so tvdir is no longer listed in current categories.
        engine.update_config(|c| c.categories.retain(|cat| cat.name != "tv"));

        let client = reqwest::Client::new();
        let resp: Value = client
            .post(format!(
                "{base}?mode=history&name=delete&value=h_tv_1&del_files=1&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resp["status"], false, "shared directory delete must be refused: {resp}");
        assert!(shared_tv.exists(), "shared category dir must NOT be deleted");
        assert!(shared_tv.join("ep2.mkv").exists(), "sibling job file must survive");

        handle.abort();
    }

    #[tokio::test]
    async fn test_timed_pause_strict_validation_and_cancel_reason() {
        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        let client = reqwest::Client::new();

        for bad in ["abc", "-5", "0", "1d", "999999999999999999999"] {
            let r = client
                .post(format!("{base}?mode=pause&apikey=test-api-key"))
                .form(&[("value", bad)])
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), reqwest::StatusCode::BAD_REQUEST, "bad={bad}");
            assert!(!engine.diagnostics().global_paused, "bad={bad} must not pause");
        }

        // 3s timed pause formats accurately as "Timed pause (3s)".
        let r_ok = client
            .post(format!("{base}?mode=pause&apikey=test-api-key"))
            .form(&[("value", "3s")])
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok.status(), reqwest::StatusCode::OK);
        assert_eq!(
            engine.diagnostics().last_pause_reason.as_deref(),
            Some("Timed pause (3s)")
        );

        // cancel_timed_pause clears stale timed-pause reason.
        let r_cancel = client
            .post(format!(
                "{base}?mode=queue&name=cancel_timed_pause&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(r_cancel.status(), reqwest::StatusCode::OK);
        let reason = engine.diagnostics().last_pause_reason.unwrap_or_default();
        assert!(
            !reason.starts_with("Timed pause"),
            "stale timed pause reason remained: {reason}"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn test_url_base_trailing_slashes_and_ui_security_headers() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path());
        cfg.api_key = "test-api-key".into();
        cfg.url_base = "/nzb".into();
        let engine = NzbEngine::new(cfg).unwrap();
        let (addr, handle) = crate::spawn_http_server(engine, "127.0.0.1:0")
            .await
            .unwrap();
        let client = reqwest::Client::new();

        for path in [
            "/nzb",
            "/nzb/",
            "/nzb/queue",
            "/nzb/queue/",
            "/nzb/history/",
            "/nzb/config",
            "/nzb/config/",
            "/nzb/config/server",
            "/nzb/config/server/",
        ] {
            let r = client
                .get(format!("http://{addr}{path}"))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), reqwest::StatusCode::OK, "path={path}");
            let csp = r
                .headers()
                .get("content-security-policy")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert!(csp.contains("script-src 'nonce-"), "csp={csp}");
            assert!(csp.contains("frame-ancestors 'self'"), "csp={csp}");
            assert_eq!(
                r.headers().get("x-frame-options").and_then(|v| v.to_str().ok()),
                Some("SAMEORIGIN")
            );
            assert_eq!(
                r.headers()
                    .get("x-content-type-options")
                    .and_then(|v| v.to_str().ok()),
                Some("nosniff")
            );
            assert!(
                r.headers().get("access-control-allow-origin").is_none(),
                "HTML UI must not emit ACAO:*"
            );
        }

        handle.abort();
    }

    #[tokio::test]
    async fn test_error_redaction_masked_url_rehydration_and_validation() {
        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        // Bind and drop a listener to guarantee an unreachable local port for instant connection refused.
        let dead_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        engine.update_config(|c| {
            c.proxy.socks5_url = Some(format!("socks5://pu:PROXYSECRET@127.0.0.1:{dead_port}"));
            c.indexers.push(nzbrush_core::config::IndexerConfig {
                name: "fast".into(),
                url: format!("http://127.0.0.1:{dead_port}/fast/api"),
                api_key: "IDXSECRET999".into(),
                enabled: true,
                categories: vec![],
            });
            c.rss_feeds.push(nzbrush_core::config::RssFeedConfig {
                name: "feed1".into(),
                uri: format!("http://127.0.0.1:{dead_port}/rss?apikey=RSSSECRET999"),
                uris: vec![],
                enabled: true,
                category: None,
                pp: None,
                script: None,
                priority: None,
                filters: vec![],
                is_cart: false,
                allow_duplicates: false,
            });
            c.notifications.push(nzbrush_core::config::NotificationChannel {
                name: "hook1".into(),
                enabled: true,
                kind: nzbrush_core::config::NotificationChannelKind::Webhook {
                    url: format!("http://127.0.0.1:{dead_port}/hook?token=HOOKSECRET123"),
                    headers: std::collections::HashMap::new(),
                },
                events: vec![],
                categories: vec![],
            });
        });

        let client = reqwest::Client::new();

        // None of test_indexer, rss_preview, rss_now, test_notification, notification_records may leak secrets.
        let idx_err = client
            .post(format!("{base}?mode=test_indexer&name=fast&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!idx_err.contains("IDXSECRET999"), "test_indexer leaked: {idx_err}");

        let rss_prev = client
            .post(format!("{base}?mode=rss_preview&name=feed1&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!rss_prev.contains("RSSSECRET999"), "rss_preview leaked: {rss_prev}");

        let rss_now = client
            .post(format!("{base}?mode=rss_now&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!rss_now.contains("RSSSECRET999"), "rss_now leaked: {rss_now}");

        let notif_test = client
            .post(format!(
                "{base}?mode=test_notification&name=hook1&use_saved=1&apikey=test-api-key"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!notif_test.contains("HOOKSECRET123"), "test_notification leaked: {notif_test}");

        let notif_recs = client
            .get(format!("{base}?mode=notification_records&apikey=test-api-key"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            !notif_recs.contains("HOOKSECRET123"),
            "notification_records leaked: {notif_recs}"
        );

        // Masked URL edits preserve secrets AND apply non-secret edits!
        let mask = nzbrush_core::config::SECRET_MASK;
        let px_upd = client
            .post(format!("{base}?mode=set_proxy&apikey=test-api-key"))
            .form(&[(
                "socks5_url",
                format!("socks5://pu:{mask}@127.0.0.1:18800"),
            )])
            .send()
            .await
            .unwrap();
        assert_eq!(px_upd.status(), reqwest::StatusCode::OK);
        assert_eq!(
            engine.config_snapshot().proxy.socks5_url.as_deref(),
            Some("socks5://pu:PROXYSECRET@127.0.0.1:18800")
        );

        let wh_upd = client
            .post(format!("{base}?mode=set_notification&apikey=test-api-key"))
            .form(&[
                ("name", "hook1"),
                ("kind", "webhook"),
                ("url", &format!("http://127.0.0.1:18799/hook?token={mask}")),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(wh_upd.status(), reqwest::StatusCode::OK);
        let stored_wh = match &engine.config_snapshot().notifications[0].kind {
            nzbrush_core::config::NotificationChannelKind::Webhook { url, .. } => url.clone(),
            _ => String::new(),
        };
        assert_eq!(stored_wh, "http://127.0.0.1:18799/hook?token=HOOKSECRET123");

        let rss_upd = client
            .post(format!("{base}?mode=set_rss&apikey=test-api-key"))
            .form(&[
                ("name", "feed1"),
                (
                    "uris",
                    &format!(
                        "http://127.0.0.1:{dead_port}/rss?apikey={mask}\nhttp://127.0.0.1:18735/second"
                    ),
                ),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(rss_upd.status(), reqwest::StatusCode::OK);
        let stored_rss = engine.config_snapshot().rss_feeds[0].effective_uris();
        assert_eq!(
            stored_rss,
            vec![
                format!("http://127.0.0.1:{dead_port}/rss?apikey=RSSSECRET999"),
                "http://127.0.0.1:18735/second".to_string()
            ]
        );

        // Unknown RSS filter action and unknown notification event return 400.
        let bad_rss_filter = client
            .post(format!("{base}?mode=set_rss&apikey=test-api-key"))
            .form(&[
                ("name", "feed1"),
                ("filters_json", r#"[{"action":"require","pattern":"1080p"}]"#),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(bad_rss_filter.status(), reqwest::StatusCode::BAD_REQUEST);

        let bad_notif_evt = client
            .post(format!("{base}?mode=set_notification&apikey=test-api-key"))
            .form(&[
                ("name", "hook1"),
                ("kind", "webhook"),
                ("events", "complete,not_a_real_event"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(bad_notif_evt.status(), reqwest::StatusCode::BAD_REQUEST);

        handle.abort();
    }

    #[tokio::test]
    async fn test_search_download_token_scope_and_single_use() {
        let (_tmp, state, base, handle) = setup_test_api_with_custom_state(|_| {}).await;
        let now = jiff::Timestamp::now().as_second();
        state.search_tokens.lock().insert(
            "st_tok_1".into(),
            ("http://127.0.0.1:1/file.nzb?apikey=SECRET".into(), now),
        );
        state.search_tokens.lock().insert(
            "st_tok_expired".into(),
            (
                "http://127.0.0.1:1/old.nzb".into(),
                now.saturating_sub(7200),
            ),
        );

        let client = reqwest::Client::new();
        // NZB-only key cannot redeem download_token (403).
        let nzb_try = client
            .post(format!("{base}?mode=addurl&apikey=test-nzb-key"))
            .form(&[("download_token", "st_tok_1")])
            .send()
            .await
            .unwrap();
        assert_eq!(nzb_try.status(), reqwest::StatusCode::FORBIDDEN);

        // Expired token rejected with 400.
        let exp_try = client
            .post(format!("{base}?mode=addurl&apikey=test-api-key"))
            .form(&[("download_token", "st_tok_expired")])
            .send()
            .await
            .unwrap();
        assert_eq!(exp_try.status(), reqwest::StatusCode::BAD_REQUEST);

        // First redemption with full ApiKey succeeds and consumes token.
        let ok_try = client
            .post(format!("{base}?mode=addurl&apikey=test-api-key"))
            .form(&[("download_token", "st_tok_1")])
            .send()
            .await
            .unwrap();
        assert_eq!(ok_try.status(), reqwest::StatusCode::OK);

        // Second redemption of same token rejected with 400 (single-use).
        let replay = client
            .post(format!("{base}?mode=addurl&apikey=test-api-key"))
            .form(&[("download_token", "st_tok_1")])
            .send()
            .await
            .unwrap();
        assert_eq!(replay.status(), reqwest::StatusCode::BAD_REQUEST);

        handle.abort();
    }

    #[tokio::test]
    async fn test_backup_protects_live_db_and_existing_external_files_with_0600() {
        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        let cfg = engine.config_snapshot();
        let live_db = engine.store.db_path().to_path_buf();
        let live_db_size_before = std::fs::metadata(&live_db).unwrap().len();
        assert!(live_db_size_before > 0);

        let client = reqwest::Client::new();

        // Pointing mode=backup at the live SQLite database must fail with 400 and keep DB intact.
        let r_self = client
            .post(format!("{base}?mode=backup&apikey=test-api-key"))
            .form(&[("value", live_db.to_string_lossy().as_ref())])
            .send()
            .await
            .unwrap();
        assert_eq!(r_self.status(), reqwest::StatusCode::BAD_REQUEST);
        assert_eq!(
            std::fs::metadata(&live_db).unwrap().len(),
            live_db_size_before
        );

        // Pointing mode=backup_config at the live SQLite database must also fail with 400.
        let r_cfg_on_db = client
            .post(format!("{base}?mode=backup_config&apikey=test-api-key"))
            .form(&[("value", live_db.to_string_lossy().as_ref())])
            .send()
            .await
            .unwrap();
        assert_eq!(r_cfg_on_db.status(), reqwest::StatusCode::BAD_REQUEST);

        // Preexisting file inside allowed_root_dirs (outside admin_dir) must not be overwritten.
        let keep_file = cfg.complete_dir.join("keep.txt");
        std::fs::create_dir_all(&cfg.complete_dir).unwrap();
        std::fs::write(&keep_file, b"important-user-data").unwrap();
        engine.update_config(|c| c.allowed_root_dirs.push(cfg.complete_dir.clone()));

        let r_overwrite = client
            .post(format!("{base}?mode=backup&apikey=test-api-key"))
            .form(&[("value", keep_file.to_string_lossy().as_ref())])
            .send()
            .await
            .unwrap();
        assert_eq!(r_overwrite.status(), reqwest::StatusCode::BAD_REQUEST);
        assert_eq!(std::fs::read(&keep_file).unwrap(), b"important-user-data");

        // Fresh backup inside admin_dir succeeds and is created with 0600 permissions.
        let good_db = cfg.admin_dir.join("clean_snapshot.db");
        let r_ok = client
            .post(format!("{base}?mode=backup&apikey=test-api-key"))
            .form(&[("value", good_db.to_string_lossy().as_ref())])
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok.status(), reqwest::StatusCode::OK);
        assert!(std::fs::metadata(&good_db).unwrap().len() > 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&good_db).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        handle.abort();
    }

    #[tokio::test]
    async fn test_session_csrf_trusted_reverse_proxy_forwarded_host_and_trailing_api_slash() {
        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        engine.update_config(|c| {
            c.web_username = "admin".into();
            c.web_password = "pw-proxy".into();
        });
        let client = reqwest::Client::new();

        // Trailing slash on /api/ succeeds.
        let slash_api = client
            .get(format!("{base}/?mode=version"))
            .send()
            .await
            .unwrap();
        assert_eq!(slash_api.status(), reqwest::StatusCode::OK);

        // Log in via session cookie.
        let login = client
            .post(format!("{base}?mode=login"))
            .form(&[("username", "admin"), ("password", "pw-proxy")])
            .send()
            .await
            .unwrap();
        let cookie_pair = login
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let csrf = login.json::<Value>().await.unwrap()["csrf_token"]
            .as_str()
            .unwrap()
            .to_string();

        // Without xff_trusted_hosts, X-Forwarded-Host must NOT be trusted for Origin validation.
        let untrusted = client
            .post(format!("{base}?mode=pause_pp"))
            .header(reqwest::header::COOKIE, &cookie_pair)
            .header("x-csrf-token", &csrf)
            .header("sec-fetch-site", "same-origin")
            .header(reqwest::header::ORIGIN, "https://nas.example.test")
            .header("x-forwarded-host", "nas.example.test")
            .send()
            .await
            .unwrap();
        assert_eq!(untrusted.status(), reqwest::StatusCode::FORBIDDEN);

        // Once 127.0.0.1 is a trusted proxy, X-Forwarded-Host and Forwarded host= match Origin.
        engine.update_config(|c| c.xff_trusted_hosts = vec!["127.0.0.1".into()]);
        let trusted_xfh = client
            .post(format!("{base}?mode=pause_pp"))
            .header(reqwest::header::COOKIE, &cookie_pair)
            .header("x-csrf-token", &csrf)
            .header("sec-fetch-site", "same-origin")
            .header(reqwest::header::ORIGIN, "https://nas.example.test")
            .header("x-forwarded-host", "nas.example.test")
            .send()
            .await
            .unwrap();
        assert_eq!(trusted_xfh.status(), reqwest::StatusCode::OK);

        let trusted_fwd = client
            .post(format!("{base}?mode=resume_pp"))
            .header(reqwest::header::COOKIE, &cookie_pair)
            .header("x-csrf-token", &csrf)
            .header("sec-fetch-site", "same-origin")
            .header(reqwest::header::ORIGIN, "https://nas.example.test:8443")
            .header("forwarded", "for=10.0.0.5;proto=https;host=\"nas.example.test:8443\"")
            .send()
            .await
            .unwrap();
        assert_eq!(trusted_fwd.status(), reqwest::StatusCode::OK);

        handle.abort();
    }

    #[tokio::test]
    async fn test_set_proxy_atomic_and_test_server_tls_downgrade_guard() {
        let (_tmp, engine, base, handle) = setup_test_api(false).await;
        engine.update_config(|c| {
            c.proxy.socks5_url = Some("socks5://pu:pw@127.0.0.1:1080".into());
            c.servers.push(nzbrush_core::config::ServerConfig {
                name: "tlsSrv".into(),
                host: "news.example.invalid".into(),
                port: 563,
                ssl: true,
                ssl_verify: nzbrush_core::config::TlsVerifyLevel::Strict,
                username: "u1".into(),
                password: "stored-tls-secret".into(),
                connections: 2,
                enabled: true,
                ..Default::default()
            });
        });
        let client = reqwest::Client::new();

        // Atomic set_proxy: valid socks5_url paired with invalid http_proxy must NOT modify socks5_url.
        let r_bad = client
            .post(format!("{base}?mode=set_proxy&apikey=test-api-key"))
            .form(&[
                ("socks5_url", "socks5://127.0.0.1:1081"),
                ("http_proxy", "missing-scheme"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(r_bad.status(), reqwest::StatusCode::BAD_REQUEST);
        assert_eq!(
            engine.config_snapshot().proxy.socks5_url.as_deref(),
            Some("socks5://pu:pw@127.0.0.1:1080")
        );

        // Downgrading ssl_verify from Strict to Disabled on test_server with masked password must fail with 400.
        let r_downgrade = client
            .post(format!("{base}?mode=test_server&apikey=test-api-key"))
            .form(&[
                ("name", "tlsSrv"),
                ("ssl_verify", "0"),
                ("password", nzbrush_core::config::SECRET_MASK),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(r_downgrade.status(), reqwest::StatusCode::BAD_REQUEST);

        handle.abort();
    }
}
