use crate::format::format_api_response;
use axum::http::StatusCode;
use axum::response::Response;
use nzbrush_core::config::{
    collect_config_secrets, redact_external_download_url, redact_urls_in_text,
    scrub_secrets_in_text, PostProcessLevel, Priority,
};
use nzbrush_engine::engine::{AddJobOptions, AddJobOutcome, ManagedIndexerFetch, NzbEngine};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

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
pub(super) struct UploadMemoryReliefGuard {
    peak_bytes: usize,
}

impl UploadMemoryReliefGuard {
    pub(super) fn new() -> Self {
        Self { peak_bytes: 0 }
    }

    pub(super) fn note_bytes(&mut self, bytes: usize) {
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

pub(super) enum StreamedUpload {
    Mem(Vec<u8>),
    File {
        file: tempfile::NamedTempFile,
        len: usize,
        head: Vec<u8>,
    },
}

impl StreamedUpload {
    pub(super) fn new() -> Self {
        Self::Mem(Vec::new())
    }

    pub(super) fn append(
        &mut self,
        chunk: &[u8],
        max_bytes: usize,
        tmp_dir: &Path,
    ) -> Result<(), String> {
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

    pub(super) fn into_bytes(self, filename: &str) -> Result<Vec<u8>, String> {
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

/// Private `0600` temporary file for streaming uploaded SQLite backup snapshots directly to
/// disk without blocking Tokio worker threads or buffering multi-hundred-MiB payloads in RAM.
/// Always removes the file and any SQLite `-wal`/`-shm` sidecars on drop.
pub(super) struct AsyncStagedUploadFile {
    path: PathBuf,
}

impl AsyncStagedUploadFile {
    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    /// Materialize a previously buffered `StreamedUpload` into a private `0600` staged file
    /// on a blocking thread (fallback when `mode=restore_uploaded_backup` arrives in a form
    /// text field after the file part).
    pub(super) async fn from_streamed_upload(
        streamed: StreamedUpload,
        tmp_dir: PathBuf,
        max_bytes: usize,
    ) -> Result<Self, String> {
        tokio::task::spawn_blocking(move || -> Result<Self, String> {
            use std::io::{Seek, SeekFrom, Write};
            let (staged, mut dst) = create_private_staged_file(&tmp_dir)
                .map_err(|e| format!("Failed creating upload temp file: {e}"))?;
            match streamed {
                StreamedUpload::Mem(buf) => {
                    if buf.len() > max_bytes {
                        return Err(format!(
                            "File upload exceeds maximum size of {max_bytes} bytes"
                        ));
                    }
                    dst.write_all(&buf)
                        .and_then(|_| dst.flush())
                        .map_err(|e| format!("Failed writing upload temp file: {e}"))?;
                }
                StreamedUpload::File { mut file, len, .. } => {
                    if len > max_bytes {
                        return Err(format!(
                            "File upload exceeds maximum size of {max_bytes} bytes"
                        ));
                    }
                    file.seek(SeekFrom::Start(0))
                        .map_err(|e| format!("Failed rewinding upload temp file: {e}"))?;
                    std::io::copy(&mut file, &mut dst)
                        .and_then(|_| dst.flush())
                        .map_err(|e| format!("Failed writing upload temp file: {e}"))?;
                }
            }
            drop(dst);
            Ok(staged)
        })
        .await
        .map_err(|e| format!("Failed staging upload temp file: {e}"))?
    }
}

impl Drop for AsyncStagedUploadFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        for suffix in ["-wal", "-shm"] {
            let mut os = self.path.as_os_str().to_os_string();
            os.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(os));
        }
    }
}

fn create_private_staged_file(
    tmp_dir: &Path,
) -> std::io::Result<(AsyncStagedUploadFile, std::fs::File)> {
    std::fs::create_dir_all(tmp_dir)?;
    let name = format!(
        ".nzbrush-upload-restore-{}-{}.db",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    );
    let path = tmp_dir.join(name);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&path)?;
    let staged = AsyncStagedUploadFile { path };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&staged.path, std::fs::Permissions::from_mode(0o600));
    }
    Ok((staged, file))
}

/// Async writer streaming multipart backup chunks into an [`AsyncStagedUploadFile`].
/// Field declaration order guarantees the file handle closes before `staged` unlinks on drop.
pub(super) struct AsyncStagedUploadWriter {
    file: tokio::io::BufWriter<tokio::fs::File>,
    staged: AsyncStagedUploadFile,
    len: usize,
}

impl AsyncStagedUploadWriter {
    pub(super) async fn create_in(tmp_dir: PathBuf) -> Result<Self, String> {
        let (staged, std_file) =
            tokio::task::spawn_blocking(move || create_private_staged_file(&tmp_dir))
                .await
                .map_err(|e| format!("Failed creating upload temp file: {e}"))?
                .map_err(|e| format!("Failed creating upload temp file: {e}"))?;
        let file =
            tokio::io::BufWriter::with_capacity(64 * 1024, tokio::fs::File::from_std(std_file));
        Ok(Self {
            file,
            staged,
            len: 0,
        })
    }

    pub(super) async fn write_chunk(
        &mut self,
        chunk: &[u8],
        max_bytes: usize,
    ) -> Result<(), String> {
        use tokio::io::AsyncWriteExt;
        let new_len = self
            .len
            .checked_add(chunk.len())
            .filter(|&n| n <= max_bytes)
            .ok_or_else(|| format!("File upload exceeds maximum size of {max_bytes} bytes"))?;
        self.file
            .write_all(chunk)
            .await
            .map_err(|e| format!("Failed writing upload temp file: {e}"))?;
        self.len = new_len;
        Ok(())
    }

    pub(super) async fn finish(mut self) -> Result<AsyncStagedUploadFile, String> {
        use tokio::io::AsyncWriteExt;
        self.file
            .flush()
            .await
            .map_err(|e| format!("Failed flushing upload temp file: {e}"))?;
        let mut inner = self.file.into_inner();
        inner
            .flush()
            .await
            .map_err(|e| format!("Failed flushing upload temp file: {e}"))?;
        drop(inner);
        Ok(self.staged)
    }
}

/// Append a streamed chunk into `buf` without exceeding `max_bytes` or doubling past `max_bytes`.
///
/// Once the buffer reaches 1 MiB, capacity grows by at most ~10% per step (minimum 1 MiB) and is
/// clamped to `max_bytes`, keeping peak allocation within ~1.1x of payload size.
pub(super) fn append_upload_chunk(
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

pub(super) async fn acquire_upload_permit(
    semaphore: &tokio::sync::Semaphore,
    wait_timeout: Duration,
) -> Result<tokio::sync::SemaphorePermit<'_>, ()> {
    match tokio::time::timeout(wait_timeout, semaphore.acquire()).await {
        Ok(Ok(permit)) => Ok(permit),
        Ok(Err(_)) | Err(_) => Err(()),
    }
}

pub(super) struct UploadRateTracker {
    window: Duration,
    min_bytes: usize,
    window_start: tokio::time::Instant,
    window_bytes: usize,
}

impl UploadRateTracker {
    pub(super) fn new(window: Duration, min_bytes: usize, now: tokio::time::Instant) -> Self {
        Self {
            window,
            min_bytes,
            window_start: now,
            window_bytes: 0,
        }
    }

    pub(super) fn reset(&mut self, now: tokio::time::Instant) {
        self.window_start = now;
        self.window_bytes = 0;
    }

    pub(super) fn record_bytes(&mut self, bytes: usize, now: tokio::time::Instant) -> bool {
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

    pub(super) fn next_read_timeout(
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
                let rate_remaining =
                    (self.window_start + self.window).checked_duration_since(now)?;
                if rate_remaining.is_zero() {
                    return None;
                }
                wait = wait.min(rate_remaining);
            }
        }
        Some(wait)
    }
}

pub(super) fn multipart_error_response(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
    err: impl std::fmt::Display,
    authenticated: bool,
) -> Response {
    let err_str = redact_urls_in_text(&err.to_string());
    let msg = format!("Multipart upload error: {err_str}");
    if authenticated {
        let _ = engine.record_warning("WARNING", &msg);
    }
    let output_fmt = params.get("output").map(|s| s.as_str()).unwrap_or("json");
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

pub(super) fn upload_timeout_response(params: &HashMap<String, String>) -> Response {
    let output_fmt = params.get("output").map(|s| s.as_str()).unwrap_or("json");
    format_api_response(
        StatusCode::REQUEST_TIMEOUT,
        output_fmt,
        json!({
            "status": false,
            "error": "Upload timed out",
        }),
    )
}

pub(super) fn too_many_uploads_response(params: &HashMap<String, String>) -> Response {
    let output_fmt = params.get("output").map(|s| s.as_str()).unwrap_or("json");
    format_api_response(
        StatusCode::SERVICE_UNAVAILABLE,
        output_fmt,
        json!({
            "status": false,
            "error": "Too many concurrent uploads",
        }),
    )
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

fn add_nzb_outcome_response(
    engine: &NzbEngine,
    fname: &str,
    out: AddJobOutcome,
    default_invalid_msg: &str,
) -> (StatusCode, Value) {
    let safe_warnings: Vec<String> = out
        .warnings
        .iter()
        .map(|w| redact_urls_in_text(w))
        .collect();
    let safe_rejected = out.rejected_reason.as_deref().map(redact_urls_in_text);
    if !out.accepted {
        let msg = safe_rejected.as_deref().unwrap_or(default_invalid_msg);
        let _ = engine.record_warning("WARNING", msg);
    } else if safe_warnings
        .iter()
        .any(|w| w.contains("salvaged") || w.contains("Truncated") || w.contains("trailing"))
    {
        let detail = safe_warnings.join("; ");
        let _ = engine.record_warning(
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

pub(super) async fn handle_addfile(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
    uploaded: Option<(String, Vec<u8>)>,
) -> (StatusCode, Value) {
    let Some((fname, bytes)) = uploaded else {
        let msg = "Missing multipart NZB file (name or nzbfile)";
        let _ = engine.record_warning("WARNING", msg);
        return (
            StatusCode::OK,
            json!({ "status": false, "nzo_ids": [], "error": msg }),
        );
    };
    let mut opts = parse_add_opts(params, "upload", &fname);
    if !fname.trim().is_empty() {
        opts.original_filename = Some(fname.clone());
    }
    match engine.add_nzb_bytes_owned(&fname, bytes, opts).await {
        Ok(out) => {
            add_nzb_outcome_response(engine, &fname, out, &format!("Invalid NZB file '{fname}'"))
        }
        Err(e) => {
            let err_str = redact_urls_in_text(&e.to_string());
            let msg = format!("Invalid NZB file '{fname}': {err_str}");
            let _ = engine.record_warning("WARNING", &msg);
            (
                StatusCode::OK,
                json!({ "status": false, "nzo_ids": [], "error": msg }),
            )
        }
    }
}

pub(super) fn handle_add_managed_indexer_url(
    engine: &Arc<NzbEngine>,
    params: &HashMap<String, String>,
    fetch: ManagedIndexerFetch,
) -> (StatusCode, Value) {
    let safe_url = fetch.display_url.clone();
    let opts = parse_add_opts(params, "indexer", &safe_url);
    match engine.enqueue_managed_indexer_fetch_async(fetch, opts) {
        Ok(nzo_id) => (
            StatusCode::OK,
            json!({
                "status": true,
                "nzo_ids": [nzo_id],
            }),
        ),
        Err(e) => {
            let secrets = collect_config_secrets(&engine.config_snapshot());
            let err_str = scrub_secrets_in_text(&e.to_string(), &secrets);
            let msg = format!("URL Fetching failed; {err_str}");
            let _ = engine.record_warning("WARNING", &msg);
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

pub(super) fn handle_addurl(
    engine: &Arc<NzbEngine>,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(url) = params.get("name").filter(|s| !s.trim().is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing 'name' URL parameter" }),
        );
    };
    let safe_url = redact_external_download_url(url);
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
            let _ = engine.record_warning("WARNING", &msg);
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

pub(super) async fn handle_addlocalfile(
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
            add_nzb_outcome_response(engine, &fname, out, &format!("Invalid NZB file {fname}"))
        }
        Err(e) => {
            let err_str = redact_urls_in_text(&e.to_string());
            let msg = format!("Invalid NZB file {fname}, skipping ({err_str})");
            let _ = engine.record_warning("WARNING", &msg);
            (
                StatusCode::OK,
                json!({ "status": false, "nzo_ids": [], "error": msg }),
            )
        }
    }
}
