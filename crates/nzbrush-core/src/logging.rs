//! Unified runtime logging backbone for NZBrush.
//!
//! All crates emit structured `tracing` events and spans. A single process-wide
//! [`LoggingRuntime`] fans every accepted event out to:
//! 1. `stderr` (optional, compact text or JSON, respecting `TZ` / RFC3339),
//! 2. a bounded non-blocking size-rotating file writer (`<log_dir>/nzbrush.log` + `.1`..`.N`),
//! 3. an in-memory [`LogRing`] holding both a global ring and per-`nzo_id` job rings.
//!
//! Secret redaction runs centrally before formatting so credentials, API keys, and
//! NNTP `AUTHINFO PASS` secrets cannot leak into any sink.

use crate::config::{redact_urls_in_text, LogFormat, LoggingConfig};
use jiff::tz::Offset;
use jiff::Timestamp;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, OnceLock};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{reload, EnvFilter, Layer, Registry};

pub const LOG_FILE_NAME: &str = "nzbrush.log";
pub const GLOBAL_RING_CAPACITY: usize = 2000;
pub const PER_JOB_RING_CAPACITY: usize = 200;
pub const MAX_TRACKED_JOB_RINGS: usize = 128;
const FILE_CHANNEL_CAPACITY: usize = 4096;

/// Map numeric SABnzbd-compatible verbosity level (`0..=3`) to its canonical label.
pub fn log_level_name(level: u8) -> &'static str {
    match level {
        0 => "WARNING",
        1 => "INFO",
        2 => "DEBUG",
        _ => "TRACE",
    }
}

/// Convert a `tracing::Level` into `(numeric_level, level_name)` preserving SABnzbd's
/// `0 = ERROR/WARNING, 1 = INFO, 2 = DEBUG, 3 = TRACE` filter scale while distinguishing
/// `"ERROR"` from `"WARNING"` in rendered entries.
pub fn tracing_level_to_pair(level: &Level) -> (u8, &'static str) {
    match *level {
        Level::ERROR => (0, "ERROR"),
        Level::WARN => (0, "WARNING"),
        Level::INFO => (1, "INFO"),
        Level::DEBUG => (2, "DEBUG"),
        Level::TRACE => (3, "TRACE"),
    }
}

/// Build an [`EnvFilter`] for NZBrush crates at numeric level `0..=3`, keeping noisy
/// third-party crates (`hyper`, `h2`, `rustls`, `reqwest`, `tower`) at `warn`.
pub fn build_env_filter(level: u8) -> EnvFilter {
    let nz_level = match level {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };
    let spec = format!(
        "warn,nzbrush_core={nz_level},nzbrush_nntp={nz_level},nzbrush_engine={nz_level},nzbrush_api={nz_level},nzbrush_host={nz_level},nzbrush_cli={nz_level},nzbrush_ffi={nz_level}"
    );
    EnvFilter::new(spec)
}

/// Returns true when `RUST_LOG` carries explicit per-target directives (e.g. `nzbrush_nntp=trace`)
/// rather than a bare global level like `info`.
fn env_rust_log_has_custom_directives() -> Option<String> {
    let raw = std::env::var("RUST_LOG").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains('=') || trimmed.contains(',') {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Structured runtime log entry stored in memory and exposed by `get_logs`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeLogEntry {
    /// Unix timestamp in seconds (kept for UI/API compatibility).
    pub time: i64,
    /// Unix timestamp in milliseconds for sub-second ordering.
    #[serde(default)]
    pub time_ms: i64,
    /// Numeric filter level (`0 = ERROR/WARNING`, `1 = INFO`, `2 = DEBUG`, `3 = TRACE`).
    pub level: u8,
    /// Rendered severity (`"ERROR"`, `"WARNING"`, `"INFO"`, `"DEBUG"`, `"TRACE"`).
    pub level_name: String,
    /// Subsystem/component label (`"nntp"`, `"download"`, `"postproc"`, `"par2"`, ...).
    pub component: String,
    /// Associated job ID when logged inside or annotated with a job context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nzo_id: Option<String>,
    /// Associated NNTP server display/config name, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// Centrally redacted log message.
    pub message: String,
}

/// Filter parameters for querying [`LogRing`].
#[derive(Debug, Clone)]
pub struct LogQuery {
    pub max_level: u8,
    pub limit: usize,
    pub component: Option<String>,
    pub nzo_id: Option<String>,
    pub search: Option<String>,
}

impl Default for LogQuery {
    fn default() -> Self {
        Self {
            max_level: 1,
            limit: 100,
            component: None,
            nzo_id: None,
            search: None,
        }
    }
}

/// Bounded in-memory log buffer maintaining both a global ring and per-`nzo_id` job rings.
#[derive(Debug)]
pub struct LogRing {
    global_cap: usize,
    per_job_cap: usize,
    max_jobs: usize,
    global: VecDeque<RuntimeLogEntry>,
    per_job: HashMap<String, VecDeque<RuntimeLogEntry>>,
    job_lru: VecDeque<String>,
}

impl Default for LogRing {
    fn default() -> Self {
        Self::new(
            GLOBAL_RING_CAPACITY,
            PER_JOB_RING_CAPACITY,
            MAX_TRACKED_JOB_RINGS,
        )
    }
}

impl LogRing {
    pub fn new(global_cap: usize, per_job_cap: usize, max_jobs: usize) -> Self {
        let global_cap = global_cap.max(1);
        let per_job_cap = per_job_cap.max(1);
        let max_jobs = max_jobs.max(1);
        Self {
            global_cap,
            per_job_cap,
            max_jobs,
            global: VecDeque::with_capacity(global_cap.min(512)),
            per_job: HashMap::new(),
            job_lru: VecDeque::new(),
        }
    }

    pub fn push(&mut self, entry: RuntimeLogEntry) {
        if let Some(ref nzo_id) = entry.nzo_id {
            if !nzo_id.is_empty() {
                if self.per_job.contains_key(nzo_id) {
                    if let Some(pos) = self.job_lru.iter().position(|k| k == nzo_id) {
                        self.job_lru.remove(pos);
                    }
                    self.job_lru.push_back(nzo_id.clone());
                } else {
                    while self.per_job.len() >= self.max_jobs {
                        if let Some(oldest) = self.job_lru.pop_front() {
                            self.per_job.remove(&oldest);
                        } else {
                            break;
                        }
                    }
                    self.job_lru.push_back(nzo_id.clone());
                }
                let q = self
                    .per_job
                    .entry(nzo_id.clone())
                    .or_insert_with(|| VecDeque::with_capacity(self.per_job_cap.min(64)));
                if q.len() >= self.per_job_cap {
                    q.pop_front();
                }
                q.push_back(entry.clone());
            }
        }
        if self.global.len() >= self.global_cap {
            self.global.pop_front();
        }
        self.global.push_back(entry);
    }

    /// Query matching entries newest-first.
    pub fn query(&self, q: &LogQuery) -> Vec<RuntimeLogEntry> {
        let max_items = q.limit.clamp(1, self.global_cap);
        let comp_filter = q
            .component
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let search_lower = q
            .search
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());

        let source: Option<&VecDeque<RuntimeLogEntry>> =
            match q.nzo_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(id) => self.per_job.get(id),
                None => Some(&self.global),
            };
        let Some(ring) = source else {
            return Vec::new();
        };

        ring.iter()
            .rev()
            .filter(|e| e.level <= q.max_level)
            .filter(|e| {
                comp_filter
                    .map(|c| e.component.eq_ignore_ascii_case(c))
                    .unwrap_or(true)
            })
            .filter(|e| {
                let Some(ref needle) = search_lower else {
                    return true;
                };
                e.message.to_ascii_lowercase().contains(needle)
                    || e.component.to_ascii_lowercase().contains(needle)
                    || e.level_name.to_ascii_lowercase().contains(needle)
                    || e.nzo_id
                        .as_deref()
                        .is_some_and(|id| id.to_ascii_lowercase().contains(needle))
                    || e.server
                        .as_deref()
                        .is_some_and(|s| s.to_ascii_lowercase().contains(needle))
            })
            .take(max_items)
            .cloned()
            .collect()
    }
}

/// Centrally scrub secrets from any log text before writing to stderr, file, or memory.
///
/// Redacts:
/// - URL embedded credentials and sensitive query params (via [`redact_urls_in_text`]),
/// - SABnzbd/NZBrush braced passwords `{{password}}` -> `{{**********}}`,
/// - NNTP `AUTHINFO PASS <secret>` commands (case-insensitive),
/// - HTTP `Authorization: Bearer <token>` and `Authorization: Basic <token>` headers,
/// - secret key/value pairs (`=` or `:` with optional whitespace, JSON quotes, or Rust `Debug`
///   `Some("...")` wrappers) for exact keys (`apikey`, `api_key`, `api-key`, `password`, `passwd`,
///   `token`, `secret`) and prefixed snake/kebab variants (`*_password`, `*-api-key`, etc.), while
///   preserving benign words (`pass=ok`, `bypass=true`, `compass=north`) and boolean/metadata
///   fields (`has_password=true`, `password_source=explicit`, `password_candidates=2`).
pub fn redact_log_message(text: &str) -> String {
    let url_redacted = redact_urls_in_text(text);
    let braced_redacted = redact_braced_passwords(&url_redacted);
    let auth_redacted = redact_authinfo_pass(&braced_redacted);
    let header_redacted = redact_authorization_headers(&auth_redacted);
    redact_kv_secrets(&header_redacted)
}

fn redact_braced_passwords(input: &str) -> String {
    if !input.contains("{{") {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'{' && bytes[i + 1] == b'{' {
            let content_start = i + 2;
            let mut j = content_start;
            while j < bytes.len() && bytes[j] != b'}' && bytes[j] != b'\r' && bytes[j] != b'\n' {
                j += 1;
            }
            if j > content_start && j + 1 < bytes.len() && bytes[j] == b'}' && bytes[j + 1] == b'}'
            {
                out.push_str("{{**********}}");
                i = j + 2;
                continue;
            }
            out.push_str("{{");
            i = content_start;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn redact_authinfo_pass(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    if !lower.contains("authinfo pass") {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let needle = "authinfo pass";
    while let Some(rel) = lower[i..].find(needle) {
        let start = i + rel;
        let after_kw = start + needle.len();
        out.push_str(&input[i..after_kw]);
        // Require at least one space/tab between `AUTHINFO PASS` and the secret value.
        let mut j = after_kw;
        while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
            out.push(bytes[j] as char);
            j += 1;
        }
        if j > after_kw && j < bytes.len() && bytes[j] != b'\r' && bytes[j] != b'\n' {
            let mut k = j;
            while k < bytes.len()
                && !matches!(
                    bytes[k],
                    b'\r' | b'\n' | b' ' | b'\t' | b'"' | b'\'' | b')' | b']' | b'}' | b',' | b';'
                )
            {
                k += 1;
            }
            out.push_str("**********");
            i = k;
        } else {
            i = j;
        }
    }
    out.push_str(&input[i..]);
    out
}

fn redact_authorization_headers(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    if !lower.contains("authorization") {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let lower_bytes = lower.as_bytes();
    let kw = b"authorization";
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if i + kw.len() <= bytes.len()
            && &lower_bytes[i..i + kw.len()] == kw
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let mut p = i + kw.len();
            if p < bytes.len() && (bytes[p] == b'"' || bytes[p] == b'\'') {
                p += 1;
            }
            while p < bytes.len() && (bytes[p] == b' ' || bytes[p] == b'\t') {
                p += 1;
            }
            if p < bytes.len() && (bytes[p] == b':' || bytes[p] == b'=') {
                p += 1;
                while p < bytes.len() && (bytes[p] == b' ' || bytes[p] == b'\t') {
                    p += 1;
                }
                if bytes[p..].starts_with(b"Some(") {
                    p += 5;
                    while p < bytes.len() && (bytes[p] == b' ' || bytes[p] == b'\t') {
                        p += 1;
                    }
                }
                let quote = if p < bytes.len() && (bytes[p] == b'"' || bytes[p] == b'\'') {
                    let q = bytes[p];
                    p += 1;
                    Some(q)
                } else {
                    None
                };
                while p < bytes.len() && (bytes[p] == b' ' || bytes[p] == b'\t') {
                    p += 1;
                }
                let scheme_len = if lower_bytes[p..].starts_with(b"bearer") {
                    Some(6)
                } else if lower_bytes[p..].starts_with(b"basic") {
                    Some(5)
                } else {
                    None
                };
                if let Some(slen) = scheme_len {
                    let after_scheme = p + slen;
                    let mut v_start = after_scheme;
                    while v_start < bytes.len()
                        && (bytes[v_start] == b' ' || bytes[v_start] == b'\t')
                    {
                        v_start += 1;
                    }
                    if v_start > after_scheme && v_start < bytes.len() {
                        let mut v_end = v_start;
                        if let Some(q) = quote {
                            while v_end < bytes.len()
                                && bytes[v_end] != q
                                && bytes[v_end] != b'\r'
                                && bytes[v_end] != b'\n'
                            {
                                if bytes[v_end] == b'\\'
                                    && v_end + 1 < bytes.len()
                                    && bytes[v_end + 1] != b'\r'
                                    && bytes[v_end + 1] != b'\n'
                                {
                                    v_end += 2;
                                } else {
                                    v_end += 1;
                                }
                            }
                        } else {
                            while v_end < bytes.len() && !is_kv_value_stop(bytes[v_end]) {
                                v_end += 1;
                            }
                        }
                        if v_end > v_start {
                            out.push_str(&input[i..v_start]);
                            out.push_str("**********");
                            i = v_end;
                            continue;
                        }
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_sensitive_kv_key(key_lower: &str) -> bool {
    let trimmed = key_lower.trim_start_matches('-');
    if trimmed.is_empty() {
        return false;
    }
    // Preserve boolean presence indicators (`has_password`, `has_header_password`,
    // `has_new_password`, `server_has_password`, etc.) as readable metadata.
    if trimmed.split(['_', '-']).any(|seg| seg == "has") {
        return false;
    }
    const EXACT: &[&str] = &[
        "apikey", "api_key", "api-key", "password", "passwd", "token", "secret",
    ];
    if EXACT.contains(&trimmed) {
        return true;
    }
    const SUFFIXES: &[&str] = &[
        "_password",
        "_passwd",
        "_apikey",
        "_api_key",
        "_token",
        "_secret",
        "-password",
        "-passwd",
        "-apikey",
        "-api-key",
        "-token",
        "-secret",
    ];
    SUFFIXES.iter().any(|suf| trimmed.ends_with(suf))
}

fn is_kv_value_stop(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'&' | b',' | b';' | b')' | b']' | b'}' | b'"' | b'\'' | b'>' | b'|'
        )
}

fn redact_kv_secrets(input: &str) -> String {
    if !input.contains('=') && !input.contains(':') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let key_match: Option<(usize, usize, usize)> = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            let k_start = i + 1;
            let mut k_end = k_start;
            while k_end < bytes.len() && is_key_byte(bytes[k_end]) {
                k_end += 1;
            }
            if k_end > k_start && k_end < bytes.len() && bytes[k_end] == q {
                Some((k_start, k_end, k_end + 1))
            } else {
                None
            }
        } else if is_key_byte(bytes[i]) && (i == 0 || !is_key_byte(bytes[i - 1])) {
            let k_start = i;
            let mut k_end = k_start;
            while k_end < bytes.len() && is_key_byte(bytes[k_end]) {
                k_end += 1;
            }
            Some((k_start, k_end, k_end))
        } else {
            None
        };

        if let Some((k_start, k_end, after_key)) = key_match {
            if is_sensitive_kv_key(&lower[k_start..k_end]) {
                let mut sep = after_key;
                while sep < bytes.len() && (bytes[sep] == b' ' || bytes[sep] == b'\t') {
                    sep += 1;
                }
                let is_sep = sep < bytes.len()
                    && (bytes[sep] == b'='
                        || (bytes[sep] == b':'
                            && !(sep + 1 < bytes.len() && bytes[sep + 1] == b':')));
                if is_sep {
                    let mut p = sep + 1;
                    while p < bytes.len() && (bytes[p] == b' ' || bytes[p] == b'\t') {
                        p += 1;
                    }
                    let in_some = if bytes[p..].starts_with(b"Some(") {
                        p += 5;
                        while p < bytes.len() && (bytes[p] == b' ' || bytes[p] == b'\t') {
                            p += 1;
                        }
                        true
                    } else {
                        false
                    };
                    let quote = if p < bytes.len() && (bytes[p] == b'"' || bytes[p] == b'\'') {
                        let q = bytes[p];
                        p += 1;
                        Some(q)
                    } else {
                        None
                    };
                    out.push_str(&input[i..p]);
                    let v_start = p;
                    let mut v_end = v_start;
                    if let Some(q) = quote {
                        while v_end < bytes.len()
                            && bytes[v_end] != q
                            && bytes[v_end] != b'\r'
                            && bytes[v_end] != b'\n'
                        {
                            if bytes[v_end] == b'\\'
                                && v_end + 1 < bytes.len()
                                && bytes[v_end + 1] != b'\r'
                                && bytes[v_end + 1] != b'\n'
                            {
                                v_end += 2;
                            } else {
                                v_end += 1;
                            }
                        }
                    } else {
                        while v_end < bytes.len() && !is_kv_value_stop(bytes[v_end]) {
                            v_end += 1;
                        }
                    }
                    if v_end > v_start {
                        out.push_str("**********");
                    }
                    if let Some(q) = quote {
                        if v_end < bytes.len() && bytes[v_end] == q {
                            out.push(q as char);
                            v_end += 1;
                        }
                    }
                    if in_some && v_end < bytes.len() && bytes[v_end] == b')' {
                        out.push(')');
                        v_end += 1;
                    }
                    i = v_end;
                    continue;
                }
            }
            if bytes[i] != b'"' && bytes[i] != b'\'' {
                out.push_str(&input[i..k_end]);
                i = k_end;
                continue;
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Settings for the size-rotating file sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSinkSettings {
    pub enabled: bool,
    pub log_dir: PathBuf,
    pub max_log_size: u64,
    pub log_backups: usize,
}

impl FileSinkSettings {
    pub fn from_config(cfg: &LoggingConfig, log_dir: PathBuf) -> Self {
        Self {
            enabled: cfg.log_to_file,
            log_dir,
            max_log_size: cfg.clamped_max_log_size(),
            log_backups: cfg.clamped_log_backups(),
        }
    }

    pub fn active_file_path(&self) -> PathBuf {
        self.log_dir.join(LOG_FILE_NAME)
    }
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

/// Synchronous size-rotating log file writer (`nzbrush.log`, `nzbrush.log.1`..`nzbrush.log.N`).
///
/// Guarantees total disk usage stays strictly bounded to `(log_backups + 1) * max_log_size`,
/// truncating any individual line that would exceed `max_log_size`.
pub struct RotatingFileWriter {
    settings: FileSinkSettings,
    file: Option<File>,
    current_size: u64,
    write_buf: Vec<u8>,
}

impl RotatingFileWriter {
    pub fn new(mut settings: FileSinkSettings) -> Self {
        settings.max_log_size = settings.max_log_size.max(256);
        let mut w = Self {
            settings,
            file: None,
            current_size: 0,
            write_buf: Vec::with_capacity(512),
        };
        if w.settings.enabled {
            let _ = w.prepare_dir_and_prune();
        }
        w
    }

    pub fn reconfigure(&mut self, mut next: FileSinkSettings) {
        next.max_log_size = next.max_log_size.max(256);
        let dir_changed = self.settings.log_dir != next.log_dir;
        let backups_reduced = next.log_backups < self.settings.log_backups;
        self.settings = next;
        if !self.settings.enabled || dir_changed {
            self.flush();
            self.file = None;
            self.current_size = 0;
        }
        if self.settings.enabled && (dir_changed || backups_reduced || self.file.is_none()) {
            let _ = self.prepare_dir_and_prune();
        }
    }

    fn prepare_dir_and_prune(&mut self) -> io::Result<()> {
        fs::create_dir_all(&self.settings.log_dir)?;
        self.prune_excess_backups();
        Ok(())
    }

    fn backup_path(&self, index: usize) -> PathBuf {
        self.settings
            .log_dir
            .join(format!("{LOG_FILE_NAME}.{index}"))
    }

    /// Delete any stale `nzbrush.log.<n>` where `n > log_backups` so reducing `log_backups`
    /// actually reclaims disk space.
    fn prune_excess_backups(&self) {
        let Ok(entries) = fs::read_dir(&self.settings.log_dir) else {
            return;
        };
        let prefix = format!("{LOG_FILE_NAME}.");
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let Some(suffix) = name_str.strip_prefix(&prefix) else {
                continue;
            };
            if let Ok(idx) = suffix.parse::<usize>() {
                if idx == 0 || idx > self.settings.log_backups {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }

    fn ensure_open(&mut self) -> io::Result<()> {
        #[cfg(unix)]
        if let Some(ref f) = self.file {
            let unlinked = f.metadata().map(|m| m.nlink() == 0).unwrap_or(false);
            if unlinked {
                self.file = None;
                self.current_size = 0;
            }
        }
        if self.file.is_some() {
            return Ok(());
        }
        fs::create_dir_all(&self.settings.log_dir)?;
        let active = self.settings.active_file_path();
        let file = OpenOptions::new().create(true).append(true).open(&active)?;
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        self.current_size = len;
        self.file = Some(file);
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        if let Some(mut f) = self.file.take() {
            let _ = f.flush();
        }
        let active = self.settings.active_file_path();
        if self.settings.log_backups == 0 {
            let file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&active)?;
            self.prune_excess_backups();
            self.current_size = file.metadata().map(|m| m.len()).unwrap_or(0);
            self.file = Some(file);
            return Ok(());
        }

        let oldest = self.backup_path(self.settings.log_backups);
        if oldest.exists() {
            let _ = fs::remove_file(&oldest);
        }
        for idx in (1..self.settings.log_backups).rev() {
            let src = self.backup_path(idx);
            if src.exists() {
                let dst = self.backup_path(idx + 1);
                let _ = fs::rename(&src, &dst);
            }
        }
        let rename_failed = match fs::rename(&active, self.backup_path(1)) {
            Ok(()) => false,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(_) => true,
        };
        self.prune_excess_backups();

        // If renaming the active file to `.1` failed (e.g. `.1` is a directory or locked),
        // fall back immediately to in-place truncation so the strict disk cap is never breached.
        let file = if rename_failed {
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&active)?
        } else {
            OpenOptions::new().create(true).append(true).open(&active)?
        };
        self.current_size = file.metadata().map(|m| m.len()).unwrap_or(0);
        self.file = Some(file);
        Ok(())
    }

    pub fn write_line(&mut self, line: &str) -> io::Result<()> {
        const TRUNC_SUFFIX: &str = "...[truncated]";

        if !self.settings.enabled {
            return Ok(());
        }
        self.ensure_open()?;

        let max_bytes = usize::try_from(self.settings.max_log_size).unwrap_or(usize::MAX);
        let max_content_bytes = max_bytes.saturating_sub(1);
        self.write_buf.clear();
        if line.len() <= max_content_bytes {
            self.write_buf.extend_from_slice(line.as_bytes());
        } else if max_content_bytes >= TRUNC_SUFFIX.len() {
            let cut = floor_char_boundary(line, max_content_bytes - TRUNC_SUFFIX.len());
            self.write_buf.extend_from_slice(&line.as_bytes()[..cut]);
            self.write_buf.extend_from_slice(TRUNC_SUFFIX.as_bytes());
        } else {
            let cut = floor_char_boundary(line, max_content_bytes);
            self.write_buf.extend_from_slice(&line.as_bytes()[..cut]);
        }
        self.write_buf.push(b'\n');

        let write_len = self.write_buf.len() as u64;
        if self.current_size > 0
            && self.current_size.saturating_add(write_len) > self.settings.max_log_size
        {
            self.rotate()?;
        }
        if let Some(ref mut f) = self.file {
            f.write_all(&self.write_buf)?;
            self.current_size = self.current_size.saturating_add(write_len);
        }
        if self.write_buf.capacity() > 64 * 1024 && self.write_buf.len() <= 4096 {
            self.write_buf.shrink_to(4096);
        }
        Ok(())
    }

    pub fn flush(&mut self) {
        if let Some(ref mut f) = self.file {
            let _ = f.flush();
        }
    }
}

enum FileLogCommand {
    Write(String),
    Reconfigure(FileSinkSettings),
    Flush(SyncSender<()>),
}

struct AsyncRotatingFileSink {
    tx: SyncSender<FileLogCommand>,
    dropped: Arc<AtomicU64>,
}

impl AsyncRotatingFileSink {
    fn spawn(initial: FileSinkSettings) -> Self {
        let (tx, rx) = mpsc::sync_channel::<FileLogCommand>(FILE_CHANNEL_CAPACITY);
        let dropped = Arc::new(AtomicU64::new(0));
        let _ = std::thread::Builder::new()
            .name("nzbrush-log-writer".into())
            .spawn(move || {
                let mut writer = RotatingFileWriter::new(initial);
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        FileLogCommand::Write(line) => {
                            let _ = writer.write_line(&line);
                        }
                        FileLogCommand::Reconfigure(next) => {
                            writer.reconfigure(next);
                        }
                        FileLogCommand::Flush(ack) => {
                            writer.flush();
                            let _ = ack.send(());
                        }
                    }
                    // Drain any immediately queued lines before flushing once per burst.
                    let mut flushed = false;
                    while let Ok(next_cmd) = rx.try_recv() {
                        match next_cmd {
                            FileLogCommand::Write(line) => {
                                let _ = writer.write_line(&line);
                            }
                            FileLogCommand::Reconfigure(next) => {
                                writer.reconfigure(next);
                            }
                            FileLogCommand::Flush(ack) => {
                                writer.flush();
                                flushed = true;
                                let _ = ack.send(());
                            }
                        }
                    }
                    if !flushed {
                        writer.flush();
                    }
                }
                writer.flush();
            });
        Self { tx, dropped }
    }

    fn write_line(&self, line: String) {
        let prior_dropped = self.dropped.load(Ordering::Relaxed);
        if prior_dropped > 0 {
            let note = format!(
                "{} WARNING [logging] Dropped {} log line(s) because file log writer queue was full",
                format_utc_timestamp(Timestamp::now()),
                prior_dropped
            );
            if self.tx.try_send(FileLogCommand::Write(note)).is_ok() {
                self.dropped.fetch_sub(prior_dropped, Ordering::Relaxed);
            }
        }
        if let Err(TrySendError::Full(_)) = self.tx.try_send(FileLogCommand::Write(line)) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn reconfigure(&self, settings: FileSinkSettings) {
        let _ = self.tx.send(FileLogCommand::Reconfigure(settings));
    }

    fn flush(&self) {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if self.tx.send(FileLogCommand::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv_timeout(std::time::Duration::from_secs(2));
        }
    }
}

fn format_utc_timestamp(ts: Timestamp) -> String {
    let dt = Offset::UTC.to_datetime(ts);
    let ms = dt.subsec_nanosecond() / 1_000_000;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        ms
    )
}

fn push_escaped_text_log_controls(out: &mut String, value: &str) {
    for ch in value.chars() {
        match ch {
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\x7f' => {
                let _ = fmt::Write::write_fmt(out, format_args!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
}

fn sanitize_log_metadata(value: String) -> String {
    if !value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return value;
    }
    let mut out = String::with_capacity(value.len());
    push_escaped_text_log_controls(&mut out, &value);
    out
}

/// Format a [`RuntimeLogEntry`] in either compact human-readable text or structured JSON.
pub fn format_log_entry(entry: &RuntimeLogEntry, format: LogFormat) -> String {
    let ts = Timestamp::from_millisecond(entry.time_ms)
        .unwrap_or_else(|_| Timestamp::from_second(entry.time).unwrap_or(Timestamp::UNIX_EPOCH));
    match format {
        LogFormat::Text => {
            let mut out = String::with_capacity(64 + entry.message.len());
            out.push_str(&format_utc_timestamp(ts));
            out.push(' ');
            let level_clean = if entry.level_name.bytes().any(|b| b < 0x20 || b == 0x7f) {
                let mut s = String::with_capacity(entry.level_name.len());
                push_escaped_text_log_controls(&mut s, &entry.level_name);
                s
            } else {
                entry.level_name.clone()
            };
            let _ = fmt::Write::write_fmt(&mut out, format_args!("{level_clean:<7}"));
            out.push_str(" [");
            push_escaped_text_log_controls(&mut out, &entry.component);
            out.push(']');
            if let Some(ref id) = entry.nzo_id {
                out.push_str(" nzo_id=");
                push_escaped_text_log_controls(&mut out, id);
            }
            if let Some(ref srv) = entry.server {
                out.push_str(" server=");
                push_escaped_text_log_controls(&mut out, srv);
            }
            if !entry.message.is_empty() {
                out.push(' ');
                push_escaped_text_log_controls(&mut out, &entry.message);
            }
            out
        }
        LogFormat::Json => {
            let mut map = serde_json::Map::new();
            map.insert("ts".into(), serde_json::Value::String(ts.to_string()));
            map.insert(
                "level".into(),
                serde_json::Value::String(entry.level_name.clone()),
            );
            map.insert(
                "component".into(),
                serde_json::Value::String(entry.component.clone()),
            );
            if let Some(ref id) = entry.nzo_id {
                map.insert("nzo_id".into(), serde_json::Value::String(id.clone()));
            }
            if let Some(ref srv) = entry.server {
                map.insert("server".into(), serde_json::Value::String(srv.clone()));
            }
            map.insert(
                "message".into(),
                serde_json::Value::String(entry.message.clone()),
            );
            serde_json::Value::Object(map).to_string()
        }
    }
}

fn component_from_target(target: &str) -> String {
    if target.starts_with("nzbrush_nntp") {
        return "nntp".into();
    }
    if target.starts_with("nzbrush_engine::postproc") {
        return "postproc".into();
    }
    if target.starts_with("nzbrush_engine::engine::download") {
        return "download".into();
    }
    if target.starts_with("nzbrush_engine::engine::ingest") {
        return "ingest".into();
    }
    if target.starts_with("nzbrush_engine::engine::pipeline") {
        return "pipeline".into();
    }
    if target.starts_with("nzbrush_engine::engine::checkpoint") {
        return "checkpoint".into();
    }
    if target.starts_with("nzbrush_engine::rss") {
        return "rss".into();
    }
    if target.starts_with("nzbrush_engine::scripts") {
        return "scripts".into();
    }
    if target.starts_with("nzbrush_engine::http_client") {
        return "http".into();
    }
    if target.starts_with("nzbrush_engine::watch") {
        return "watch".into();
    }
    if target.starts_with("nzbrush_engine") {
        return "engine".into();
    }
    if target.starts_with("nzbrush_core::par2") {
        return "par2".into();
    }
    if target.starts_with("nzbrush_core::archive") {
        return "unpack".into();
    }
    if target.starts_with("nzbrush_core::policy::category") {
        return "category".into();
    }
    if target.starts_with("nzbrush_core") {
        return "core".into();
    }
    if target.starts_with("nzbrush_api") {
        return "api".into();
    }
    if target.starts_with("nzbrush_host") {
        return "host".into();
    }
    if target.starts_with("nzbrush_cli") {
        return "cli".into();
    }
    if target.starts_with("nzbrush_ffi") {
        return "ffi".into();
    }
    target
        .rsplit("::")
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("app")
        .to_string()
}

#[derive(Default, Clone)]
struct SpanLogContext {
    component: Option<String>,
    nzo_id: Option<String>,
    server: Option<String>,
}

#[derive(Default)]
struct EventFieldVisitor {
    message: Option<String>,
    component: Option<String>,
    nzo_id: Option<String>,
    server: Option<String>,
    extras: Vec<(String, String)>,
}

impl EventFieldVisitor {
    fn record_val(&mut self, name: &str, value: String) {
        match name {
            "message" => self.message = Some(value),
            "component" => {
                if !value.trim().is_empty() {
                    self.component = Some(value);
                }
            }
            "nzo_id" => {
                if !value.trim().is_empty() {
                    self.nzo_id = Some(value);
                }
            }
            "server" => {
                if !value.trim().is_empty() {
                    self.server = Some(value);
                }
            }
            _ => self.extras.push((name.to_string(), value)),
        }
    }
}

impl Visit for EventFieldVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_val(field.name(), value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let rendered = format!("{value:?}");
        let cleaned = if rendered.starts_with('"') && rendered.ends_with('"') && rendered.len() >= 2
        {
            rendered[1..rendered.len() - 1].to_string()
        } else {
            rendered
        };
        self.record_val(field.name(), cleaned);
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.record_val(field.name(), value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.record_val(field.name(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.record_val(field.name(), value.to_string());
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.record_val(field.name(), format!("{value:.2}"));
    }
}

#[derive(Default)]
struct SpanContextVisitor {
    ctx: SpanLogContext,
}

impl Visit for SpanContextVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if value.trim().is_empty() {
            return;
        }
        match field.name() {
            "component" => self.ctx.component = Some(value.to_string()),
            "nzo_id" => self.ctx.nzo_id = Some(value.to_string()),
            "server" => self.ctx.server = Some(value.to_string()),
            _ => {}
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let rendered = format!("{value:?}");
        let cleaned = rendered.trim_matches('"').trim();
        if cleaned.is_empty() {
            return;
        }
        match field.name() {
            "component" => self.ctx.component = Some(cleaned.to_string()),
            "nzo_id" => self.ctx.nzo_id = Some(cleaned.to_string()),
            "server" => self.ctx.server = Some(cleaned.to_string()),
            _ => {}
        }
    }
}

struct NzbrushLogLayer {
    runtime: Arc<LoggingRuntime>,
}

impl<S> Layer<S> for NzbrushLogLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let mut visitor = SpanContextVisitor::default();
        attrs.record(&mut visitor);
        if visitor.ctx.component.is_some()
            || visitor.ctx.nzo_id.is_some()
            || visitor.ctx.server.is_some()
        {
            if let Some(span) = ctx.span(id) {
                span.extensions_mut().insert(visitor.ctx);
            }
        }
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        let mut visitor = SpanContextVisitor::default();
        values.record(&mut visitor);
        if let Some(span) = ctx.span(id) {
            let mut exts = span.extensions_mut();
            let entry = exts.get_mut::<SpanLogContext>();
            if let Some(existing) = entry {
                if visitor.ctx.component.is_some() {
                    existing.component = visitor.ctx.component;
                }
                if visitor.ctx.nzo_id.is_some() {
                    existing.nzo_id = visitor.ctx.nzo_id;
                }
                if visitor.ctx.server.is_some() {
                    existing.server = visitor.ctx.server;
                }
            } else if visitor.ctx.component.is_some()
                || visitor.ctx.nzo_id.is_some()
                || visitor.ctx.server.is_some()
            {
                exts.insert(visitor.ctx);
            }
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let meta = event.metadata();
        let (level, level_name) = tracing_level_to_pair(meta.level());
        let mut visitor = EventFieldVisitor::default();
        event.record(&mut visitor);

        // Inherit nzo_id / server / component from enclosing spans when not set on the event.
        if visitor.nzo_id.is_none() || visitor.server.is_none() || visitor.component.is_none() {
            if let Some(scope) = ctx.event_scope(event) {
                for span in scope {
                    if let Some(sc) = span.extensions().get::<SpanLogContext>() {
                        if visitor.nzo_id.is_none() {
                            visitor.nzo_id = sc.nzo_id.clone();
                        }
                        if visitor.server.is_none() {
                            visitor.server = sc.server.clone();
                        }
                        if visitor.component.is_none() {
                            visitor.component = sc.component.clone();
                        }
                    }
                    if visitor.nzo_id.is_some()
                        && visitor.server.is_some()
                        && visitor.component.is_some()
                    {
                        break;
                    }
                }
            }
        }

        let component = sanitize_log_metadata(
            visitor
                .component
                .unwrap_or_else(|| component_from_target(meta.target())),
        );
        let nzo_id = visitor.nzo_id.map(sanitize_log_metadata);
        let server = visitor.server.map(sanitize_log_metadata);
        let mut raw_msg = visitor.message.unwrap_or_default();
        if !visitor.extras.is_empty() {
            if !raw_msg.is_empty() {
                raw_msg.push(' ');
            }
            for (idx, (k, v)) in visitor.extras.into_iter().enumerate() {
                if idx > 0 {
                    raw_msg.push(' ');
                }
                raw_msg.push_str(&k);
                raw_msg.push('=');
                if !v.is_empty() && is_sensitive_kv_key(&k.to_ascii_lowercase()) {
                    raw_msg.push_str("**********");
                } else {
                    raw_msg.push_str(&v);
                }
            }
        }
        let message = redact_log_message(&raw_msg);
        let now = Timestamp::now();
        let entry = RuntimeLogEntry {
            time: now.as_second(),
            time_ms: now.as_millisecond(),
            level,
            level_name: level_name.to_string(),
            component,
            nzo_id,
            server,
            message,
        };
        self.runtime.ingest_entry(entry);
    }
}

/// Console stream target for the unified [`LoggingRuntime`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleSink {
    None,
    Stdout,
    Stderr,
}

impl ConsoleSink {
    fn encode(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Stdout => 1,
            Self::Stderr => 2,
        }
    }

    fn decode(raw: u8) -> Self {
        match raw {
            1 => Self::Stdout,
            2 => Self::Stderr,
            _ => Self::None,
        }
    }
}

/// Process-wide unified logging runtime backing console, rotating file output, and in-memory rings.
pub struct LoggingRuntime {
    level: AtomicU8,
    format: AtomicU8,
    console_sink: AtomicU8,
    file_enabled: AtomicBool,
    log_file_path: Mutex<PathBuf>,
    ring: Mutex<LogRing>,
    file_sink: AsyncRotatingFileSink,
    reload_handle: Mutex<Option<reload::Handle<EnvFilter, Registry>>>,
    custom_env_filter: Option<String>,
}

static GLOBAL_LOGGING: OnceLock<Arc<LoggingRuntime>> = OnceLock::new();

impl LoggingRuntime {
    fn encode_format(fmt: LogFormat) -> u8 {
        match fmt {
            LogFormat::Text => 0,
            LogFormat::Json => 1,
        }
    }

    fn decode_format(raw: u8) -> LogFormat {
        if raw == 1 {
            LogFormat::Json
        } else {
            LogFormat::Text
        }
    }

    fn ingest_entry(&self, entry: RuntimeLogEntry) {
        let fmt = Self::decode_format(self.format.load(Ordering::Relaxed));
        let formatted = format_log_entry(&entry, fmt);
        self.ring.lock().push(entry);
        match ConsoleSink::decode(self.console_sink.load(Ordering::Relaxed)) {
            ConsoleSink::Stdout => {
                let mut stdout = io::stdout().lock();
                let _ = writeln!(stdout, "{formatted}");
            }
            ConsoleSink::Stderr => {
                let mut stderr = io::stderr().lock();
                let _ = writeln!(stderr, "{formatted}");
            }
            ConsoleSink::None => {}
        }
        if self.file_enabled.load(Ordering::Relaxed) {
            self.file_sink.write_line(formatted);
        }
    }

    pub fn level(&self) -> u8 {
        self.level.load(Ordering::Relaxed)
    }

    pub fn log_to_file(&self) -> bool {
        self.file_enabled.load(Ordering::Relaxed)
    }

    pub fn log_file_path(&self) -> PathBuf {
        self.log_file_path.lock().clone()
    }

    pub fn output_mode_label(&self) -> String {
        let mut parts = Vec::new();
        match ConsoleSink::decode(self.console_sink.load(Ordering::Relaxed)) {
            ConsoleSink::Stdout => parts.push("stdout"),
            ConsoleSink::Stderr => parts.push("stderr"),
            ConsoleSink::None => {}
        }
        if self.file_enabled.load(Ordering::Relaxed) {
            parts.push("rotating file");
        }
        parts.push("in-memory ring buffer");
        parts.join(" + ")
    }

    /// Hot-reload runtime verbosity level (`0..=3`) across all sinks.
    pub fn set_level(&self, level: u8) {
        let clamped = level.min(3);
        self.level.store(clamped, Ordering::Relaxed);
        if let Some(ref handle) = *self.reload_handle.lock() {
            let _ = handle.reload(build_env_filter(clamped));
        }
    }

    /// Apply full [`LoggingConfig`] changes live (level, format, file rotation settings).
    ///
    /// When `respect_custom_env` is true (initial startup), an explicit per-target `RUST_LOG`
    /// directive (containing `=` or `,`) is preserved until runtime `set_level` is invoked.
    pub fn apply_config(&self, cfg: &LoggingConfig, log_dir: PathBuf, respect_custom_env: bool) {
        let clamped = cfg.clamped_log_level();
        self.level.store(clamped, Ordering::Relaxed);
        self.format
            .store(Self::encode_format(cfg.log_format), Ordering::Relaxed);
        self.file_enabled.store(cfg.log_to_file, Ordering::Relaxed);

        let sink_cfg = FileSinkSettings::from_config(cfg, log_dir);
        *self.log_file_path.lock() = sink_cfg.active_file_path();
        self.file_sink.reconfigure(sink_cfg);

        if let Some(ref handle) = *self.reload_handle.lock() {
            let filter = if respect_custom_env {
                self.custom_env_filter
                    .as_deref()
                    .and_then(|s| EnvFilter::try_new(s).ok())
                    .unwrap_or_else(|| build_env_filter(clamped))
            } else {
                build_env_filter(clamped)
            };
            let _ = handle.reload(filter);
        }
    }

    /// Query global or per-`nzo_id` in-memory logs newest-first.
    pub fn query_logs(&self, query: &LogQuery) -> Vec<RuntimeLogEntry> {
        self.ring.lock().query(query)
    }

    /// Synchronously flush pending lines in the rotating file writer.
    pub fn flush(&self) {
        self.file_sink.flush();
    }
}

/// Initialize (or reconfigure) the process-wide unified logging runtime.
///
/// Safe to call multiple times (e.g. FFI/CLI startup followed by `nzbrush-host::serve` config load
/// or restart). If already initialized, the existing console stream selection is preserved while
/// `[logging]` settings (level, format, file rotation) are applied.
pub fn init_global_logging(
    cfg: &LoggingConfig,
    log_dir: PathBuf,
    console: ConsoleSink,
    explicit_env_filter: Option<&str>,
) -> Arc<LoggingRuntime> {
    if let Some(existing) = GLOBAL_LOGGING.get() {
        existing.apply_config(cfg, log_dir, true);
        return Arc::clone(existing);
    }

    let custom_env = explicit_env_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(env_rust_log_has_custom_directives);
    let clamped = cfg.clamped_log_level();
    let initial_filter = custom_env
        .as_deref()
        .and_then(|s| EnvFilter::try_new(s).ok())
        .unwrap_or_else(|| build_env_filter(clamped));

    let sink_cfg = FileSinkSettings::from_config(cfg, log_dir);
    let active_path = sink_cfg.active_file_path();
    let file_sink = AsyncRotatingFileSink::spawn(sink_cfg);

    let runtime = Arc::new(LoggingRuntime {
        level: AtomicU8::new(clamped),
        format: AtomicU8::new(LoggingRuntime::encode_format(cfg.log_format)),
        console_sink: AtomicU8::new(console.encode()),
        file_enabled: AtomicBool::new(cfg.log_to_file),
        log_file_path: Mutex::new(active_path),
        ring: Mutex::new(LogRing::default()),
        file_sink,
        reload_handle: Mutex::new(None),
        custom_env_filter: custom_env,
    });

    let (filter_layer, reload_handle) = reload::Layer::new(initial_filter);
    *runtime.reload_handle.lock() = Some(reload_handle);

    let layer = NzbrushLogLayer {
        runtime: Arc::clone(&runtime),
    };
    let _ = tracing_subscriber::registry()
        .with(filter_layer)
        .with(layer)
        .try_init();

    let stored = GLOBAL_LOGGING.get_or_init(|| Arc::clone(&runtime));
    Arc::clone(stored)
}

/// Return the process-wide [`LoggingRuntime`] if [`init_global_logging`] has been called.
pub fn global_logging_runtime() -> Option<Arc<LoggingRuntime>> {
    GLOBAL_LOGGING.get().cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_log_message_scrubs_urls_authinfo_and_inline_secrets() {
        let sample =
            "Fetching https://alice:SuperSecret99@idx.example/api?t=get&apikey=MyApiKey123&id=42";
        let clean = redact_log_message(sample);
        assert!(!clean.contains("SuperSecret99"), "{clean}");
        assert!(!clean.contains("MyApiKey123"), "{clean}");
        assert!(clean.contains("apikey=**********"), "{clean}");

        let auth = "NNTP tx: AUTHINFO PASS Hunter2Secret! -> 281 ok";
        let clean_auth = redact_log_message(auth);
        assert!(!clean_auth.contains("Hunter2Secret"), "{clean_auth}");
        assert!(
            clean_auth.contains("AUTHINFO PASS **********"),
            "{clean_auth}"
        );

        let kv = "connect password=\"P@ss word!\" token=tok999 bypass=true compass=north";
        let clean_kv = redact_log_message(kv);
        assert!(!clean_kv.contains("P@ss word!"), "{clean_kv}");
        assert!(!clean_kv.contains("tok999"), "{clean_kv}");
        assert!(clean_kv.contains("password=\"**********\""), "{clean_kv}");
        assert!(clean_kv.contains("token=**********"), "{clean_kv}");
        assert!(
            clean_kv.contains("bypass=true") && clean_kv.contains("compass=north"),
            "non-secret identifiers must not be mangled: {clean_kv}"
        );
    }

    #[test]
    fn rotating_file_writer_enforces_size_and_backup_limits() {
        let dir = tempfile::tempdir().unwrap();
        let settings = FileSinkSettings {
            enabled: true,
            log_dir: dir.path().to_path_buf(),
            max_log_size: 300,
            log_backups: 3,
        };
        let mut writer = RotatingFileWriter::new(settings.clone());

        // Write 60 lines of ~60 bytes each (~3600 bytes >> 4 * 300B cap).
        for i in 0..60 {
            writer
                .write_line(&format!(
                    "2026-12-09 23:00:00.{i:03} INFO [test] synthetic-log-payload-{i:04}"
                ))
                .unwrap();
        }
        writer.flush();

        let active = dir.path().join(LOG_FILE_NAME);
        assert!(active.is_file());
        assert!(dir.path().join(format!("{LOG_FILE_NAME}.1")).is_file());
        assert!(dir.path().join(format!("{LOG_FILE_NAME}.2")).is_file());
        assert!(dir.path().join(format!("{LOG_FILE_NAME}.3")).is_file());
        assert!(
            !dir.path().join(format!("{LOG_FILE_NAME}.4")).exists(),
            "backups beyond log_backups=3 must never accumulate"
        );

        let total_bytes: u64 = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|e| e.metadata().unwrap().len())
            .sum();
        assert!(
            total_bytes <= (settings.log_backups as u64 + 1) * settings.max_log_size,
            "total log footprint {total_bytes} exceeded strict cap"
        );

        // Reducing log_backups from 3 to 1 prunes .2 and .3 immediately.
        writer.reconfigure(FileSinkSettings {
            enabled: true,
            log_dir: dir.path().to_path_buf(),
            max_log_size: 300,
            log_backups: 1,
        });
        assert!(dir.path().join(format!("{LOG_FILE_NAME}.1")).is_file());
        assert!(!dir.path().join(format!("{LOG_FILE_NAME}.2")).exists());
        assert!(!dir.path().join(format!("{LOG_FILE_NAME}.3")).exists());

        // Setting log_backups=0 truncates in-place and deletes all backups.
        writer.reconfigure(FileSinkSettings {
            enabled: true,
            log_dir: dir.path().to_path_buf(),
            max_log_size: 300,
            log_backups: 0,
        });
        for i in 0..20 {
            writer
                .write_line(&format!("truncate-only-line-{i:04}-padding-0123456789"))
                .unwrap();
        }
        writer.flush();
        assert!(!dir.path().join(format!("{LOG_FILE_NAME}.1")).exists());
        assert!(fs::metadata(&active).unwrap().len() <= 300);
    }

    #[test]
    fn log_ring_filters_global_and_per_job_and_evicts_oldest_jobs() {
        let mut ring = LogRing::new(10, 5, 2);
        let mk = |nzo: Option<&str>, comp: &str, lvl: u8, msg: &str| RuntimeLogEntry {
            time: 1_700_000_000,
            time_ms: 1_700_000_000_123,
            level: lvl,
            level_name: log_level_name(lvl).to_string(),
            component: comp.to_string(),
            nzo_id: nzo.map(String::from),
            server: None,
            message: msg.to_string(),
        };

        ring.push(mk(Some("job1"), "download", 1, "started job1"));
        ring.push(mk(Some("job1"), "par2", 2, "debug slice check"));
        ring.push(mk(Some("job2"), "unpack", 0, "rar failed"));
        // Push 12 noisy global messages to evict job1 from the 10-slot global ring, while
        // job1's dedicated per-job ring still retains its entries!
        for i in 0..12 {
            ring.push(mk(None, "rss", 1, &format!("poll tick {i}")));
        }

        let job1_logs = ring.query(&LogQuery {
            max_level: 2,
            limit: 50,
            nzo_id: Some("job1".into()),
            ..Default::default()
        });
        assert_eq!(job1_logs.len(), 2);
        assert_eq!(job1_logs[0].message, "debug slice check");
        assert_eq!(job1_logs[1].message, "started job1");

        // Component + search filter
        let par2_only = ring.query(&LogQuery {
            max_level: 2,
            limit: 50,
            nzo_id: Some("job1".into()),
            component: Some("PAR2".into()),
            search: Some("slice".into()),
        });
        assert_eq!(par2_only.len(), 1);

        // Pushing a 3rd distinct job evicts oldest job1 (max_jobs = 2).
        ring.push(mk(Some("job3"), "ingest", 1, "added job3"));
        assert!(ring
            .query(&LogQuery {
                max_level: 2,
                limit: 50,
                nzo_id: Some("job1".into()),
                ..Default::default()
            })
            .is_empty());
        assert_eq!(
            ring.query(&LogQuery {
                max_level: 2,
                limit: 50,
                nzo_id: Some("job2".into()),
                ..Default::default()
            })
            .len(),
            1
        );
    }

    #[test]
    fn format_log_entry_supports_text_and_json() {
        let entry = RuntimeLogEntry {
            time: 1_700_000_000,
            time_ms: 1_700_000_000_456,
            level: 1,
            level_name: "INFO".into(),
            component: "postproc".into(),
            nzo_id: Some("NZBrush_nzo_abc".into()),
            server: Some("primary".into()),
            message: "PAR2 verified".into(),
        };
        let text = format_log_entry(&entry, LogFormat::Text);
        assert!(
            text.contains("INFO    [postproc] nzo_id=NZBrush_nzo_abc server=primary PAR2 verified"),
            "{text}"
        );

        let json_str = format_log_entry(&entry, LogFormat::Json);
        let v: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(v["level"], "INFO");
        assert_eq!(v["component"], "postproc");
        assert_eq!(v["nzo_id"], "NZBrush_nzo_abc");
        assert_eq!(v["server"], "primary");
        assert_eq!(v["message"], "PAR2 verified");
    }

    #[test]
    fn logging_config_toml_round_trip_and_legacy_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = format!(
            "download_dir = {:?}\ncomplete_dir = {:?}\nadmin_dir = {:?}\n",
            dir.path().join("incomplete"),
            dir.path().join("complete"),
            dir.path().join("admin"),
        );
        let cfg: crate::config::Config = toml::from_str(&legacy).unwrap();
        assert_eq!(cfg.logging.log_level, LoggingConfig::DEFAULT_LOG_LEVEL);
        assert!(cfg.logging.log_to_file);
        assert_eq!(
            cfg.logging.max_log_size,
            LoggingConfig::DEFAULT_MAX_LOG_SIZE
        );
        assert_eq!(cfg.logging.log_backups, LoggingConfig::DEFAULT_LOG_BACKUPS);
        assert_eq!(cfg.logging.log_format, LogFormat::Text);
        assert!(!cfg.logging.api_logging);
        assert_eq!(
            cfg.effective_log_dir(),
            dir.path().join("admin").join("logs")
        );
        assert_eq!(
            cfg.log_file_path(),
            dir.path().join("admin").join("logs").join(LOG_FILE_NAME)
        );

        let mut custom = cfg;
        custom.logging.log_level = 2;
        custom.logging.log_to_file = true;
        custom.logging.max_log_size = 10 * 1024 * 1024;
        custom.logging.log_backups = 7;
        custom.logging.log_format = LogFormat::Json;
        custom.logging.api_logging = true;
        custom.logging.log_dir = Some(PathBuf::from("custom_logs"));
        let toml_path = dir.path().join("nzbrush.toml");
        custom.save_toml(&toml_path).unwrap();

        let reloaded = crate::config::Config::load_toml(&toml_path).unwrap();
        assert_eq!(reloaded.logging, custom.logging);
        assert_eq!(
            reloaded.effective_log_dir(),
            dir.path().join("admin").join("custom_logs")
        );
    }

    #[test]
    fn redact_log_message_braced_extended_kv_auth_and_zero_false_positives() {
        // Braced SABnzbd/NZBrush passwords
        let braced = "Downloading Release{{TopSecretPw42}}.nzb empty={{}} unclosed={{keep";
        let clean_braced = redact_log_message(braced);
        assert!(!clean_braced.contains("TopSecretPw42"), "{clean_braced}");
        assert!(
            clean_braced.contains("Release{{**********}}.nzb"),
            "{clean_braced}"
        );
        assert!(clean_braced.contains("empty={{}}"), "{clean_braced}");
        assert!(clean_braced.contains("unclosed={{keep"), "{clean_braced}");

        // Extended prefix snake/kebab keys, `=` and `:` separators, JSON quotes, Rust Debug `Some(...)`
        assert_eq!(
            redact_log_message(r#"password: "secret""#),
            r#"password: "**********""#
        );
        assert_eq!(
            redact_log_message(r#""password":"secret""#),
            r#""password":"**********""#
        );
        let secrets = concat!(
            r#"nzb_password=abc proxy_password=xyz x_api_key=k123 x-api-key: k456 "#,
            r#"auth_token=t789 client-secret=s000 nzb_password=true "#,
            r#"password: "dbg_pw" "password":"json_pw" "api_key": "json_key" "#,
            r#"password: Some("opt_pw") escaped_password: "p\"ss\\word" "#,
            r#"Authorization: Bearer eyJ123.abc.def authorization: basic dXNlcjpwYXNz== "#,
            r#""Authorization": "Bearer quoted_tok" Proxy-Authorization: Basic c2VjcmV0"#,
        );
        let clean = redact_log_message(secrets);
        for leaked in [
            "abc",
            "xyz",
            "k123",
            "k456",
            "t789",
            "s000",
            "dbg_pw",
            "json_pw",
            "json_key",
            "opt_pw",
            "p\\\"ss\\\\word",
            "eyJ123",
            "dXNlcjpwYXNz",
            "quoted_tok",
            "c2VjcmV0",
        ] {
            assert!(
                !clean.contains(leaked),
                "secret `{leaked}` leaked in: {clean}"
            );
        }
        assert!(clean.contains("nzb_password=**********"), "{clean}");
        assert!(clean.contains("proxy_password=**********"), "{clean}");
        assert!(clean.contains("x_api_key=**********"), "{clean}");
        assert!(clean.contains("x-api-key: **********"), "{clean}");
        assert!(clean.contains("auth_token=**********"), "{clean}");
        assert!(clean.contains("client-secret=**********"), "{clean}");
        assert!(clean.contains("password: \"**********\""), "{clean}");
        assert!(clean.contains("\"password\":\"**********\""), "{clean}");
        assert!(clean.contains("\"api_key\": \"**********\""), "{clean}");
        assert!(clean.contains("password: Some(\"**********\")"), "{clean}");
        assert!(
            clean.contains("escaped_password: \"**********\""),
            "{clean}"
        );
        assert!(
            clean.contains("Authorization: Bearer **********"),
            "{clean}"
        );
        assert!(clean.contains("authorization: basic **********"), "{clean}");
        assert!(
            clean.contains("\"Authorization\": \"Bearer **********\""),
            "{clean}"
        );
        assert!(
            clean.contains("Proxy-Authorization: Basic **********"),
            "{clean}"
        );
        // `nzb_password=true` must still be redacted (only `has_*` boolean metadata is exempt).
        assert!(!clean.contains("nzb_password=true"), "{clean}");

        // Zero false positives on ordinary words, boolean presence flags, metadata fields, and Rust paths
        let benign = concat!(
            "pass=ok pass=true bypass=true compass=north ",
            "has_password=true has_header_password=false has_new_password=true ",
            "password_source=explicit password_candidates=2 password_updated=true ",
            "module=crate::password::validate",
        );
        assert_eq!(redact_log_message(benign), benign);
    }

    #[test]
    fn format_log_entry_and_layer_prevent_newline_and_control_injection() {
        let entry = RuntimeLogEntry {
            time: 1_700_000_000,
            time_ms: 1_700_000_000_456,
            level: 1,
            level_name: "INFO".into(),
            component: "post\nproc".into(),
            nzo_id: Some("job_1\r\nFAKE".into()),
            server: Some("srv\t1\x1b[31m".into()),
            message: "line1\n2026-12-09T00:00:00.000Z ERROR [fake] spoof\r\0\x7fend".into(),
        };
        let text = format_log_entry(&entry, LogFormat::Text);
        assert!(
            !text.contains('\n'),
            "text log must be single line: {text:?}"
        );
        assert!(!text.contains('\r'), "text log must escape CR: {text:?}");
        assert!(
            !text.bytes().any(|b| b < 0x20 || b == 0x7f),
            "text log must escape all ASCII control chars: {text:?}"
        );
        assert!(text.contains("[post\\nproc]"), "{text}");
        assert!(text.contains("nzo_id=job_1\\r\\nFAKE"), "{text}");
        assert!(text.contains("server=srv\\t1\\x1b[31m"), "{text}");
        assert!(
            text.contains("line1\\n2026-12-09T00:00:00.000Z ERROR [fake] spoof\\r\\x00\\x7fend"),
            "{text}"
        );

        // Verify NzbrushLogLayer::on_event sanitizes metadata and redacts secrets in tracing events.
        let dir = tempfile::tempdir().unwrap();
        let cfg = LoggingConfig {
            log_to_file: false,
            ..LoggingConfig::default()
        };
        let runtime = Arc::new(LoggingRuntime {
            level: AtomicU8::new(3),
            format: AtomicU8::new(LoggingRuntime::encode_format(LogFormat::Text)),
            console_sink: AtomicU8::new(ConsoleSink::None.encode()),
            file_enabled: AtomicBool::new(false),
            log_file_path: Mutex::new(dir.path().join(LOG_FILE_NAME)),
            ring: Mutex::new(LogRing::default()),
            file_sink: AsyncRotatingFileSink::spawn(FileSinkSettings::from_config(
                &cfg,
                dir.path().to_path_buf(),
            )),
            reload_handle: Mutex::new(None),
            custom_env_filter: None,
        });
        let subscriber = tracing_subscriber::registry().with(NzbrushLogLayer {
            runtime: Arc::clone(&runtime),
        });
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(
                component = "api\ninjected",
                nzo_id = "nzo\r\n1",
                server = "srv\n2",
                nzb_password = "my secret pw",
                has_password = true,
                "handled {}",
                "job{{BracedPw99}}"
            );
        });
        let logs = runtime.query_logs(&LogQuery {
            max_level: 3,
            limit: 10,
            ..Default::default()
        });
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].component, "api\\ninjected");
        assert_eq!(logs[0].nzo_id.as_deref(), Some("nzo\\r\\n1"));
        assert_eq!(logs[0].server.as_deref(), Some("srv\\n2"));
        assert!(
            !logs[0].message.contains("my secret pw"),
            "{}",
            logs[0].message
        );
        assert!(
            !logs[0].message.contains("BracedPw99"),
            "{}",
            logs[0].message
        );
        assert!(
            logs[0].message.contains("nzb_password=**********"),
            "{}",
            logs[0].message
        );
        assert!(
            logs[0].message.contains("has_password=true"),
            "{}",
            logs[0].message
        );
        assert!(
            logs[0].message.contains("job{{**********}}"),
            "{}",
            logs[0].message
        );
    }

    #[test]
    fn rotating_file_writer_enforces_cap_when_rename_fails() {
        let dir = tempfile::tempdir().unwrap();
        // Pre-create a non-empty directory at `nzbrush.log.1` so `fs::rename` fails.
        let blocker_dir = dir.path().join(format!("{LOG_FILE_NAME}.1"));
        fs::create_dir(&blocker_dir).unwrap();
        fs::write(blocker_dir.join("keep"), b"blocker").unwrap();

        let mut writer = RotatingFileWriter::new(FileSinkSettings {
            enabled: true,
            log_dir: dir.path().to_path_buf(),
            max_log_size: 256,
            log_backups: 1,
        });

        let payload = "x".repeat(100);
        for i in 0..200 {
            writer
                .write_line(&format!("{i:03}-{payload}")[..100])
                .unwrap();
        }
        writer.flush();

        let active = dir.path().join(LOG_FILE_NAME);
        let active_len = fs::metadata(&active).unwrap().len();
        assert!(
            active_len <= 256,
            "active log file grew to {active_len} bytes (> 256) when rename failed"
        );
        assert!(
            active_len > 0,
            "active log file should still retain recent lines"
        );
    }

    #[test]
    fn rotating_file_writer_truncates_oversized_lines_within_strict_disk_cap() {
        let dir = tempfile::tempdir().unwrap();
        let settings = FileSinkSettings {
            enabled: true,
            log_dir: dir.path().to_path_buf(),
            max_log_size: 256,
            log_backups: 2,
        };
        let mut writer = RotatingFileWriter::new(settings.clone());

        let giant_ascii = "A".repeat(10 * 1024);
        for _ in 0..5 {
            writer.write_line(&giant_ascii).unwrap();
        }
        // Also verify multi-byte UTF-8 truncation lands on a valid char boundary.
        let giant_utf8 = "🦀".repeat(2500);
        writer.write_line(&giant_utf8).unwrap();
        writer.flush();

        let mut total_bytes = 0u64;
        for entry in fs::read_dir(dir.path()).unwrap().flatten() {
            let len = entry.metadata().unwrap().len();
            assert!(
                len <= settings.max_log_size,
                "file {:?} length {len} exceeded max_log_size {}",
                entry.path(),
                settings.max_log_size
            );
            let content = fs::read_to_string(entry.path())
                .expect("truncated log file must remain valid UTF-8");
            assert!(
                content.contains("...[truncated]\n"),
                "expected truncation marker in {:?}",
                entry.path()
            );
            total_bytes += len;
        }
        let strict_cap = (settings.log_backups as u64 + 1) * settings.max_log_size;
        assert!(
            total_bytes <= strict_cap,
            "total directory bytes {total_bytes} exceeded strict cap {strict_cap}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rotating_file_writer_recovers_after_external_unlink() {
        let dir = tempfile::tempdir().unwrap();
        let mut writer = RotatingFileWriter::new(FileSinkSettings {
            enabled: true,
            log_dir: dir.path().to_path_buf(),
            max_log_size: 4096,
            log_backups: 2,
        });

        let active = dir.path().join(LOG_FILE_NAME);
        writer.write_line("before-external-delete").unwrap();
        writer.flush();
        assert!(fs::read_to_string(&active)
            .unwrap()
            .contains("before-external-delete"));

        fs::remove_file(&active).unwrap();
        assert!(!active.exists());

        writer.write_line("after-external-delete").unwrap();
        writer.flush();

        assert!(active.is_file(), "log file must be recreated after unlink");
        let after = fs::read_to_string(&active).unwrap();
        assert!(after.contains("after-external-delete"), "{after}");
        assert!(!after.contains("before-external-delete"), "{after}");
    }

    #[test]
    fn ensure_dirs_succeeds_even_when_custom_log_dir_is_unwritable() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = crate::config::Config::with_base_dir(dir.path());
        // Create a regular file where the custom log_dir parent lives so create_dir_all fails.
        let blocker_file = dir.path().join("not_a_dir");
        fs::write(&blocker_file, b"file").unwrap();
        cfg.logging.log_to_file = true;
        cfg.logging.log_dir = Some(blocker_file.join("logs"));

        cfg.ensure_dirs()
            .expect("unwritable custom log_dir must not abort ensure_dirs");
    }
}
