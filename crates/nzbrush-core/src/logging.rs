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
const UNWRITABLE_DIR_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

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
/// - URL embedded credentials, webhook/bot path tokens, and sensitive query params (via [`redact_urls_in_text`]),
/// - SABnzbd/NZBrush braced passwords `{{password}}` -> `{{**********}}` while preserving leading
///   filename category prefixes like `{{movies}}Release.2026.nzb`,
/// - NNTP `AUTHINFO PASS <secret>` commands (case-insensitive),
/// - HTTP `Authorization` / `Proxy-Authorization` (`Bearer`, `Basic`, `Token`, `Digest`, or raw)
///   and `Cookie` / `Set-Cookie` headers,
/// - CLI secret flags (`--password <val>`, `--pass <val>`, `--apikey <val>`, `--api-key <val>`,
///   `--token <val>`, `--secret <val>`),
/// - secret key/value pairs (`=` or `:` with optional whitespace, JSON quotes, Rust Debug escaped
///   JSON `\"key\":\"val\"`, or `Some("...")` wrappers) for exact keys (`apikey`, `api_key`,
///   `api-key`, `nzbkey`, `nzb_key`, `password`, `passwd`, `pass` when non-benign, `pw`, `pwd`,
///   `token`, `secret`, `session_key`, `cookie`, `set-cookie`, `authorization`, plus specific
///   `*_key` secret suffixes) while preserving benign status/boolean/metadata fields (`pass=ok`,
///   `no_password=true`, `has_password=true`, `active_split_key=...`, `password: invalid UTF-8 sequence`).
pub fn redact_log_message(text: &str) -> String {
    let url_redacted = redact_urls_in_text(text);
    let braced_redacted = redact_braced_passwords(&url_redacted);
    let auth_redacted = redact_authinfo_pass(&braced_redacted);
    redact_kv_secrets(&auth_redacted)
}

/// Redact SABnzbd/NZBrush braced passwords `{{password}}` -> `{{**********}}`, while preserving
/// leading SABnzbd filename category prefixes like `{{movies}}Release.2026.nzb` or
/// `{{tv}}Show{{RealPass}}.nzb` -> `{{tv}}Show{{**********}}.nzb`.
pub fn redact_braced_passwords(text: &str) -> String {
    if !text.contains("{{") {
        return text.to_string();
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'{' && bytes[i + 1] == b'{' {
            let content_start = i + 2;
            let mut j = content_start;
            while j < bytes.len() && bytes[j] != b'\r' && bytes[j] != b'\n' {
                if j + 1 < bytes.len() && bytes[j] == b'}' && bytes[j + 1] == b'}' {
                    break;
                }
                if j + 1 < bytes.len() && bytes[j] == b'{' && bytes[j + 1] == b'{' {
                    break;
                }
                j += 1;
            }
            if j > content_start && j + 1 < bytes.len() && bytes[j] == b'}' && bytes[j + 1] == b'}'
            {
                let after_close = j + 2;
                let inner = &text[content_start..j];
                let at_token_start = if i == 0 {
                    true
                } else {
                    text[..i].chars().next_back().is_some_and(|prev| {
                        prev.is_whitespace() || matches!(prev, '=' | '\'' | '"' | '/' | '\\' | ':')
                    })
                };
                let followed_by_title_char = text[after_close..]
                    .chars()
                    .next()
                    .is_some_and(|next| next.is_alphanumeric() || next == '_');
                let valid_category_inner = {
                    let count = inner.chars().count();
                    (1..=32).contains(&count)
                        && inner.chars().all(|c| {
                            !c.is_whitespace()
                                && !c.is_control()
                                && !matches!(c, '"' | '\'' | '/' | '\\' | '{' | '}')
                        })
                };

                if at_token_start && followed_by_title_char && valid_category_inner {
                    out.push_str(&text[i..after_close]);
                } else {
                    out.push_str("{{**********}}");
                }
                i = after_close;
                continue;
            }
            out.push_str("{{");
            i = content_start;
        } else {
            let ch = text[i..].chars().next().unwrap();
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SensitiveKeyKind {
    None,
    /// Bare `pass` key: redacted unless the value is a benign status/boolean (`0`/`1`/bool/status word).
    BarePass,
    /// Secret key with a boolean-status prefix (`has_`, `no_`, `wrong_`, etc.):
    /// exempt when the value is `true`/`false` (case-insensitive) or `"0"`/`"1"`.
    BooleanStatusPrefixed,
    /// Unconditionally sensitive secret key (subject only to unquoted colon-prose exemption).
    Secret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValueQuote {
    None,
    Single,
    Double,
    EscapedDouble,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SepKind {
    Equals,
    Colon,
    CliSpace,
}

const ESCAPED_QUOTE: &[u8] = br#"\""#;
const ESCAPED_INNER_QUOTE: &[u8] = br#"\\\""#;
const ESCAPED_FOUR_BS: &[u8] = br"\\\\";

fn is_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn has_boolean_status_prefix(trimmed: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "has_",
        "has-",
        "no_",
        "no-",
        "wrong_",
        "wrong-",
        "missing_",
        "missing-",
        "is_",
        "is-",
        "needs_",
        "needs-",
        "requires_",
        "requires-",
        "use_",
        "use-",
        "with_",
        "with-",
        "allow_",
        "allow-",
    ];
    PREFIXES.iter().any(|p| trimmed.starts_with(p))
        || trimmed.split(['_', '-']).any(|seg| seg == "has")
}

fn is_auth_header_key(trimmed: &str) -> bool {
    trimmed == "authorization"
        || trimmed.ends_with("_authorization")
        || trimmed.ends_with("-authorization")
}

fn is_cookie_header_key(trimmed: &str) -> bool {
    matches!(trimmed, "cookie" | "set-cookie" | "set_cookie")
        || trimmed.ends_with("_cookie")
        || trimmed.ends_with("-cookie")
}

fn classify_sensitive_kv_key(key_lower: &str) -> SensitiveKeyKind {
    let trimmed = key_lower.trim_start_matches('-');
    if trimmed.is_empty() {
        return SensitiveKeyKind::None;
    }
    if trimmed == "pass" {
        return SensitiveKeyKind::BarePass;
    }

    const EXACT: &[&str] = &[
        "apikey",
        "api_key",
        "api-key",
        "nzbkey",
        "nzb_key",
        "nzb-key",
        "password",
        "passwd",
        "pw",
        "pwd",
        "token",
        "secret",
        "cookie",
        "set-cookie",
        "set_cookie",
        "authorization",
        "proxy-authorization",
        "proxy_authorization",
        "secret_key",
        "secret-key",
        "private_key",
        "private-key",
        "access_key",
        "access-key",
        "auth_key",
        "auth-key",
        "signing_key",
        "signing-key",
        "encryption_key",
        "encryption-key",
        "sessionkey",
        "session_key",
        "session-key",
    ];
    const SUFFIXES: &[&str] = &[
        "_password",
        "-password",
        "_passwd",
        "-passwd",
        "_pw",
        "-pw",
        "_pwd",
        "-pwd",
        "_apikey",
        "-apikey",
        "_api_key",
        "-api-key",
        "_nzbkey",
        "-nzbkey",
        "_nzb_key",
        "-nzb-key",
        "_secret_key",
        "-secret-key",
        "_private_key",
        "-private-key",
        "_access_key",
        "-access-key",
        "_auth_key",
        "-auth-key",
        "_signing_key",
        "-signing-key",
        "_encryption_key",
        "-encryption-key",
        "_sessionkey",
        "-sessionkey",
        "_session_key",
        "-session-key",
        "_token",
        "-token",
        "_secret",
        "-secret",
        "_cookie",
        "-cookie",
        "_authorization",
        "-authorization",
    ];

    let matches_secret =
        EXACT.contains(&trimmed) || SUFFIXES.iter().any(|suf| trimmed.ends_with(suf));
    if !matches_secret {
        return SensitiveKeyKind::None;
    }
    if has_boolean_status_prefix(trimmed) {
        SensitiveKeyKind::BooleanStatusPrefixed
    } else {
        SensitiveKeyKind::Secret
    }
}

fn is_bool_flag_value(val: &str) -> bool {
    val.eq_ignore_ascii_case("true")
        || val.eq_ignore_ascii_case("false")
        || val == "0"
        || val == "1"
}

fn is_benign_pass_value(val: &str) -> bool {
    if val.is_empty() || val == "0" || val == "1" {
        return true;
    }
    matches!(
        val.to_ascii_lowercase().as_str(),
        "ok" | "true" | "false" | "passed" | "pass" | "yes" | "no" | "none"
    )
}

fn is_benign_cli_pass_value(val: &str) -> bool {
    if val.is_empty() || val == "0" || val == "1" {
        return true;
    }
    matches!(val.to_ascii_lowercase().as_str(), "ok" | "true" | "false")
}

fn is_colon_prose(token: &str, trailing: &str) -> bool {
    const PROSE_WORDS: &[&str] = &[
        "invalid",
        "missing",
        "required",
        "wrong",
        "failed",
        "empty",
        "none",
        "rejected",
        "expired",
        "unsupported",
        "unknown",
        "mismatch",
        "denied",
        "error",
        "ok",
        "true",
        "false",
        "not",
        "no",
        "unavailable",
    ];
    let lower = token.to_ascii_lowercase();
    if !PROSE_WORDS.contains(&lower.as_str()) {
        return false;
    }
    let bytes = trailing.as_bytes();
    let mut p = 0usize;
    while p < bytes.len() && (bytes[p] == b' ' || bytes[p] == b'\t') {
        p += 1;
    }
    p > 0 && p < bytes.len() && bytes[p] != b'\r' && bytes[p] != b'\n'
}

fn match_auth_scheme(lower_rem: &[u8]) -> Option<(usize, bool)> {
    let (slen, is_digest) = if lower_rem.starts_with(b"bearer") {
        (6, false)
    } else if lower_rem.starts_with(b"basic") || lower_rem.starts_with(b"token") {
        (5, false)
    } else if lower_rem.starts_with(b"digest") {
        (6, true)
    } else {
        return None;
    };
    if slen < lower_rem.len() && (lower_rem[slen] == b' ' || lower_rem[slen] == b'\t') {
        Some((slen, is_digest))
    } else {
        None
    }
}

fn should_redact_structured_field(key_lower: &str, value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    match classify_sensitive_kv_key(key_lower) {
        SensitiveKeyKind::None => false,
        SensitiveKeyKind::BarePass => !is_benign_pass_value(value),
        SensitiveKeyKind::BooleanStatusPrefixed => !is_bool_flag_value(value),
        SensitiveKeyKind::Secret => true,
    }
}

fn redact_structured_field_value(key_lower: &str, value: &str) -> String {
    let trimmed = key_lower.trim_start_matches('-');
    if is_auth_header_key(trimmed) {
        let lower_val = value.to_ascii_lowercase();
        if let Some((slen, _)) = match_auth_scheme(lower_val.as_bytes()) {
            let bytes = value.as_bytes();
            let mut cred_start = slen;
            while cred_start < bytes.len()
                && (bytes[cred_start] == b' ' || bytes[cred_start] == b'\t')
            {
                cred_start += 1;
            }
            if cred_start < bytes.len() {
                return format!("{}**********", &value[..cred_start]);
            }
        }
    }
    "**********".to_string()
}

fn is_kv_value_stop(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'&' | b',' | b';' | b')' | b']' | b'}' | b'"' | b'\'' | b'>' | b'|'
        )
}

fn is_cli_flag_non_value_start(b: u8) -> bool {
    matches!(
        b,
        b'\r' | b'\n' | b',' | b';' | b')' | b']' | b'}' | b'>' | b'|' | b'&'
    )
}

fn scan_quoted_value_end(bytes: &[u8], start: usize, quote: ValueQuote) -> usize {
    let mut p = start;
    match quote {
        ValueQuote::Single | ValueQuote::Double => {
            let q = if quote == ValueQuote::Double {
                b'"'
            } else {
                b'\''
            };
            while p < bytes.len() && bytes[p] != q && bytes[p] != b'\r' && bytes[p] != b'\n' {
                if bytes[p] == b'\\'
                    && p + 1 < bytes.len()
                    && bytes[p + 1] != b'\r'
                    && bytes[p + 1] != b'\n'
                {
                    p += 2;
                } else {
                    p += 1;
                }
            }
        }
        ValueQuote::EscapedDouble => {
            while p < bytes.len() && bytes[p] != b'\r' && bytes[p] != b'\n' {
                if bytes[p..].starts_with(ESCAPED_FOUR_BS)
                    || bytes[p..].starts_with(ESCAPED_INNER_QUOTE)
                {
                    p += 4;
                } else if bytes[p..].starts_with(ESCAPED_QUOTE) {
                    break;
                } else {
                    p += 1;
                }
            }
        }
        ValueQuote::None => {
            while p < bytes.len() && !is_kv_value_stop(bytes[p]) {
                p += 1;
            }
        }
    }
    p
}

fn scan_digest_param_end(bytes: &[u8], start: usize) -> (usize, bool) {
    let mut p = start;
    let mut saw_eq = false;
    while p < bytes.len() {
        let b = bytes[p];
        if b == b'=' {
            saw_eq = true;
            p += 1;
            if p < bytes.len() && (bytes[p] == b'"' || bytes[p] == b'\'') {
                let q = if bytes[p] == b'"' {
                    ValueQuote::Double
                } else {
                    ValueQuote::Single
                };
                p = scan_quoted_value_end(bytes, p + 1, q);
                if p < bytes.len()
                    && ((q == ValueQuote::Double && bytes[p] == b'"')
                        || (q == ValueQuote::Single && bytes[p] == b'\''))
                {
                    p += 1;
                }
            }
            continue;
        }
        if is_kv_value_stop(b) {
            break;
        }
        p += 1;
    }
    (p, saw_eq)
}

fn scan_digest_unquoted_end(bytes: &[u8], start: usize) -> usize {
    let (mut p, saw_eq) = scan_digest_param_end(bytes, start);
    if !saw_eq {
        return p;
    }
    while p < bytes.len() && bytes[p] == b',' {
        let mut next = p + 1;
        while next < bytes.len() && (bytes[next] == b' ' || bytes[next] == b'\t') {
            next += 1;
        }
        let mut k = next;
        while k < bytes.len() && is_key_byte(bytes[k]) {
            k += 1;
        }
        if k > next && k < bytes.len() && bytes[k] == b'=' {
            let (next_end, _) = scan_digest_param_end(bytes, next);
            p = next_end;
        } else {
            break;
        }
    }
    p
}

fn consume_closing_quote_and_some(
    out: &mut String,
    bytes: &[u8],
    mut pos: usize,
    quote: ValueQuote,
    in_some: bool,
) -> usize {
    match quote {
        ValueQuote::Double => {
            if pos < bytes.len() && bytes[pos] == b'"' {
                out.push('"');
                pos += 1;
            }
        }
        ValueQuote::Single => {
            if pos < bytes.len() && bytes[pos] == b'\'' {
                out.push('\'');
                pos += 1;
            }
        }
        ValueQuote::EscapedDouble => {
            if bytes[pos..].starts_with(ESCAPED_QUOTE) {
                out.push_str("\\\"");
                pos += 2;
            }
        }
        ValueQuote::None => {}
    }
    if in_some && pos < bytes.len() && bytes[pos] == b')' {
        out.push(')');
        pos += 1;
    }
    pos
}

fn redact_kv_secrets(input: &str) -> String {
    if !input.contains('=') && !input.contains(':') && !input.contains("--") {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let lower = input.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let key_match: Option<(usize, usize, usize, bool)> =
            if bytes[i..].starts_with(ESCAPED_QUOTE) {
                let k_start = i + 2;
                let mut k_end = k_start;
                while k_end < bytes.len() && is_key_byte(bytes[k_end]) {
                    k_end += 1;
                }
                if k_end > k_start && bytes[k_end..].starts_with(ESCAPED_QUOTE) {
                    Some((k_start, k_end, k_end + 2, true))
                } else {
                    None
                }
            } else if bytes[i] == b'"' || bytes[i] == b'\'' {
                let q = bytes[i];
                let k_start = i + 1;
                let mut k_end = k_start;
                while k_end < bytes.len() && is_key_byte(bytes[k_end]) {
                    k_end += 1;
                }
                if k_end > k_start && k_end < bytes.len() && bytes[k_end] == q {
                    Some((k_start, k_end, k_end + 1, true))
                } else {
                    None
                }
            } else if is_key_byte(bytes[i]) && (i == 0 || !is_key_byte(bytes[i - 1])) {
                let k_start = i;
                let mut k_end = k_start;
                while k_end < bytes.len() && is_key_byte(bytes[k_end]) {
                    k_end += 1;
                }
                Some((k_start, k_end, k_end, false))
            } else {
                None
            };

        if let Some((k_start, k_end, after_key, key_quoted)) = key_match {
            let key_lower = &lower[k_start..k_end];
            let kind = classify_sensitive_kv_key(key_lower);
            if kind != SensitiveKeyKind::None {
                let mut sep = after_key;
                while sep < bytes.len() && (bytes[sep] == b' ' || bytes[sep] == b'\t') {
                    sep += 1;
                }
                let sep_match = if sep < bytes.len() && bytes[sep] == b'=' {
                    Some((SepKind::Equals, sep + 1))
                } else if sep < bytes.len()
                    && bytes[sep] == b':'
                    && !(sep + 1 < bytes.len() && bytes[sep + 1] == b':')
                {
                    Some((SepKind::Colon, sep + 1))
                } else if !key_quoted
                    && matches!(kind, SensitiveKeyKind::Secret | SensitiveKeyKind::BarePass)
                    && bytes[k_start..k_end].starts_with(b"--")
                    && sep > after_key
                    && sep < bytes.len()
                    && !bytes[sep..].starts_with(b"--")
                    && !is_cli_flag_non_value_start(bytes[sep])
                {
                    Some((SepKind::CliSpace, sep))
                } else {
                    None
                };

                if let Some((sep_kind, val_scan_start)) = sep_match {
                    let mut p = val_scan_start;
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
                    let val_quote = if bytes[p..].starts_with(ESCAPED_QUOTE) {
                        p += 2;
                        ValueQuote::EscapedDouble
                    } else if p < bytes.len() && bytes[p] == b'"' {
                        p += 1;
                        ValueQuote::Double
                    } else if p < bytes.len() && bytes[p] == b'\'' {
                        p += 1;
                        ValueQuote::Single
                    } else {
                        ValueQuote::None
                    };

                    let trimmed_key = key_lower.trim_start_matches('-');
                    // Preserve HTTP `Authorization` / `Proxy-Authorization` auth scheme name
                    // (`Bearer`, `Basic`, `Token`, `Digest`) while redacting the credential.
                    if is_auth_header_key(trimmed_key) {
                        let mut scheme_pos = p;
                        while scheme_pos < bytes.len()
                            && (bytes[scheme_pos] == b' ' || bytes[scheme_pos] == b'\t')
                        {
                            scheme_pos += 1;
                        }
                        if let Some((slen, is_digest)) =
                            match_auth_scheme(&lower_bytes[scheme_pos..])
                        {
                            let mut cred_start = scheme_pos + slen;
                            while cred_start < bytes.len()
                                && (bytes[cred_start] == b' ' || bytes[cred_start] == b'\t')
                            {
                                cred_start += 1;
                            }
                            let cred_end = if val_quote == ValueQuote::None && is_digest {
                                scan_digest_unquoted_end(bytes, cred_start)
                            } else {
                                scan_quoted_value_end(bytes, cred_start, val_quote)
                            };
                            out.push_str(&input[i..cred_start]);
                            if cred_end > cred_start {
                                out.push_str("**********");
                            }
                            i = consume_closing_quote_and_some(
                                &mut out, bytes, cred_end, val_quote, in_some,
                            );
                            continue;
                        }
                    }

                    let v_start = p;
                    let mut v_end = scan_quoted_value_end(bytes, v_start, val_quote);
                    let initial_val = &input[v_start..v_end];

                    let exempt = v_end == v_start
                        || (kind == SensitiveKeyKind::BarePass
                            && if sep_kind == SepKind::CliSpace {
                                is_benign_cli_pass_value(initial_val)
                            } else {
                                is_benign_pass_value(initial_val)
                            })
                        || (kind == SensitiveKeyKind::BooleanStatusPrefixed
                            && is_bool_flag_value(initial_val))
                        || (!key_quoted
                            && sep_kind == SepKind::Colon
                            && !in_some
                            && val_quote == ValueQuote::None
                            && is_colon_prose(initial_val, &input[v_end..]));

                    if exempt {
                        out.push_str(&input[i..v_end]);
                        i = consume_closing_quote_and_some(
                            &mut out, bytes, v_end, val_quote, in_some,
                        );
                        continue;
                    }

                    // For unquoted HTTP `Cookie:` / `Set-Cookie:` headers, continue consuming
                    // semicolon-delimited cookie pairs/attributes belonging to the same header.
                    if val_quote == ValueQuote::None
                        && sep_kind == SepKind::Colon
                        && is_cookie_header_key(trimmed_key)
                    {
                        while v_end < bytes.len() && bytes[v_end] == b';' {
                            let mut next = v_end + 1;
                            while next < bytes.len()
                                && (bytes[next] == b' ' || bytes[next] == b'\t')
                            {
                                next += 1;
                            }
                            if next < bytes.len() && !is_kv_value_stop(bytes[next]) {
                                v_end = scan_quoted_value_end(bytes, next, ValueQuote::None);
                            } else {
                                break;
                            }
                        }
                    }

                    out.push_str(&input[i..v_start]);
                    out.push_str("**********");
                    i = consume_closing_quote_and_some(&mut out, bytes, v_end, val_quote, in_some);
                    continue;
                }
            }
            if !key_quoted {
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

fn format_dropped_lines_notice(prior_dropped: u64, format: LogFormat) -> String {
    let now = Timestamp::now();
    let note_entry = RuntimeLogEntry {
        time: now.as_second(),
        time_ms: now.as_millisecond(),
        level: 0,
        level_name: "WARNING".to_string(),
        component: "logging".to_string(),
        nzo_id: None,
        server: None,
        message: format!(
            "Dropped {prior_dropped} log line(s) because file log writer queue was full"
        ),
    };
    format_log_entry(&note_entry, format)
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

    fn write_line(&self, line: String, format: LogFormat) {
        let prior_dropped = self.dropped.load(Ordering::Relaxed);
        if prior_dropped > 0 {
            let note = format_dropped_lines_notice(prior_dropped, format);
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

fn is_unicode_log_control(c: char) -> bool {
    matches!(
        c,
        '\u{0080}'..='\u{009F}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

fn needs_text_log_escaping(c: char) -> bool {
    (c as u32) < 0x20 || c == '\x7f' || is_unicode_log_control(c)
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
            c if is_unicode_log_control(c) => {
                let _ = fmt::Write::write_fmt(out, format_args!("\\u{{{:04X}}}", c as u32));
            }
            c => out.push(c),
        }
    }
}

fn sanitize_log_metadata(value: String) -> String {
    if !value.chars().any(needs_text_log_escaping) {
        return value;
    }
    let mut out = String::with_capacity(value.len());
    push_escaped_text_log_controls(&mut out, &value);
    out
}

fn prev_char_boundary(s: &str, idx: usize) -> usize {
    if idx == 0 {
        return 0;
    }
    let mut i = idx.min(s.len()) - 1;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn json_string_inner_len(s: &str) -> usize {
    let mut len = 0usize;
    for ch in s.chars() {
        len += match ch {
            '"' | '\\' | '\x08' | '\x0c' | '\n' | '\r' | '\t' => 2,
            c if (c as u32) < 0x20 => 6,
            c => c.len_utf8(),
        };
    }
    len
}

fn truncate_str_for_json_budget(s: &str, max_encoded_bytes: usize) -> &str {
    if max_encoded_bytes == 0 || s.is_empty() {
        return "";
    }
    let initial = floor_char_boundary(s, max_encoded_bytes);
    if json_string_inner_len(&s[..initial]) <= max_encoded_bytes {
        return &s[..initial];
    }
    let mut used = 0usize;
    let mut cut = 0usize;
    for (idx, ch) in s[..initial].char_indices() {
        let ch_len = match ch {
            '"' | '\\' | '\x08' | '\x0c' | '\n' | '\r' | '\t' => 2,
            c if (c as u32) < 0x20 => 6,
            c => c.len_utf8(),
        };
        if used + ch_len > max_encoded_bytes {
            break;
        }
        used += ch_len;
        cut = idx + ch.len_utf8();
    }
    &s[..cut]
}

fn serialize_json_entry(
    ts_str: Option<&str>,
    level: &str,
    component: Option<&str>,
    nzo_id: Option<&str>,
    server: Option<&str>,
    message: &str,
    truncated: bool,
) -> String {
    let mut map = serde_json::Map::new();
    if let Some(ts) = ts_str {
        map.insert("ts".into(), serde_json::Value::String(ts.to_string()));
    }
    map.insert("level".into(), serde_json::Value::String(level.to_string()));
    if let Some(comp) = component {
        map.insert(
            "component".into(),
            serde_json::Value::String(comp.to_string()),
        );
    }
    if let Some(id) = nzo_id {
        map.insert("nzo_id".into(), serde_json::Value::String(id.to_string()));
    }
    if let Some(srv) = server {
        map.insert("server".into(), serde_json::Value::String(srv.to_string()));
    }
    map.insert(
        "message".into(),
        serde_json::Value::String(message.to_string()),
    );
    if truncated {
        map.insert("truncated".into(), serde_json::Value::Bool(true));
    }
    serde_json::Value::Object(map).to_string()
}

fn format_json_entry_with_budget(
    ts_str: Option<&str>,
    level: &str,
    component: Option<&str>,
    nzo_id: Option<&str>,
    server: Option<&str>,
    message: &str,
    max_json_bytes: usize,
) -> Option<String> {
    let skeleton = serialize_json_entry(ts_str, level, component, nzo_id, server, "", true);
    if skeleton.len() > max_json_bytes {
        return None;
    }
    let budget = max_json_bytes - skeleton.len();
    let mut cut = truncate_str_for_json_budget(message, budget).len();
    let mut candidate = serialize_json_entry(
        ts_str,
        level,
        component,
        nzo_id,
        server,
        &message[..cut],
        true,
    );
    while candidate.len() > max_json_bytes && cut > 0 {
        cut = prev_char_boundary(message, cut);
        candidate = serialize_json_entry(
            ts_str,
            level,
            component,
            nzo_id,
            server,
            &message[..cut],
            true,
        );
    }
    if candidate.len() <= max_json_bytes {
        Some(candidate)
    } else {
        Some(skeleton)
    }
}

/// Format a [`RuntimeLogEntry`] in either compact human-readable text or structured JSON.
pub fn format_log_entry(entry: &RuntimeLogEntry, format: LogFormat) -> String {
    format_log_entry_bounded(entry, format, None)
}

/// Format a [`RuntimeLogEntry`] in compact text or structured JSON, optionally bounding the
/// serialized JSON line (including its trailing `\n`) to `max_line_bytes` while keeping the output
/// strictly valid JSON with `"truncated": true`.
pub fn format_log_entry_bounded(
    entry: &RuntimeLogEntry,
    format: LogFormat,
    max_line_bytes: Option<usize>,
) -> String {
    let ts = Timestamp::from_millisecond(entry.time_ms)
        .unwrap_or_else(|_| Timestamp::from_second(entry.time).unwrap_or(Timestamp::UNIX_EPOCH));
    match format {
        LogFormat::Text => {
            let mut out = String::with_capacity(64 + entry.message.len());
            out.push_str(&format_utc_timestamp(ts));
            out.push(' ');
            let level_clean = if entry.level_name.chars().any(needs_text_log_escaping) {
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
            let ts_str = ts.to_string();
            let full = serialize_json_entry(
                Some(&ts_str),
                &entry.level_name,
                Some(&entry.component),
                entry.nzo_id.as_deref(),
                entry.server.as_deref(),
                &entry.message,
                false,
            );
            let Some(cap) = max_line_bytes.filter(|&c| c >= 64) else {
                return full;
            };
            let max_json_bytes = cap.saturating_sub(1);
            if full.len() <= max_json_bytes {
                return full;
            }
            if let Some(bounded) = format_json_entry_with_budget(
                Some(&ts_str),
                &entry.level_name,
                Some(&entry.component),
                entry.nzo_id.as_deref(),
                entry.server.as_deref(),
                &entry.message,
                max_json_bytes,
            ) {
                return bounded;
            }
            if let Some(bounded) = format_json_entry_with_budget(
                Some(&ts_str),
                &entry.level_name,
                Some(&entry.component),
                entry.nzo_id.as_deref(),
                None,
                &entry.message,
                max_json_bytes,
            ) {
                return bounded;
            }
            if let Some(bounded) = format_json_entry_with_budget(
                Some(&ts_str),
                &entry.level_name,
                Some(&entry.component),
                None,
                None,
                &entry.message,
                max_json_bytes,
            ) {
                return bounded;
            }
            if let Some(bounded) = format_json_entry_with_budget(
                Some(&ts_str),
                &entry.level_name,
                None,
                None,
                None,
                &entry.message,
                max_json_bytes,
            ) {
                return bounded;
            }
            format_json_entry_with_budget(
                None,
                &entry.level_name,
                None,
                None,
                None,
                &entry.message,
                max_json_bytes,
            )
            .unwrap_or_else(|| serialize_json_entry(None, "INFO", None, None, None, "", true))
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
                let k_lower = k.to_ascii_lowercase();
                if should_redact_structured_field(&k_lower, &v) {
                    raw_msg.push_str(&redact_structured_field_value(&k_lower, &v));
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

fn probe_log_dir_writable(log_dir: &std::path::Path) -> io::Result<()> {
    fs::create_dir_all(log_dir)?;
    let active = log_dir.join(LOG_FILE_NAME);
    let _ = OpenOptions::new().create(true).append(true).open(&active)?;
    Ok(())
}

/// Process-wide unified logging runtime backing console, rotating file output, and in-memory rings.
pub struct LoggingRuntime {
    level: AtomicU8,
    format: AtomicU8,
    console_sink: AtomicU8,
    file_enabled: AtomicBool,
    file_writable: AtomicBool,
    max_file_line_bytes: AtomicU64,
    log_dir: Mutex<PathBuf>,
    log_file_path: Mutex<PathBuf>,
    last_dir_probe: Mutex<Option<std::time::Instant>>,
    warned_unwritable_dir: Mutex<Option<PathBuf>>,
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

    fn write_entry_to_sinks(&self, entry: RuntimeLogEntry, write_to_file: bool) {
        let fmt = Self::decode_format(self.format.load(Ordering::Relaxed));
        let file_enabled = self.file_enabled.load(Ordering::Relaxed);
        let max_line_bytes =
            usize::try_from(self.max_file_line_bytes.load(Ordering::Relaxed)).unwrap_or(usize::MAX);
        let formatted =
            format_log_entry_bounded(&entry, fmt, file_enabled.then_some(max_line_bytes));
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
        if write_to_file {
            self.file_sink.write_line(formatted, fmt);
        }
    }

    fn maybe_recover_file_sink(&self, now: std::time::Instant) -> bool {
        if self.file_writable.load(Ordering::Relaxed) {
            return true;
        }
        {
            let mut last_probe = self.last_dir_probe.lock();
            if self.file_writable.load(Ordering::Relaxed) {
                return true;
            }
            if let Some(prev) = *last_probe {
                if now.saturating_duration_since(prev) < UNWRITABLE_DIR_RETRY_INTERVAL {
                    return false;
                }
            }
            *last_probe = Some(now);
        }
        if !self.file_enabled.load(Ordering::Relaxed) {
            return false;
        }
        let log_dir = self.log_dir.lock().clone();
        if probe_log_dir_writable(&log_dir).is_ok() {
            if !self.file_enabled.load(Ordering::Relaxed) || *self.log_dir.lock() != log_dir {
                return self.file_writable.load(Ordering::Relaxed);
            }
            let was_writable = self.file_writable.swap(true, Ordering::Relaxed);
            *self.warned_unwritable_dir.lock() = None;
            *self.last_dir_probe.lock() = None;
            if !was_writable && self.level.load(Ordering::Relaxed) >= 1 {
                let now_ts = Timestamp::now();
                self.write_entry_to_sinks(
                    RuntimeLogEntry {
                        time: now_ts.as_second(),
                        time_ms: now_ts.as_millisecond(),
                        level: 1,
                        level_name: "INFO".to_string(),
                        component: "logging".to_string(),
                        nzo_id: None,
                        server: None,
                        message:
                            "File logging directory is writable again; resumed rotating file output"
                                .to_string(),
                    },
                    true,
                );
            }
            return true;
        }
        false
    }

    #[cfg(test)]
    fn try_recover_file_sink_at(&self, now: std::time::Instant) -> bool {
        self.maybe_recover_file_sink(now)
    }

    fn ingest_entry(&self, entry: RuntimeLogEntry) {
        let file_enabled = self.file_enabled.load(Ordering::Relaxed);
        let write_to_file = file_enabled
            && (self.file_writable.load(Ordering::Relaxed)
                || self.maybe_recover_file_sink(std::time::Instant::now()));
        self.write_entry_to_sinks(entry, write_to_file);
    }

    fn maybe_warn_unwritable_log_dir(&self, log_dir: &std::path::Path, err: &io::Error) {
        {
            let mut warned = self.warned_unwritable_dir.lock();
            if warned.as_deref() == Some(log_dir) {
                return;
            }
            *warned = Some(log_dir.to_path_buf());
        }
        let now = Timestamp::now();
        let message = redact_log_message(&format!(
            "File logging directory is not writable; continuing with console and in-memory ring logs only log_dir={} error={err}",
            log_dir.display()
        ));
        self.write_entry_to_sinks(
            RuntimeLogEntry {
                time: now.as_second(),
                time_ms: now.as_millisecond(),
                level: 0,
                level_name: "WARNING".to_string(),
                component: "logging".to_string(),
                nzo_id: None,
                server: None,
                message,
            },
            false,
        );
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
            if self.file_writable.load(Ordering::Relaxed) {
                parts.push("rotating file");
            } else {
                parts.push("rotating file (unavailable)");
            }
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
        self.max_file_line_bytes
            .store(sink_cfg.max_log_size, Ordering::Relaxed);
        *self.log_dir.lock() = sink_cfg.log_dir.clone();
        *self.log_file_path.lock() = sink_cfg.active_file_path();

        let unwritable_err = if cfg.log_to_file {
            match probe_log_dir_writable(&sink_cfg.log_dir) {
                Ok(()) => {
                    self.file_writable.store(true, Ordering::Relaxed);
                    *self.warned_unwritable_dir.lock() = None;
                    *self.last_dir_probe.lock() = None;
                    None
                }
                Err(e) => {
                    self.file_writable.store(false, Ordering::Relaxed);
                    *self.last_dir_probe.lock() = Some(std::time::Instant::now());
                    Some((sink_cfg.log_dir.clone(), e))
                }
            }
        } else {
            self.file_writable.store(true, Ordering::Relaxed);
            *self.warned_unwritable_dir.lock() = None;
            *self.last_dir_probe.lock() = None;
            None
        };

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

        if let Some((bad_dir, err)) = unwritable_err {
            self.maybe_warn_unwritable_log_dir(&bad_dir, &err);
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
    let max_file_line_bytes = sink_cfg.max_log_size;
    let initial_log_dir = sink_cfg.log_dir.clone();
    let active_path = sink_cfg.active_file_path();
    let (file_writable, unwritable_err) = if cfg.log_to_file {
        match probe_log_dir_writable(&sink_cfg.log_dir) {
            Ok(()) => (true, None),
            Err(e) => (false, Some((sink_cfg.log_dir.clone(), e))),
        }
    } else {
        (true, None)
    };
    let file_sink = AsyncRotatingFileSink::spawn(sink_cfg);

    let runtime = Arc::new(LoggingRuntime {
        level: AtomicU8::new(clamped),
        format: AtomicU8::new(LoggingRuntime::encode_format(cfg.log_format)),
        console_sink: AtomicU8::new(console.encode()),
        file_enabled: AtomicBool::new(cfg.log_to_file),
        file_writable: AtomicBool::new(file_writable),
        max_file_line_bytes: AtomicU64::new(max_file_line_bytes),
        log_dir: Mutex::new(initial_log_dir),
        log_file_path: Mutex::new(active_path),
        last_dir_probe: Mutex::new((!file_writable).then(std::time::Instant::now)),
        warned_unwritable_dir: Mutex::new(None),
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
    if let Some((bad_dir, err)) = unwritable_err {
        stored.maybe_warn_unwritable_log_dir(&bad_dir, &err);
    }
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
            file_writable: AtomicBool::new(true),
            max_file_line_bytes: AtomicU64::new(cfg.clamped_max_log_size()),
            log_dir: Mutex::new(dir.path().to_path_buf()),
            log_file_path: Mutex::new(dir.path().join(LOG_FILE_NAME)),
            last_dir_probe: Mutex::new(None),
            warned_unwritable_dir: Mutex::new(None),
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

    #[test]
    fn redact_p3_3_and_p3_4_refined_keys_cli_escaped_json_and_false_positive_exemptions() {
        // Bare `pass=` preserves benign status/bool/numbers while redacting real secrets.
        let pass_sample =
            "pass=ok pass=true pass=false pass=1 pass=passed pass=none pass=MySecret99";
        let pass_clean = redact_log_message(pass_sample);
        assert!(pass_clean.contains("pass=ok"), "{pass_clean}");
        assert!(pass_clean.contains("pass=true"), "{pass_clean}");
        assert!(pass_clean.contains("pass=false"), "{pass_clean}");
        assert!(pass_clean.contains("pass=1"), "{pass_clean}");
        assert!(pass_clean.contains("pass=passed"), "{pass_clean}");
        assert!(pass_clean.contains("pass=none"), "{pass_clean}");
        assert!(!pass_clean.contains("MySecret99"), "{pass_clean}");
        assert!(pass_clean.contains("pass=**********"), "{pass_clean}");

        // Boolean-status prefixes preserve bool/digit metadata while still redacting real secrets.
        let bool_flags =
            "no_password=true wrong_password=true missing_token=true has_password=true \
                          is_secret=false needs_password=1 requires_token=0 use_password=false \
                          with_token=true allow_password=true no_password=MyActualSecret";
        let bool_clean = redact_log_message(bool_flags);
        for kept in [
            "no_password=true",
            "wrong_password=true",
            "missing_token=true",
            "has_password=true",
            "is_secret=false",
            "needs_password=1",
            "requires_token=0",
            "use_password=false",
            "with_token=true",
            "allow_password=true",
        ] {
            assert!(
                bool_clean.contains(kept),
                "expected boolean flag `{kept}` preserved in: {bool_clean}"
            );
        }
        assert!(!bool_clean.contains("MyActualSecret"), "{bool_clean}");
        assert!(
            bool_clean.contains("no_password=**********"),
            "{bool_clean}"
        );

        // Unquoted colon diagnostic prose is preserved, while unquoted secrets and quoted strings are redacted.
        assert_eq!(
            redact_log_message("password: invalid UTF-8 sequence"),
            "password: invalid UTF-8 sequence"
        );
        assert_eq!(
            redact_log_message("token: expired at 2026-12-09"),
            "token: expired at 2026-12-09"
        );
        assert_eq!(
            redact_log_message("password: MySecret99"),
            "password: **********"
        );
        assert_eq!(
            redact_log_message(r#"password: "invalid""#),
            r#"password: "**********""#
        );
        assert_eq!(
            redact_log_message("password: invalid for apikey=InlineSecret77"),
            "password: invalid for apikey=**********"
        );

        // Additional auth schemes, headers, secret keys, CLI flags, and Rust Debug escaped JSON.
        let extended = concat!(
            r#"Authorization: Token tok123 "#,
            r#"Authorization: Digest resp "#,
            r#"Authorization: Digest username="alice", realm="app", response="dig_secret" status=401 "#,
            r#"authorization=rawtok "#,
            r#"Cookie: session=sess_abc; csrf=csrf_xyz ok=1 "#,
            r#"Set-Cookie: sid=set_cookie_secret; HttpOnly; Path=/ "#,
            r#"nzbkey=abc nzb_key=nzk1 secret_key=xyz private_key=pk1 access_key=ak1 "#,
            r#"auth_key=auk1 signing_key=sk1 encryption_key=ek1 pw=pw1 pwd=pwd1 "#,
            r#"active_split_key=keep_split entry_key=keep_entry dedup_key=keep_dedup "#,
            r#"--password mypw --apikey cli_ak --api-key cli_ak2 --token cli_tok --secret cli_sec "#,
            r#"--password "cli spaced pw" --no-password release.nzb "#,
            r#"\"password\":\"escaped\" \"api_key\": \"esc_key\" \"password\":\"a\\\"b\\\\c\""#,
        );
        let ext_clean = redact_log_message(extended);
        for leaked in [
            "tok123",
            "resp",
            "dig_secret",
            "rawtok",
            "sess_abc",
            "csrf_xyz",
            "set_cookie_secret",
            "abc",
            "nzk1",
            "xyz",
            "pk1",
            "ak1",
            "auk1",
            "sk1",
            "ek1",
            "pw1",
            "pwd1",
            "mypw",
            "cli_ak",
            "cli_ak2",
            "cli_tok",
            "cli_sec",
            "cli spaced pw",
            "escaped",
            "esc_key",
            r#"a\\\"b\\\\c"#,
        ] {
            assert!(
                !ext_clean.contains(leaked),
                "secret `{leaked}` leaked in: {ext_clean}"
            );
        }
        assert!(
            ext_clean.contains("Authorization: Token **********"),
            "{ext_clean}"
        );
        assert!(
            ext_clean.contains("Authorization: Digest **********"),
            "{ext_clean}"
        );
        assert!(ext_clean.contains("status=401"), "{ext_clean}");
        assert!(
            ext_clean.contains("authorization=**********"),
            "{ext_clean}"
        );
        assert!(ext_clean.contains("Cookie: ********** ok=1"), "{ext_clean}");
        assert!(ext_clean.contains("Set-Cookie: **********"), "{ext_clean}");
        assert!(ext_clean.contains("nzbkey=**********"), "{ext_clean}");
        assert!(ext_clean.contains("secret_key=**********"), "{ext_clean}");
        assert!(
            ext_clean.contains("active_split_key=keep_split"),
            "{ext_clean}"
        );
        assert!(ext_clean.contains("entry_key=keep_entry"), "{ext_clean}");
        assert!(ext_clean.contains("dedup_key=keep_dedup"), "{ext_clean}");
        assert!(ext_clean.contains("--password **********"), "{ext_clean}");
        assert!(ext_clean.contains("--apikey **********"), "{ext_clean}");
        assert!(ext_clean.contains("--api-key **********"), "{ext_clean}");
        assert!(ext_clean.contains("--token **********"), "{ext_clean}");
        assert!(ext_clean.contains("--secret **********"), "{ext_clean}");
        assert!(
            ext_clean.contains("--password \"**********\""),
            "{ext_clean}"
        );
        assert!(
            ext_clean.contains("--no-password release.nzb"),
            "{ext_clean}"
        );
        assert!(
            ext_clean.contains(r#"\"password\":\"**********\""#),
            "{ext_clean}"
        );
        assert!(
            ext_clean.contains(r#"\"api_key\": \"**********\""#),
            "{ext_clean}"
        );

        // Standalone CLI flag input (no `=` or `:`) must not be skipped by fast path.
        assert_eq!(
            redact_log_message("--password mypw"),
            "--password **********"
        );
    }

    #[test]
    fn redact_braced_passwords_preserves_category_prefixes_and_redacts_passwords() {
        assert_eq!(
            redact_braced_passwords("{{movies}}Release.2026.nzb"),
            "{{movies}}Release.2026.nzb"
        );
        assert_eq!(
            redact_braced_passwords("{{movies}}Release{{TopSecret42}}.nzb"),
            "{{movies}}Release{{**********}}.nzb"
        );
        assert_eq!(
            redact_braced_passwords("{{tv}}Show{{RealPass}}.nzb"),
            "{{tv}}Show{{**********}}.nzb"
        );
        assert_eq!(
            redact_braced_passwords("{{OnlyPw}}.nzb"),
            "{{**********}}.nzb"
        );
        assert_eq!(redact_braced_passwords("{{OnlyPass}}"), "{{**********}}");
        assert_eq!(
            redact_braced_passwords("Movie{{pw}}.nzb"),
            "Movie{{**********}}.nzb"
        );
        assert_eq!(
            redact_braced_passwords("file=/watch/{{movies}}Release{{pw}}.nzb"),
            "file=/watch/{{movies}}Release{{**********}}.nzb"
        );
        // Invalid category contents (whitespace or >32 chars) must still be redacted.
        assert_eq!(
            redact_braced_passwords("{{has space}}Release.nzb"),
            "{{**********}}Release.nzb"
        );
        assert_eq!(
            redact_braced_passwords(
                "{{this_category_name_is_way_longer_than_32_characters}}Release.nzb"
            ),
            "{{**********}}Release.nzb"
        );
    }

    #[test]
    fn format_log_entry_bounded_truncates_oversized_json_as_valid_json() {
        let base_entry = RuntimeLogEntry {
            time: 1_700_000_000,
            time_ms: 1_700_000_000_456,
            level: 1,
            level_name: "INFO".into(),
            component: "postproc".into(),
            nzo_id: Some("NZBrush_nzo_json".into()),
            server: Some("primary".into()),
            message: format!(
                "{}{}{}",
                "A".repeat(300),
                "🦀\"\\\n\x01".repeat(80),
                "Z".repeat(300)
            ),
        };

        for cap in [256usize, 180, 128, 64] {
            let line = format_log_entry_bounded(&base_entry, LogFormat::Json, Some(cap));
            assert!(
                line.len() < cap,
                "bounded JSON len {} + 1 exceeded cap {cap}: {line}",
                line.len()
            );
            let parsed: serde_json::Value =
                serde_json::from_str(&line).expect("bounded JSON must parse cleanly");
            assert_eq!(
                parsed["truncated"],
                serde_json::Value::Bool(true),
                "expected truncated=true for cap {cap}: {line}"
            );
            assert!(parsed["message"].is_string(), "{line}");
        }

        // Verify LoggingRuntime::ingest_entry writes valid truncated JSON to disk without breaking mid-JSON.
        let dir = tempfile::tempdir().unwrap();
        let file_cap = 512u64;
        let runtime = LoggingRuntime {
            level: AtomicU8::new(1),
            format: AtomicU8::new(LoggingRuntime::encode_format(LogFormat::Json)),
            console_sink: AtomicU8::new(ConsoleSink::None.encode()),
            file_enabled: AtomicBool::new(true),
            file_writable: AtomicBool::new(true),
            max_file_line_bytes: AtomicU64::new(file_cap),
            log_dir: Mutex::new(dir.path().to_path_buf()),
            log_file_path: Mutex::new(dir.path().join(LOG_FILE_NAME)),
            last_dir_probe: Mutex::new(None),
            warned_unwritable_dir: Mutex::new(None),
            ring: Mutex::new(LogRing::default()),
            file_sink: AsyncRotatingFileSink::spawn(FileSinkSettings {
                enabled: true,
                log_dir: dir.path().to_path_buf(),
                max_log_size: file_cap,
                log_backups: 1,
            }),
            reload_handle: Mutex::new(None),
            custom_env_filter: None,
        };
        runtime.ingest_entry(base_entry.clone());
        runtime.flush();
        let on_disk = fs::read_to_string(dir.path().join(LOG_FILE_NAME)).unwrap();
        let disk_line = on_disk.lines().next().expect("expected json line on disk");
        assert!(disk_line.len() < file_cap as usize, "{disk_line}");
        let disk_json: serde_json::Value =
            serde_json::from_str(disk_line).expect("on-disk truncated line must be valid JSON");
        assert_eq!(disk_json["truncated"], serde_json::Value::Bool(true));

        // Normal-sized JSON lines must not gain a `truncated` field.
        let small = RuntimeLogEntry {
            message: "short ok".into(),
            ..base_entry
        };
        let small_line = format_log_entry_bounded(&small, LogFormat::Json, Some(512));
        let parsed_small: serde_json::Value = serde_json::from_str(&small_line).unwrap();
        assert!(parsed_small.get("truncated").is_none(), "{small_line}");
        assert_eq!(parsed_small["message"], "short ok");
    }

    #[test]
    fn format_log_entry_escapes_unicode_line_separators_c1_and_bidi_controls() {
        let entry = RuntimeLogEntry {
            time: 1_700_000_000,
            time_ms: 1_700_000_000_456,
            level: 1,
            level_name: "INFO".into(),
            component: "comp\u{0085}x".into(),
            nzo_id: Some("nzo\u{2028}y".into()),
            server: Some("srv\u{202E}z".into()),
            message: "a\u{0085}b\u{009B}31mc\u{2028}d\u{2029}e\u{202E}f\u{2066}g🦀".into(),
        };
        let text = format_log_entry(&entry, LogFormat::Text);
        for forbidden in [
            '\u{0085}', '\u{009B}', '\u{2028}', '\u{2029}', '\u{202E}', '\u{2066}',
        ] {
            assert!(
                !text.contains(forbidden),
                "raw unicode control U+{:04X} leaked into text log: {text:?}",
                forbidden as u32
            );
        }
        assert!(text.contains("[comp\\u{0085}x]"), "{text}");
        assert!(text.contains("nzo_id=nzo\\u{2028}y"), "{text}");
        assert!(text.contains("server=srv\\u{202E}z"), "{text}");
        assert!(
            text.contains("a\\u{0085}b\\u{009B}31mc\\u{2028}d\\u{2029}e\\u{202E}f\\u{2066}g🦀"),
            "{text}"
        );
        assert_eq!(
            sanitize_log_metadata("bad\u{202E}name".into()),
            "bad\\u{202E}name"
        );
    }

    #[test]
    fn unwritable_log_dir_emits_one_time_warning_and_updates_output_mode_label() {
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("blocker_file");
        fs::write(&blocker, b"not a directory").unwrap();
        let bad_dir = blocker.join("logs");

        let cfg = LoggingConfig {
            log_to_file: true,
            ..LoggingConfig::default()
        };
        let runtime = LoggingRuntime {
            level: AtomicU8::new(1),
            format: AtomicU8::new(LoggingRuntime::encode_format(LogFormat::Text)),
            console_sink: AtomicU8::new(ConsoleSink::None.encode()),
            file_enabled: AtomicBool::new(false),
            file_writable: AtomicBool::new(true),
            max_file_line_bytes: AtomicU64::new(cfg.clamped_max_log_size()),
            log_dir: Mutex::new(dir.path().to_path_buf()),
            log_file_path: Mutex::new(dir.path().join(LOG_FILE_NAME)),
            last_dir_probe: Mutex::new(None),
            warned_unwritable_dir: Mutex::new(None),
            ring: Mutex::new(LogRing::default()),
            file_sink: AsyncRotatingFileSink::spawn(FileSinkSettings::from_config(
                &LoggingConfig {
                    log_to_file: false,
                    ..LoggingConfig::default()
                },
                dir.path().to_path_buf(),
            )),
            reload_handle: Mutex::new(None),
            custom_env_filter: None,
        };

        runtime.apply_config(&cfg, bad_dir.clone(), false);
        assert!(
            runtime
                .output_mode_label()
                .contains("rotating file (unavailable)"),
            "expected unavailable label: {}",
            runtime.output_mode_label()
        );
        // Re-applying config with the same unwritable dir must not spam duplicate warnings.
        runtime.apply_config(&cfg, bad_dir, false);
        let warns = runtime.query_logs(&LogQuery {
            max_level: 1,
            limit: 20,
            component: Some("logging".into()),
            ..Default::default()
        });
        assert_eq!(warns.len(), 1, "expected exactly one warning: {warns:?}");
        assert_eq!(warns[0].level_name, "WARNING");
        assert!(
            warns[0]
                .message
                .contains("File logging directory is not writable"),
            "{}",
            warns[0].message
        );

        // Switching to a writable directory clears unavailable state.
        let good_dir = dir.path().join("good_logs");
        runtime.apply_config(&cfg, good_dir, false);
        assert!(
            runtime.output_mode_label().contains("rotating file")
                && !runtime.output_mode_label().contains("(unavailable)"),
            "expected healthy rotating file label: {}",
            runtime.output_mode_label()
        );
    }

    #[test]
    fn redact_webhook_and_apprise_url_path_tokens() {
        use crate::config::redact_url_secrets;

        // Telegram Bot API
        let tg =
            "https://api.telegram.org/bot123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11/sendMessage";
        assert_eq!(
            redact_url_secrets(tg),
            "https://api.telegram.org/bot**********/sendMessage"
        );
        assert_eq!(
            redact_url_secrets("https://api.telegram.org/file/bot987654:SecretTok99/doc.bin"),
            "https://api.telegram.org/file/bot**********/doc.bin"
        );

        // Discord webhooks (unversioned & versioned)
        assert_eq!(
            redact_url_secrets("https://discord.com/api/webhooks/123456789/SuperSecretDiscordTok"),
            "https://discord.com/api/webhooks/123456789/**********"
        );
        assert_eq!(
            redact_url_secrets(
                "https://discord.com/api/v10/webhooks/123456789/SuperSecretDiscordTok/slack?wait=true"
            ),
            "https://discord.com/api/v10/webhooks/123456789/**********/slack?wait=true"
        );

        // Slack webhooks
        assert_eq!(
            redact_url_secrets(
                "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"
            ),
            "https://hooks.slack.com/services/T00000000/B00000000/**********"
        );

        // Apprise schemes
        assert_eq!(
            redact_url_secrets("tgram://123456:AppriseSecret000/98765"),
            "tgram://**********/98765"
        );
        assert_eq!(
            redact_url_secrets("discord://123456789/AppriseDiscordSecret"),
            "discord://123456789/**********"
        );
        assert_eq!(
            redact_url_secrets("slack://T00000000/B00000000/AppriseSlackSecret"),
            "slack://**********/**********/**********"
        );
        assert_eq!(
            redact_url_secrets("gotify://push.example.com:8443/GotifyAppSecret"),
            "gotify://push.example.com:8443/**********"
        );

        // Benign non-webhook URLs remain untouched
        assert_eq!(
            redact_url_secrets("https://example.com/services/billing/books/list"),
            "https://example.com/services/billing/books/list"
        );
        assert_eq!(
            redact_url_secrets("https://example.com/bot/status"),
            "https://example.com/bot/status"
        );

        // Embedded webhook and Apprise URLs scrubbed by `redact_urls_in_text` and `redact_log_message`
        let log_line = "notify failed: https://api.telegram.org/bot123456:TgSecret77/sendMessage, \
                        https://discord.com/api/v10/webhooks/999/DiscSecret88, \
                        https://hooks.slack.com/services/T11111111/B22222222/SlackSecret99, \
                        tgram://777:AppriseTgSecret/42, discord://888/AppriseDiscSecret, \
                        slack://T1/B2/AppriseSlackTok, gotify://gotify.local/GotifyTok";
        let scrubbed = redact_urls_in_text(log_line);
        for secret in [
            "TgSecret77",
            "DiscSecret88",
            "SlackSecret99",
            "AppriseTgSecret",
            "AppriseDiscSecret",
            "AppriseSlackTok",
            "GotifyTok",
        ] {
            assert!(
                !scrubbed.contains(secret),
                "webhook/apprise secret `{secret}` leaked in: {scrubbed}"
            );
        }
        assert!(
            scrubbed.contains("https://api.telegram.org/bot**********/sendMessage,"),
            "{scrubbed}"
        );
        assert!(
            scrubbed.contains("https://discord.com/api/v10/webhooks/999/**********,"),
            "{scrubbed}"
        );
        assert!(
            scrubbed.contains("https://hooks.slack.com/services/T11111111/B22222222/**********,"),
            "{scrubbed}"
        );
        assert!(scrubbed.contains("tgram://**********/42,"), "{scrubbed}");
        assert!(scrubbed.contains("discord://888/**********,"), "{scrubbed}");
        assert!(
            scrubbed.contains("slack://**********/**********/**********,"),
            "{scrubbed}"
        );
        assert!(
            scrubbed.contains("gotify://gotify.local/**********"),
            "{scrubbed}"
        );
        assert_eq!(redact_log_message(log_line), scrubbed);
    }

    #[test]
    fn unwritable_log_dir_auto_recovers_after_retry_interval() {
        let dir = tempfile::tempdir().unwrap();
        let target_log_dir = dir.path().join("delayed_nas_logs");
        // Occupy `log_dir` with a regular file so initial probe fails.
        fs::write(&target_log_dir, b"blocking file").unwrap();

        let cfg = LoggingConfig {
            log_to_file: true,
            ..LoggingConfig::default()
        };
        let runtime = LoggingRuntime {
            level: AtomicU8::new(1),
            format: AtomicU8::new(LoggingRuntime::encode_format(LogFormat::Text)),
            console_sink: AtomicU8::new(ConsoleSink::None.encode()),
            file_enabled: AtomicBool::new(false),
            file_writable: AtomicBool::new(true),
            max_file_line_bytes: AtomicU64::new(cfg.clamped_max_log_size()),
            log_dir: Mutex::new(dir.path().to_path_buf()),
            log_file_path: Mutex::new(dir.path().join(LOG_FILE_NAME)),
            last_dir_probe: Mutex::new(None),
            warned_unwritable_dir: Mutex::new(None),
            ring: Mutex::new(LogRing::default()),
            file_sink: AsyncRotatingFileSink::spawn(FileSinkSettings::from_config(
                &LoggingConfig {
                    log_to_file: false,
                    ..LoggingConfig::default()
                },
                dir.path().to_path_buf(),
            )),
            reload_handle: Mutex::new(None),
            custom_env_filter: None,
        };

        runtime.apply_config(&cfg, target_log_dir.clone(), false);
        assert!(!runtime.file_writable.load(Ordering::Relaxed));
        assert!(
            runtime.output_mode_label().contains("(unavailable)"),
            "expected unavailable label: {}",
            runtime.output_mode_label()
        );

        // Replace blocking file with a real writable directory.
        fs::remove_file(&target_log_dir).unwrap();
        fs::create_dir_all(&target_log_dir).unwrap();

        // Within the 30s retry interval, recovery probe is throttled.
        assert!(!runtime.try_recover_file_sink_at(
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        ));
        assert!(!runtime.file_writable.load(Ordering::Relaxed));
        assert!(runtime.output_mode_label().contains("(unavailable)"));

        // Past the 30s retry interval, recovery succeeds deterministically without sleeping.
        assert!(runtime.try_recover_file_sink_at(
            std::time::Instant::now() + std::time::Duration::from_secs(31),
        ));
        assert!(runtime.file_writable.load(Ordering::Relaxed));
        assert!(
            runtime.output_mode_label().contains("rotating file")
                && !runtime.output_mode_label().contains("(unavailable)"),
            "expected recovered label: {}",
            runtime.output_mode_label()
        );

        let now = Timestamp::now();
        runtime.ingest_entry(RuntimeLogEntry {
            time: now.as_second(),
            time_ms: now.as_millisecond(),
            level: 1,
            level_name: "INFO".into(),
            component: "test".into(),
            nzo_id: None,
            server: None,
            message: "line-after-auto-recovery".into(),
        });
        runtime.flush();

        let log_file = target_log_dir.join(LOG_FILE_NAME);
        assert!(
            log_file.is_file(),
            "expected {} to exist",
            log_file.display()
        );
        let content = fs::read_to_string(&log_file).unwrap();
        assert!(
            content
                .contains("File logging directory is writable again; resumed rotating file output"),
            "expected recovery notice in file: {content}"
        );
        assert!(
            content.contains("line-after-auto-recovery"),
            "expected post-recovery line in file: {content}"
        );

        // Exactly one INFO recovery entry emitted into the in-memory ring.
        let logging_entries = runtime.query_logs(&LogQuery {
            max_level: 1,
            limit: 20,
            component: Some("logging".into()),
            ..Default::default()
        });
        let recovery_count = logging_entries
            .iter()
            .filter(|e| {
                e.level_name == "INFO"
                    && e.message.contains(
                        "File logging directory is writable again; resumed rotating file output",
                    )
            })
            .count();
        assert_eq!(recovery_count, 1, "logging entries: {logging_entries:?}");
    }

    #[test]
    fn dropped_lines_notice_formats_valid_json_and_text() {
        let json_notice = format_dropped_lines_notice(12, LogFormat::Json);
        let parsed: serde_json::Value =
            serde_json::from_str(&json_notice).expect("dropped-lines notice must be valid JSON");
        assert_eq!(parsed["level"], "WARNING");
        assert_eq!(parsed["component"], "logging");
        assert_eq!(
            parsed["message"],
            "Dropped 12 log line(s) because file log writer queue was full"
        );
        assert!(parsed["ts"].is_string(), "{json_notice}");

        let text_notice = format_dropped_lines_notice(12, LogFormat::Text);
        assert!(!text_notice.contains('\n'), "{text_notice:?}");
        assert!(
            text_notice.contains(
                "WARNING [logging] Dropped 12 log line(s) because file log writer queue was full"
            ),
            "{text_notice}"
        );

        // End-to-end check via AsyncRotatingFileSink under LogFormat::Json.
        let dir = tempfile::tempdir().unwrap();
        let sink = AsyncRotatingFileSink::spawn(FileSinkSettings {
            enabled: true,
            log_dir: dir.path().to_path_buf(),
            max_log_size: 4096,
            log_backups: 1,
        });
        sink.dropped.store(4, Ordering::Relaxed);
        let sample_entry = RuntimeLogEntry {
            time: 1_700_000_000,
            time_ms: 1_700_000_000_123,
            level: 1,
            level_name: "INFO".into(),
            component: "test".into(),
            nzo_id: None,
            server: None,
            message: "after-drop".into(),
        };
        sink.write_line(
            format_log_entry(&sample_entry, LogFormat::Json),
            LogFormat::Json,
        );
        sink.flush();

        let disk = fs::read_to_string(dir.path().join(LOG_FILE_NAME)).unwrap();
        let lines: Vec<&str> = disk.lines().collect();
        assert_eq!(lines.len(), 2, "expected dropped notice + entry: {disk:?}");
        let v0: serde_json::Value =
            serde_json::from_str(lines[0]).expect("dropped notice on disk must be valid JSON");
        assert_eq!(v0["level"], "WARNING");
        assert_eq!(v0["component"], "logging");
        assert_eq!(
            v0["message"],
            "Dropped 4 log line(s) because file log writer queue was full"
        );
        let v1: serde_json::Value =
            serde_json::from_str(lines[1]).expect("following entry on disk must be valid JSON");
        assert_eq!(v1["message"], "after-drop");
    }

    #[test]
    fn redact_p3_6_tightened_numeric_cli_pass_and_session_key() {
        let sensitive = concat!(
            "pass=12345678 use_password=123456 --pass secretA --pass 987654 ",
            "session_key=sess999 user_session_key=sess888 x-session-key: sess777",
        );
        let clean = redact_log_message(sensitive);
        for leaked in [
            "12345678", "123456", "secretA", "987654", "sess999", "sess888", "sess777",
        ] {
            assert!(
                !clean.contains(leaked),
                "secret `{leaked}` leaked in: {clean}"
            );
        }
        assert!(clean.contains("pass=**********"), "{clean}");
        assert!(clean.contains("use_password=**********"), "{clean}");
        assert!(clean.contains("--pass **********"), "{clean}");
        assert!(clean.contains("session_key=**********"), "{clean}");
        assert!(clean.contains("user_session_key=**********"), "{clean}");
        assert!(clean.contains("x-session-key: **********"), "{clean}");

        let benign = concat!(
            "pass=ok pass=0 pass=1 has_password=true use_password=1 use_password=0 ",
            "--pass ok --pass true --pass false --pass 0 --pass 1 ",
            "-p 8080 --port 8080",
        );
        assert_eq!(redact_log_message(benign), benign);
    }

    #[test]
    fn redact_p3_2_slack_bark_and_telegram_urls() {
        use crate::config::redact_url_secrets;

        // Slack Apprise URLs
        assert_eq!(
            redact_url_secrets("slack://xoxb-123-BOTTOKEN/@user"),
            "slack://**********/@user"
        );
        let slack_bot_with_user = redact_url_secrets("slack://bot@xoxb-123-BOTTOKEN/C01234");
        assert!(
            !slack_bot_with_user.contains("bot")
                && !slack_bot_with_user.contains("xoxb-123-BOTTOKEN"),
            "{slack_bot_with_user}"
        );
        assert_eq!(slack_bot_with_user, "slack://**********@**********/C01234");
        assert_eq!(
            redact_url_secrets("slack://TokenA/TokenB/TokenC"),
            "slack://**********/**********/**********"
        );
        assert_eq!(
            redact_url_secrets("slack://TokenA/TokenB/TokenC/#general"),
            "slack://**********/**********/**********/#general"
        );
        assert_eq!(
            redact_url_secrets(
                "slack://TokenA/TokenB/TokenC/#general?token=QuerySecret&format=text"
            ),
            "slack://**********/**********/**********/#general?token=**********&format=text"
        );

        // Slack HTTPS webhooks
        assert_eq!(
            redact_url_secrets("https://hooks.slack.com/services/T000/B000/SECRET"),
            "https://hooks.slack.com/services/T000/B000/**********"
        );
        assert_eq!(
            redact_url_secrets("https://hooks.slack.com/services/xoxb-123-BOTTOKEN/"),
            "https://hooks.slack.com/services/**********/"
        );
        assert_eq!(
            redact_url_secrets("https://slack.com/services/xoxb-123/456-BOTTOKEN/"),
            "https://slack.com/services/**********/**********/"
        );
        assert_eq!(
            redact_url_secrets("https://hooks.slack.com/triggers/T000/123456/SECRET"),
            "https://hooks.slack.com/triggers/**********/**********/**********"
        );
        assert_eq!(
            redact_url_secrets("https://hooks.slack.com/workflows/T000/A000/123456/SECRET"),
            "https://hooks.slack.com/workflows/**********/**********/**********/**********"
        );

        // Bark Apprise URLs (all device keys masked)
        assert_eq!(
            redact_url_secrets("bark://host/KEY1/KEY2"),
            "bark://host/**********/**********"
        );
        assert_eq!(
            redact_url_secrets("barks://api.day.app/KEY1/KEY2/KEY3?sound=bell"),
            "barks://api.day.app/**********/**********/**********?sound=bell"
        );

        // Telegram Apprise URLs (with `:` token that fails url::Url::parse)
        assert_eq!(
            redact_url_secrets("tgram://123456789:AAH_SECRET/987654"),
            "tgram://**********/987654"
        );
        assert_eq!(
            redact_url_secrets("tgram://123456789:AAH_SECRET/987654?token=QSec&silent=yes"),
            "tgram://**********/987654?token=**********&silent=yes"
        );

        // Embedded in free text (including non-ASCII delimiters)
        let embedded = concat!(
            "failed: “tgram://123456789:AAH_SECRET/987654”, ",
            "slack://xoxb-123-BOTTOKEN/@user, ",
            "slack://bot@xoxb-123-BOTTOKEN/C01234, ",
            "slack://TokenA/TokenB/TokenC/#general, ",
            "https://hooks.slack.com/services/xoxb-123-BOTTOKEN/, ",
            "https://hooks.slack.com/triggers/T000/12345/TRIGSEC, ",
            "https://hooks.slack.com/workflows/T000/A000/WFSEC, ",
            "bark://host/KEY1/KEY2",
        );
        let scrubbed = redact_urls_in_text(embedded);
        for secret in [
            "AAH_SECRET",
            "123456789",
            "xoxb-123-BOTTOKEN",
            "TokenA",
            "TokenB",
            "TokenC",
            "TRIGSEC",
            "WFSEC",
            "KEY1",
            "KEY2",
        ] {
            assert!(
                !scrubbed.contains(secret),
                "URL secret `{secret}` leaked in: {scrubbed}"
            );
        }
        assert!(scrubbed.contains("tgram://**********/987654"), "{scrubbed}");
        assert!(scrubbed.contains("slack://**********/@user"), "{scrubbed}");
        assert!(
            scrubbed.contains("slack://**********@**********/C01234"),
            "{scrubbed}"
        );
        assert!(
            scrubbed.contains("slack://**********/**********/**********/#general"),
            "{scrubbed}"
        );
        assert!(
            scrubbed.contains("https://hooks.slack.com/services/**********/"),
            "{scrubbed}"
        );
        assert!(
            scrubbed.contains("https://hooks.slack.com/triggers/**********/**********/**********"),
            "{scrubbed}"
        );
        assert!(
            scrubbed.contains("https://hooks.slack.com/workflows/**********/**********/**********"),
            "{scrubbed}"
        );
        assert!(
            scrubbed.contains("bark://host/**********/**********"),
            "{scrubbed}"
        );
        assert_eq!(redact_log_message(embedded), scrubbed);
    }

    #[test]
    fn redact_p2_1_malformed_and_encoded_telegram_urls() {
        use crate::config::redact_url_secrets;

        let variants = [
            (
                "https://api.telegram.org/botBOT123456789:SECRET/sendMessage",
                "https://api.telegram.org/bot**********/sendMessage",
            ),
            (
                "https://api.telegram.org/botBot123456789:SECRET/sendMessage",
                "https://api.telegram.org/bot**********/sendMessage",
            ),
            (
                "https://api.telegram.org/bot123456789%3ASECRET/sendMessage",
                "https://api.telegram.org/bot**********/sendMessage",
            ),
            (
                "https://API.TELEGRAM.ORG/BOTcustomTokenNoColon/sendMessage",
                "https://API.TELEGRAM.ORG/bot**********/sendMessage",
            ),
            // Custom Telegram reverse proxy hosts
            (
                "https://tg-proxy.example.com/botBOT123456789:SECRET/sendMessage",
                "https://tg-proxy.example.com/bot**********/sendMessage",
            ),
            (
                "https://tg-proxy.example.com/botBot123456789:SECRET/sendMessage",
                "https://tg-proxy.example.com/bot**********/sendMessage",
            ),
            (
                "https://tg-proxy.example.com/bot123456789%3ASECRET/sendMessage",
                "https://tg-proxy.example.com/bot**********/sendMessage",
            ),
            (
                "https://tg-proxy.example.com/BOT123456789%3asecret/sendMessage",
                "https://tg-proxy.example.com/bot**********/sendMessage",
            ),
        ];

        for (raw, expected) in variants {
            let redacted = redact_url_secrets(raw);
            assert_eq!(redacted, expected, "raw={raw}");
            assert!(!redacted.contains("SECRET"), "raw={raw} -> {redacted}");
            assert!(!redacted.contains("secret"), "raw={raw} -> {redacted}");
            assert!(!redacted.contains("123456789"), "raw={raw} -> {redacted}");
            assert!(
                !redacted.contains("customTokenNoColon"),
                "raw={raw} -> {redacted}"
            );
        }

        // Non-secret paths remain untouched
        assert_eq!(
            redact_url_secrets("https://api.telegram.org/bot/status"),
            "https://api.telegram.org/bot/status"
        );
        assert_eq!(
            redact_url_secrets("https://example.com/bot/status"),
            "https://example.com/bot/status"
        );
        assert_eq!(
            redact_url_secrets("https://example.com/bottles/123"),
            "https://example.com/bottles/123"
        );

        let embedded = concat!(
            "telegram failed: ",
            "(https://api.telegram.org/botBOT123456789:SECRET1/sendMessage), ",
            "https://api.telegram.org/botBot123456789:SECRET2/sendMessage, ",
            "https://api.telegram.org/bot123456789%3ASECRET3/sendMessage, ",
            "https://tg-proxy.example.com/bot123456789%3aSECRET4/sendMessage",
        );
        let scrubbed = redact_urls_in_text(embedded);
        for leaked in ["SECRET1", "SECRET2", "SECRET3", "SECRET4", "123456789"] {
            assert!(
                !scrubbed.contains(leaked),
                "Telegram secret `{leaked}` leaked in: {scrubbed}"
            );
        }
        assert!(
            scrubbed.contains("(https://api.telegram.org/bot**********/sendMessage),"),
            "{scrubbed}"
        );
        assert!(
            scrubbed.contains("https://tg-proxy.example.com/bot**********/sendMessage"),
            "{scrubbed}"
        );
        assert_eq!(redact_log_message(embedded), scrubbed);
    }

    #[test]
    fn unwritable_log_dir_auto_recovers_silently_at_log_level_zero() {
        let dir = tempfile::tempdir().unwrap();
        let target_log_dir = dir.path().join("delayed_nas_logs_lvl0");
        fs::write(&target_log_dir, b"blocking file").unwrap();

        let cfg = LoggingConfig {
            log_level: 0,
            log_to_file: true,
            ..LoggingConfig::default()
        };
        let runtime = LoggingRuntime {
            level: AtomicU8::new(0),
            format: AtomicU8::new(LoggingRuntime::encode_format(LogFormat::Text)),
            console_sink: AtomicU8::new(ConsoleSink::None.encode()),
            file_enabled: AtomicBool::new(false),
            file_writable: AtomicBool::new(true),
            max_file_line_bytes: AtomicU64::new(cfg.clamped_max_log_size()),
            log_dir: Mutex::new(dir.path().to_path_buf()),
            log_file_path: Mutex::new(dir.path().join(LOG_FILE_NAME)),
            last_dir_probe: Mutex::new(None),
            warned_unwritable_dir: Mutex::new(None),
            ring: Mutex::new(LogRing::default()),
            file_sink: AsyncRotatingFileSink::spawn(FileSinkSettings::from_config(
                &LoggingConfig {
                    log_level: 0,
                    log_to_file: false,
                    ..LoggingConfig::default()
                },
                dir.path().to_path_buf(),
            )),
            reload_handle: Mutex::new(None),
            custom_env_filter: None,
        };

        runtime.apply_config(&cfg, target_log_dir.clone(), false);
        assert_eq!(runtime.level(), 0);
        assert!(!runtime.file_writable.load(Ordering::Relaxed));
        assert!(runtime.warned_unwritable_dir.lock().is_some());
        assert!(runtime.last_dir_probe.lock().is_some());

        // Replace blocking file with a writable directory and recover after retry interval.
        fs::remove_file(&target_log_dir).unwrap();
        fs::create_dir_all(&target_log_dir).unwrap();

        assert!(runtime.try_recover_file_sink_at(
            std::time::Instant::now() + std::time::Duration::from_secs(31),
        ));
        assert!(runtime.file_writable.load(Ordering::Relaxed));
        assert!(runtime.warned_unwritable_dir.lock().is_none());
        assert!(runtime.last_dir_probe.lock().is_none());
        assert!(
            runtime.output_mode_label().contains("rotating file")
                && !runtime.output_mode_label().contains("(unavailable)"),
            "expected recovered label: {}",
            runtime.output_mode_label()
        );

        let now = Timestamp::now();
        runtime.ingest_entry(RuntimeLogEntry {
            time: now.as_second(),
            time_ms: now.as_millisecond(),
            level: 0,
            level_name: "WARNING".into(),
            component: "test".into(),
            nzo_id: None,
            server: None,
            message: "warning-after-level0-recovery".into(),
        });
        runtime.flush();

        let log_file = target_log_dir.join(LOG_FILE_NAME);
        assert!(
            log_file.is_file(),
            "expected {} to exist",
            log_file.display()
        );
        let content = fs::read_to_string(&log_file).unwrap();
        assert!(
            content.contains("warning-after-level0-recovery"),
            "expected post-recovery warning in file: {content}"
        );
        assert!(
            !content.contains("INFO") && !content.contains("resumed rotating file output"),
            "unexpected INFO recovery entry in file at log_level=0: {content}"
        );

        let all_ring_entries = runtime.query_logs(&LogQuery {
            max_level: 3,
            limit: 50,
            ..Default::default()
        });
        let info_entries: Vec<&RuntimeLogEntry> = all_ring_entries
            .iter()
            .filter(|e| e.level == 1 || e.level_name == "INFO")
            .collect();
        assert!(
            info_entries.is_empty(),
            "expected zero INFO entries in ring at log_level=0, got: {info_entries:?}"
        );
    }

    #[test]
    fn redact_p3_7_camelcase_session_key() {
        let sensitive = concat!(
            "sessionKey=MySessionSecret99 ",
            "\"sessionKey\":\"MySessionSecret88\" ",
            "user_sessionKey=MySessionSecret77 ",
            "x-sessionKey: MySessionSecret66 ",
            "has_sessionKey=MySessionSecret55",
        );
        let clean = redact_log_message(sensitive);
        for leaked in [
            "MySessionSecret99",
            "MySessionSecret88",
            "MySessionSecret77",
            "MySessionSecret66",
            "MySessionSecret55",
        ] {
            assert!(
                !clean.contains(leaked),
                "sessionKey secret `{leaked}` leaked in: {clean}"
            );
        }
        assert!(clean.contains("sessionKey=**********"), "{clean}");
        assert!(clean.contains("\"sessionKey\":\"**********\""), "{clean}");
        assert!(clean.contains("user_sessionKey=**********"), "{clean}");
        assert!(clean.contains("x-sessionKey: **********"), "{clean}");
        assert!(clean.contains("has_sessionKey=**********"), "{clean}");

        let benign = "hasSessionKey=true has_sessionKey=true has_session_key=false";
        assert_eq!(redact_log_message(benign), benign);
    }
}
