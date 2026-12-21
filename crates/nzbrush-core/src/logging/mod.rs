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

mod format;
mod redaction;
mod rotation;
#[cfg(test)]
mod tests;
pub mod work_progress;

use crate::config::{LogFormat, LoggingConfig};
use format::sanitize_log_metadata;
use jiff::Timestamp;
use parking_lot::Mutex;
use redaction::{redact_structured_field_value, should_redact_structured_field};
use rotation::AsyncRotatingFileSink;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{reload, EnvFilter, Layer, Registry};

pub use crate::config::LOG_FILE_NAME;
pub use format::{format_log_entry, format_log_entry_bounded};
pub use redaction::{redact_braced_passwords, redact_log_message};
pub use rotation::{FileSinkSettings, RotatingFileWriter};

pub const GLOBAL_RING_CAPACITY: usize = 2000;
pub const PER_JOB_RING_CAPACITY: usize = 200;
pub const MAX_TRACKED_JOB_RINGS: usize = 128;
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
    sequence: u64,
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
            sequence: 0,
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
        self.sequence += 1;
        self.global.push_back(entry);
    }

    pub fn numbered_logs(&self, from: u64, count: usize) -> Vec<(u64, RuntimeLogEntry)> {
        let first = self.sequence - self.global.len() as u64 + 1;
        let skip = if count > 0 {
            self.global.len().saturating_sub(count)
        } else {
            from.saturating_sub(first).min(self.global.len() as u64) as usize
        };
        self.global
            .iter()
            .enumerate()
            .skip(skip)
            .map(|(i, e)| (first + i as u64, e.clone()))
            .collect()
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
    fn for_test(cfg: &LoggingConfig, log_dir: PathBuf) -> Self {
        let clamped_max = cfg.clamped_max_log_size();
        let max_log_size = if cfg.max_log_size > 0 && cfg.max_log_size < clamped_max {
            cfg.max_log_size
        } else {
            clamped_max
        };
        let sink_cfg = FileSinkSettings {
            enabled: cfg.log_to_file,
            log_dir: log_dir.clone(),
            max_log_size,
            log_backups: cfg.log_backups,
        };
        Self {
            level: AtomicU8::new(cfg.clamped_log_level()),
            format: AtomicU8::new(Self::encode_format(cfg.log_format)),
            console_sink: AtomicU8::new(ConsoleSink::None.encode()),
            file_enabled: AtomicBool::new(cfg.log_to_file),
            file_writable: AtomicBool::new(true),
            max_file_line_bytes: AtomicU64::new(max_log_size),
            log_dir: Mutex::new(log_dir),
            log_file_path: Mutex::new(sink_cfg.active_file_path()),
            last_dir_probe: Mutex::new(None),
            warned_unwritable_dir: Mutex::new(None),
            ring: Mutex::new(LogRing::default()),
            file_sink: AsyncRotatingFileSink::spawn(sink_cfg),
            reload_handle: Mutex::new(None),
            custom_env_filter: None,
        }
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
    pub fn numbered_logs(&self, from: u64, count: usize) -> Vec<(u64, RuntimeLogEntry)> {
        self.ring.lock().numbered_logs(from, count)
    }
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
