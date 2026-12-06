use crate::client::NntpConnection;
use crate::protocol::{NntpError, NntpResult};
use crate::throttle::BandwidthLimiter;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::Timestamp;
use nzbrush_core::config::{ProxyConfig, ServerConfig};
use nzbrush_core::state::ServerStatsRecord;
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Notify, Semaphore};

/// Brief backoff before reconnecting after a transient server error (e.g., 503 or transient 502).
const TRANSIENT_RETRY_BACKOFF: Duration = Duration::from_millis(50);
/// Default base backoff when a provider rejects connections due to concurrent IP/connection limits.
const DEFAULT_CONNECTION_LIMIT_BACKOFF_BASE: Duration = Duration::from_secs(2);
/// Upper cap for exponential backoff on connection/IP limit responses.
const CONNECTION_LIMIT_BACKOFF_MAX: Duration = Duration::from_secs(30);
/// Minimum recoverable queue pause duration (seconds) when all providers are limit-blocked in production.
const DEFAULT_PROVIDER_LIMIT_PAUSE_SECS: u64 = 15;
/// Upper cap (seconds) for escalated timed pauses on persistent connection/IP limits (15 minutes).
const MAX_PROVIDER_LIMIT_PAUSE_SECS: u64 = 900;
/// Maximum consecutive automatic retry pause rounds before transitioning to manual-resume pause.
const MAX_AUTO_RETRY_LIMIT_ROUNDS: usize = 8;
/// Default base cooldown for non-pausing backup/optional provider authentication failures (5 min).
const DEFAULT_BACKUP_AUTH_BACKOFF_BASE: Duration = Duration::from_secs(300);
/// Upper cap for exponential cooldown on backup/optional provider authentication failures (1 hour).
const BACKUP_AUTH_BACKOFF_MAX: Duration = Duration::from_secs(3600);

/// A single article fetch request submitted to [`ProviderPool::fetch_stream`].
#[derive(Debug, Clone)]
pub struct FetchWorkItem {
    /// Caller-defined opaque identifier (e.g., segment index).
    pub id: usize,
    /// Bracketed NNTP Message-ID (e.g., `"<part1@example>"`).
    pub message_id: String,
    /// Optional size hint in bytes used to pre-size the article body buffer (`0` = default).
    pub expected_bytes: usize,
}

/// A dynamically fed article fetch request for [`ProviderPool::fetch_stream_dynamic`],
/// allowing a single job-level stream to span multiple files and optional per-file newsgroups.
#[derive(Debug, Clone)]
pub struct DynamicWorkItem {
    pub item: FetchWorkItem,
    pub group: Option<String>,
}

/// Fine-grained stop controls for streaming article fetches.
///
/// - `stop_sending`: immediately prevents workers from dequeuing or writing any new `BODY`
///   commands, while allowing commands already in flight on a socket to finish reading and emit
///   their results cleanly (so zero articles are lost or re-requested on resume).
/// - `abort_reads`: immediately aborts even in-flight socket reads (used for hard cancellation,
///   job deletion, or shutdown timeout escalation).
#[derive(Debug, Clone)]
pub struct StreamControl {
    pub stop_sending: Arc<AtomicBool>,
    pub abort_reads: Arc<AtomicBool>,
    pub notify: Arc<Notify>,
}

impl Default for StreamControl {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamControl {
    pub fn new() -> Self {
        Self {
            stop_sending: Arc::new(AtomicBool::new(false)),
            abort_reads: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
        }
    }

    /// Immediately stop issuing new `BODY` commands while letting already-sent commands drain.
    pub fn request_stop_sending(&self) {
        self.stop_sending.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    /// Immediately abort both sending and in-flight reads.
    pub fn request_abort(&self) {
        self.stop_sending.store(true, Ordering::SeqCst);
        self.abort_reads.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    #[inline]
    pub fn is_stop_sending(&self) -> bool {
        self.stop_sending.load(Ordering::SeqCst) || self.abort_reads.load(Ordering::SeqCst)
    }

    #[inline]
    pub fn is_abort_reads(&self) -> bool {
        self.abort_reads.load(Ordering::SeqCst)
    }
}

/// Outcome emitted for a single article from [`ProviderPool::fetch_stream`].
#[derive(Debug)]
pub struct FetchWorkResult {
    pub id: usize,
    pub message_id: String,
    pub provider_id: String,
    pub outcome: NntpResult<Vec<u8>>,
    /// Pre-decoded yEnc frame when [`FetchStreamOptions::decode_yenc`] is enabled.
    pub decoded: Option<nzbrush_core::error::Result<nzbrush_core::yenc::YencFrame>>,
    pub wire_bytes: u64,
}

/// Options controlling a [`ProviderPool::fetch_stream`] execution.
#[derive(Debug, Clone, Default)]
pub struct FetchStreamOptions {
    /// Optional NNTP newsgroup to select via `GROUP` when a provider has `send_group = true`.
    pub group: Option<String>,
    /// Optional post Unix timestamp (seconds) for server retention filtering.
    pub post_date: Option<i64>,
    /// Provider names to exclude from this fetch (e.g., after corrupt payload failover).
    pub excluded_servers: HashSet<String>,
    /// Optional cap on total concurrent connections spawned per priority group (`0` = use provider configs).
    pub max_connections: usize,
    /// When `true`, dynamic stream workers decode yEnc directly on the worker core while the
    /// raw body is still L2-cache-hot and release the raw buffer immediately.
    pub decode_yenc: bool,
    /// When `true`, this stream preempts normal-priority streams on the same provider so
    /// urgent fetches (such as on-demand PAR2 recovery volumes) acquire connection permits
    /// without waiting behind large active downloads, while strictly honoring server caps.
    pub high_priority: bool,
}

/// Summary returned when [`ProviderPool::fetch_stream`] completes or is cancelled.
#[derive(Debug, Default)]
pub struct FetchStreamSummary {
    /// Set if a `Required` server encountered an unrecoverable failure.
    pub required_failure: Option<RequiredServerFailure>,
    /// Set if all available providers were temporarily blocked (e.g. concurrent IP or
    /// connection limit `502`) so segments remain retryable instead of marked missing.
    pub temporary_unavailable: Option<TemporaryProviderUnavailable>,
    /// Set if authentication failed on the sole/primary non-optional provider(s) so
    /// segments remain retryable instead of being misclassified as missing.
    pub auth_failure: Option<ProviderAuthFailure>,
    /// Deduplicated non-fatal provider warnings (e.g. an optional or backup server failing auth).
    pub provider_warnings: Vec<String>,
    /// Provider names that hit quota limits during this stream.
    pub quota_alerts: Vec<String>,
    /// Unfetched work items remaining when cancellation was triggered.
    pub cancelled_items: Vec<FetchWorkItem>,
}

/// Reason a Required server forced a global queue pause.
#[derive(Debug, Clone)]
pub struct RequiredServerFailure {
    pub server_name: String,
    pub reason: String,
}

/// Scope of a temporary provider unavailability wait returned by [`ProviderPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProviderWaitScope {
    /// Pause the global download queue (used when a `required` server fails or when no other
    /// healthy primary provider can serve unrelated jobs).
    #[default]
    GlobalQueue,
    /// Defer only the affected job until the provider's cooldown expires while leaving the
    /// global queue running so unrelated jobs on healthy providers complete immediately.
    JobOnly,
}

/// Reason all available providers are temporarily unable to serve articles
/// (e.g. concurrent IP / connection limit `502` or temporary auth backend outage `481`/`482`),
/// preserving retryable segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemporaryProviderUnavailable {
    pub server_name: String,
    pub reason: String,
    pub retry_after_secs: u64,
    /// When `true`, automatic retry rounds are exhausted (manual resume for `GlobalQueue`,
    /// or terminal provider-unavailable failure for `JobOnly`).
    pub manual_resume_required: bool,
    pub scope: ProviderWaitScope,
    /// Monotonic backoff wave identifier for this provider so multiple deferred jobs count at
    /// most one round per shared provider backoff wave rather than diluting each other's budget.
    pub wave_id: u64,
    /// `true` when observed from an already-active backoff window without issuing a new probe.
    pub from_active_backoff: bool,
    /// Provider's `success_epoch` snapshot captured before/at the moment this temporary failure
    /// was classified, so the engine can detect any concurrent recovery that raced with deferral.
    pub success_epoch_at_failure: u64,
    /// When `true`, indicates a single bounded timed auto-retry before escalating to manual
    /// intervention (e.g. a retention-promoted sole backup's first authentication rejection).
    pub single_retry_only: bool,
}

/// Unified scheduling decision for a temporary provider failure (`ConnectionLimit` or
/// `TemporaryAuthUnavailable`), evaluated against article-level eligibility and pool health.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TemporaryProviderDecision {
    /// Best-effort `optional=true` provider when another eligible provider exists for this
    /// article: skip with warning and per-provider cooldown without pausing or deferring.
    SkipOptional,
    /// Non-required provider with another eligible provider still remaining for this article:
    /// fail over while carrying temporary-unavailability provenance so a downstream `430`
    /// does not falsely mark the article missing.
    FailoverCarryingLimit { scope: ProviderWaitScope },
    /// No eligible failover remains for this article (or provider is `required=true`):
    /// retain the article as retryable and wait for this provider with bounded backoff.
    WaitProvider { scope: ProviderWaitScope },
}

#[derive(Clone, Default)]
struct ArticleProviderContext {
    post_date: Option<i64>,
    excluded_servers: Arc<HashSet<String>>,
}

/// Credential failure on a primary/sole non-optional provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderAuthFailure {
    pub server_name: String,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PeriodKeys {
    day: (i16, i8, i8),
    week: (i16, i8),
    month: (i16, i8),
}

/// Rolling local-time day / ISO-week / month byte counters for accurate provider traffic stats.
struct PeriodBytesTracker {
    keys: PeriodKeys,
    last_rollover_sec: i64,
    bytes_day: u64,
    bytes_week: u64,
    bytes_month: u64,
}

impl PeriodBytesTracker {
    fn new(now: Timestamp, day: u64, week: u64, month: u64) -> Self {
        Self {
            keys: Self::keys_for(now),
            last_rollover_sec: now.as_second(),
            bytes_day: day,
            bytes_week: week,
            bytes_month: month,
        }
    }

    fn keys_for(ts: Timestamp) -> PeriodKeys {
        let tz = nzbrush_core::schedule::local_timezone();
        Self::keys_for_in_tz(ts, &tz)
    }

    fn keys_for_in_tz(ts: Timestamp, tz: &TimeZone) -> PeriodKeys {
        let dt = tz.to_datetime(ts).date();
        let iso = dt.iso_week_date();
        PeriodKeys {
            day: (dt.year(), dt.month(), dt.day()),
            week: (iso.year(), iso.week()),
            month: (dt.year(), dt.month()),
        }
    }

    fn rollover_in_tz(&mut self, ts: Timestamp, tz: &TimeZone) {
        let cur = Self::keys_for_in_tz(ts, tz);
        if self.keys.day != cur.day {
            self.keys.day = cur.day;
            self.bytes_day = 0;
        }
        if self.keys.week != cur.week {
            self.keys.week = cur.week;
            self.bytes_week = 0;
        }
        if self.keys.month != cur.month {
            self.keys.month = cur.month;
            self.bytes_month = 0;
        }
        self.last_rollover_sec = ts.as_second();
    }

    fn rollover(&mut self, ts: Timestamp) {
        let sec = ts.as_second();
        if sec == self.last_rollover_sec {
            return;
        }
        let tz = nzbrush_core::schedule::local_timezone();
        self.rollover_in_tz(ts, &tz);
    }

    fn record(&mut self, bytes: u64, ts: Timestamp) {
        self.rollover(ts);
        self.bytes_day = self.bytes_day.saturating_add(bytes);
        self.bytes_week = self.bytes_week.saturating_add(bytes);
        self.bytes_month = self.bytes_month.saturating_add(bytes);
    }

    fn snapshot(&mut self, ts: Timestamp) -> (u64, u64, u64) {
        self.rollover(ts);
        (self.bytes_day, self.bytes_week, self.bytes_month)
    }
}

/// Live runtime state for one configured NNTP provider.
pub struct ProviderRuntime {
    pub config: Mutex<ServerConfig>,
    permits: Arc<Semaphore>,
    idle_conns: Mutex<VecDeque<NntpConnection>>,
    high_priority_waiters: AtomicUsize,
    high_priority_start: Notify,
    high_priority_done: Notify,
    pub active_conns: AtomicUsize,
    in_flight_connects: AtomicUsize,
    pub bytes_total: AtomicU64,
    period_bytes: Mutex<PeriodBytesTracker>,
    speed_window: Mutex<VecDeque<(Instant, u64)>>,
    pub articles_tried: AtomicU64,
    pub articles_success: AtomicU64,
    pub articles_failed: AtomicU64,
    pub consecutive_failures: AtomicUsize,
    pub backoff_until: Mutex<Option<Instant>>,
    in_limit_backoff: AtomicBool,
    limit_pause_rounds: AtomicUsize,
    limit_wave_id: AtomicU64,
    success_epoch: AtomicU64,
    pub auth_failed: AtomicBool,
    auth_backoff_until: Mutex<Option<Instant>>,
    auth_fail_rounds: AtomicUsize,
    limit_probe_lock: tokio::sync::Mutex<()>,
    pub quota_exhausted: AtomicBool,
    pub last_error: Mutex<Option<String>>,
}

impl ProviderRuntime {
    fn new(cfg: ServerConfig, initial_stats: Option<&ServerStatsRecord>) -> Self {
        let max_conns = cfg.connections.max(1);
        let now = Timestamp::now();
        Self {
            config: Mutex::new(cfg),
            permits: Arc::new(Semaphore::new(max_conns)),
            idle_conns: Mutex::new(VecDeque::new()),
            high_priority_waiters: AtomicUsize::new(0),
            high_priority_start: Notify::new(),
            high_priority_done: Notify::new(),
            active_conns: AtomicUsize::new(0),
            in_flight_connects: AtomicUsize::new(0),
            bytes_total: AtomicU64::new(initial_stats.map(|s| s.bytes_total).unwrap_or(0)),
            period_bytes: Mutex::new(PeriodBytesTracker::new(
                now,
                initial_stats.map(|s| s.bytes_day).unwrap_or(0),
                initial_stats.map(|s| s.bytes_week).unwrap_or(0),
                initial_stats.map(|s| s.bytes_month).unwrap_or(0),
            )),
            speed_window: Mutex::new(VecDeque::new()),
            articles_tried: AtomicU64::new(initial_stats.map(|s| s.articles_tried).unwrap_or(0)),
            articles_success: AtomicU64::new(initial_stats.map(|s| s.articles_success).unwrap_or(0)),
            articles_failed: AtomicU64::new(initial_stats.map(|s| s.articles_failed).unwrap_or(0)),
            consecutive_failures: AtomicUsize::new(0),
            backoff_until: Mutex::new(None),
            in_limit_backoff: AtomicBool::new(false),
            limit_pause_rounds: AtomicUsize::new(0),
            limit_wave_id: AtomicU64::new(0),
            success_epoch: AtomicU64::new(0),
            auth_failed: AtomicBool::new(false),
            auth_backoff_until: Mutex::new(None),
            auth_fail_rounds: AtomicUsize::new(0),
            limit_probe_lock: tokio::sync::Mutex::new(()),
            quota_exhausted: AtomicBool::new(false),
            last_error: Mutex::new(initial_stats.and_then(|s| s.last_error.clone())),
        }
    }

    pub fn remaining_backoff(&self) -> Option<Duration> {
        let now = Instant::now();
        self.backoff_until
            .lock()
            .and_then(|until| until.checked_duration_since(now))
    }

    /// Record downloaded bytes against cumulative total and rolling local-time day/week/month buckets.
    pub fn record_bytes_at(&self, bytes: u64, ts: Timestamp) {
        self.bytes_total.fetch_add(bytes, Ordering::Relaxed);
        self.period_bytes.lock().record(bytes, ts);
        let now = Instant::now();
        let mut win = self.speed_window.lock();
        win.push_back((now, bytes));
        let cutoff = now.checked_sub(Duration::from_secs(5));
        if let Some(c) = cutoff {
            while win.front().is_some_and(|(t, _)| *t < c) {
                win.pop_front();
            }
        }
    }

    /// Current rolling 5-second throughput in bytes/sec for this provider.
    pub fn current_bps(&self) -> u64 {
        let now = Instant::now();
        let mut win = self.speed_window.lock();
        if let Some(c) = now.checked_sub(Duration::from_secs(5)) {
            while win.front().is_some_and(|(t, _)| *t < c) {
                win.pop_front();
            }
        }
        let sum: u64 = win.iter().map(|(_, b)| *b).sum();
        sum / 5
    }

    pub fn reset_stats(&self, scope: &str) {
        let now = Timestamp::now();
        let mut period = self.period_bytes.lock();
        match scope {
            "day" => {
                period.bytes_day = 0;
            }
            "week" => {
                period.bytes_day = 0;
                period.bytes_week = 0;
            }
            "month" => {
                period.bytes_day = 0;
                period.bytes_week = 0;
                period.bytes_month = 0;
            }
            _ => {
                *period = PeriodBytesTracker::new(now, 0, 0, 0);
                self.bytes_total.store(0, Ordering::Relaxed);
                self.articles_tried.store(0, Ordering::Relaxed);
                self.articles_success.store(0, Ordering::Relaxed);
                self.articles_failed.store(0, Ordering::Relaxed);
                self.quota_exhausted.store(false, Ordering::Relaxed);
                *self.last_error.lock() = None;
            }
        }
    }

    #[inline]
    fn has_high_priority_waiters(&self) -> bool {
        self.high_priority_waiters.load(Ordering::Acquire) > 0
    }

    async fn wait_high_priority_start(&self) {
        loop {
            let notified = self.high_priority_start.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.has_high_priority_waiters() {
                return;
            }
            notified.await;
        }
    }

    async fn wait_high_priority_done(&self) {
        loop {
            let notified = self.high_priority_done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.has_high_priority_waiters() {
                return;
            }
            notified.await;
        }
    }

    pub fn snapshot_stats(&self) -> ServerStatsRecord {
        self.snapshot_stats_at(Timestamp::now())
    }

    pub fn snapshot_stats_at(&self, ts: Timestamp) -> ServerStatsRecord {
        let cfg = self.config.lock();
        let bytes = self.bytes_total.load(Ordering::Relaxed);
        let (bytes_day, bytes_week, bytes_month) = self.period_bytes.lock().snapshot(ts);
        ServerStatsRecord {
            server_name: cfg.name.clone(),
            bytes_total: bytes,
            bytes_day,
            bytes_week,
            bytes_month,
            articles_tried: self.articles_tried.load(Ordering::Relaxed),
            articles_success: self.articles_success.load(Ordering::Relaxed),
            articles_failed: self.articles_failed.load(Ordering::Relaxed),
            last_error: self.last_error.lock().clone(),
        }
    }

    pub fn is_auth_locked(&self) -> bool {
        if !self.auth_failed.load(Ordering::Acquire) {
            return false;
        }
        match *self.auth_backoff_until.lock() {
            None => true,
            Some(until) => Instant::now() < until,
        }
    }

    pub fn is_available(&self, post_date: Option<i64>) -> bool {
        let cfg = self.config.lock();
        if !cfg.enabled {
            return false;
        }
        if self.quota_exhausted.load(Ordering::Relaxed) || self.is_auth_locked() {
            return false;
        }
        if cfg.quota_bytes > 0 && self.bytes_total.load(Ordering::Relaxed) >= cfg.quota_bytes {
            self.quota_exhausted.store(true, Ordering::Relaxed);
            return false;
        }
        if let Some(until) = *self.backoff_until.lock() {
            if Instant::now() < until {
                return false;
            }
        }
        // Retention optimization
        if cfg.retention_days > 0 {
            if let Some(pdate) = post_date {
                let age_secs = Timestamp::now().as_second().saturating_sub(pdate);
                let max_secs = (cfg.retention_days as i64) * 86_400;
                if age_secs > max_secs {
                    return false;
                }
            }
        }
        true
    }

    pub fn has_idle_capacity(&self) -> bool {
        self.permits.available_permits() > 0
    }
}

/// Outcome of fetching a batch of articles across the provider pool.
#[derive(Debug)]
pub struct BatchFetchOutcome {
    /// Indexed per input article: Ok((server_name, body_bytes)) or Err(last_error)
    pub results: Vec<NntpResult<(String, Vec<u8>)>>,
    /// Set if a `Required` server encountered a connection/auth/quota/timeout failure.
    pub required_failure: Option<RequiredServerFailure>,
    /// Set if all available providers were temporarily blocked (e.g. concurrent IP/connection limit).
    pub temporary_unavailable: Option<TemporaryProviderUnavailable>,
    /// Set if a primary/sole non-optional provider failed authentication.
    pub auth_failure: Option<ProviderAuthFailure>,
    /// Non-fatal provider warnings (e.g. optional/backup auth failures).
    pub provider_warnings: Vec<String>,
    /// Servers that hit quota limits during this batch.
    pub quota_alerts: Vec<String>,
}

/// Rolling 5-second download speed meter for live `kbpersec` and ETA calculations.
#[derive(Default)]
struct SpeedMeter {
    samples: VecDeque<(Instant, u64)>,
}

impl SpeedMeter {
    fn record(&mut self, bytes: u64) {
        let now = Instant::now();
        self.samples.push_back((now, bytes));
        self.prune(now);
    }

    fn prune(&mut self, now: Instant) {
        let cutoff = now.checked_sub(Duration::from_secs(5)).unwrap_or(now);
        while let Some(&(ts, _)) = self.samples.front() {
            if ts < cutoff {
                self.samples.pop_front();
            } else {
                break;
            }
        }
    }

    fn bytes_per_sec(&mut self) -> f64 {
        let now = Instant::now();
        self.prune(now);
        if self.samples.is_empty() {
            return 0.0;
        }
        let total: u64 = self.samples.iter().map(|(_, b)| *b).sum();
        let oldest = self.samples.front().unwrap().0;
        let span = now.duration_since(oldest).as_secs_f64().clamp(0.1, 5.0);
        total as f64 / span
    }
}

/// Multi-provider NNTP connection pool & priority scheduler.
pub struct ProviderPool {
    providers: Mutex<Vec<Arc<ProviderRuntime>>>,
    proxy: Mutex<ProxyConfig>,
    default_pipeline_depth: AtomicUsize,
    max_art_tries: AtomicUsize,
    pub limiter: Arc<BandwidthLimiter>,
    pub total_bytes_downloaded: AtomicU64,
    pub total_retries: AtomicU64,
    speed_meter: Mutex<SpeedMeter>,
    connection_limit_backoff_base: Mutex<Duration>,
    auth_retry_backoff_base: Mutex<Duration>,
}

impl ProviderPool {
    pub fn new(
        servers: Vec<ServerConfig>,
        proxy: ProxyConfig,
        default_pipeline_depth: usize,
        max_art_tries: u32,
        bandwidth_limit_bps: u64,
        persisted_stats: &[ServerStatsRecord],
    ) -> Self {
        let stats_map: HashMap<&str, &ServerStatsRecord> = persisted_stats
            .iter()
            .map(|s| (s.server_name.as_str(), s))
            .collect();
        let providers = servers
            .into_iter()
            .map(|s| {
                let st = stats_map.get(s.name.as_str()).copied();
                Arc::new(ProviderRuntime::new(s, st))
            })
            .collect();
        Self {
            providers: Mutex::new(providers),
            proxy: Mutex::new(proxy),
            default_pipeline_depth: AtomicUsize::new(default_pipeline_depth.max(1)),
            max_art_tries: AtomicUsize::new(max_art_tries.max(1) as usize),
            limiter: Arc::new(BandwidthLimiter::new(bandwidth_limit_bps)),
            total_bytes_downloaded: AtomicU64::new(0),
            total_retries: AtomicU64::new(0),
            speed_meter: Mutex::new(SpeedMeter::default()),
            connection_limit_backoff_base: Mutex::new(DEFAULT_CONNECTION_LIMIT_BACKOFF_BASE),
            auth_retry_backoff_base: Mutex::new(DEFAULT_BACKUP_AUTH_BACKOFF_BASE),
        }
    }

    /// Override the base exponential backoff used when a provider rejects connections with a
    /// concurrent IP/connection limit (primarily useful in tests to keep runtimes fast).
    pub fn set_connection_limit_backoff_base(&self, base: Duration) {
        *self.connection_limit_backoff_base.lock() = base.max(Duration::from_millis(1));
    }

    /// Override the base exponential cooldown used for non-pausing backup/optional auth failures.
    pub fn set_auth_retry_backoff_base(&self, base: Duration) {
        *self.auth_retry_backoff_base.lock() = base.max(Duration::from_millis(1));
    }

    /// Allow a single fresh authentication probe on a new job for backup/optional providers that
    /// hit only a single transient auth failure in an earlier job. Repeated failures stay in
    /// bounded exponential cooldown to prevent credential lockout.
    pub fn allow_backup_auth_probe_for_new_job(&self) {
        let guard = self.providers.lock();
        for p in guard.iter() {
            if !p.auth_failed.load(Ordering::Acquire) {
                continue;
            }
            let mut until_guard = p.auth_backoff_until.lock();
            if let Some(until) = *until_guard {
                if Instant::now() >= until || p.auth_fail_rounds.load(Ordering::Relaxed) <= 1 {
                    *until_guard = None;
                    p.auth_failed.store(false, Ordering::Release);
                }
            }
        }
    }

    /// Return human-readable warnings for any enabled backup/optional providers currently
    /// skipped due to an active authentication cooldown window.
    pub fn active_backup_auth_cooldown_warnings(&self) -> Vec<String> {
        let guard = self.providers.lock();
        let mut out = Vec::new();
        for p in guard.iter() {
            let (enabled, name) = {
                let c = p.config.lock();
                (c.enabled, c.name.clone())
            };
            if !enabled || !p.is_auth_locked() {
                continue;
            }
            if p.auth_backoff_until.lock().is_some() {
                let reason = p
                    .last_error
                    .lock()
                    .clone()
                    .unwrap_or_else(|| "Authentication failed".to_string());
                out.push(format!(
                    "Provider '{name}' skipped during authentication cooldown: {reason}"
                ));
            }
        }
        out
    }

    /// Returns `true` if `provider` is configured as optional or has strictly lower priority
    /// (higher numeric priority value) than at least one other enabled provider.
    fn is_backup_priority_provider(&self, provider: &ProviderRuntime) -> bool {
        let (is_opt, prio) = {
            let c = provider.config.lock();
            (c.optional, c.priority)
        };
        if is_opt {
            return true;
        }
        let min_enabled_prio = self
            .providers
            .lock()
            .iter()
            .filter(|p| p.config.lock().enabled)
            .map(|p| p.config.lock().priority)
            .min()
            .unwrap_or(prio);
        prio > min_enabled_prio
    }

    /// Returns `true` if another provider in the pool is genuinely eligible to serve an article
    /// with the given `post_date` and `excluded_servers` (distinct from merely being `enabled`
    /// in config: respects retention, exclusions, quota exhaustion, and permanent auth locks).
    fn has_other_eligible_provider_for_article(
        &self,
        exclude_name: &str,
        post_date: Option<i64>,
        excluded_servers: &HashSet<String>,
    ) -> bool {
        self.providers.lock().iter().any(|p| {
            let (name, enabled, retention_days) = {
                let c = p.config.lock();
                (c.name.clone(), c.enabled, c.retention_days)
            };
            enabled
                && name != exclude_name
                && !excluded_servers.contains(&name)
                && !p.quota_exhausted.load(Ordering::Relaxed)
                && !p.is_auth_locked()
                && Self::provider_matches_post_date(retention_days, post_date)
        })
    }

    /// Returns `true` if another enabled provider in the pool is currently healthy and able to
    /// serve unrelated jobs (e.g. a healthy primary while a backup provider backs off).
    fn has_other_healthy_enabled_provider(&self, exclude_name: &str) -> bool {
        let now = Instant::now();
        self.providers.lock().iter().any(|p| {
            let (name, enabled) = {
                let c = p.config.lock();
                (c.name.clone(), c.enabled)
            };
            if !enabled
                || name == exclude_name
                || p.quota_exhausted.load(Ordering::Relaxed)
                || p.is_auth_locked()
            {
                return false;
            }
            let in_backoff = p.backoff_until.lock().is_some_and(|until| now < until);
            !in_backoff
        })
    }

    fn wait_scope_for_provider(
        &self,
        provider: &ProviderRuntime,
        is_required: bool,
    ) -> ProviderWaitScope {
        if is_required {
            return ProviderWaitScope::GlobalQueue;
        }
        let srv_name = provider.config.lock().name.clone();
        if self.is_backup_priority_provider(provider)
            && self.has_other_healthy_enabled_provider(&srv_name)
        {
            ProviderWaitScope::JobOnly
        } else {
            ProviderWaitScope::GlobalQueue
        }
    }

    /// Compute the wait scope for a named provider (used by engine fallback paths so all paths
    /// share the same scheduling policy).
    pub fn wait_scope_for_server_name(&self, server_name: &str) -> ProviderWaitScope {
        let provider = self
            .providers
            .lock()
            .iter()
            .find(|p| p.config.lock().name == server_name)
            .cloned();
        if let Some(p) = provider {
            let is_required = p.config.lock().required;
            self.wait_scope_for_provider(&p, is_required)
        } else {
            ProviderWaitScope::GlobalQueue
        }
    }

    /// Single source of truth deciding how to handle a temporary provider failure
    /// (`ConnectionLimit` or `TemporaryAuthUnavailable`) across batch, static stream, dynamic
    /// stream, and PAR2 recovery fetches.
    #[allow(clippy::too_many_arguments)]
    fn decide_temporary_provider_failure(
        &self,
        provider: &ProviderRuntime,
        is_required: bool,
        is_optional: bool,
        has_failover: bool,
        g_idx: usize,
        post_date: Option<i64>,
        excluded_servers: &HashSet<String>,
    ) -> TemporaryProviderDecision {
        let srv_name = provider.config.lock().name.clone();
        let has_other_eligible = g_idx > 0
            || has_failover
            || self.has_other_eligible_provider_for_article(&srv_name, post_date, excluded_servers);

        if !is_required && is_optional && has_other_eligible {
            return TemporaryProviderDecision::SkipOptional;
        }

        let scope = self.wait_scope_for_provider(provider, is_required);
        if !is_required && has_failover {
            TemporaryProviderDecision::FailoverCarryingLimit { scope }
        } else {
            TemporaryProviderDecision::WaitProvider { scope }
        }
    }

    fn should_skip_connect_limit_backoff(
        &self,
        srv_cfg: &ServerConfig,
        err: &NntpError,
        ctx: &ArticleProviderContext,
    ) -> bool {
        !srv_cfg.required
            && srv_cfg.optional
            && matches!(err, NntpError::TemporaryAuthUnavailable(_))
            && self.has_other_eligible_provider_for_article(
                &srv_cfg.name,
                ctx.post_date,
                &ctx.excluded_servers,
            )
    }

    fn apply_optional_temporary_skip(&self, provider: &ProviderRuntime, err: &NntpError) -> String {
        let srv_name = provider.config.lock().name.clone();
        if matches!(err, NntpError::TemporaryAuthUnavailable(_)) {
            self.record_auth_failure(provider, err, true);
            format!(
                "Optional provider '{}' authentication service temporarily unavailable: {}",
                srv_name, err
            )
        } else {
            let _ = self.apply_connection_limit_backoff(provider, err);
            format!("Optional provider '{}' temporarily skipped: {}", srv_name, err)
        }
    }

    /// Maximum automatic retry waves before escalating to manual resume (`GlobalQueue`) or
    /// terminal provider-unavailable failure (`JobOnly`).
    pub const MAX_AUTO_RETRY_ROUNDS: usize = MAX_AUTO_RETRY_LIMIT_ROUNDS;

    /// Return the monotonic recovery/success epoch for a named provider. Increments whenever a
    /// fresh connection or article fetch succeeds on that provider, allowing deferred jobs to
    /// wake immediately once another job proves the provider has recovered.
    pub fn provider_success_epoch(&self, server_name: &str) -> u64 {
        self.providers
            .lock()
            .iter()
            .find(|p| p.config.lock().name == server_name)
            .map(|p| p.success_epoch.load(Ordering::Acquire))
            .unwrap_or(0)
    }

    /// Return the exact active `backoff_until` instant for a named provider if still in the future,
    /// so all jobs deferred on the same provider backoff wave align to the exact same wake instant.
    pub fn provider_backoff_until(&self, server_name: &str) -> Option<Instant> {
        let now = Instant::now();
        self.providers
            .lock()
            .iter()
            .find(|p| p.config.lock().name == server_name)
            .and_then(|p| *p.backoff_until.lock())
            .filter(|&until| until > now)
    }

    /// Clear temporary backoff state for a single named provider so a per-job deferred retry can
    /// probe it again while leaving other providers' active backoffs untouched.
    pub fn clear_provider_backoff_for_server(&self, server_name: &str) {
        let guard = self.providers.lock();
        for p in guard.iter() {
            if p.config.lock().name == server_name {
                *p.backoff_until.lock() = None;
                p.in_limit_backoff.store(false, Ordering::Release);
                p.consecutive_failures.store(0, Ordering::Relaxed);
                if p.auth_backoff_until.lock().is_some() {
                    *p.auth_backoff_until.lock() = None;
                    p.auth_failed.store(false, Ordering::Release);
                }
                break;
            }
        }
    }

    /// Clear temporary backoff windows so an automatic timed retry can probe again,
    /// while preserving escalated pause round counters and credential-failure locks.
    pub fn clear_provider_backoffs_for_auto_retry(&self) {
        let guard = self.providers.lock();
        for p in guard.iter() {
            *p.backoff_until.lock() = None;
            p.in_limit_backoff.store(false, Ordering::Release);
            p.consecutive_failures.store(0, Ordering::Relaxed);
        }
    }

    /// Fully reset temporary backoff timers, escalation rounds, and credential-failure locks
    /// across all providers (called on explicit user resume or config reload).
    pub fn reset_provider_failures_on_manual_resume(&self) {
        let guard = self.providers.lock();
        for p in guard.iter() {
            *p.backoff_until.lock() = None;
            p.in_limit_backoff.store(false, Ordering::Release);
            p.limit_pause_rounds.store(0, Ordering::Relaxed);
            p.auth_failed.store(false, Ordering::Release);
            *p.auth_backoff_until.lock() = None;
            p.auth_fail_rounds.store(0, Ordering::Relaxed);
            p.consecutive_failures.store(0, Ordering::Relaxed);
        }
    }

    /// Backwards-compatible alias clearing temporary backoffs and failure locks.
    pub fn clear_provider_backoffs(&self) {
        self.reset_provider_failures_on_manual_resume();
    }

    fn compute_connection_limit_backoff(&self, fails: usize) -> Duration {
        let base = *self.connection_limit_backoff_base.lock();
        let shift = fails.saturating_sub(1).min(4) as u32;
        let mult = 1u32 << shift;
        base.saturating_mul(mult).min(CONNECTION_LIMIT_BACKOFF_MAX)
    }

    fn pause_secs_for_cooldown(&self, cooldown: Duration) -> u64 {
        let base = *self.connection_limit_backoff_base.lock();
        if base >= Duration::from_secs(1) {
            cooldown.as_secs().max(DEFAULT_PROVIDER_LIMIT_PAUSE_SECS)
        } else {
            cooldown.as_secs().max(1)
        }
    }

    /// Compute escalating queue pause / deferral duration for a provider that exhausted retries,
    /// incrementing its persistent pause round & wave counters and extending its active backoff
    /// window so concurrent/subsequent jobs align to the same wave without redundant probes.
    fn next_escalated_pause_for_provider(
        &self,
        provider: &ProviderRuntime,
        cooldown: Duration,
        scope: ProviderWaitScope,
    ) -> (u64, bool, u64) {
        let round = provider.limit_pause_rounds.fetch_add(1, Ordering::Relaxed) + 1;
        let wave_id = provider.limit_wave_id.fetch_add(1, Ordering::AcqRel) + 1;
        let base = *self.connection_limit_backoff_base.lock();
        let secs = if scope == ProviderWaitScope::JobOnly && round == 1 {
            if base >= Duration::from_secs(1) {
                base.as_secs().clamp(1, MAX_PROVIDER_LIMIT_PAUSE_SECS)
            } else {
                1
            }
        } else {
            let step_base = if base >= Duration::from_secs(1) {
                self.pause_secs_for_cooldown(cooldown)
            } else {
                1
            };
            let shift = round.saturating_sub(1).min(6) as u32;
            step_base
                .saturating_mul(1u64 << shift)
                .min(MAX_PROVIDER_LIMIT_PAUSE_SECS)
        };
        let manual = round > MAX_AUTO_RETRY_LIMIT_ROUNDS;
        let target_until = Instant::now() + Duration::from_secs(secs);
        provider.in_limit_backoff.store(true, Ordering::Release);
        {
            let mut bu = provider.backoff_until.lock();
            if bu.is_none_or(|existing| target_until > existing) {
                *bu = Some(target_until);
            }
        }
        (secs, manual, wave_id)
    }

    /// Peek or compute the next escalated pause parameters for a named provider (used as
    /// fallback by engine error paths so pause duration is never hardcoded).
    pub fn next_escalated_pause_for_server_name(&self, server_name: &str) -> (u64, bool, u64) {
        let provider = self
            .providers
            .lock()
            .iter()
            .find(|p| p.config.lock().name == server_name)
            .cloned();
        if let Some(p) = provider {
            let cooldown = p
                .remaining_backoff()
                .unwrap_or_else(|| *self.connection_limit_backoff_base.lock());
            let is_required = p.config.lock().required;
            let scope = self.wait_scope_for_provider(&p, is_required);
            return self.next_escalated_pause_for_provider(&p, cooldown, scope);
        }
        let base = *self.connection_limit_backoff_base.lock();
        let secs = if base >= Duration::from_secs(1) {
            DEFAULT_PROVIDER_LIMIT_PAUSE_SECS
        } else {
            1
        };
        (secs, false, 0)
    }

    fn apply_connection_limit_backoff(&self, provider: &ProviderRuntime, err: &NntpError) -> Duration {
        *provider.last_error.lock() = Some(err.to_string());
        provider.in_limit_backoff.store(true, Ordering::Release);
        let now = Instant::now();
        let mut bu = provider.backoff_until.lock();
        if let Some(until) = *bu {
            if now < until {
                // Another concurrent worker already set a future cooldown for this wave.
                return until.saturating_duration_since(now);
            }
        }
        let fails = provider.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        let cooldown = self.compute_connection_limit_backoff(fails);
        *bu = Some(now + cooldown);
        cooldown
    }

    fn provider_matches_post_date(retention_days: u32, post_date: Option<i64>) -> bool {
        if retention_days == 0 {
            return true;
        }
        if let Some(pdate) = post_date {
            let age_secs = Timestamp::now().as_second().saturating_sub(pdate);
            let max_secs = (retention_days as i64) * 86_400;
            return age_secs <= max_secs;
        }
        true
    }

    fn temporary_unavailable_from_backoff(
        &self,
        post_date: Option<i64>,
        excluded_servers: &HashSet<String>,
        only_higher_priority_than: Option<u8>,
        include_optional: bool,
    ) -> Option<TemporaryProviderUnavailable> {
        let now = Instant::now();
        let providers = self.providers.lock().clone();
        let mut best: Option<(Duration, Arc<ProviderRuntime>, String, String, u64)> = None;
        for p in providers {
            let (name, enabled, retention_days, priority, optional) = {
                let cfg = p.config.lock();
                (
                    cfg.name.clone(),
                    cfg.enabled,
                    cfg.retention_days,
                    cfg.priority,
                    cfg.optional,
                )
            };
            if !enabled
                || (optional && !include_optional)
                || excluded_servers.contains(&name)
                || p.quota_exhausted.load(Ordering::Relaxed)
                || p.is_auth_locked()
                || !Self::provider_matches_post_date(retention_days, post_date)
            {
                continue;
            }
            if let Some(max_prio) = only_higher_priority_than {
                if priority > max_prio {
                    continue;
                }
            }
            if !p.in_limit_backoff.load(Ordering::Acquire) {
                continue;
            }
            let success_epoch_at_failure = p.success_epoch.load(Ordering::Acquire);
            let backoff_until = *p.backoff_until.lock();
            if let Some(until) = backoff_until {
                if now < until {
                    let rem = until.saturating_duration_since(now);
                    let reason = p
                        .last_error
                        .lock()
                        .clone()
                        .unwrap_or_else(|| "Waiting for provider retry window".to_string());
                    if best.as_ref().is_none_or(|(d, _, _, _, _)| rem < *d) {
                        best = Some((rem, p, name, reason, success_epoch_at_failure));
                    }
                }
            }
        }
        best.map(|(rem, p, server_name, reason, success_epoch_at_failure)| {
            let round = p.limit_pause_rounds.load(Ordering::Relaxed);
            let wave_id = p.limit_wave_id.load(Ordering::Acquire);
            let is_required = p.config.lock().required;
            let scope = self.wait_scope_for_provider(&p, is_required);
            let secs = if wave_id > 0 {
                // `backoff_until` already encodes the escalated wave expiry; round up to whole
                // seconds so no waiter wakes before the shared wave window ends.
                let rem_ceil = rem.as_secs() + u64::from(rem.subsec_nanos() > 0);
                rem_ceil.clamp(1, MAX_PROVIDER_LIMIT_PAUSE_SECS)
            } else {
                let base = *self.connection_limit_backoff_base.lock();
                if scope == ProviderWaitScope::JobOnly && round == 0 {
                    if base >= Duration::from_secs(1) {
                        base.as_secs().clamp(1, MAX_PROVIDER_LIMIT_PAUSE_SECS)
                    } else {
                        1
                    }
                } else {
                    let step_base = if base >= Duration::from_secs(1) {
                        self.pause_secs_for_cooldown(rem)
                    } else {
                        1
                    };
                    let shift = round.min(6) as u32;
                    step_base
                        .saturating_mul(1u64 << shift)
                        .min(MAX_PROVIDER_LIMIT_PAUSE_SECS)
                }
            };
            TemporaryProviderUnavailable {
                server_name,
                reason,
                retry_after_secs: secs,
                manual_resume_required: scope == ProviderWaitScope::GlobalQueue
                    && round > MAX_AUTO_RETRY_LIMIT_ROUNDS,
                scope,
                wave_id,
                from_active_backoff: true,
                success_epoch_at_failure,
                single_retry_only: false,
            }
        })
    }

    fn auth_failure_from_disabled_providers(
        &self,
        post_date: Option<i64>,
        excluded_servers: &HashSet<String>,
        strictly_higher_priority_than: Option<u8>,
    ) -> Option<ProviderAuthFailure> {
        let providers = self.providers.lock().clone();
        let mut best: Option<(u8, String, String)> = None;
        for p in providers {
            let (name, enabled, retention_days, priority, optional) = {
                let cfg = p.config.lock();
                (
                    cfg.name.clone(),
                    cfg.enabled,
                    cfg.retention_days,
                    cfg.priority,
                    cfg.optional,
                )
            };
            if !enabled
                || optional
                || excluded_servers.contains(&name)
                || !p.is_auth_locked()
                || !Self::provider_matches_post_date(retention_days, post_date)
            {
                continue;
            }
            if let Some(live_prio) = strictly_higher_priority_than {
                if priority >= live_prio {
                    continue;
                }
            }
            let reason = p
                .last_error
                .lock()
                .clone()
                .unwrap_or_else(|| "Authentication failed".to_string());
            if best.as_ref().is_none_or(|(bp, _, _)| priority < *bp) {
                best = Some((priority, name, reason));
            }
        }
        best.map(|(_, server_name, reason)| ProviderAuthFailure {
            server_name,
            reason,
        })
    }

    pub fn current_bytes_per_sec(&self) -> f64 {
        self.speed_meter.lock().bytes_per_sec()
    }

    /// Record bytes for a named server at an explicit timestamp (evaluated in local time).
    pub fn record_server_bytes_at(&self, name: &str, bytes: u64, ts: Timestamp) {
        for p in self.providers.lock().iter() {
            if p.config.lock().name == name {
                p.record_bytes_at(bytes, ts);
                break;
            }
        }
    }

    /// Snapshot all server stats evaluated at an explicit timestamp (in local time).
    pub fn all_stats_at(&self, ts: Timestamp) -> Vec<ServerStatsRecord> {
        self.providers
            .lock()
            .iter()
            .map(|p| p.snapshot_stats_at(ts))
            .collect()
    }

    /// Check all enabled servers for expired or soon-expiring `expire_date` (YYYY-MM-DD, within 7 days).
    pub fn check_expiry_alerts(&self) -> Vec<(String, String)> {
        let today = nzbrush_core::schedule::local_timezone()
            .to_datetime(Timestamp::now())
            .date();
        let mut alerts = Vec::new();
        for p in self.providers.lock().iter() {
            let cfg = p.config.lock();
            if !cfg.enabled {
                continue;
            }
            if let Some(ref exp_str) = cfg.expire_date {
                if let Ok(exp_date) = exp_str.trim().parse::<Date>() {
                    let days_left = today.until(exp_date).map(|s| s.get_days()).unwrap_or(0);
                    if days_left < 0 {
                        alerts.push((
                            cfg.name.clone(),
                            format!("Server '{}' expired on {exp_str}", cfg.name),
                        ));
                    } else if days_left <= 7 {
                        alerts.push((
                            cfg.name.clone(),
                            format!(
                                "Server '{}' expires in {days_left} day(s) ({exp_str})",
                                cfg.name
                            ),
                        ));
                    }
                }
            }
        }
        alerts
    }

    /// Add or replace a server configuration live in the pool.
    pub fn upsert_server(&self, cfg: ServerConfig) {
        let mut guard = self.providers.lock();
        if let Some(existing) = guard.iter().find(|p| p.config.lock().name == cfg.name) {
            *existing.config.lock() = cfg;
            *existing.backoff_until.lock() = None;
            existing.in_limit_backoff.store(false, Ordering::Release);
            existing.limit_pause_rounds.store(0, Ordering::Relaxed);
            existing.auth_failed.store(false, Ordering::Release);
            *existing.auth_backoff_until.lock() = None;
            existing.auth_fail_rounds.store(0, Ordering::Relaxed);
            existing.consecutive_failures.store(0, Ordering::Relaxed);
        } else {
            guard.push(Arc::new(ProviderRuntime::new(cfg, None)));
        }
    }

    /// Remove a server by name from the pool.
    pub fn remove_server(&self, name: &str) -> bool {
        let mut guard = self.providers.lock();
        let before = guard.len();
        guard.retain(|p| p.config.lock().name != name);
        guard.len() != before
    }

    pub fn update_proxy(&self, proxy: ProxyConfig) {
        *self.proxy.lock() = proxy;
    }

    pub fn set_server_enabled(&self, name: &str, enabled: bool) -> bool {
        let guard = self.providers.lock();
        for p in guard.iter() {
            let mut cfg = p.config.lock();
            if cfg.name == name {
                cfg.enabled = enabled;
                if enabled {
                    *p.backoff_until.lock() = None;
                    p.in_limit_backoff.store(false, Ordering::Release);
                    p.limit_pause_rounds.store(0, Ordering::Relaxed);
                    p.auth_failed.store(false, Ordering::Release);
                    *p.auth_backoff_until.lock() = None;
                    p.auth_fail_rounds.store(0, Ordering::Relaxed);
                    p.consecutive_failures.store(0, Ordering::Relaxed);
                }
                return true;
            }
        }
        false
    }

    pub fn reset_quotas(&self) {
        let guard = self.providers.lock();
        for p in guard.iter() {
            p.quota_exhausted.store(false, Ordering::Relaxed);
            *p.backoff_until.lock() = None;
        }
    }

    /// Close all idle connections (called when queue is empty or paused).
    pub async fn disconnect_idle(&self) {
        let conns: Vec<NntpConnection> = {
            let guard = self.providers.lock();
            let mut out = Vec::new();
            for p in guard.iter() {
                let mut idle = p.idle_conns.lock();
                let mut closed = 0usize;
                while let Some(c) = idle.pop_front() {
                    out.push(c);
                    closed += 1;
                }
                if closed > 0 {
                    loop {
                        let cur = p.active_conns.load(Ordering::Acquire);
                        if p.active_conns
                            .compare_exchange_weak(
                                cur,
                                cur.saturating_sub(closed),
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            )
                            .is_ok()
                        {
                            break;
                        }
                    }
                }
            }
            out
        };
        for c in conns {
            c.quit().await;
        }
    }

    pub fn active_connection_count(&self) -> usize {
        self.providers
            .lock()
            .iter()
            .map(|p| p.active_conns.load(Ordering::Relaxed))
            .sum()
    }

    /// Return live `(active_conns, idle_conns, current_bps)` per configured server name.
    pub fn server_runtime_metrics(&self) -> HashMap<String, (usize, usize, u64)> {
        self.providers
            .lock()
            .iter()
            .map(|p| {
                let name = p.config.lock().name.clone();
                let active = p.active_conns.load(Ordering::Relaxed);
                let idle = p.idle_conns.lock().len();
                let bps = p.current_bps();
                (name, (active, idle, bps))
            })
            .collect()
    }

    /// Reset statistics for one named server or all servers (`scope`: `"day" | "week" | "month" | "all"`).
    pub fn reset_server_stats(&self, server_name: Option<&str>, scope: &str) -> Vec<ServerStatsRecord> {
        let guard = self.providers.lock();
        for p in guard.iter() {
            let matches = server_name
                .map(|n| p.config.lock().name == n)
                .unwrap_or(true);
            if matches {
                p.reset_stats(scope);
            }
        }
        guard.iter().map(|p| p.snapshot_stats()).collect()
    }

    pub fn all_stats(&self) -> Vec<ServerStatsRecord> {
        self.providers
            .lock()
            .iter()
            .map(|p| p.snapshot_stats())
            .collect()
    }

    pub fn pipeline_depth_for(&self, provider: &ProviderRuntime) -> usize {
        provider
            .config
            .lock()
            .articles_per_request
            .unwrap_or_else(|| self.default_pipeline_depth.load(Ordering::Relaxed))
            .max(1)
    }

    /// Return providers grouped by priority (0 highest .. 99 lowest).
    /// Within each priority group, servers with available idle permits are ordered first.
    fn priority_groups(&self, post_date: Option<i64>) -> Vec<Vec<Arc<ProviderRuntime>>> {
        let providers = self.providers.lock().clone();
        let mut by_prio: BTreeMap<u8, Vec<Arc<ProviderRuntime>>> = BTreeMap::new();
        for p in providers {
            if p.is_available(post_date) {
                let prio = p.config.lock().priority;
                by_prio.entry(prio).or_default().push(p);
            }
        }
        let mut groups = Vec::with_capacity(by_prio.len());
        for (_, mut list) in by_prio {
            // Prefer servers that currently have free connection permits
            list.sort_by_key(|p| (!p.has_idle_capacity(), p.active_conns.load(Ordering::Relaxed)));
            groups.push(list);
        }
        groups
    }

    /// Check article availability using `STAT` across priority groups (pre-check).
    pub async fn stat_article(
        &self,
        bracketed_id: &str,
        group: Option<&str>,
        post_date: Option<i64>,
    ) -> NntpResult<bool> {
        let groups = self.priority_groups(post_date);
        if groups.is_empty() {
            if let Some(tu) =
                self.temporary_unavailable_from_backoff(post_date, &HashSet::new(), None, true)
            {
                return Err(NntpError::ConnectionLimit(tu.reason));
            }
            if let Some(af) =
                self.auth_failure_from_disabled_providers(post_date, &HashSet::new(), None)
            {
                return Err(NntpError::AuthFailed(af.reason));
            }
            return Ok(false);
        }
        let mut saw_healthy_miss = false;
        let mut last_limit_err: Option<NntpError> = None;
        let mut last_primary_auth_err: Option<NntpError> = None;
        let article_ctx = ArticleProviderContext {
            post_date,
            excluded_servers: Arc::new(HashSet::new()),
        };
        for prio_group in groups {
            for provider in prio_group {
                let permit = provider
                    .permits
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| NntpError::ConnectionClosed)?;
                let mut conn = match self.checkout_conn(&provider, &article_ctx).await {
                    Ok(c) => c,
                    Err(e) => {
                        if e.is_temporary_provider_backoff() {
                            last_limit_err = Some(e);
                        } else if matches!(e, NntpError::AuthFailed(_)) {
                            let is_backup = self.is_backup_priority_provider(&provider);
                            self.record_auth_failure(&provider, &e, is_backup);
                            if !is_backup && last_primary_auth_err.is_none() {
                                last_primary_auth_err = Some(e);
                            }
                        }
                        drop(permit);
                        continue;
                    }
                };
                if let Some(g) = group {
                    if provider.config.lock().send_group {
                        let _ = conn.ensure_group(g).await;
                    }
                }
                let res = conn.stat_article(bracketed_id).await;
                match res {
                    Ok(true) => {
                        self.checkin_conn(&provider, conn);
                        drop(permit);
                        return Ok(true);
                    }
                    Ok(false) => {
                        saw_healthy_miss = true;
                        self.checkin_conn(&provider, conn);
                        drop(permit);
                    }
                    Err(e) => {
                        if e.is_temporary_provider_backoff() {
                            self.apply_connection_limit_backoff(&provider, &e);
                            last_limit_err = Some(e);
                        } else if matches!(e, NntpError::AuthFailed(_)) {
                            let is_backup = self.is_backup_priority_provider(&provider);
                            self.record_auth_failure(&provider, &e, is_backup);
                            if !is_backup && last_primary_auth_err.is_none() {
                                last_primary_auth_err = Some(e);
                            }
                        }
                        provider.active_conns.fetch_sub(1, Ordering::Relaxed);
                        drop(permit);
                    }
                }
            }
        }
        if let Some(err) = last_limit_err {
            return Err(err);
        }
        if !saw_healthy_miss {
            if let Some(err) = last_primary_auth_err {
                return Err(err);
            }
        }
        Ok(false)
    }

    /// Fetch a batch of articles using priority-group failover and per-connection pipelining
    ///.
    ///
    /// - Articles in a batch are first tried on priority group 0 (trying all servers in group 0
    ///   before moving to priority group 1!).
    /// - If a connection drops mid-pipeline, only unconfirmed/incomplete articles are
    ///   retried on a fresh connection up to `max_art_tries`.
    /// - If a `Required` server fails to connect/auth/quota/timeout, stops immediately and reports
    ///   `required_failure` without querying lower-priority fill servers.
    pub async fn fetch_batch(
        &self,
        bracketed_ids: &[String],
        group: Option<&str>,
        post_date: Option<i64>,
    ) -> BatchFetchOutcome {
        let none = HashSet::new();
        self.fetch_batch_excluding(bracketed_ids, group, post_date, &none)
            .await
    }

    /// Fetch a batch of articles across available providers, skipping any server names in
    /// `excluded_servers` (used to fail over corrupt-CRC/bad-yEnc articles to backup providers).
    pub async fn fetch_batch_excluding(
        &self,
        bracketed_ids: &[String],
        group: Option<&str>,
        post_date: Option<i64>,
        excluded_servers: &HashSet<String>,
    ) -> BatchFetchOutcome {
        let n = bracketed_ids.len();
        type SlotResult = Option<NntpResult<(String, Vec<u8>)>>;
        let mut results: Vec<SlotResult> = (0..n).map(|_| None).collect();
        let mut required_failure: Option<RequiredServerFailure> = None;
        let mut temporary_unavailable: Option<TemporaryProviderUnavailable> = None;
        let mut auth_failure: Option<ProviderAuthFailure> = None;
        let mut provider_warnings: Vec<String> = Vec::new();
        let mut saw_healthy_430: Vec<bool> = vec![false; n];
        let mut quota_alerts: Vec<String> = Vec::new();
        let max_tries = self.max_art_tries.load(Ordering::Relaxed).max(1);

        let prio_groups: Vec<Vec<Arc<ProviderRuntime>>> = self
            .priority_groups(post_date)
            .into_iter()
            .map(|grp| {
                grp.into_iter()
                    .filter(|p| !excluded_servers.contains(&p.config.lock().name))
                    .collect::<Vec<_>>()
            })
            .filter(|grp| !grp.is_empty())
            .collect();
        if prio_groups.is_empty() {
            if let Some(tu) =
                self.temporary_unavailable_from_backoff(post_date, excluded_servers, None, true)
            {
                return BatchFetchOutcome {
                    results: (0..n)
                        .map(|_| Err(NntpError::ConnectionLimit(tu.reason.clone())))
                        .collect(),
                    required_failure: None,
                    temporary_unavailable: Some(tu),
                    auth_failure: None,
                    provider_warnings,
                    quota_alerts,
                };
            }
            if let Some(af) =
                self.auth_failure_from_disabled_providers(post_date, excluded_servers, None)
            {
                return BatchFetchOutcome {
                    results: (0..n)
                        .map(|_| Err(NntpError::AuthFailed(af.reason.clone())))
                        .collect(),
                    required_failure: None,
                    temporary_unavailable: None,
                    auth_failure: Some(af),
                    provider_warnings,
                    quota_alerts,
                };
            }
            return BatchFetchOutcome {
                results: (0..n)
                    .map(|_| Err(NntpError::ConnectFailed("No enabled/available NNTP servers".into())))
                    .collect(),
                required_failure: None,
                temporary_unavailable: None,
                auth_failure: None,
                provider_warnings,
                quota_alerts,
            };
        }

        let first_live_prio = prio_groups[0]
            .iter()
            .map(|p| p.config.lock().priority)
            .min()
            .unwrap_or(0);
        let skipped_limit_tu =
            self.temporary_unavailable_from_backoff(post_date, excluded_servers, None, false);
        let skipped_primary_auth = self.auth_failure_from_disabled_providers(
            post_date,
            excluded_servers,
            Some(first_live_prio),
        );
        let mut limit_hit_by_slot: Vec<Option<TemporaryProviderUnavailable>> =
            vec![skipped_limit_tu; n];
        let mut auth_hit_by_slot: Vec<Option<ProviderAuthFailure>> =
            vec![skipped_primary_auth; n];

        let total_providers: usize = prio_groups.iter().map(|g| g.len()).sum();
        let mut seen_providers = 0usize;
        let article_ctx = ArticleProviderContext {
            post_date,
            excluded_servers: Arc::new(excluded_servers.clone()),
        };

        'group_loop: for (g_idx, prio_group) in prio_groups.into_iter().enumerate() {
            for provider in prio_group {
                seen_providers += 1;
                let has_more_providers = seen_providers < total_providers;
                let pending_indices: Vec<usize> = (0..n)
                    .filter(|&i| !matches!(results[i], Some(Ok(_))))
                    .collect();
                if pending_indices.is_empty() {
                    break 'group_loop;
                }

                let (srv_name, is_required, is_optional, send_group) = {
                    let c = provider.config.lock();
                    (c.name.clone(), c.required, c.optional, c.send_group)
                };

                let depth = self.pipeline_depth_for(&provider);
                let mut cursor = 0usize;
                let mut switch_to_next_provider = false;

                while cursor < pending_indices.len() && !switch_to_next_provider {
                    let end = (cursor + depth).min(pending_indices.len());
                    let mut slice_indices: Vec<usize> = pending_indices[cursor..end].to_vec();
                    let mut attempt = 0usize;

                    while !slice_indices.is_empty() && attempt < max_tries {
                        attempt += 1;
                        if attempt > 1 {
                            self.total_retries.fetch_add(1, Ordering::Relaxed);
                        }

                        let permit = match provider.permits.clone().acquire_owned().await {
                            Ok(p) => p,
                            Err(_) => break,
                        };

                        let mut conn = match self.checkout_conn(&provider, &article_ctx).await {
                            Ok(c) => c,
                            Err(e) => {
                                drop(permit);
                                if e.is_temporary_provider_backoff() {
                                    match self.decide_temporary_provider_failure(
                                        &provider,
                                        is_required,
                                        is_optional,
                                        has_more_providers,
                                        g_idx,
                                        post_date,
                                        excluded_servers,
                                    ) {
                                        TemporaryProviderDecision::SkipOptional => {
                                            let warn_msg =
                                                self.apply_optional_temporary_skip(&provider, &e);
                                            if !provider_warnings.contains(&warn_msg) {
                                                provider_warnings.push(warn_msg);
                                            }
                                            switch_to_next_provider = true;
                                            break;
                                        }
                                        TemporaryProviderDecision::FailoverCarryingLimit { scope } => {
                                            let success_epoch_at_failure =
                                                provider.success_epoch.load(Ordering::Acquire);
                                            let cooldown =
                                                self.apply_connection_limit_backoff(&provider, &e);
                                            let fail_tu = TemporaryProviderUnavailable {
                                                server_name: srv_name.clone(),
                                                reason: e.to_string(),
                                                retry_after_secs: self
                                                    .pause_secs_for_cooldown(cooldown),
                                                manual_resume_required: false,
                                                scope,
                                                wave_id: 0,
                                                from_active_backoff: false,
                                                success_epoch_at_failure,
                                                single_retry_only: false,
                                            };
                                            for &idx in &pending_indices[cursor..] {
                                                if limit_hit_by_slot[idx].is_none() {
                                                    limit_hit_by_slot[idx] = Some(fail_tu.clone());
                                                }
                                            }
                                            switch_to_next_provider = true;
                                            break;
                                        }
                                        TemporaryProviderDecision::WaitProvider { scope } => {
                                            let success_epoch_at_failure =
                                                provider.success_epoch.load(Ordering::Acquire);
                                            let cooldown =
                                                self.apply_connection_limit_backoff(&provider, &e);
                                            if scope == ProviderWaitScope::GlobalQueue
                                                && attempt < max_tries
                                            {
                                                continue;
                                            }
                                            let (secs, manual, wave_id) = self
                                                .next_escalated_pause_for_provider(
                                                    &provider, cooldown, scope,
                                                );
                                            let tu = TemporaryProviderUnavailable {
                                                server_name: srv_name.clone(),
                                                reason: e.to_string(),
                                                retry_after_secs: secs,
                                                manual_resume_required: manual,
                                                scope,
                                                wave_id,
                                                from_active_backoff: false,
                                                success_epoch_at_failure,
                                                single_retry_only: false,
                                            };
                                            for &idx in &pending_indices[cursor..] {
                                                results[idx] = Some(Err(e.clone()));
                                                if limit_hit_by_slot[idx].is_none() {
                                                    limit_hit_by_slot[idx] = Some(tu.clone());
                                                }
                                            }
                                            temporary_unavailable = Some(tu);
                                            break 'group_loop;
                                        }
                                    }
                                }
                                if e.is_transient_reconnectable() && attempt < max_tries {
                                    tokio::time::sleep(TRANSIENT_RETRY_BACKOFF).await;
                                    continue;
                                }
                                self.record_provider_error(
                                    &provider,
                                    &e,
                                    is_optional,
                                    g_idx,
                                    &mut quota_alerts,
                                );
                                if is_required {
                                    required_failure = Some(RequiredServerFailure {
                                        server_name: srv_name.clone(),
                                        reason: e.to_string(),
                                    });
                                    break 'group_loop;
                                }
                                if matches!(e, NntpError::AuthFailed(_)) {
                                    let warn_msg = format!(
                                        "Provider '{}' authentication failed: {}",
                                        srv_name, e
                                    );
                                    if !provider_warnings.contains(&warn_msg) {
                                        provider_warnings.push(warn_msg);
                                    }
                                    if !is_optional {
                                        let af = ProviderAuthFailure {
                                            server_name: srv_name.clone(),
                                            reason: e.to_string(),
                                        };
                                        for &idx in &pending_indices[cursor..] {
                                            if (g_idx == 0 || !saw_healthy_430[idx])
                                                && auth_hit_by_slot[idx].is_none()
                                            {
                                                auth_hit_by_slot[idx] = Some(af.clone());
                                            }
                                        }
                                    }
                                    switch_to_next_provider = true;
                                    break;
                                }
                                // Move to next server for connection/quota/TLS failures
                                if matches!(
                                    e,
                                    NntpError::QuotaExceeded(_)
                                        | NntpError::Tls(_)
                                        | NntpError::ConnectFailed(_)
                                        | NntpError::Proxy(_)
                                ) {
                                    switch_to_next_provider = true;
                                    break;
                                }
                                continue;
                            }
                        };

                        if send_group {
                            if let Some(g) = group {
                                let _ = conn.ensure_group(g).await;
                            }
                        }

                        let batch_ids: Vec<String> = slice_indices
                            .iter()
                            .map(|&i| bracketed_ids[i].clone())
                            .collect();

                        let (batch_res, healthy) = conn.fetch_bodies_pipelined(&batch_ids).await;
                        if healthy {
                            self.checkin_conn(&provider, conn);
                        } else {
                            provider.active_conns.fetch_sub(1, Ordering::Relaxed);
                        }
                        drop(permit);

                        let mut next_retry_indices = Vec::new();
                        let mut fatal_server_err: Option<NntpError> = None;

                        for (slot_idx, res) in slice_indices.iter().copied().zip(batch_res) {
                            provider.articles_tried.fetch_add(1, Ordering::Relaxed);
                            match res {
                                Ok(body) => {
                                    let blen = body.len() as u64;
                                    provider.articles_success.fetch_add(1, Ordering::Relaxed);
                                    provider.record_bytes_at(blen, Timestamp::now());
                                    provider.consecutive_failures.store(0, Ordering::Relaxed);
                                    provider.limit_pause_rounds.store(0, Ordering::Relaxed);
                                    provider.success_epoch.fetch_add(1, Ordering::AcqRel);
                                    self.total_bytes_downloaded.fetch_add(blen, Ordering::Relaxed);
                                    self.speed_meter.lock().record(blen);
                                    self.limiter.consume(blen).await;
                                    results[slot_idx] = Ok((srv_name.clone(), body)).into();
                                }
                                Err(NntpError::ArticleNotFound) => {
                                    // 430: definite miss on this server, do NOT retry on same server
                                    provider.articles_failed.fetch_add(1, Ordering::Relaxed);
                                    provider.consecutive_failures.store(0, Ordering::Relaxed);
                                    provider.limit_pause_rounds.store(0, Ordering::Relaxed);
                                    saw_healthy_430[slot_idx] = true;
                                    results[slot_idx] = Some(Err(NntpError::ArticleNotFound));
                                }
                                Err(e) => {
                                    if e.is_temporary_provider_backoff() {
                                        results[slot_idx] = Some(Err(e.clone()));
                                        next_retry_indices.push(slot_idx);
                                        if fatal_server_err.is_none() {
                                            fatal_server_err = Some(e);
                                        }
                                    } else {
                                        provider.articles_failed.fetch_add(1, Ordering::Relaxed);
                                        results[slot_idx] = Some(Err(e.clone()));
                                        if e.is_transient_reconnectable() {
                                            // Transient disconnect, timeout, 503, or transient 502 ->
                                            // drop connection and retry unconfirmed slots on a fresh connection.
                                            next_retry_indices.push(slot_idx);
                                            if fatal_server_err.is_none() {
                                                fatal_server_err = Some(e);
                                            }
                                        } else if matches!(
                                            e,
                                            NntpError::QuotaExceeded(_) | NntpError::AuthFailed(_)
                                        ) {
                                            fatal_server_err = Some(e);
                                        }
                                    }
                                }
                            }
                        }

                        if let Some(ref ferr) = fatal_server_err {
                            if ferr.is_temporary_provider_backoff() {
                                match self.decide_temporary_provider_failure(
                                    &provider,
                                    is_required,
                                    is_optional,
                                    has_more_providers,
                                    g_idx,
                                    post_date,
                                    excluded_servers,
                                ) {
                                    TemporaryProviderDecision::SkipOptional => {
                                        let warn_msg =
                                            self.apply_optional_temporary_skip(&provider, ferr);
                                        if !provider_warnings.contains(&warn_msg) {
                                            provider_warnings.push(warn_msg);
                                        }
                                        switch_to_next_provider = true;
                                        break;
                                    }
                                    TemporaryProviderDecision::FailoverCarryingLimit { scope } => {
                                        let success_epoch_at_failure =
                                            provider.success_epoch.load(Ordering::Acquire);
                                        let cooldown =
                                            self.apply_connection_limit_backoff(&provider, ferr);
                                        let fail_tu = TemporaryProviderUnavailable {
                                            server_name: srv_name.clone(),
                                            reason: ferr.to_string(),
                                            retry_after_secs: self
                                                .pause_secs_for_cooldown(cooldown),
                                            manual_resume_required: false,
                                            scope,
                                            wave_id: 0,
                                            from_active_backoff: false,
                                            success_epoch_at_failure,
                                            single_retry_only: false,
                                        };
                                        for &idx in &pending_indices[cursor..] {
                                            if !matches!(results[idx], Some(Ok(_)))
                                                && limit_hit_by_slot[idx].is_none()
                                            {
                                                limit_hit_by_slot[idx] = Some(fail_tu.clone());
                                            }
                                        }
                                        switch_to_next_provider = true;
                                        break;
                                    }
                                    TemporaryProviderDecision::WaitProvider { scope } => {
                                        let success_epoch_at_failure =
                                            provider.success_epoch.load(Ordering::Acquire);
                                        let cooldown =
                                            self.apply_connection_limit_backoff(&provider, ferr);
                                        if scope == ProviderWaitScope::JobOnly
                                            || attempt >= max_tries
                                        {
                                            let (secs, manual, wave_id) = self
                                                .next_escalated_pause_for_provider(
                                                    &provider, cooldown, scope,
                                                );
                                            let tu = TemporaryProviderUnavailable {
                                                server_name: srv_name.clone(),
                                                reason: ferr.to_string(),
                                                retry_after_secs: secs,
                                                manual_resume_required: manual,
                                                scope,
                                                wave_id,
                                                from_active_backoff: false,
                                                success_epoch_at_failure,
                                                single_retry_only: false,
                                            };
                                            for &idx in &pending_indices[cursor..] {
                                                if !matches!(results[idx], Some(Ok(_)))
                                                    && limit_hit_by_slot[idx].is_none()
                                                {
                                                    limit_hit_by_slot[idx] = Some(tu.clone());
                                                }
                                            }
                                            temporary_unavailable = Some(tu);
                                            break 'group_loop;
                                        }
                                    }
                                }
                            } else if matches!(
                                ferr,
                                NntpError::QuotaExceeded(_) | NntpError::AuthFailed(_)
                            ) {
                                self.record_provider_error(
                                    &provider,
                                    ferr,
                                    is_optional,
                                    g_idx,
                                    &mut quota_alerts,
                                );
                                if is_required {
                                    required_failure = Some(RequiredServerFailure {
                                        server_name: srv_name.clone(),
                                        reason: ferr.to_string(),
                                    });
                                    break 'group_loop;
                                }
                                if matches!(ferr, NntpError::AuthFailed(_)) {
                                    let warn_msg = format!(
                                        "Provider '{}' authentication failed: {}",
                                        srv_name, ferr
                                    );
                                    if !provider_warnings.contains(&warn_msg) {
                                        provider_warnings.push(warn_msg);
                                    }
                                    if !is_optional {
                                        let af = ProviderAuthFailure {
                                            server_name: srv_name.clone(),
                                            reason: ferr.to_string(),
                                        };
                                        for &idx in &pending_indices[cursor..] {
                                            if !matches!(results[idx], Some(Ok(_)))
                                                && (g_idx == 0 || !saw_healthy_430[idx])
                                                && auth_hit_by_slot[idx].is_none()
                                            {
                                                auth_hit_by_slot[idx] = Some(af.clone());
                                            }
                                        }
                                    }
                                }
                                switch_to_next_provider = true;
                                break;
                            } else if attempt >= max_tries {
                                // If all retry attempts exhausted on a Required server for transient failure
                                self.record_provider_error(
                                    &provider,
                                    ferr,
                                    is_optional,
                                    g_idx,
                                    &mut quota_alerts,
                                );
                                if is_required {
                                    required_failure = Some(RequiredServerFailure {
                                        server_name: srv_name.clone(),
                                        reason: ferr.to_string(),
                                    });
                                    break 'group_loop;
                                }
                            } else if !next_retry_indices.is_empty()
                                && matches!(ferr, NntpError::ServiceUnavailable(_))
                            {
                                tokio::time::sleep(TRANSIENT_RETRY_BACKOFF).await;
                            }
                        }

                        slice_indices = next_retry_indices;
                    }

                    cursor = end;
                }
            }
        }

        let mut final_results = Vec::with_capacity(n);
        for (idx, opt) in results.into_iter().enumerate() {
            match opt {
                Some(Ok(v)) => final_results.push(Ok(v)),
                other => {
                    if let Some(tu) = limit_hit_by_slot[idx].take() {
                        if temporary_unavailable.is_none() {
                            temporary_unavailable = Some(tu.clone());
                        }
                        final_results.push(Err(NntpError::ConnectionLimit(tu.reason)));
                    } else if let Some(af) = auth_hit_by_slot[idx].take() {
                        if auth_failure.is_none() {
                            auth_failure = Some(af.clone());
                        }
                        final_results.push(Err(NntpError::AuthFailed(af.reason)));
                    } else if saw_healthy_430[idx] {
                        final_results.push(Err(NntpError::ArticleNotFound));
                    } else {
                        final_results.push(other.unwrap_or(Err(NntpError::ArticleNotFound)));
                    }
                }
            }
        }

        BatchFetchOutcome {
            results: final_results,
            required_failure,
            temporary_unavailable,
            auth_failure,
            provider_warnings,
            quota_alerts,
        }
    }

    /// Return the total number of configured connections across currently available,
    /// non-excluded providers for the given `post_date`.
    pub fn total_available_connections(
        &self,
        post_date: Option<i64>,
        excluded_servers: &HashSet<String>,
    ) -> usize {
        self.priority_groups(post_date)
            .into_iter()
            .flatten()
            .filter_map(|p| {
                let c = p.config.lock();
                if excluded_servers.contains(&c.name) {
                    None
                } else {
                    Some(c.connections.max(1))
                }
            })
            .sum()
    }

    /// Fetch a stream of articles using true per-connection sliding-window pipelining across
    /// priority-grouped providers.
    ///
    /// - Spawns up to each provider's configured `connections` workers concurrently within each
    ///   priority group so every connection stays continuously saturated up to its `pipeline_depth`.
    /// - Immediately emits each completed `FetchWorkResult` on `result_tx` as soon as its `222`
    ///   body finishes, then immediately tops up that connection's in-flight pipeline before
    ///   reading the next reply.
    /// - On transient errors (`503`, transient `502`, `ConnectionClosed`, `Timeout`), drops the
    ///   broken connection, re-queues the failed article and all unconfirmed in-flight articles
    ///   from that connection up to `max_art_tries` on a fresh connection, and fails over to
    ///   remaining providers in the same or lower priority groups if retries are exhausted (or on `430`).
    /// - Checks `cancel` before sending any new `BODY` command; when `cancel` becomes `true`,
    ///   stops issuing new commands immediately and returns unfetched items in
    ///   [`FetchStreamSummary::cancelled_items`].
    pub async fn fetch_stream(
        self: &Arc<Self>,
        items: Vec<FetchWorkItem>,
        options: FetchStreamOptions,
        result_tx: mpsc::Sender<FetchWorkResult>,
        cancel: Arc<AtomicBool>,
    ) -> FetchStreamSummary {
        let mut summary = FetchStreamSummary::default();
        if items.is_empty() {
            return summary;
        }
        if cancel.load(Ordering::Acquire) {
            summary.cancelled_items = items;
            return summary;
        }

        let prio_groups: Vec<Vec<Arc<ProviderRuntime>>> = self
            .priority_groups(options.post_date)
            .into_iter()
            .map(|grp| {
                grp.into_iter()
                    .filter(|p| !options.excluded_servers.contains(&p.config.lock().name))
                    .collect::<Vec<_>>()
            })
            .filter(|grp| !grp.is_empty())
            .collect();

        if prio_groups.is_empty() {
            if let Some(tu) = self.temporary_unavailable_from_backoff(
                options.post_date,
                &options.excluded_servers,
                None,
                true,
            ) {
                summary.temporary_unavailable = Some(tu);
                summary.cancelled_items = items;
                return summary;
            }
            if let Some(af) =
                self.auth_failure_from_disabled_providers(options.post_date, &options.excluded_servers, None)
            {
                summary.auth_failure = Some(af.clone());
                let err = NntpError::AuthFailed(af.reason);
                for item in items {
                    let _ = result_tx
                        .send(FetchWorkResult {
                            id: item.id,
                            message_id: item.message_id,
                            provider_id: af.server_name.clone(),
                            outcome: Err(err.clone()),
                            decoded: None,
                            wire_bytes: 0,
                        })
                        .await;
                }
                return summary;
            }
            let err = NntpError::ConnectFailed("No enabled/available NNTP servers".into());
            for item in items {
                let _ = result_tx
                    .send(FetchWorkResult {
                        id: item.id,
                        message_id: item.message_id,
                        provider_id: String::new(),
                        outcome: Err(err.clone()),
                        decoded: None,
                        wire_bytes: 0,
                    })
                    .await;
            }
            return summary;
        }

        let first_live_prio = prio_groups[0]
            .iter()
            .map(|p| p.config.lock().priority)
            .min()
            .unwrap_or(0);
        let skipped_limit_tu = self.temporary_unavailable_from_backoff(
            options.post_date,
            &options.excluded_servers,
            None,
            false,
        );
        let skipped_primary_auth = self.auth_failure_from_disabled_providers(
            options.post_date,
            &options.excluded_servers,
            Some(first_live_prio),
        );

        let max_tries = self.max_art_tries.load(Ordering::Relaxed).max(1);
        let internal_stop = Arc::new(AtomicBool::new(false));
        let stop_notify = Arc::new(Notify::new());

        // Single lightweight watcher converts external `AtomicBool` cancellation into a `Notify`
        // wakeup for any connection currently blocked on a slow or held socket.
        let watcher_cancel = cancel.clone();
        let watcher_internal = internal_stop.clone();
        let watcher_notify = stop_notify.clone();
        let watcher = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(2));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                if is_stopped(&watcher_cancel, &watcher_internal) {
                    watcher_notify.notify_waiters();
                    break;
                }
            }
        });

        // Track remaining items across priority groups along with their last observed error
        // and whether an earlier provider hit a temporary connection/IP limit.
        struct PendingStreamItem {
            item: FetchWorkItem,
            last_error: Option<(String, NntpError)>,
            connection_limit_hit: Option<TemporaryProviderUnavailable>,
            primary_auth_hit: Option<ProviderAuthFailure>,
            saw_healthy_430: bool,
        }
        let mut remaining: Vec<PendingStreamItem> = items
            .into_iter()
            .map(|item| PendingStreamItem {
                item,
                last_error: None,
                connection_limit_hit: skipped_limit_tu.clone(),
                primary_auth_hit: skipped_primary_auth.clone(),
                saw_healthy_430: false,
            })
            .collect();

        let num_groups = prio_groups.len();
        let article_ctx = ArticleProviderContext {
            post_date: options.post_date,
            excluded_servers: Arc::new(options.excluded_servers.clone()),
        };
        for (g_idx, prio_group) in prio_groups.into_iter().enumerate() {
            let has_next_group = g_idx + 1 < num_groups;
            if remaining.is_empty() || is_stopped(&cancel, &internal_stop) {
                break;
            }

            let num_providers = prio_group.len();
            let queue: VecDeque<QueuedItem> = remaining
                .drain(..)
                .map(|p| QueuedItem {
                    item: p.item,
                    attempts_by_provider: vec![0; num_providers],
                    done_providers: vec![false; num_providers],
                    last_error: p.last_error,
                    connection_limit_hit: p.connection_limit_hit,
                    primary_auth_hit: p.primary_auth_hit,
                    saw_healthy_430: p.saw_healthy_430,
                })
                .collect();

            let work_count = queue.len();
            let mut conns_per_provider: Vec<usize> = Vec::with_capacity(num_providers);
            let mut spawned_total = 0usize;
            for provider in &prio_group {
                let mut conns = provider.config.lock().connections.max(1).min(work_count);
                if options.max_connections > 0 {
                    let budget = options.max_connections.saturating_sub(spawned_total);
                    conns = conns.min(budget);
                }
                spawned_total += conns;
                conns_per_provider.push(conns);
            }
            let shared = Arc::new(Mutex::new(GroupQueueState {
                queue,
                in_flight_total: 0,
                alive_providers: vec![true; num_providers],
                live_workers_by_provider: conns_per_provider.clone(),
                fallthrough: Vec::new(),
                cancelled_out: Vec::new(),
                required_failure: None,
                temporary_unavailable: None,
                auth_failure: None,
                provider_warnings: Vec::new(),
                quota_alerts: Vec::new(),
            }));
            let work_notify = Arc::new(Notify::new());

            let mut handles = Vec::new();
            for (p_idx, provider) in prio_group.into_iter().enumerate() {
                let conns = conns_per_provider[p_idx];

                for _ in 0..conns {
                    let pool = Arc::clone(self);
                    let provider = Arc::clone(&provider);
                    let shared = Arc::clone(&shared);
                    let work_notify = Arc::clone(&work_notify);
                    let result_tx = result_tx.clone();
                    let cancel = Arc::clone(&cancel);
                    let internal_stop = Arc::clone(&internal_stop);
                    let stop_notify = Arc::clone(&stop_notify);
                    let group = options.group.clone();
                    let article_ctx = article_ctx.clone();
                    handles.push(tokio::spawn(async move {
                        pool.run_stream_worker(
                            provider,
                            g_idx,
                            p_idx,
                            has_next_group,
                            max_tries,
                            group,
                            article_ctx,
                            shared,
                            work_notify,
                            result_tx,
                            cancel,
                            internal_stop,
                            stop_notify,
                        )
                        .await;
                    }));
                }
            }

            for h in handles {
                let _ = h.await;
            }

            let mut st = shared.lock();
            for qa in st.quota_alerts.drain(..) {
                if !summary.quota_alerts.contains(&qa) {
                    summary.quota_alerts.push(qa);
                }
            }
            for w in st.provider_warnings.drain(..) {
                if !summary.provider_warnings.contains(&w) {
                    summary.provider_warnings.push(w);
                }
            }
            if let Some(rf) = st.required_failure.take() {
                summary.required_failure = Some(rf);
                internal_stop.store(true, Ordering::Release);
            }
            if let Some(tu) = st.temporary_unavailable.take() {
                if summary.temporary_unavailable.is_none() {
                    summary.temporary_unavailable = Some(tu);
                }
                internal_stop.store(true, Ordering::Release);
            }
            if let Some(af) = st.auth_failure.take() {
                if summary.auth_failure.is_none() {
                    summary.auth_failure = Some(af);
                }
                internal_stop.store(true, Ordering::Release);
            }

            if is_stopped(&cancel, &internal_stop) {
                summary.cancelled_items.append(&mut st.cancelled_out);
                summary
                    .cancelled_items
                    .extend(st.queue.drain(..).map(|q| q.item));
                summary
                    .cancelled_items
                    .extend(st.fallthrough.drain(..).map(|q| q.item));
                break;
            }

            remaining = st
                .fallthrough
                .drain(..)
                .map(|q| PendingStreamItem {
                    item: q.item,
                    last_error: q.last_error,
                    connection_limit_hit: q.connection_limit_hit,
                    primary_auth_hit: q.primary_auth_hit,
                    saw_healthy_430: q.saw_healthy_430,
                })
                .collect();
        }

        watcher.abort();

        if is_stopped(&cancel, &internal_stop) {
            summary
                .cancelled_items
                .extend(remaining.into_iter().map(|p| p.item));
            return summary;
        }

        // If any remaining item was skipped by an earlier provider due to temporary connection/IP
        // limits, keep all remaining items retryable rather than falsely reporting 430 missing.
        if let Some(tu) = remaining
            .iter()
            .find_map(|p| p.connection_limit_hit.clone())
        {
            summary.temporary_unavailable = Some(tu);
            summary
                .cancelled_items
                .extend(remaining.into_iter().map(|p| p.item));
            return summary;
        }

        if let Some(af) = remaining
            .iter()
            .find_map(|p| p.primary_auth_hit.clone())
        {
            summary.auth_failure = Some(af);
        }

        // Any items that failed across every available priority group emit their final error.
        for pending in remaining {
            let (provider_id, err) = if let Some(af) = pending.primary_auth_hit {
                (af.server_name, NntpError::AuthFailed(af.reason))
            } else if pending.saw_healthy_430 {
                (String::new(), NntpError::ArticleNotFound)
            } else {
                pending
                    .last_error
                    .unwrap_or_else(|| (String::new(), NntpError::ArticleNotFound))
            };
            let _ = result_tx
                .send(FetchWorkResult {
                    id: pending.item.id,
                    message_id: pending.item.message_id,
                    provider_id,
                    outcome: Err(err),
                    decoded: None,
                    wire_bytes: 0,
                })
                .await;
        }

        summary
    }

    /// Dynamically stream articles from `work_rx` across priority-grouped providers using
    /// per-connection sliding-window pipelining and fine-grained [`StreamControl`].
    ///
    /// Unlike [`Self::fetch_stream`], this API supports job-level multi-file streaming:
    /// - New articles can be fed continuously across file boundaries without draining connections.
    /// - Failed articles (e.g., `430`) fail over immediately to lower-priority fill groups
    ///   without waiting for the entire stream to drain.
    /// - When `control.request_stop_sending()` is triggered, workers IMMEDIATELY stop dequeuing
    ///   or writing any new `BODY` commands while cleanly draining replies for commands already
    ///   in flight on each socket so zero articles are lost or re-requested on resume.
    pub async fn fetch_stream_dynamic(
        self: &Arc<Self>,
        mut work_rx: mpsc::Receiver<DynamicWorkItem>,
        options: FetchStreamOptions,
        result_tx: mpsc::Sender<FetchWorkResult>,
        control: StreamControl,
    ) -> FetchStreamSummary {
        let mut summary = FetchStreamSummary::default();
        if control.is_stop_sending() {
            while let Ok(w) = work_rx.try_recv() {
                summary.cancelled_items.push(w.item);
            }
            return summary;
        }

        let prio_groups: Vec<Vec<Arc<ProviderRuntime>>> = self
            .priority_groups(options.post_date)
            .into_iter()
            .map(|grp| {
                grp.into_iter()
                    .filter(|p| !options.excluded_servers.contains(&p.config.lock().name))
                    .collect::<Vec<_>>()
            })
            .filter(|grp| !grp.is_empty())
            .collect();

        if prio_groups.is_empty() {
            if let Some(tu) = self.temporary_unavailable_from_backoff(
                options.post_date,
                &options.excluded_servers,
                None,
                true,
            ) {
                summary.temporary_unavailable = Some(tu);
                while let Ok(w) = work_rx.try_recv() {
                    summary.cancelled_items.push(w.item);
                }
                return summary;
            }
            if let Some(af) =
                self.auth_failure_from_disabled_providers(options.post_date, &options.excluded_servers, None)
            {
                summary.auth_failure = Some(af);
                while let Ok(w) = work_rx.try_recv() {
                    summary.cancelled_items.push(w.item);
                }
                return summary;
            }
            let err = NntpError::ConnectFailed("No enabled/available NNTP servers".into());
            while let Some(w) = work_rx.recv().await {
                if control.is_stop_sending() {
                    summary.cancelled_items.push(w.item);
                    continue;
                }
                let _ = result_tx
                    .send(FetchWorkResult {
                        id: w.item.id,
                        message_id: w.item.message_id,
                        provider_id: String::new(),
                        outcome: Err(err.clone()),
                        decoded: None,
                        wire_bytes: 0,
                    })
                    .await;
            }
            return summary;
        }

        let first_live_prio = prio_groups[0]
            .iter()
            .map(|p| p.config.lock().priority)
            .min()
            .unwrap_or(0);
        let skipped_limit_tu = self.temporary_unavailable_from_backoff(
            options.post_date,
            &options.excluded_servers,
            None,
            false,
        );
        let skipped_primary_auth = self.auth_failure_from_disabled_providers(
            options.post_date,
            &options.excluded_servers,
            Some(first_live_prio),
        );

        let max_tries = self.max_art_tries.load(Ordering::Relaxed).max(1);
        let internal_stop = Arc::new(AtomicBool::new(false));
        let feeder_done = Arc::new(AtomicBool::new(false));
        let num_groups = prio_groups.len();
        let group_sizes: Vec<usize> = prio_groups.iter().map(|g| g.len()).collect();

        let group_states: Vec<Arc<Mutex<DynamicGroupState>>> = group_sizes
            .iter()
            .map(|&n_prov| {
                Arc::new(Mutex::new(DynamicGroupState {
                    queue: VecDeque::new(),
                    in_flight_total: 0,
                    input_closed: false,
                    alive_providers: vec![true; n_prov],
                    live_workers_by_provider: vec![0; n_prov],
                    excess_parked_by_provider: vec![0; n_prov],
                    ramp_permit_tokens: vec![0; n_prov],
                    ramp_success_counter: vec![0; n_prov],
                    ramp_success_threshold: vec![32; n_prov],
                    cancelled_out: Vec::new(),
                    required_failure: None,
                    temporary_unavailable: None,
                    auth_failure: None,
                    group_limit_hit: None,
                    group_auth_hit: None,
                    provider_warnings: Vec::new(),
                    quota_alerts: Vec::new(),
                }))
            })
            .collect();
        let group_notifies: Vec<Arc<Notify>> =
            (0..num_groups).map(|_| Arc::new(Notify::new())).collect();

        // Feeder routes dynamically pushed items directly to the first group that still has at
        // least one alive provider, carrying any limit/auth provenance from dead earlier groups.
        let feeder_handle = tokio::spawn({
            let all_states = group_states.clone();
            let all_notifies = group_notifies.clone();
            let all_sizes = group_sizes.clone();
            let default_group = options.group.clone();
            let control = control.clone();
            let internal_stop = Arc::clone(&internal_stop);
            let feeder_done = Arc::clone(&feeder_done);
            let init_limit_hit = skipped_limit_tu;
            let init_auth_hit = skipped_primary_auth;
            async move {
                loop {
                    let next_item = tokio::select! {
                        biased;
                        _ = wait_dynamic_stop_sending(&control, &internal_stop) => None,
                        w = work_rx.recv() => w,
                    };
                    let Some(w) = next_item else {
                        break;
                    };
                    if is_dynamic_stop_sending(&control, &internal_stop) {
                        all_states[0].lock().cancelled_out.push(w.item);
                        break;
                    }
                    let mut carried_limit = init_limit_hit.clone();
                    let mut carried_auth = init_auth_hit.clone();
                    let mut pending = Some(w);
                    for g in 0..all_states.len() {
                        let mut st = all_states[g].lock();
                        if st.alive_providers.iter().any(|&a| a) {
                            let w = pending.take().unwrap();
                            let q = DynamicQueuedItem {
                                item: w.item,
                                group: w.group.or_else(|| default_group.clone()),
                                attempts_by_provider: vec![0; all_sizes[g]],
                                done_providers: vec![false; all_sizes[g]],
                                last_error: None,
                                connection_limit_hit: carried_limit.take(),
                                primary_auth_hit: carried_auth.take(),
                                saw_healthy_430: false,
                            };
                            st.queue.push_back(q);
                            drop(st);
                            all_notifies[g].notify_waiters();
                            break;
                        }
                        if carried_limit.is_none() {
                            carried_limit = st.group_limit_hit.clone();
                        }
                        if carried_auth.is_none() {
                            carried_auth = st.group_auth_hit.clone();
                        }
                    }
                    if let Some(w) = pending {
                        let mut st = all_states[0].lock();
                        if st.temporary_unavailable.is_none() {
                            if let Some(tu) = carried_limit {
                                st.temporary_unavailable = Some(tu);
                            }
                        }
                        if st.auth_failure.is_none() {
                            if let Some(af) = carried_auth {
                                st.auth_failure = Some(af);
                            }
                        }
                        st.cancelled_out.push(w.item);
                        internal_stop.store(true, Ordering::SeqCst);
                        control.notify.notify_waiters();
                        break;
                    }
                }
                {
                    let mut st = all_states[0].lock();
                    while let Ok(w) = work_rx.try_recv() {
                        st.cancelled_out.push(w.item);
                    }
                    st.input_closed = true;
                }
                feeder_done.store(true, Ordering::Release);
                for n in &all_notifies {
                    n.notify_waiters();
                }
            }
        });

        let mut group_handles = Vec::with_capacity(num_groups);
        let group_done_flags: Vec<Arc<AtomicBool>> = (0..num_groups)
            .map(|_| Arc::new(AtomicBool::new(false)))
            .collect();
        let group_done_notifies: Vec<Arc<Notify>> =
            (0..num_groups).map(|_| Arc::new(Notify::new())).collect();
        let article_ctx = ArticleProviderContext {
            post_date: options.post_date,
            excluded_servers: Arc::new(options.excluded_servers.clone()),
        };
        for (g_idx, prio_group) in prio_groups.into_iter().enumerate() {
            let pool = Arc::clone(self);
            let shared = Arc::clone(&group_states[g_idx]);
            let work_notify = Arc::clone(&group_notifies[g_idx]);
            let article_ctx = article_ctx.clone();
            let downstream_groups: Arc<[NextDynamicGroup]> = ((g_idx + 1)..num_groups)
                .map(|k| {
                    (
                        Arc::clone(&group_states[k]),
                        Arc::clone(&group_notifies[k]),
                        group_sizes[k],
                    )
                })
                .collect::<Vec<_>>()
                .into();
            let prev_done = if g_idx > 0 {
                Some((
                    Arc::clone(&group_done_flags[g_idx - 1]),
                    Arc::clone(&group_done_notifies[g_idx - 1]),
                ))
            } else {
                None
            };
            let my_done_flag = Arc::clone(&group_done_flags[g_idx]);
            let my_done_notify = Arc::clone(&group_done_notifies[g_idx]);
            let result_tx = result_tx.clone();
            let control = control.clone();
            let internal_stop = Arc::clone(&internal_stop);
            let feeder_done = Arc::clone(&feeder_done);
            let max_connections = options.max_connections;
            let decode_yenc_inline = options.decode_yenc;
            let high_priority = options.high_priority;

            group_handles.push(tokio::spawn(async move {
                // For fill groups (g_idx > 0), wait lazily until at least one item actually
                // fails over (or is routed directly after earlier groups die) before spawning workers.
                if g_idx > 0 {
                    loop {
                        let notified = work_notify.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        {
                            let st = shared.lock();
                            if !st.queue.is_empty() {
                                break;
                            }
                            if (st.input_closed && feeder_done.load(Ordering::Acquire))
                                || is_dynamic_stop_sending(&control, &internal_stop)
                            {
                                if let Some((ref next_st, ref next_notify, _)) =
                                    downstream_groups.first()
                                {
                                    next_st.lock().input_closed = true;
                                    my_done_flag.store(true, Ordering::Release);
                                    next_notify.notify_waiters();
                                } else {
                                    my_done_flag.store(true, Ordering::Release);
                                }
                                my_done_notify.notify_waiters();
                                return;
                            }
                        }
                        tokio::select! {
                            biased;
                            _ = wait_dynamic_stop_sending(&control, &internal_stop) => {
                                if let Some((ref next_st, ref next_notify, _)) =
                                    downstream_groups.first()
                                {
                                    next_st.lock().input_closed = true;
                                    my_done_flag.store(true, Ordering::Release);
                                    next_notify.notify_waiters();
                                } else {
                                    my_done_flag.store(true, Ordering::Release);
                                }
                                my_done_notify.notify_waiters();
                                return;
                            }
                            _ = notified => {}
                        }
                    }
                }

                let mut conns_per_provider: Vec<usize> = Vec::with_capacity(prio_group.len());
                let mut spawned_total = 0usize;
                for provider in &prio_group {
                    let mut conns = provider.config.lock().connections.max(1);
                    if max_connections > 0 {
                        let budget = max_connections.saturating_sub(spawned_total);
                        conns = conns.min(budget);
                    }
                    spawned_total += conns;
                    conns_per_provider.push(conns);
                }
                shared.lock().live_workers_by_provider = conns_per_provider.clone();

                let mut worker_handles = Vec::new();
                for (p_idx, provider) in prio_group.into_iter().enumerate() {
                    let conns = conns_per_provider[p_idx];

                    for _ in 0..conns {
                        let pool = Arc::clone(&pool);
                        let provider = Arc::clone(&provider);
                        let shared = Arc::clone(&shared);
                        let work_notify = Arc::clone(&work_notify);
                        let downstream_groups = Arc::clone(&downstream_groups);
                        let result_tx = result_tx.clone();
                        let control = control.clone();
                        let internal_stop = Arc::clone(&internal_stop);
                        let feeder_done = Arc::clone(&feeder_done);
                        let article_ctx = article_ctx.clone();
                        worker_handles.push(tokio::spawn(async move {
                            pool.run_dynamic_stream_worker(
                                provider,
                                g_idx,
                                p_idx,
                                max_tries,
                                article_ctx,
                                shared,
                                work_notify,
                                downstream_groups,
                                result_tx,
                                control,
                                internal_stop,
                                feeder_done,
                                decode_yenc_inline,
                                high_priority,
                            )
                            .await;
                        }));
                    }
                }

                for h in worker_handles {
                    let _ = h.await;
                }

                // Wait until all upstream groups (and the feeder) have finished before closing
                // downstream groups' input so an early-dying middle tier never cuts off later
                // failovers routed directly past it to a healthy lower tier.
                if let Some((ref prev_flag, ref prev_notify)) = prev_done {
                    loop {
                        let notified = prev_notify.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        if prev_flag.load(Ordering::Acquire)
                            || is_dynamic_stop_sending(&control, &internal_stop)
                        {
                            break;
                        }
                        tokio::select! {
                            biased;
                            _ = wait_dynamic_stop_sending(&control, &internal_stop) => break,
                            _ = notified => {}
                        }
                    }
                } else {
                    loop {
                        let notified = work_notify.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        if feeder_done.load(Ordering::Acquire)
                            || is_dynamic_stop_sending(&control, &internal_stop)
                        {
                            break;
                        }
                        tokio::select! {
                            biased;
                            _ = wait_dynamic_stop_sending(&control, &internal_stop) => break,
                            _ = notified => {}
                        }
                    }
                }

                // Forward any straggler items that raced into this group's queue right as its
                // providers died, before signalling downstream input closure.
                if !is_dynamic_stop_sending(&control, &internal_stop) {
                    let mut straggler_errors = Vec::new();
                    {
                        let mut st = shared.lock();
                        let group_limit = st
                            .group_limit_hit
                            .clone()
                            .or_else(|| st.temporary_unavailable.clone());
                        let group_auth = st
                            .group_auth_hit
                            .clone()
                            .or_else(|| st.auth_failure.clone());
                        while let Some(mut item) = st.queue.pop_front() {
                            if item.connection_limit_hit.is_none() {
                                item.connection_limit_hit = group_limit.clone();
                            }
                            if !item.saw_healthy_430 && item.primary_auth_hit.is_none() {
                                item.primary_auth_hit = group_auth.clone();
                            }
                            item.done_providers.fill(true);
                            route_dynamic_after_provider_done(
                                &mut st,
                                item,
                                &downstream_groups,
                                &control,
                                &internal_stop,
                                &mut straggler_errors,
                            );
                        }
                    }
                    if !straggler_errors.is_empty() {
                        let _ = emit_terminal_errors(
                            &mut straggler_errors,
                            &result_tx,
                            &control,
                            &internal_stop,
                        )
                        .await;
                    }
                }

                if let Some((ref next_st, ref next_notify, _)) = downstream_groups.first() {
                    next_st.lock().input_closed = true;
                    my_done_flag.store(true, Ordering::Release);
                    next_notify.notify_waiters();
                } else {
                    my_done_flag.store(true, Ordering::Release);
                }
                my_done_notify.notify_waiters();
            }));
        }

        let _ = feeder_handle.await;
        for h in group_handles {
            let _ = h.await;
        }

        for g_state in group_states {
            let mut st = g_state.lock();
            for qa in st.quota_alerts.drain(..) {
                if !summary.quota_alerts.contains(&qa) {
                    summary.quota_alerts.push(qa);
                }
            }
            for w in st.provider_warnings.drain(..) {
                if !summary.provider_warnings.contains(&w) {
                    summary.provider_warnings.push(w);
                }
            }
            if summary.required_failure.is_none() {
                summary.required_failure = st.required_failure.take();
            }
            if summary.temporary_unavailable.is_none() {
                summary.temporary_unavailable = st.temporary_unavailable.take();
            }
            if summary.auth_failure.is_none() {
                summary.auth_failure = st.auth_failure.take();
            }
            summary.cancelled_items.append(&mut st.cancelled_out);
            summary
                .cancelled_items
                .extend(st.queue.drain(..).map(|q| q.item));
        }

        summary
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_dynamic_stream_worker(
        &self,
        provider: Arc<ProviderRuntime>,
        g_idx: usize,
        p_idx: usize,
        max_tries: usize,
        article_ctx: ArticleProviderContext,
        shared: Arc<Mutex<DynamicGroupState>>,
        work_notify: Arc<Notify>,
        downstream_groups: Arc<[NextDynamicGroup]>,
        result_tx: mpsc::Sender<FetchWorkResult>,
        control: StreamControl,
        internal_stop: Arc<AtomicBool>,
        feeder_done: Arc<AtomicBool>,
        decode_yenc_inline: bool,
        high_priority: bool,
    ) {
        struct DynamicLiveWorkerGuard<'a> {
            shared: &'a Mutex<DynamicGroupState>,
            p_idx: usize,
            active: bool,
        }
        impl Drop for DynamicLiveWorkerGuard<'_> {
            fn drop(&mut self) {
                if self.active {
                    let mut st = self.shared.lock();
                    st.live_workers_by_provider[self.p_idx] =
                        st.live_workers_by_provider[self.p_idx].saturating_sub(1);
                }
            }
        }
        let mut live_guard = DynamicLiveWorkerGuard {
            shared: &shared,
            p_idx,
            active: true,
        };

        let (srv_name, is_required, is_optional, send_group) = {
            let c = provider.config.lock();
            (c.name.clone(), c.required, c.optional, c.send_group)
        };
        let depth = self.pipeline_depth_for(&provider).max(1);

        let mut permit: Option<tokio::sync::OwnedSemaphorePermit> = None;
        let mut conn: Option<NntpConnection> = None;
        let mut active_group: Option<String> = None;
        let mut local_in_flight: VecDeque<DynamicQueuedItem> = VecDeque::with_capacity(depth);
        let mut to_send: Vec<DynamicQueuedItem> = Vec::with_capacity(depth);
        let mut terminal_errors: Vec<TerminalErrorEntry> = Vec::new();
        let mut was_ramp_probe = false;

        loop {
            if is_dynamic_abort_reads(&control, &internal_stop) {
                break;
            }

            // If a high-priority stream needs permits on this provider and we have no commands
            // in flight, immediately return our warm connection + permit and wait until
            // high-priority permit acquisition completes.
            if !high_priority
                && provider.has_high_priority_waiters()
                && local_in_flight.is_empty()
                && to_send.is_empty()
            {
                if let Some(c) = conn.take() {
                    self.checkin_conn(&provider, c);
                    active_group = None;
                }
                permit = None;
                tokio::select! {
                    biased;
                    _ = wait_dynamic_stop_sending(&control, &internal_stop) => break,
                    _ = provider.wait_high_priority_done() => {}
                }
                continue;
            }

            // Step 1: Fill the sliding window ONLY when `stop_sending` is NOT set and not preempted.
            if !is_dynamic_stop_sending(&control, &internal_stop)
                && (high_priority || !provider.has_high_priority_waiters())
            {
                while local_in_flight.len() + to_send.len() < depth {
                    if is_dynamic_stop_sending(&control, &internal_stop)
                        || (!high_priority && provider.has_high_priority_waiters())
                    {
                        break;
                    }
                    if local_in_flight.is_empty() && to_send.is_empty() {
                        let popped = if !high_priority && permit.is_some() {
                            tokio::select! {
                                biased;
                                _ = provider.wait_high_priority_start() => None,
                                res = pop_or_wait_dynamic_work(
                                    &shared,
                                    p_idx,
                                    &work_notify,
                                    &control,
                                    &internal_stop,
                                    &feeder_done,
                                ) => res,
                            }
                        } else {
                            pop_or_wait_dynamic_work(
                                &shared,
                                p_idx,
                                &work_notify,
                                &control,
                                &internal_stop,
                                &feeder_done,
                            )
                            .await
                        };
                        match popped {
                            Some(mut q) => {
                                q.attempts_by_provider[p_idx] += 1;
                                if q.attempts_by_provider[p_idx] > 1 {
                                    self.total_retries.fetch_add(1, Ordering::Relaxed);
                                }
                                to_send.push(q);
                            }
                            None => break,
                        }
                    } else {
                        let req_group = if send_group {
                            active_group
                                .as_deref()
                                .or_else(|| to_send.first().and_then(|q| q.group.as_deref()))
                        } else {
                            None
                        };
                        match try_pop_dynamic_work(&shared, p_idx, req_group) {
                            Some(mut q) => {
                                q.attempts_by_provider[p_idx] += 1;
                                if q.attempts_by_provider[p_idx] > 1 {
                                    self.total_retries.fetch_add(1, Ordering::Relaxed);
                                }
                                to_send.push(q);
                            }
                            None => break,
                        }
                    }
                }
            }

            // If `stop_sending` flipped while popping, NEVER send `to_send`: return them immediately!
            if is_dynamic_stop_sending(&control, &internal_stop) && !to_send.is_empty() {
                let mut st = shared.lock();
                st.in_flight_total = st.in_flight_total.saturating_sub(to_send.len());
                for q in to_send.drain(..) {
                    st.cancelled_out.push(q.item);
                }
                work_notify.notify_waiters();
            }

            if local_in_flight.is_empty() && to_send.is_empty() {
                if !high_priority
                    && provider.has_high_priority_waiters()
                    && !is_dynamic_stop_sending(&control, &internal_stop)
                {
                    continue;
                }
                break;
            }

            // Step 2: Acquire permit lazily, connect lazily, and send `to_send` ONLY if not stopped.
            if !to_send.is_empty() {
                if permit.is_none() {
                    if !high_priority {
                        if provider.has_high_priority_waiters() {
                            requeue_dynamic_unsent(&shared, p_idx, &mut to_send, &work_notify);
                            continue;
                        }
                        let acq = tokio::select! {
                            biased;
                            _ = wait_dynamic_stop_sending(&control, &internal_stop) => DynamicPermitAcquire::Stopped,
                            _ = provider.wait_high_priority_start() => DynamicPermitAcquire::Preempted,
                            p = provider.permits.clone().acquire_owned() => match p {
                                Ok(p) => DynamicPermitAcquire::Acquired(p),
                                Err(_) => DynamicPermitAcquire::Stopped,
                            },
                        };
                        match acq {
                            DynamicPermitAcquire::Acquired(p) => permit = Some(p),
                            DynamicPermitAcquire::Preempted => {
                                requeue_dynamic_unsent(&shared, p_idx, &mut to_send, &work_notify);
                                continue;
                            }
                            DynamicPermitAcquire::Stopped => {
                                let mut st = shared.lock();
                                st.in_flight_total =
                                    st.in_flight_total.saturating_sub(to_send.len());
                                for q in to_send.drain(..) {
                                    st.cancelled_out.push(q.item);
                                }
                                work_notify.notify_waiters();
                                if local_in_flight.is_empty() {
                                    break;
                                }
                                continue;
                            }
                        }
                    } else {
                        let _hp_guard = HighPriorityGuard::enter(Arc::clone(&provider));
                        let acq = tokio::select! {
                            biased;
                            _ = wait_dynamic_stop_sending(&control, &internal_stop) => None,
                            p = provider.permits.clone().acquire_owned() => p.ok(),
                        };
                        drop(_hp_guard);
                        match acq {
                            Some(p) => permit = Some(p),
                            None => {
                                let mut st = shared.lock();
                                st.in_flight_total =
                                    st.in_flight_total.saturating_sub(to_send.len());
                                for q in to_send.drain(..) {
                                    st.cancelled_out.push(q.item);
                                }
                                work_notify.notify_waiters();
                                if local_in_flight.is_empty() {
                                    break;
                                }
                                continue;
                            }
                        }
                    }
                }

                if is_dynamic_stop_sending(&control, &internal_stop) {
                    let mut st = shared.lock();
                    st.in_flight_total = st.in_flight_total.saturating_sub(to_send.len());
                    for q in to_send.drain(..) {
                        st.cancelled_out.push(q.item);
                    }
                    work_notify.notify_waiters();
                    if local_in_flight.is_empty() {
                        break;
                    }
                    continue;
                }

                if conn.is_none() {
                    let connect_res = tokio::select! {
                        biased;
                        _ = wait_dynamic_stop_sending(&control, &internal_stop) => None,
                        res = self.checkout_conn(&provider, &article_ctx) => Some(res),
                    };
                    match connect_res {
                        None => {
                            let mut st = shared.lock();
                            st.in_flight_total = st.in_flight_total.saturating_sub(to_send.len());
                            for q in to_send.drain(..) {
                                st.cancelled_out.push(q.item);
                            }
                            work_notify.notify_waiters();
                            break;
                        }
                        Some(Ok(c)) => {
                            if was_ramp_probe {
                                shared.lock().ramp_success_threshold[p_idx] = 16;
                                was_ramp_probe = false;
                            }
                            active_group = None;
                            conn = Some(c);
                        }
                        Some(Err(e)) => {
                            if is_dynamic_stop_sending(&control, &internal_stop) {
                                break;
                            }
                            let need_backoff = e.is_transient_reconnectable();
                            let was_limit = e.is_connection_limit();
                            let should_exit = self.handle_dynamic_conn_error(
                                &shared,
                                &downstream_groups,
                                &provider,
                                &article_ctx,
                                g_idx,
                                p_idx,
                                &srv_name,
                                is_required,
                                is_optional,
                                max_tries,
                                true,
                                e,
                                None,
                                &mut local_in_flight,
                                &mut to_send,
                                &work_notify,
                                &control,
                                &internal_stop,
                                &mut terminal_errors,
                            );
                            if !emit_terminal_errors(
                                &mut terminal_errors,
                                &result_tx,
                                &control,
                                &internal_stop,
                            )
                            .await
                            {
                                if was_limit && should_exit {
                                    live_guard.active = false;
                                }
                                break;
                            }
                            if should_exit {
                                if was_limit {
                                    live_guard.active = false;
                                    let should_park = {
                                        let mut st = shared.lock();
                                        let parked_for_ramp = st.alive_providers[p_idx]
                                            && st.temporary_unavailable.is_none()
                                            && st.required_failure.is_none()
                                            && st.auth_failure.is_none();
                                        if parked_for_ramp && was_ramp_probe {
                                            st.ramp_success_threshold[p_idx] =
                                                (st.ramp_success_threshold[p_idx] * 2).min(256);
                                        }
                                        parked_for_ramp
                                    };
                                    if should_park {
                                        permit = None;
                                        let mut woke_for_ramp = false;
                                        loop {
                                            let notified = work_notify.notified();
                                            tokio::pin!(notified);
                                            notified.as_mut().enable();
                                            {
                                                let mut st = shared.lock();
                                                if is_dynamic_stop_sending(&control, &internal_stop)
                                                    || !st.alive_providers[p_idx]
                                                    || st.required_failure.is_some()
                                                    || st.temporary_unavailable.is_some()
                                                    || st.auth_failure.is_some()
                                                    || (st.input_closed
                                                        && feeder_done.load(Ordering::Acquire)
                                                        && st.queue.is_empty()
                                                        && st.in_flight_total == 0)
                                                {
                                                    st.excess_parked_by_provider[p_idx] = st
                                                        .excess_parked_by_provider[p_idx]
                                                        .saturating_sub(1);
                                                    break;
                                                }
                                                if st.ramp_permit_tokens[p_idx] > 0
                                                    && !st.queue.is_empty()
                                                {
                                                    st.ramp_permit_tokens[p_idx] -= 1;
                                                    st.excess_parked_by_provider[p_idx] = st
                                                        .excess_parked_by_provider[p_idx]
                                                        .saturating_sub(1);
                                                    st.live_workers_by_provider[p_idx] += 1;
                                                    live_guard.active = true;
                                                    woke_for_ramp = true;
                                                    break;
                                                }
                                            }
                                            tokio::select! {
                                                biased;
                                                _ = wait_dynamic_stop_sending(&control, &internal_stop) => {
                                                    let mut st = shared.lock();
                                                    st.excess_parked_by_provider[p_idx] = st
                                                        .excess_parked_by_provider[p_idx]
                                                        .saturating_sub(1);
                                                    break;
                                                }
                                                _ = notified => {}
                                            }
                                        }
                                        if woke_for_ramp {
                                            was_ramp_probe = true;
                                            continue;
                                        }
                                    }
                                }
                                break;
                            }
                            if need_backoff {
                                tokio::select! {
                                    biased;
                                    _ = wait_dynamic_stop_sending(&control, &internal_stop) => break,
                                    _ = tokio::time::sleep(TRANSIENT_RETRY_BACKOFF) => {}
                                }
                            }
                            continue;
                        }
                    }
                }

                // Switch newsgroup when `send_group` is enabled and no pipelined replies are pending.
                if send_group && local_in_flight.is_empty() {
                    if let Some(target_g) = to_send[0].group.clone() {
                        if active_group.as_deref() != Some(target_g.as_str()) {
                            let group_err = if let Some(ref mut c) = conn {
                                match c.ensure_group(&target_g).await {
                                    Ok(()) => {
                                        active_group = Some(target_g);
                                        None
                                    }
                                    Err(e) if e.breaks_connection() => Some(e),
                                    Err(_) => {
                                        active_group = Some(target_g);
                                        None
                                    }
                                }
                            } else {
                                None
                            };
                            if let Some(e) = group_err {
                                conn = None;
                                active_group = None;
                                provider.active_conns.fetch_sub(1, Ordering::Relaxed);
                                if is_dynamic_stop_sending(&control, &internal_stop) {
                                    break;
                                }
                                let need_backoff = e.is_transient_reconnectable();
                                let should_exit = self.handle_dynamic_conn_error(
                                    &shared,
                                    &downstream_groups,
                                    &provider,
                                    &article_ctx,
                                    g_idx,
                                    p_idx,
                                    &srv_name,
                                    is_required,
                                    is_optional,
                                    max_tries,
                                    false,
                                    e,
                                    None,
                                    &mut local_in_flight,
                                    &mut to_send,
                                    &work_notify,
                                    &control,
                                    &internal_stop,
                                    &mut terminal_errors,
                                );
                                if !emit_terminal_errors(
                                    &mut terminal_errors,
                                    &result_tx,
                                    &control,
                                    &internal_stop,
                                )
                                .await
                                {
                                    break;
                                }
                                if should_exit {
                                    break;
                                }
                                if need_backoff {
                                    tokio::select! {
                                        biased;
                                        _ = wait_dynamic_stop_sending(&control, &internal_stop) => break,
                                        _ = tokio::time::sleep(TRANSIENT_RETRY_BACKOFF) => {}
                                    }
                                }
                                continue;
                            }
                        }
                    }
                }

                // Final race-free gate IMMEDIATELY before writing any `BODY` command to the wire.
                if is_dynamic_stop_sending(&control, &internal_stop) {
                    let mut st = shared.lock();
                    st.in_flight_total = st.in_flight_total.saturating_sub(to_send.len());
                    for q in to_send.drain(..) {
                        st.cancelled_out.push(q.item);
                    }
                    work_notify.notify_waiters();
                    if local_in_flight.is_empty() {
                        break;
                    }
                    continue;
                }
                if local_in_flight.is_empty()
                    && !high_priority
                    && provider.has_high_priority_waiters()
                {
                    requeue_dynamic_unsent(&shared, p_idx, &mut to_send, &work_notify);
                    continue;
                }

                if let Some(ref mut c) = conn {
                    c.clear_queued_commands();
                    for q in &to_send {
                        c.queue_body_command(&q.item.message_id);
                    }
                    let flush_res = tokio::select! {
                        biased;
                        _ = wait_dynamic_abort_reads(&control, &internal_stop) => None,
                        res = c.flush_commands() => Some(res),
                    };
                    match flush_res {
                        None => {
                            conn = None;
                            provider.active_conns.fetch_sub(1, Ordering::Relaxed);
                            break;
                        }
                        Some(Ok(())) => {
                            local_in_flight.extend(to_send.drain(..));
                        }
                        Some(Err(e)) => {
                            conn = None;
                            active_group = None;
                            provider.active_conns.fetch_sub(1, Ordering::Relaxed);
                            if is_dynamic_stop_sending(&control, &internal_stop) {
                                break;
                            }
                            let need_backoff = e.is_transient_reconnectable();
                            let should_exit = self.handle_dynamic_conn_error(
                                &shared,
                                &downstream_groups,
                                &provider,
                                &article_ctx,
                                g_idx,
                                p_idx,
                                &srv_name,
                                is_required,
                                is_optional,
                                max_tries,
                                false,
                                e,
                                None,
                                &mut local_in_flight,
                                &mut to_send,
                                &work_notify,
                                &control,
                                &internal_stop,
                                &mut terminal_errors,
                            );
                            if !emit_terminal_errors(
                                &mut terminal_errors,
                                &result_tx,
                                &control,
                                &internal_stop,
                            )
                            .await
                            {
                                break;
                            }
                            if should_exit {
                                break;
                            }
                            if need_backoff {
                                tokio::select! {
                                    biased;
                                    _ = wait_dynamic_stop_sending(&control, &internal_stop) => break,
                                    _ = tokio::time::sleep(TRANSIENT_RETRY_BACKOFF) => {}
                                }
                            }
                            continue;
                        }
                    }
                }
            }

            if local_in_flight.is_empty() {
                continue;
            }

            // Step 3: Read ONE reply from the head of `local_in_flight`.
            // Note: races ONLY against `abort_reads` (NOT `stop_sending`), so commands already
            // written to the socket drain cleanly on pause without losing or re-requesting articles!
            let expected_bytes = local_in_flight.front().unwrap().item.expected_bytes;
            let c = conn
                .as_mut()
                .expect("connection must be active while commands are in flight");
            let read_res = tokio::select! {
                biased;
                _ = wait_dynamic_abort_reads(&control, &internal_stop) => None,
                res = c.read_body_response(expected_bytes) => Some(res),
            };

            let Some((outcome, wire_bytes, healthy)) = read_res else {
                conn = None;
                provider.active_conns.fetch_sub(1, Ordering::Relaxed);
                break;
            };

            let mut current = local_in_flight.pop_front().unwrap();
            provider.articles_tried.fetch_add(1, Ordering::Relaxed);

            match outcome {
                Ok(body) => {
                    let blen = body.len() as u64;
                    provider.articles_success.fetch_add(1, Ordering::Relaxed);
                    provider.record_bytes_at(blen, Timestamp::now());
                    provider.consecutive_failures.store(0, Ordering::Relaxed);
                    provider.limit_pause_rounds.store(0, Ordering::Relaxed);
                    provider.success_epoch.fetch_add(1, Ordering::AcqRel);
                    self.total_bytes_downloaded
                        .fetch_add(blen, Ordering::Relaxed);
                    self.speed_meter.lock().record(blen);

                    if !is_dynamic_stop_sending(&control, &internal_stop) {
                        tokio::select! {
                            biased;
                            _ = wait_dynamic_stop_sending(&control, &internal_stop) => {}
                            _ = self.limiter.consume(blen) => {}
                        }
                    }

                    {
                        let mut st = shared.lock();
                        st.in_flight_total = st.in_flight_total.saturating_sub(1);
                        if st.excess_parked_by_provider[p_idx] > 0
                            && !st.queue.is_empty()
                            && st.ramp_permit_tokens[p_idx] == 0
                        {
                            st.ramp_success_counter[p_idx] += 1;
                            if st.ramp_success_counter[p_idx] >= st.ramp_success_threshold[p_idx] {
                                st.ramp_success_counter[p_idx] = 0;
                                st.ramp_permit_tokens[p_idx] = 1;
                                work_notify.notify_waiters();
                            }
                        }
                        if st.input_closed && st.queue.is_empty() && st.in_flight_total == 0 {
                            work_notify.notify_waiters();
                        }
                    }

                    let mut topup_conn_err: Option<NntpError> = None;
                    if decode_yenc_inline
                        && healthy
                        && !is_dynamic_stop_sending(&control, &internal_stop)
                        && (high_priority || !provider.has_high_priority_waiters())
                        && local_in_flight.len() < depth
                    {
                        let req_group = if send_group {
                            active_group.as_deref()
                        } else {
                            None
                        };
                        if !send_group || req_group.is_some() {
                            if let Some(mut next_q) = try_pop_dynamic_work(&shared, p_idx, req_group)
                            {
                                if is_dynamic_stop_sending(&control, &internal_stop) {
                                    let mut st = shared.lock();
                                    st.in_flight_total = st.in_flight_total.saturating_sub(1);
                                    st.cancelled_out.push(next_q.item);
                                    work_notify.notify_waiters();
                                } else {
                                    next_q.attempts_by_provider[p_idx] += 1;
                                    if next_q.attempts_by_provider[p_idx] > 1 {
                                        self.total_retries.fetch_add(1, Ordering::Relaxed);
                                    }
                                    if let Some(ref mut c) = conn {
                                        c.clear_queued_commands();
                                        c.queue_body_command(&next_q.item.message_id);
                                        let flush_res = tokio::select! {
                                            biased;
                                            _ = wait_dynamic_abort_reads(&control, &internal_stop) => None,
                                            res = c.flush_commands() => Some(res),
                                        };
                                        match flush_res {
                                            Some(Ok(())) => {
                                                local_in_flight.push_back(next_q);
                                            }
                                            None => {
                                                to_send.push(next_q);
                                                conn = None;
                                                active_group = None;
                                                provider
                                                    .active_conns
                                                    .fetch_sub(1, Ordering::Relaxed);
                                            }
                                            Some(Err(e)) => {
                                                to_send.push(next_q);
                                                conn = None;
                                                active_group = None;
                                                provider
                                                    .active_conns
                                                    .fetch_sub(1, Ordering::Relaxed);
                                                topup_conn_err = Some(e);
                                            }
                                        }
                                    } else {
                                        to_send.push(next_q);
                                    }
                                }
                            }
                        }
                    }

                    let (outcome, decoded) = if decode_yenc_inline {
                        let dec = nzbrush_core::yenc::decode_yenc(&body);
                        nzbrush_core::storage::release_article_buf(body);
                        (Ok(Vec::new()), Some(dec))
                    } else {
                        (Ok(body), None)
                    };

                    let work_res = FetchWorkResult {
                        id: current.item.id,
                        message_id: current.item.message_id,
                        provider_id: srv_name.clone(),
                        outcome,
                        decoded,
                        wire_bytes,
                    };
                    match result_tx.try_send(work_res) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(work_res)) => {
                            let sent = tokio::select! {
                                biased;
                                _ = wait_dynamic_abort_reads(&control, &internal_stop) => false,
                                r = result_tx.send(work_res) => r.is_ok(),
                            };
                            if !sent {
                                internal_stop.store(true, Ordering::SeqCst);
                                control.notify.notify_waiters();
                                break;
                            }
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            internal_stop.store(true, Ordering::SeqCst);
                            control.notify.notify_waiters();
                            break;
                        }
                    }

                    if let Some(e) = topup_conn_err {
                        if is_dynamic_stop_sending(&control, &internal_stop) {
                            break;
                        }
                        let need_backoff = e.is_transient_reconnectable();
                        let should_exit = self.handle_dynamic_conn_error(
                            &shared,
                            &downstream_groups,
                            &provider,
                            &article_ctx,
                            g_idx,
                            p_idx,
                            &srv_name,
                            is_required,
                            is_optional,
                            max_tries,
                            false,
                            e,
                            None,
                            &mut local_in_flight,
                            &mut to_send,
                            &work_notify,
                            &control,
                            &internal_stop,
                            &mut terminal_errors,
                        );
                        if !emit_terminal_errors(
                            &mut terminal_errors,
                            &result_tx,
                            &control,
                            &internal_stop,
                        )
                        .await
                        {
                            break;
                        }
                        if should_exit {
                            break;
                        }
                        if need_backoff {
                            tokio::select! {
                                biased;
                                _ = wait_dynamic_stop_sending(&control, &internal_stop) => break,
                                _ = tokio::time::sleep(TRANSIENT_RETRY_BACKOFF) => {}
                            }
                        }
                        continue;
                    }
                }
                Err(NntpError::ArticleNotFound) => {
                    provider.articles_failed.fetch_add(1, Ordering::Relaxed);
                    provider.consecutive_failures.store(0, Ordering::Relaxed);
                    provider.limit_pause_rounds.store(0, Ordering::Relaxed);
                    {
                        let mut st = shared.lock();
                        st.in_flight_total = st.in_flight_total.saturating_sub(1);
                        if is_dynamic_stop_sending(&control, &internal_stop) {
                            // Never route to a fill server while paused.
                            st.cancelled_out.push(current.item);
                        } else {
                            current.done_providers[p_idx] = true;
                            current.saw_healthy_430 = true;
                            current.last_error =
                                Some((srv_name.clone(), NntpError::ArticleNotFound));
                            route_dynamic_after_provider_done(
                                &mut st,
                                current,
                                &downstream_groups,
                                &control,
                                &internal_stop,
                                &mut terminal_errors,
                            );
                        }
                        work_notify.notify_waiters();
                    }
                    if !emit_terminal_errors(
                        &mut terminal_errors,
                        &result_tx,
                        &control,
                        &internal_stop,
                    )
                    .await
                    {
                        break;
                    }
                }
                Err(e) if healthy => {
                    provider.articles_failed.fetch_add(1, Ordering::Relaxed);
                    {
                        let mut st = shared.lock();
                        st.in_flight_total = st.in_flight_total.saturating_sub(1);
                        if is_dynamic_stop_sending(&control, &internal_stop) {
                            st.cancelled_out.push(current.item);
                        } else {
                            current.done_providers[p_idx] = true;
                            current.last_error = Some((srv_name.clone(), e));
                            route_dynamic_after_provider_done(
                                &mut st,
                                current,
                                &downstream_groups,
                                &control,
                                &internal_stop,
                                &mut terminal_errors,
                            );
                        }
                        work_notify.notify_waiters();
                    }
                    if !emit_terminal_errors(
                        &mut terminal_errors,
                        &result_tx,
                        &control,
                        &internal_stop,
                    )
                    .await
                    {
                        break;
                    }
                }
                Err(e) => {
                    conn = None;
                    active_group = None;
                    provider.active_conns.fetch_sub(1, Ordering::Relaxed);
                    if !e.is_temporary_provider_backoff() {
                        provider.articles_failed.fetch_add(1, Ordering::Relaxed);
                    }
                    if is_dynamic_stop_sending(&control, &internal_stop) {
                        let mut st = shared.lock();
                        let count = 1 + local_in_flight.len() + to_send.len();
                        st.in_flight_total = st.in_flight_total.saturating_sub(count);
                        st.cancelled_out.push(current.item);
                        for q in local_in_flight.drain(..) {
                            st.cancelled_out.push(q.item);
                        }
                        for q in to_send.drain(..) {
                            st.cancelled_out.push(q.item);
                        }
                        work_notify.notify_waiters();
                        break;
                    }
                    let need_backoff = matches!(e, NntpError::ServiceUnavailable(_));
                    let should_exit = self.handle_dynamic_conn_error(
                        &shared,
                        &downstream_groups,
                        &provider,
                        &article_ctx,
                        g_idx,
                        p_idx,
                        &srv_name,
                        is_required,
                        is_optional,
                        max_tries,
                        false,
                        e,
                        Some(current),
                        &mut local_in_flight,
                        &mut to_send,
                        &work_notify,
                        &control,
                        &internal_stop,
                        &mut terminal_errors,
                    );
                    if !emit_terminal_errors(
                        &mut terminal_errors,
                        &result_tx,
                        &control,
                        &internal_stop,
                    )
                    .await
                    {
                        break;
                    }
                    if should_exit {
                        break;
                    }
                    if need_backoff {
                        tokio::select! {
                            biased;
                            _ = wait_dynamic_stop_sending(&control, &internal_stop) => break,
                            _ = tokio::time::sleep(TRANSIENT_RETRY_BACKOFF) => {}
                        }
                    }
                }
            }
        }

        // Cleanup: return any unconfirmed items as cancelled and check in healthy idle connections.
        if !local_in_flight.is_empty() || !to_send.is_empty() {
            let mut st = shared.lock();
            let count = local_in_flight.len() + to_send.len();
            st.in_flight_total = st.in_flight_total.saturating_sub(count);
            for q in local_in_flight.drain(..) {
                st.cancelled_out.push(q.item);
            }
            for q in to_send.drain(..) {
                st.cancelled_out.push(q.item);
            }
            work_notify.notify_waiters();
            if conn.is_some() {
                conn = None;
                provider.active_conns.fetch_sub(1, Ordering::Relaxed);
            }
        }

        if let Some(c) = conn {
            self.checkin_conn(&provider, c);
        }
        drop(permit);
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_dynamic_conn_error(
        &self,
        shared: &Mutex<DynamicGroupState>,
        downstream_groups: &[NextDynamicGroup],
        provider: &ProviderRuntime,
        article_ctx: &ArticleProviderContext,
        g_idx: usize,
        p_idx: usize,
        srv_name: &str,
        is_required: bool,
        is_optional: bool,
        max_tries: usize,
        is_connect_phase: bool,
        err: NntpError,
        failing_head: Option<DynamicQueuedItem>,
        local_in_flight: &mut VecDeque<DynamicQueuedItem>,
        to_send: &mut Vec<DynamicQueuedItem>,
        work_notify: &Notify,
        control: &StreamControl,
        internal_stop: &AtomicBool,
        terminal_errors: &mut Vec<TerminalErrorEntry>,
    ) -> bool {
        let mut head = failing_head;
        if head.is_none() {
            head = local_in_flight.pop_front();
        }
        if head.is_none() && !to_send.is_empty() {
            head = Some(to_send.remove(0));
        }

        let mut collateral: Vec<DynamicQueuedItem> =
            Vec::with_capacity(local_in_flight.len() + to_send.len());
        collateral.extend(local_in_flight.drain(..));
        collateral.append(to_send);

        let total_accounted = usize::from(head.is_some()) + collateral.len();
        let mut st = shared.lock();
        st.in_flight_total = st.in_flight_total.saturating_sub(total_accounted);

        if err.is_temporary_provider_backoff() {
            // If this provider already has live active connections or sibling workers still
            // running/connecting during connect/auth phase for a per-account ConnectionLimit
            // (never for TemporaryAuthUnavailable backend outages), park only this excess
            // worker without pausing or applying backoff.
            if err.is_connection_limit()
                && is_connect_phase
                && st.live_workers_by_provider[p_idx] > 1
                && (provider.active_conns.load(Ordering::Acquire) > 0
                    || provider.in_flight_connects.load(Ordering::Acquire) > 0)
            {
                st.live_workers_by_provider[p_idx] =
                    st.live_workers_by_provider[p_idx].saturating_sub(1);
                st.excess_parked_by_provider[p_idx] += 1;
                for mut item in collateral.into_iter().rev() {
                    item.attempts_by_provider[p_idx] =
                        item.attempts_by_provider[p_idx].saturating_sub(1);
                    st.queue.push_front(item);
                }
                if let Some(mut h) = head {
                    h.attempts_by_provider[p_idx] =
                        h.attempts_by_provider[p_idx].saturating_sub(1);
                    st.queue.push_front(h);
                }
                work_notify.notify_waiters();
                return true;
            }

            let has_downstream_alive = downstream_groups
                .iter()
                .any(|(nst, _, _)| nst.lock().alive_providers.iter().any(|&a| a));
            let has_failover =
                !is_required && (st.has_other_alive_provider(p_idx) || has_downstream_alive);
            match self.decide_temporary_provider_failure(
                provider,
                is_required,
                is_optional,
                has_failover,
                g_idx,
                article_ctx.post_date,
                &article_ctx.excluded_servers,
            ) {
                TemporaryProviderDecision::SkipOptional => {
                    let warn_msg = self.apply_optional_temporary_skip(provider, &err);
                    if !st.provider_warnings.contains(&warn_msg) {
                        st.provider_warnings.push(warn_msg);
                    }
                    st.alive_providers[p_idx] = false;
                    let mut route_skip = |st: &mut DynamicGroupState, mut item: DynamicQueuedItem| {
                        item.done_providers[p_idx] = true;
                        route_dynamic_after_provider_done(
                            st,
                            item,
                            downstream_groups,
                            control,
                            internal_stop,
                            terminal_errors,
                        );
                    };
                    if let Some(h) = head {
                        route_skip(&mut st, h);
                    }
                    for item in collateral {
                        route_skip(&mut st, item);
                    }
                    let mut keep = VecDeque::with_capacity(st.queue.len());
                    while let Some(item) = st.queue.pop_front() {
                        if st.has_untried_alive_provider(&item) {
                            keep.push_back(item);
                        } else {
                            route_skip(&mut st, item);
                        }
                    }
                    st.queue = keep;
                    work_notify.notify_waiters();
                    return true;
                }
                TemporaryProviderDecision::FailoverCarryingLimit { scope } => {
                    let success_epoch_at_failure = provider.success_epoch.load(Ordering::Acquire);
                    let cooldown = self.apply_connection_limit_backoff(provider, &err);
                    let fail_tu = TemporaryProviderUnavailable {
                        server_name: srv_name.to_string(),
                        reason: err.to_string(),
                        retry_after_secs: self.pause_secs_for_cooldown(cooldown),
                        manual_resume_required: false,
                        scope,
                        wave_id: 0,
                        from_active_backoff: false,
                        success_epoch_at_failure,
                        single_retry_only: false,
                    };
                    st.alive_providers[p_idx] = false;
                    if st.group_limit_hit.is_none() {
                        st.group_limit_hit = Some(fail_tu.clone());
                    }
                    if let Some(mut h) = head {
                        h.done_providers[p_idx] = true;
                        if h.connection_limit_hit.is_none() {
                            h.connection_limit_hit = Some(fail_tu.clone());
                        }
                        h.last_error = Some((srv_name.to_string(), err.clone()));
                        route_dynamic_after_provider_done(
                            &mut st,
                            h,
                            downstream_groups,
                            control,
                            internal_stop,
                            terminal_errors,
                        );
                    }
                    for mut item in collateral {
                        item.done_providers[p_idx] = true;
                        if item.connection_limit_hit.is_none() {
                            item.connection_limit_hit = Some(fail_tu.clone());
                        }
                        item.last_error = Some((srv_name.to_string(), err.clone()));
                        route_dynamic_after_provider_done(
                            &mut st,
                            item,
                            downstream_groups,
                            control,
                            internal_stop,
                            terminal_errors,
                        );
                    }
                    let mut keep = VecDeque::with_capacity(st.queue.len());
                    while let Some(mut item) = st.queue.pop_front() {
                        if st.has_untried_alive_provider(&item) {
                            keep.push_back(item);
                        } else {
                            if item.connection_limit_hit.is_none() {
                                item.connection_limit_hit = Some(fail_tu.clone());
                            }
                            route_dynamic_after_provider_done(
                                &mut st,
                                item,
                                downstream_groups,
                                control,
                                internal_stop,
                                terminal_errors,
                            );
                        }
                    }
                    st.queue = keep;
                    work_notify.notify_waiters();
                    return true;
                }
                TemporaryProviderDecision::WaitProvider { scope } => {
                    let success_epoch_at_failure = provider.success_epoch.load(Ordering::Acquire);
                    if scope == ProviderWaitScope::JobOnly {
                        // Defer only segments that require this unavailable backup provider; keep
                        // healthy higher-priority groups running so all primary segments finish in
                        // wave 1 without aborting or redownloading in-flight bodies.
                        let already_dead = !st.alive_providers[p_idx];
                        let escalated_tu = if already_dead {
                            st.group_limit_hit
                                .clone()
                                .or_else(|| st.temporary_unavailable.clone())
                                .unwrap_or_else(|| {
                                    let cooldown =
                                        self.apply_connection_limit_backoff(provider, &err);
                                    let (secs, manual, wave_id) = self
                                        .next_escalated_pause_for_provider(
                                            provider, cooldown, scope,
                                        );
                                    TemporaryProviderUnavailable {
                                        server_name: srv_name.to_string(),
                                        reason: err.to_string(),
                                        retry_after_secs: secs,
                                        manual_resume_required: manual,
                                        scope,
                                        wave_id,
                                        from_active_backoff: false,
                                        success_epoch_at_failure,
                                        single_retry_only: false,
                                    }
                                })
                        } else {
                            let cooldown = self.apply_connection_limit_backoff(provider, &err);
                            let (secs, manual, wave_id) =
                                self.next_escalated_pause_for_provider(provider, cooldown, scope);
                            TemporaryProviderUnavailable {
                                server_name: srv_name.to_string(),
                                reason: err.to_string(),
                                retry_after_secs: secs,
                                manual_resume_required: manual,
                                scope,
                                wave_id,
                                from_active_backoff: false,
                                success_epoch_at_failure,
                                single_retry_only: false,
                            }
                        };
                        st.alive_providers[p_idx] = false;
                        if st.temporary_unavailable.is_none() {
                            st.temporary_unavailable = Some(escalated_tu.clone());
                        }
                        if st.group_limit_hit.is_none() {
                            st.group_limit_hit = Some(escalated_tu.clone());
                        }
                        for mut item in collateral.into_iter().rev() {
                            item.attempts_by_provider[p_idx] =
                                item.attempts_by_provider[p_idx].saturating_sub(1);
                            if item.connection_limit_hit.is_none() {
                                item.connection_limit_hit = Some(escalated_tu.clone());
                            }
                            st.queue.push_front(item);
                        }
                        if let Some(mut h) = head {
                            h.done_providers[p_idx] = true;
                            if h.connection_limit_hit.is_none() {
                                h.connection_limit_hit = Some(escalated_tu.clone());
                            }
                            route_dynamic_after_provider_done(
                                &mut st,
                                h,
                                downstream_groups,
                                control,
                                internal_stop,
                                terminal_errors,
                            );
                        }
                        let mut keep = VecDeque::with_capacity(st.queue.len());
                        while let Some(mut item) = st.queue.pop_front() {
                            item.done_providers[p_idx] = true;
                            if item.connection_limit_hit.is_none() {
                                item.connection_limit_hit = Some(escalated_tu.clone());
                            }
                            if st.has_untried_alive_provider(&item) {
                                keep.push_back(item);
                            } else {
                                route_dynamic_after_provider_done(
                                    &mut st,
                                    item,
                                    downstream_groups,
                                    control,
                                    internal_stop,
                                    terminal_errors,
                                );
                            }
                        }
                        st.queue = keep;
                        work_notify.notify_waiters();
                        return true;
                    }

                    let cooldown = self.apply_connection_limit_backoff(provider, &err);
                    let fail_tu = TemporaryProviderUnavailable {
                        server_name: srv_name.to_string(),
                        reason: err.to_string(),
                        retry_after_secs: self.pause_secs_for_cooldown(cooldown),
                        manual_resume_required: false,
                        scope,
                        wave_id: 0,
                        from_active_backoff: false,
                        success_epoch_at_failure,
                        single_retry_only: false,
                    };
                    // Last/only (or Required) provider hit temporary limit/auth outage:
                    // retry in-stream up to `max_tries` before escalating to a global pause.
                    for mut item in collateral.into_iter().rev() {
                        item.attempts_by_provider[p_idx] =
                            item.attempts_by_provider[p_idx].saturating_sub(1);
                        if item.connection_limit_hit.is_none() {
                            item.connection_limit_hit = Some(fail_tu.clone());
                        }
                        st.queue.push_front(item);
                    }
                    if let Some(mut h) = head {
                        if h.attempts_by_provider[p_idx] >= max_tries {
                            let (secs, manual, wave_id) =
                                self.next_escalated_pause_for_provider(provider, cooldown, scope);
                            let escalated_tu = TemporaryProviderUnavailable {
                                server_name: srv_name.to_string(),
                                reason: err.to_string(),
                                retry_after_secs: secs,
                                manual_resume_required: manual,
                                scope,
                                wave_id,
                                from_active_backoff: false,
                                success_epoch_at_failure,
                                single_retry_only: false,
                            };
                            if st.temporary_unavailable.is_none() {
                                st.temporary_unavailable = Some(escalated_tu);
                            }
                            st.cancelled_out.push(h.item);
                            while let Some(q) = st.queue.pop_front() {
                                st.cancelled_out.push(q.item);
                            }
                            internal_stop.store(true, Ordering::SeqCst);
                            control.notify.notify_waiters();
                            work_notify.notify_waiters();
                            return true;
                        }
                        if h.connection_limit_hit.is_none() {
                            h.connection_limit_hit = Some(fail_tu);
                        }
                        h.last_error = Some((srv_name.to_string(), err));
                        st.queue.push_front(h);
                    }
                    work_notify.notify_waiters();
                    return false;
                }
            }
        }

        if err.is_transient_reconnectable() {
            for mut item in collateral.into_iter().rev() {
                item.attempts_by_provider[p_idx] =
                    item.attempts_by_provider[p_idx].saturating_sub(1);
                st.queue.push_front(item);
            }

            let mut should_exit = false;
            if let Some(mut h) = head {
                if h.attempts_by_provider[p_idx] >= max_tries {
                    h.done_providers[p_idx] = true;
                    h.last_error = Some((srv_name.to_string(), err.clone()));
                    self.record_provider_error(provider, &err, is_optional, g_idx, &mut st.quota_alerts);
                    if is_required {
                        st.required_failure = Some(RequiredServerFailure {
                            server_name: srv_name.to_string(),
                            reason: err.to_string(),
                        });
                        st.cancelled_out.push(h.item);
                        internal_stop.store(true, Ordering::SeqCst);
                        control.notify.notify_waiters();
                        should_exit = true;
                    } else {
                        route_dynamic_after_provider_done(
                            &mut st,
                            h,
                            downstream_groups,
                            control,
                            internal_stop,
                            terminal_errors,
                        );
                    }
                } else {
                    h.last_error = Some((srv_name.to_string(), err));
                    st.queue.push_front(h);
                }
            }
            work_notify.notify_waiters();
            return should_exit;
        }

        self.record_provider_error(provider, &err, is_optional, g_idx, &mut st.quota_alerts);
        if is_required {
            st.required_failure = Some(RequiredServerFailure {
                server_name: srv_name.to_string(),
                reason: err.to_string(),
            });
            if let Some(h) = head {
                st.cancelled_out.push(h.item);
            }
            for item in collateral {
                st.cancelled_out.push(item.item);
            }
            internal_stop.store(true, Ordering::SeqCst);
            control.notify.notify_waiters();
            work_notify.notify_waiters();
            return true;
        }

        let is_auth_err = matches!(err, NntpError::AuthFailed(_));
        let is_backup_prio = self.is_backup_priority_provider(provider);
        let transient_sole_backup_tu = if is_auth_err
            && is_backup_prio
            && !is_optional
            && g_idx == 0
            && !st.has_other_alive_provider(p_idx)
            && downstream_groups.is_empty()
            && provider.auth_fail_rounds.load(Ordering::Relaxed) <= 1
        {
            let base = *self.connection_limit_backoff_base.lock();
            Some(TemporaryProviderUnavailable {
                server_name: srv_name.to_string(),
                reason: err.to_string(),
                retry_after_secs: self.pause_secs_for_cooldown(base),
                manual_resume_required: false,
                scope: ProviderWaitScope::GlobalQueue,
                wave_id: 0,
                from_active_backoff: false,
                success_epoch_at_failure: provider.success_epoch.load(Ordering::Acquire),
                single_retry_only: true,
            })
        } else {
            None
        };
        let auth_hit = if is_auth_err {
            let warn_msg = format!("Provider '{}' authentication failed: {}", srv_name, err);
            if !st.provider_warnings.contains(&warn_msg) {
                st.provider_warnings.push(warn_msg);
            }
            if !is_optional && transient_sole_backup_tu.is_none() {
                let af = ProviderAuthFailure {
                    server_name: srv_name.to_string(),
                    reason: err.to_string(),
                };
                if g_idx == 0 && st.group_auth_hit.is_none() {
                    st.group_auth_hit = Some(af.clone());
                }
                Some(af)
            } else {
                None
            }
        } else {
            None
        };

        st.alive_providers[p_idx] = false;
        let mut attach_and_route = |st: &mut DynamicGroupState, mut item: DynamicQueuedItem| {
            item.done_providers[p_idx] = true;
            if is_auth_err {
                if let Some(ref tu) = transient_sole_backup_tu {
                    if !item.saw_healthy_430 && item.connection_limit_hit.is_none() {
                        item.connection_limit_hit = Some(tu.clone());
                    }
                } else if let Some(ref af) = auth_hit {
                    if (g_idx == 0 || !item.saw_healthy_430) && item.primary_auth_hit.is_none() {
                        item.primary_auth_hit = Some(af.clone());
                    }
                }
                // Never overwrite a healthy primary's 430 with a backup/optional server's auth failure.
                if !item.saw_healthy_430 && !is_optional {
                    item.last_error = Some((srv_name.to_string(), err.clone()));
                }
            } else {
                item.last_error = Some((srv_name.to_string(), err.clone()));
            }
            route_dynamic_after_provider_done(
                st,
                item,
                downstream_groups,
                control,
                internal_stop,
                terminal_errors,
            );
        };
        if let Some(h) = head {
            attach_and_route(&mut st, h);
        }
        for item in collateral {
            attach_and_route(&mut st, item);
        }
        // Sweep orphaned items in this group's queue whose remaining providers are dead.
        let mut keep = VecDeque::with_capacity(st.queue.len());
        while let Some(item) = st.queue.pop_front() {
            if st.has_untried_alive_provider(&item) {
                keep.push_back(item);
            } else {
                attach_and_route(&mut st, item);
            }
        }
        st.queue = keep;
        work_notify.notify_waiters();
        true
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_stream_worker(
        &self,
        provider: Arc<ProviderRuntime>,
        g_idx: usize,
        p_idx: usize,
        has_next_group: bool,
        max_tries: usize,
        group: Option<String>,
        article_ctx: ArticleProviderContext,
        shared: Arc<Mutex<GroupQueueState>>,
        work_notify: Arc<Notify>,
        result_tx: mpsc::Sender<FetchWorkResult>,
        cancel: Arc<AtomicBool>,
        internal_stop: Arc<AtomicBool>,
        stop_notify: Arc<Notify>,
    ) {
        struct StreamLiveWorkerGuard<'a> {
            shared: &'a Mutex<GroupQueueState>,
            p_idx: usize,
            active: bool,
        }
        impl Drop for StreamLiveWorkerGuard<'_> {
            fn drop(&mut self) {
                if self.active {
                    let mut st = self.shared.lock();
                    st.live_workers_by_provider[self.p_idx] =
                        st.live_workers_by_provider[self.p_idx].saturating_sub(1);
                }
            }
        }
        let mut live_guard = StreamLiveWorkerGuard {
            shared: &shared,
            p_idx,
            active: true,
        };

        let permit = tokio::select! {
            biased;
            _ = wait_stopped(&cancel, &internal_stop, &stop_notify) => return,
            p = provider.permits.clone().acquire_owned() => match p {
                Ok(permit) => permit,
                Err(_) => return,
            }
        };

        let (srv_name, is_required, is_optional, send_group) = {
            let c = provider.config.lock();
            (c.name.clone(), c.required, c.optional, c.send_group)
        };
        let depth = self.pipeline_depth_for(&provider).max(1);

        let mut conn: Option<NntpConnection> = None;
        let mut local_in_flight: VecDeque<QueuedItem> = VecDeque::with_capacity(depth);
        let mut to_send: Vec<QueuedItem> = Vec::with_capacity(depth);

        loop {
            if is_stopped(&cancel, &internal_stop) {
                break;
            }

            // Step 1: Fill the sliding window up to `depth`.
            while local_in_flight.len() + to_send.len() < depth {
                if is_stopped(&cancel, &internal_stop) {
                    break;
                }
                if local_in_flight.is_empty() && to_send.is_empty() {
                    match pop_or_wait_work(
                        &shared,
                        p_idx,
                        &work_notify,
                        &cancel,
                        &internal_stop,
                        &stop_notify,
                    )
                    .await
                    {
                        Some(mut q) => {
                            q.attempts_by_provider[p_idx] += 1;
                            if q.attempts_by_provider[p_idx] > 1 {
                                self.total_retries.fetch_add(1, Ordering::Relaxed);
                            }
                            to_send.push(q);
                        }
                        None => break,
                    }
                } else {
                    match try_pop_work(&shared, p_idx) {
                        Some(mut q) => {
                            q.attempts_by_provider[p_idx] += 1;
                            if q.attempts_by_provider[p_idx] > 1 {
                                self.total_retries.fetch_add(1, Ordering::Relaxed);
                            }
                            to_send.push(q);
                        }
                        None => break,
                    }
                }
            }

            if local_in_flight.is_empty() && to_send.is_empty() {
                break;
            }

            // Step 2: Connect lazily if needed and flush all newly queued commands in one write.
            if !to_send.is_empty() {
                if is_stopped(&cancel, &internal_stop) {
                    break;
                }
                if conn.is_none() {
                    let connect_res = tokio::select! {
                        biased;
                        _ = wait_stopped(&cancel, &internal_stop, &stop_notify) => None,
                        res = self.checkout_conn(&provider, &article_ctx) => Some(res),
                    };
                    match connect_res {
                        None => break,
                        Some(Ok(mut c)) => {
                            let mut group_err = None;
                            if send_group {
                                if let Some(ref g) = group {
                                    if let Err(e) = c.ensure_group(g).await {
                                        if e.breaks_connection() {
                                            group_err = Some(e);
                                        }
                                    }
                                }
                            }
                            if let Some(e) = group_err {
                                provider.active_conns.fetch_sub(1, Ordering::Relaxed);
                                let need_backoff = e.is_transient_reconnectable();
                                let should_exit = self.handle_stream_conn_error(
                                    &shared,
                                    &provider,
                                    &article_ctx,
                                    g_idx,
                                    p_idx,
                                    has_next_group,
                                    &srv_name,
                                    is_required,
                                    is_optional,
                                    max_tries,
                                    false,
                                    e,
                                    None,
                                    &mut local_in_flight,
                                    &mut to_send,
                                    &work_notify,
                                    &internal_stop,
                                    &stop_notify,
                                );
                                if should_exit {
                                    break;
                                }
                                if need_backoff {
                                    tokio::select! {
                                        _ = wait_stopped(&cancel, &internal_stop, &stop_notify) => break,
                                        _ = tokio::time::sleep(TRANSIENT_RETRY_BACKOFF) => {}
                                    }
                                }
                                continue;
                            }
                            conn = Some(c);
                        }
                        Some(Err(e)) => {
                            let need_backoff = e.is_transient_reconnectable();
                            let was_limit = e.is_connection_limit();
                            let should_exit = self.handle_stream_conn_error(
                                &shared,
                                &provider,
                                &article_ctx,
                                g_idx,
                                p_idx,
                                has_next_group,
                                &srv_name,
                                is_required,
                                is_optional,
                                max_tries,
                                true,
                                e,
                                None,
                                &mut local_in_flight,
                                &mut to_send,
                                &work_notify,
                                &internal_stop,
                                &stop_notify,
                            );
                            if should_exit {
                                if was_limit {
                                    live_guard.active = false;
                                }
                                break;
                            }
                            if need_backoff {
                                tokio::select! {
                                    _ = wait_stopped(&cancel, &internal_stop, &stop_notify) => break,
                                    _ = tokio::time::sleep(TRANSIENT_RETRY_BACKOFF) => {}
                                }
                            }
                            continue;
                        }
                    }
                }

                if let Some(ref mut c) = conn {
                    c.clear_queued_commands();
                    for q in &to_send {
                        c.queue_body_command(&q.item.message_id);
                    }
                    let flush_res = tokio::select! {
                        biased;
                        _ = wait_stopped(&cancel, &internal_stop, &stop_notify) => None,
                        res = c.flush_commands() => Some(res),
                    };
                    match flush_res {
                        None => {
                            conn = None;
                            provider.active_conns.fetch_sub(1, Ordering::Relaxed);
                            break;
                        }
                        Some(Ok(())) => {
                            local_in_flight.extend(to_send.drain(..));
                        }
                        Some(Err(e)) => {
                            conn = None;
                            provider.active_conns.fetch_sub(1, Ordering::Relaxed);
                            let need_backoff = e.is_transient_reconnectable();
                            let should_exit = self.handle_stream_conn_error(
                                &shared,
                                &provider,
                                &article_ctx,
                                g_idx,
                                p_idx,
                                has_next_group,
                                &srv_name,
                                is_required,
                                is_optional,
                                max_tries,
                                false,
                                e,
                                None,
                                &mut local_in_flight,
                                &mut to_send,
                                &work_notify,
                                &internal_stop,
                                &stop_notify,
                            );
                            if should_exit {
                                break;
                            }
                            if need_backoff {
                                tokio::select! {
                                    _ = wait_stopped(&cancel, &internal_stop, &stop_notify) => break,
                                    _ = tokio::time::sleep(TRANSIENT_RETRY_BACKOFF) => {}
                                }
                            }
                            continue;
                        }
                    }
                }
            }

            if local_in_flight.is_empty() {
                continue;
            }

            // Step 3: Read ONE reply from the head of the in-flight pipeline, emit immediately,
            // then loop right back to Step 1 to top up the sliding window!
            let expected_bytes = local_in_flight.front().unwrap().item.expected_bytes;
            let c = conn
                .as_mut()
                .expect("connection must be active while commands are in flight");
            let read_res = tokio::select! {
                biased;
                _ = wait_stopped(&cancel, &internal_stop, &stop_notify) => None,
                res = c.read_body_response(expected_bytes) => Some(res),
            };

            let Some((outcome, wire_bytes, healthy)) = read_res else {
                // Interrupted mid-read by cancellation: drop connection so stream cannot desync.
                conn = None;
                provider.active_conns.fetch_sub(1, Ordering::Relaxed);
                break;
            };

            let mut current = local_in_flight.pop_front().unwrap();
            provider.articles_tried.fetch_add(1, Ordering::Relaxed);

            match outcome {
                Ok(body) => {
                    let blen = body.len() as u64;
                    provider.articles_success.fetch_add(1, Ordering::Relaxed);
                    provider.record_bytes_at(blen, Timestamp::now());
                    provider.consecutive_failures.store(0, Ordering::Relaxed);
                    provider.limit_pause_rounds.store(0, Ordering::Relaxed);
                    provider.success_epoch.fetch_add(1, Ordering::AcqRel);
                    self.total_bytes_downloaded
                        .fetch_add(blen, Ordering::Relaxed);
                    self.speed_meter.lock().record(blen);
                    self.limiter.consume(blen).await;

                    {
                        let mut st = shared.lock();
                        st.in_flight_total = st.in_flight_total.saturating_sub(1);
                        if st.queue.is_empty() && st.in_flight_total == 0 {
                            work_notify.notify_waiters();
                        }
                    }

                    let work_res = FetchWorkResult {
                        id: current.item.id,
                        message_id: current.item.message_id,
                        provider_id: srv_name.clone(),
                        outcome: Ok(body),
                        decoded: None,
                        wire_bytes,
                    };
                    match result_tx.try_send(work_res) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(work_res)) => {
                            let sent = tokio::select! {
                                biased;
                                _ = wait_stopped(&cancel, &internal_stop, &stop_notify) => false,
                                r = result_tx.send(work_res) => r.is_ok(),
                            };
                            if !sent {
                                internal_stop.store(true, Ordering::Release);
                                stop_notify.notify_waiters();
                                break;
                            }
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            internal_stop.store(true, Ordering::Release);
                            stop_notify.notify_waiters();
                            break;
                        }
                    }
                }
                Err(NntpError::ArticleNotFound) => {
                    provider.articles_failed.fetch_add(1, Ordering::Relaxed);
                    provider.consecutive_failures.store(0, Ordering::Relaxed);
                    provider.limit_pause_rounds.store(0, Ordering::Relaxed);
                    let mut st = shared.lock();
                    current.done_providers[p_idx] = true;
                    current.saw_healthy_430 = true;
                    current.last_error = Some((srv_name.clone(), NntpError::ArticleNotFound));
                    st.in_flight_total = st.in_flight_total.saturating_sub(1);
                    st.route_after_provider_done(current);
                    work_notify.notify_waiters();
                }
                Err(e) if healthy => {
                    // Non-fatal protocol error (e.g., 451): keep connection alive, do not retry on this provider.
                    provider.articles_failed.fetch_add(1, Ordering::Relaxed);
                    let mut st = shared.lock();
                    current.done_providers[p_idx] = true;
                    current.last_error = Some((srv_name.clone(), e));
                    st.in_flight_total = st.in_flight_total.saturating_sub(1);
                    st.route_after_provider_done(current);
                    work_notify.notify_waiters();
                }
                Err(e) => {
                    // Connection-breaking error (`503`, transient `502`, `ConnectionLimit`,
                    // `ConnectionClosed`, `Timeout`, `QuotaExceeded`, `AuthFailed`): drop connection!
                    conn = None;
                    provider.active_conns.fetch_sub(1, Ordering::Relaxed);
                    if !e.is_temporary_provider_backoff() {
                        provider.articles_failed.fetch_add(1, Ordering::Relaxed);
                    }
                    let need_backoff = matches!(e, NntpError::ServiceUnavailable(_));
                    let should_exit = self.handle_stream_conn_error(
                        &shared,
                        &provider,
                        &article_ctx,
                        g_idx,
                        p_idx,
                        has_next_group,
                        &srv_name,
                        is_required,
                        is_optional,
                        max_tries,
                        false,
                        e,
                        Some(current),
                        &mut local_in_flight,
                        &mut to_send,
                        &work_notify,
                        &internal_stop,
                        &stop_notify,
                    );
                    if should_exit {
                        break;
                    }
                    if need_backoff {
                        tokio::select! {
                            _ = wait_stopped(&cancel, &internal_stop, &stop_notify) => break,
                            _ = tokio::time::sleep(TRANSIENT_RETRY_BACKOFF) => {}
                        }
                    }
                }
            }
        }

        // Worker cleanup: return unconfirmed items as cancelled and preserve healthy idle connections.
        if !local_in_flight.is_empty() || !to_send.is_empty() {
            let mut st = shared.lock();
            let count = local_in_flight.len() + to_send.len();
            st.in_flight_total = st.in_flight_total.saturating_sub(count);
            for q in local_in_flight.drain(..) {
                st.cancelled_out.push(q.item);
            }
            for q in to_send.drain(..) {
                st.cancelled_out.push(q.item);
            }
            work_notify.notify_waiters();
            if conn.is_some() {
                // Commands were still in flight on this connection; do not reuse.
                conn = None;
                provider.active_conns.fetch_sub(1, Ordering::Relaxed);
            }
        }

        if let Some(c) = conn {
            self.checkin_conn(&provider, c);
        }
        drop(permit);
    }

    /// Handle a connection-level error in `run_stream_worker`.
    /// Returns `true` if this worker should exit permanently (fatal provider error or required failure).
    #[allow(clippy::too_many_arguments)]
    fn handle_stream_conn_error(
        &self,
        shared: &Mutex<GroupQueueState>,
        provider: &ProviderRuntime,
        article_ctx: &ArticleProviderContext,
        g_idx: usize,
        p_idx: usize,
        has_next_group: bool,
        srv_name: &str,
        is_required: bool,
        is_optional: bool,
        max_tries: usize,
        is_connect_phase: bool,
        err: NntpError,
        failing_head: Option<QueuedItem>,
        local_in_flight: &mut VecDeque<QueuedItem>,
        to_send: &mut Vec<QueuedItem>,
        work_notify: &Notify,
        internal_stop: &AtomicBool,
        stop_notify: &Notify,
    ) -> bool {
        let mut head = failing_head;
        if head.is_none() {
            head = local_in_flight.pop_front();
        }
        if head.is_none() && !to_send.is_empty() {
            head = Some(to_send.remove(0));
        }

        let mut collateral: Vec<QueuedItem> =
            Vec::with_capacity(local_in_flight.len() + to_send.len());
        collateral.extend(local_in_flight.drain(..));
        collateral.append(to_send);

        let total_accounted = usize::from(head.is_some()) + collateral.len();
        let mut st = shared.lock();
        st.in_flight_total = st.in_flight_total.saturating_sub(total_accounted);

        if err.is_temporary_provider_backoff() {
            if err.is_connection_limit()
                && is_connect_phase
                && st.live_workers_by_provider[p_idx] > 1
                && (provider.active_conns.load(Ordering::Acquire) > 0
                    || provider.in_flight_connects.load(Ordering::Acquire) > 0)
            {
                st.live_workers_by_provider[p_idx] =
                    st.live_workers_by_provider[p_idx].saturating_sub(1);
                for mut item in collateral.into_iter().rev() {
                    item.attempts_by_provider[p_idx] =
                        item.attempts_by_provider[p_idx].saturating_sub(1);
                    st.queue.push_front(item);
                }
                if let Some(mut h) = head {
                    h.attempts_by_provider[p_idx] =
                        h.attempts_by_provider[p_idx].saturating_sub(1);
                    st.queue.push_front(h);
                }
                work_notify.notify_waiters();
                return true;
            }

            let has_failover =
                !is_required && (st.has_other_alive_provider(p_idx) || has_next_group);
            match self.decide_temporary_provider_failure(
                provider,
                is_required,
                is_optional,
                has_failover,
                g_idx,
                article_ctx.post_date,
                &article_ctx.excluded_servers,
            ) {
                TemporaryProviderDecision::SkipOptional => {
                    let warn_msg = self.apply_optional_temporary_skip(provider, &err);
                    if !st.provider_warnings.contains(&warn_msg) {
                        st.provider_warnings.push(warn_msg);
                    }
                    st.alive_providers[p_idx] = false;
                    let apply_skip = |mut item: QueuedItem| -> QueuedItem {
                        item.done_providers[p_idx] = true;
                        item
                    };
                    if let Some(h) = head {
                        st.route_after_provider_done(apply_skip(h));
                    }
                    for item in collateral {
                        st.route_after_provider_done(apply_skip(item));
                    }
                    st.sweep_orphaned_items_with_limit(None, None);
                    work_notify.notify_waiters();
                    return true;
                }
                TemporaryProviderDecision::FailoverCarryingLimit { scope } => {
                    let success_epoch_at_failure = provider.success_epoch.load(Ordering::Acquire);
                    let cooldown = self.apply_connection_limit_backoff(provider, &err);
                    let fail_tu = TemporaryProviderUnavailable {
                        server_name: srv_name.to_string(),
                        reason: err.to_string(),
                        retry_after_secs: self.pause_secs_for_cooldown(cooldown),
                        manual_resume_required: false,
                        scope,
                        wave_id: 0,
                        from_active_backoff: false,
                        success_epoch_at_failure,
                        single_retry_only: false,
                    };
                    st.alive_providers[p_idx] = false;
                    if let Some(mut h) = head {
                        h.done_providers[p_idx] = true;
                        if h.connection_limit_hit.is_none() {
                            h.connection_limit_hit = Some(fail_tu.clone());
                        }
                        h.last_error = Some((srv_name.to_string(), err.clone()));
                        st.route_after_provider_done(h);
                    }
                    for mut item in collateral {
                        item.done_providers[p_idx] = true;
                        if item.connection_limit_hit.is_none() {
                            item.connection_limit_hit = Some(fail_tu.clone());
                        }
                        item.last_error = Some((srv_name.to_string(), err.clone()));
                        st.route_after_provider_done(item);
                    }
                    st.sweep_orphaned_items_with_limit(Some(&fail_tu), None);
                    work_notify.notify_waiters();
                    return true;
                }
                TemporaryProviderDecision::WaitProvider { scope } => {
                    let success_epoch_at_failure = provider.success_epoch.load(Ordering::Acquire);
                    let cooldown = self.apply_connection_limit_backoff(provider, &err);
                    let fail_tu = TemporaryProviderUnavailable {
                        server_name: srv_name.to_string(),
                        reason: err.to_string(),
                        retry_after_secs: self.pause_secs_for_cooldown(cooldown),
                        manual_resume_required: false,
                        scope,
                        wave_id: 0,
                        from_active_backoff: false,
                        success_epoch_at_failure,
                        single_retry_only: false,
                    };
                    for mut item in collateral.into_iter().rev() {
                        item.attempts_by_provider[p_idx] =
                            item.attempts_by_provider[p_idx].saturating_sub(1);
                        if item.connection_limit_hit.is_none() {
                            item.connection_limit_hit = Some(fail_tu.clone());
                        }
                        st.queue.push_front(item);
                    }
                    if let Some(mut h) = head {
                        if scope == ProviderWaitScope::JobOnly
                            || h.attempts_by_provider[p_idx] >= max_tries
                        {
                            let (secs, manual, wave_id) =
                                self.next_escalated_pause_for_provider(provider, cooldown, scope);
                            let escalated_tu = TemporaryProviderUnavailable {
                                server_name: srv_name.to_string(),
                                reason: err.to_string(),
                                retry_after_secs: secs,
                                manual_resume_required: manual,
                                scope,
                                wave_id,
                                from_active_backoff: false,
                                success_epoch_at_failure,
                                single_retry_only: false,
                            };
                            if st.temporary_unavailable.is_none() {
                                st.temporary_unavailable = Some(escalated_tu);
                            }
                            st.cancelled_out.push(h.item);
                            while let Some(q) = st.queue.pop_front() {
                                st.cancelled_out.push(q.item);
                            }
                            internal_stop.store(true, Ordering::Release);
                            stop_notify.notify_waiters();
                            work_notify.notify_waiters();
                            return true;
                        }
                        if h.connection_limit_hit.is_none() {
                            h.connection_limit_hit = Some(fail_tu);
                        }
                        h.last_error = Some((srv_name.to_string(), err));
                        st.queue.push_front(h);
                    }
                    work_notify.notify_waiters();
                    return false;
                }
            }
        }

        if err.is_transient_reconnectable() {
            // Restore attempt counters on innocent collateral pipeline items and push them
            // right behind `head` at the front of the queue so they are retried promptly.
            for mut item in collateral.into_iter().rev() {
                item.attempts_by_provider[p_idx] =
                    item.attempts_by_provider[p_idx].saturating_sub(1);
                st.queue.push_front(item);
            }

            let mut should_exit = false;
            if let Some(mut h) = head {
                if h.attempts_by_provider[p_idx] >= max_tries {
                    h.done_providers[p_idx] = true;
                    h.last_error = Some((srv_name.to_string(), err.clone()));
                    st.route_after_provider_done(h);
                    self.record_provider_error(provider, &err, is_optional, g_idx, &mut st.quota_alerts);
                    if is_required {
                        st.required_failure = Some(RequiredServerFailure {
                            server_name: srv_name.to_string(),
                            reason: err.to_string(),
                        });
                        internal_stop.store(true, Ordering::Release);
                        stop_notify.notify_waiters();
                        should_exit = true;
                    }
                } else {
                    h.last_error = Some((srv_name.to_string(), err));
                    st.queue.push_front(h);
                }
            }
            work_notify.notify_waiters();
            return should_exit;
        }

        // Fatal provider-level error (AuthFailed, QuotaExceeded, Tls, ConnectFailed, Proxy):
        self.record_provider_error(provider, &err, is_optional, g_idx, &mut st.quota_alerts);
        if is_required {
            st.required_failure = Some(RequiredServerFailure {
                server_name: srv_name.to_string(),
                reason: err.to_string(),
            });
            if let Some(h) = head {
                st.cancelled_out.push(h.item);
            }
            for item in collateral {
                st.cancelled_out.push(item.item);
            }
            internal_stop.store(true, Ordering::Release);
            stop_notify.notify_waiters();
            work_notify.notify_waiters();
            return true;
        }

        let is_auth_err = matches!(err, NntpError::AuthFailed(_));
        let auth_hit = if is_auth_err {
            let warn_msg = format!("Provider '{}' authentication failed: {}", srv_name, err);
            if !st.provider_warnings.contains(&warn_msg) {
                st.provider_warnings.push(warn_msg);
            }
            if !is_optional {
                Some(ProviderAuthFailure {
                    server_name: srv_name.to_string(),
                    reason: err.to_string(),
                })
            } else {
                None
            }
        } else {
            None
        };

        st.alive_providers[p_idx] = false;
        let apply_err = |mut item: QueuedItem| -> QueuedItem {
            item.done_providers[p_idx] = true;
            if is_auth_err {
                if let Some(ref af) = auth_hit {
                    if (g_idx == 0 || !item.saw_healthy_430) && item.primary_auth_hit.is_none() {
                        item.primary_auth_hit = Some(af.clone());
                    }
                }
                if !item.saw_healthy_430 && !is_optional {
                    item.last_error = Some((srv_name.to_string(), err.clone()));
                }
            } else {
                item.last_error = Some((srv_name.to_string(), err.clone()));
            }
            item
        };
        if let Some(h) = head {
            st.route_after_provider_done(apply_err(h));
        }
        for item in collateral {
            st.route_after_provider_done(apply_err(item));
        }
        st.sweep_orphaned_items_with_limit(
            None,
            if g_idx == 0 { auth_hit.as_ref() } else { None },
        );
        work_notify.notify_waiters();
        true
    }

    async fn checkout_conn(
        &self,
        provider: &ProviderRuntime,
        article_ctx: &ArticleProviderContext,
    ) -> NntpResult<NntpConnection> {
        struct ConnectInFlightGuard<'a>(&'a AtomicUsize);
        impl Drop for ConnectInFlightGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        if let Some(conn) = provider.idle_conns.lock().pop_front() {
            return Ok(conn);
        }
        if provider.in_limit_backoff.load(Ordering::Acquire)
            || provider.auth_fail_rounds.load(Ordering::Relaxed) > 0
        {
            // Sleep outside `limit_probe_lock` so waiting callers never hold the mutex across
            // backoff sleeps, and serialize only the actual reconnect/auth probe itself.
            loop {
                if let Some(conn) = provider.idle_conns.lock().pop_front() {
                    return Ok(conn);
                }
                if provider.is_auth_locked() {
                    let reason = provider
                        .last_error
                        .lock()
                        .clone()
                        .unwrap_or_else(|| "Authentication failed".to_string());
                    return Err(NntpError::AuthFailed(reason));
                }
                if let Some(rem) = provider.remaining_backoff() {
                    tokio::time::sleep(rem).await;
                    continue;
                }
                let _probe_guard = provider.limit_probe_lock.lock().await;
                if let Some(conn) = provider.idle_conns.lock().pop_front() {
                    return Ok(conn);
                }
                if provider.is_auth_locked() {
                    let reason = provider
                        .last_error
                        .lock()
                        .clone()
                        .unwrap_or_else(|| "Authentication failed".to_string());
                    return Err(NntpError::AuthFailed(reason));
                }
                if provider.remaining_backoff().is_some() {
                    drop(_probe_guard);
                    continue;
                }
                let srv_cfg = provider.config.lock().clone();
                let proxy_cfg = self.proxy.lock().clone();
                provider.in_flight_connects.fetch_add(1, Ordering::AcqRel);
                let connect_guard = ConnectInFlightGuard(&provider.in_flight_connects);
                match NntpConnection::connect(&srv_cfg, &proxy_cfg).await {
                    Ok(conn) => {
                        provider.active_conns.fetch_add(1, Ordering::AcqRel);
                        drop(connect_guard);
                        provider.consecutive_failures.store(0, Ordering::Relaxed);
                        provider.in_limit_backoff.store(false, Ordering::Release);
                        provider.limit_pause_rounds.store(0, Ordering::Relaxed);
                        provider.success_epoch.fetch_add(1, Ordering::AcqRel);
                        provider.auth_failed.store(false, Ordering::Release);
                        *provider.auth_backoff_until.lock() = None;
                        provider.auth_fail_rounds.store(0, Ordering::Relaxed);
                        *provider.backoff_until.lock() = None;
                        *provider.last_error.lock() = None;
                        return Ok(conn);
                    }
                    Err(e) => {
                        drop(connect_guard);
                        if e.is_temporary_provider_backoff()
                            && !self.should_skip_connect_limit_backoff(&srv_cfg, &e, article_ctx)
                            && provider.active_conns.load(Ordering::Acquire) == 0
                            && provider.in_flight_connects.load(Ordering::Acquire) == 0
                        {
                            self.apply_connection_limit_backoff(provider, &e);
                        }
                        return Err(e);
                    }
                }
            }
        }
        let srv_cfg = provider.config.lock().clone();
        let proxy_cfg = self.proxy.lock().clone();
        provider.in_flight_connects.fetch_add(1, Ordering::AcqRel);
        let connect_guard = ConnectInFlightGuard(&provider.in_flight_connects);
        match NntpConnection::connect(&srv_cfg, &proxy_cfg).await {
            Ok(conn) => {
                provider.active_conns.fetch_add(1, Ordering::AcqRel);
                drop(connect_guard);
                provider.consecutive_failures.store(0, Ordering::Relaxed);
                provider.in_limit_backoff.store(false, Ordering::Release);
                provider.limit_pause_rounds.store(0, Ordering::Relaxed);
                provider.success_epoch.fetch_add(1, Ordering::AcqRel);
                provider.auth_failed.store(false, Ordering::Release);
                *provider.auth_backoff_until.lock() = None;
                provider.auth_fail_rounds.store(0, Ordering::Relaxed);
                *provider.backoff_until.lock() = None;
                *provider.last_error.lock() = None;
                Ok(conn)
            }
            Err(e) => {
                drop(connect_guard);
                if e.is_temporary_provider_backoff()
                    && !self.should_skip_connect_limit_backoff(&srv_cfg, &e, article_ctx)
                    && provider.active_conns.load(Ordering::Acquire) == 0
                    && provider.in_flight_connects.load(Ordering::Acquire) == 0
                {
                    self.apply_connection_limit_backoff(provider, &e);
                }
                Err(e)
            }
        }
    }

    fn checkin_conn(&self, provider: &ProviderRuntime, conn: NntpConnection) {
        provider.idle_conns.lock().push_back(conn);
    }

    fn record_auth_failure(
        &self,
        provider: &ProviderRuntime,
        err: &NntpError,
        is_non_pausing_backup: bool,
    ) {
        *provider.last_error.lock() = Some(err.to_string());
        provider.in_limit_backoff.store(false, Ordering::Release);
        *provider.backoff_until.lock() = None;
        if is_non_pausing_backup {
            // Count at most one auth failure round per active cooldown window so concurrent
            // workers failing together on a single transient glitch never inflate rounds.
            let mut until_guard = provider.auth_backoff_until.lock();
            let now = Instant::now();
            let already_in_cooldown = until_guard.is_some_and(|u| now < u);
            if !already_in_cooldown {
                let round = provider.auth_fail_rounds.fetch_add(1, Ordering::Relaxed) + 1;
                let base = *self.auth_retry_backoff_base.lock();
                let mult = 3u32.saturating_pow(round.saturating_sub(1).min(3) as u32);
                let cooldown = base.saturating_mul(mult).min(BACKUP_AUTH_BACKOFF_MAX);
                *until_guard = Some(now + cooldown);
            }
        } else {
            *provider.auth_backoff_until.lock() = None;
        }
        provider.auth_failed.store(true, Ordering::Release);
    }

    fn record_provider_error(
        &self,
        provider: &ProviderRuntime,
        err: &NntpError,
        is_optional: bool,
        _g_idx: usize,
        quota_alerts: &mut Vec<String>,
    ) {
        *provider.last_error.lock() = Some(err.to_string());
        let fails = provider.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        let name = provider.config.lock().name.clone();

        if matches!(err, NntpError::AuthFailed(_)) {
            let is_backup = self.is_backup_priority_provider(provider);
            self.record_auth_failure(provider, err, is_backup);
            return;
        }

        if matches!(err, NntpError::QuotaExceeded(_)) {
            provider.quota_exhausted.store(true, Ordering::Relaxed);
            if !quota_alerts.contains(&name) {
                quota_alerts.push(name);
            }
            return;
        }

        if is_optional && fails >= 2 {
            // Temporarily skip optional server after repeated failures
            let cooldown = Duration::from_secs((fails as u64 * 5).min(60));
            *provider.backoff_until.lock() = Some(Instant::now() + cooldown);
        }
    }
}

struct QueuedItem {
    item: FetchWorkItem,
    attempts_by_provider: Vec<usize>,
    done_providers: Vec<bool>,
    last_error: Option<(String, NntpError)>,
    connection_limit_hit: Option<TemporaryProviderUnavailable>,
    primary_auth_hit: Option<ProviderAuthFailure>,
    saw_healthy_430: bool,
}

struct GroupQueueState {
    queue: VecDeque<QueuedItem>,
    in_flight_total: usize,
    alive_providers: Vec<bool>,
    live_workers_by_provider: Vec<usize>,
    fallthrough: Vec<QueuedItem>,
    cancelled_out: Vec<FetchWorkItem>,
    required_failure: Option<RequiredServerFailure>,
    temporary_unavailable: Option<TemporaryProviderUnavailable>,
    auth_failure: Option<ProviderAuthFailure>,
    provider_warnings: Vec<String>,
    quota_alerts: Vec<String>,
}

impl GroupQueueState {
    fn has_other_alive_provider(&self, p_idx: usize) -> bool {
        self.alive_providers
            .iter()
            .enumerate()
            .any(|(i, &alive)| i != p_idx && alive)
    }

    fn has_untried_alive_provider(&self, item: &QueuedItem) -> bool {
        self.alive_providers
            .iter()
            .zip(item.done_providers.iter())
            .any(|(&alive, &done)| alive && !done)
    }

    fn route_after_provider_done(&mut self, item: QueuedItem) {
        if self.has_untried_alive_provider(&item) {
            self.queue.push_back(item);
        } else {
            self.fallthrough.push(item);
        }
    }

    fn sweep_orphaned_items_with_limit(
        &mut self,
        limit_hit: Option<&TemporaryProviderUnavailable>,
        auth_hit: Option<&ProviderAuthFailure>,
    ) {
        let mut keep = VecDeque::with_capacity(self.queue.len());
        while let Some(mut item) = self.queue.pop_front() {
            if self.has_untried_alive_provider(&item) {
                keep.push_back(item);
            } else {
                if item.connection_limit_hit.is_none() {
                    if let Some(tu) = limit_hit {
                        item.connection_limit_hit = Some(tu.clone());
                    }
                }
                if !item.saw_healthy_430 && item.primary_auth_hit.is_none() {
                    if let Some(af) = auth_hit {
                        item.primary_auth_hit = Some(af.clone());
                    }
                }
                self.fallthrough.push(item);
            }
        }
        self.queue = keep;
    }

    fn pop_for_provider(&mut self, p_idx: usize) -> Option<QueuedItem> {
        if !self.alive_providers[p_idx]
            || self.required_failure.is_some()
            || self.temporary_unavailable.is_some()
            || self.auth_failure.is_some()
        {
            return None;
        }
        if let Some(pos) = self.queue.iter().position(|q| !q.done_providers[p_idx]) {
            let item = self.queue.remove(pos)?;
            self.in_flight_total += 1;
            Some(item)
        } else {
            None
        }
    }
}

#[inline]
fn is_stopped(cancel: &AtomicBool, internal_stop: &AtomicBool) -> bool {
    cancel.load(Ordering::Acquire) || internal_stop.load(Ordering::Acquire)
}

async fn wait_stopped(cancel: &AtomicBool, internal_stop: &AtomicBool, stop_notify: &Notify) {
    loop {
        let notified = stop_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if is_stopped(cancel, internal_stop) {
            return;
        }
        notified.await;
    }
}

fn try_pop_work(shared: &Mutex<GroupQueueState>, p_idx: usize) -> Option<QueuedItem> {
    shared.lock().pop_for_provider(p_idx)
}

async fn pop_or_wait_work(
    shared: &Mutex<GroupQueueState>,
    p_idx: usize,
    work_notify: &Notify,
    cancel: &AtomicBool,
    internal_stop: &AtomicBool,
    stop_notify: &Notify,
) -> Option<QueuedItem> {
    loop {
        let notified = work_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        {
            let mut st = shared.lock();
            if is_stopped(cancel, internal_stop)
                || st.required_failure.is_some()
                || st.temporary_unavailable.is_some()
                || !st.alive_providers[p_idx]
            {
                return None;
            }
            if let Some(item) = st.pop_for_provider(p_idx) {
                return Some(item);
            }
            if st.in_flight_total == 0 {
                return None;
            }
        }

        tokio::select! {
            biased;
            _ = wait_stopped(cancel, internal_stop, stop_notify) => return None,
            _ = notified => {}
        }
    }
}

type NextDynamicGroup = (Arc<Mutex<DynamicGroupState>>, Arc<Notify>, usize);
type TerminalErrorEntry = (FetchWorkItem, Option<(String, NntpError)>);

struct DynamicQueuedItem {
    item: FetchWorkItem,
    group: Option<String>,
    attempts_by_provider: Vec<usize>,
    done_providers: Vec<bool>,
    last_error: Option<(String, NntpError)>,
    connection_limit_hit: Option<TemporaryProviderUnavailable>,
    primary_auth_hit: Option<ProviderAuthFailure>,
    saw_healthy_430: bool,
}

struct DynamicGroupState {
    queue: VecDeque<DynamicQueuedItem>,
    in_flight_total: usize,
    input_closed: bool,
    alive_providers: Vec<bool>,
    live_workers_by_provider: Vec<usize>,
    excess_parked_by_provider: Vec<usize>,
    ramp_permit_tokens: Vec<usize>,
    ramp_success_counter: Vec<usize>,
    ramp_success_threshold: Vec<usize>,
    cancelled_out: Vec<FetchWorkItem>,
    required_failure: Option<RequiredServerFailure>,
    temporary_unavailable: Option<TemporaryProviderUnavailable>,
    auth_failure: Option<ProviderAuthFailure>,
    group_limit_hit: Option<TemporaryProviderUnavailable>,
    group_auth_hit: Option<ProviderAuthFailure>,
    provider_warnings: Vec<String>,
    quota_alerts: Vec<String>,
}

impl DynamicGroupState {
    fn has_other_alive_provider(&self, p_idx: usize) -> bool {
        self.alive_providers
            .iter()
            .enumerate()
            .any(|(i, &alive)| i != p_idx && alive)
    }

    fn has_untried_alive_provider(&self, item: &DynamicQueuedItem) -> bool {
        self.alive_providers
            .iter()
            .zip(item.done_providers.iter())
            .any(|(&alive, &done)| alive && !done)
    }

    fn has_blocking_temporary_unavailable(&self) -> bool {
        self.temporary_unavailable
            .as_ref()
            .is_some_and(|tu| tu.scope != ProviderWaitScope::JobOnly)
    }

    fn pop_for_provider(
        &mut self,
        p_idx: usize,
        required_group: Option<&str>,
    ) -> Option<DynamicQueuedItem> {
        if !self.alive_providers[p_idx]
            || self.required_failure.is_some()
            || self.has_blocking_temporary_unavailable()
            || self.auth_failure.is_some()
        {
            return None;
        }
        if let Some(pos) = self.queue.iter().position(|q| {
            !q.done_providers[p_idx]
                && required_group
                    .map(|rg| q.group.as_deref() == Some(rg))
                    .unwrap_or(true)
        }) {
            let item = self.queue.remove(pos)?;
            self.in_flight_total += 1;
            Some(item)
        } else {
            None
        }
    }
}

#[inline]
fn is_dynamic_stop_sending(control: &StreamControl, internal_stop: &AtomicBool) -> bool {
    control.is_stop_sending() || internal_stop.load(Ordering::SeqCst)
}

#[inline]
fn is_dynamic_abort_reads(control: &StreamControl, internal_stop: &AtomicBool) -> bool {
    control.is_abort_reads() || internal_stop.load(Ordering::SeqCst)
}

async fn wait_dynamic_stop_sending(control: &StreamControl, internal_stop: &AtomicBool) {
    loop {
        let notified = control.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if is_dynamic_stop_sending(control, internal_stop) {
            return;
        }
        notified.await;
    }
}

async fn wait_dynamic_abort_reads(control: &StreamControl, internal_stop: &AtomicBool) {
    loop {
        let notified = control.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if is_dynamic_abort_reads(control, internal_stop) {
            return;
        }
        notified.await;
    }
}

fn try_pop_dynamic_work(
    shared: &Mutex<DynamicGroupState>,
    p_idx: usize,
    required_group: Option<&str>,
) -> Option<DynamicQueuedItem> {
    shared.lock().pop_for_provider(p_idx, required_group)
}

enum DynamicPermitAcquire {
    Acquired(tokio::sync::OwnedSemaphorePermit),
    Preempted,
    Stopped,
}

struct HighPriorityGuard {
    provider: Arc<ProviderRuntime>,
}

impl HighPriorityGuard {
    fn enter(provider: Arc<ProviderRuntime>) -> Self {
        provider
            .high_priority_waiters
            .fetch_add(1, Ordering::AcqRel);
        provider.high_priority_start.notify_waiters();
        Self { provider }
    }
}

impl Drop for HighPriorityGuard {
    fn drop(&mut self) {
        if self
            .provider
            .high_priority_waiters
            .fetch_sub(1, Ordering::AcqRel)
            == 1
        {
            self.provider.high_priority_done.notify_waiters();
        }
    }
}

fn requeue_dynamic_unsent(
    shared: &Mutex<DynamicGroupState>,
    p_idx: usize,
    to_send: &mut Vec<DynamicQueuedItem>,
    work_notify: &Notify,
) {
    if to_send.is_empty() {
        return;
    }
    let mut st = shared.lock();
    st.in_flight_total = st.in_flight_total.saturating_sub(to_send.len());
    for mut q in to_send.drain(..).rev() {
        q.attempts_by_provider[p_idx] = q.attempts_by_provider[p_idx].saturating_sub(1);
        st.queue.push_front(q);
    }
    work_notify.notify_waiters();
}

async fn pop_or_wait_dynamic_work(
    shared: &Mutex<DynamicGroupState>,
    p_idx: usize,
    work_notify: &Notify,
    control: &StreamControl,
    internal_stop: &AtomicBool,
    feeder_done: &AtomicBool,
) -> Option<DynamicQueuedItem> {
    loop {
        let notified = work_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        {
            let mut st = shared.lock();
            if is_dynamic_stop_sending(control, internal_stop)
                || st.required_failure.is_some()
                || st.has_blocking_temporary_unavailable()
                || st.auth_failure.is_some()
                || !st.alive_providers[p_idx]
            {
                return None;
            }
            if let Some(item) = st.pop_for_provider(p_idx, None) {
                return Some(item);
            }
            if st.input_closed && feeder_done.load(Ordering::Acquire) && st.in_flight_total == 0 {
                return None;
            }
        }

        tokio::select! {
            biased;
            _ = wait_dynamic_stop_sending(control, internal_stop) => return None,
            _ = notified => {}
        }
    }
}

fn route_dynamic_after_provider_done(
    st: &mut DynamicGroupState,
    item: DynamicQueuedItem,
    downstream_groups: &[NextDynamicGroup],
    control: &StreamControl,
    internal_stop: &AtomicBool,
    terminal_errors: &mut Vec<TerminalErrorEntry>,
) {
    if st.has_untried_alive_provider(&item) {
        st.queue.push_back(item);
        return;
    }

    let mut carried_limit = item.connection_limit_hit;
    let mut carried_auth = item.primary_auth_hit;
    for (next_st, next_notify, next_len) in downstream_groups {
        let mut nst = next_st.lock();
        if nst.alive_providers.iter().any(|&a| a) {
            let forwarded = DynamicQueuedItem {
                item: item.item,
                group: item.group,
                attempts_by_provider: vec![0; *next_len],
                done_providers: vec![false; *next_len],
                last_error: item.last_error,
                connection_limit_hit: carried_limit,
                primary_auth_hit: carried_auth,
                saw_healthy_430: item.saw_healthy_430,
            };
            nst.queue.push_back(forwarded);
            drop(nst);
            next_notify.notify_waiters();
            return;
        }
        if carried_limit.is_none() {
            carried_limit = nst
                .group_limit_hit
                .clone()
                .or_else(|| nst.temporary_unavailable.clone());
        }
        if !item.saw_healthy_430 && carried_auth.is_none() {
            carried_auth = nst
                .group_auth_hit
                .clone()
                .or_else(|| nst.auth_failure.clone());
        }
    }

    if let Some(tu) = carried_limit {
        // An earlier or intermediate provider was skipped due to temporary concurrent limits
        // or auth-backend outage and no alive fallback could supply the article: keep this
        // segment retryable instead of emitting a terminal ArticleNotFound.
        if st.temporary_unavailable.is_none() {
            st.temporary_unavailable = Some(tu.clone());
        }
        if tu.scope == ProviderWaitScope::JobOnly {
            terminal_errors.push((
                item.item,
                Some((tu.server_name, NntpError::ProviderDeferred(tu.reason))),
            ));
        } else {
            st.cancelled_out.push(item.item);
            internal_stop.store(true, Ordering::SeqCst);
            control.notify.notify_waiters();
        }
    } else if let Some(af) = carried_auth {
        // A primary/sole non-optional provider failed authentication and fallback servers could
        // not supply the article: keep segments retryable and surface the real credential error.
        if st.auth_failure.is_none() {
            st.auth_failure = Some(af);
        }
        st.cancelled_out.push(item.item);
        internal_stop.store(true, Ordering::SeqCst);
        control.notify.notify_waiters();
    } else if item.saw_healthy_430 {
        terminal_errors.push((item.item, Some((String::new(), NntpError::ArticleNotFound))));
    } else {
        terminal_errors.push((item.item, item.last_error));
    }
}

async fn emit_terminal_errors(
    terminal_errors: &mut Vec<TerminalErrorEntry>,
    result_tx: &mpsc::Sender<FetchWorkResult>,
    control: &StreamControl,
    internal_stop: &AtomicBool,
) -> bool {
    for (item, last_err) in terminal_errors.drain(..) {
        let (provider_id, err) =
            last_err.unwrap_or_else(|| (String::new(), NntpError::ArticleNotFound));
        let work_res = FetchWorkResult {
            id: item.id,
            message_id: item.message_id,
            provider_id,
            outcome: Err(err),
            decoded: None,
            wire_bytes: 0,
        };
        let sent = tokio::select! {
            biased;
            _ = wait_dynamic_abort_reads(control, internal_stop) => false,
            r = result_tx.send(work_res) => r.is_ok(),
        };
        if !sent {
            internal_stop.store(true, Ordering::SeqCst);
            control.notify.notify_waiters();
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    #[derive(Clone)]
    enum MockAction {
        Ok,
        StatusOnce { code: u16, msg: String, remaining: Arc<AtomicUsize> },
        StatusAlways { code: u16, msg: String },
        HoldForever,
        HoldUntil { arrived: Arc<Notify>, release: Arc<Notify> },
    }

    struct MockServerState {
        bodies: HashMap<String, Vec<u8>>,
        actions: HashMap<String, MockAction>,
        auth_fail_502: bool,
        auth_502_custom: Option<(String, Arc<AtomicUsize>)>,
        proc_delay: Duration,
        connections_accepted: AtomicUsize,
        requests_per_id: Mutex<HashMap<String, usize>>,
        in_flight_on_arrival: Mutex<Vec<usize>>,
    }

    impl MockServerState {
        fn new(bodies: HashMap<String, Vec<u8>>) -> Arc<Self> {
            Arc::new(Self {
                bodies,
                actions: HashMap::new(),
                auth_fail_502: false,
                auth_502_custom: None,
                proc_delay: Duration::ZERO,
                connections_accepted: AtomicUsize::new(0),
                requests_per_id: Mutex::new(HashMap::new()),
                in_flight_on_arrival: Mutex::new(Vec::new()),
            })
        }
    }

    async fn spawn_mock_nntp(state: Arc<MockServerState>) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let _ = socket.set_nodelay(true);
                state.connections_accepted.fetch_add(1, Ordering::SeqCst);
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let (read_half, mut write_half) = socket.into_split();
                    if write_half.write_all(b"200 Mock NNTP Ready\r\n").await.is_err() {
                        return;
                    }
                    let _ = write_half.flush().await;

                    // Split reader -> unbounded channel -> writer so pipelined commands are read
                    // immediately as they arrive while responses are processed sequentially,
                    // accurately measuring in-flight depth on arrival.
                    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<String>();
                    let conn_in_flight = Arc::new(AtomicUsize::new(0));
                    let reader_in_flight = Arc::clone(&conn_in_flight);
                    let reader_state = Arc::clone(&st);

                    let reader_task = tokio::spawn(async move {
                        let mut br = BufReader::new(read_half);
                        let mut line = String::new();
                        loop {
                            line.clear();
                            match br.read_line(&mut line).await {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {
                                    let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
                                    if trimmed.starts_with("BODY ") {
                                        let prior =
                                            reader_in_flight.fetch_add(1, Ordering::SeqCst);
                                        reader_state.in_flight_on_arrival.lock().push(prior);
                                    }
                                    if cmd_tx.send(trimmed).is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });

                    while let Some(cmd) = cmd_rx.recv().await {
                        if cmd.starts_with("QUIT") {
                            let _ = write_half.write_all(b"205 Bye\r\n").await;
                            let _ = write_half.flush().await;
                            break;
                        } else if cmd.starts_with("AUTHINFO USER ") {
                            let _ = write_half.write_all(b"381 Password required\r\n").await;
                            let _ = write_half.flush().await;
                        } else if cmd.starts_with("AUTHINFO PASS ") {
                            let custom_err = st.auth_502_custom.as_ref().and_then(|(msg, rem)| {
                                loop {
                                    let cur = rem.load(Ordering::SeqCst);
                                    if cur == 0 {
                                        return None;
                                    }
                                    if cur == usize::MAX {
                                        return Some(msg.clone());
                                    }
                                    if rem
                                        .compare_exchange(
                                            cur,
                                            cur - 1,
                                            Ordering::SeqCst,
                                            Ordering::SeqCst,
                                        )
                                        .is_ok()
                                    {
                                        return Some(msg.clone());
                                    }
                                }
                            });
                            if let Some(msg) = custom_err {
                                let resp = format!("502 {msg}\r\n");
                                let _ = write_half.write_all(resp.as_bytes()).await;
                                let _ = write_half.flush().await;
                                break;
                            } else if st.auth_fail_502 {
                                let _ = write_half
                                    .write_all(b"502 Authentication failed\r\n")
                                    .await;
                                let _ = write_half.flush().await;
                                break;
                            } else {
                                let _ = write_half.write_all(b"281 Ok\r\n").await;
                                let _ = write_half.flush().await;
                            }
                        } else if let Some(mid) = cmd.strip_prefix("BODY ") {
                            let mid = mid.trim().to_string();
                            *st.requests_per_id.lock().entry(mid.clone()).or_insert(0) += 1;

                            if !st.proc_delay.is_zero() {
                                tokio::time::sleep(st.proc_delay).await;
                            }

                            let action = st
                                .actions
                                .get(&mid)
                                .cloned()
                                .unwrap_or(MockAction::Ok);
                            match action {
                                MockAction::HoldForever => {
                                    // Hold without responding until peer closes socket
                                    tokio::time::sleep(Duration::from_secs(30)).await;
                                    break;
                                }
                                MockAction::HoldUntil { arrived, release } => {
                                    arrived.notify_waiters();
                                    release.notified().await;
                                    if let Some(body) = st.bodies.get(&mid) {
                                        let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                        resp.extend_from_slice(&dot_stuff_body(body));
                                        if write_half.write_all(&resp).await.is_err() {
                                            break;
                                        }
                                        let _ = write_half.flush().await;
                                    } else {
                                        let _ = write_half
                                            .write_all(b"430 No such article\r\n")
                                            .await;
                                        let _ = write_half.flush().await;
                                    }
                                }
                                MockAction::StatusOnce {
                                    code,
                                    msg,
                                    remaining,
                                } => {
                                    let should_inject = loop {
                                        let cur = remaining.load(Ordering::SeqCst);
                                        if cur == 0 {
                                            break false;
                                        }
                                        if remaining
                                            .compare_exchange(
                                                cur,
                                                cur - 1,
                                                Ordering::SeqCst,
                                                Ordering::SeqCst,
                                            )
                                            .is_ok()
                                        {
                                            break true;
                                        }
                                    };
                                    if should_inject {
                                        let resp = format!("{code} {msg}\r\n");
                                        let _ = write_half.write_all(resp.as_bytes()).await;
                                        let _ = write_half.flush().await;
                                        conn_in_flight.fetch_sub(1, Ordering::SeqCst);
                                        continue;
                                    }
                                    if let Some(body) = st.bodies.get(&mid) {
                                        let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                        resp.extend_from_slice(&dot_stuff_body(body));
                                        if write_half.write_all(&resp).await.is_err() {
                                            break;
                                        }
                                        let _ = write_half.flush().await;
                                    } else {
                                        let _ = write_half
                                            .write_all(b"430 No such article\r\n")
                                            .await;
                                        let _ = write_half.flush().await;
                                    }
                                }
                                MockAction::StatusAlways { code, msg } => {
                                    let resp = format!("{code} {msg}\r\n");
                                    if write_half.write_all(resp.as_bytes()).await.is_err() {
                                        break;
                                    }
                                    let _ = write_half.flush().await;
                                }
                                MockAction::Ok => {
                                    if let Some(body) = st.bodies.get(&mid) {
                                        let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                        resp.extend_from_slice(&dot_stuff_body(body));
                                        if write_half.write_all(&resp).await.is_err() {
                                            break;
                                        }
                                        let _ = write_half.flush().await;
                                    } else {
                                        if write_half
                                            .write_all(b"430 No such article\r\n")
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                        let _ = write_half.flush().await;
                                    }
                                }
                            }
                            conn_in_flight.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                    reader_task.abort();
                });
            }
        });
        (port, handle)
    }

    fn make_server_cfg(name: &str, port: u16, priority: u8, connections: usize, depth: usize) -> ServerConfig {
        ServerConfig {
            name: name.to_string(),
            host: "127.0.0.1".to_string(),
            port,
            ssl: false,
            enabled: true,
            priority,
            connections,
            timeout_secs: 5,
            articles_per_request: Some(depth),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn test_503_mid_pipeline_reconnects_and_retries_batch_and_stream() {
        let mut bodies = HashMap::new();
        let mut ids = Vec::new();
        for i in 0..12 {
            let mid = format!("<art{i}@test>");
            let body = format!("=ybegin line=128 size=16 name=f.bin\r\n.body_{i}\r\n=yend\r\n")
                .into_bytes();
            bodies.insert(mid.clone(), body);
            ids.push(mid);
        }

        // 1) Verify `fetch_batch` recovers cleanly from mid-pipeline 503
        {
            let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
            st.actions.insert(
                ids[5].clone(),
                MockAction::StatusOnce {
                    code: 503,
                    msg: "Server busy".into(),
                    remaining: Arc::new(AtomicUsize::new(1)),
                },
            );
            let st = Arc::new(st);
            let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;
            let pool = ProviderPool::new(
                vec![make_server_cfg("primary", port, 0, 1, 4)],
                ProxyConfig::default(),
                4,
                3,
                0,
                &[],
            );

            let outcome = pool.fetch_batch(&ids, None, None).await;
            assert!(outcome.required_failure.is_none());
            assert_eq!(outcome.results.len(), 12);
            for (i, res) in outcome.results.iter().enumerate() {
                let (srv_name, data) = res.as_ref().expect("all articles should succeed");
                assert_eq!(srv_name, "primary");
                assert_eq!(data, &bodies[&ids[i]]);
            }
            assert!(
                st.connections_accepted.load(Ordering::SeqCst) >= 2,
                "503 must drop broken connection and reconnect"
            );
            let reqs = st.requests_per_id.lock();
            assert_eq!(reqs[&ids[0]], 1);
            assert_eq!(reqs[&ids[4]], 1);
            assert_eq!(reqs[&ids[5]], 2);
            srv.abort();
        }

        // 2) Verify `fetch_stream` recovers cleanly from mid-pipeline 503
        {
            let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
            st.actions.insert(
                ids[5].clone(),
                MockAction::StatusOnce {
                    code: 503,
                    msg: "Server busy".into(),
                    remaining: Arc::new(AtomicUsize::new(1)),
                },
            );
            let st = Arc::new(st);
            let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;
            let pool = Arc::new(ProviderPool::new(
                vec![make_server_cfg("primary", port, 0, 1, 4)],
                ProxyConfig::default(),
                4,
                3,
                0,
                &[],
            ));

            let items: Vec<FetchWorkItem> = ids
                .iter()
                .enumerate()
                .map(|(i, mid)| FetchWorkItem {
                    id: i,
                    message_id: mid.clone(),
                    expected_bytes: bodies[mid].len(),
                })
                .collect();
            let (tx, mut rx) = mpsc::channel(32);
            let cancel = Arc::new(AtomicBool::new(false));
            let summary = pool
                .fetch_stream(items, FetchStreamOptions::default(), tx, cancel)
                .await;
            assert!(summary.required_failure.is_none());
            assert!(summary.cancelled_items.is_empty());

            let mut received = HashMap::new();
            while let Some(r) = rx.recv().await {
                let body = r.outcome.expect("stream article should succeed");
                assert!(r.wire_bytes > 0);
                received.insert(r.id, body);
            }
            assert_eq!(received.len(), 12);
            for (i, mid) in ids.iter().enumerate() {
                assert_eq!(&received[&i], &bodies[mid]);
            }
            assert!(st.connections_accepted.load(Ordering::SeqCst) >= 2);
            let reqs = st.requests_per_id.lock();
            assert_eq!(reqs[&ids[0]], 1);
            assert_eq!(reqs[&ids[5]], 2);
            srv.abort();
        }
    }

    #[tokio::test]
    async fn test_transient_502_retries_while_auth_quota_451_do_not() {
        let mut bodies = HashMap::new();
        let ids: Vec<String> = (0..4).map(|i| format!("<m{i}@test>")).collect();
        for (i, mid) in ids.iter().enumerate() {
            bodies.insert(mid.clone(), format!("payload-{i}\r\n").into_bytes());
        }

        // A. Transient 502 ("Service temporarily unavailable" & "Server busy") retries and succeeds
        for msg in ["Service temporarily unavailable", "Server busy"] {
            let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
            st.actions.insert(
                ids[2].clone(),
                MockAction::StatusOnce {
                    code: 502,
                    msg: msg.to_string(),
                    remaining: Arc::new(AtomicUsize::new(1)),
                },
            );
            let st = Arc::new(st);
            let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;
            let pool = Arc::new(ProviderPool::new(
                vec![make_server_cfg("p", port, 0, 1, 4)],
                ProxyConfig::default(),
                4,
                3,
                0,
                &[],
            ));
            let items: Vec<FetchWorkItem> = ids
                .iter()
                .enumerate()
                .map(|(i, mid)| FetchWorkItem {
                    id: i,
                    message_id: mid.clone(),
                    expected_bytes: 0,
                })
                .collect();
            let (tx, mut rx) = mpsc::channel(16);
            let summary = pool
                .fetch_stream(
                    items,
                    FetchStreamOptions::default(),
                    tx,
                    Arc::new(AtomicBool::new(false)),
                )
                .await;
            assert!(summary.quota_alerts.is_empty());
            let mut ok_count = 0;
            while let Some(r) = rx.recv().await {
                assert!(r.outcome.is_ok(), "502 {msg} should retry and succeed");
                ok_count += 1;
            }
            assert_eq!(ok_count, 4);
            assert!(st.connections_accepted.load(Ordering::SeqCst) >= 2);
            srv.abort();
        }

        // B. Auth 502 during AUTHINFO fails with AuthFailed (not retried)
        {
            let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
            st.auth_fail_502 = true;
            let st = Arc::new(st);
            let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;
            let mut cfg = make_server_cfg("auth_srv", port, 0, 1, 2);
            cfg.username = "alice".into();
            cfg.password = "wrong".into();
            let pool = Arc::new(ProviderPool::new(vec![cfg], ProxyConfig::default(), 2, 3, 0, &[]));
            let items = vec![FetchWorkItem {
                id: 0,
                message_id: ids[0].clone(),
                expected_bytes: 0,
            }];
            let (tx, mut rx) = mpsc::channel(4);
            let _ = pool
                .fetch_stream(
                    items,
                    FetchStreamOptions::default(),
                    tx,
                    Arc::new(AtomicBool::new(false)),
                )
                .await;
            let res = rx.recv().await.unwrap();
            assert!(matches!(res.outcome, Err(NntpError::AuthFailed(_))));
            assert_eq!(st.connections_accepted.load(Ordering::SeqCst), 1);
            srv.abort();
        }

        // C. Quota 502 fails with QuotaExceeded and records quota alert
        {
            let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
            st.actions.insert(
                ids[1].clone(),
                MockAction::StatusAlways {
                    code: 502,
                    msg: "Download quota limit exceeded".into(),
                },
            );
            let st = Arc::new(st);
            let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;
            let pool = Arc::new(ProviderPool::new(
                vec![make_server_cfg("quota_srv", port, 0, 1, 4)],
                ProxyConfig::default(),
                4,
                3,
                0,
                &[],
            ));
            let items: Vec<FetchWorkItem> = ids
                .iter()
                .enumerate()
                .map(|(i, mid)| FetchWorkItem {
                    id: i,
                    message_id: mid.clone(),
                    expected_bytes: 0,
                })
                .collect();
            let (tx, mut rx) = mpsc::channel(16);
            let summary = pool
                .fetch_stream(
                    items,
                    FetchStreamOptions::default(),
                    tx,
                    Arc::new(AtomicBool::new(false)),
                )
                .await;
            assert_eq!(summary.quota_alerts, vec!["quota_srv".to_string()]);
            let mut saw_quota = false;
            while let Some(r) = rx.recv().await {
                if r.id == 1 {
                    assert!(matches!(r.outcome, Err(NntpError::QuotaExceeded(_))));
                    saw_quota = true;
                }
            }
            assert!(saw_quota);
            srv.abort();
        }

        // D. 451 returns non-retryable Protocol error without breaking the connection
        {
            let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
            st.actions.insert(
                ids[2].clone(),
                MockAction::StatusAlways {
                    code: 451,
                    msg: "Internal server error".into(),
                },
            );
            let st = Arc::new(st);
            let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;
            let pool = Arc::new(ProviderPool::new(
                vec![make_server_cfg("p451", port, 0, 1, 4)],
                ProxyConfig::default(),
                4,
                3,
                0,
                &[],
            ));
            let items: Vec<FetchWorkItem> = ids
                .iter()
                .enumerate()
                .map(|(i, mid)| FetchWorkItem {
                    id: i,
                    message_id: mid.clone(),
                    expected_bytes: 0,
                })
                .collect();
            let (tx, mut rx) = mpsc::channel(16);
            let _ = pool
                .fetch_stream(
                    items,
                    FetchStreamOptions::default(),
                    tx,
                    Arc::new(AtomicBool::new(false)),
                )
                .await;
            let mut outcomes = HashMap::new();
            while let Some(r) = rx.recv().await {
                outcomes.insert(r.id, r.outcome);
            }
            assert!(outcomes[&0].is_ok());
            assert!(outcomes[&1].is_ok());
            assert!(matches!(outcomes[&2], Err(NntpError::Protocol(_))));
            assert!(outcomes[&3].is_ok());
            assert_eq!(st.requests_per_id.lock()[&ids[2]], 1, "451 must not retry");
            assert_eq!(
                st.connections_accepted.load(Ordering::SeqCst),
                1,
                "451 must keep connection healthy"
            );
            srv.abort();
        }
    }

    #[tokio::test]
    async fn test_503_exhausted_retries_falls_over_to_backup_provider() {
        let mut bodies = HashMap::new();
        let ids: Vec<String> = (0..6).map(|i| format!("<fb{i}@test>")).collect();
        for (i, mid) in ids.iter().enumerate() {
            bodies.insert(mid.clone(), format!("backup-data-{i}\r\n").into_bytes());
        }

        let mut primary_st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
        primary_st.actions.insert(
            ids[3].clone(),
            MockAction::StatusAlways {
                code: 503,
                msg: "Server busy".into(),
            },
        );
        let primary_st = Arc::new(primary_st);
        let backup_st = MockServerState::new(bodies.clone());

        let (p_port, p_srv) = spawn_mock_nntp(Arc::clone(&primary_st)).await;
        let (b_port, b_srv) = spawn_mock_nntp(Arc::clone(&backup_st)).await;

        let pool = Arc::new(ProviderPool::new(
            vec![
                make_server_cfg("primary", p_port, 0, 1, 3),
                make_server_cfg("backup", b_port, 1, 1, 3),
            ],
            ProxyConfig::default(),
            3,
            2,
            0,
            &[],
        ));

        let items: Vec<FetchWorkItem> = ids
            .iter()
            .enumerate()
            .map(|(i, mid)| FetchWorkItem {
                id: i,
                message_id: mid.clone(),
                expected_bytes: 0,
            })
            .collect();
        let (tx, mut rx) = mpsc::channel(16);
        let _ = pool
            .fetch_stream(
                items,
                FetchStreamOptions::default(),
                tx,
                Arc::new(AtomicBool::new(false)),
            )
            .await;

        let mut providers = HashMap::new();
        while let Some(r) = rx.recv().await {
            let body = r.outcome.expect("article should succeed via failover");
            assert_eq!(body, bodies[&ids[r.id]]);
            providers.insert(r.id, r.provider_id);
        }
        assert_eq!(providers.len(), 6);
        assert_eq!(providers[&3], "backup");
        assert_eq!(primary_st.requests_per_id.lock()[&ids[3]], 2);
        assert_eq!(backup_st.requests_per_id.lock()[&ids[3]], 1);
        for i in [0, 1, 2, 4, 5] {
            assert_eq!(providers[&i], "primary");
        }

        p_srv.abort();
        b_srv.abort();
    }

    #[tokio::test]
    async fn test_sliding_window_keeps_depth_in_flight_continuously() {
        let mut bodies = HashMap::new();
        let ids: Vec<String> = (0..24).map(|i| format!("<win{i}@test>")).collect();
        for (i, mid) in ids.iter().enumerate() {
            bodies.insert(
                mid.clone(),
                format!("line1\r\n.dotline-{i}\r\n..twodot\r\n").into_bytes(),
            );
        }

        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
        st.proc_delay = Duration::from_millis(12);
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

        let depth = 4;
        let pool = Arc::new(ProviderPool::new(
            vec![make_server_cfg("win_srv", port, 0, 1, depth)],
            ProxyConfig::default(),
            depth,
            3,
            0,
            &[],
        ));

        let items: Vec<FetchWorkItem> = ids
            .iter()
            .enumerate()
            .map(|(i, mid)| FetchWorkItem {
                id: i,
                message_id: mid.clone(),
                expected_bytes: bodies[mid].len(),
            })
            .collect();
        let (tx, mut rx) = mpsc::channel(32);
        let summary = pool
            .fetch_stream(
                items,
                FetchStreamOptions::default(),
                tx,
                Arc::new(AtomicBool::new(false)),
            )
            .await;
        assert!(summary.required_failure.is_none());

        let mut received = HashMap::new();
        while let Some(r) = rx.recv().await {
            let body = r.outcome.unwrap();
            assert!(r.wire_bytes >= body.len() as u64);
            received.insert(r.id, body);
        }
        assert_eq!(received.len(), 24);
        for (i, mid) in ids.iter().enumerate() {
            assert_eq!(&received[&i], &bodies[mid]);
        }

        let arrivals = st.in_flight_on_arrival.lock().clone();
        assert_eq!(arrivals.len(), 24);
        let zero_bucket = arrivals.iter().filter(|&&v| v == 0).count();
        let full_window = arrivals.iter().filter(|&&v| v == depth - 1).count();
        assert_eq!(
            zero_bucket, 1,
            "sliding window must never drain to 0 mid-stream; arrivals={arrivals:?}"
        );
        assert!(
            full_window >= 18,
            "expected at least 18 commands arriving with full window (depth-1=3), got {full_window}; arrivals={arrivals:?}"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn test_fetch_stream_cancellation_stops_new_commands_immediately() {
        let mut bodies = HashMap::new();
        let ids: Vec<String> = (0..20).map(|i| format!("<can{i}@test>")).collect();
        for (i, mid) in ids.iter().enumerate() {
            bodies.insert(mid.clone(), format!("cancel-body-{i}\r\n").into_bytes());
        }

        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
        st.actions.insert(ids[2].clone(), MockAction::HoldForever);
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

        let pool = Arc::new(ProviderPool::new(
            vec![make_server_cfg("cancel_srv", port, 0, 1, 2)],
            ProxyConfig::default(),
            2,
            3,
            0,
            &[],
        ));

        let items: Vec<FetchWorkItem> = ids
            .iter()
            .enumerate()
            .map(|(i, mid)| FetchWorkItem {
                id: i,
                message_id: mid.clone(),
                expected_bytes: 0,
            })
            .collect();
        let (tx, mut rx) = mpsc::channel(32);
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_trigger = Arc::clone(&cancel);

        let stream_task = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move {
                pool.fetch_stream(items, FetchStreamOptions::default(), tx, cancel)
                    .await
            }
        });

        let mut received_ids = HashSet::new();
        while let Some(r) = rx.recv().await {
            assert!(r.outcome.is_ok());
            received_ids.insert(r.id);
            if received_ids.len() == 2 {
                cancel_trigger.store(true, Ordering::Release);
                break;
            }
        }

        let started = Instant::now();
        let summary = tokio::time::timeout(Duration::from_secs(2), stream_task)
            .await
            .expect("cancellation must not hang on held article")
            .unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "cancellation should complete promptly, took {:?}",
            started.elapsed()
        );

        // Drain any remaining buffered results
        while let Ok(r) = rx.try_recv() {
            if r.outcome.is_ok() {
                received_ids.insert(r.id);
            }
        }

        assert_eq!(received_ids.len(), 2);
        assert!(received_ids.contains(&0));
        assert!(received_ids.contains(&1));
        assert_eq!(
            received_ids.len() + summary.cancelled_items.len(),
            20,
            "no work items may be lost on cancellation"
        );
        // Server must NOT have received requests for articles far beyond the depth=2 window
        let total_sent: usize = st.requests_per_id.lock().values().sum();
        assert!(
            total_sent <= 4,
            "cancellation must stop issuing new BODY commands immediately; total_sent={total_sent}"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn test_fetch_stream_dynamic_stop_sending_drains_inflight_with_zero_new_commands() {
        let mut bodies = HashMap::new();
        let ids: Vec<String> = (0..12).map(|i| format!("<pause{i}@test>")).collect();
        for (i, mid) in ids.iter().enumerate() {
            bodies.insert(mid.clone(), format!("pause-body-{i}\r\n").into_bytes());
        }

        let arrived = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
        st.actions.insert(
            ids[0].clone(),
            MockAction::HoldUntil {
                arrived: Arc::clone(&arrived),
                release: Arc::clone(&release),
            },
        );
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

        // 1 connection, pipeline depth 1 -> only ids[0] is in flight when held.
        let pool = Arc::new(ProviderPool::new(
            vec![make_server_cfg("pause_srv", port, 0, 1, 1)],
            ProxyConfig::default(),
            1,
            3,
            0,
            &[],
        ));

        let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(16);
        let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(16);
        let control = StreamControl::new();

        for (i, mid) in ids.iter().enumerate() {
            work_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: i,
                        message_id: mid.clone(),
                        expected_bytes: 0,
                    },
                    group: None,
                })
                .await
                .unwrap();
        }
        drop(work_tx);

        let stream_task = tokio::spawn({
            let pool = Arc::clone(&pool);
            let control = control.clone();
            async move {
                pool.fetch_stream_dynamic(
                    work_rx,
                    FetchStreamOptions::default(),
                    res_tx,
                    control,
                )
                .await
            }
        });

        // Wait until BODY <pause0@test> has arrived at server and is held in flight.
        tokio::time::timeout(Duration::from_secs(2), arrived.notified())
            .await
            .expect("first BODY command must arrive");

        // Trigger stop_sending (simulating pause_global / pause_job).
        let sent_before_pause: usize = st.requests_per_id.lock().values().sum();
        assert_eq!(sent_before_pause, 1);
        control.request_stop_sending();

        // Release the held reply AFTER stop_sending is active.
        tokio::time::sleep(Duration::from_millis(20)).await;
        release.notify_waiters();

        let mut received = Vec::new();
        while let Some(r) = res_rx.recv().await {
            received.push((r.id, r.outcome.unwrap()));
        }

        let summary = tokio::time::timeout(Duration::from_secs(2), stream_task)
            .await
            .expect("stream must finish cleanly after draining in-flight reply")
            .unwrap();

        // ZERO new BODY commands issued during pause!
        let sent_after_pause: usize = st.requests_per_id.lock().values().sum();
        assert_eq!(
            sent_after_pause, sent_before_pause,
            "zero new BODY commands may be sent after request_stop_sending()"
        );
        // The already-in-flight reply must have drained cleanly (0 lost replies).
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].0, 0);
        assert_eq!(received[0].1, bodies[&ids[0]]);
        assert_eq!(received.len() + summary.cancelled_items.len(), 12);
        srv.abort();
    }

    #[tokio::test]
    async fn test_fetch_stream_dynamic_multifile_saturates_multiple_connections() {
        let mut bodies = HashMap::new();
        let ids: Vec<String> = (0..16).map(|i| format!("<mf{i}@test>")).collect();
        for (i, mid) in ids.iter().enumerate() {
            bodies.insert(mid.clone(), format!("mf-body-{i}\r\n").into_bytes());
        }

        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
        st.proc_delay = Duration::from_millis(25);
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

        let pool = Arc::new(ProviderPool::new(
            vec![make_server_cfg("mf_srv", port, 0, 4, 2)],
            ProxyConfig::default(),
            2,
            3,
            0,
            &[],
        ));

        let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(32);
        let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(32);
        let control = StreamControl::new();

        let stream_task = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move {
                pool.fetch_stream_dynamic(
                    work_rx,
                    FetchStreamOptions::default(),
                    res_tx,
                    control,
                )
                .await
            }
        });

        for (i, mid) in ids.iter().enumerate() {
            work_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: i,
                        message_id: mid.clone(),
                        expected_bytes: 128,
                    },
                    group: None,
                })
                .await
                .unwrap();
        }
        drop(work_tx);

        let mut got = HashSet::new();
        while let Some(r) = res_rx.recv().await {
            assert_eq!(r.outcome.unwrap(), bodies[&ids[r.id]]);
            got.insert(r.id);
        }

        let summary = stream_task.await.unwrap();
        assert!(summary.cancelled_items.is_empty());
        assert_eq!(got.len(), 16);
        assert!(
            st.connections_accepted.load(Ordering::SeqCst) >= 2,
            "job-level dynamic stream must open multiple concurrent connections across small files, got {}",
            st.connections_accepted.load(Ordering::SeqCst)
        );
        srv.abort();
    }

    #[tokio::test]
    async fn test_fetch_stream_dynamic_high_priority_preempts_normal_within_connection_cap() {
        let mut bodies = HashMap::new();
        let bg_ids: Vec<String> = (0..64).map(|i| format!("<bg{i}@test>")).collect();
        let hp_ids: Vec<String> = (0..8).map(|i| format!("<hp{i}@test>")).collect();
        for (i, mid) in bg_ids.iter().enumerate() {
            bodies.insert(mid.clone(), format!("bg-body-{i}\r\n").into_bytes());
        }
        for (i, mid) in hp_ids.iter().enumerate() {
            bodies.insert(mid.clone(), format!("hp-body-{i}\r\n").into_bytes());
        }

        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone()))
            .ok()
            .unwrap();
        st.proc_delay = Duration::from_millis(30);
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

        let max_conns = 4usize;
        let pool = Arc::new(ProviderPool::new(
            vec![make_server_cfg("prio_srv", port, 0, max_conns, 2)],
            ProxyConfig::default(),
            2,
            3,
            0,
            &[],
        ));

        let (bg_tx, bg_rx) = mpsc::channel::<DynamicWorkItem>(128);
        let (bg_res_tx, mut bg_res_rx) = mpsc::channel::<FetchWorkResult>(128);
        let bg_control = StreamControl::new();

        for (i, mid) in bg_ids.iter().enumerate() {
            bg_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: i,
                        message_id: mid.clone(),
                        expected_bytes: 128,
                    },
                    group: None,
                })
                .await
                .unwrap();
        }
        drop(bg_tx);

        let bg_done_count = Arc::new(AtomicUsize::new(0));
        let bg_done_counter = Arc::clone(&bg_done_count);
        let bg_stream = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move {
                pool.fetch_stream_dynamic(
                    bg_rx,
                    FetchStreamOptions::default(),
                    bg_res_tx,
                    bg_control,
                )
                .await
            }
        });
        let bg_consumer = tokio::spawn(async move {
            let mut got = HashSet::new();
            while let Some(r) = bg_res_rx.recv().await {
                assert!(r.outcome.is_ok());
                got.insert(r.id);
                bg_done_counter.fetch_add(1, Ordering::SeqCst);
            }
            got.len()
        });

        // Wait until background stream has saturated the provider and delivered a few articles.
        let wait_start = Instant::now();
        while bg_done_count.load(Ordering::SeqCst) < 4 {
            assert!(
                wait_start.elapsed() < Duration::from_secs(5),
                "background stream failed to start"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let bg_before_hp = bg_done_count.load(Ordering::SeqCst);
        assert!(
            bg_before_hp < bg_ids.len() / 2,
            "background stream should still be early in its download"
        );

        // Launch high-priority stream (e.g. on-demand PAR2 recovery volumes) on the SAME pool.
        let (hp_tx, hp_rx) = mpsc::channel::<DynamicWorkItem>(16);
        let (hp_res_tx, mut hp_res_rx) = mpsc::channel::<FetchWorkResult>(16);
        for (i, mid) in hp_ids.iter().enumerate() {
            hp_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: i,
                        message_id: mid.clone(),
                        expected_bytes: 128,
                    },
                    group: None,
                })
                .await
                .unwrap();
        }
        drop(hp_tx);

        let hp_opts = FetchStreamOptions {
            high_priority: true,
            max_connections: hp_ids.len(),
            ..FetchStreamOptions::default()
        };
        let hp_stream = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move {
                pool.fetch_stream_dynamic(hp_rx, hp_opts, hp_res_tx, StreamControl::new())
                    .await
            }
        });

        let mut hp_got = HashSet::new();
        while let Some(r) = hp_res_rx.recv().await {
            assert_eq!(r.outcome.unwrap(), bodies[&hp_ids[r.id]]);
            hp_got.insert(r.id);
        }
        let hp_summary = hp_stream.await.unwrap();
        assert!(hp_summary.cancelled_items.is_empty());
        assert_eq!(hp_got.len(), hp_ids.len());

        // High-priority stream MUST complete well before the large background stream finishes!
        let bg_at_hp_done = bg_done_count.load(Ordering::SeqCst);
        assert!(
            bg_at_hp_done < bg_ids.len(),
            "high-priority stream waited for background stream to finish ({bg_at_hp_done}/{})",
            bg_ids.len()
        );

        // Background stream must resume and finish all remaining articles cleanly.
        let bg_total = bg_consumer.await.unwrap();
        let bg_summary = bg_stream.await.unwrap();
        assert!(bg_summary.cancelled_items.is_empty());
        assert_eq!(bg_total, bg_ids.len());
        // Warm connections should be reused without exceeding the provider's connection cap.
        assert!(
            st.connections_accepted.load(Ordering::SeqCst) <= max_conns,
            "connection count {} exceeded provider cap {max_conns}",
            st.connections_accepted.load(Ordering::SeqCst)
        );
        srv.abort();
    }

    #[test]
    fn test_period_bytes_tracker_uses_local_timezone_date_rollover() {
        let tz_plus8 = TimeZone::fixed(jiff::tz::offset(8));
        // 2026-03-02T15:30:00Z is 2026-03-02 23:30:00+08:00 (Monday)
        let before_local_midnight: Timestamp = "2026-03-02T15:30:00Z".parse().unwrap();
        // 2026-03-02T16:30:00Z is 2026-03-03 00:30:00+08:00 (Tuesday) — same UTC day, next local day!
        let after_local_midnight: Timestamp = "2026-03-02T16:30:00Z".parse().unwrap();

        let mut tracker = PeriodBytesTracker {
            keys: PeriodBytesTracker::keys_for_in_tz(before_local_midnight, &tz_plus8),
            last_rollover_sec: before_local_midnight.as_second(),
            bytes_day: 1000,
            bytes_week: 1000,
            bytes_month: 1000,
        };
        tracker.rollover_in_tz(after_local_midnight, &tz_plus8);
        assert_eq!(
            (tracker.bytes_day, tracker.bytes_week, tracker.bytes_month),
            (0, 1000, 1000),
            "daily bucket must roll over at local midnight even when UTC date is unchanged"
        );

        let tz_minus5 = TimeZone::fixed(jiff::tz::offset(-5));
        // 2026-03-02T23:30:00Z is 2026-03-02 18:30:00-05:00
        let before_utc_midnight: Timestamp = "2026-03-02T23:30:00Z".parse().unwrap();
        // 2026-03-03T00:30:00Z is 2026-03-02 19:30:00-05:00 — next UTC day, same local day!
        let after_utc_midnight: Timestamp = "2026-03-03T00:30:00Z".parse().unwrap();

        let mut tracker_west = PeriodBytesTracker {
            keys: PeriodBytesTracker::keys_for_in_tz(before_utc_midnight, &tz_minus5),
            last_rollover_sec: before_utc_midnight.as_second(),
            bytes_day: 2048,
            bytes_week: 2048,
            bytes_month: 2048,
        };
        tracker_west.rollover_in_tz(after_utc_midnight, &tz_minus5);
        assert_eq!(
            (
                tracker_west.bytes_day,
                tracker_west.bytes_week,
                tracker_west.bytes_month
            ),
            (2048, 2048, 2048),
            "daily bucket must NOT roll over at UTC midnight when local date has not changed"
        );

        // Verify default keys_for matches nzbrush_core::schedule::local_timezone()
        let now = Timestamp::now();
        let local_tz = nzbrush_core::schedule::local_timezone();
        assert_eq!(
            PeriodBytesTracker::keys_for(now),
            PeriodBytesTracker::keys_for_in_tz(now, &local_tz)
        );
    }

    #[tokio::test]
    async fn test_connection_limit_502_recovers_same_message_id_after_backoff() {
        let mut bodies = HashMap::new();
        let mid = "<same-id-502-recover@test>".to_string();
        bodies.insert(mid.clone(), b"recovered-after-502-limit\r\n".to_vec());

        let mut st = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
        st.auth_502_custom = Some((
            "max number of simultaneous IP addresses reached: 2".to_string(),
            Arc::new(AtomicUsize::new(2)),
        ));
        let st = Arc::new(st);
        let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

        let mut cfg = make_server_cfg("primary", port, 0, 4, 2);
        cfg.username = "user".into();
        cfg.password = "pass".into();
        let pool = Arc::new(ProviderPool::new(
            vec![cfg],
            ProxyConfig::default(),
            2,
            4,
            0,
            &[],
        ));
        pool.set_connection_limit_backoff_base(Duration::from_millis(15));

        let (work_tx, work_rx) = mpsc::channel(4);
        work_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: 0,
                    message_id: mid.clone(),
                    expected_bytes: 0,
                },
                group: None,
            })
            .await
            .unwrap();
        drop(work_tx);

        let (res_tx, mut res_rx) = mpsc::channel(4);
        let summary = pool
            .fetch_stream_dynamic(
                work_rx,
                FetchStreamOptions::default(),
                res_tx,
                StreamControl::new(),
            )
            .await;

        assert!(
            summary.temporary_unavailable.is_none(),
            "transient 502 IP limit should recover within retries"
        );
        assert!(summary.cancelled_items.is_empty());

        let res = res_rx.recv().await.expect("article result must arrive");
        assert_eq!(res.message_id, mid);
        assert_eq!(res.outcome.unwrap(), bodies[&mid]);
        assert_eq!(st.connections_accepted.load(Ordering::SeqCst), 3);

        let stats = pool.all_stats();
        assert_eq!(stats[0].articles_failed, 0);
        assert_eq!(stats[0].articles_success, 1);
        assert!(stats[0].last_error.is_none());
        srv.abort();
    }

    #[tokio::test]
    async fn test_connection_limit_502_fails_over_to_available_provider() {
        let mut bodies = HashMap::new();
        let ids: Vec<String> = (0..3).map(|i| format!("<failover-{i}@test>")).collect();
        for (i, mid) in ids.iter().enumerate() {
            bodies.insert(mid.clone(), format!("backup-body-{i}\r\n").into_bytes());
        }

        let mut st_primary = Arc::try_unwrap(MockServerState::new(bodies.clone())).ok().unwrap();
        st_primary.auth_502_custom = Some((
            "max number of simultaneous IP addresses reached: 2".to_string(),
            Arc::new(AtomicUsize::new(usize::MAX)),
        ));
        let st_primary = Arc::new(st_primary);
        let (port_primary, srv_primary) = spawn_mock_nntp(Arc::clone(&st_primary)).await;

        let st_backup = MockServerState::new(bodies.clone());
        let (port_backup, srv_backup) = spawn_mock_nntp(Arc::clone(&st_backup)).await;

        let mut cfg_primary = make_server_cfg("primary", port_primary, 0, 2, 2);
        cfg_primary.username = "u".into();
        cfg_primary.password = "p".into();
        let cfg_backup = make_server_cfg("backup", port_backup, 1, 2, 2);

        let pool = Arc::new(ProviderPool::new(
            vec![cfg_primary, cfg_backup],
            ProxyConfig::default(),
            2,
            3,
            0,
            &[],
        ));
        pool.set_connection_limit_backoff_base(Duration::from_millis(15));

        let (work_tx, work_rx) = mpsc::channel(8);
        for (i, mid) in ids.iter().enumerate() {
            work_tx
                .send(DynamicWorkItem {
                    item: FetchWorkItem {
                        id: i,
                        message_id: mid.clone(),
                        expected_bytes: 0,
                    },
                    group: None,
                })
                .await
                .unwrap();
        }
        drop(work_tx);

        let (res_tx, mut res_rx) = mpsc::channel(8);
        let summary = pool
            .fetch_stream_dynamic(
                work_rx,
                FetchStreamOptions::default(),
                res_tx,
                StreamControl::new(),
            )
            .await;

        assert!(summary.temporary_unavailable.is_none());
        assert!(summary.cancelled_items.is_empty());

        let mut got = HashMap::new();
        while let Some(r) = res_rx.recv().await {
            assert_eq!(r.provider_id, "backup");
            got.insert(r.id, r.outcome.unwrap());
        }
        assert_eq!(got.len(), 3);
        assert!(
            st_primary.connections_accepted.load(Ordering::SeqCst) <= 2,
            "limited primary must not busy-loop reconnect when backup is available"
        );
        srv_primary.abort();
        srv_backup.abort();
    }

    #[tokio::test]
    async fn test_connection_limit_502_exhausted_preserves_retryable_items_even_with_backup_430() {
        let mut bodies = HashMap::new();
        let mid = "<only-on-limited-primary@test>".to_string();
        bodies.insert(mid.clone(), b"secret-on-primary\r\n".to_vec());

        // Primary has the article but is persistently blocked by 502 simultaneous IP limit
        let mut st_primary = Arc::try_unwrap(MockServerState::new(bodies)).ok().unwrap();
        st_primary.auth_502_custom = Some((
            "max number of simultaneous IP addresses reached: 2".to_string(),
            Arc::new(AtomicUsize::new(usize::MAX)),
        ));
        let st_primary = Arc::new(st_primary);
        let (port_primary, srv_primary) = spawn_mock_nntp(Arc::clone(&st_primary)).await;

        // Backup does NOT have the article (returns 430)
        let st_backup = MockServerState::new(HashMap::new());
        let (port_backup, srv_backup) = spawn_mock_nntp(Arc::clone(&st_backup)).await;

        let mut cfg_primary = make_server_cfg("primary", port_primary, 0, 2, 2);
        cfg_primary.username = "u".into();
        cfg_primary.password = "p".into();
        let cfg_backup = make_server_cfg("backup", port_backup, 1, 1, 2);

        let pool = Arc::new(ProviderPool::new(
            vec![cfg_primary, cfg_backup],
            ProxyConfig::default(),
            2,
            3,
            0,
            &[],
        ));
        pool.set_connection_limit_backoff_base(Duration::from_millis(10));

        let (work_tx, work_rx) = mpsc::channel(4);
        work_tx
            .send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: 0,
                    message_id: mid.clone(),
                    expected_bytes: 0,
                },
                group: None,
            })
            .await
            .unwrap();
        drop(work_tx);

        let (res_tx, mut res_rx) = mpsc::channel(4);
        let summary = pool
            .fetch_stream_dynamic(
                work_rx,
                FetchStreamOptions::default(),
                res_tx,
                StreamControl::new(),
            )
            .await;

        let tu = summary
            .temporary_unavailable
            .expect("backup 430 after primary 502 limit must stay recoverable, NOT 430 missing");
        assert_eq!(tu.server_name, "primary");
        assert!(tu
            .reason
            .contains("max number of simultaneous IP addresses reached: 2"));
        assert_eq!(summary.cancelled_items.len(), 1);
        assert_eq!(summary.cancelled_items[0].message_id, mid);
        assert!(
            res_rx.try_recv().is_err(),
            "must NOT emit ArticleNotFound when primary was temporarily blocked by 502 limit"
        );
        srv_primary.abort();
        srv_backup.abort();
    }

    async fn spawn_concurrent_cap_mock_nntp(
        bodies: HashMap<String, Vec<u8>>,
        max_concurrent_sessions: usize,
        limit_greeting: String,
    ) -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let bodies = Arc::new(bodies);
        let active = Arc::new(AtomicUsize::new(0));
        let rejected = Arc::new(AtomicUsize::new(0));
        let rejected_ret = Arc::clone(&rejected);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let bodies = Arc::clone(&bodies);
                let active = Arc::clone(&active);
                let rejected = Arc::clone(&rejected);
                let limit_greeting = limit_greeting.clone();
                tokio::spawn(async move {
                    let prev = active.fetch_add(1, Ordering::AcqRel);
                    struct ActiveGuard(Arc<AtomicUsize>);
                    impl Drop for ActiveGuard {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                    let _guard = ActiveGuard(active);
                    let (r, mut w) = socket.into_split();
                    if prev >= max_concurrent_sessions {
                        rejected.fetch_add(1, Ordering::Relaxed);
                        let _ = w.write_all(format!("{limit_greeting}\r\n").as_bytes()).await;
                        let _ = w.flush().await;
                        return;
                    }
                    if w.write_all(b"200 Mock Cap NNTP ready\r\n").await.is_err() {
                        return;
                    }
                    let mut reader = BufReader::new(r);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        match reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                        let trimmed = line.trim();
                        if trimmed.eq_ignore_ascii_case("QUIT") {
                            let _ = w.write_all(b"205 Bye\r\n").await;
                            break;
                        }
                        if let Some(rest) = trimmed.strip_prefix("BODY ") {
                            let mid = rest.trim();
                            if let Some(body) = bodies.get(mid) {
                                let hdr = format!("222 0 {mid} body\r\n");
                                let _ = w.write_all(hdr.as_bytes()).await;
                                let _ = w.write_all(body).await;
                                let _ = w.write_all(b".\r\n").await;
                            } else {
                                let _ = w.write_all(b"430 No such article\r\n").await;
                            }
                            let _ = w.flush().await;
                        } else {
                            let _ = w.write_all(b"200 OK\r\n").await;
                            let _ = w.flush().await;
                        }
                    }
                });
            }
        });
        (port, rejected_ret, handle)
    }

    #[tokio::test]
    async fn test_overprovisioned_connections_shrinks_excess_workers_without_pausing() {
        let total_items = 200usize;
        let mut bodies = HashMap::new();
        for i in 0..total_items {
            bodies.insert(
                format!("<cap-{i}@test>"),
                format!("payload-cap-{i}\r\n").into_bytes(),
            );
        }

        // Server allows 2 concurrent sessions; client is configured with 6 connections.
        let (port, rejected, srv) = spawn_concurrent_cap_mock_nntp(
            bodies,
            2,
            "502 Too many connections".to_string(),
        )
        .await;

        let cfg = make_server_cfg("capped_srv", port, 0, 6, 4);
        let pool = Arc::new(ProviderPool::new(
            vec![cfg],
            ProxyConfig::default(),
            4,
            3,
            0,
            &[],
        ));
        pool.set_connection_limit_backoff_base(Duration::from_millis(20));

        let (work_tx, work_rx) = mpsc::channel(4);
        let (res_tx, mut res_rx) = mpsc::channel(16);
        let feeder = tokio::spawn(async move {
            for i in 0..total_items {
                if work_tx
                    .send(DynamicWorkItem {
                        item: FetchWorkItem {
                            id: i,
                            message_id: format!("<cap-{i}@test>"),
                            expected_bytes: 0,
                        },
                        group: None,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        let pool_run = Arc::clone(&pool);
        let runner = tokio::spawn(async move {
            pool_run
                .fetch_stream_dynamic(
                    work_rx,
                    FetchStreamOptions::default(),
                    res_tx,
                    StreamControl::new(),
                )
                .await
        });

        let mut ok_ids = HashSet::new();
        while let Some(res) = res_rx.recv().await {
            assert!(
                res.outcome.is_ok(),
                "item {} must succeed via surviving connections: {:?}",
                res.id,
                res.outcome
            );
            ok_ids.insert(res.id);
        }

        feeder.await.unwrap();
        let summary = runner.await.unwrap();
        assert_eq!(ok_ids.len(), total_items);
        assert!(summary.temporary_unavailable.is_none());
        assert!(summary.cancelled_items.is_empty());
        assert!(
            rejected.load(Ordering::Relaxed) >= 1,
            "mock should have rejected at least one excess connection"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn test_backoff_window_next_stream_backup_430_stays_retryable() {
        let mut primary_bodies = HashMap::new();
        primary_bodies.insert("<only-primary-y@test>".to_string(), b"only-y\r\n".to_vec());
        let mut st_primary = Arc::try_unwrap(MockServerState::new(primary_bodies))
            .ok()
            .unwrap();
        st_primary.auth_502_custom = Some((
            "max number of simultaneous IP addresses reached: 2".to_string(),
            Arc::new(AtomicUsize::new(1)),
        ));
        let st_primary = Arc::new(st_primary);
        let (port_primary, srv_primary) = spawn_mock_nntp(Arc::clone(&st_primary)).await;

        let mut backup_bodies = HashMap::new();
        backup_bodies.insert("<shared-x@test>".to_string(), b"from-backup-x\r\n".to_vec());
        let st_backup = MockServerState::new(backup_bodies);
        let (port_backup, srv_backup) = spawn_mock_nntp(Arc::clone(&st_backup)).await;

        let mut cfg_primary = make_server_cfg("primary", port_primary, 0, 1, 2);
        cfg_primary.username = "u".into();
        cfg_primary.password = "p".into();
        let cfg_backup = make_server_cfg("backup", port_backup, 1, 1, 2);

        let pool = Arc::new(ProviderPool::new(
            vec![cfg_primary, cfg_backup],
            ProxyConfig::default(),
            2,
            3,
            0,
            &[],
        ));
        // Long enough that stream 2 starts squarely inside primary's backoff window.
        pool.set_connection_limit_backoff_base(Duration::from_secs(2));

        // Stream 1: primary hits 502 IP limit -> enters backoff; backup serves <shared-x@test>.
        let (wtx1, wrx1) = mpsc::channel(4);
        wtx1.send(DynamicWorkItem {
            item: FetchWorkItem {
                id: 0,
                message_id: "<shared-x@test>".into(),
                expected_bytes: 0,
            },
            group: None,
        })
        .await
        .unwrap();
        drop(wtx1);
        let (rtx1, mut rrx1) = mpsc::channel(4);
        let sum1 = pool
            .fetch_stream_dynamic(wrx1, FetchStreamOptions::default(), rtx1, StreamControl::new())
            .await;
        assert!(sum1.temporary_unavailable.is_none());
        let r1 = rrx1.recv().await.unwrap();
        assert_eq!(r1.provider_id, "backup");
        assert!(r1.outcome.is_ok());

        // Stream 2 starts immediately while primary is skipped due to active backoff.
        // Backup returns 430 for <only-primary-y@test>; this MUST remain recoverable, NOT 430 missing!
        let (wtx2, wrx2) = mpsc::channel(4);
        wtx2.send(DynamicWorkItem {
            item: FetchWorkItem {
                id: 1,
                message_id: "<only-primary-y@test>".into(),
                expected_bytes: 0,
            },
            group: None,
        })
        .await
        .unwrap();
        drop(wtx2);
        let (rtx2, mut rrx2) = mpsc::channel(4);
        let sum2 = pool
            .fetch_stream_dynamic(wrx2, FetchStreamOptions::default(), rtx2, StreamControl::new())
            .await;

        let tu = sum2
            .temporary_unavailable
            .expect("backup 430 during primary backoff window must stay recoverable");
        assert_eq!(tu.server_name, "primary");
        assert_eq!(sum2.cancelled_items.len(), 1);
        assert_eq!(sum2.cancelled_items[0].message_id, "<only-primary-y@test>");
        assert!(
            rrx2.try_recv().is_err(),
            "must NOT emit terminal ArticleNotFound while higher-priority provider is backing off"
        );

        srv_primary.abort();
        srv_backup.abort();
    }

    #[tokio::test]
    async fn test_dynamic_stream_late_items_failover_after_primary_group_dies() {
        let total_items = 60usize;
        let mut bodies = HashMap::new();
        for i in 0..total_items {
            bodies.insert(
                format!("<late-{i}@test>"),
                format!("backup-late-{i}\r\n").into_bytes(),
            );
        }

        let mut st_primary = Arc::try_unwrap(MockServerState::new(bodies.clone()))
            .ok()
            .unwrap();
        st_primary.auth_502_custom = Some((
            "max number of simultaneous IP addresses reached: 2".to_string(),
            Arc::new(AtomicUsize::new(usize::MAX)),
        ));
        let st_primary = Arc::new(st_primary);
        let (port_primary, srv_primary) = spawn_mock_nntp(Arc::clone(&st_primary)).await;

        let st_backup = MockServerState::new(bodies);
        let (port_backup, srv_backup) = spawn_mock_nntp(Arc::clone(&st_backup)).await;

        let mut cfg_primary = make_server_cfg("primary", port_primary, 0, 2, 2);
        cfg_primary.username = "u".into();
        cfg_primary.password = "p".into();
        let cfg_backup = make_server_cfg("backup", port_backup, 1, 2, 4);

        let pool = Arc::new(ProviderPool::new(
            vec![cfg_primary, cfg_backup],
            ProxyConfig::default(),
            4,
            3,
            0,
            &[],
        ));
        pool.set_connection_limit_backoff_base(Duration::from_millis(15));

        // Feed incrementally via a small bounded channel (cap=4) so later items arrive
        // AFTER primary group 0 has already been marked dead.
        let (work_tx, work_rx) = mpsc::channel(4);
        let (res_tx, mut res_rx) = mpsc::channel(16);
        let feeder = tokio::spawn(async move {
            for i in 0..total_items {
                if i == 2 {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
                if work_tx
                    .send(DynamicWorkItem {
                        item: FetchWorkItem {
                            id: i,
                            message_id: format!("<late-{i}@test>"),
                            expected_bytes: 0,
                        },
                        group: None,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        let pool_run = Arc::clone(&pool);
        let runner = tokio::spawn(async move {
            pool_run
                .fetch_stream_dynamic(
                    work_rx,
                    FetchStreamOptions::default(),
                    res_tx,
                    StreamControl::new(),
                )
                .await
        });

        let mut ok_ids = HashSet::new();
        while let Some(res) = res_rx.recv().await {
            assert_eq!(res.provider_id, "backup");
            assert!(res.outcome.is_ok());
            ok_ids.insert(res.id);
        }

        feeder.await.unwrap();
        let summary = runner.await.unwrap();
        assert_eq!(ok_ids.len(), total_items);
        assert!(summary.cancelled_items.is_empty());
        assert!(summary.temporary_unavailable.is_none());

        srv_primary.abort();
        srv_backup.abort();
    }

    #[tokio::test]
    async fn test_overprovisioned_connections_ramps_up_when_server_frees_slots() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let total_items = 200usize;
        let mut bodies = HashMap::new();
        for i in 0..total_items {
            bodies.insert(
                format!("<ramp-{i}@test>"),
                format!("payload-ramp-{i}\r\n").into_bytes(),
            );
        }
        let bodies = Arc::new(bodies);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cap = Arc::new(AtomicUsize::new(2));
        let active = Arc::new(AtomicUsize::new(0));
        let peak_active = Arc::new(AtomicUsize::new(0));
        let served = Arc::new(AtomicUsize::new(0));

        let cap_srv = Arc::clone(&cap);
        let active_srv = Arc::clone(&active);
        let peak_srv = Arc::clone(&peak_active);
        let served_srv = Arc::clone(&served);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let bodies = Arc::clone(&bodies);
                let cap = Arc::clone(&cap_srv);
                let active = Arc::clone(&active_srv);
                let peak = Arc::clone(&peak_srv);
                let served = Arc::clone(&served_srv);
                tokio::spawn(async move {
                    let prev = active.fetch_add(1, Ordering::AcqRel);
                    struct ActiveGuard(Arc<AtomicUsize>);
                    impl Drop for ActiveGuard {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                    let _guard = ActiveGuard(Arc::clone(&active));
                    let (r, mut w) = socket.into_split();
                    if prev >= cap.load(Ordering::Acquire) {
                        let _ = w.write_all(b"502 Too many connections\r\n").await;
                        let _ = w.flush().await;
                        return;
                    }
                    let cur = prev + 1;
                    peak.fetch_max(cur, Ordering::AcqRel);
                    if w.write_all(b"200 Mock Ramp NNTP ready\r\n").await.is_err() {
                        return;
                    }
                    let mut reader = BufReader::new(r);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        match reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                        let trimmed = line.trim();
                        if trimmed.eq_ignore_ascii_case("QUIT") {
                            let _ = w.write_all(b"205 Bye\r\n").await;
                            break;
                        }
                        if let Some(rest) = trimmed.strip_prefix("BODY ") {
                            tokio::time::sleep(Duration::from_millis(2)).await;
                            let mid = rest.trim();
                            if let Some(body) = bodies.get(mid) {
                                let hdr = format!("222 0 {mid} body\r\n");
                                let _ = w.write_all(hdr.as_bytes()).await;
                                let _ = w.write_all(body).await;
                                let _ = w.write_all(b".\r\n").await;
                                let done = served.fetch_add(1, Ordering::AcqRel) + 1;
                                if done == 20 {
                                    // Free up extra server connection slots mid-stream!
                                    cap.store(4, Ordering::Release);
                                }
                            } else {
                                let _ = w.write_all(b"430 No such article\r\n").await;
                            }
                            let _ = w.flush().await;
                        }
                    }
                });
            }
        });

        let cfg = make_server_cfg("ramp_srv", port, 0, 6, 2);
        let pool = Arc::new(ProviderPool::new(
            vec![cfg],
            ProxyConfig::default(),
            2,
            3,
            0,
            &[],
        ));
        pool.set_connection_limit_backoff_base(Duration::from_millis(15));

        let (work_tx, work_rx) = mpsc::channel(16);
        let (res_tx, mut res_rx) = mpsc::channel(32);
        let feeder = tokio::spawn(async move {
            for i in 0..total_items {
                if work_tx
                    .send(DynamicWorkItem {
                        item: FetchWorkItem {
                            id: i,
                            message_id: format!("<ramp-{i}@test>"),
                            expected_bytes: 0,
                        },
                        group: None,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        let pool_run = Arc::clone(&pool);
        let runner = tokio::spawn(async move {
            pool_run
                .fetch_stream_dynamic(
                    work_rx,
                    FetchStreamOptions::default(),
                    res_tx,
                    StreamControl::new(),
                )
                .await
        });

        let mut ok_ids = HashSet::new();
        while let Some(res) = res_rx.recv().await {
            assert!(res.outcome.is_ok());
            ok_ids.insert(res.id);
        }

        feeder.await.unwrap();
        let summary = runner.await.unwrap();
        assert_eq!(ok_ids.len(), total_items);
        assert!(summary.temporary_unavailable.is_none());
        assert!(summary.cancelled_items.is_empty());
        assert!(
            peak_active.load(Ordering::Acquire) >= 3,
            "parked excess workers should ramp up 1-by-1 in the same stream once server frees slots (peak={})",
            peak_active.load(Ordering::Acquire)
        );

        srv.abort();
    }
}
