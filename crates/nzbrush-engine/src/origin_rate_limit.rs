use nzbrush_core::error::NzbError;
use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use url::{Host, Url};

/// Default maximum concurrent in-flight HTTP requests per origin.
pub const DEFAULT_MAX_CONCURRENCY_PER_ORIGIN: usize = 1;
/// Default minimum spacing between consecutive HTTP request starts on the same origin.
pub const DEFAULT_MIN_START_INTERVAL: Duration = Duration::from_secs(1);
/// Default maximum queued waiters per origin before returning backpressure errors.
pub const DEFAULT_MAX_WAITERS_PER_ORIGIN: usize = 64;
/// Default maximum number of distinct origins tracked in memory at once.
pub const DEFAULT_MAX_TRACKED_ORIGINS: usize = 512;
/// Maximum number of auth-failure scopes tracked in memory at once.
pub const MAX_TRACKED_AUTH_SCOPES: usize = 512;
/// Default timeout for waiting in an origin's scheduling queue (separate from network timeout).
pub const DEFAULT_QUEUE_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default base exponential backoff when HTTP 429 omits `Retry-After`.
pub const DEFAULT_BASE_429_BACKOFF: Duration = Duration::from_secs(2);
/// Maximum exponential backoff cap when HTTP 429 omits `Retry-After`.
pub const DEFAULT_MAX_429_BACKOFF: Duration = Duration::from_secs(300);
/// Default bounded positive jitter percentage (0..=25%) applied to computed 429 backoff.
pub const DEFAULT_429_JITTER_MAX_PCT: u32 = 25;

/// Normalized HTTP(S) origin bucket key: `(scheme_lower, host_lower, effective_port)`.
///
/// Shared across the entire `NzbEngine` lifetime regardless of API key, indexer name,
/// URL path, query parameters, or transient `reqwest::Client` instances.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OriginKey {
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

impl OriginKey {
    /// Normalize an HTTP(S) `Url` into an [`OriginKey`].
    ///
    /// Rejects non-HTTP(S) schemes, port `0`, and empty/missing hosts.
    pub fn from_url(url: &Url) -> Option<Self> {
        let scheme = url.scheme().to_ascii_lowercase();
        if !matches!(scheme.as_str(), "http" | "https") {
            return None;
        }
        if url.port() == Some(0) {
            return None;
        }
        let port = url.port_or_known_default()?;
        let host = match url.host()? {
            Host::Domain(domain) => {
                let norm = domain.trim_end_matches('.').to_ascii_lowercase();
                if norm.is_empty() {
                    return None;
                }
                norm
            }
            Host::Ipv4(ip) => ip.to_string(),
            Host::Ipv6(ip) => ip.to_string(),
        };
        Some(Self { scheme, host, port })
    }

    /// Parse and normalize a raw URL string into an [`OriginKey`].
    pub fn from_url_str(raw: &str) -> Option<Self> {
        let parsed = Url::parse(raw.trim()).ok()?;
        Self::from_url(&parsed)
    }
}

impl fmt::Display for OriginKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "{}://[{}]:{}", self.scheme, self.host, self.port)
        } else {
            write!(f, "{}://{}:{}", self.scheme, self.host, self.port)
        }
    }
}

/// Scoped identity for auth-failure circuit breaking, completely separated from
/// shared per-origin rate limiting.
///
/// Draft connection tests and RSS previews pass `None` so an invalid candidate key
/// during editing can never poison a saved indexer or RSS feed on the same origin.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AuthScopeKey {
    ManagedIndexer {
        indexer_id: String,
        credential_version: u64,
    },
    RssFeed {
        feed_name: String,
        uri_fingerprint: String,
    },
}

fn fingerprint_uri(raw_url: &str) -> String {
    const FNV_OFFSET: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const FNV_PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
    let mut hash = FNV_OFFSET;
    for &b in raw_url.trim().as_bytes() {
        hash ^= u128::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    format!("{hash:032x}")
}

impl AuthScopeKey {
    /// Build an auth scope for a saved indexer bound to its stable ID and credential version.
    pub fn for_indexer(indexer_id: &str, indexer_name: &str, credential_version: u64) -> Self {
        let trimmed_id = indexer_id.trim();
        let key_id = if trimmed_id.is_empty() {
            format!("name:{}", indexer_name.trim().to_ascii_lowercase())
        } else {
            trimmed_id.to_string()
        };
        Self::ManagedIndexer {
            indexer_id: key_id,
            credential_version,
        }
    }

    /// Build an auth scope for a saved RSS feed URL using a non-reversible URL fingerprint.
    pub fn for_rss_feed(feed_name: &str, raw_url: &str) -> Self {
        Self::RssFeed {
            feed_name: feed_name.trim().to_ascii_lowercase(),
            uri_fingerprint: fingerprint_uri(raw_url),
        }
    }
}

/// Clock abstraction for deterministic scheduling, cooldowns, and tests.
pub trait RateLimitClock: Send + Sync {
    fn now(&self) -> Instant;
    fn unix_now_secs(&self) -> i64;
    fn sleep(&self, d: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>>;
}

/// Production clock backed by `std::time::Instant`, `jiff::Timestamp`, and `tokio::time::sleep`.
#[derive(Debug, Default)]
pub struct SystemRateLimitClock;

impl RateLimitClock for SystemRateLimitClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn unix_now_secs(&self) -> i64 {
        jiff::Timestamp::now().as_second()
    }

    fn sleep(&self, d: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(tokio::time::sleep(d))
    }
}

struct ManualClockState {
    now: Instant,
    unix_now_secs: i64,
    pending_sleeps: usize,
}

struct ManualClockInner {
    state: Mutex<ManualClockState>,
    tick_notify: Notify,
}

struct ManualSleepGuard {
    inner: Arc<ManualClockInner>,
    registered: bool,
}

impl Drop for ManualSleepGuard {
    fn drop(&mut self) {
        if self.registered {
            let mut st = self.inner.state.lock();
            st.pending_sleeps = st.pending_sleeps.saturating_sub(1);
        }
    }
}

/// Deterministic controllable clock for unit and integration tests.
#[derive(Clone)]
pub struct ManualRateLimitClock {
    inner: Arc<ManualClockInner>,
}

impl ManualRateLimitClock {
    pub fn new(unix_now_secs: i64) -> Self {
        Self {
            inner: Arc::new(ManualClockInner {
                state: Mutex::new(ManualClockState {
                    now: Instant::now(),
                    unix_now_secs,
                    pending_sleeps: 0,
                }),
                tick_notify: Notify::new(),
            }),
        }
    }

    /// Advance both monotonic `Instant` and wall-clock Unix seconds by `delta`,
    /// waking all sleepers whose deadline has been reached.
    pub fn advance(&self, delta: Duration) {
        {
            let mut st = self.inner.state.lock();
            st.now += delta;
            st.unix_now_secs = st.unix_now_secs.saturating_add(delta.as_secs() as i64);
        }
        self.inner.tick_notify.notify_waiters();
    }

    /// Set the wall-clock Unix timestamp (in seconds) without changing monotonic `now`.
    pub fn set_unix_now_secs(&self, unix_now_secs: i64) {
        self.inner.state.lock().unix_now_secs = unix_now_secs;
    }

    /// Number of sleep futures currently parked on this manual clock.
    pub fn pending_sleep_count(&self) -> usize {
        self.inner.state.lock().pending_sleeps
    }
}

impl Default for ManualRateLimitClock {
    fn default() -> Self {
        Self::new(1_700_000_000)
    }
}

impl RateLimitClock for ManualRateLimitClock {
    fn now(&self) -> Instant {
        self.inner.state.lock().now
    }

    fn unix_now_secs(&self) -> i64 {
        self.inner.state.lock().unix_now_secs
    }

    fn sleep(&self, d: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        let target = self.inner.state.lock().now + d;
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            if d.is_zero() {
                return;
            }
            let mut guard = ManualSleepGuard {
                inner: Arc::clone(&inner),
                registered: false,
            };
            loop {
                let notified = inner.tick_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                {
                    let mut st = inner.state.lock();
                    if st.now >= target {
                        return;
                    }
                    if !guard.registered {
                        st.pending_sleeps += 1;
                        guard.registered = true;
                    }
                }
                notified.await;
            }
        })
    }
}

/// Tuning parameters for [`OriginHttpScheduler`].
#[derive(Debug, Clone)]
pub struct OriginSchedulerConfig {
    pub max_concurrency_per_origin: usize,
    pub min_start_interval: Duration,
    pub max_waiters_per_origin: usize,
    pub max_tracked_origins: usize,
    pub default_queue_wait_timeout: Duration,
    pub base_429_backoff: Duration,
    pub max_429_backoff: Duration,
    pub jitter_max_pct: u32,
}

impl Default for OriginSchedulerConfig {
    fn default() -> Self {
        Self {
            max_concurrency_per_origin: DEFAULT_MAX_CONCURRENCY_PER_ORIGIN,
            min_start_interval: DEFAULT_MIN_START_INTERVAL,
            max_waiters_per_origin: DEFAULT_MAX_WAITERS_PER_ORIGIN,
            max_tracked_origins: DEFAULT_MAX_TRACKED_ORIGINS,
            default_queue_wait_timeout: DEFAULT_QUEUE_WAIT_TIMEOUT,
            base_429_backoff: DEFAULT_BASE_429_BACKOFF,
            max_429_backoff: DEFAULT_MAX_429_BACKOFF,
            jitter_max_pct: DEFAULT_429_JITTER_MAX_PCT,
        }
    }
}

/// Errors returned by [`OriginHttpScheduler::acquire`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OriginSchedulerError {
    /// The origin recently returned an authentication error (HTTP 401/403 or Newznab XML auth error)
    /// and automatic requests are paused until credentials are updated.
    AuthBlocked(String),
    /// The origin is in a shared 429/quota cooldown window.
    RateLimited { retry_after_secs: u64 },
    /// Too many requests are already queued for this origin.
    WaitQueueFull { origin: OriginKey, limit: usize },
    /// Queue wait exceeded the configured queue-wait timeout (distinct from network timeout).
    QueueWaitTimeout {
        origin: OriginKey,
        timeout_secs: u64,
    },
    /// The caller's cancellation/shutdown notifier fired while waiting for a permit.
    Cancelled,
}

impl fmt::Display for OriginSchedulerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthBlocked(reason) => write!(
                f,
                "Authentication blocked until credentials are updated ({reason})"
            ),
            Self::RateLimited { retry_after_secs } => {
                write!(f, "Rate limited; retry after {retry_after_secs}s")
            }
            Self::WaitQueueFull { origin, limit } => {
                write!(f, "Request queue full for {origin} (limit {limit})")
            }
            Self::QueueWaitTimeout {
                origin,
                timeout_secs,
            } => write!(
                f,
                "Timed out waiting for request slot on {origin} after {timeout_secs}s"
            ),
            Self::Cancelled => write!(f, "HTTP request cancelled while waiting for rate limiter"),
        }
    }
}

impl std::error::Error for OriginSchedulerError {}

impl From<OriginSchedulerError> for NzbError {
    fn from(err: OriginSchedulerError) -> Self {
        match err {
            OriginSchedulerError::Cancelled => NzbError::Cancelled,
            other => NzbError::Storage(other.to_string()),
        }
    }
}

/// Round a non-zero `Duration` up to whole seconds (minimum `1` when non-zero).
pub fn duration_ceil_secs(d: Duration) -> u64 {
    if d.is_zero() {
        0
    } else if d.subsec_nanos() > 0 {
        d.as_secs().saturating_add(1)
    } else {
        d.as_secs()
    }
}

/// Parse an HTTP `Retry-After` header value supporting BOTH delta-seconds (`"120"`)
/// and HTTP-date (RFC 7231 IMF-fixdate, RFC 850, and asctime formats).
pub fn parse_retry_after(header_value: &str, unix_now_secs: i64) -> Option<Duration> {
    let trimmed = header_value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(delta_secs) = trimmed.parse::<u64>() {
        return Some(Duration::from_secs(delta_secs));
    }
    let parsed_secs = parse_http_date_unix_secs(trimmed)?;
    if parsed_secs <= unix_now_secs {
        Some(Duration::ZERO)
    } else {
        Some(Duration::from_secs((parsed_secs - unix_now_secs) as u64))
    }
}

fn parse_http_date_unix_secs(raw: &str) -> Option<i64> {
    if let Ok(zdt) = jiff::fmt::rfc2822::parse(raw) {
        return Some(zdt.timestamp().as_second());
    }
    // RFC 850 obsolete format: "Sunday, 06-Nov-94 08:49:37 GMT"
    if let Ok(dt) = jiff::fmt::strtime::parse("%A, %d-%b-%y %H:%M:%S GMT", raw) {
        if let Ok(civil) = dt.to_datetime() {
            if let Ok(ts) = jiff::tz::Offset::UTC.to_timestamp(civil) {
                return Some(ts.as_second());
            }
        }
    }
    // ANSI C asctime() format: "Sun Nov  6 08:49:37 1994"
    if let Ok(dt) = jiff::fmt::strtime::parse("%a %b %e %H:%M:%S %Y", raw) {
        if let Ok(civil) = dt.to_datetime() {
            if let Ok(ts) = jiff::tz::Offset::UTC.to_timestamp(civil) {
                return Some(ts.as_second());
            }
        }
    }
    None
}

struct WaiterEntry {
    id: u64,
    notify: Arc<Notify>,
}

struct OriginBucket {
    active: usize,
    waiters: VecDeque<WaiterEntry>,
    next_allowed_start: Option<Instant>,
    cooldown_until: Option<Instant>,
    rate_limit_streak: u32,
    last_touched: Instant,
}

impl OriginBucket {
    fn new(now: Instant) -> Self {
        Self {
            active: 0,
            waiters: VecDeque::new(),
            next_allowed_start: None,
            cooldown_until: None,
            rate_limit_streak: 0,
            last_touched: now,
        }
    }

    fn is_idle(&self) -> bool {
        self.active == 0 && self.waiters.is_empty()
    }

    fn is_expired_idle(&self, now: Instant) -> bool {
        self.is_idle()
            && self.cooldown_until.is_none_or(|t| t <= now)
            && self.next_allowed_start.is_none_or(|t| t <= now)
    }

    fn wake_front_waiter(&self) {
        if let Some(front) = self.waiters.front() {
            front.notify.notify_one();
        }
    }

    fn wake_all_waiters(&self) {
        for w in &self.waiters {
            w.notify.notify_one();
        }
    }
}

struct AuthBlockEntry {
    origin: OriginKey,
    reason: String,
    recorded_at: Instant,
}

struct SchedulerState {
    buckets: HashMap<OriginKey, OriginBucket>,
    auth_blocked: HashMap<AuthScopeKey, AuthBlockEntry>,
}

struct SchedulerInner {
    config: OriginSchedulerConfig,
    clock: Arc<dyn RateLimitClock>,
    state: Mutex<SchedulerState>,
    next_waiter_id: AtomicU64,
    jitter_counter: AtomicU64,
}

impl SchedulerInner {
    fn evict_if_needed_locked(
        &self,
        buckets: &mut HashMap<OriginKey, OriginBucket>,
        now: Instant,
        reserve_slot: bool,
    ) {
        let cap = self.config.max_tracked_origins.max(1);
        let limit = if reserve_slot {
            cap.saturating_sub(1)
        } else {
            cap
        };
        while buckets.len() > limit {
            // 1. Prefer oldest completely expired & idle origin.
            let candidate = buckets
                .iter()
                .filter(|(_, b)| b.is_expired_idle(now))
                .min_by_key(|(_, b)| b.last_touched)
                .map(|(k, _)| k.clone())
                // 2. Next any oldest idle origin.
                .or_else(|| {
                    buckets
                        .iter()
                        .filter(|(_, b)| b.is_idle())
                        .min_by_key(|(_, b)| b.last_touched)
                        .map(|(k, _)| k.clone())
                });
            match candidate {
                Some(key) => {
                    buckets.remove(&key);
                }
                None => break,
            }
        }
    }

    fn evict_auth_blocks_if_needed_locked(
        auth_blocked: &mut HashMap<AuthScopeKey, AuthBlockEntry>,
        reserve_slot: bool,
    ) {
        let cap = MAX_TRACKED_AUTH_SCOPES.max(1);
        let limit = if reserve_slot {
            cap.saturating_sub(1)
        } else {
            cap
        };
        while auth_blocked.len() > limit {
            let Some(oldest) = auth_blocked
                .iter()
                .min_by_key(|(_, entry)| entry.recorded_at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            auth_blocked.remove(&oldest);
        }
    }

    fn get_or_insert_bucket_locked<'a>(
        &self,
        buckets: &'a mut HashMap<OriginKey, OriginBucket>,
        origin: &OriginKey,
        now: Instant,
    ) -> &'a mut OriginBucket {
        if !buckets.contains_key(origin) {
            self.evict_if_needed_locked(buckets, now, true);
            buckets.insert(origin.clone(), OriginBucket::new(now));
        }
        let bucket = buckets.get_mut(origin).expect("bucket just inserted");
        bucket.last_touched = now;
        bucket
    }

    fn apply_rate_limit_locked(
        &self,
        buckets: &mut HashMap<OriginKey, OriginBucket>,
        origin: &OriginKey,
        retry_after: Option<Duration>,
        now: Instant,
        unix_now: i64,
        release_active_permit: bool,
    ) -> Duration {
        let bucket = self.get_or_insert_bucket_locked(buckets, origin, now);
        bucket.rate_limit_streak = bucket.rate_limit_streak.saturating_add(1);
        let computed = match retry_after {
            Some(d) if !d.is_zero() => d,
            // Keep the zero Retry-After cooldown independent of faster normal requests.
            Some(_) => self.config.min_start_interval.max(DEFAULT_BASE_429_BACKOFF),
            None => self.compute_jittered_backoff(origin, bucket.rate_limit_streak, unix_now),
        };
        let candidate = now + computed;
        let effective = match bucket.cooldown_until {
            Some(existing) if existing > candidate => existing,
            _ => candidate,
        };
        bucket.cooldown_until = Some(effective);
        if release_active_permit {
            bucket.active = bucket.active.saturating_sub(1);
        }
        bucket.last_touched = now;
        bucket.wake_all_waiters();
        if release_active_permit {
            self.evict_if_needed_locked(buckets, now, false);
        }
        effective.saturating_duration_since(now)
    }

    fn apply_auth_failure_locked(
        &self,
        st: &mut SchedulerState,
        origin: &OriginKey,
        auth_scope: Option<&AuthScopeKey>,
        reason: String,
        now: Instant,
        release_active_permit: bool,
    ) {
        if let Some(scope) = auth_scope {
            if !st.auth_blocked.contains_key(scope) {
                Self::evict_auth_blocks_if_needed_locked(&mut st.auth_blocked, true);
            }
            st.auth_blocked.insert(
                scope.clone(),
                AuthBlockEntry {
                    origin: origin.clone(),
                    reason,
                    recorded_at: now,
                },
            );
        }
        if let Some(bucket) = st.buckets.get_mut(origin) {
            if release_active_permit {
                bucket.active = bucket.active.saturating_sub(1);
            }
            bucket.last_touched = now;
            if auth_scope.is_some() {
                bucket.wake_all_waiters();
            } else if release_active_permit {
                bucket.wake_front_waiter();
            }
        }
        if release_active_permit {
            self.evict_if_needed_locked(&mut st.buckets, now, false);
        }
    }

    fn compute_jittered_backoff(
        &self,
        origin: &OriginKey,
        streak: u32,
        unix_now_secs: i64,
    ) -> Duration {
        let base_ms = self.config.base_429_backoff.as_millis().max(1) as u64;
        let max_ms = self.config.max_429_backoff.as_millis().max(base_ms as u128) as u64;
        let shift = streak.saturating_sub(1).min(20);
        let exp_ms = base_ms.saturating_mul(1u64 << shift).min(max_ms);
        let jitter_pct = self.config.jitter_max_pct.min(100) as u64;
        if jitter_pct == 0 || exp_ms >= max_ms {
            return Duration::from_millis(exp_ms);
        }
        let max_extra = ((exp_ms as u128 * jitter_pct as u128) / 100) as u64;
        let capped_extra = max_extra.min(max_ms.saturating_sub(exp_ms));
        if capped_extra == 0 {
            return Duration::from_millis(exp_ms);
        }
        let mix = self.next_jitter_u64(origin, streak, unix_now_secs);
        let jitter_ms = mix % (capped_extra + 1);
        Duration::from_millis(exp_ms.saturating_add(jitter_ms).min(max_ms))
    }

    fn next_jitter_u64(&self, origin: &OriginKey, streak: u32, unix_now_secs: i64) -> u64 {
        let seq = self.jitter_counter.fetch_add(1, Ordering::Relaxed);
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        origin.hash(&mut hasher);
        let h = hasher.finish();
        // SplitMix64 mixing for bounded non-cryptographic jitter without external deps.
        let mut z = h
            ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ (streak as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9)
            ^ (unix_now_secs as u64);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// RAII concurrency permit held across an HTTP request AND its entire response body read.
///
/// Callers should settle outcomes atomically with [`Self::finish_success`],
/// [`Self::finish_rate_limited`], or [`Self::finish_auth_failed`] so cooldown/auth state is
/// published in the exact same critical section that releases the slot and wakes waiters.
/// If dropped without explicit settlement (e.g. on cancellation or transport error), `Drop`
/// automatically releases the origin's active slot and wakes the next queued waiter.
pub struct OriginPermitGuard {
    inner: Arc<SchedulerInner>,
    origin: OriginKey,
    released: bool,
}

impl OriginPermitGuard {
    pub fn origin(&self) -> &OriginKey {
        &self.origin
    }

    /// Atomically reset the origin's 429 backoff streak, release the permit, and wake the next waiter.
    pub fn finish_success(mut self) {
        self.released = true;
        let now = self.inner.clock.now();
        let mut st = self.inner.state.lock();
        if let Some(bucket) = st.buckets.get_mut(&self.origin) {
            bucket.rate_limit_streak = 0;
            bucket.active = bucket.active.saturating_sub(1);
            bucket.last_touched = now;
            bucket.wake_front_waiter();
        }
        self.inner
            .evict_if_needed_locked(&mut st.buckets, now, false);
    }

    /// Atomically publish a shared 429/quota cooldown, release the permit, and wake waiters in one
    /// critical section so no woken waiter can sneak a request past the newly applied cooldown.
    pub fn finish_rate_limited(mut self, retry_after: Option<Duration>) -> Duration {
        self.released = true;
        let now = self.inner.clock.now();
        let unix_now = self.inner.clock.unix_now_secs();
        let mut st = self.inner.state.lock();
        self.inner.apply_rate_limit_locked(
            &mut st.buckets,
            &self.origin,
            retry_after,
            now,
            unix_now,
            true,
        )
    }

    /// Atomically record a scoped auth failure (if `auth_scope` is `Some`), release the permit,
    /// and wake waiters in one critical section.
    pub fn finish_auth_failed(mut self, auth_scope: Option<&AuthScopeKey>, reason: String) {
        self.released = true;
        let now = self.inner.clock.now();
        let mut st = self.inner.state.lock();
        self.inner
            .apply_auth_failure_locked(&mut st, &self.origin, auth_scope, reason, now, true);
    }
}

impl Drop for OriginPermitGuard {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let now = self.inner.clock.now();
        let mut st = self.inner.state.lock();
        if let Some(bucket) = st.buckets.get_mut(&self.origin) {
            bucket.active = bucket.active.saturating_sub(1);
            bucket.last_touched = now;
            bucket.wake_front_waiter();
        }
        self.inner
            .evict_if_needed_locked(&mut st.buckets, now, false);
    }
}

struct WaiterRegistrationGuard {
    inner: Arc<SchedulerInner>,
    origin: OriginKey,
    waiter_id: u64,
    armed: bool,
}

impl Drop for WaiterRegistrationGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let now = self.inner.clock.now();
        let mut st = self.inner.state.lock();
        if let Some(bucket) = st.buckets.get_mut(&self.origin) {
            if let Some(pos) = bucket.waiters.iter().position(|w| w.id == self.waiter_id) {
                bucket.waiters.remove(pos);
            }
            bucket.last_touched = now;
            bucket.wake_front_waiter();
        }
        self.inner
            .evict_if_needed_locked(&mut st.buckets, now, false);
    }
}

async fn wait_pinned_opt(opt: Pin<&mut Option<tokio::sync::futures::Notified<'_>>>) {
    match opt.as_pin_mut() {
        Some(fut) => fut.await,
        None => std::future::pending().await,
    }
}

/// Shared per-origin asynchronous HTTP rate limiter, spacing scheduler, 429 cooldown tracker,
/// and auth-failure circuit breaker.
pub struct OriginHttpScheduler {
    inner: Arc<SchedulerInner>,
}

impl Default for OriginHttpScheduler {
    fn default() -> Self {
        Self::new(OriginSchedulerConfig::default())
    }
}

impl OriginHttpScheduler {
    pub fn new(config: OriginSchedulerConfig) -> Self {
        Self::with_clock(config, Arc::new(SystemRateLimitClock))
    }

    pub fn with_clock(config: OriginSchedulerConfig, clock: Arc<dyn RateLimitClock>) -> Self {
        Self {
            inner: Arc::new(SchedulerInner {
                config,
                clock,
                state: Mutex::new(SchedulerState {
                    buckets: HashMap::new(),
                    auth_blocked: HashMap::new(),
                }),
                next_waiter_id: AtomicU64::new(1),
                jitter_counter: AtomicU64::new(1),
            }),
        }
    }

    pub fn config(&self) -> &OriginSchedulerConfig {
        &self.inner.config
    }

    pub fn default_queue_wait_timeout(&self) -> Duration {
        self.inner.config.default_queue_wait_timeout
    }

    pub fn unix_now_secs(&self) -> i64 {
        self.inner.clock.unix_now_secs()
    }

    /// Sleep using this scheduler's clock, cancellable via `cancel_notify`.
    /// Returns `true` if the full duration elapsed, or `false` if cancelled.
    pub async fn sleep_cancellable(
        &self,
        duration: Duration,
        cancel_notify: Option<&Arc<Notify>>,
    ) -> bool {
        if duration.is_zero() {
            return true;
        }
        let sleep_fut = self.inner.clock.sleep(duration);
        match cancel_notify {
            Some(c) => {
                let notified = c.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                tokio::select! {
                    biased;
                    _ = notified => false,
                    _ = sleep_fut => true,
                }
            }
            None => {
                sleep_fut.await;
                true
            }
        }
    }

    /// Acquire a per-origin request permit enforcing concurrency, minimum start spacing,
    /// shared 429 cooldown, scoped auth-failure blocking, wait-queue capacity, and cancellability.
    ///
    /// Queue wait time is bounded by `queue_wait_timeout` independently of HTTP network timeouts.
    /// Dropping the returned future or the granted [`OriginPermitGuard`] never leaks permits
    /// or waiter slots.
    pub async fn acquire(
        &self,
        origin: &OriginKey,
        auth_scope: Option<&AuthScopeKey>,
        queue_wait_timeout: Duration,
        cancel_notify: Option<&Arc<Notify>>,
        fail_fast_on_cooldown: bool,
    ) -> Result<OriginPermitGuard, OriginSchedulerError> {
        let start_now = self.inner.clock.now();
        let wait_deadline = start_now + queue_wait_timeout;
        let max_conc = self.inner.config.max_concurrency_per_origin.max(1);
        let min_interval = self.inner.config.min_start_interval;

        // Register cancellation future once so no signal is missed between loop iterations.
        let cancel_owned = cancel_notify.cloned();
        let cancel_fut = cancel_owned.as_ref().map(|n| n.notified());
        tokio::pin!(cancel_fut);
        if let Some(cf) = cancel_fut.as_mut().as_pin_mut() {
            cf.enable();
        }

        // Fast path / waiter registration under a single brief lock acquisition.
        let (waiter_id, waiter_notify) = {
            let mut st = self.inner.state.lock();
            if let Some(scope) = auth_scope {
                if let Some(entry) = st.auth_blocked.get(scope) {
                    return Err(OriginSchedulerError::AuthBlocked(entry.reason.clone()));
                }
            }
            let bucket = self
                .inner
                .get_or_insert_bucket_locked(&mut st.buckets, origin, start_now);

            if let Some(cd) = bucket.cooldown_until.filter(|&cd| cd > start_now) {
                let remaining_secs =
                    duration_ceil_secs(cd.saturating_duration_since(start_now)).max(1);
                if fail_fast_on_cooldown || cd > wait_deadline {
                    return Err(OriginSchedulerError::RateLimited {
                        retry_after_secs: remaining_secs,
                    });
                }
            }

            let earliest_start = max_opt_instant(bucket.next_allowed_start, bucket.cooldown_until);
            if bucket.waiters.is_empty()
                && bucket.active < max_conc
                && earliest_start.is_none_or(|t| start_now >= t)
            {
                bucket.active += 1;
                bucket.next_allowed_start = Some(start_now + min_interval);
                bucket.last_touched = start_now;
                return Ok(OriginPermitGuard {
                    inner: Arc::clone(&self.inner),
                    origin: origin.clone(),
                    released: false,
                });
            }

            let max_waiters = self.inner.config.max_waiters_per_origin;
            if bucket.waiters.len() >= max_waiters {
                return Err(OriginSchedulerError::WaitQueueFull {
                    origin: origin.clone(),
                    limit: max_waiters,
                });
            }

            let id = self.inner.next_waiter_id.fetch_add(1, Ordering::Relaxed);
            let notify = Arc::new(Notify::new());
            bucket.waiters.push_back(WaiterEntry {
                id,
                notify: Arc::clone(&notify),
            });
            (id, notify)
        };

        let mut waiter_guard = WaiterRegistrationGuard {
            inner: Arc::clone(&self.inner),
            origin: origin.clone(),
            waiter_id,
            armed: true,
        };

        loop {
            let waiter_notified = waiter_notify.notified();
            tokio::pin!(waiter_notified);
            waiter_notified.as_mut().enable();

            let sleep_dur = {
                let now = self.inner.clock.now();
                let mut st = self.inner.state.lock();
                if let Some(scope) = auth_scope {
                    if let Some(entry) = st.auth_blocked.get(scope) {
                        return Err(OriginSchedulerError::AuthBlocked(entry.reason.clone()));
                    }
                }
                let bucket = self
                    .inner
                    .get_or_insert_bucket_locked(&mut st.buckets, origin, now);

                if let Some(cd) = bucket.cooldown_until.filter(|&cd| cd > now) {
                    let remaining_secs =
                        duration_ceil_secs(cd.saturating_duration_since(now)).max(1);
                    if fail_fast_on_cooldown || cd > wait_deadline {
                        return Err(OriginSchedulerError::RateLimited {
                            retry_after_secs: remaining_secs,
                        });
                    }
                }

                let is_front = bucket
                    .waiters
                    .front()
                    .is_some_and(|front| front.id == waiter_id);
                if is_front && bucket.active < max_conc {
                    let earliest_start =
                        max_opt_instant(bucket.next_allowed_start, bucket.cooldown_until);
                    if earliest_start.is_none_or(|t| now >= t) {
                        bucket.waiters.pop_front();
                        waiter_guard.armed = false;
                        bucket.active += 1;
                        bucket.next_allowed_start = Some(now + min_interval);
                        bucket.last_touched = now;
                        if bucket.active < max_conc {
                            bucket.wake_front_waiter();
                        }
                        return Ok(OriginPermitGuard {
                            inner: Arc::clone(&self.inner),
                            origin: origin.clone(),
                            released: false,
                        });
                    }
                    if now >= wait_deadline {
                        return Err(OriginSchedulerError::QueueWaitTimeout {
                            origin: origin.clone(),
                            timeout_secs: duration_ceil_secs(queue_wait_timeout),
                        });
                    }
                    let target = earliest_start.unwrap().min(wait_deadline);
                    target.saturating_duration_since(now)
                } else {
                    if now >= wait_deadline {
                        return Err(OriginSchedulerError::QueueWaitTimeout {
                            origin: origin.clone(),
                            timeout_secs: duration_ceil_secs(queue_wait_timeout),
                        });
                    }
                    wait_deadline.saturating_duration_since(now)
                }
            };

            let sleep_fut = self.inner.clock.sleep(sleep_dur);
            tokio::select! {
                biased;
                _ = wait_pinned_opt(cancel_fut.as_mut()) => {
                    return Err(OriginSchedulerError::Cancelled);
                }
                _ = &mut waiter_notified => {}
                _ = sleep_fut => {}
            }
        }
    }

    /// Record an HTTP 429 or Newznab quota/rate-limit response for `origin`.
    ///
    /// Always preserves the stricter cooldown (`max(existing_cooldown, now + computed)`).
    /// When `retry_after` is `None`, applies exponential backoff (`2s * 2^(streak-1)`, capped
    /// at `300s`) with bounded jitter. Returns the effective remaining cooldown duration.
    pub fn record_rate_limit(&self, origin: &OriginKey, retry_after: Option<Duration>) -> Duration {
        let now = self.inner.clock.now();
        let unix_now = self.inner.clock.unix_now_secs();
        let mut st = self.inner.state.lock();
        self.inner.apply_rate_limit_locked(
            &mut st.buckets,
            origin,
            retry_after,
            now,
            unix_now,
            false,
        )
    }

    /// Record a successful non-error HTTP response for `origin`, resetting exponential backoff streak.
    pub fn record_success(&self, origin: &OriginKey) {
        let now = self.inner.clock.now();
        let mut st = self.inner.state.lock();
        if let Some(bucket) = st.buckets.get_mut(origin) {
            bucket.rate_limit_streak = 0;
            bucket.last_touched = now;
        }
    }

    /// Block automatic requests for `auth_scope` on `origin` after an HTTP 401/403 or Newznab XML
    /// auth error. Does not affect other auth scopes or draft tests sharing `origin`.
    pub fn record_auth_failure(
        &self,
        origin: &OriginKey,
        auth_scope: &AuthScopeKey,
        reason: impl Into<String>,
    ) {
        let now = self.inner.clock.now();
        let mut st = self.inner.state.lock();
        self.inner.apply_auth_failure_locked(
            &mut st,
            origin,
            Some(auth_scope),
            reason.into(),
            now,
            false,
        );
    }

    /// Clear any scoped auth-failure blocks associated with `origin` (called when credentials
    /// or feed URLs on that origin are updated).
    pub fn clear_origin_auth_failure(&self, origin: &OriginKey) {
        let now = self.inner.clock.now();
        let mut st = self.inner.state.lock();
        let before = st.auth_blocked.len();
        st.auth_blocked.retain(|_, entry| entry.origin != *origin);
        if st.auth_blocked.len() != before {
            if let Some(bucket) = st.buckets.get_mut(origin) {
                bucket.last_touched = now;
                bucket.wake_all_waiters();
            }
        }
    }

    /// Clear any auth-failure blocks for the origin of `raw_url`.
    pub fn clear_auth_failure_for_url(&self, raw_url: &str) {
        if let Some(origin) = OriginKey::from_url_str(raw_url) {
            self.clear_origin_auth_failure(&origin);
        }
    }

    /// Clear all auth-failure blocks recorded for a managed indexer across all versions.
    pub fn clear_all_auth_failures_for_indexer(&self, indexer_id: &str) {
        let trimmed = indexer_id.trim();
        if trimmed.is_empty() {
            return;
        }
        let now = self.inner.clock.now();
        let mut st = self.inner.state.lock();
        let mut affected_origins = Vec::new();
        st.auth_blocked.retain(|scope, entry| {
            let matches = matches!(
                scope,
                AuthScopeKey::ManagedIndexer { indexer_id: id, .. } if id == trimmed
            );
            if matches {
                affected_origins.push(entry.origin.clone());
            }
            !matches
        });
        for origin in affected_origins {
            if let Some(bucket) = st.buckets.get_mut(&origin) {
                bucket.last_touched = now;
                bucket.wake_all_waiters();
            }
        }
    }

    /// Clear all auth-failure blocks (e.g., after atomic full-config restore).
    pub fn clear_all_auth_failures(&self) {
        let now = self.inner.clock.now();
        let mut st = self.inner.state.lock();
        if st.auth_blocked.is_empty() {
            return;
        }
        let affected_origins: Vec<OriginKey> = st
            .auth_blocked
            .drain()
            .map(|(_, entry)| entry.origin)
            .collect();
        for origin in affected_origins {
            if let Some(bucket) = st.buckets.get_mut(&origin) {
                bucket.last_touched = now;
                bucket.wake_all_waiters();
            }
        }
    }

    /// Inspect remaining cooldown duration on `origin`, if currently cooled down.
    pub fn remaining_cooldown(&self, origin: &OriginKey) -> Option<Duration> {
        let now = self.inner.clock.now();
        let st = self.inner.state.lock();
        st.buckets
            .get(origin)
            .and_then(|b| b.cooldown_until)
            .filter(|&cd| cd > now)
            .map(|cd| cd.saturating_duration_since(now))
    }

    /// Inspect active auth-block reason for a specific `auth_scope`, if blocked.
    pub fn auth_failure_reason(&self, auth_scope: &AuthScopeKey) -> Option<String> {
        let st = self.inner.state.lock();
        st.auth_blocked
            .get(auth_scope)
            .map(|entry| entry.reason.clone())
    }

    /// Number of auth scopes currently blocked in the bounded auth table.
    pub fn tracked_auth_scope_count(&self) -> usize {
        self.inner.state.lock().auth_blocked.len()
    }

    /// Number of origins currently tracked in the bounded origin table.
    pub fn tracked_origin_count(&self) -> usize {
        self.inner.state.lock().buckets.len()
    }

    /// Number of active in-flight permits currently held on `origin`.
    pub fn active_permits_for(&self, origin: &OriginKey) -> usize {
        self.inner
            .state
            .lock()
            .buckets
            .get(origin)
            .map(|b| b.active)
            .unwrap_or(0)
    }

    /// Number of queued waiters currently waiting on `origin`.
    pub fn waiter_count_for(&self, origin: &OriginKey) -> usize {
        self.inner
            .state
            .lock()
            .buckets
            .get(origin)
            .map(|b| b.waiters.len())
            .unwrap_or(0)
    }
}

fn max_opt_instant(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

/// Maximum allowed XML response body size for indexer search/test and RSS fetches (16 MiB).
pub const MAX_XML_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Structured classification of a Newznab `<error code="..." description="..."/>` XML payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewznabErrorKind {
    /// Authentication / authorization failure (e.g. codes `100..=107`, 401, 403).
    Auth,
    /// Quota or rate-limit failure (e.g. codes `429`, `500`, `501`, or quota/limit descriptions).
    RateLimit,
    /// Any other structured API error.
    Other,
}

/// Parsed Newznab XML `<error>` response metadata (never carries raw XML body).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewznabApiError {
    pub code: Option<u32>,
    pub raw_code: String,
    pub description: String,
    pub kind: NewznabErrorKind,
}

impl NewznabApiError {
    /// Produce a sanitized, bounded human-readable summary suitable for errors and logs.
    pub fn safe_message(&self) -> String {
        let safe_code = nzbrush_core::config::redact_urls_in_text(self.raw_code.trim());
        let raw_desc = nzbrush_core::config::redact_urls_in_text(self.description.trim());
        let safe_desc = if raw_desc.len() > 200 {
            let mut cut = 200;
            while cut > 0 && !raw_desc.is_char_boundary(cut) {
                cut -= 1;
            }
            format!("{}...", &raw_desc[..cut])
        } else {
            raw_desc
        };
        match (safe_code.is_empty(), safe_desc.is_empty()) {
            (false, false) => format!("Indexer API error (code {safe_code}): {safe_desc}"),
            (false, true) => format!("Indexer API error (code {safe_code})"),
            (true, false) => format!("Indexer API error: {safe_desc}"),
            (true, true) => "Indexer API returned <error> response".to_string(),
        }
    }
}

/// Classify a Newznab XML error code and description into [`NewznabErrorKind`].
pub fn classify_newznab_error(code: Option<u32>, description: &str) -> NewznabErrorKind {
    if let Some(c) = code {
        if matches!(c, 429 | 500 | 501) {
            return NewznabErrorKind::RateLimit;
        }
        if matches!(c, 100..=107 | 401 | 403) {
            return NewznabErrorKind::Auth;
        }
    }
    let dl = description.to_ascii_lowercase();
    if dl.contains("request limit")
        || dl.contains("download limit")
        || dl.contains("api limit")
        || dl.contains("rate limit")
        || dl.contains("rate-limit")
        || dl.contains("too many requests")
        || dl.contains("quota")
        || dl.contains("limit reached")
        || dl.contains("limit exceeded")
        || dl.contains("daily limit")
        || dl.contains("hourly limit")
        || dl.contains("slow down")
        || dl.contains("throttl")
    {
        return NewznabErrorKind::RateLimit;
    }
    if dl.contains("incorrect user")
        || dl.contains("invalid user")
        || dl.contains("credentials")
        || dl.contains("account suspended")
        || dl.contains("insufficient privileges")
        || dl.contains("not authorized")
        || dl.contains("unauthorized")
        || dl.contains("forbidden")
        || dl.contains("invalid api key")
        || dl.contains("invalid apikey")
        || dl.contains("invalid key")
        || dl.contains("incorrect key")
        || dl.contains("bad api key")
        || dl.contains("missing api key")
        || dl.contains("apikey required")
        || dl.contains("api key required")
        || dl.contains("authentication failed")
        || dl.contains("auth failed")
    {
        return NewznabErrorKind::Auth;
    }
    NewznabErrorKind::Other
}

fn extract_error_attrs(e: &quick_xml::events::BytesStart<'_>) -> (String, String) {
    let mut raw_code = String::new();
    let mut description = String::new();
    for attr in e.attributes().flatten() {
        let k = String::from_utf8_lossy(attr.key.as_ref()).to_ascii_lowercase();
        let v = attr
            .unescape_value()
            .map(|s| s.into_owned())
            .unwrap_or_else(|_| String::from_utf8_lossy(attr.value.as_ref()).into_owned());
        match k.as_str() {
            "code" => raw_code = v,
            "description" => description = v,
            _ => {}
        }
    }
    (raw_code, description)
}

/// Inspect the root element of an XML document to detect a Newznab `<error .../>` response.
/// Returns `None` immediately for `<rss>`, `<feed>`, `<nzb>`, HTML, or non-XML payloads.
pub fn detect_newznab_xml_error(xml: &str) -> Option<NewznabApiError> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_str(xml);
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).to_ascii_lowercase();
                if local != "error" {
                    return None;
                }
                let (raw_code, mut description) = extract_error_attrs(&e);
                if description.is_empty() {
                    let mut inner = String::new();
                    loop {
                        match reader.read_event() {
                            Ok(Event::Text(t)) => {
                                if inner.len() < 256 {
                                    let s =
                                        t.unescape().map(|x| x.into_owned()).unwrap_or_else(|_| {
                                            String::from_utf8_lossy(t.as_ref()).into_owned()
                                        });
                                    inner.push_str(&s);
                                }
                            }
                            Ok(Event::CData(c)) => {
                                if inner.len() < 256 {
                                    inner.push_str(&String::from_utf8_lossy(c.as_ref()));
                                }
                            }
                            Ok(Event::End(_)) | Ok(Event::Eof) | Err(_) => break,
                            _ => {}
                        }
                    }
                    description = inner.trim().to_string();
                }
                let code = raw_code.trim().parse::<u32>().ok();
                let kind = classify_newznab_error(code, &description);
                return Some(NewznabApiError {
                    code,
                    raw_code,
                    description,
                    kind,
                });
            }
            Ok(Event::Empty(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).to_ascii_lowercase();
                if local != "error" {
                    return None;
                }
                let (raw_code, description) = extract_error_attrs(&e);
                let code = raw_code.trim().parse::<u32>().ok();
                let kind = classify_newznab_error(code, &description);
                return Some(NewznabApiError {
                    code,
                    raw_code,
                    description,
                    kind,
                });
            }
            Ok(Event::Eof) | Err(_) => return None,
            _ => continue,
        }
    }
}

/// Inspect the leading bytes of a response payload for a Newznab `<error .../>` document
/// without allocating the full body when it is binary or a large `<nzb>` file.
pub fn detect_newznab_xml_error_bytes(bytes: &[u8]) -> Option<NewznabApiError> {
    let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let trimmed_start = stripped
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|pos| &stripped[pos..])?;
    if !trimmed_start.starts_with(b"<") {
        return None;
    }
    let prefix = &trimmed_start[..trimmed_start.len().min(4096)];
    let prefix_str = String::from_utf8_lossy(prefix);
    detect_newznab_xml_error(&prefix_str)
}

#[cfg(test)]
mod tests;
