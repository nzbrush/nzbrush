mod adaptive_depth;
mod batch;
mod dynamic_error;
mod dynamic_queue;
mod dynamic_stream;
mod dynamic_worker;
mod health;
mod hedge;
mod policy;
mod runtime;
mod slots;
mod stats;
#[cfg(test)]
mod tests;

pub use adaptive_depth::{
    AdaptivePipelineController, CommandMetricsSample, PoolPipelineTelemetry, StarvationPhase,
};
pub use runtime::ProviderRuntime;

use crate::client::NntpConnection;
use crate::protocol::{NntpError, NntpResult};
use crate::throttle::BandwidthLimiter;
use adaptive_depth::{
    BackpressureTelemetry, RetryingWorkGuard, RetryingWorkTracker, StarvationWaitTracker,
};
use jiff::civil::Date;
use jiff::Timestamp;
use nzbrush_core::config::{redact_urls_in_text, ProxyConfig, ServerConfig};
use nzbrush_core::state::ServerStatsRecord;
use parking_lot::Mutex;
use stats::SpeedMeter;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

/// Format an `NntpError` with any embedded proxy URL credentials redacted.
pub(super) fn safe_nntp_err(err: &NntpError) -> String {
    redact_urls_in_text(&err.to_string())
}

/// Default base backoff when a provider rejects connections due to concurrent IP/connection limits.
const DEFAULT_CONNECTION_LIMIT_BACKOFF_BASE: Duration = Duration::from_secs(2);
/// Upper cap for exponential backoff on connection/IP limit responses.
pub(super) const CONNECTION_LIMIT_BACKOFF_MAX: Duration = Duration::from_secs(30);
/// Minimum recoverable queue pause duration (seconds) when all providers are limit-blocked in production.
pub(super) const DEFAULT_PROVIDER_LIMIT_PAUSE_SECS: u64 = 15;
/// Upper cap (seconds) for escalated timed pauses on persistent connection/IP limits (15 minutes).
pub(super) const MAX_PROVIDER_LIMIT_PAUSE_SECS: u64 = 900;
/// Maximum consecutive automatic retry pause rounds before transitioning to manual-resume pause.
pub(super) const MAX_AUTO_RETRY_LIMIT_ROUNDS: usize = 8;
/// Default base cooldown for non-pausing backup/optional provider authentication failures (5 min).
const DEFAULT_BACKUP_AUTH_BACKOFF_BASE: Duration = Duration::from_secs(300);
/// Upper cap for exponential cooldown on backup/optional provider authentication failures (1 hour).
pub(super) const BACKUP_AUTH_BACKOFF_MAX: Duration = Duration::from_secs(3600);

/// One decision on aggregate NNTP wire bytes/sec. A probe or ramp's
/// observation is the next comparable busy window, never an idle interval.
/// A rollback starts a fresh measurement at the rate that triggered it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AdaptiveDecision {
    pub at_ms: i64,
    pub kind: &'static str,
    pub reason: &'static str,
    pub before: usize,
    pub after: usize,
    pub baseline_bps: Option<u64>,
    pub observed_bps: Option<u64>,
    pub gain_pct: Option<f64>,
    pub rollback: bool,
    #[serde(skip)]
    order: u64,
}

const DECISION_LIMIT: usize = 32;

// Kept inside each controller's existing lock. No logging mutex or string
// allocation per article. The sequence establishes order even within 1 ms.
#[derive(Default)]
struct DecisionLog {
    events: std::collections::VecDeque<AdaptiveDecision>,
    pending: bool,
}

impl DecisionLog {
    fn record(
        &mut self,
        kind: &'static str,
        reason: &'static str,
        before: usize,
        after: usize,
        baseline: u64,
        rollback: bool,
    ) {
        static ORDER: AtomicU64 = AtomicU64::new(0);
        if self.events.len() == DECISION_LIMIT {
            self.events.pop_front();
        }
        self.events.push_back(AdaptiveDecision {
            at_ms: Timestamp::now().as_millisecond(),
            order: ORDER.fetch_add(1, Ordering::Relaxed),
            kind,
            reason,
            before,
            after,
            baseline_bps: (baseline != 0).then_some(baseline),
            observed_bps: None,
            gain_pct: None,
            rollback,
        });
        self.pending = baseline != 0;
    }

    fn settle(&mut self, rate: u64) {
        if !std::mem::take(&mut self.pending) {
            return;
        }
        if let Some(event) = self.events.back_mut() {
            event.observed_bps = Some(rate);
            event.gain_pct = event
                .baseline_bps
                .map(|base| (rate as f64 / base as f64 - 1.) * 100.);
        }
    }
}

/// Current controller targets, before per-socket and per-stream caps.
#[derive(Debug, serde::Serialize)]
pub struct ProviderPipelineStatus {
    pub target_depth: usize,
    pub first_byte_ewma_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_byte_rtt_ms: Option<f64>,
    pub backoff_secs: u64,
    pub auth_locked: bool,
    pub pipeline_rejected: bool,
    pub pipeline_blocked: bool,
}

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
    /// Per-item provider names to skip (e.g., after post-decode validation failure).
    pub excluded_servers: Vec<String>,
}

/// A live consumer cursor, shared only within one stream. Order is the logical
/// feed position, independent of the NZB file index or recycled article ID.
#[derive(Clone, Debug)]
pub struct OrderedArticleHint {
    pub order: usize,
    pub cursor: Arc<OrderedConsumer>,
}

#[derive(Debug, Default)]
pub struct OrderedConsumer {
    next_needed: AtomicUsize,
    promoted: AtomicUsize,
}

impl OrderedConsumer {
    pub fn advance_to(&self, order: usize) {
        self.next_needed.store(order, Ordering::Relaxed);
    }

    pub fn promoted_retries(&self) -> usize {
        self.promoted.load(Ordering::Relaxed)
    }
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
    notify: Arc<Notify>,
    starvation_tracker: Arc<StarvationWaitTracker>,
    retrying_tracker: Arc<RetryingWorkTracker>,
    idle_primary: Arc<hedge::IdlePrimary>,
    tail_stop: Arc<AtomicBool>,
    hedge_enabled: bool,
    remaining_articles: Arc<AtomicU64>,
    active_connections: Arc<AtomicUsize>,
    downloaded: Arc<AtomicU64>,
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
            starvation_tracker: Arc::new(StarvationWaitTracker::new()),
            retrying_tracker: Arc::new(RetryingWorkTracker::new()),
            idle_primary: Arc::default(),
            tail_stop: Arc::new(AtomicBool::new(false)),
            hedge_enabled: false,
            remaining_articles: Arc::new(AtomicU64::new(u64::MAX)),
            active_connections: Arc::default(),
            downloaded: Arc::default(),
        }
    }

    /// Worker-held connections on streams sharing this control. Idle pool
    /// sockets are excluded. Read at sampling time without taking a lock.
    pub fn active_connection_count(&self) -> usize {
        self.active_connections.load(Ordering::Relaxed)
    }

    /// NNTP body bytes released by the limiter for this stream, including
    /// retries. This is a rate sample source, not resumable file progress.
    pub fn download_counter(&self) -> u64 {
        self.downloaded.load(Ordering::Relaxed)
    }

    fn record_download(&self, bytes: u64) {
        self.downloaded.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Outstanding logical articles across all files, including undispatched work.
    /// Streams without a job-level count retain their normal pipeline depth.
    pub fn set_remaining_articles(&self, count: u64) {
        if self.remaining_articles.load(Ordering::Relaxed) != count {
            self.remaining_articles.store(count, Ordering::Relaxed);
        }
    }

    /// Private to one ordered stream. Stop redundant socket reads without
    /// signalling a job pause to disk, DB or the postprocessing phase.
    pub fn with_tail_stop(mut self, stop: Arc<AtomicBool>) -> Self {
        self.tail_stop = stop;
        self.hedge_enabled = true;
        self
    }

    /// Stop redundant or stream-scoped socket reads without signalling a job-wide pause.
    /// Returns `true` if this call transitioned the tail-stop flag from `false` to `true`.
    pub fn request_tail_stop(&self) -> bool {
        if !self.tail_stop.swap(true, Ordering::SeqCst) {
            self.notify.notify_waiters();
            true
        } else {
            false
        }
    }

    /// Ensure streams without an external `tail_stop` get their own isolated stop flag so
    /// stream-internal aborts never leak into sibling streams sharing the same `StreamControl`.
    pub(super) fn with_stream_stop_scope(mut self) -> Self {
        if !self.hedge_enabled {
            self.tail_stop = Arc::new(AtomicBool::new(false));
        }
        self
    }

    #[inline]
    pub(super) fn is_hedge_enabled(&self) -> bool {
        self.hedge_enabled
    }

    #[inline]
    pub(super) fn is_stream_stop_sending(&self) -> bool {
        self.is_stop_sending() || self.tail_stop.load(Ordering::SeqCst)
    }

    #[inline]
    pub(super) fn is_stream_abort_reads(&self) -> bool {
        self.is_abort_reads() || self.tail_stop.load(Ordering::SeqCst)
    }

    async fn wait_until(&self, ready: impl Fn(&Self) -> bool) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if ready(self) {
                return;
            }
            notified.await;
        }
    }

    pub(super) async fn wait_stream_stop_sending(&self) {
        self.wait_until(Self::is_stream_stop_sending).await;
    }

    pub(super) async fn wait_stream_abort_reads(&self) {
        self.wait_until(Self::is_stream_abort_reads).await;
    }

    #[inline]
    pub fn has_retrying_work(&self) -> bool {
        self.retrying_tracker.has_active()
    }

    #[inline]
    pub fn for_each_retrying_work_id(&self, f: impl FnMut(usize)) {
        self.retrying_tracker.for_each_active(f);
    }

    #[inline]
    fn enter_retrying_work(&self, work_id: usize) -> RetryingWorkGuard {
        self.retrying_tracker.enter(work_id)
    }

    #[inline]
    pub fn set_starvation_phase(&self, phase: StarvationPhase) {
        self.starvation_tracker.set_phase(phase);
    }

    #[inline]
    pub(super) fn on_starved_enter(&self) {
        self.starvation_tracker.on_enter();
    }

    #[inline]
    pub(super) fn on_starved_leave(&self) {
        self.starvation_tracker.on_leave();
    }

    #[inline]
    pub(super) fn starvation_snapshot_us(&self) -> (u64, u64, u64) {
        self.starvation_tracker.snapshot_us()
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

struct TokioNotifyPermitWaker {
    notify: Arc<Notify>,
    pressure_notify: Arc<Notify>,
}

impl nzbrush_core::storage::DecodePermitWaker for TokioNotifyPermitWaker {
    fn wake_waiters(&self) {
        self.notify.notify_waiters();
    }

    fn on_waiter_blocked(&self) {
        self.pressure_notify.notify_one();
    }
}

/// Async wrapper pairing [`nzbrush_core::storage::DecodeMemoryBudget`] with [`tokio::sync::Notify`]
/// channels so NNTP workers wait race-free when decoded payload RAM reaches the resident byte
/// budget and downstream assemblers wake immediately when a large reservation blocks.
#[derive(Debug, Clone)]
pub struct AsyncDecodeBudget {
    // Zero denotes an unmanaged stream, which still observes the pool-wide clamp.
    refill_percent: Arc<AtomicUsize>,
    budget: Arc<nzbrush_core::storage::DecodeMemoryBudget>,
    notify: Arc<Notify>,
    pressure_notify: Arc<Notify>,
}

impl AsyncDecodeBudget {
    pub fn new(capacity_bytes: usize) -> Self {
        let notify = Arc::new(Notify::new());
        let pressure_notify = Arc::new(Notify::new());
        let waker = Arc::new(TokioNotifyPermitWaker {
            notify: Arc::clone(&notify),
            pressure_notify: Arc::clone(&pressure_notify),
        });
        let budget = nzbrush_core::storage::DecodeMemoryBudget::new(capacity_bytes, waker);
        Self {
            budget,
            refill_percent: Arc::default(),
            notify,
            pressure_notify,
        }
    }

    #[inline]
    pub fn set_refill_percent(&self, percent: usize) {
        self.refill_percent
            .store(percent.clamp(1, 100), Ordering::Relaxed);
    }

    fn refill_cap(&self, target: usize, pool_busy: bool) -> Option<usize> {
        let percent = self.refill_percent.load(Ordering::Relaxed);
        // Shared storage pressure should slow a newly started peer too, without
        // imposing the busiest stream's worst-case clamp on all writers.
        let percent = if pool_busy { percent.min(75) } else { percent };
        (percent != 0).then(|| {
            target
                .saturating_mul(percent)
                .div_ceil(100)
                .max(2)
                .min(target)
        })
    }

    #[inline]
    pub fn budget(&self) -> &Arc<nzbrush_core::storage::DecodeMemoryBudget> {
        &self.budget
    }

    #[inline]
    pub fn notify(&self) -> &Arc<Notify> {
        &self.notify
    }

    #[inline]
    pub fn capacity_bytes(&self) -> usize {
        self.budget.capacity_bytes()
    }

    #[inline]
    pub fn used_bytes(&self) -> usize {
        self.budget.used_bytes()
    }

    #[inline]
    pub fn peak_used_bytes(&self) -> usize {
        self.budget.peak_used_bytes()
    }

    #[inline]
    pub fn available_bytes(&self) -> usize {
        self.budget.available_bytes()
    }

    #[inline]
    pub fn max_waiting_bytes(&self) -> usize {
        self.budget.max_waiting_bytes()
    }

    /// Wait until a worker blocks on an unsatisfied reservation demand.
    pub async fn wait_memory_pressure(&self) {
        self.pressure_notify.notified().await;
    }

    /// Wait race-free until [`Self::used_bytes`] drops strictly below `threshold_bytes`.
    pub async fn wait_below(&self, threshold_bytes: usize) {
        loop {
            if self.budget.used_bytes() < threshold_bytes {
                return;
            }
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.budget.used_bytes() < threshold_bytes {
                return;
            }
            notified.await;
        }
    }

    pub async fn acquire_for_article(
        &self,
        expected_bytes: usize,
        control: &StreamControl,
    ) -> Option<nzbrush_core::storage::DecodeMemoryPermit> {
        const DEFAULT_ARTICLE_CHARGE_BYTES: usize = 768 * 1024;
        let req = if expected_bytes > 0 {
            expected_bytes
        } else {
            DEFAULT_ARTICLE_CHARGE_BYTES
        };
        if control.is_stream_abort_reads() {
            return None;
        }
        if let Some(p) = self.budget.try_acquire(req) {
            return Some(p);
        }
        let _waiter_guard = self.budget.register_waiter(req);
        loop {
            // Register waiter BEFORE re-checking `try_acquire` so zero wakeups can ever be lost.
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if control.is_stream_abort_reads() {
                return None;
            }
            if let Some(p) = self.budget.try_acquire(req) {
                return Some(p);
            }
            tokio::select! {
                biased;
                _ = control.wait_stream_abort_reads() => return None,
                _ = notified => {}
            }
        }
    }
}

#[test]
fn stream_refill_never_lifts_error_backoff_or_affects_another_stream() {
    let a = AsyncDecodeBudget::new(65536);
    let b = AsyncDecodeBudget::new(65536);
    let worker = a.clone();
    let peer = AsyncDecodeBudget::new(65536);
    peer.set_refill_percent(100);
    assert_eq!(peer.refill_cap(12, true), Some(9));
    assert_eq!(peer.refill_cap(12, false), Some(12));
    for (percent, depth) in [(100, 12), (75, 9), (50, 6), (15, 2)] {
        a.set_refill_percent(percent);
        assert_eq!(worker.refill_cap(12, false), Some(depth));
        assert_eq!(worker.refill_cap(1, false), Some(1));
        assert_eq!(b.refill_cap(12, false), None);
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
    /// Provider names already attempted or excluded for this article before emission.
    pub tried_providers: Vec<String>,
    /// Optional RAII decoded-payload memory permit tracking this result's resident bytes.
    pub memory_permit: Option<nzbrush_core::storage::DecodeMemoryPermit>,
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
    /// Target worker budget per priority group (`0` uses each provider's configured `connections`).
    ///
    /// When `> 0`, distributes the budget across providers in each priority group while guaranteeing
    /// at least 1 lazy worker per provider in a same-priority tier so small budgets never starve
    /// same-tier failover. Total workers in a tier may exceed `max_connections` when
    /// `max_connections < tier_len`; workers acquire permits and open sockets lazily, and actual
    /// in-flight article concurrency remains bounded by the caller's inflight window.
    pub max_connections: usize,
    /// When `true`, dynamic stream workers decode yEnc directly on the worker core while the
    /// raw body is still L2-cache-hot and release the raw buffer immediately.
    pub decode_yenc: bool,
    /// When `true`, this stream preempts normal-priority streams on the same provider so
    /// urgent fetches (such as on-demand PAR2 recovery volumes) acquire connection permits
    /// without waiting behind large active downloads, while strictly honoring server caps.
    pub high_priority: bool,
    /// Optional end-to-end byte budget gating response body allocation/decoding when downstream
    /// result channels, decode workers, assemblers, or disk queues hold full resident RAM.
    pub decode_budget: Option<AsyncDecodeBudget>,
    /// Optional caller in-flight article window hint (e.g. `max_inflight_articles`).
    ///
    /// When `Some(hint)` with `hint > 0`, dynamic workers cap their effective per-connection
    /// pipeline depth to `hint.div_ceil(live_workers_for_provider).max(1)` so waking workers
    /// cannot hoard the global in-flight window and starve sibling connections.
    pub max_inflight_hint: Option<usize>,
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
    /// Per-stream NNTP pipeline and contention telemetry isolated from concurrent pool streams.
    pub pipeline_telemetry: PoolPipelineTelemetry,
}

/// Reason a Required server forced a global queue pause.
#[derive(Debug, Clone)]
pub struct RequiredServerFailure {
    pub server_name: String,
    pub reason: String,
}

/// Outcome of a pre-check `STAT` probe across the provider pool.
#[derive(Debug)]
pub enum StatCheckResult {
    /// Article exists on an available provider (`223`).
    Found,
    /// Article was not found (`430`) across available providers (or no providers configured).
    NotFound,
    /// A `required` provider is unavailable or failed during `STAT`; callers must NOT fall
    /// through to backup servers or proceed to download, and should pause the global queue.
    RequiredFailure(RequiredServerFailure),
    /// A `required` provider is in active connection-limit / temporary-auth backoff during `STAT`;
    /// callers must NOT fall through to backup servers or proceed to download, and should apply
    /// timed auto-retry deferral (`GlobalQueue`) without permanently auth-pausing.
    RequiredDeferred(TemporaryProviderUnavailable),
    /// A non-required provider/network error prevented confirming absence; callers should defer
    /// to main download retries/failover rather than failing early.
    TemporaryError(NntpError),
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
pub(super) enum TemporaryProviderDecision {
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
pub(super) struct ArticleProviderContext {
    pub(super) post_date: Option<i64>,
    pub(super) excluded_servers: Arc<HashSet<String>>,
}

/// Credential failure on a primary/sole non-optional provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderAuthFailure {
    pub server_name: String,
    pub reason: String,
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

/// Multi-provider NNTP connection pool & priority scheduler.
pub struct ProviderPool {
    providers: Arc<Mutex<Vec<Arc<ProviderRuntime>>>>,
    proxy: Arc<Mutex<ProxyConfig>>,
    default_pipeline_depth: AtomicUsize,
    downstream_backpressure: Arc<AtomicBool>,
    busy_writers: Arc<Mutex<usize>>,
    backpressure_telemetry: Arc<BackpressureTelemetry>,
    retry_ms: AtomicUsize,
    max_art_tries: AtomicUsize,
    limiter: Arc<BandwidthLimiter>,
    pub total_bytes_downloaded: Arc<AtomicU64>,
    pub total_retries: AtomicU64,
    speed_meter: Arc<SpeedMeter>,
    connection_limit_backoff_base: Arc<Mutex<Duration>>,
    auth_retry_backoff_base: Arc<Mutex<Duration>>,
    no_penalties: Arc<AtomicBool>,
    last_expiry_warn_day: Mutex<HashMap<String, String>>,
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
        crate::client::ensure_rustls_crypto_provider();
        let stats_map: HashMap<&str, &ServerStatsRecord> = persisted_stats
            .iter()
            .map(|s| (s.server_name.as_str(), s))
            .collect();
        let normalized_default_depth = default_pipeline_depth.max(1);
        let providers = servers
            .into_iter()
            .map(|s| {
                let st = stats_map.get(s.name.as_str()).copied();
                Arc::new(ProviderRuntime::new_with_default_depth(
                    s,
                    st,
                    normalized_default_depth,
                ))
            })
            .collect();
        Self {
            providers: Arc::new(Mutex::new(providers)),
            proxy: Arc::new(Mutex::new(proxy)),
            default_pipeline_depth: AtomicUsize::new(normalized_default_depth),
            downstream_backpressure: Arc::new(AtomicBool::new(false)),
            busy_writers: Arc::new(Mutex::new(0)),
            backpressure_telemetry: Arc::new(BackpressureTelemetry::new()),
            retry_ms: AtomicUsize::new(50),
            max_art_tries: AtomicUsize::new(max_art_tries.max(1) as usize),
            limiter: Arc::new(BandwidthLimiter::new(bandwidth_limit_bps)),
            total_bytes_downloaded: Arc::default(),
            total_retries: AtomicU64::new(0),
            speed_meter: Arc::new(SpeedMeter::default()),
            connection_limit_backoff_base: Arc::new(Mutex::new(
                DEFAULT_CONNECTION_LIMIT_BACKOFF_BASE,
            )),
            no_penalties: Arc::new(AtomicBool::new(false)),
            auth_retry_backoff_base: Arc::new(Mutex::new(DEFAULT_BACKUP_AUTH_BACKOFF_BASE)),
            last_expiry_warn_day: Mutex::new(HashMap::new()),
        }
    }

    pub(super) fn shallow_clone_for_batch(&self) -> Arc<Self> {
        Arc::new(Self {
            providers: Arc::clone(&self.providers),
            proxy: Arc::clone(&self.proxy),
            default_pipeline_depth: AtomicUsize::new(
                self.default_pipeline_depth.load(Ordering::Relaxed),
            ),
            downstream_backpressure: Arc::clone(&self.downstream_backpressure),
            busy_writers: Arc::clone(&self.busy_writers),
            backpressure_telemetry: Arc::clone(&self.backpressure_telemetry),
            retry_ms: AtomicUsize::new(self.retry_ms.load(Ordering::Relaxed)),
            max_art_tries: AtomicUsize::new(self.max_art_tries.load(Ordering::Relaxed)),
            limiter: Arc::clone(&self.limiter),
            total_bytes_downloaded: Arc::clone(&self.total_bytes_downloaded),
            total_retries: AtomicU64::new(0),
            speed_meter: Arc::clone(&self.speed_meter),
            connection_limit_backoff_base: Arc::clone(&self.connection_limit_backoff_base),
            no_penalties: self.no_penalties.clone(),
            auth_retry_backoff_base: Arc::clone(&self.auth_retry_backoff_base),
            last_expiry_warn_day: Mutex::new(HashMap::new()),
        })
    }

    /// Update global download speed limit in bytes/sec (`0` = unlimited).
    pub fn set_speed_limit(&self, bps: u64) {
        self.limiter.set_limit(bps);
    }

    /// Return current global download speed limit in bytes/sec (`0` = unlimited).
    pub fn speed_limit_bps(&self) -> u64 {
        self.limiter.limit_bps()
    }

    /// New streams snapshot the retry limit. Existing providers also need their
    /// adaptive base updated, without resetting explicit overrides or connections.
    pub fn apply_article_defaults(&self, depth: usize, tries: u32) {
        self.max_art_tries
            .store(tries.max(1) as usize, Ordering::Relaxed);
        let depth = depth.max(1);
        let providers = self.providers.lock();
        if self.default_pipeline_depth.swap(depth, Ordering::Relaxed) == depth {
            return;
        }
        for provider in providers.iter() {
            let cfg = provider.config_snapshot();
            if cfg.articles_per_request.is_none() {
                provider.update_config(&cfg, depth);
            }
        }
    }

    fn retry_delay(&self) -> Duration {
        Duration::from_millis(self.retry_ms.load(Ordering::Relaxed) as u64)
    }

    pub fn sync_tuning(&self, settings: &nzbrush_core::config::Config) {
        self.retry_ms.store(
            settings.article_retry_ms.min(5000) as usize,
            Ordering::Relaxed,
        );
        let providers = self.providers.lock();
        let changed = self
            .no_penalties
            .swap(settings.no_penalties, Ordering::AcqRel)
            != settings.no_penalties;
        for provider in providers.iter() {
            if changed {
                provider.limit_penalties(settings.no_penalties);
            }
            provider.sync_tuning(settings);
        }
    }

    /// Apply updated network settings (proxy and download bandwidth cap) live to the pool.
    pub fn apply_network_config(&self, proxy: ProxyConfig, bandwidth_limit_bps: u64) {
        let proxy_changed = {
            let mut guard = self.proxy.lock();
            let changed = *guard != proxy;
            *guard = proxy;
            changed
        };
        self.limiter.set_limit(bandwidth_limit_bps);
        if proxy_changed {
            let providers = self.providers.lock().clone();
            for p in providers {
                p.on_proxy_config_changed();
            }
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

    pub fn current_bytes_per_sec(&self) -> f64 {
        self.speed_meter.bytes_per_sec()
    }

    /// Clear recent rolling speed samples (global and per-provider) without affecting cumulative
    /// traffic, period totals, or quota counters.
    pub fn clear_speed_meter(&self) {
        self.speed_meter.clear();
        for p in self.providers.lock().iter() {
            p.clear_speed_window();
        }
    }

    /// Record bytes for a named server at an explicit timestamp (evaluated in local time).
    pub fn record_server_bytes_at(&self, name: &str, bytes: u64, ts: Timestamp) {
        for p in self.providers.lock().iter() {
            if p.matches_name(name) {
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
    ///
    /// Pure query (polled by diagnostics/status endpoints); callers are responsible for startup
    /// logging and warning notifications.
    pub fn check_expiry_alerts(&self) -> Vec<(String, String)> {
        let today = nzbrush_core::schedule::local_timezone()
            .to_datetime(Timestamp::now())
            .date();
        let mut alerts = Vec::new();
        for p in self.providers.lock().iter() {
            let cfg = p.config_snapshot();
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

    /// Return expiry alerts for enabled servers that have not yet been warned on the current UTC
    /// day (`YYYY-MM-DD`), recording today's date for every returned server.
    ///
    /// Unlike [`Self::check_expiry_alerts`] (which remains pure for diagnostics polling), this
    /// deduplicates alerts across startup and periodic daemon ticks within the same UTC day.
    pub fn take_due_daily_expiry_alerts(&self) -> Vec<(String, String)> {
        let today_utc = jiff::tz::Offset::UTC
            .to_datetime(Timestamp::now())
            .date()
            .to_string();
        self.take_due_daily_expiry_alerts_for_day(&today_utc)
    }

    fn take_due_daily_expiry_alerts_for_day(&self, today_utc: &str) -> Vec<(String, String)> {
        let alerts = self.check_expiry_alerts();
        if alerts.is_empty() {
            return alerts;
        }
        let mut warned = self.last_expiry_warn_day.lock();
        let mut due = Vec::new();
        for (srv, msg) in alerts {
            if warned.get(&srv).map(String::as_str) != Some(today_utc) {
                warned.insert(srv.clone(), today_utc.to_string());
                due.push((srv, msg));
            }
        }
        due
    }

    /// Add or replace a server configuration live in the pool.
    pub fn upsert_server(&self, cfg: ServerConfig) {
        let srv_name = cfg.name.clone();
        {
            let mut guard = self.providers.lock();
            let default_depth = self.default_pipeline_depth.load(Ordering::Relaxed);
            if let Some(existing) = guard.iter().find(|p| p.matches_name(&cfg.name)) {
                existing.replace_config_and_reset_with_default_depth(cfg, default_depth);
            } else {
                let runtime = ProviderRuntime::new_with_default_depth(cfg, None, default_depth);
                runtime.limit_penalties(self.no_penalties.load(Ordering::Acquire));
                guard.push(Arc::new(runtime));
            }
        }
        self.last_expiry_warn_day.lock().remove(&srv_name);
    }

    /// Remove a server by name from the pool.
    pub fn remove_server(&self, name: &str) -> bool {
        let removed = {
            let mut guard = self.providers.lock();
            let before = guard.len();
            guard.retain(|p| !p.matches_name(name));
            guard.len() != before
        };
        self.last_expiry_warn_day.lock().remove(name);
        removed
    }

    pub fn set_server_enabled(&self, name: &str, enabled: bool) -> bool {
        let guard = self.providers.lock();
        for p in guard.iter() {
            if p.set_enabled_if_name(name, enabled) {
                if !enabled {
                    tracing::warn!(
                        component = "nntp",
                        server = %name,
                        "Server disabled in pool"
                    );
                } else {
                    tracing::debug!(
                        component = "nntp",
                        server = %name,
                        "Server enabled in pool"
                    );
                }
                return true;
            }
        }
        false
    }

    pub fn reset_quotas(&self) {
        let guard = self.providers.lock();
        for p in guard.iter() {
            p.reset_quota();
        }
    }

    /// Close all idle connections (called when queue is empty or paused).
    pub async fn disconnect_idle(&self) {
        let conns: Vec<NntpConnection> = {
            let guard = self.providers.lock();
            let mut out = Vec::new();
            for p in guard.iter() {
                p.reset_connection_budget();
                out.extend(p.drain_idle_conns());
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
            .map(|p| p.active_conn_count())
            .sum()
    }

    /// Latest 32 decisions per configured server, oldest first, for this runtime.
    pub fn adaptive_decisions(&self) -> HashMap<String, Vec<AdaptiveDecision>> {
        let providers = self.providers.lock().clone();
        providers
            .iter()
            .map(|p| (p.name(), p.adaptive_decisions()))
            .collect()
    }

    pub fn provider_pipeline_status(&self) -> HashMap<String, ProviderPipelineStatus> {
        let providers = self.providers.lock().clone();
        providers
            .iter()
            .map(|p| (p.name(), p.pipeline_status()))
            .collect()
    }

    /// Return live `(active_conns, idle_conns, current_bps)` per configured server name.
    pub fn server_runtime_metrics(&self) -> HashMap<String, (usize, usize, u64)> {
        self.providers
            .lock()
            .iter()
            .map(|p| p.runtime_metrics())
            .collect()
    }

    /// Reset statistics for one named server or all servers (`scope`: `"day" | "week" | "month" | "all"`).
    pub fn reset_server_stats(
        &self,
        server_name: Option<&str>,
        scope: &str,
    ) -> Vec<ServerStatsRecord> {
        let guard = self.providers.lock();
        for p in guard.iter() {
            let matches = server_name.map(|n| p.matches_name(n)).unwrap_or(true);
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

    /// Each writer owns one high-water/low-water pair. Serialize transitions
    /// so the last writer clearing pressure cannot race another entering it.
    pub fn writer_backpressure(&self, active: bool) {
        let mut count = self.busy_writers.lock();
        if active {
            *count += 1;
        } else {
            *count = count.saturating_sub(1);
        }
        self.set_downstream_backpressure(*count > 0);
    }

    /// Signal or clear downstream storage/cache backpressure across the pool.
    ///
    /// When `pressured == true`, adaptive NNTP pipeline depth clamps to `base_depth.min(2)` so
    /// workers stop over-pipelining into memory pressure without dropping in-flight commands.
    pub fn set_downstream_backpressure(&self, pressured: bool) {
        self.downstream_backpressure
            .store(pressured, Ordering::Relaxed);
        self.backpressure_telemetry.on_set(pressured);
    }

    /// Return `true` when downstream storage/cache backpressure is active.
    #[inline]
    pub fn is_downstream_backpressured(&self) -> bool {
        self.downstream_backpressure.load(Ordering::Relaxed)
    }

    #[inline]
    pub(super) fn backpressure_monotonic_active_us(&self) -> u64 {
        self.backpressure_telemetry.monotonic_active_us()
    }

    /// Return a lock-free aggregate snapshot of NNTP pipeline depth, first-byte response RTT,
    /// sojourn turnaround, worker queue-starvation wait time, and downstream backpressure duration.
    pub fn pipeline_telemetry_snapshot(&self) -> PoolPipelineTelemetry {
        let mut snap = PoolPipelineTelemetry {
            backpressure_active_us: self.backpressure_telemetry.active_us(),
            ..Default::default()
        };
        for p in self.providers.lock().iter() {
            p.fold_pipeline_telemetry(&mut snap);
        }
        snap
    }

    /// Reset per-job pipeline telemetry peaks and accumulated wait/backpressure timers.
    pub fn reset_pipeline_telemetry(&self) {
        self.backpressure_telemetry
            .reset(self.is_downstream_backpressured());
        for p in self.providers.lock().iter() {
            p.reset_pipeline_telemetry();
        }
    }

    pub fn pipeline_depth_for(&self, provider: &ProviderRuntime) -> usize {
        self.pipeline_depth_for_capped(provider, None)
    }

    pub(super) fn pipeline_depth_for_capped(
        &self,
        provider: &ProviderRuntime,
        fair_share_cap: Option<usize>,
    ) -> usize {
        provider.pipeline_depth_capped(
            self.default_pipeline_depth.load(Ordering::Relaxed),
            self.is_downstream_backpressured(),
            fair_share_cap,
        )
    }

    /// Return providers grouped by priority (0 highest .. 99 lowest).
    /// Within each priority group, servers with available idle permits are ordered first.
    pub(super) fn priority_groups(&self, post_date: Option<i64>) -> Vec<Vec<Arc<ProviderRuntime>>> {
        let providers = self.providers.lock().clone();
        let mut by_prio: BTreeMap<u8, Vec<Arc<ProviderRuntime>>> = BTreeMap::new();
        for p in providers {
            if p.is_available(post_date) {
                let prio = p.config_snapshot().priority;
                by_prio.entry(prio).or_default().push(p);
            }
        }
        let mut groups = Vec::with_capacity(by_prio.len());
        for (_, mut list) in by_prio {
            list.sort_by_key(|p| (!p.has_idle_capacity(), p.active_conn_count()));
            groups.push(list);
        }
        groups
    }

    pub(super) async fn connect_fresh_conn(
        &self,
        provider: &ProviderRuntime,
        article_ctx: &ArticleProviderContext,
    ) -> NntpResult<NntpConnection> {
        let (srv_cfg, conn_gen) = provider.config_and_generation();
        let proxy_cfg = self.proxy.lock().clone();
        let connect_guard = provider.begin_connect();
        let tls_cfg = match provider.tls_client_config(&srv_cfg, conn_gen) {
            Ok(cfg) => cfg,
            Err(e) => {
                let proxy_mode = if srv_cfg.use_proxy && !srv_cfg.proxy_name.is_empty() {
                    "named"
                } else if srv_cfg.use_proxy {
                    crate::client::proxy_mode_for(&srv_cfg.host, &proxy_cfg)
                } else {
                    "direct"
                };
                tracing::warn!(
                    component = "nntp",
                    server = %srv_cfg.name,
                    host = %srv_cfg.host,
                    port = srv_cfg.port,
                    proxy_mode,
                    reason = %e,
                    "NNTP TLS configuration failed"
                );
                drop(connect_guard);
                return Err(e);
            }
        };
        // Bound failed TCP/DNS/tunnel setup per fresh connection. Retrying it per
        // article would keep a dead provider busy for an entire large queue.
        let max_tries = self.max_art_tries.load(Ordering::Relaxed).max(1);
        let mut attempt = 1;
        let result = loop {
            let result =
                NntpConnection::connect_with_tls_config(&srv_cfg, &proxy_cfg, tls_cfg.clone())
                    .await;
            if attempt >= max_tries || !matches!(result, Err(NntpError::ConnectFailed(_))) {
                break result;
            }
            tokio::time::sleep(self.retry_delay()).await;
            attempt += 1;
            self.total_retries.fetch_add(1, Ordering::Relaxed);
        };
        match result {
            Ok(mut conn) => {
                conn.set_pool_generation(conn_gen);
                // Increment active_conns BEFORE releasing connect_guard so
                // `has_active_or_connecting()` never observes a transient zero gap.
                // Command-level health/epoch reset is deferred until the first command
                // (`BODY` / `STAT`) succeeds so post-connect `502`/`480` cannot reset backoff!
                provider.on_connect_success();
                drop(connect_guard);
                Ok(conn)
            }
            Err(e) => {
                drop(connect_guard);
                if e.is_temporary_provider_backoff()
                    && !self.should_skip_connect_limit_backoff(&srv_cfg, &e, article_ctx)
                    && !provider.has_active_or_connecting()
                {
                    self.apply_connection_limit_backoff(provider, &e);
                }
                Err(e)
            }
        }
    }

    pub(super) async fn checkout_conn(
        &self,
        provider: &ProviderRuntime,
        article_ctx: &ArticleProviderContext,
    ) -> NntpResult<NntpConnection> {
        if let Some(conn) = provider.pop_idle_conn() {
            return Ok(conn);
        }
        if provider.needs_serialized_probe() {
            // Sleep outside `limit_probe_lock` so waiting callers never hold the mutex across
            // backoff sleeps, and serialize only the actual reconnect/auth probe itself.
            loop {
                if let Some(conn) = provider.pop_idle_conn() {
                    return Ok(conn);
                }
                if let Some(reason) = provider.auth_lock_reason() {
                    return Err(NntpError::AuthFailed(reason));
                }
                if let Some(rem) = provider.remaining_backoff() {
                    tracing::debug!(
                        component = "nntp",
                        server = %provider.name(),
                        wait_ms = rem.as_millis() as u64,
                        "Waiting for provider backoff window before reconnect probe"
                    );
                    tokio::time::sleep(rem).await;
                    continue;
                }
                let probe_res = provider
                    .with_limit_probe(|| async {
                        if let Some(conn) = provider.pop_idle_conn() {
                            return Some(Ok(conn));
                        }
                        if let Some(reason) = provider.auth_lock_reason() {
                            return Some(Err(NntpError::AuthFailed(reason)));
                        }
                        if provider.remaining_backoff().is_some() {
                            return None;
                        }
                        Some(self.connect_fresh_conn(provider, article_ctx).await)
                    })
                    .await;
                if let Some(res) = probe_res {
                    return res;
                }
            }
        }
        self.connect_fresh_conn(provider, article_ctx).await
    }

    pub(super) fn checkin_conn(&self, provider: &ProviderRuntime, conn: NntpConnection) {
        provider.push_idle_conn(conn);
    }
}
