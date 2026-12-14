use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Automatic upper ceiling when `ServerConfig::max_pipeline_depth == 0`.
pub const DEFAULT_AUTO_MAX_PIPELINE_DEPTH: usize = 12;
/// Hard safety cap for NNTP command pipeline depth (`1..=64`).
pub const HARD_MAX_PIPELINE_DEPTH: usize = 64;
/// RTT threshold (5 ms) above which deeper pipelining hides non-trivial network BDP latency.
const NON_TRIVIAL_RTT_US: u64 = 5_000;
/// High-RTT threshold (20 ms) allowing `+2` ramp steps per evaluation window.
const HIGH_RTT_FAST_STEP_US: u64 = 20_000;
/// Turnaround cap (2 s) above which each socket already holds >= 2 s of pipelined work on the
/// wire; scaling deeper on a slow or throttled link only adds bufferbloat and pause drain lag.
const MAX_RAMP_TURNAROUND_US: u64 = 2_000_000;
/// Congested turnaround threshold (4 s): if per-article command turnaround stays this high while
/// scaled above `base_depth`, gently shed excess pipeline depth back toward `base_depth`.
const CONGESTED_TURNAROUND_US: u64 = 4_000_000;
/// Default wall-clock cooldown after a transient error or timeout before probing upward again.
const DEFAULT_ERROR_COOLDOWN: Duration = Duration::from_secs(5);
/// Number of consecutive healthy articles that also clears post-error cooldown on ultra-fast links.
const DEFAULT_COOLDOWN_HEALTHY_ARTICLES: usize = 32;

struct RollingWindow {
    window_started_at: Instant,
    window_articles: usize,
    window_wire_bytes: u64,
    window_turnaround_us: u64,
    prev_window_bps: u64,
    prev_per_article_wall_us: u64,
    cooldown_until: Option<Instant>,
    cooldown_healthy_articles: usize,
    cooldown_duration: Duration,
    cooldown_article_threshold: usize,
}

impl RollingWindow {
    fn new(now: Instant) -> Self {
        Self {
            window_started_at: now,
            window_articles: 0,
            window_wire_bytes: 0,
            window_turnaround_us: 0,
            prev_window_bps: 0,
            prev_per_article_wall_us: 0,
            cooldown_until: None,
            cooldown_healthy_articles: 0,
            cooldown_duration: DEFAULT_ERROR_COOLDOWN,
            cooldown_article_threshold: DEFAULT_COOLDOWN_HEALTHY_ARTICLES,
        }
    }

    fn reset_window(&mut self, now: Instant) {
        self.window_started_at = now;
        self.window_articles = 0;
        self.window_wire_bytes = 0;
        self.window_turnaround_us = 0;
    }
}

/// Per-provider adaptive NNTP command pipeline depth controller.
///
/// Hot-path reads ([`Self::target_depth`], [`Self::effective_depth`], [`Self::rtt_ewma_us`],
/// [`Self::bytes_per_sec_ewma`]) are 100% lock-free atomic loads.
pub struct AdaptivePipelineController {
    base_depth: AtomicUsize,
    adaptive_enabled: AtomicBool,
    max_depth: AtomicUsize,
    current_depth: AtomicUsize,
    rtt_ewma_us: AtomicU64,
    bytes_per_sec_ewma: AtomicU64,
    consecutive_healthy_batches: AtomicU64,
    error_events: AtomicU64,
    window: Mutex<RollingWindow>,
}

impl AdaptivePipelineController {
    pub fn new(
        base_depth: usize,
        adaptive_pipeline: bool,
        configured_max_pipeline_depth: usize,
    ) -> Self {
        let (base, max) = resolve_bounds(base_depth, configured_max_pipeline_depth);
        Self {
            base_depth: AtomicUsize::new(base),
            adaptive_enabled: AtomicBool::new(adaptive_pipeline),
            max_depth: AtomicUsize::new(max),
            current_depth: AtomicUsize::new(base),
            rtt_ewma_us: AtomicU64::new(0),
            bytes_per_sec_ewma: AtomicU64::new(0),
            consecutive_healthy_batches: AtomicU64::new(0),
            error_events: AtomicU64::new(0),
            window: Mutex::new(RollingWindow::new(Instant::now())),
        }
    }

    /// Refresh configuration parameters live (e.g. via `upsert_server` / `update_config`).
    pub fn update_config(
        &self,
        base_depth: usize,
        adaptive_pipeline: bool,
        configured_max_pipeline_depth: usize,
    ) {
        let (new_base, new_max) = resolve_bounds(base_depth, configured_max_pipeline_depth);
        let mut win = self.window.lock();
        self.max_depth.store(new_max, Ordering::Relaxed);
        let old_base = self.base_depth.swap(new_base, Ordering::Relaxed);
        self.adaptive_enabled
            .store(adaptive_pipeline, Ordering::Relaxed);

        if !adaptive_pipeline || old_base != new_base {
            self.current_depth.store(new_base, Ordering::Relaxed);
        } else {
            let cur = self.current_depth.load(Ordering::Relaxed);
            self.current_depth
                .store(cur.clamp(1, new_max), Ordering::Relaxed);
        }
        win.cooldown_until = None;
        win.cooldown_healthy_articles = 0;
        win.prev_window_bps = 0;
        win.prev_per_article_wall_us = 0;
        win.reset_window(Instant::now());
    }

    /// Override post-error cooldown parameters (primarily for fast deterministic tests).
    pub fn set_cooldown_policy(&self, duration: Duration, healthy_articles: usize) {
        let mut win = self.window.lock();
        win.cooldown_duration = duration;
        win.cooldown_article_threshold = healthy_articles.max(1);
    }

    #[inline]
    pub fn base_depth(&self) -> usize {
        self.base_depth
            .load(Ordering::Relaxed)
            .clamp(1, self.max_depth())
    }

    #[inline]
    pub fn is_adaptive(&self) -> bool {
        self.adaptive_enabled.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn max_depth(&self) -> usize {
        self.max_depth
            .load(Ordering::Relaxed)
            .clamp(1, HARD_MAX_PIPELINE_DEPTH)
    }

    /// Target pipeline depth ignoring downstream backpressure (`base_depth` capped by `max_depth`
    /// when `adaptive_pipeline == false`).
    #[inline]
    pub fn target_depth(&self) -> usize {
        let max = self.max_depth();
        let base = self.base_depth.load(Ordering::Relaxed).clamp(1, max);
        if !self.is_adaptive() {
            return base;
        }
        self.current_depth.load(Ordering::Relaxed).clamp(1, max)
    }

    /// Effective pipeline depth accounting for downstream storage/cache backpressure.
    #[inline]
    pub fn effective_depth(&self, downstream_backpressured: bool) -> usize {
        let base = self.base_depth();
        if !self.is_adaptive() {
            return base;
        }
        let target = self.target_depth();
        if downstream_backpressured {
            target.min(base.clamp(1, 2))
        } else {
            target
        }
    }

    #[inline]
    pub fn rtt_ewma_us(&self) -> u64 {
        self.rtt_ewma_us.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn bytes_per_sec_ewma(&self) -> u64 {
        self.bytes_per_sec_ewma.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn consecutive_healthy_batches(&self) -> u64 {
        self.consecutive_healthy_batches.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn error_events(&self) -> u64 {
        self.error_events.load(Ordering::Relaxed)
    }

    /// Record a completed command/batch turnaround and evaluate upward scaling when healthy
    /// and backed by queued work.
    pub fn record_batch_success(
        &self,
        batch_len: usize,
        wire_bytes: u64,
        elapsed: Duration,
        queue_has_backlog: bool,
    ) {
        let articles = batch_len.max(1);
        let elapsed_us = (elapsed.as_micros().min(u64::MAX as u128) as u64).max(1);
        let sample_rtt_us = elapsed_us;
        let sample_bps = wire_bytes.saturating_mul(1_000_000) / elapsed_us;

        update_ewma(&self.rtt_ewma_us, sample_rtt_us);
        if wire_bytes > 0 {
            update_ewma(&self.bytes_per_sec_ewma, sample_bps);
        }
        self.consecutive_healthy_batches
            .fetch_add(1, Ordering::Relaxed);

        if !self.is_adaptive() {
            return;
        }

        let now = Instant::now();
        let mut win = self.window.lock();

        if let Some(until) = win.cooldown_until {
            win.cooldown_healthy_articles = win.cooldown_healthy_articles.saturating_add(articles);
            if now < until && win.cooldown_healthy_articles < win.cooldown_article_threshold {
                return;
            }
            win.cooldown_until = None;
            win.cooldown_healthy_articles = 0;
            win.reset_window(now);
        }

        if !queue_has_backlog {
            return;
        }

        if win.window_articles == 0 {
            win.window_started_at = now;
        }
        win.window_articles = win.window_articles.saturating_add(articles);
        win.window_wire_bytes = win.window_wire_bytes.saturating_add(wire_bytes);
        win.window_turnaround_us = win.window_turnaround_us.saturating_add(elapsed_us);

        let max = self.max_depth();
        let cur = self.current_depth.load(Ordering::Relaxed).clamp(1, max);
        let eval_threshold = cur.max(4);
        if win.window_articles < eval_threshold {
            return;
        }

        let window_articles_u64 = win.window_articles as u64;
        let window_avg_rtt_us = win.window_turnaround_us / window_articles_u64.max(1);
        let wall_us = (now
            .saturating_duration_since(win.window_started_at)
            .as_micros()
            .min(u64::MAX as u128) as u64)
            .max(1);
        let window_bps = win.window_wire_bytes.saturating_mul(1_000_000) / wall_us;
        let per_article_wall_us = wall_us / window_articles_u64.max(1);
        if win.window_wire_bytes > 0 {
            update_ewma(&self.bytes_per_sec_ewma, window_bps);
        }

        let rtt_ewma = self.rtt_ewma_us();
        let base = self.base_depth();
        let sojourn_high =
            rtt_ewma >= MAX_RAMP_TURNAROUND_US || window_avg_rtt_us >= MAX_RAMP_TURNAROUND_US;
        let congested = window_avg_rtt_us >= CONGESTED_TURNAROUND_US;
        let rtt_non_trivial =
            rtt_ewma >= NON_TRIVIAL_RTT_US || window_avg_rtt_us >= NON_TRIVIAL_RTT_US;
        let sub_ms_fast = per_article_wall_us < 1_000;
        let throughput_sustained = win.prev_window_bps == 0
            || window_bps.saturating_mul(100) >= win.prev_window_bps.saturating_mul(90);
        let service_time_bounded = win.prev_per_article_wall_us == 0
            || sub_ms_fast
            || per_article_wall_us.saturating_mul(100)
                <= win.prev_per_article_wall_us.saturating_mul(150);

        if congested && cur > base {
            let next = (cur / 2).max(base);
            self.current_depth.store(next, Ordering::Relaxed);
        } else if !sojourn_high
            && cur < max
            && (rtt_non_trivial || sub_ms_fast || (throughput_sustained && service_time_bounded))
        {
            let step = if rtt_ewma >= HIGH_RTT_FAST_STEP_US
                || window_avg_rtt_us >= HIGH_RTT_FAST_STEP_US
            {
                2
            } else {
                1
            };
            let next = (cur + step).min(max);
            self.current_depth.store(next, Ordering::Relaxed);
        }

        win.prev_window_bps = window_bps;
        win.prev_per_article_wall_us = per_article_wall_us;
        win.reset_window(now);
    }

    /// Immediately halve `current_depth` (floor `1`) and enter cooldown on socket timeout,
    /// unexpected EOF, or transient/protocol server error.
    pub fn record_error_or_timeout(&self) {
        self.error_events.fetch_add(1, Ordering::Relaxed);
        self.consecutive_healthy_batches.store(0, Ordering::Relaxed);
        if !self.is_adaptive() {
            return;
        }
        let now = Instant::now();
        let mut win = self.window.lock();
        let max = self.max_depth();
        let cur = self.current_depth.load(Ordering::Relaxed).clamp(1, max);
        let backed_off = (cur / 2).max(1);
        self.current_depth.store(backed_off, Ordering::Relaxed);
        win.cooldown_until = Some(now + win.cooldown_duration);
        win.cooldown_healthy_articles = 0;
        win.prev_window_bps = 0;
        win.prev_per_article_wall_us = 0;
        win.reset_window(now);
    }
}

#[inline]
fn resolve_bounds(raw_base: usize, configured_max: usize) -> (usize, usize) {
    if configured_max > 0 {
        let max_depth = configured_max.clamp(1, HARD_MAX_PIPELINE_DEPTH);
        let effective_base = raw_base.clamp(1, HARD_MAX_PIPELINE_DEPTH).min(max_depth);
        (effective_base, max_depth)
    } else {
        let effective_base = raw_base.clamp(1, HARD_MAX_PIPELINE_DEPTH);
        let max_depth =
            effective_base.clamp(DEFAULT_AUTO_MAX_PIPELINE_DEPTH, HARD_MAX_PIPELINE_DEPTH);
        (effective_base, max_depth)
    }
}

#[inline]
fn update_ewma(slot: &AtomicU64, sample: u64) {
    let _ = slot.try_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
        let next = if old == 0 {
            sample
        } else {
            (old.saturating_mul(3).saturating_add(sample)) / 4
        };
        Some(next)
    });
}
