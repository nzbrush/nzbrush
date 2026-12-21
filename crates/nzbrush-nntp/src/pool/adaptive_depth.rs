use parking_lot::Mutex;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nzbrush_core::config::{pipeline_depth_bounds, HARD_MAX_PIPELINE_DEPTH};

/// RTT threshold (5 ms) above which deeper pipelining hides non-trivial network BDP latency.
const NON_TRIVIAL_RTT_US: u64 = 5_000;
/// High-RTT threshold (20 ms) allowing `+2` ramp steps per evaluation window.
const HIGH_RTT_FAST_STEP_US: u64 = 20_000;
/// High-BDP / high-RTT threshold (80 ms) enabling BDP-aware cold-start fast ramp.
const HIGH_BDP_RTT_US: u64 = 80_000;
/// Post-error window during which high-BDP cold-start fast ramp stays disabled so recovery climbs
/// conservatively instead of jumping straight back into a fault threshold.
const RECENT_ERROR_WINDOW: Duration = Duration::from_secs(30);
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
/// Idle gap threshold (500 ms) between the previous completion and the next command's transfer
/// start above which partial window accumulators reset so inter-job idle pauses never dilute
/// measured window throughput.
const IDLE_WINDOW_RESET_GAP: Duration = Duration::from_millis(500);
/// Consecutive non-congested plateau windows held before issuing a single `+1` probe so a
/// saturated link holds steady without permanently locking depth if upstream capacity improves.
const PLATEAU_PROBE_INTERVAL_WINDOWS: usize = 6;

/// Per-command timing and byte sample recorded into [`AdaptivePipelineController`].
#[derive(Debug, Clone, Copy)]
pub struct CommandMetricsSample {
    pub batch_len: usize,
    pub wire_bytes: u64,
    /// Full command sojourn time (`reply_done_at - sent_at`), including wait behind preceding
    /// pipelined commands on the same socket.
    pub sojourn: Duration,
    /// Effective single-command transfer service interval (`reply_done_at - max(sent_at, prev_reply_done_at)`),
    /// excluding preceding pipelined transfers and idle gaps. Defaults to `sojourn` when `None`.
    pub service_time: Option<Duration>,
    /// First-byte status response latency (`status_received_at - max(sent_at, prev_reply_done_at)`).
    pub first_byte_rtt: Option<Duration>,
    pub active_workers: usize,
    pub queue_has_backlog: bool,
}

/// Scheduler phase used to attribute NNTP worker starvation wait time cleanly between
/// avoidable runnable starvation, budget-throttled starvation, and unavoidable tail drain.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum StarvationPhase {
    /// Pending/ready work exists and budget permits dispatch.
    #[default]
    Runnable = 0,
    /// Pending/ready work exists, but dispatch is throttled by an in-flight/memory/disk budget.
    BudgetBlocked = 1,
    /// No more pending files or ready segments remain; workers are naturally draining the tail.
    TailDrain = 2,
}

impl StarvationPhase {
    #[inline]
    fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::BudgetBlocked,
            2 => Self::TailDrain,
            _ => Self::Runnable,
        }
    }
}

struct StarvationWaitState {
    active_waiters: usize,
    phase: StarvationPhase,
    last_updated: Instant,
    runnable_us: u64,
    budget_us: u64,
    tail_us: u64,
}

/// Time-weighted per-stream NNTP worker starvation accumulator that splits exact microseconds
/// across [`StarvationPhase`] transitions even while workers sleep continuously across boundaries.
#[derive(Debug)]
pub(super) struct StarvationWaitTracker {
    current_phase: AtomicU8,
    state: Mutex<StarvationWaitState>,
}

impl std::fmt::Debug for StarvationWaitState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StarvationWaitState")
            .field("active_waiters", &self.active_waiters)
            .field("phase", &self.phase)
            .field("runnable_us", &self.runnable_us)
            .field("budget_us", &self.budget_us)
            .field("tail_us", &self.tail_us)
            .finish()
    }
}

impl Default for StarvationWaitTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl StarvationWaitTracker {
    pub(super) fn new() -> Self {
        Self {
            current_phase: AtomicU8::new(StarvationPhase::Runnable as u8),
            state: Mutex::new(StarvationWaitState {
                active_waiters: 0,
                phase: StarvationPhase::Runnable,
                last_updated: Instant::now(),
                runnable_us: 0,
                budget_us: 0,
                tail_us: 0,
            }),
        }
    }

    #[inline]
    fn advance(st: &mut StarvationWaitState, now: Instant) {
        let dt_us = now
            .saturating_duration_since(st.last_updated)
            .as_micros()
            .min(u64::MAX as u128) as u64;
        if st.active_waiters > 0 && dt_us > 0 {
            let delta = (st.active_waiters as u64).saturating_mul(dt_us);
            match st.phase {
                StarvationPhase::Runnable => st.runnable_us = st.runnable_us.saturating_add(delta),
                StarvationPhase::BudgetBlocked => {
                    st.budget_us = st.budget_us.saturating_add(delta);
                }
                StarvationPhase::TailDrain => st.tail_us = st.tail_us.saturating_add(delta),
            }
        }
        st.last_updated = now;
    }

    #[inline]
    pub(super) fn set_phase(&self, phase: StarvationPhase) {
        let raw = phase as u8;
        if self.current_phase.load(Ordering::Acquire) == raw {
            return;
        }
        let mut st = self.state.lock();
        Self::advance(&mut st, Instant::now());
        st.phase = StarvationPhase::from_u8(raw);
        self.current_phase.store(raw, Ordering::Release);
    }

    pub(super) fn on_enter(&self) {
        let mut st = self.state.lock();
        Self::advance(&mut st, Instant::now());
        st.active_waiters = st.active_waiters.saturating_add(1);
    }

    pub(super) fn on_leave(&self) {
        let mut st = self.state.lock();
        Self::advance(&mut st, Instant::now());
        st.active_waiters = st.active_waiters.saturating_sub(1);
    }

    pub(super) fn snapshot_us(&self) -> (u64, u64, u64) {
        let mut st = self.state.lock();
        Self::advance(&mut st, Instant::now());
        (st.runnable_us, st.budget_us, st.tail_us)
    }
}

/// Tracks `work_id`s currently undergoing NNTP-internal retry or cross-provider failover.
/// The hot-path `has_active()` check is a single `AtomicUsize::load(Acquire)` with zero locking
/// whenever no segments are retrying.
#[derive(Debug, Default)]
pub(super) struct RetryingWorkTracker {
    active_count: AtomicUsize,
    work_ids: Mutex<HashSet<usize>>,
}

impl RetryingWorkTracker {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn enter(self: &Arc<Self>, work_id: usize) -> RetryingWorkGuard {
        let mut ids = self.work_ids.lock();
        if ids.insert(work_id) {
            self.active_count.store(ids.len(), Ordering::Release);
        }
        RetryingWorkGuard {
            work_id,
            tracker: Arc::clone(self),
        }
    }

    fn leave(&self, work_id: usize) {
        let mut ids = self.work_ids.lock();
        if ids.remove(&work_id) {
            self.active_count.store(ids.len(), Ordering::Release);
        }
    }

    #[inline]
    pub(super) fn has_active(&self) -> bool {
        self.active_count.load(Ordering::Acquire) > 0
    }

    pub(super) fn for_each_active(&self, mut f: impl FnMut(usize)) {
        if !self.has_active() {
            return;
        }
        let ids = self.work_ids.lock();
        for &id in ids.iter() {
            f(id);
        }
    }
}

/// RAII guard clearing a `work_id` from [`RetryingWorkTracker`] on completion, cancellation,
/// abort, or drop.
pub(super) struct RetryingWorkGuard {
    work_id: usize,
    tracker: Arc<RetryingWorkTracker>,
}

impl Drop for RetryingWorkGuard {
    fn drop(&mut self) {
        self.tracker.leave(self.work_id);
    }
}

/// Lock-free aggregate NNTP pipeline and contention telemetry snapshot across [`super::ProviderPool`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolPipelineTelemetry {
    pub max_observed_effective_depth: usize,
    pub worker_starved_wait_us: u64,
    pub runnable_starved_wait_us: u64,
    pub budget_starved_wait_us: u64,
    pub tail_starved_wait_us: u64,
    pub worker_active_conn_us: u64,
    pub effective_depth_sum: u64,
    pub effective_depth_samples: u64,
    pub backpressure_active_us: u64,
    pub max_first_byte_rtt_ewma_us: u64,
    pub max_sojourn_ewma_us: u64,
    /// Logged as `hedge_copy_wire_bytes`. Counts NNTP response bytes read by
    /// speculative copies, including winners and interrupted reads. Excludes
    /// original requests even when they lose. Kept under its original Rust
    /// field name for compatibility. This does not measure wasted bandwidth.
    pub hedge_extra_wire_bytes: u64,
}

impl PoolPipelineTelemetry {
    #[inline]
    pub fn avg_effective_pipeline_depth(&self) -> f64 {
        if self.effective_depth_samples > 0 {
            self.effective_depth_sum as f64 / self.effective_depth_samples as f64
        } else {
            0.0
        }
    }

    #[inline]
    pub fn avg_active_connections(&self, elapsed_us: u64) -> f64 {
        if elapsed_us > 0 {
            self.worker_active_conn_us as f64 / elapsed_us as f64
        } else {
            0.0
        }
    }

    #[inline]
    pub fn worker_starved_ratio(&self) -> f64 {
        if self.worker_active_conn_us > 0 {
            (self.worker_starved_wait_us as f64 / self.worker_active_conn_us as f64).min(1.0)
        } else {
            0.0
        }
    }
}

/// Lock-free monotonic wall-time accumulator tracking active downstream backpressure intervals.
pub(super) struct BackpressureTelemetry {
    epoch: Instant,
    accumulated_us: AtomicU64,
    /// `0` when inactive; `> 0` stores `(now - epoch).as_micros() + 1`.
    active_since_tick: AtomicU64,
    /// Monotonic baseline subtracted by `active_us()` after `reset()`, while
    /// `monotonic_active_us()` remains strictly monotonic so per-stream deltas are immune to
    /// concurrent pool telemetry resets.
    reset_baseline_us: AtomicU64,
}

impl Default for BackpressureTelemetry {
    fn default() -> Self {
        Self::new()
    }
}

impl BackpressureTelemetry {
    pub(super) fn new() -> Self {
        Self {
            epoch: Instant::now(),
            accumulated_us: AtomicU64::new(0),
            active_since_tick: AtomicU64::new(0),
            reset_baseline_us: AtomicU64::new(0),
        }
    }

    #[inline]
    fn now_tick(&self) -> u64 {
        (self.epoch.elapsed().as_micros().min((u64::MAX - 1) as u128) as u64) + 1
    }

    pub(super) fn on_set(&self, pressured: bool) {
        if pressured {
            if self.active_since_tick.load(Ordering::Acquire) == 0 {
                let tick = self.now_tick();
                let _ = self.active_since_tick.compare_exchange(
                    0,
                    tick,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                );
            }
        } else if self.active_since_tick.load(Ordering::Acquire) != 0 {
            let end_tick = self.now_tick();
            let start_tick = self.active_since_tick.swap(0, Ordering::AcqRel);
            if start_tick > 0 {
                self.accumulated_us
                    .fetch_add(end_tick.saturating_sub(start_tick), Ordering::Relaxed);
            }
        }
    }

    pub(super) fn monotonic_active_us(&self) -> u64 {
        let acc = self.accumulated_us.load(Ordering::Relaxed);
        let start_tick = self.active_since_tick.load(Ordering::Acquire);
        if start_tick > 0 {
            acc.saturating_add(self.now_tick().saturating_sub(start_tick))
        } else {
            acc
        }
    }

    pub(super) fn active_us(&self) -> u64 {
        self.monotonic_active_us()
            .saturating_sub(self.reset_baseline_us.load(Ordering::Relaxed))
    }

    pub(super) fn reset(&self, _currently_pressured: bool) {
        let cur = self.monotonic_active_us();
        self.reset_baseline_us.store(cur, Ordering::Relaxed);
    }
}

struct ActiveWorkerConnState {
    active_count: usize,
    last_updated: Instant,
    accumulated_us: u64,
}

/// Time-weighted active worker connection accumulator (`sum(active_conns * dt_us)`).
pub(super) struct ActiveWorkerConnTelemetry {
    state: Mutex<ActiveWorkerConnState>,
}

impl Default for ActiveWorkerConnTelemetry {
    fn default() -> Self {
        Self::new()
    }
}

impl ActiveWorkerConnTelemetry {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(ActiveWorkerConnState {
                active_count: 0,
                last_updated: Instant::now(),
                accumulated_us: 0,
            }),
        }
    }

    #[inline]
    fn advance(st: &mut ActiveWorkerConnState, now: Instant) {
        let dt_us = now
            .saturating_duration_since(st.last_updated)
            .as_micros()
            .min(u64::MAX as u128) as u64;
        if st.active_count > 0 && dt_us > 0 {
            let delta = (st.active_count as u64).saturating_mul(dt_us);
            st.accumulated_us = st.accumulated_us.saturating_add(delta);
        }
        st.last_updated = now;
    }

    pub(super) fn on_active(&self) {
        let mut st = self.state.lock();
        Self::advance(&mut st, Instant::now());
        st.active_count = st.active_count.saturating_add(1);
    }

    pub(super) fn on_inactive(&self) {
        let mut st = self.state.lock();
        Self::advance(&mut st, Instant::now());
        st.active_count = st.active_count.saturating_sub(1);
    }

    pub(super) fn active_us(&self) -> u64 {
        let mut st = self.state.lock();
        Self::advance(&mut st, Instant::now());
        st.accumulated_us
    }

    pub(super) fn reset(&self) {
        let mut st = self.state.lock();
        st.last_updated = Instant::now();
        st.accumulated_us = 0;
    }
}

/// Per-stream NNTP pipeline and contention telemetry accumulator owned by a single
/// `fetch_stream*` execution so concurrent streams never contaminate each other's metrics.
pub(super) struct StreamPipelineTelemetry {
    max_observed_effective_depth: AtomicUsize,
    worker_starved_wait_us: AtomicU64,
    active_worker_conns: ActiveWorkerConnTelemetry,
    live: Arc<AtomicUsize>,
    effective_depth_sum: AtomicU64,
    effective_depth_samples: AtomicU64,
    backpressure_start_us: u64,
    first_byte_rtt_ewma_us: AtomicU64,
    sojourn_ewma_us: AtomicU64,
    max_first_byte_rtt_ewma_us: AtomicU64,
    max_sojourn_ewma_us: AtomicU64,
    hedge_extra_wire_bytes: AtomicU64,
}

impl StreamPipelineTelemetry {
    pub(super) fn add_hedge_wire_bytes(&self, n: u64) {
        self.hedge_extra_wire_bytes.fetch_add(n, Ordering::Relaxed);
    }
    pub(super) fn new(backpressure_start_us: u64, control: &super::StreamControl) -> Self {
        Self {
            live: control.active_connections.clone(),
            max_observed_effective_depth: AtomicUsize::new(0),
            worker_starved_wait_us: AtomicU64::new(0),
            active_worker_conns: ActiveWorkerConnTelemetry::new(),
            effective_depth_sum: AtomicU64::new(0),
            effective_depth_samples: AtomicU64::new(0),
            backpressure_start_us,
            first_byte_rtt_ewma_us: AtomicU64::new(0),
            sojourn_ewma_us: AtomicU64::new(0),
            max_first_byte_rtt_ewma_us: AtomicU64::new(0),
            max_sojourn_ewma_us: AtomicU64::new(0),
            hedge_extra_wire_bytes: AtomicU64::new(0),
        }
    }

    #[inline]
    pub(super) fn on_worker_conn_active(&self) {
        self.active_worker_conns.on_active();
        self.live.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(super) fn on_worker_conn_inactive(&self) {
        self.active_worker_conns.on_inactive();
        self.live.fetch_sub(1, Ordering::Relaxed);
    }

    #[inline]
    pub(super) fn add_worker_starved_wait_us(&self, us: u64) {
        if us > 0 {
            self.worker_starved_wait_us.fetch_add(us, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(super) fn record_effective_depth(&self, eff: usize) {
        record_max_usize(&self.max_observed_effective_depth, eff);
        self.effective_depth_sum
            .fetch_add(eff as u64, Ordering::Relaxed);
        self.effective_depth_samples.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(super) fn record_command_latencies(
        &self,
        sojourn: Duration,
        first_byte_rtt: Option<Duration>,
    ) {
        let sojourn_us = (sojourn.as_micros().min(u64::MAX as u128) as u64).max(1);
        let new_sojourn = update_ewma(&self.sojourn_ewma_us, sojourn_us);
        record_max_u64(&self.max_sojourn_ewma_us, new_sojourn);
        if let Some(fb) = first_byte_rtt {
            let fb_us = (fb.as_micros().min(u64::MAX as u128) as u64).max(1);
            let new_fb = update_ewma(&self.first_byte_rtt_ewma_us, fb_us);
            record_max_u64(&self.max_first_byte_rtt_ewma_us, new_fb);
        }
    }

    pub(super) fn snapshot_with_phases(
        &self,
        current_backpressure_us: u64,
        starvation_phases: (u64, u64, u64),
    ) -> PoolPipelineTelemetry {
        let (runnable_starved_wait_us, budget_starved_wait_us, tail_starved_wait_us) =
            starvation_phases;
        let phase_total_us = runnable_starved_wait_us
            .saturating_add(budget_starved_wait_us)
            .saturating_add(tail_starved_wait_us);
        let worker_starved_wait_us = if phase_total_us > 0 {
            phase_total_us
        } else {
            self.worker_starved_wait_us.load(Ordering::Relaxed)
        };
        PoolPipelineTelemetry {
            max_observed_effective_depth: self.max_observed_effective_depth.load(Ordering::Relaxed),
            worker_starved_wait_us,
            runnable_starved_wait_us,
            budget_starved_wait_us,
            tail_starved_wait_us,
            worker_active_conn_us: self.active_worker_conns.active_us(),
            effective_depth_sum: self.effective_depth_sum.load(Ordering::Relaxed),
            effective_depth_samples: self.effective_depth_samples.load(Ordering::Relaxed),
            backpressure_active_us: current_backpressure_us
                .saturating_sub(self.backpressure_start_us),
            max_first_byte_rtt_ewma_us: self.max_first_byte_rtt_ewma_us.load(Ordering::Relaxed),
            max_sojourn_ewma_us: self.max_sojourn_ewma_us.load(Ordering::Relaxed),
            hedge_extra_wire_bytes: self.hedge_extra_wire_bytes.load(Ordering::Relaxed),
        }
    }

    #[cfg(test)]
    pub(super) fn snapshot(&self, current_backpressure_us: u64) -> PoolPipelineTelemetry {
        self.snapshot_with_phases(current_backpressure_us, (0, 0, 0))
    }
}

struct RollingWindow {
    log: super::DecisionLog,
    last_completion_at: Option<Instant>,
    window_started_at: Option<Instant>,
    window_carried: bool,
    window_articles: usize,
    window_wire_bytes: u64,
    window_sojourn_us: u64,
    window_service_us: u64,
    window_first_byte_rtt_us: u64,
    window_first_byte_samples: usize,
    bps_window_started_at: Option<Instant>,
    bps_window_carried: bool,
    bps_window_articles: usize,
    bps_window_wire_bytes: u64,
    prev_window_bps: u64,
    prev_window_avg_sojourn_us: u64,
    prev_per_article_wall_us: u64,
    previous_depth: usize,
    gain_hold_depth: Option<usize>,
    plateau_baseline_bps: u64,
    plateau_baseline_sojourn_us: u64,
    plateau_hold_windows: usize,
    slow_windows: usize,
    cooldown_until: Option<Instant>,
    cooldown_healthy_articles: usize,
    cooldown_errors: usize,
    last_error_at: Option<Instant>,
    cooldown_duration: Duration,
    cooldown_article_threshold: usize,
}

impl RollingWindow {
    fn new() -> Self {
        Self {
            log: Default::default(),
            last_completion_at: None,
            window_started_at: None,
            window_carried: false,
            window_articles: 0,
            window_wire_bytes: 0,
            window_sojourn_us: 0,
            window_service_us: 0,
            window_first_byte_rtt_us: 0,
            window_first_byte_samples: 0,
            bps_window_started_at: None,
            bps_window_carried: false,
            bps_window_articles: 0,
            bps_window_wire_bytes: 0,
            prev_window_bps: 0,
            prev_window_avg_sojourn_us: 0,
            prev_per_article_wall_us: 0,
            previous_depth: 0,
            gain_hold_depth: None,
            plateau_baseline_bps: 0,
            plateau_baseline_sojourn_us: 0,
            plateau_hold_windows: 0,
            slow_windows: 0,
            cooldown_until: None,
            cooldown_healthy_articles: 0,
            cooldown_errors: 0,
            last_error_at: None,
            cooldown_duration: DEFAULT_ERROR_COOLDOWN,
            cooldown_article_threshold: DEFAULT_COOLDOWN_HEALTHY_ARTICLES,
        }
    }

    fn reset_scaling_window(&mut self, carry_from: Option<Instant>) {
        if carry_from.is_none() {
            self.log.pending = false;
        }
        self.window_started_at = carry_from;
        self.window_carried = carry_from.is_some();
        self.window_articles = 0;
        self.window_wire_bytes = 0;
        self.window_sojourn_us = 0;
        self.window_service_us = 0;
        self.window_first_byte_rtt_us = 0;
        self.window_first_byte_samples = 0;
    }

    fn reset_bps_window(&mut self, carry_from: Option<Instant>) {
        self.bps_window_started_at = carry_from;
        self.bps_window_carried = carry_from.is_some();
        self.bps_window_articles = 0;
        self.bps_window_wire_bytes = 0;
    }

    // A durable rate or RTT change makes the original baseline unreachable.
    // Only rebase on held-depth windows, never on a speculative probe.
    fn age_baseline(&mut self, bps: u64, sojourn: u64) {
        if u128::from(bps) * 100 < u128::from(self.plateau_baseline_bps) * 95
            || u128::from(sojourn) * 100 > u128::from(self.plateau_baseline_sojourn_us) * 120
        {
            self.slow_windows += 1;
            if self.slow_windows >= PLATEAU_PROBE_INTERVAL_WINDOWS * 2 {
                self.plateau_baseline_bps = bps.max(1);
                self.plateau_baseline_sojourn_us = sojourn;
                self.slow_windows = 0;
            }
        } else {
            self.slow_windows = 0;
        }
    }

    fn clear_plateau(&mut self) {
        self.previous_depth = 0;
        self.gain_hold_depth = None;
        self.plateau_baseline_bps = 0;
        self.plateau_baseline_sojourn_us = 0;
        self.plateau_hold_windows = 0;
        self.slow_windows = 0;
    }
}

fn worth_deepening(before: u64, after: u64) -> bool {
    u128::from(after) * 100 >= u128::from(before) * 103
}

#[test]
fn sustained_link_change_refreshes_the_probe_baseline() {
    let ctrl = AdaptivePipelineController::new(2, true, 12);
    let mut w = ctrl.window.lock();
    w.plateau_baseline_bps = 100;
    w.plateau_baseline_sojourn_us = 100;
    for _ in 1..PLATEAU_PROBE_INTERVAL_WINDOWS * 2 {
        w.age_baseline(60, 150);
    }
    assert_eq!(w.plateau_baseline_bps, 100);
    w.age_baseline(60, 150);
    assert!(worth_deepening(w.plateau_baseline_bps, 65));
    assert_eq!(w.plateau_baseline_sojourn_us, 150);
}

#[test]
fn flat_goodput_does_not_pay_for_more_queued_commands() {
    assert!(!worth_deepening(100, 102));
    assert!(worth_deepening(100, 103));
    assert!(!worth_deepening(u64::MAX, u64::MAX));
}

#[test]
fn unprofitable_probe_returns_to_held_depth() {
    let ctrl = AdaptivePipelineController::new(2, true, 12);
    ctrl.current_depth.store(6, Ordering::Relaxed);
    {
        let mut w = ctrl.window.lock();
        w.prev_window_bps = 100_000_000;
        w.prev_window_avg_sojourn_us = 100_000;
    }
    let sample = || {
        ctrl.record_command_sample(CommandMetricsSample {
            batch_len: 8,
            wire_bytes: 1,
            sojourn: Duration::from_millis(8 * 120),
            service_time: Some(Duration::from_millis(10)),
            first_byte_rtt: Some(Duration::from_millis(30)),
            active_workers: 1,
            queue_has_backlog: true,
        })
    };
    for _ in 0..PLATEAU_PROBE_INTERVAL_WINDOWS {
        sample();
    }
    assert_eq!(ctrl.target_depth(), 7);
    sample();
    assert_eq!(ctrl.target_depth(), 6);
    ctrl.record_error_or_timeout();
    assert!(ctrl.window.lock().gain_hold_depth.is_none());
}

/// Per-provider adaptive NNTP command pipeline depth controller.
///
/// Hot-path reads ([`Self::target_depth`], [`Self::effective_depth`], [`Self::first_byte_rtt_ewma_us`],
/// [`Self::sojourn_ewma_us`], [`Self::per_conn_bps_ewma`], [`Self::bytes_per_sec_ewma`]) are 100%
/// lock-free atomic loads.
pub struct AdaptivePipelineController {
    base_depth: AtomicUsize,
    adaptive_enabled: AtomicBool,
    max_depth: AtomicUsize,
    current_depth: AtomicUsize,
    first_byte_rtt_ewma_us: AtomicU64,
    sojourn_ewma_us: AtomicU64,
    per_conn_bps_ewma: AtomicU64,
    bytes_per_sec_ewma: AtomicU64,
    max_observed_effective_depth: AtomicUsize,
    effective_depth_sum: AtomicU64,
    effective_depth_samples: AtomicU64,
    max_first_byte_rtt_ewma_us: AtomicU64,
    max_sojourn_ewma_us: AtomicU64,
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
        let (base, max) = pipeline_depth_bounds(base_depth, configured_max_pipeline_depth);
        Self {
            base_depth: AtomicUsize::new(base),
            adaptive_enabled: AtomicBool::new(adaptive_pipeline),
            max_depth: AtomicUsize::new(max),
            current_depth: AtomicUsize::new(base),
            first_byte_rtt_ewma_us: AtomicU64::new(0),
            sojourn_ewma_us: AtomicU64::new(0),
            per_conn_bps_ewma: AtomicU64::new(0),
            bytes_per_sec_ewma: AtomicU64::new(0),
            max_observed_effective_depth: AtomicUsize::new(0),
            effective_depth_sum: AtomicU64::new(0),
            effective_depth_samples: AtomicU64::new(0),
            max_first_byte_rtt_ewma_us: AtomicU64::new(0),
            max_sojourn_ewma_us: AtomicU64::new(0),
            consecutive_healthy_batches: AtomicU64::new(0),
            error_events: AtomicU64::new(0),
            window: Mutex::new(RollingWindow::new()),
        }
    }

    pub(super) fn decisions(&self) -> Vec<super::AdaptiveDecision> {
        self.window.lock().log.events.iter().cloned().collect()
    }

    /// Refresh configuration parameters live (e.g. via `upsert_server` / `update_config`).
    pub fn update_config(
        &self,
        base_depth: usize,
        adaptive_pipeline: bool,
        configured_max_pipeline_depth: usize,
    ) {
        let (new_base, new_max) = pipeline_depth_bounds(base_depth, configured_max_pipeline_depth);
        let mut win = self.window.lock();
        let before = self.current_depth.load(Ordering::Relaxed);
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
        let after = self.current_depth.load(Ordering::Relaxed);
        if before != after {
            win.log
                .record("pipeline", "config", before, after, 0, false);
        }
        win.last_completion_at = None;
        win.cooldown_until = None;
        win.cooldown_healthy_articles = 0;
        win.cooldown_errors = 0;
        win.last_error_at = None;
        win.prev_window_bps = 0;
        win.prev_window_avg_sojourn_us = 0;
        win.prev_per_article_wall_us = 0;
        win.clear_plateau();
        win.reset_scaling_window(None);
        win.reset_bps_window(None);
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
        self.effective_depth_capped(downstream_backpressured, None)
    }

    /// Effective pipeline depth accounting for downstream storage/cache backpressure and an
    /// optional fair-share per-worker depth cap, recording the actual applied depth into
    /// telemetry.
    #[inline]
    pub fn effective_depth_capped(
        &self,
        downstream_backpressured: bool,
        fair_share_cap: Option<usize>,
    ) -> usize {
        let base = self.base_depth();
        let uncapped = if !self.is_adaptive() {
            base
        } else {
            let target = self.target_depth();
            if downstream_backpressured {
                target.min(base.clamp(1, 2))
            } else {
                target
            }
        };
        let eff = match fair_share_cap {
            Some(cap) => uncapped.min(cap.max(1)),
            None => uncapped,
        };
        record_max_usize(&self.max_observed_effective_depth, eff);
        self.effective_depth_sum
            .fetch_add(eff as u64, Ordering::Relaxed);
        self.effective_depth_samples.fetch_add(1, Ordering::Relaxed);
        eff
    }

    /// EWMA of first-byte status response latency in microseconds (excluding preceding pipelined
    /// body transfers and excluding the current article's body transfer).
    #[inline]
    pub fn first_byte_rtt_ewma_us(&self) -> u64 {
        self.first_byte_rtt_ewma_us.load(Ordering::Relaxed)
    }

    /// EWMA of full command sojourn/turnaround time in microseconds (used for 2s/4s pause-drain
    /// safety bounds on slow or throttled links).
    #[inline]
    pub fn sojourn_ewma_us(&self) -> u64 {
        self.sojourn_ewma_us.load(Ordering::Relaxed)
    }

    /// Backwards-compatible alias for [`Self::sojourn_ewma_us`].
    #[inline]
    pub fn rtt_ewma_us(&self) -> u64 {
        self.sojourn_ewma_us()
    }

    /// EWMA of single-connection command throughput in bytes/sec.
    #[inline]
    pub fn per_conn_bps_ewma(&self) -> u64 {
        self.per_conn_bps_ewma.load(Ordering::Relaxed)
    }

    /// EWMA of provider-wide aggregate window throughput in bytes/sec.
    #[inline]
    pub fn bytes_per_sec_ewma(&self) -> u64 {
        self.bytes_per_sec_ewma.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn max_observed_effective_depth(&self) -> usize {
        self.max_observed_effective_depth.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn effective_depth_sum_and_samples(&self) -> (u64, u64) {
        (
            self.effective_depth_sum.load(Ordering::Relaxed),
            self.effective_depth_samples.load(Ordering::Relaxed),
        )
    }

    #[inline]
    pub fn max_first_byte_rtt_ewma_us(&self) -> u64 {
        self.max_first_byte_rtt_ewma_us.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn max_sojourn_ewma_us(&self) -> u64 {
        self.max_sojourn_ewma_us.load(Ordering::Relaxed)
    }

    pub fn reset_telemetry(&self) {
        self.max_observed_effective_depth
            .store(0, Ordering::Relaxed);
        self.effective_depth_sum.store(0, Ordering::Relaxed);
        self.effective_depth_samples.store(0, Ordering::Relaxed);
        self.max_first_byte_rtt_ewma_us.store(0, Ordering::Relaxed);
        self.max_sojourn_ewma_us.store(0, Ordering::Relaxed);
    }

    #[inline]
    pub fn consecutive_healthy_batches(&self) -> u64 {
        self.consecutive_healthy_batches.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn error_events(&self) -> u64 {
        self.error_events.load(Ordering::Relaxed)
    }

    /// Record a completed command/batch turnaround with default single-worker parameters.
    pub fn record_batch_success(
        &self,
        batch_len: usize,
        wire_bytes: u64,
        elapsed: Duration,
        queue_has_backlog: bool,
    ) {
        self.record_command_sample(CommandMetricsSample {
            batch_len,
            wire_bytes,
            sojourn: elapsed,
            service_time: None,
            first_byte_rtt: None,
            active_workers: 1,
            queue_has_backlog,
        });
    }

    /// Record separated first-byte response latency, full command sojourn time, per-connection
    /// throughput, and multi-worker aggregate window scaling signals.
    pub fn record_command_metrics(
        &self,
        batch_len: usize,
        wire_bytes: u64,
        sojourn: Duration,
        first_byte_rtt: Option<Duration>,
        active_workers: usize,
        queue_has_backlog: bool,
    ) {
        self.record_command_sample(CommandMetricsSample {
            batch_len,
            wire_bytes,
            sojourn,
            service_time: None,
            first_byte_rtt,
            active_workers,
            queue_has_backlog,
        });
    }

    /// Record a full command telemetry sample including decoupled per-connection `service_time`
    /// so pipelined socket depth never underestimates [`Self::per_conn_bps_ewma`], and contiguous
    /// window boundaries never inflate [`Self::bytes_per_sec_ewma`].
    pub fn record_command_sample(&self, sample: CommandMetricsSample) {
        let articles = sample.batch_len.max(1);
        let sojourn_us = (sample.sojourn.as_micros().min(u64::MAX as u128) as u64).max(1);
        let service_us = sample
            .service_time
            .map(|d| (d.as_micros().min(u64::MAX as u128) as u64).max(1))
            .unwrap_or(sojourn_us);
        let fb_rtt_us = sample
            .first_byte_rtt
            .map(|d| (d.as_micros().min(u64::MAX as u128) as u64).max(1));
        let body_service_us = body_service_time_us(
            sojourn_us,
            service_us,
            sample.service_time.is_some(),
            fb_rtt_us,
        );
        let sample_bps = sample.wire_bytes.saturating_mul(1_000_000) / service_us;

        let new_sojourn = update_ewma(&self.sojourn_ewma_us, sojourn_us);
        record_max_u64(&self.max_sojourn_ewma_us, new_sojourn);
        if let Some(fb_us) = fb_rtt_us {
            let new_fb = update_ewma(&self.first_byte_rtt_ewma_us, fb_us);
            record_max_u64(&self.max_first_byte_rtt_ewma_us, new_fb);
        }
        if sample.wire_bytes > 0 {
            update_ewma(&self.per_conn_bps_ewma, sample_bps);
        }
        self.consecutive_healthy_batches
            .fetch_add(1, Ordering::Relaxed);

        let now = Instant::now();
        let est_transfer_start = sample
            .service_time
            .and_then(|svc| now.checked_sub(svc))
            .unwrap_or(now);
        let idle_threshold = if sample.service_time.is_some() {
            IDLE_WINDOW_RESET_GAP
        } else {
            Duration::from_micros(CONGESTED_TURNAROUND_US)
        };

        let mut win = self.window.lock();
        let adaptive = self.is_adaptive();
        let max = self.max_depth();
        let cur = if adaptive {
            self.current_depth.load(Ordering::Relaxed).clamp(1, max)
        } else {
            self.base_depth()
        };
        let eval_threshold = (cur * sample.active_workers.clamp(1, 16)).clamp(4, 128);
        if win.last_completion_at.is_some_and(|last| {
            est_transfer_start.saturating_duration_since(last) >= idle_threshold
        }) {
            win.reset_bps_window(None);
            win.prev_window_bps = 0;
            win.prev_window_avg_sojourn_us = 0;
            win.prev_per_article_wall_us = 0;
            win.clear_plateau();
            win.reset_scaling_window(None);
        }
        win.last_completion_at = Some(now);

        match win.bps_window_started_at {
            None => {
                win.bps_window_started_at = Some(est_transfer_start);
                win.bps_window_carried = false;
            }
            Some(started) if !win.bps_window_carried && est_transfer_start < started => {
                win.bps_window_started_at = Some(est_transfer_start);
            }
            _ => {}
        }
        win.bps_window_articles = win.bps_window_articles.saturating_add(articles);
        win.bps_window_wire_bytes = win.bps_window_wire_bytes.saturating_add(sample.wire_bytes);
        if win.bps_window_articles >= eval_threshold {
            if win.bps_window_wire_bytes > 0 {
                let started_at = win.bps_window_started_at.unwrap_or(est_transfer_start);
                let bps_wall_us = (now
                    .saturating_duration_since(started_at)
                    .as_micros()
                    .min(u64::MAX as u128) as u64)
                    .max(1);
                let agg_bps = win.bps_window_wire_bytes.saturating_mul(1_000_000) / bps_wall_us;
                update_ewma(&self.bytes_per_sec_ewma, agg_bps);
            }
            win.reset_bps_window(Some(now));
        }

        if !adaptive {
            return;
        }

        if let Some(until) = win.cooldown_until {
            win.cooldown_healthy_articles = win.cooldown_healthy_articles.saturating_add(articles);
            if now < until && win.cooldown_healthy_articles < win.cooldown_article_threshold {
                return;
            }
            win.cooldown_until = None;
            win.cooldown_healthy_articles = 0;
            win.cooldown_errors = 0;
            win.clear_plateau();
            win.reset_scaling_window(None);
        }

        if !sample.queue_has_backlog {
            win.prev_window_bps = 0;
            win.prev_window_avg_sojourn_us = 0;
            win.prev_per_article_wall_us = 0;
            win.clear_plateau();
            win.reset_scaling_window(None);
            return;
        }

        match win.window_started_at {
            None => {
                win.window_started_at = Some(est_transfer_start);
                win.window_carried = false;
            }
            Some(started) if !win.window_carried && est_transfer_start < started => {
                win.window_started_at = Some(est_transfer_start);
            }
            _ => {}
        }
        win.window_articles = win.window_articles.saturating_add(articles);
        win.window_wire_bytes = win.window_wire_bytes.saturating_add(sample.wire_bytes);
        win.window_sojourn_us = win.window_sojourn_us.saturating_add(sojourn_us);
        win.window_service_us = win.window_service_us.saturating_add(body_service_us);
        if let Some(fb_us) = fb_rtt_us {
            win.window_first_byte_rtt_us = win.window_first_byte_rtt_us.saturating_add(fb_us);
            win.window_first_byte_samples = win.window_first_byte_samples.saturating_add(articles);
        }

        let base = self.base_depth();
        let sojourn_ewma = self.sojourn_ewma_us();
        let fb_rtt_ewma = self.first_byte_rtt_ewma_us();
        let est_eff_rtt_ewma = if fb_rtt_ewma > 0 {
            fb_rtt_ewma
        } else {
            sojourn_ewma
        };
        let no_recent_errors = win.cooldown_until.is_none()
            && win.cooldown_errors == 0
            && win
                .last_error_at
                .is_none_or(|t| now.saturating_duration_since(t) >= RECENT_ERROR_WINDOW);
        let high_bdp_healthy = est_eff_rtt_ewma >= HIGH_BDP_RTT_US
            && no_recent_errors
            && sojourn_ewma < MAX_RAMP_TURNAROUND_US;
        let scaling_eval_threshold =
            if high_bdp_healthy && cur < max && cur <= base.saturating_mul(2) {
                (cur * sample.active_workers.clamp(1, 8)).clamp(4, 48)
            } else {
                eval_threshold
            };

        if win.window_articles < scaling_eval_threshold {
            return;
        }

        let window_articles_u64 = win.window_articles as u64;
        let window_avg_sojourn_us = win.window_sojourn_us / window_articles_u64.max(1);
        let window_avg_service_us = (win.window_service_us / window_articles_u64.max(1)).max(1);
        let scaling_started_at = win.window_started_at.unwrap_or(est_transfer_start);
        let wall_us = (now
            .saturating_duration_since(scaling_started_at)
            .as_micros()
            .min(u64::MAX as u128) as u64)
            .max(1);
        let window_bps = win.window_wire_bytes.saturating_mul(1_000_000) / wall_us;
        let per_article_wall_us = wall_us / window_articles_u64.max(1);

        let (eff_rtt_ewma, window_avg_rtt_us) = if win.window_first_byte_samples > 0 {
            (
                fb_rtt_ewma,
                win.window_first_byte_rtt_us / (win.window_first_byte_samples as u64).max(1),
            )
        } else {
            (sojourn_ewma, window_avg_sojourn_us)
        };

        let per_conn_bps = self.per_conn_bps_ewma();
        let avg_article_bytes = win.window_wire_bytes / window_articles_u64.max(1);
        let est_service_us = if per_conn_bps > 0 && avg_article_bytes > 0 {
            let bps_service_us =
                (avg_article_bytes.saturating_mul(1_000_000) / per_conn_bps).max(1);
            window_avg_service_us.min(bps_service_us)
        } else {
            window_avg_service_us
        };

        let sojourn_high = sojourn_ewma >= MAX_RAMP_TURNAROUND_US
            || window_avg_sojourn_us >= MAX_RAMP_TURNAROUND_US;
        let congested = window_avg_sojourn_us >= CONGESTED_TURNAROUND_US;
        let rtt_non_trivial =
            eff_rtt_ewma >= NON_TRIVIAL_RTT_US || window_avg_rtt_us >= NON_TRIVIAL_RTT_US;
        let sub_ms_fast = per_article_wall_us < 1_000;
        let throughput_sustained = win.prev_window_bps == 0
            || window_bps.saturating_mul(100) >= win.prev_window_bps.saturating_mul(90);
        let service_time_bounded = win.prev_per_article_wall_us == 0
            || sub_ms_fast
            || per_article_wall_us.saturating_mul(100)
                <= win.prev_per_article_wall_us.saturating_mul(150);
        let diminishing_returns = cur > base
            && win.prev_window_bps > 0
            && win.prev_window_avg_sojourn_us > 0
            && window_bps.saturating_mul(100) < win.prev_window_bps.saturating_mul(97)
            && window_avg_sojourn_us.saturating_mul(100)
                > win.prev_window_avg_sojourn_us.saturating_mul(135);

        // A flat rate alone is inconclusive on a filling high-BDP pipe.
        // Hold once a deeper pipeline also inflates time in flight.
        let expensive_plateau = cur > base
            && cur >= 6
            && win.prev_window_bps > 0
            && win.prev_window_avg_sojourn_us > 0
            && !worth_deepening(win.prev_window_bps, window_bps)
            && window_avg_sojourn_us.saturating_mul(100)
                > win.prev_window_avg_sojourn_us.saturating_mul(115);

        let mut allow_normal_ramp = false;
        let mut update_prev_metrics = true;

        win.log.settle(window_bps);
        if congested && cur > base {
            let next = (cur / 2).max(base);
            win.log
                .record("pipeline", "congestion", cur, next, window_bps, true);
            self.current_depth.store(next, Ordering::Relaxed);
            win.clear_plateau();
        } else if let Some(held) = win.gain_hold_depth {
            let recovered = win.plateau_baseline_bps > 0
                && worth_deepening(win.plateau_baseline_bps, window_bps)
                && (win.plateau_baseline_sojourn_us == 0
                    || window_avg_sojourn_us.saturating_mul(100)
                        <= win.plateau_baseline_sojourn_us.saturating_mul(120));
            if recovered {
                win.clear_plateau();
                allow_normal_ramp = true;
            } else {
                if cur > held {
                    self.current_depth.store(held, Ordering::Relaxed);
                    win.log
                        .record("pipeline", "plateau_hold", cur, held, window_bps, true);
                }
                if cur == held {
                    win.age_baseline(window_bps, window_avg_sojourn_us);
                }
                win.plateau_hold_windows = win.plateau_hold_windows.saturating_add(1);
                if win.plateau_hold_windows >= PLATEAU_PROBE_INTERVAL_WINDOWS
                    && !sojourn_high
                    && cur < max
                {
                    let next = (cur + 1).min(max);
                    self.current_depth.store(next, Ordering::Relaxed);
                    win.log
                        .record("pipeline", "plateau_probe", cur, next, window_bps, false);
                    win.plateau_hold_windows = 0;
                }
                update_prev_metrics = false;
            }
        } else if diminishing_returns || expensive_plateau {
            // The healthy window may have preceded a +2/+4 fast-start step.
            // Return to its actual depth and probe from there, even for shallow pipes.
            let held = if win.previous_depth > 0 {
                win.previous_depth.min(cur)
            } else {
                cur
            };
            win.gain_hold_depth = Some(held);
            self.current_depth.store(held, Ordering::Relaxed);
            win.log.record(
                "pipeline",
                "plateau_hold",
                cur,
                held,
                window_bps,
                held < cur,
            );
            win.plateau_baseline_bps = win.prev_window_bps;
            win.plateau_baseline_sojourn_us = win.prev_window_avg_sojourn_us;
            win.plateau_hold_windows = 1;
            update_prev_metrics = false;
        } else {
            allow_normal_ramp = true;
        }

        if allow_normal_ramp
            && !sojourn_high
            && cur < max
            && (rtt_non_trivial || sub_ms_fast || (throughput_sustained && service_time_bounded))
        {
            let base_step = if eff_rtt_ewma >= HIGH_RTT_FAST_STEP_US
                || window_avg_rtt_us >= HIGH_RTT_FAST_STEP_US
            {
                2
            } else {
                1
            };
            let step = if high_bdp_healthy && eff_rtt_ewma >= HIGH_BDP_RTT_US {
                let bdp_depth = estimate_bdp_depth(eff_rtt_ewma, est_service_us, base, max);
                let bdp_gap = bdp_depth.saturating_sub(cur);
                let bdp_step = cur.min(4).min(bdp_gap);
                base_step.max(bdp_step)
            } else {
                base_step
            };
            let next = (cur + step).min(max);
            let reason = if step > base_step {
                "bdp_ramp"
            } else if base_step > 1 {
                "rtt_ramp"
            } else {
                "ramp"
            };
            win.log
                .record("pipeline", reason, cur, next, window_bps, false);
            self.current_depth.store(next, Ordering::Relaxed);
        }

        if update_prev_metrics {
            win.previous_depth = cur;
            win.prev_window_bps = window_bps;
            win.prev_window_avg_sojourn_us = window_avg_sojourn_us;
            win.prev_per_article_wall_us = per_article_wall_us;
        }
        win.reset_scaling_window(Some(now));
    }

    /// Back off `current_depth` (floor `1`) and enter cooldown on socket timeout,
    /// unexpected EOF, or transient/protocol server error (single-worker default).
    pub fn record_error_or_timeout(&self) {
        self.record_error_with_workers(1);
    }

    /// Back off `current_depth` accounting for active connection concurrency:
    /// when `active_workers >= 4`, a single isolated transient error steps down by `1` rather
    /// than halving depth across the entire pool, while `active_workers <= 2` or consecutive /
    /// within-cooldown errors halve immediately.
    pub fn record_error_with_workers(&self, active_workers: usize) {
        self.error_events.fetch_add(1, Ordering::Relaxed);
        let prior_healthy = self.consecutive_healthy_batches.swap(0, Ordering::Relaxed);
        if !self.is_adaptive() {
            return;
        }
        let now = Instant::now();
        let mut win = self.window.lock();
        let in_active_cooldown = win.cooldown_until.is_some_and(|until| now < until);
        if in_active_cooldown {
            win.cooldown_errors = win.cooldown_errors.saturating_add(1);
        } else {
            win.cooldown_errors = 1;
        }
        let repeated_error = prior_healthy == 0 || win.cooldown_errors >= 2;
        let max = self.max_depth();
        let cur = self.current_depth.load(Ordering::Relaxed).clamp(1, max);
        let backed_off = if active_workers >= 4 && !repeated_error {
            cur.saturating_sub(1).max(1)
        } else {
            (cur / 2).max(1)
        };
        if backed_off != cur {
            win.log
                .record("pipeline", "error_backoff", cur, backed_off, 0, true);
        }
        self.current_depth.store(backed_off, Ordering::Relaxed);
        win.last_error_at = Some(now);
        win.cooldown_until = Some(now + win.cooldown_duration);
        win.cooldown_healthy_articles = 0;
        win.prev_window_bps = 0;
        win.prev_window_avg_sojourn_us = 0;
        win.prev_per_article_wall_us = 0;
        win.clear_plateau();
        win.reset_scaling_window(None);
    }
}

#[inline]
fn estimate_bdp_depth(rtt_us: u64, avg_service_us: u64, base: usize, max: usize) -> usize {
    let service = avg_service_us.max(1);
    let est = rtt_us.div_ceil(service).saturating_add(1).min(max as u64) as usize;
    est.clamp(base, max)
}

#[inline]
fn body_service_time_us(
    sojourn_us: u64,
    service_us: u64,
    has_explicit_service: bool,
    fb_rtt_us: Option<u64>,
) -> u64 {
    match (has_explicit_service, fb_rtt_us) {
        (true, Some(fb_us))
            if service_us >= fb_us && sojourn_us.saturating_sub(service_us) < fb_us / 2 =>
        {
            (service_us - fb_us).max(1_000)
        }
        (true, _) => service_us,
        (false, Some(fb_us)) if sojourn_us >= fb_us => (sojourn_us - fb_us).max(1_000),
        (false, _) => service_us,
    }
}

#[inline]
fn update_ewma(slot: &AtomicU64, sample: u64) -> u64 {
    let mut computed = sample;
    let _ = slot.try_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
        let next = if old == 0 {
            sample
        } else {
            (old.saturating_mul(3).saturating_add(sample)) / 4
        };
        computed = next;
        Some(next)
    });
    computed
}

#[inline]
fn record_max_usize(slot: &AtomicUsize, val: usize) {
    if val > slot.load(Ordering::Relaxed) {
        slot.fetch_max(val, Ordering::Relaxed);
    }
}

#[inline]
fn record_max_u64(slot: &AtomicU64, val: u64) {
    if val > slot.load(Ordering::Relaxed) {
        slot.fetch_max(val, Ordering::Relaxed);
    }
}
