use super::{
    ProviderWaitScope, BACKUP_AUTH_BACKOFF_MAX, MAX_AUTO_RETRY_LIMIT_ROUNDS,
    MAX_PROVIDER_LIMIT_PAUSE_SECS,
};
use parking_lot::Mutex;
use std::time::{Duration, Instant};

/// Atomic snapshot of an active connection-limit backoff window for a provider.
#[derive(Debug, Clone)]
pub(super) struct ActiveLimitBackoff {
    pub(super) remaining: Duration,
    pub(super) round: usize,
    pub(super) wave_id: u64,
    pub(super) success_epoch: u64,
    pub(super) reason: String,
}

struct HealthInner {
    consecutive_failures: usize,
    backoff_until: Option<Instant>,
    in_limit_backoff: bool,
    limit_pause_rounds: usize,
    limit_wave_id: u64,
    limit_wave_escalated: bool,
    success_epoch: u64,
    auth_failed: bool,
    auth_backoff_until: Option<Instant>,
    auth_fail_rounds: usize,
    local_quota_exhausted: bool,
    remote_quota_exhausted: bool,
    remote_quota_reason: Option<String>,
    last_error: Option<String>,
}

impl HealthInner {
    fn is_quota_exhausted(&self) -> bool {
        self.local_quota_exhausted || self.remote_quota_exhausted
    }

    fn is_auth_locked_at(&self, now: Instant) -> bool {
        if !self.auth_failed {
            return false;
        }
        match self.auth_backoff_until {
            None => true,
            Some(until) => now < until,
        }
    }

    fn reset_failure_fields(&mut self) {
        self.backoff_until = None;
        self.in_limit_backoff = false;
        self.limit_pause_rounds = 0;
        self.limit_wave_escalated = false;
        self.auth_failed = false;
        self.auth_backoff_until = None;
        self.auth_fail_rounds = 0;
        // Intentionally clear remote_quota_exhausted on on_command_success / manual resume (a successful NNTP response proves the remote server is accepting commands again, while local_quota_exhausted remains strictly enforced).
        self.remote_quota_exhausted = false;
        self.remote_quota_reason = None;
        self.consecutive_failures = 0;
    }
}

/// Single-lock health, backoff, authentication, and quota state machine for one NNTP provider.
///
/// Consolidating all failure/backoff/epoch fields under one lock guarantees that state transitions
/// and multi-field reads (such as wave alignment and recovery-epoch snapshots) are always atomic
/// and never observe half-updated state.
pub(super) struct ProviderHealth {
    inner: Mutex<HealthInner>,
}

impl ProviderHealth {
    pub(super) fn new(initial_last_error: Option<String>) -> Self {
        Self {
            inner: Mutex::new(HealthInner {
                consecutive_failures: 0,
                backoff_until: None,
                in_limit_backoff: false,
                limit_pause_rounds: 0,
                limit_wave_id: 0,
                limit_wave_escalated: false,
                success_epoch: 0,
                auth_failed: false,
                auth_backoff_until: None,
                auth_fail_rounds: 0,
                local_quota_exhausted: false,
                remote_quota_exhausted: false,
                remote_quota_reason: None,
                last_error: initial_last_error,
            }),
        }
    }

    pub(super) fn remaining_backoff(&self) -> Option<Duration> {
        let now = Instant::now();
        self.inner
            .lock()
            .backoff_until
            .and_then(|until| until.checked_duration_since(now))
    }

    pub(super) fn active_backoff_until(&self, now: Instant) -> Option<Instant> {
        self.inner.lock().backoff_until.filter(|&until| until > now)
    }

    pub(super) fn success_epoch(&self) -> u64 {
        self.inner.lock().success_epoch
    }

    pub(super) fn auth_fail_rounds(&self) -> usize {
        self.inner.lock().auth_fail_rounds
    }

    pub(super) fn last_error(&self) -> Option<String> {
        self.inner.lock().last_error.clone()
    }

    pub(super) fn is_auth_locked(&self) -> bool {
        self.inner.lock().is_auth_locked_at(Instant::now())
    }

    /// If the provider is currently auth-locked, return its error reason.
    pub(super) fn auth_lock_reason(&self) -> Option<String> {
        let inner = self.inner.lock();
        if inner.is_auth_locked_at(Instant::now()) {
            Some(
                inner
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "Authentication failed".to_string()),
            )
        } else {
            None
        }
    }

    /// If the provider is currently in a timed auth cooldown window (backup/optional auth backoff),
    /// return its error reason for warning display.
    pub(super) fn active_auth_cooldown_reason(&self) -> Option<String> {
        let now = Instant::now();
        let inner = self.inner.lock();
        if !inner.is_auth_locked_at(now) || inner.auth_backoff_until.is_none() {
            return None;
        }
        Some(
            inner
                .last_error
                .clone()
                .unwrap_or_else(|| "Authentication failed".to_string()),
        )
    }

    pub(super) fn needs_serialized_probe(&self) -> bool {
        let inner = self.inner.lock();
        inner.in_limit_backoff || inner.auth_fail_rounds > 0
    }

    pub(super) fn is_remote_quota_exhausted(&self) -> bool {
        self.inner.lock().remote_quota_exhausted
    }

    /// Recompute `local_quota_exhausted` against the current configured `quota_bytes` and
    /// `quota_used_bytes` without disturbing `remote_quota_exhausted`.
    pub(super) fn refresh_local_quota(&self, quota_bytes: u64, quota_used_bytes: u64) {
        let mut inner = self.inner.lock();
        inner.local_quota_exhausted = quota_bytes > 0 && quota_used_bytes >= quota_bytes;
    }

    /// Return the active quota exhaustion reason (local configured quota or remote NNTP 502 quota),
    /// dynamically syncing `local_quota_exhausted` to `quota_bytes > 0 && quota_used_bytes >= quota_bytes`.
    pub(super) fn quota_exhaustion_reason(
        &self,
        quota_bytes: u64,
        quota_used_bytes: u64,
    ) -> Option<String> {
        let mut inner = self.inner.lock();
        let local_exceeded = quota_bytes > 0 && quota_used_bytes >= quota_bytes;
        inner.local_quota_exhausted = local_exceeded;
        if local_exceeded {
            return Some("Local server quota exceeded".to_string());
        }
        if inner.remote_quota_exhausted {
            return Some(
                inner
                    .remote_quota_reason
                    .clone()
                    .or_else(|| inner.last_error.clone())
                    .unwrap_or_else(|| "Remote server quota exceeded".to_string()),
            );
        }
        None
    }

    pub(super) fn is_eligible_without_backoff_check(
        &self,
        quota_bytes: u64,
        quota_used_bytes: u64,
    ) -> bool {
        let now = Instant::now();
        let mut inner = self.inner.lock();
        inner.local_quota_exhausted = quota_bytes > 0 && quota_used_bytes >= quota_bytes;
        !inner.is_quota_exhausted() && !inner.is_auth_locked_at(now)
    }

    pub(super) fn is_healthy_at(
        &self,
        quota_bytes: u64,
        quota_used_bytes: u64,
        now: Instant,
    ) -> bool {
        let mut inner = self.inner.lock();
        inner.local_quota_exhausted = quota_bytes > 0 && quota_used_bytes >= quota_bytes;
        if inner.is_quota_exhausted() || inner.is_auth_locked_at(now) {
            return false;
        }
        !inner.backoff_until.is_some_and(|until| now < until)
    }

    /// Check availability while dynamically syncing `local_quota_exhausted` to
    /// `quota_bytes > 0 && quota_used_bytes >= quota_bytes`.
    pub(super) fn check_available_with_quota(
        &self,
        quota_bytes: u64,
        quota_used_bytes: u64,
        now: Instant,
    ) -> bool {
        let mut inner = self.inner.lock();
        let local_exceeded = quota_bytes > 0 && quota_used_bytes >= quota_bytes;
        inner.local_quota_exhausted = local_exceeded;
        if local_exceeded || inner.remote_quota_exhausted || inner.is_auth_locked_at(now) {
            return false;
        }
        !inner.backoff_until.is_some_and(|until| now < until)
    }

    /// Atomically snapshot active connection-limit backoff metadata if the provider is currently
    /// in a future limit-backoff window (and neither quota-exhausted nor auth-locked).
    pub(super) fn active_limit_backoff_snapshot(
        &self,
        quota_bytes: u64,
        quota_used_bytes: u64,
        now: Instant,
    ) -> Option<ActiveLimitBackoff> {
        let mut inner = self.inner.lock();
        inner.local_quota_exhausted = quota_bytes > 0 && quota_used_bytes >= quota_bytes;
        if inner.is_quota_exhausted() || inner.is_auth_locked_at(now) || !inner.in_limit_backoff {
            return None;
        }
        let until = inner.backoff_until?;
        if now >= until {
            return None;
        }
        Some(ActiveLimitBackoff {
            remaining: until.saturating_duration_since(now),
            round: inner.limit_pause_rounds,
            wave_id: inner.limit_wave_id,
            success_epoch: inner.success_epoch,
            reason: inner
                .last_error
                .clone()
                .unwrap_or_else(|| "Waiting for provider retry window".to_string()),
        })
    }

    pub(super) fn allow_backup_auth_probe_for_new_job(&self, now: Instant) {
        let mut inner = self.inner.lock();
        if !inner.auth_failed {
            return;
        }
        if let Some(until) = inner.auth_backoff_until {
            if now >= until || inner.auth_fail_rounds <= 1 {
                inner.auth_backoff_until = None;
                inner.auth_failed = false;
            }
        }
    }

    pub(super) fn clear_backoff_for_server(&self) {
        let mut inner = self.inner.lock();
        inner.backoff_until = None;
        inner.in_limit_backoff = false;
        inner.limit_wave_escalated = false;
        inner.consecutive_failures = 0;
        if inner.auth_backoff_until.is_some() {
            inner.auth_backoff_until = None;
            inner.auth_failed = false;
        }
    }

    pub(super) fn clear_backoff_for_auto_retry(&self) {
        let mut inner = self.inner.lock();
        inner.backoff_until = None;
        inner.in_limit_backoff = false;
        inner.limit_wave_escalated = false;
        inner.consecutive_failures = 0;
    }

    pub(super) fn reset_all_failures(&self) {
        self.inner.lock().reset_failure_fields();
    }

    pub(super) fn reset_quota(&self) {
        let mut inner = self.inner.lock();
        inner.local_quota_exhausted = false;
        inner.remote_quota_exhausted = false;
        inner.remote_quota_reason = None;
        inner.backoff_until = None;
        inner.limit_wave_escalated = false;
    }

    pub(super) fn clear_on_stats_reset(&self) {
        let mut inner = self.inner.lock();
        inner.local_quota_exhausted = false;
        inner.remote_quota_exhausted = false;
        inner.remote_quota_reason = None;
        inner.last_error = None;
    }

    /// Reset failure/backoff/auth counters and bump `success_epoch` only once an actual NNTP
    /// article/stat command response (`222`/`430`/`223`) succeeds on the connection.
    pub(super) fn on_command_success(&self) {
        let mut inner = self.inner.lock();
        inner.reset_failure_fields();
        inner.last_error = None;
        inner.success_epoch += 1;
    }

    pub(super) fn on_article_success(&self) {
        self.on_command_success();
    }

    pub(super) fn on_article_not_found(&self) {
        self.on_command_success();
    }

    pub(super) fn on_connection_limit(
        &self,
        err_msg: String,
        compute_backoff: impl FnOnce(usize) -> Duration,
    ) -> Duration {
        let now = Instant::now();
        let mut inner = self.inner.lock();
        inner.last_error = Some(err_msg);
        inner.in_limit_backoff = true;
        if let Some(until) = inner.backoff_until {
            if now < until {
                // Another concurrent worker already set a future cooldown for this wave.
                return until.saturating_duration_since(now);
            }
        }
        inner.limit_wave_escalated = false;
        inner.consecutive_failures += 1;
        let cooldown = compute_backoff(inner.consecutive_failures);
        inner.backoff_until = Some(now + cooldown);
        cooldown
    }

    fn escalate_inner(
        inner: &mut HealthInner,
        now: Instant,
        cooldown: Duration,
        base: Duration,
        scope: ProviderWaitScope,
        pause_secs_for_cooldown: impl FnOnce(Duration) -> u64,
    ) -> (u64, bool, u64) {
        inner.limit_wave_escalated = true;
        inner.limit_pause_rounds += 1;
        inner.limit_wave_id += 1;
        let round = inner.limit_pause_rounds;
        let wave_id = inner.limit_wave_id;
        let secs = if scope == ProviderWaitScope::JobOnly && round == 1 {
            if base >= Duration::from_secs(1) {
                base.as_secs().clamp(1, MAX_PROVIDER_LIMIT_PAUSE_SECS)
            } else {
                1
            }
        } else {
            let step_base = if base >= Duration::from_secs(1) {
                pause_secs_for_cooldown(cooldown)
            } else {
                1
            };
            let shift = round.saturating_sub(1).min(6) as u32;
            step_base
                .saturating_mul(1u64 << shift)
                .min(MAX_PROVIDER_LIMIT_PAUSE_SECS)
        };
        let manual = round > MAX_AUTO_RETRY_LIMIT_ROUNDS;
        let target_until = now + Duration::from_secs(secs);
        inner.in_limit_backoff = true;
        if inner
            .backoff_until
            .is_none_or(|existing| target_until > existing)
        {
            inner.backoff_until = Some(target_until);
        }
        (secs, manual, wave_id)
    }

    pub(super) fn escalate_limit_pause(
        &self,
        cooldown: Duration,
        base: Duration,
        scope: ProviderWaitScope,
        pause_secs_for_cooldown: impl FnOnce(Duration) -> u64,
    ) -> (u64, bool, u64) {
        let mut inner = self.inner.lock();
        Self::escalate_inner(
            &mut inner,
            Instant::now(),
            cooldown,
            base,
            scope,
            pause_secs_for_cooldown,
        )
    }

    /// Escalate the current connection-limit backoff wave at most once per active backoff window
    /// (used when `FailoverCarryingLimit` articles finish all lower priority tiers with `430`).
    pub(super) fn escalate_limit_pause_if_new_wave(
        &self,
        cooldown: Duration,
        base: Duration,
        scope: ProviderWaitScope,
        pause_secs_for_cooldown: impl FnOnce(Duration) -> u64,
    ) -> (u64, bool, u64) {
        let now = Instant::now();
        let mut inner = self.inner.lock();
        if inner.limit_wave_escalated {
            if let Some(until) = inner.backoff_until {
                if now < until {
                    let rem = until.saturating_duration_since(now);
                    let rem_ceil = rem.as_secs() + u64::from(rem.subsec_nanos() > 0);
                    let secs = rem_ceil.clamp(1, MAX_PROVIDER_LIMIT_PAUSE_SECS);
                    let manual = inner.limit_pause_rounds > MAX_AUTO_RETRY_LIMIT_ROUNDS;
                    return (secs, manual, inner.limit_wave_id);
                }
            }
        }
        Self::escalate_inner(
            &mut inner,
            now,
            cooldown,
            base,
            scope,
            pause_secs_for_cooldown,
        )
    }

    pub(super) fn on_auth_failure(
        &self,
        err_msg: String,
        is_non_pausing_backup: bool,
        auth_backoff_base: Duration,
    ) {
        let now = Instant::now();
        let mut inner = self.inner.lock();
        inner.last_error = Some(err_msg);
        inner.in_limit_backoff = false;
        inner.backoff_until = None;
        if is_non_pausing_backup {
            // Count at most one auth failure round per active cooldown window so concurrent
            // workers failing together on a single transient glitch never inflate rounds.
            let already_in_cooldown = inner.auth_backoff_until.is_some_and(|u| now < u);
            if !already_in_cooldown {
                inner.auth_fail_rounds += 1;
                let round = inner.auth_fail_rounds;
                let mult = 3u32.saturating_pow(round.saturating_sub(1).min(3) as u32);
                let cooldown = auth_backoff_base
                    .saturating_mul(mult)
                    .min(BACKUP_AUTH_BACKOFF_MAX);
                inner.auth_backoff_until = Some(now + cooldown);
            }
        } else {
            inner.auth_backoff_until = None;
        }
        inner.auth_failed = true;
    }

    pub(super) fn on_quota_exceeded(&self, err_msg: String) {
        let mut inner = self.inner.lock();
        inner.remote_quota_exhausted = true;
        inner.remote_quota_reason = Some(err_msg.clone());
        inner.last_error = Some(err_msg);
        inner.consecutive_failures += 1;
    }

    pub(super) fn on_general_error(&self, err_msg: String, is_optional: bool) {
        let mut inner = self.inner.lock();
        inner.last_error = Some(err_msg);
        inner.consecutive_failures += 1;
        if is_optional && inner.consecutive_failures >= 2 {
            // Temporarily skip optional server after repeated failures.
            let cooldown = Duration::from_secs((inner.consecutive_failures as u64 * 5).min(60));
            inner.backoff_until = Some(Instant::now() + cooldown);
        }
    }
}
