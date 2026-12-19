use super::{
    health, safe_nntp_err, ArticleProviderContext, ProviderAuthFailure, ProviderPool,
    ProviderRuntime, ProviderWaitScope, RequiredServerFailure, TemporaryProviderDecision,
    TemporaryProviderUnavailable, CONNECTION_LIMIT_BACKOFF_MAX, DEFAULT_PROVIDER_LIMIT_PAUSE_SECS,
    MAX_AUTO_RETRY_LIMIT_ROUNDS, MAX_PROVIDER_LIMIT_PAUSE_SECS,
};
use crate::protocol::NntpError;
use nzbrush_core::config::{redact_urls_in_text, ServerConfig};
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

impl ProviderPool {
    /// Allow a single fresh authentication probe on a new job for backup/optional providers that
    /// hit only a single transient auth failure in an earlier job. Repeated failures stay in
    /// bounded exponential cooldown to prevent credential lockout.
    pub fn allow_backup_auth_probe_for_new_job(&self) {
        let now = Instant::now();
        let guard = self.providers.lock();
        for p in guard.iter() {
            p.allow_backup_auth_probe_for_new_job(now);
        }
    }

    /// Return human-readable warnings for any enabled backup/optional providers currently
    /// skipped due to an active authentication cooldown window.
    pub fn active_backup_auth_cooldown_warnings(&self) -> Vec<String> {
        self.providers
            .lock()
            .iter()
            .filter_map(|p| p.active_auth_cooldown_warning())
            .collect()
    }

    /// Returns `true` if `provider` is configured as optional or has strictly lower priority
    /// (higher numeric priority value) than at least one other enabled provider.
    pub(super) fn is_backup_priority_provider(&self, provider: &ProviderRuntime) -> bool {
        let cfg = provider.config_snapshot();
        if cfg.optional {
            return true;
        }
        self.min_enabled_priority()
            .is_some_and(|min| cfg.priority > min)
    }

    /// Returns `true` if `provider` is configured as optional or has strictly lower priority than
    /// at least one other enabled provider matching `post_date` retention.
    pub(super) fn is_backup_priority_provider_for_date(
        &self,
        provider: &ProviderRuntime,
        post_date: Option<i64>,
    ) -> bool {
        let cfg = provider.config_snapshot();
        if cfg.optional {
            return true;
        }
        let empty = HashSet::new();
        self.min_enabled_priority_for_date(post_date, &empty)
            .is_some_and(|min| cfg.priority > min)
    }

    fn min_enabled_priority(&self) -> Option<u8> {
        self.providers
            .lock()
            .iter()
            .map(|p| p.config_snapshot())
            .filter(|c| c.enabled)
            .map(|c| c.priority)
            .min()
    }

    pub(super) fn min_enabled_priority_for_date(
        &self,
        post_date: Option<i64>,
        excluded_servers: &HashSet<String>,
    ) -> Option<u8> {
        self.providers
            .lock()
            .iter()
            .map(|p| p.config_snapshot())
            .filter(|c| {
                c.enabled
                    && !excluded_servers.contains(&c.name)
                    && ProviderRuntime::retention_matches(c.retention_days, post_date)
            })
            .map(|c| c.priority)
            .min()
    }

    pub(super) fn has_non_optional_enabled_for_date(
        &self,
        post_date: Option<i64>,
        excluded_servers: &HashSet<String>,
    ) -> bool {
        self.providers
            .lock()
            .iter()
            .map(|p| p.config_snapshot())
            .any(|c| {
                c.enabled
                    && !c.optional
                    && !excluded_servers.contains(&c.name)
                    && ProviderRuntime::retention_matches(c.retention_days, post_date)
            })
    }

    /// Returns `true` when `post_date` is older than **every** enabled server's configured
    /// `retention_days` (0 matching servers) while at least one enabled non-excluded server exists
    /// (e.g. an obfuscated NZB `<file date="946684800">` stamped with a bogus epoch/2000 date).
    pub(super) fn is_bogus_unmatched_post_date(
        &self,
        post_date: Option<i64>,
        stream_excluded: &HashSet<String>,
        corrupt_excluded: &HashSet<String>,
    ) -> bool {
        let Some(_) = post_date else {
            return false;
        };
        let guard = self.providers.lock();
        let mut has_enabled_non_corrupt = false;
        for p in guard.iter() {
            let cfg = p.config_snapshot();
            if !cfg.enabled || stream_excluded.contains(&cfg.name) {
                continue;
            }
            if ProviderRuntime::retention_matches(cfg.retention_days, post_date) {
                return false;
            }
            if !corrupt_excluded.contains(&cfg.name) {
                has_enabled_non_corrupt = true;
            }
        }
        has_enabled_non_corrupt
    }

    /// Returns `true` if another provider in the pool is genuinely eligible to serve an article
    /// with the given `post_date` and `excluded_servers` (distinct from merely being `enabled`
    /// in config: respects retention, exclusions, quota exhaustion, and permanent auth locks).
    pub(super) fn has_other_eligible_provider_for_article(
        &self,
        exclude_name: &str,
        post_date: Option<i64>,
        excluded_servers: &HashSet<String>,
    ) -> bool {
        self.providers.lock().iter().any(|p| {
            p.is_eligible_for_article_other_than(exclude_name, post_date, excluded_servers)
        })
    }

    /// Returns `true` if at least one enabled, retention-matching provider exists whose name
    /// is not in `excluded_servers` (regardless of active backoff or auth lock so callers can
    /// still surface temporary provider limits/auth failures through the stream).
    pub fn has_configured_provider_excluding(
        &self,
        post_date: Option<i64>,
        excluded_servers: &[String],
    ) -> bool {
        self.providers.lock().iter().any(|p| {
            let cfg = p.config_snapshot();
            cfg.enabled
                && ProviderRuntime::retention_matches(cfg.retention_days, post_date)
                && !excluded_servers.iter().any(|ex| ex == &cfg.name)
        })
    }

    /// Returns `true` if another enabled provider in the pool is currently healthy and able to
    /// serve unrelated jobs (e.g. a healthy primary while a backup provider backs off).
    fn has_other_healthy_enabled_provider(&self, exclude_name: &str) -> bool {
        let now = Instant::now();
        self.providers
            .lock()
            .iter()
            .any(|p| p.is_healthy_enabled_other_than(exclude_name, now))
    }

    pub(super) fn wait_scope_for_provider(
        &self,
        provider: &ProviderRuntime,
        is_required: bool,
    ) -> ProviderWaitScope {
        if is_required {
            return ProviderWaitScope::GlobalQueue;
        }
        let srv_name = provider.name();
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
            .find(|p| p.matches_name(server_name))
            .cloned();
        if let Some(p) = provider {
            let is_required = p.config_snapshot().required;
            self.wait_scope_for_provider(&p, is_required)
        } else {
            ProviderWaitScope::GlobalQueue
        }
    }

    /// Single source of truth deciding how to handle a temporary provider failure
    /// (`ConnectionLimit` or `TemporaryAuthUnavailable`) across batch, static stream, dynamic
    /// stream, and PAR2 recovery fetches.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn decide_temporary_provider_failure(
        &self,
        provider: &ProviderRuntime,
        is_required: bool,
        is_optional: bool,
        has_failover: bool,
        had_earlier_eligible_attempt: bool,
        post_date: Option<i64>,
        excluded_servers: &HashSet<String>,
    ) -> TemporaryProviderDecision {
        let srv_name = provider.name();
        let has_other_eligible = had_earlier_eligible_attempt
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

    pub(super) fn should_skip_connect_limit_backoff(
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

    pub(super) fn apply_optional_temporary_skip(
        &self,
        provider: &ProviderRuntime,
        err: &NntpError,
    ) -> String {
        let srv_name = provider.name();
        let safe_reason = safe_nntp_err(err);
        if matches!(err, NntpError::TemporaryAuthUnavailable(_)) {
            self.record_auth_failure(provider, err, true);
            tracing::warn!(
                component = "nntp",
                server = %srv_name,
                reason = %safe_reason,
                "Optional provider temporarily skipped due to auth service outage"
            );
            format!(
                "Optional provider '{}' authentication service temporarily unavailable: {}",
                srv_name, err
            )
        } else {
            let cooldown = self.apply_connection_limit_backoff(provider, err);
            tracing::warn!(
                component = "nntp",
                server = %srv_name,
                backoff_secs = cooldown.as_secs(),
                reason = %safe_reason,
                "Optional provider temporarily skipped due to connection/rate limit"
            );
            format!(
                "Optional provider '{}' temporarily skipped: {}",
                srv_name, err
            )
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
            .find(|p| p.matches_name(server_name))
            .map(|p| p.success_epoch())
            .unwrap_or(0)
    }

    /// Return the exact active `backoff_until` instant for a named provider if still in the future,
    /// so all jobs deferred on the same provider backoff wave align to the exact same wake instant.
    pub fn provider_backoff_until(&self, server_name: &str) -> Option<Instant> {
        let now = Instant::now();
        self.providers
            .lock()
            .iter()
            .find(|p| p.matches_name(server_name))
            .and_then(|p| p.active_backoff_until(now))
    }

    /// Clear temporary backoff state for a single named provider so a per-job deferred retry can
    /// probe it again while leaving other providers' active backoffs untouched.
    pub fn clear_provider_backoff_for_server(&self, server_name: &str) {
        let guard = self.providers.lock();
        for p in guard.iter() {
            if p.matches_name(server_name) {
                let was_blocked = p.remaining_backoff().is_some()
                    || p.is_auth_locked()
                    || p.needs_serialized_probe();
                p.clear_backoff_for_server();
                if was_blocked {
                    tracing::debug!(
                        component = "nntp",
                        server = %server_name,
                        success_epoch = p.success_epoch(),
                        trigger = "per_server_retry",
                        "Provider backoff cleared"
                    );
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
            let was_blocked = p.remaining_backoff().is_some() || p.needs_serialized_probe();
            p.clear_backoff_for_auto_retry();
            if was_blocked {
                tracing::debug!(
                    component = "nntp",
                    server = %p.name(),
                    success_epoch = p.success_epoch(),
                    trigger = "auto_retry",
                    "Provider backoff cleared for automatic retry"
                );
            }
        }
    }

    /// Fully reset temporary backoff timers, escalation rounds, remote quota exhaustion, and
    /// credential-failure locks across all providers (called on explicit user resume or config reload).
    pub fn reset_provider_failures_on_manual_resume(&self) {
        let guard = self.providers.lock();
        for p in guard.iter() {
            let was_blocked = p.remaining_backoff().is_some()
                || p.is_auth_locked()
                || p.needs_serialized_probe()
                || p.is_remote_quota_exhausted();
            p.reset_all_failures();
            if was_blocked {
                tracing::debug!(
                    component = "nntp",
                    server = %p.name(),
                    success_epoch = p.success_epoch(),
                    trigger = "manual_resume",
                    "Provider failure and backoff state reset"
                );
            }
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

    pub(super) fn pause_secs_for_cooldown(&self, cooldown: Duration) -> u64 {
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
    pub(super) fn next_escalated_pause_for_provider(
        &self,
        provider: &ProviderRuntime,
        cooldown: Duration,
        scope: ProviderWaitScope,
    ) -> (u64, bool, u64) {
        let srv_name = provider.name();
        let base = *self.connection_limit_backoff_base.lock();
        let (secs, manual, wave_id) = provider
            .escalate_limit_pause(cooldown, base, scope, |d| self.pause_secs_for_cooldown(d));
        let reason = provider
            .active_limit_backoff_snapshot(Instant::now())
            .map(|s| redact_urls_in_text(&s.reason))
            .unwrap_or_default();
        tracing::warn!(
            component = "nntp",
            server = %srv_name,
            backoff_secs = secs,
            scope = ?scope,
            manual_resume_required = manual,
            wave_id,
            reason = %reason,
            "Provider temporary limit backoff escalated"
        );
        (secs, manual, wave_id)
    }

    /// Escalate a carried `FailoverCarryingLimit` unavailability record once all lower priority
    /// tiers finish with `430` (at most once per active backoff wave on that provider).
    pub(super) fn escalate_carried_limit_unavailable(
        &self,
        mut tu: TemporaryProviderUnavailable,
    ) -> TemporaryProviderUnavailable {
        if tu.single_retry_only {
            return tu;
        }
        let provider = self
            .providers
            .lock()
            .iter()
            .find(|p| p.matches_name(&tu.server_name))
            .cloned();
        if let Some(p) = provider {
            let base = *self.connection_limit_backoff_base.lock();
            let cooldown = p.remaining_backoff().unwrap_or(base);
            let (secs, manual, wave_id) =
                p.escalate_limit_pause_if_new_wave(cooldown, base, tu.scope, |d| {
                    self.pause_secs_for_cooldown(d)
                });
            tu.retry_after_secs = secs;
            tu.manual_resume_required = manual;
            tu.wave_id = wave_id;
        }
        tu
    }

    /// Peek or compute the next escalated pause parameters for a named provider (used as
    /// fallback by engine error paths so pause duration is never hardcoded).
    pub fn next_escalated_pause_for_server_name(&self, server_name: &str) -> (u64, bool, u64) {
        let provider = self
            .providers
            .lock()
            .iter()
            .find(|p| p.matches_name(server_name))
            .cloned();
        if let Some(p) = provider {
            let cooldown = p
                .remaining_backoff()
                .unwrap_or_else(|| *self.connection_limit_backoff_base.lock());
            let is_required = p.config_snapshot().required;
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

    pub(super) fn apply_connection_limit_backoff(
        &self,
        provider: &ProviderRuntime,
        err: &NntpError,
    ) -> Duration {
        let srv_name = provider.name();
        let already_active = provider.remaining_backoff().is_some();
        let cooldown = provider.on_connection_limit(err.to_string(), |fails| {
            self.compute_connection_limit_backoff(fails)
        });
        if !already_active {
            let is_required = provider.config_snapshot().required;
            let scope = self.wait_scope_for_provider(provider, is_required);
            tracing::warn!(
                component = "nntp",
                server = %srv_name,
                backoff_secs = cooldown.as_secs(),
                backoff_ms = cooldown.as_millis() as u64,
                scope = ?scope,
                manual_resume_required = false,
                reason = %safe_nntp_err(err),
                "Provider connection/rate limit backoff activated"
            );
        }
        cooldown
    }

    pub(super) fn temporary_unavailable_from_backoff(
        &self,
        post_date: Option<i64>,
        excluded_servers: &HashSet<String>,
        only_higher_priority_than: Option<u8>,
        include_optional: bool,
    ) -> Option<TemporaryProviderUnavailable> {
        let now = Instant::now();
        let providers = self.providers.lock().clone();
        let mut best: Option<(
            Arc<ProviderRuntime>,
            String,
            bool,
            health::ActiveLimitBackoff,
        )> = None;
        for p in providers {
            let cfg = p.config_snapshot();
            if !cfg.enabled
                || (cfg.optional && !include_optional)
                || excluded_servers.contains(&cfg.name)
                || !ProviderRuntime::retention_matches(cfg.retention_days, post_date)
            {
                continue;
            }
            if let Some(max_prio) = only_higher_priority_than {
                if cfg.priority > max_prio {
                    continue;
                }
            }
            let Some(snap) = p.active_limit_backoff_snapshot(now) else {
                continue;
            };
            if best
                .as_ref()
                .is_none_or(|(_, _, _, b)| snap.remaining < b.remaining)
            {
                best = Some((p, cfg.name, cfg.required, snap));
            }
        }
        best.map(|(p, server_name, is_required, snap)| {
            let scope = self.wait_scope_for_provider(&p, is_required);
            let secs = if snap.wave_id > 0 {
                // `backoff_until` already encodes the escalated wave expiry; round up to whole
                // seconds so no waiter wakes before the shared wave window ends.
                let rem_ceil =
                    snap.remaining.as_secs() + u64::from(snap.remaining.subsec_nanos() > 0);
                rem_ceil.clamp(1, MAX_PROVIDER_LIMIT_PAUSE_SECS)
            } else {
                let base = *self.connection_limit_backoff_base.lock();
                if scope == ProviderWaitScope::JobOnly && snap.round == 0 {
                    if base >= Duration::from_secs(1) {
                        base.as_secs().clamp(1, MAX_PROVIDER_LIMIT_PAUSE_SECS)
                    } else {
                        1
                    }
                } else {
                    let step_base = if base >= Duration::from_secs(1) {
                        self.pause_secs_for_cooldown(snap.remaining)
                    } else {
                        1
                    };
                    let shift = snap.round.min(6) as u32;
                    step_base
                        .saturating_mul(1u64 << shift)
                        .min(MAX_PROVIDER_LIMIT_PAUSE_SECS)
                }
            };
            TemporaryProviderUnavailable {
                server_name,
                reason: snap.reason,
                retry_after_secs: if self.no_penalties.load(Ordering::Acquire) {
                    secs.min(60)
                } else {
                    secs
                },
                manual_resume_required: scope == ProviderWaitScope::GlobalQueue
                    && snap.round > MAX_AUTO_RETRY_LIMIT_ROUNDS,
                scope,
                wave_id: snap.wave_id,
                from_active_backoff: true,
                success_epoch_at_failure: snap.success_epoch,
                single_retry_only: false,
            }
        })
    }

    /// If any enabled `required` provider matching `post_date` retention (and not in
    /// `excluded_servers`) is already unavailable due to quota exhaustion or auth lock,
    /// return its [`RequiredServerFailure`] so callers immediately stop without touching
    /// backup/fill providers.
    pub(super) fn required_provider_unavailable(
        &self,
        post_date: Option<i64>,
        excluded_servers: &HashSet<String>,
    ) -> Option<RequiredServerFailure> {
        let guard = self.providers.lock();
        if guard
            .iter()
            .all(|p| !p.is_enabled_required() || p.is_fast_clean_healthy())
        {
            return None;
        }
        let mut best: Option<(u8, String, String)> = None;
        for p in guard.iter() {
            if !p.is_enabled_required() {
                continue;
            }
            if let Some((prio, name, reason)) =
                p.required_unavailable_info(post_date, excluded_servers)
            {
                if best.as_ref().is_none_or(|(bp, _, _)| prio < *bp) {
                    best = Some((prio, name, reason));
                }
            }
        }
        best.map(|(_, server_name, reason)| RequiredServerFailure {
            server_name,
            reason,
        })
    }

    /// If any enabled `required` provider matching `post_date` retention (and not in
    /// `excluded_servers`) is currently in active connection-limit / temporary-auth backoff,
    /// return its [`TemporaryProviderUnavailable`] (`GlobalQueue`) so callers defer immediately
    /// without falling through to lower-priority backup/fill providers.
    pub(super) fn required_provider_in_backoff(
        &self,
        post_date: Option<i64>,
        excluded_servers: &HashSet<String>,
    ) -> Option<TemporaryProviderUnavailable> {
        let guard = self.providers.lock();
        if guard
            .iter()
            .all(|p| !p.is_enabled_required() || p.is_fast_clean_healthy())
        {
            return None;
        }
        let now = Instant::now();
        let mut best: Option<(u8, String, health::ActiveLimitBackoff)> = None;
        for p in guard.iter() {
            if !p.is_enabled_required() {
                continue;
            }
            if let Some((prio, name, snap)) =
                p.required_backoff_info(post_date, excluded_servers, now)
            {
                if best.as_ref().is_none_or(|(bp, _, _)| prio < *bp) {
                    best = Some((prio, name, snap));
                }
            }
        }
        best.map(|(_, server_name, snap)| TemporaryProviderUnavailable {
            server_name,
            reason: snap.reason,
            retry_after_secs: self.pause_secs_for_cooldown(snap.remaining),
            manual_resume_required: snap.round > MAX_AUTO_RETRY_LIMIT_ROUNDS,
            scope: ProviderWaitScope::GlobalQueue,
            wave_id: snap.wave_id,
            from_active_backoff: true,
            success_epoch_at_failure: snap.success_epoch,
            single_retry_only: false,
        })
    }

    pub(super) fn auth_failure_from_disabled_providers(
        &self,
        post_date: Option<i64>,
        excluded_servers: &HashSet<String>,
        first_live_priority: Option<u8>,
    ) -> Option<ProviderAuthFailure> {
        let providers = self.providers.lock().clone();
        let mut best: Option<(u8, String, String)> = None;
        let min_prio_for_date = self.min_enabled_priority_for_date(post_date, excluded_servers);
        for p in providers {
            let cfg = p.config_snapshot();
            if !cfg.enabled
                || cfg.optional
                || excluded_servers.contains(&cfg.name)
                || !ProviderRuntime::retention_matches(cfg.retention_days, post_date)
            {
                continue;
            }
            let Some(reason) = p.auth_lock_reason() else {
                continue;
            };
            if let Some(live_prio) = first_live_priority {
                // A healthy top-eligible tier can only report its own miss. Preserve credential
                // failures on its peers even if STAT already locked those accounts.
                if cfg.priority >= live_prio && Some(cfg.priority) != min_prio_for_date {
                    continue;
                }
            }
            if best.as_ref().is_none_or(|(bp, _, _)| cfg.priority < *bp) {
                best = Some((cfg.priority, cfg.name, reason));
            }
        }
        best.map(|(_, server_name, reason)| ProviderAuthFailure {
            server_name,
            reason,
        })
    }

    pub(super) fn record_auth_failure(
        &self,
        provider: &ProviderRuntime,
        err: &NntpError,
        is_non_pausing_backup: bool,
    ) {
        let srv_name = provider.name();
        let base = *self.auth_retry_backoff_base.lock();
        provider.on_auth_failure(err.to_string(), is_non_pausing_backup, base);
        tracing::warn!(
            component = "nntp",
            server = %srv_name,
            backup_or_optional = is_non_pausing_backup,
            auth_fail_rounds = provider.auth_fail_rounds(),
            auth_locked = provider.is_auth_locked(),
            reason = %safe_nntp_err(err),
            "Provider authentication failure recorded"
        );
    }

    pub(super) fn record_provider_error(
        &self,
        provider: &ProviderRuntime,
        err: &NntpError,
        is_optional: bool,
        _g_idx: usize,
        quota_alerts: &mut Vec<String>,
    ) {
        if matches!(err, NntpError::AuthFailed(_)) {
            let is_backup = self.is_backup_priority_provider(provider);
            self.record_auth_failure(provider, err, is_backup);
            return;
        }

        if matches!(err, NntpError::QuotaExceeded(_)) {
            provider.on_quota_exceeded(err.to_string());
            let name = provider.name();
            tracing::warn!(
                component = "nntp",
                server = %name,
                reason = %safe_nntp_err(err),
                "Provider quota exceeded"
            );
            if !quota_alerts.contains(&name) {
                quota_alerts.push(name);
            }
            return;
        }

        let had_backoff = provider.remaining_backoff().is_some();
        provider.on_general_error(err.to_string(), is_optional);
        if !had_backoff {
            if let Some(rem) = provider.remaining_backoff() {
                tracing::warn!(
                    component = "nntp",
                    server = %provider.name(),
                    backoff_secs = rem.as_secs(),
                    optional = is_optional,
                    reason = %safe_nntp_err(err),
                    "Provider circuit-breaker backoff activated after repeated errors"
                );
            }
        }
    }
}
