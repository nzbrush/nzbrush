use super::health::{ActiveLimitBackoff, ProviderHealth};
use super::slots::{ConnSlots, ConnectInFlightGuard, HighPriorityGuard};
use super::stats::ProviderStats;
use super::ProviderWaitScope;
use crate::client::NntpConnection;
use jiff::Timestamp;
use nzbrush_core::config::ServerConfig;
use nzbrush_core::state::ServerStatsRecord;
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::OwnedSemaphorePermit;

#[cfg(test)]
pub(super) struct HpPreemptTestHook {
    hit_flag: std::sync::atomic::AtomicBool,
    hit_notify: tokio::sync::Notify,
    release_flag: std::sync::atomic::AtomicBool,
    release_notify: tokio::sync::Notify,
}

#[cfg(test)]
impl HpPreemptTestHook {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            hit_flag: std::sync::atomic::AtomicBool::new(false),
            hit_notify: tokio::sync::Notify::new(),
            release_flag: std::sync::atomic::AtomicBool::new(false),
            release_notify: tokio::sync::Notify::new(),
        })
    }

    pub(super) async fn wait_hit(&self) {
        loop {
            let notified = self.hit_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.hit_flag.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }

    pub(super) fn release(&self) {
        self.release_flag
            .store(true, std::sync::atomic::Ordering::Release);
        self.release_notify.notify_waiters();
    }

    pub(super) async fn on_preempt_fired(&self) {
        if self
            .hit_flag
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return;
        }
        self.hit_notify.notify_waiters();
        loop {
            let notified = self.release_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.release_flag.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }
}

/// Live runtime state for one configured NNTP provider, composing its configuration,
/// health/backoff state machine, traffic statistics, and connection slots.
pub struct ProviderRuntime {
    config: Mutex<ServerConfig>,
    health: ProviderHealth,
    stats: ProviderStats,
    slots: Arc<ConnSlots>,
    #[cfg(test)]
    hp_preempt_hook: Mutex<Option<Arc<HpPreemptTestHook>>>,
}

impl ProviderRuntime {
    pub(super) fn new(cfg: ServerConfig, initial_stats: Option<&ServerStatsRecord>) -> Self {
        let max_conns = cfg.connections.max(1);
        let quota_bytes = cfg.quota_bytes;
        let stats = ProviderStats::new(initial_stats);
        let health = ProviderHealth::new(initial_stats.and_then(|s| s.last_error.clone()));
        health.refresh_local_quota(quota_bytes, stats.quota_bytes_used());
        Self {
            config: Mutex::new(cfg),
            health,
            stats,
            slots: Arc::new(ConnSlots::new(max_conns)),
            #[cfg(test)]
            hp_preempt_hook: Mutex::new(None),
        }
    }

    // ── Configuration ──────────────────────────────────────────────────────────

    pub(super) fn config_snapshot(&self) -> ServerConfig {
        self.config.lock().clone()
    }

    pub(super) fn name(&self) -> String {
        self.config.lock().name.clone()
    }

    pub(super) fn matches_name(&self, name: &str) -> bool {
        self.config.lock().name == name
    }

    pub(super) fn replace_config_and_reset(&self, cfg: ServerConfig) {
        let new_max = cfg.connections.max(1);
        let new_quota_bytes = cfg.quota_bytes;
        *self.config.lock() = cfg;
        self.slots.bump_generation();
        drop(self.slots.drain_idle());
        self.slots.set_max_conns(new_max);
        self.health.reset_all_failures();
        self.health
            .refresh_local_quota(new_quota_bytes, self.stats.quota_bytes_used());
    }

    pub(super) fn on_proxy_config_changed(&self) {
        self.slots.bump_generation();
        drop(self.slots.drain_idle());
        self.health.reset_all_failures();
    }

    pub(super) fn set_enabled_if_name(&self, name: &str, enabled: bool) -> bool {
        let mut cfg = self.config.lock();
        if cfg.name != name {
            return false;
        }
        cfg.enabled = enabled;
        drop(cfg);
        if enabled {
            self.health.reset_all_failures();
        } else {
            self.slots.bump_generation();
            drop(self.slots.drain_idle());
        }
        true
    }

    pub(super) fn pipeline_depth(&self, default_depth: usize) -> usize {
        self.config
            .lock()
            .articles_per_request
            .unwrap_or(default_depth)
            .max(1)
    }

    pub(super) fn retention_matches(retention_days: u32, post_date: Option<i64>) -> bool {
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

    // ── Health & availability ──────────────────────────────────────────────────

    pub fn remaining_backoff(&self) -> Option<Duration> {
        self.health.remaining_backoff()
    }

    pub(super) fn active_backoff_until(&self, now: Instant) -> Option<Instant> {
        self.health.active_backoff_until(now)
    }

    pub fn is_auth_locked(&self) -> bool {
        self.health.is_auth_locked()
    }

    pub(super) fn auth_lock_reason(&self) -> Option<String> {
        self.health.auth_lock_reason()
    }

    pub(super) fn is_remote_quota_exhausted(&self) -> bool {
        self.health.is_remote_quota_exhausted()
    }

    pub(super) fn required_unavailable_reason(&self, post_date: Option<i64>) -> Option<String> {
        let (enabled, required, quota_bytes, retention_days) = {
            let cfg = self.config.lock();
            (cfg.enabled, cfg.required, cfg.quota_bytes, cfg.retention_days)
        };
        if !enabled || !required || !Self::retention_matches(retention_days, post_date) {
            return None;
        }
        if let Some(reason) = self
            .health
            .quota_exhaustion_reason(quota_bytes, self.stats.quota_bytes_used())
        {
            return Some(reason);
        }
        self.health.auth_lock_reason()
    }

    pub(super) fn required_unavailable_info(
        &self,
        post_date: Option<i64>,
        excluded_servers: &std::collections::HashSet<String>,
    ) -> Option<(u8, String, String)> {
        let (priority, name) = {
            let cfg = self.config.lock();
            if !cfg.enabled || !cfg.required || excluded_servers.contains(&cfg.name) {
                return None;
            }
            (cfg.priority, cfg.name.clone())
        };
        let reason = self.required_unavailable_reason(post_date)?;
        Some((priority, name, reason))
    }

    pub(super) fn required_backoff_info(
        &self,
        post_date: Option<i64>,
        excluded_servers: &std::collections::HashSet<String>,
        now: Instant,
    ) -> Option<(u8, String, ActiveLimitBackoff)> {
        let (priority, name, retention_days) = {
            let cfg = self.config.lock();
            if !cfg.enabled || !cfg.required || excluded_servers.contains(&cfg.name) {
                return None;
            }
            (cfg.priority, cfg.name.clone(), cfg.retention_days)
        };
        if !Self::retention_matches(retention_days, post_date) {
            return None;
        }
        let snap = self.active_limit_backoff_snapshot(now)?;
        Some((priority, name, snap))
    }

    pub(super) fn active_auth_cooldown_warning(&self) -> Option<String> {
        let (enabled, name) = {
            let cfg = self.config.lock();
            (cfg.enabled, cfg.name.clone())
        };
        if !enabled {
            return None;
        }
        let reason = self.health.active_auth_cooldown_reason()?;
        Some(format!(
            "Provider '{name}' skipped during authentication cooldown: {reason}"
        ))
    }

    pub(super) fn success_epoch(&self) -> u64 {
        self.health.success_epoch()
    }

    pub(super) fn auth_fail_rounds(&self) -> usize {
        self.health.auth_fail_rounds()
    }

    pub(super) fn needs_serialized_probe(&self) -> bool {
        self.health.needs_serialized_probe()
    }

    pub(super) fn is_eligible_for_article_other_than(
        &self,
        exclude_name: &str,
        post_date: Option<i64>,
        excluded_servers: &std::collections::HashSet<String>,
    ) -> bool {
        let (name, enabled, retention_days, quota_bytes) = {
            let cfg = self.config.lock();
            (
                cfg.name.clone(),
                cfg.enabled,
                cfg.retention_days,
                cfg.quota_bytes,
            )
        };
        enabled
            && name != exclude_name
            && !excluded_servers.contains(&name)
            && self
                .health
                .is_eligible_without_backoff_check(quota_bytes, self.stats.quota_bytes_used())
            && Self::retention_matches(retention_days, post_date)
    }

    pub(super) fn is_healthy_enabled_other_than(&self, exclude_name: &str, now: Instant) -> bool {
        let (name, enabled, quota_bytes) = {
            let cfg = self.config.lock();
            (cfg.name.clone(), cfg.enabled, cfg.quota_bytes)
        };
        enabled
            && name != exclude_name
            && self
                .health
                .is_healthy_at(quota_bytes, self.stats.quota_bytes_used(), now)
    }

    pub fn is_available(&self, post_date: Option<i64>) -> bool {
        let (enabled, quota_bytes, retention_days) = {
            let cfg = self.config.lock();
            (cfg.enabled, cfg.quota_bytes, cfg.retention_days)
        };
        if !enabled {
            return false;
        }
        if !self.health.check_available_with_quota(
            quota_bytes,
            self.stats.quota_bytes_used(),
            Instant::now(),
        ) {
            return false;
        }
        Self::retention_matches(retention_days, post_date)
    }

    pub(super) fn active_limit_backoff_snapshot(&self, now: Instant) -> Option<ActiveLimitBackoff> {
        let quota_bytes = self.config.lock().quota_bytes;
        self.health
            .active_limit_backoff_snapshot(quota_bytes, self.stats.quota_bytes_used(), now)
    }

    pub(super) fn allow_backup_auth_probe_for_new_job(&self, now: Instant) {
        self.health.allow_backup_auth_probe_for_new_job(now);
    }

    pub(super) fn clear_backoff_for_server(&self) {
        self.health.clear_backoff_for_server();
    }

    pub(super) fn clear_backoff_for_auto_retry(&self) {
        self.health.clear_backoff_for_auto_retry();
    }

    pub(super) fn reset_all_failures(&self) {
        self.health.reset_all_failures();
    }

    pub(super) fn reset_quota(&self) {
        self.stats.reset_quota_baseline();
        self.health.reset_quota();
    }

    pub(super) fn on_connect_success(&self) {
        self.slots.record_conn_opened();
    }

    pub(super) fn on_command_success(&self) {
        self.health.on_command_success();
    }

    pub(super) fn on_article_success(&self, bytes: u64, ts: Timestamp) {
        self.stats.record_article_success();
        self.stats.record_bytes_at(bytes, ts);
        self.health.on_article_success();
    }

    pub(super) fn on_article_not_found(&self) {
        self.stats.record_article_failed();
        self.health.on_article_not_found();
    }

    pub(super) fn on_article_tried(&self) {
        self.stats.record_article_tried();
    }

    pub(super) fn on_article_failed(&self) {
        self.stats.record_article_failed();
    }

    pub(super) fn on_connection_limit(
        &self,
        err_msg: String,
        compute_backoff: impl FnOnce(usize) -> Duration,
    ) -> Duration {
        self.health.on_connection_limit(err_msg, compute_backoff)
    }

    pub(super) fn escalate_limit_pause(
        &self,
        cooldown: Duration,
        base: Duration,
        scope: ProviderWaitScope,
        pause_secs_for_cooldown: impl FnOnce(Duration) -> u64,
    ) -> (u64, bool, u64) {
        self.health
            .escalate_limit_pause(cooldown, base, scope, pause_secs_for_cooldown)
    }

    pub(super) fn escalate_limit_pause_if_new_wave(
        &self,
        cooldown: Duration,
        base: Duration,
        scope: ProviderWaitScope,
        pause_secs_for_cooldown: impl FnOnce(Duration) -> u64,
    ) -> (u64, bool, u64) {
        self.health
            .escalate_limit_pause_if_new_wave(cooldown, base, scope, pause_secs_for_cooldown)
    }

    pub(super) fn on_auth_failure(
        &self,
        err_msg: String,
        is_non_pausing_backup: bool,
        auth_backoff_base: Duration,
    ) {
        self.health
            .on_auth_failure(err_msg, is_non_pausing_backup, auth_backoff_base);
    }

    pub(super) fn on_quota_exceeded(&self, err_msg: String) {
        self.health.on_quota_exceeded(err_msg);
    }

    pub(super) fn on_general_error(&self, err_msg: String, is_optional: bool) {
        self.health.on_general_error(err_msg, is_optional);
    }

    // ── Traffic stats ──────────────────────────────────────────────────────────

    /// Record downloaded bytes against cumulative total and rolling local-time day/week/month buckets.
    pub fn record_bytes_at(&self, bytes: u64, ts: Timestamp) {
        self.stats.record_bytes_at(bytes, ts);
    }

    /// Current rolling 5-second throughput in bytes/sec for this provider.
    pub fn current_bps(&self) -> u64 {
        self.stats.current_bps()
    }

    pub fn reset_stats(&self, scope: &str) {
        if self.stats.reset(scope) {
            self.health.clear_on_stats_reset();
        }
    }

    pub fn snapshot_stats(&self) -> ServerStatsRecord {
        self.snapshot_stats_at(Timestamp::now())
    }

    pub fn snapshot_stats_at(&self, ts: Timestamp) -> ServerStatsRecord {
        let name = self.name();
        let last_error = self.health.last_error();
        self.stats.snapshot_at(name, last_error, ts)
    }

    // ── Connection slots & preemption ──────────────────────────────────────────

    pub(super) fn conn_generation(&self) -> u64 {
        self.slots.generation()
    }

    pub fn has_idle_capacity(&self) -> bool {
        self.slots.has_idle_capacity()
    }

    pub(super) async fn acquire_permit(&self) -> Option<OwnedSemaphorePermit> {
        self.slots.acquire_permit().await
    }

    pub(super) fn pop_idle_conn(&self) -> Option<NntpConnection> {
        self.slots.pop_idle()
    }

    pub(super) fn push_idle_conn(&self, conn: NntpConnection) {
        self.slots.push_idle(conn);
    }

    pub(super) fn drain_idle_conns(&self) -> Vec<NntpConnection> {
        self.slots.drain_idle()
    }

    pub(super) fn active_conn_count(&self) -> usize {
        self.slots.active_count()
    }

    pub(super) fn runtime_metrics(&self) -> (String, (usize, usize, u64)) {
        (
            self.name(),
            (
                self.slots.active_count(),
                self.slots.idle_count(),
                self.stats.current_bps(),
            ),
        )
    }

    pub(super) fn record_conn_closed(&self) {
        self.slots.record_conn_closed();
    }

    pub(super) fn begin_connect(&self) -> ConnectInFlightGuard<'_> {
        self.slots.begin_connect()
    }

    pub(super) fn has_active_or_connecting(&self) -> bool {
        self.slots.has_active_or_connecting()
    }

    #[inline]
    pub(super) fn has_high_priority_waiters(&self) -> bool {
        self.slots.has_high_priority_waiters()
    }

    pub(super) async fn wait_high_priority_start(&self) {
        self.slots.wait_high_priority_start().await;
    }

    pub(super) async fn wait_high_priority_done(&self) {
        self.slots.wait_high_priority_done().await;
    }

    pub(super) fn enter_high_priority(&self) -> HighPriorityGuard {
        self.slots.enter_high_priority()
    }

    #[cfg(test)]
    pub(super) fn set_hp_preempt_hook(&self, hook: Option<Arc<HpPreemptTestHook>>) {
        *self.hp_preempt_hook.lock() = hook;
    }

    #[cfg(test)]
    pub(super) async fn notify_test_hp_preempt_fired(&self) {
        let hook = { self.hp_preempt_hook.lock().clone() };
        if let Some(hook) = hook {
            hook.on_preempt_fired().await;
        }
    }

    pub(super) async fn with_limit_probe<F, Fut, T>(&self, f: F) -> T
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = T>,
    {
        self.slots.with_limit_probe(f).await
    }
}
