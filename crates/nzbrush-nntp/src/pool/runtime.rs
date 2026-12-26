use super::adaptive_depth::{
    ActiveWorkerConnTelemetry, AdaptivePipelineController, PoolPipelineTelemetry,
};
use super::health::{ActiveLimitBackoff, ProviderHealth};
use super::slots::{ConnSlots, ConnectInFlightGuard, HighPriorityGuard};
use super::stats::ProviderStats;
use super::ProviderWaitScope;
use crate::client::NntpConnection;
use crate::protocol::NntpResult;
use jiff::Timestamp;
use nzbrush_core::config::{PipelineMode, ServerConfig};
use nzbrush_core::state::ServerStatsRecord;
use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
    // Serialized with config updates. The flags are read on the worker hot path.
    last_rejection: Mutex<Option<Instant>>,
    sequential_fallback: AtomicBool,
    pipeline_blocked: AtomicBool,
    enabled_flag: AtomicBool,
    required_flag: AtomicBool,
    has_local_quota_flag: AtomicBool,
    worker_starved_wait_us: AtomicU64,
    active_worker_conns: ActiveWorkerConnTelemetry,
    tls_config_cache: Mutex<Option<(u64, Arc<rustls::ClientConfig>)>>,
    adaptive_connections: AtomicBool,
    adaptive_pipeline: AdaptivePipelineController,
    health: ProviderHealth,
    stats: ProviderStats,
    slots: Arc<ConnSlots>,
    connection_window: Mutex<super::slots::ConnectionWindow>,
    #[cfg(test)]
    hp_preempt_hook: Mutex<Option<Arc<HpPreemptTestHook>>>,
}

impl ProviderRuntime {
    #[cfg(test)]
    pub(super) fn new(cfg: ServerConfig, initial_stats: Option<&ServerStatsRecord>) -> Self {
        Self::new_with_default_depth(cfg, initial_stats, 2)
    }

    pub(super) fn new_with_default_depth(
        cfg: ServerConfig,
        initial_stats: Option<&ServerStatsRecord>,
        default_pipeline_depth: usize,
    ) -> Self {
        let max_conns = cfg.connections.max(1);
        let quota_bytes = cfg.quota_bytes;
        let base_depth = cfg
            .articles_per_request
            .unwrap_or(default_pipeline_depth)
            .max(1);
        let adaptive_pipeline = AdaptivePipelineController::new(
            base_depth,
            cfg.adaptive_pipeline,
            cfg.max_pipeline_depth,
        );
        let stats = ProviderStats::new(initial_stats);
        let health = ProviderHealth::new(initial_stats.and_then(|s| s.last_error.clone()));
        health.refresh_local_quota(quota_bytes, stats.quota_bytes_used());
        let enabled = cfg.enabled;
        let required = cfg.required;
        Self {
            adaptive_connections: AtomicBool::new(
                cfg.adaptive_connections.unwrap_or(cfg.adaptive_pipeline),
            ),
            config: Mutex::new(cfg),
            last_rejection: Mutex::new(None),
            sequential_fallback: AtomicBool::new(false),
            pipeline_blocked: AtomicBool::new(false),
            enabled_flag: AtomicBool::new(enabled),
            required_flag: AtomicBool::new(required),
            has_local_quota_flag: AtomicBool::new(quota_bytes > 0),
            worker_starved_wait_us: AtomicU64::new(0),
            active_worker_conns: ActiveWorkerConnTelemetry::new(),
            tls_config_cache: Mutex::new(None),
            adaptive_pipeline,
            health,
            stats,
            slots: Arc::new(ConnSlots::new(max_conns)),
            connection_window: Mutex::new(super::slots::ConnectionWindow::new(max_conns)),
            #[cfg(test)]
            hp_preempt_hook: Mutex::new(None),
        }
    }

    // ── Configuration ──────────────────────────────────────────────────────────

    pub(super) fn config_snapshot(&self) -> ServerConfig {
        self.config.lock().clone()
    }

    pub(super) fn config_and_generation(&self) -> (ServerConfig, u64) {
        let cfg = self.config.lock();
        (cfg.clone(), self.slots.generation())
    }

    pub(super) fn tls_client_config(
        &self,
        srv_cfg: &ServerConfig,
        conn_gen: u64,
    ) -> NntpResult<Option<Arc<rustls::ClientConfig>>> {
        if !srv_cfg.ssl {
            return Ok(None);
        }
        {
            let cache = self.tls_config_cache.lock();
            if let Some((g, ref cfg)) = *cache {
                if g == conn_gen {
                    return Ok(Some(Arc::clone(cfg)));
                }
            }
        }
        let built = crate::client::build_tls_client_config(srv_cfg)?;
        let mut cache = self.tls_config_cache.lock();
        if self.conn_generation() == conn_gen {
            if let Some((g, ref existing)) = *cache {
                if g == conn_gen {
                    return Ok(Some(Arc::clone(existing)));
                }
            }
            *cache = Some((conn_gen, Arc::clone(&built)));
            return Ok(Some(built));
        }
        Ok(Some(built))
    }

    pub(super) fn server_group(&self) -> u16 {
        self.config.lock().server_group
    }

    pub(super) fn name(&self) -> String {
        self.config.lock().name.clone()
    }

    pub(super) fn matches_name(&self, name: &str) -> bool {
        self.config.lock().name == name
    }

    pub(super) fn limit_penalties(&self, enabled: bool) {
        self.health.limit_penalties(enabled);
    }

    pub(super) fn sync_tuning(&self, settings: &nzbrush_core::config::Config) {
        let mut current = self.config.lock();
        let Some(raw) = settings.servers.iter().find(|s| s.name == current.name) else {
            return;
        };
        let resolved = settings.runtime_server(raw.clone());
        if (
            current.pipeline_mode,
            current.articles_per_request,
            current.adaptive_pipeline,
            current.max_pipeline_depth,
            current.adaptive_connections,
        ) != (
            resolved.pipeline_mode,
            resolved.articles_per_request,
            resolved.adaptive_pipeline,
            resolved.max_pipeline_depth,
            resolved.adaptive_connections,
        ) {
            self.clear_pipeline_rejections();
            self.slots.bump_generation();
            current.pipeline_mode = resolved.pipeline_mode;
            current.articles_per_request = resolved.articles_per_request;
            current.adaptive_pipeline = resolved.adaptive_pipeline;
            current.max_pipeline_depth = resolved.max_pipeline_depth;
            current.adaptive_connections = resolved.adaptive_connections;
            drop(current);
            self.update_config(&resolved, settings.articles_per_request);
        }
    }

    pub(super) fn update_config(&self, cfg: &ServerConfig, default_pipeline_depth: usize) {
        let base_depth = cfg
            .articles_per_request
            .unwrap_or(default_pipeline_depth)
            .max(1);
        self.adaptive_pipeline.update_config(
            base_depth,
            cfg.adaptive_pipeline,
            cfg.max_pipeline_depth,
        );
        let adaptive = cfg.adaptive_connections.unwrap_or(cfg.adaptive_pipeline);
        self.adaptive_connections.store(adaptive, Ordering::Release);
        if !adaptive {
            self.reset_connection_budget();
        }
    }

    #[cfg(test)]
    pub(super) fn replace_config_and_reset(&self, cfg: ServerConfig) {
        self.replace_config_and_reset_with_default_depth(cfg, 2);
    }

    pub(super) fn replace_config_and_reset_with_default_depth(
        &self,
        cfg: ServerConfig,
        default_pipeline_depth: usize,
    ) {
        let new_max = cfg.connections.max(1);
        let new_quota_bytes = cfg.quota_bytes;
        self.update_config(&cfg, default_pipeline_depth);
        {
            let mut cfg_guard = self.config.lock();
            self.enabled_flag.store(cfg.enabled, Ordering::Release);
            self.required_flag.store(cfg.required, Ordering::Release);
            self.has_local_quota_flag
                .store(new_quota_bytes > 0, Ordering::Release);
            *cfg_guard = cfg;
            self.clear_pipeline_rejections();
            *self.tls_config_cache.lock() = None;
            self.slots.bump_generation();
        }
        drop(self.slots.drain_idle());
        {
            let mut window = self.connection_window.lock();
            *window = super::slots::ConnectionWindow::new(new_max);
            self.slots.set_max_conns(new_max);
        }
        self.health.reset_all_failures();
        self.health
            .refresh_local_quota(new_quota_bytes, self.stats.quota_bytes_used());
    }

    pub(super) fn claim_drain(&self) -> Option<super::slots::DrainClaim> {
        self.slots.claim_drain()
    }

    pub(super) fn reset_connection_budget(&self) {
        let mut w = self.connection_window.lock();
        self.slots.set_max_conns(w.reset());
    }

    pub(super) fn observe_connections(&self, bytes: u64, busy: bool, unlimited: bool) {
        let mut window = self.connection_window.lock();
        let enabled = unlimited
            && self.adaptive_connections.load(Ordering::Acquire)
            && !self.has_high_priority_waiters();
        if let Some(cap) = window.sample(
            Instant::now(),
            bytes,
            busy && !self.has_idle_capacity(),
            enabled,
        ) {
            self.slots.set_max_conns(cap);
            tracing::debug!(component = "nntp", cap, "Adjusted active connection budget");
        }
    }

    pub(super) fn on_proxy_config_changed(&self) {
        {
            let _cfg_guard = self.config.lock();
            let mut tls_cache = self.tls_config_cache.lock();
            let new_gen = self.slots.bump_generation();
            if let Some((ref mut g, _)) = *tls_cache {
                *g = new_gen;
            }
        }
        drop(self.slots.drain_idle());
        self.health.reset_all_failures();
    }

    pub(super) fn set_enabled_if_name(&self, name: &str, enabled: bool) -> bool {
        let mut cfg = self.config.lock();
        if cfg.name != name {
            return false;
        }
        if cfg.enabled != enabled {
            self.clear_pipeline_rejections();
        }
        cfg.enabled = enabled;
        self.enabled_flag.store(enabled, Ordering::Release);
        if !enabled {
            let mut tls_cache = self.tls_config_cache.lock();
            let new_gen = self.slots.bump_generation();
            if let Some((ref mut g, _)) = *tls_cache {
                *g = new_gen;
            }
        }
        drop(cfg);
        if enabled {
            self.health.reset_all_failures();
        } else {
            drop(self.slots.drain_idle());
        }
        true
    }

    #[cfg(test)]
    pub(crate) fn adaptive_pipeline_controller(&self) -> &AdaptivePipelineController {
        &self.adaptive_pipeline
    }

    #[inline]
    fn clear_pipeline_rejections(&self) {
        *self.last_rejection.lock() = None;
        self.sequential_fallback.store(false, Ordering::Release);
        self.pipeline_blocked.store(false, Ordering::Release);
    }

    pub(super) fn pipeline_blocked(&self) -> bool {
        self.pipeline_blocked.load(Ordering::Acquire)
    }

    // A rejected socket is always discarded. Require two independent refusals
    // within one minute, ignoring stale sockets from a previous configuration.
    pub(super) fn retry_pipeline_refusal(&self, generation: u64) -> bool {
        let cfg = self.config.lock();
        if generation != self.conn_generation() || self.sequential_fallback.load(Ordering::Acquire)
        {
            return true;
        }
        if !cfg.adaptive_pipeline || self.pipeline_blocked() {
            return false;
        }
        let now = Instant::now();
        if !self
            .last_rejection
            .lock()
            .replace(now)
            .is_some_and(|prev| now.duration_since(prev) <= Duration::from_secs(60))
        {
            return true;
        }
        if cfg.pipeline_mode == Some(PipelineMode::Pipelined) {
            self.pipeline_blocked.store(true, Ordering::Release);
            tracing::warn!(server = %cfg.name, "Pipelining rejected twice; provider suspended until reconfigured");
            false
        } else {
            self.sequential_fallback.store(true, Ordering::Release);
            tracing::warn!(server = %cfg.name, "Pipelining rejected twice; using sequential requests until reconfigured");
            true
        }
    }

    pub(super) fn is_adaptive_pipeline(&self) -> bool {
        !self.sequential_fallback.load(Ordering::Acquire) && self.adaptive_pipeline.is_adaptive()
    }

    pub(super) fn adaptive_decisions(&self) -> Vec<super::AdaptiveDecision> {
        let mut events = self.adaptive_pipeline.decisions();
        events.extend(self.connection_window.lock().decisions());
        events.sort_unstable_by_key(|e| e.order);
        events.drain(..events.len().saturating_sub(super::DECISION_LIMIT));
        events
    }

    pub(super) fn pipeline_status(&self) -> super::ProviderPipelineStatus {
        let first_byte_ewma_us = self.adaptive_pipeline.first_byte_rtt_ewma_us();
        let first_byte_rtt_ms =
            (first_byte_ewma_us > 0).then(|| (first_byte_ewma_us as f64 / 100.0).round() / 10.0);
        super::ProviderPipelineStatus {
            target_depth: self.target_pipeline_depth(),
            pipeline_rejected: self.sequential_fallback.load(Ordering::Acquire)
                || self.pipeline_blocked(),
            pipeline_blocked: self.pipeline_blocked(),
            first_byte_ewma_us,
            first_byte_rtt_ms,
            backoff_secs: self
                .remaining_backoff()
                .map_or(0, |d| d.as_secs_f64().ceil() as u64),
            auth_locked: self.is_auth_locked(),
        }
    }

    /// Sustained per-socket throughput share across active connections when adaptive
    /// pipelining is enabled and more than one connection is active.
    pub(super) fn adaptive_peer_bps_share(&self) -> Option<u64> {
        if !self.adaptive_pipeline.is_adaptive() {
            return None;
        }
        let active = self.slots.active_count();
        if active <= 1 {
            return None;
        }
        Some(
            self.adaptive_pipeline
                .per_conn_bps_ewma()
                .min(self.adaptive_pipeline.bytes_per_sec_ewma() / active as u64),
        )
    }

    pub(super) fn target_pipeline_depth(&self) -> usize {
        if self.sequential_fallback.load(Ordering::Acquire) {
            return 1;
        }
        self.adaptive_pipeline.target_depth()
    }

    pub(super) fn pipeline_depth_capped(
        &self,
        _default_depth: usize,
        downstream_backpressured: bool,
        fair_share_cap: Option<usize>,
    ) -> usize {
        if self.sequential_fallback.load(Ordering::Acquire) {
            return 1;
        }
        self.adaptive_pipeline
            .effective_depth_capped(downstream_backpressured, fair_share_cap)
    }

    pub(super) fn record_pipeline_command_metrics(
        &self,
        batch_len: usize,
        wire_bytes: u64,
        sojourn: Duration,
        service_time: Duration,
        first_byte_rtt: Option<Duration>,
        queue_has_backlog: bool,
    ) {
        let active_workers = self.slots.active_count().max(1);
        self.adaptive_pipeline
            .record_command_sample(super::adaptive_depth::CommandMetricsSample {
                batch_len,
                wire_bytes,
                sojourn,
                service_time: Some(service_time),
                first_byte_rtt,
                active_workers,
                queue_has_backlog,
            });
    }

    pub(super) fn record_pipeline_backoff(&self) {
        let active_workers = self.slots.active_count().max(1);
        self.adaptive_pipeline
            .record_error_with_workers(active_workers);
    }

    #[inline]
    pub(super) fn is_enabled_required(&self) -> bool {
        self.enabled_flag.load(Ordering::Acquire) && self.required_flag.load(Ordering::Acquire)
    }

    #[inline]
    pub(super) fn is_fast_clean_healthy(&self) -> bool {
        self.enabled_flag.load(Ordering::Acquire)
            && !self.pipeline_blocked()
            && !self.has_local_quota_flag.load(Ordering::Acquire)
            && self.health.is_clean_healthy()
    }

    #[inline]
    pub(super) fn add_worker_starved_wait_us(&self, us: u64) {
        if us > 0 {
            self.worker_starved_wait_us.fetch_add(us, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(super) fn worker_starved_wait_us(&self) -> u64 {
        self.worker_starved_wait_us.load(Ordering::Relaxed)
    }

    #[inline]
    pub(super) fn on_worker_conn_active(&self) {
        self.active_worker_conns.on_active();
    }

    #[inline]
    pub(super) fn on_worker_conn_inactive(&self) {
        self.active_worker_conns.on_inactive();
    }

    pub(super) fn fold_pipeline_telemetry(&self, snap: &mut PoolPipelineTelemetry) {
        snap.max_observed_effective_depth = snap
            .max_observed_effective_depth
            .max(self.adaptive_pipeline.max_observed_effective_depth());
        snap.worker_starved_wait_us = snap
            .worker_starved_wait_us
            .saturating_add(self.worker_starved_wait_us());
        snap.worker_active_conn_us = snap
            .worker_active_conn_us
            .saturating_add(self.active_worker_conns.active_us());
        let (depth_sum, depth_samples) = self.adaptive_pipeline.effective_depth_sum_and_samples();
        snap.effective_depth_sum = snap.effective_depth_sum.saturating_add(depth_sum);
        snap.effective_depth_samples = snap.effective_depth_samples.saturating_add(depth_samples);
        snap.max_first_byte_rtt_ewma_us = snap
            .max_first_byte_rtt_ewma_us
            .max(self.adaptive_pipeline.max_first_byte_rtt_ewma_us());
        snap.max_sojourn_ewma_us = snap
            .max_sojourn_ewma_us
            .max(self.adaptive_pipeline.max_sojourn_ewma_us());
    }

    pub(super) fn reset_pipeline_telemetry(&self) {
        self.worker_starved_wait_us.store(0, Ordering::Relaxed);
        self.active_worker_conns.reset();
        self.adaptive_pipeline.reset_telemetry();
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
            (
                cfg.enabled,
                cfg.required,
                cfg.quota_bytes,
                cfg.retention_days,
            )
        };
        if !enabled || !required || !Self::retention_matches(retention_days, post_date) {
            return None;
        }
        if self.pipeline_blocked() {
            return Some(
                "Server rejected pipelining; change request mode or reload configuration".into(),
            );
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
            && !self.pipeline_blocked()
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
            && !self.pipeline_blocked()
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
        if !enabled || self.pipeline_blocked() {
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

    pub(super) fn clear_speed_window(&self) {
        self.stats.clear_speed_window();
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
        self.stats.record_article_missing();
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

    pub(super) fn max_connections(&self) -> usize {
        self.slots.max_connections()
    }

    pub(super) fn has_shrink_debt(&self) -> bool {
        self.slots.has_shrink_debt()
    }

    pub fn has_idle_capacity(&self) -> bool {
        self.slots.has_idle_capacity()
    }

    pub(super) fn try_acquire_permit(&self) -> Option<OwnedSemaphorePermit> {
        self.slots.try_acquire_permit()
    }

    pub(super) async fn acquire_permit(&self) -> Option<OwnedSemaphorePermit> {
        self.slots.acquire_permit().await
    }

    pub(super) fn retire_permit_if_shrunk(
        &self,
        permit: OwnedSemaphorePermit,
    ) -> Option<OwnedSemaphorePermit> {
        self.slots.retire_permit_if_shrunk(permit)
    }

    pub(super) fn release_permit(&self, permit: OwnedSemaphorePermit) {
        self.slots.release_permit(permit);
    }

    pub(super) async fn wait_permit_available(&self) {
        self.slots.wait_permit_available().await;
    }

    pub(super) async fn wait_shrink_debt(&self) {
        self.slots.wait_shrink_debt().await;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::{
        ArticleProviderContext, FetchStreamOptions, FetchWorkItem, FetchWorkResult, ProviderPool,
        StatCheckResult,
    };
    use crate::protocol::dot_stuff_body;
    use nzbrush_core::config::{ProxyConfig, TlsVerifyLevel};
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use tokio::sync::{mpsc, Notify};
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn pipeline_refusals_are_scoped_to_the_current_provider_generation() {
        let settings = nzbrush_core::config::Config::default();
        for mode in [
            PipelineMode::Auto,
            PipelineMode::Pipelined,
            PipelineMode::Sequential,
            PipelineMode::Fixed,
        ] {
            let raw = ServerConfig {
                enabled: true,
                pipeline_mode: Some(mode),
                articles_per_request: Some(6),
                ..Default::default()
            };
            let cfg = settings.runtime_server(raw.clone());
            let runtime = ProviderRuntime::new(cfg.clone(), None);
            let generation = runtime.conn_generation();
            assert_eq!(raw.articles_per_request, Some(6));
            let depth = if mode == PipelineMode::Sequential {
                1
            } else {
                6
            };
            assert_eq!(runtime.pipeline_depth_capped(2, false, None), depth);
            if matches!(mode, PipelineMode::Fixed | PipelineMode::Sequential) {
                assert!(!runtime.retry_pipeline_refusal(generation));
                assert!(!runtime.is_adaptive_pipeline());
                continue;
            }
            assert!(runtime.retry_pipeline_refusal(generation));
            assert!(!runtime.pipeline_status().pipeline_rejected);
            let auto = mode == PipelineMode::Auto;
            assert_eq!(runtime.retry_pipeline_refusal(generation), auto);
            assert_eq!(runtime.is_available(None), auto);
            assert!(runtime.pipeline_status().pipeline_rejected);
            if auto {
                assert_eq!(runtime.pipeline_depth_capped(2, false, None), 1);
                assert_eq!(runtime.target_pipeline_depth(), 1);
            }
            runtime.replace_config_and_reset(cfg);
            assert!(runtime.retry_pipeline_refusal(generation));
            assert!(runtime.retry_pipeline_refusal(runtime.conn_generation()));
            assert!(!runtime.pipeline_status().pipeline_rejected);
            assert_eq!(runtime.target_pipeline_depth(), 6);
            assert!(runtime.is_available(None));
        }
    }

    #[test]
    fn tuning_defaults_do_not_override_fixed_servers_or_couple_connection_scaling() {
        let mut cfg = nzbrush_core::config::Config::default();
        let server = ServerConfig::default();
        let runtime = ProviderRuntime::new(server.clone(), None);
        cfg.servers.push(server);
        cfg.adaptive_pipeline = false;
        cfg.max_pipeline_depth = 5;
        runtime.sync_tuning(&cfg);
        assert!(!runtime.is_adaptive_pipeline());
        assert!(runtime.adaptive_connections.load(Ordering::Acquire));
        assert_eq!(runtime.adaptive_pipeline.max_depth(), 5);
        cfg.servers[0].adaptive_pipeline_override = Some(true);
        cfg.servers[0].adaptive_connections = Some(false);
        cfg.servers[0].max_pipeline_depth = 19;
        runtime.sync_tuning(&cfg);
        assert!(runtime.is_adaptive_pipeline());
        assert!(!runtime.adaptive_connections.load(Ordering::Acquire));
        assert_eq!(runtime.adaptive_pipeline.max_depth(), 19);
    }

    fn generate_test_certs() -> (String, CertificateDer<'static>, PrivateKeyDer<'static>) {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "NZBrush Runtime Test CA");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();

        let srv_key = KeyPair::generate().unwrap();
        let mut srv_params = CertificateParams::default();
        srv_params
            .distinguished_name
            .push(DnType::CommonName, "localhost");
        srv_params
            .subject_alt_names
            .push(SanType::DnsName("localhost".try_into().unwrap()));
        srv_params
            .subject_alt_names
            .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
        let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

        (
            ca_pem,
            srv_cert.der().clone(),
            PrivateKeyDer::Pkcs8(srv_key.serialize_der().into()),
        )
    }

    fn make_tls_server_config(port: u16, ca_pem: &str, connections: usize) -> ServerConfig {
        ServerConfig {
            name: "tls-primary".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            ssl: true,
            ssl_verify: TlsVerifyLevel::Strict,
            custom_ca_pem: Some(ca_pem.to_string()),
            enabled: true,
            priority: 0,
            connections,
            timeout_secs: 5,
            articles_per_request: Some(1),
            ..Default::default()
        }
    }

    #[test]
    fn tls_client_config_cache_sharing_invalidation_and_stale_gen_protection() {
        let (ca_pem, _, _) = generate_test_certs();
        let mut plain_cfg = make_tls_server_config(563, &ca_pem, 4);
        plain_cfg.ssl = false;

        let ssl_cfg = make_tls_server_config(563, &ca_pem, 4);
        let runtime = Arc::new(ProviderRuntime::new(ssl_cfg.clone(), None));
        let gen0 = runtime.conn_generation();

        // Non-SSL configuration returns None without populating cache.
        assert!(runtime
            .tls_client_config(&plain_cfg, gen0)
            .unwrap()
            .is_none());
        assert!(runtime.tls_config_cache.lock().is_none());

        // Concurrent initial callers converge on a single shared Arc<ClientConfig>.
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let mut handles = Vec::with_capacity(8);
        for _ in 0..8 {
            let rt = Arc::clone(&runtime);
            let cfg = ssl_cfg.clone();
            let bar = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar.wait();
                rt.tls_client_config(&cfg, gen0).unwrap().unwrap()
            }));
        }
        let configs: Vec<Arc<rustls::ClientConfig>> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();
        let first = Arc::clone(&configs[0]);
        for cfg in &configs[1..] {
            assert!(
                Arc::ptr_eq(&first, cfg),
                "all concurrent callers at the same generation must share one Arc<ClientConfig>"
            );
        }

        // Subsequent repeated lookup returns the exact same Arc<ClientConfig>.
        let repeated = runtime.tls_client_config(&ssl_cfg, gen0).unwrap().unwrap();
        assert!(Arc::ptr_eq(&first, &repeated));

        // Proxy changes and enable/disable toggles bump connection generation without
        // invalidating the cached Arc<ClientConfig> so TLS session tickets stay warm.
        runtime.on_proxy_config_changed();
        let proxy_gen = runtime.conn_generation();
        assert_ne!(proxy_gen, gen0);
        let after_proxy = runtime
            .tls_client_config(&ssl_cfg, proxy_gen)
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(&first, &after_proxy));

        assert!(runtime.set_enabled_if_name("tls-primary", false));
        assert!(runtime.set_enabled_if_name("tls-primary", true));
        let toggle_gen = runtime.conn_generation();
        assert_ne!(toggle_gen, proxy_gen);
        let after_toggle = runtime
            .tls_client_config(&ssl_cfg, toggle_gen)
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(&first, &after_toggle));

        // replace_config_and_reset clears the cache and produces a distinct Arc<ClientConfig>.
        let mut updated_cfg = ssl_cfg.clone();
        updated_cfg.ssl_verify = TlsVerifyLevel::Minimal;
        runtime.replace_config_and_reset(updated_cfg.clone());
        let gen_after_replace = runtime.conn_generation();
        assert_ne!(gen_after_replace, toggle_gen);
        assert!(runtime.tls_config_cache.lock().is_none());

        // Stale-generation call while cache is still None must NOT populate the cache.
        let stale_while_empty = runtime
            .tls_client_config(&ssl_cfg, toggle_gen)
            .unwrap()
            .unwrap();
        assert!(!Arc::ptr_eq(&first, &stale_while_empty));
        assert!(
            runtime.tls_config_cache.lock().is_none(),
            "stale-generation build must not populate a newer generation's empty cache"
        );

        // Populate the new generation and confirm it produces a distinct cached Arc.
        let replaced_cached = runtime
            .tls_client_config(&updated_cfg, gen_after_replace)
            .unwrap()
            .unwrap();
        assert!(!Arc::ptr_eq(&first, &replaced_cached));

        // Stale-generation call after new generation is populated must NOT clobber it.
        let _stale_after_populated = runtime.tls_client_config(&ssl_cfg, gen0).unwrap().unwrap();
        let current_cached = runtime
            .tls_client_config(&updated_cfg, gen_after_replace)
            .unwrap()
            .unwrap();
        assert!(
            Arc::ptr_eq(&replaced_cached, &current_cached),
            "stale-generation call must never overwrite the newer generation's cached Arc<ClientConfig>"
        );
    }

    struct AbortServer(tokio::task::JoinHandle<()>);
    impl Drop for AbortServer {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    async fn spawn_tls13_nntp_mock(
        srv_cert: CertificateDer<'static>,
        srv_key: PrivateKeyDer<'static>,
        hold_concurrent: Arc<AtomicBool>,
        concurrent_body_in_flight: Arc<AtomicUsize>,
        server_handshakes: Arc<Mutex<Vec<Option<rustls::HandshakeKind>>>>,
    ) -> (u16, AbortServer) {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let rustls_srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![srv_cert], srv_key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(rustls_srv_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let both_arrived = Arc::new(Notify::new());

        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let _ = tcp.set_nodelay(true);
                let acc = acceptor.clone();
                let hs_log = Arc::clone(&server_handshakes);
                let in_flight = Arc::clone(&concurrent_body_in_flight);
                let arrived = Arc::clone(&both_arrived);
                let hold = Arc::clone(&hold_concurrent);

                tokio::spawn(async move {
                    let Ok(mut tls_stream) = acc.accept(tcp).await else {
                        return;
                    };
                    hs_log.lock().push(tls_stream.get_ref().1.handshake_kind());
                    if tls_stream
                        .write_all(b"200 Mock TLS NNTP Ready\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let _ = tls_stream.flush().await;

                    let mut reader = BufReader::new(tls_stream);
                    let mut line = String::new();
                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let cmd = line.trim_end_matches(['\r', '\n']);
                        if cmd == "QUIT" {
                            let _ = reader.get_mut().write_all(b"205 Bye\r\n").await;
                            let _ = reader.get_mut().flush().await;
                            break;
                        } else if let Some(mid) = cmd.strip_prefix("STAT ") {
                            let resp = format!("223 0 {}\r\n", mid.trim());
                            if reader.get_mut().write_all(resp.as_bytes()).await.is_err() {
                                break;
                            }
                            let _ = reader.get_mut().flush().await;
                        } else if let Some(mid) = cmd.strip_prefix("BODY ") {
                            if hold.load(Ordering::Acquire) {
                                let notified = arrived.notified();
                                tokio::pin!(notified);
                                notified.as_mut().enable();
                                if in_flight.fetch_add(1, Ordering::AcqRel) + 1 >= 2 {
                                    arrived.notify_waiters();
                                } else {
                                    let _ = tokio::time::timeout(Duration::from_secs(3), notified)
                                        .await;
                                }
                            }
                            let mut resp = format!("222 0 {}\r\n", mid.trim()).into_bytes();
                            resp.extend_from_slice(&dot_stuff_body(b"hello-tls13-body"));
                            if reader.get_mut().write_all(&resp).await.is_err() {
                                break;
                            }
                            let _ = reader.get_mut().flush().await;
                        }
                        line.clear();
                    }
                });
            }
        });
        (port, AbortServer(task))
    }

    #[tokio::test]
    async fn provider_pool_tls13_reuses_client_config_and_resumes_sessions() {
        let (ca_pem, srv_cert, srv_key) = generate_test_certs();
        let server_handshakes = Arc::new(Mutex::new(Vec::new()));
        let concurrent_body_in_flight = Arc::new(AtomicUsize::new(0));
        let hold_concurrent = Arc::new(AtomicBool::new(false));
        let (port, _srv) = spawn_tls13_nntp_mock(
            srv_cert,
            srv_key,
            Arc::clone(&hold_concurrent),
            Arc::clone(&concurrent_body_in_flight),
            Arc::clone(&server_handshakes),
        )
        .await;

        let srv_cfg = make_tls_server_config(port, &ca_pem, 2);
        let pool = Arc::new(ProviderPool::new(
            vec![srv_cfg.clone()],
            ProxyConfig::default(),
            1,
            2,
            0,
            &[],
        ));
        let runtime = Arc::clone(&pool.providers.lock()[0]);

        // 1. Initial connection performs a full TLS 1.3 handshake and receives NewSessionTicket(s).
        let st1 = pool.stat_article_checked("<art1@test>", None, None).await;
        assert!(matches!(st1, StatCheckResult::Found));
        assert_eq!(
            server_handshakes.lock().as_slice(),
            &[Some(rustls::HandshakeKind::Full)]
        );
        let cached_cfg_1 = runtime
            .tls_client_config(&srv_cfg, runtime.conn_generation())
            .unwrap()
            .unwrap();

        // 2. Close idle connection and reconnect: must reuse Arc<ClientConfig> and resume TLS 1.3!
        pool.disconnect_idle().await;
        let conn2 = pool
            .checkout_conn(&runtime, &ArticleProviderContext::default())
            .await
            .unwrap();
        assert_eq!(
            conn2.tls_handshake_kind(),
            Some(rustls::HandshakeKind::Resumed),
            "client TlsStream must report HandshakeKind::Resumed on reconnect"
        );
        assert_eq!(
            conn2.reader_buffer_capacity(),
            crate::protocol::TLS_READ_BUF_CAPACITY,
            "TLS connections must size NntpStreamReader at 64 KiB above 256 KiB BufReader<TcpStream>"
        );
        assert_eq!(
            server_handshakes.lock().as_slice(),
            &[
                Some(rustls::HandshakeKind::Full),
                Some(rustls::HandshakeKind::Resumed),
            ],
            "server TlsStream must report HandshakeKind::Resumed on reconnect"
        );
        pool.checkin_conn(&runtime, conn2);

        // 3. Disconnect idle and open 2 concurrent connections via fetch_stream: both must
        //    share the cached Arc<ClientConfig> and achieve TLS 1.3 session resumption.
        pool.disconnect_idle().await;
        hold_concurrent.store(true, Ordering::Release);
        let (tx, mut rx) = mpsc::channel::<FetchWorkResult>(4);
        let items = vec![
            FetchWorkItem {
                id: 0,
                message_id: "<art-c1@test>".to_string(),
                expected_bytes: 32,
            },
            FetchWorkItem {
                id: 1,
                message_id: "<art-c2@test>".to_string(),
                expected_bytes: 32,
            },
        ];
        let summary = pool
            .fetch_stream(
                items,
                FetchStreamOptions::default(),
                tx,
                Arc::new(AtomicBool::new(false)),
            )
            .await;
        assert!(summary.cancelled_items.is_empty());
        let mut fetched = Vec::new();
        while let Ok(res) = rx.try_recv() {
            fetched.push(res.outcome.unwrap());
        }
        assert_eq!(fetched.len(), 2);
        assert_eq!(concurrent_body_in_flight.load(Ordering::Acquire), 2);
        assert_eq!(
            server_handshakes.lock().as_slice(),
            &[
                Some(rustls::HandshakeKind::Full),
                Some(rustls::HandshakeKind::Resumed),
                Some(rustls::HandshakeKind::Resumed),
                Some(rustls::HandshakeKind::Resumed),
            ],
            "concurrent pooled TLS 1.3 connections must share tickets and resume"
        );
        hold_concurrent.store(false, Ordering::Release);

        // 4. Proxy config change keeps TLS config cache warm so the next reconnect still resumes.
        let updated_proxy = ProxyConfig {
            no_proxy: vec!["127.0.0.1".to_string(), "localhost".to_string()],
            ..Default::default()
        };
        pool.apply_network_config(updated_proxy, 0);
        let cached_after_proxy = runtime
            .tls_client_config(&srv_cfg, runtime.conn_generation())
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(&cached_cfg_1, &cached_after_proxy));
        let st_after_proxy = pool.stat_article_checked("<art2@test>", None, None).await;
        assert!(matches!(st_after_proxy, StatCheckResult::Found));
        assert_eq!(
            server_handshakes.lock().last().copied().flatten(),
            Some(rustls::HandshakeKind::Resumed)
        );

        // 5. Replacing server config via upsert_server invalidates the cached ClientConfig,
        //    forcing a fresh Full TLS handshake on the next connection.
        pool.upsert_server(srv_cfg.clone());
        let st_after_upsert = pool.stat_article_checked("<art3@test>", None, None).await;
        assert!(matches!(st_after_upsert, StatCheckResult::Found));
        assert_eq!(
            server_handshakes.lock().last().copied().flatten(),
            Some(rustls::HandshakeKind::Full)
        );
        let cached_after_upsert = runtime
            .tls_client_config(&srv_cfg, runtime.conn_generation())
            .unwrap()
            .unwrap();
        assert!(!Arc::ptr_eq(&cached_cfg_1, &cached_after_upsert));

        pool.disconnect_idle().await;
    }

    #[tokio::test]
    async fn plain_connection_keeps_512kib_reader_and_health_record_success_uses_atomic_fast_path()
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.write_all(b"200 Plain Ready\r\n").await.unwrap();
            let mut br = BufReader::new(sock);
            let mut line = String::new();
            let _ = br.read_line(&mut line).await;
        });

        let plain_cfg = ServerConfig {
            name: "plain-srv".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            ssl: false,
            enabled: true,
            connections: 2,
            timeout_secs: 5,
            ..Default::default()
        };
        let pool = ProviderPool::new(vec![plain_cfg], ProxyConfig::default(), 2, 2, 0, &[]);
        let rt = Arc::clone(&pool.providers.lock()[0]);
        assert!(rt.is_fast_clean_healthy());

        let conn = pool
            .checkout_conn(&rt, &ArticleProviderContext::default())
            .await
            .unwrap();
        assert_eq!(
            conn.reader_buffer_capacity(),
            crate::protocol::DEFAULT_READ_BUF_CAPACITY,
            "Plain TCP connections must keep 512 KiB NntpStreamReader buffer"
        );
        pool.checkin_conn(&rt, conn);

        // Verify `clean_healthy` atomic fast-path transitions on error -> recovery.
        assert_eq!(rt.success_epoch(), 0);
        rt.on_command_success();
        assert_eq!(rt.success_epoch(), 1);
        assert!(rt.is_fast_clean_healthy());

        rt.on_general_error("transient socket reset".into(), false);
        assert!(!rt.is_fast_clean_healthy());

        rt.on_command_success();
        assert!(
            rt.is_fast_clean_healthy(),
            "first command success after error must clear degraded state and restore clean_healthy"
        );
        assert_eq!(rt.success_epoch(), 2);

        pool.disconnect_idle().await;
        let _ = srv.await;
    }
}
