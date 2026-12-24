pub(super) mod awake;
mod history;
mod lifecycle;
mod provider_pause;
mod reshape;
#[cfg(test)]
mod tests;

use super::*;

pub(super) const DOWNLOAD_FULL: &str = "Download disk full: ";
pub(super) const DESTINATION_FULL: &str = "Destination disk full: ";

use crate::postproc::{PauseContext, PAUSE_CONTEXT};
impl NzbEngine {
    pub(super) async fn scope_stage_pause<F: std::future::Future>(&self, work: F) -> F::Output {
        let streams = self.active_streams.clone();
        PAUSE_CONTEXT
            .scope(
                PauseContext {
                    holds: self.stage_holds.clone(),
                    stop: Arc::new(move || {
                        for entry in streams.lock().iter().filter(|s| !s.is_force) {
                            entry.control.request_stop_sending();
                        }
                    }),
                    interrupt: self.drain_interrupt_notify.clone(),
                    queue: self.queue_notify.clone(),
                },
                work,
            )
            .await
    }

    fn is_disk_pause(reason: &str) -> bool {
        reason.starts_with(DOWNLOAD_FULL) || reason.starts_with(DESTINATION_FULL)
    }

    // Runs off the async runtime. Never infer a disk pause from free-form error text.
    pub(super) fn resume_after_disk_pressure(&self) -> Result<()> {
        use nzbrush_core::storage::disk_space::disk_space;
        let cfg = self.config_snapshot();
        if !cfg.fulldisk_autoresume {
            return Ok(());
        }
        if self.download_floor_paused.load(Ordering::Acquire)
            && (cfg.min_free_space_bytes == 0
                || disk_space(&cfg.download_dir)
                    .is_some_and(|s| s.available >= cfg.min_free_space_bytes))
            && self.download_floor_paused.swap(false, Ordering::AcqRel)
        {
            self.notify_queue();
        }
        if self.is_global_paused() {
            return Ok(());
        }
        for job in self.store.list_active_jobs()? {
            if job.status != JobStatus::Paused
                || !job.paused
                || !Self::is_disk_pause(&job.fail_message)
            {
                continue;
            }
            let postproc = job.fail_message.starts_with(DESTINATION_FULL);
            // For OS-level ENOSPC with no configured threshold require some useful
            // working space rather than immediately retrying when a few bytes free up.
            let enough = |path: &Path, floor: u64| {
                let threshold = if floor == 0 { 64 * 1024 * 1024 } else { floor };
                disk_space(path).is_some_and(|space| space.available >= threshold)
            };
            if !job.work_dir.is_dir() || !enough(&job.work_dir, cfg.min_free_space_bytes) {
                continue;
            }
            if postproc {
                let (dest, _) = crate::postproc::resolve_job_target_dir(&cfg, &job.category);
                if nzbrush_core::sorting::assert_within_allowed_roots(
                    &dest,
                    &cfg.effective_root_dirs(),
                )
                .is_err()
                    || !enough(&dest, cfg.complete_free)
                {
                    continue;
                }
            }
            let _guard = self.restore_gate.read();
            if self.is_shutdown_requested() || !self.config.lock().fulldisk_autoresume {
                break;
            }
            let resume_pp = postproc && self.can_resume_in_postproc(&job)?;
            if self.store.resume_if_unchanged(
                &job.nzo_id,
                resume_pp,
                Some((&job.fail_message, &job.category)),
            )? {
                self.clear_resume_pause_state(&job.nzo_id);
                self.queue_was_active.store(true, Ordering::SeqCst);
                self.notify_queue();
            }
        }
        Ok(())
    }

    // =========================================================================
    // Queue & Control Operations
    // =========================================================================

    // Serialize these rare writes with timer changes. Never persist provider or quota holds.
    fn save_user_pause(&self, until: i64) {
        if self.preserve_paused_state.load(Ordering::Acquire) {
            if let Err(err) = self
                .store
                .save_queue_pause(until, Timestamp::now().as_second())
            {
                tracing::warn!(%err, "Could not persist queue pause");
            }
        }
    }

    pub(super) fn sync_pause_setting(&self, enabled: bool) {
        if enabled == self.preserve_paused_state.load(Ordering::Acquire) {
            return;
        }
        let timer = self.pause_until.lock();
        if enabled {
            self.preserve_paused_state.store(true, Ordering::Release);
            if self.global_paused.load(Ordering::SeqCst)
                && !self.quota_or_auth_paused()
                && !self.provider_backoff_active()
            {
                self.save_user_pause(timer.map_or(-1, |t| t.as_second()));
            }
        } else {
            if let Err(err) = self.store.save_queue_pause(0, 0) {
                tracing::warn!(%err,"Could not clear persisted pause");
            }
            self.preserve_paused_state.store(false, Ordering::Release);
        }
    }

    /// Disarm a one-shot script before launching it, without erasing a concurrent edit.
    pub(super) fn claim_completion_script(&self, cfg: &Config, script: &str) -> bool {
        if cfg.queue_complete_pers {
            return true;
        }
        match self.try_update_config_with::<_, NzbError, _>(|live| {
            if live.end_queue_script.as_deref() != Some(script) || live.queue_complete_pers {
                return Ok(false);
            }
            live.end_queue_script = None;
            Ok(true)
        }) {
            Ok(claimed) => claimed,
            Err(err) => {
                tracing::warn!(%err, "Cannot disarm one-shot queue script, skipping execution");
                false
            }
        }
    }

    pub(super) fn postproc_holds_downloads(&self) -> bool {
        self.stage_holds.load(Ordering::SeqCst) != 0
            || self.pause_on_post_processing.load(Ordering::Acquire)
                && self.active_postproc_workers.load(Ordering::SeqCst) != 0
    }

    pub(super) fn register_download_stream(
        &self,
        job: &JobRecord,
        control: &StreamControl,
    ) -> ActiveStreamGuard<'_> {
        // A fresh opaque ID also separates samples across daemon restarts.
        let id = uuid::Uuid::new_v4();
        self.active_streams.lock().push(ActiveStreamEntry {
            id,
            nzo_id: job.nzo_id.clone(),
            category_lower: job.category.to_ascii_lowercase(),
            is_force: job.priority == Priority::Force,
            control: control.clone(),
        });
        ActiveStreamGuard {
            streams: &self.active_streams,
            id,
        }
    }

    /// Live transfer bytes for rate sampling. Only compare counters with matching
    /// stream IDs. Durable progress remains in `JobRecord::bytes_downloaded`.
    pub fn download_stream_counter(&self, nzo_id: &str) -> Option<(uuid::Uuid, u64)> {
        self.active_streams
            .lock()
            .iter()
            .rfind(|entry| entry.nzo_id == nzo_id)
            .filter(|entry| !entry.control.is_stop_sending())
            .map(|entry| (entry.id, entry.control.download_counter()))
    }

    pub(super) fn stop_active_streams_global(&self) {
        let streams = self.active_streams.lock();
        for entry in streams.iter() {
            if !entry.is_force {
                entry.control.request_stop_sending();
            }
        }
        drop(streams);
        self.drain_interrupt_notify.notify_waiters();
    }

    fn stop_active_streams_for_category(&self, cat: &str) {
        let cat_lower = cat.to_ascii_lowercase();
        let streams = self.active_streams.lock();
        for entry in streams.iter() {
            if !entry.is_force && entry.category_lower == cat_lower {
                entry.control.request_stop_sending();
            }
        }
        drop(streams);
        self.drain_interrupt_notify.notify_waiters();
    }

    pub(super) fn stop_active_streams_for_job(&self, nzo_id: &str) {
        let streams = self.active_streams.lock();
        for entry in streams.iter() {
            if entry.nzo_id == nzo_id {
                entry.control.request_stop_sending();
            }
        }
        drop(streams);
        self.drain_interrupt_notify.notify_waiters();
    }

    pub(super) fn refresh_active_streams_for_job(
        &self,
        nzo_id: &str,
        new_category: Option<&str>,
        new_priority: Priority,
    ) {
        let is_force = new_priority == Priority::Force;
        let new_cat_lower = new_category.map(str::to_ascii_lowercase);
        let global_paused = self.is_global_paused() || self.postproc_holds_downloads();
        let has_paused_cats = !self.paused_categories.is_empty();
        let should_stop = new_priority == Priority::Paused
            || (!is_force
                && (global_paused
                    || (has_paused_cats
                        && new_cat_lower
                            .as_deref()
                            .is_some_and(|c| self.paused_categories.contains(c)))));
        let mut streams = self.active_streams.lock();
        let mut notified_stop = should_stop;
        for entry in streams.iter_mut() {
            if entry.nzo_id == nzo_id {
                if let Some(ref cat_l) = new_cat_lower {
                    entry.category_lower.clone_from(cat_l);
                }
                entry.is_force = is_force;
                let entry_stop = new_priority == Priority::Paused
                    || (!is_force
                        && (global_paused
                            || (has_paused_cats
                                && self.paused_categories.contains(&entry.category_lower))));
                if entry_stop {
                    entry.control.request_stop_sending();
                    notified_stop = true;
                }
            }
        }
        drop(streams);
        if notified_stop {
            self.drain_interrupt_notify.notify_waiters();
        }
    }

    pub(super) fn abort_active_streams_for_job(&self, nzo_id: &str) {
        let streams = self.active_streams.lock();
        let mut aborted = 0usize;
        for entry in streams.iter() {
            if entry.nzo_id == nzo_id {
                entry.control.request_abort();
                aborted += 1;
            }
        }
        drop(streams);
        self.drain_interrupt_notify.notify_waiters();
        if aborted > 0 {
            tracing::debug!(
                component = "queue",
                nzo_id = %nzo_id,
                scope = "job",
                aborted_streams = aborted,
                "Aborted active NNTP streams for job"
            );
        }
    }

    fn abort_all_active_streams(&self) {
        let streams = self.active_streams.lock();
        for entry in streams.iter() {
            entry.control.request_abort();
        }
        drop(streams);
        self.drain_interrupt_notify.notify_waiters();
    }

    // Lock order: pause_until, then scheduled_resume. Expiry takes both before
    // consuming the deadline so a newer manual change cannot be undone by a
    // worker that observed an expired deadline and was then descheduled.
    fn user_pause_timer(&self) -> parking_lot::MutexGuard<'_, Option<Timestamp>> {
        let timer = self.pause_until.lock();
        *self.scheduled_resume.lock() = None;
        timer
    }

    fn set_pause_flag(&self, flag: &AtomicBool, paused: bool) {
        let mut deadline = self.scheduled_resume.lock();
        *deadline = None;
        flag.store(paused, Ordering::SeqCst);
    }

    pub async fn pause_global(&self, reason: Option<String>) {
        self.pause_global_inner(reason, true, true).await;
    }

    async fn pause_global_inner(
        &self,
        reason: Option<String>,
        emit_notification: bool,
        manual: bool,
    ) {
        {
            let mut timer = if manual {
                self.user_pause_timer()
            } else {
                self.pause_until.lock()
            };
            *timer = None;
            self.global_paused.store(true, Ordering::SeqCst);
            if !self.provider_auth_paused.load(Ordering::SeqCst) {
                self.save_user_pause(-1);
            }
            *self.last_pause_reason.lock() = reason.clone();
        }
        self.notify_queue();
        self.stop_active_streams_global();
        if manual {
            let eff_reason = reason.as_deref().unwrap_or("Global download queue paused");
            let scope = if self.quota_paused.load(Ordering::SeqCst) {
                "quota"
            } else {
                "global"
            };
            emit_dual_log!(
                self,
                1,
                "queue",
                eff_reason,
                tracing::info!(
                    component = "queue",
                    scope,
                    reason = %eff_reason,
                    "Global download queue paused"
                )
            );
        }
        self.pool.disconnect_idle().await;
        if emit_notification {
            let cfg = self.config_snapshot();
            self.notifier
                .dispatch(
                    &cfg,
                    NotifyEvent::PauseResume,
                    "Queue Paused",
                    reason.as_deref().unwrap_or("Global download queue paused"),
                    None,
                    None,
                )
                .await;
        }
    }

    /// Pause global downloads for `duration_secs` seconds, automatically resuming when expired.
    pub async fn pause_global_for(&self, duration_secs: u64, reason: Option<String>) {
        self.pause_global_for_inner(duration_secs, reason, true, false, true)
            .await;
    }

    async fn pause_global_for_inner(
        &self,
        duration_secs: u64,
        reason: Option<String>,
        emit_notification: bool,
        respect_existing_longer: bool,
        emit_log: bool,
    ) {
        if duration_secs == 0 {
            self.resume_global().await;
            return;
        }
        let until = Timestamp::now() + jiff::SignedDuration::from_secs(duration_secs as i64);
        let eff_reason = reason.unwrap_or_else(|| format_timed_pause_reason(duration_secs));
        let preserved_existing = {
            let mut timer = if respect_existing_longer {
                self.pause_until.lock()
            } else {
                self.user_pause_timer()
            };
            let preserve = respect_existing_longer
                && self.global_paused.load(Ordering::SeqCst)
                && timer.is_none_or(|existing| existing >= until);
            if !preserve {
                *timer = Some(until);
                if !respect_existing_longer {
                    self.save_user_pause(until.as_second());
                }
                self.global_paused.store(true, Ordering::SeqCst);
                if respect_existing_longer
                    || (!self.quota_or_auth_paused() && !self.provider_backoff_active())
                {
                    *self.last_pause_reason.lock() = Some(eff_reason.clone());
                }
            }
            preserve
        };
        self.notify_queue();
        self.stop_active_streams_global();
        if emit_log {
            emit_dual_log!(
                self,
                1,
                "queue",
                &eff_reason,
                tracing::info!(
                    component = "queue",
                    scope = "global_timed",
                    backoff_secs = duration_secs,
                    preserved_existing,
                    reason = %eff_reason,
                    "Global download queue paused with timer"
                )
            );
        }
        self.pool.disconnect_idle().await;
        if emit_notification && !preserved_existing {
            let cfg = self.config_snapshot();
            self.notifier
                .dispatch(
                    &cfg,
                    NotifyEvent::PauseResume,
                    "Queue Paused",
                    &eff_reason,
                    None,
                    None,
                )
                .await;
        }
    }

    pub(super) fn provider_backoff_active(&self) -> bool {
        self.provider_limit_backoff_until
            .lock()
            .is_some_and(|until| until > Timestamp::now())
    }

    fn quota_or_auth_paused(&self) -> bool {
        self.quota_paused.load(Ordering::SeqCst) || self.provider_auth_paused.load(Ordering::SeqCst)
    }

    /// Release a user pause while preserving quota holds, provider failures and retry deadlines.
    pub async fn clear_queue_pause(&self) {
        let resumed = {
            let mut timer = self.user_pause_timer();
            self.save_user_pause(0);
            self.release_user_pause(&mut timer, *self.provider_limit_backoff_until.lock())
        };
        if resumed {
            self.notify_queue_resumed().await;
        } else if self.global_paused.load(Ordering::SeqCst) {
            tracing::debug!(
                component = "queue",
                scope = "global",
                quota_paused = self.quota_paused.load(Ordering::SeqCst),
                auth_paused = self.provider_auth_paused.load(Ordering::SeqCst),
                provider_backoff = self.provider_backoff_active(),
                "Cleared user pause, but queue remains held by active system hold"
            );
        }
    }

    fn release_user_pause(
        &self,
        timer: &mut Option<Timestamp>,
        provider_until: Option<Timestamp>,
    ) -> bool {
        *timer = provider_until;
        if provider_until.is_some() || self.provider_auth_paused.load(Ordering::SeqCst) {
            return false;
        }
        // A quota hold is independent. Expire the user timer even while the
        // quota still blocks downloads, without announcing an early resume.
        if self.quota_paused.load(Ordering::SeqCst) {
            self.global_paused.store(false, Ordering::SeqCst);
            *self.last_pause_reason.lock() = None;
            return false;
        }
        let resumed = self.global_paused.swap(false, Ordering::SeqCst);
        if resumed {
            *self.last_pause_reason.lock() = None;
        }
        resumed
    }

    /// Cancel any active timed-pause expiry timer while leaving the queue paused (or resumed if not paused).
    pub fn cancel_timed_pause(&self) {
        let mut timer = self.user_pause_timer();
        if timer.take().is_some() && !self.provider_backoff_active() {
            self.save_user_pause(-1);
        }
        if self.global_paused.load(Ordering::SeqCst) {
            *self.last_pause_reason.lock() = Some("Manual pause (timer cancelled)".into());
            tracing::info!(
                component = "queue",
                scope = "global",
                reason = "timer_cancelled",
                "Cancelled timed pause timer; queue remains manually paused"
            );
        }
    }

    /// If a timed global pause or any per-job provider deferral has expired, resume immediately
    /// and return `true`.
    pub fn check_timed_pause_expiry(&self) -> bool {
        let now = Timestamp::now();
        let (resumed, provider_expired, resume_all) = {
            let mut timer = self.pause_until.lock();
            let mut deadline = self.scheduled_resume.lock();
            let resume_all = deadline.take_if(|t| *t <= now).is_some();
            if resume_all {
                // Do not re-enter the manual controls: they invalidate timers.
                self.scan_paused.store(false, Ordering::Release);
                self.pp_paused.store(false, Ordering::SeqCst);
            }
            drop(deadline);
            let mut provider = self.provider_limit_backoff_until.lock();
            let provider_expired = provider.is_some_and(|until| until <= now);
            if provider_expired {
                *provider = None;
                if !self.provider_auth_paused.load(Ordering::SeqCst) {
                    self.pp_provider_paused_jobs.lock().clear();
                    self.pool.clear_provider_backoffs_for_auto_retry();
                }
            }
            if resume_all {
                self.save_user_pause(0);
            }
            let resumed = (resume_all || timer.is_some_and(|until| until <= now))
                && self.release_user_pause(&mut timer, *provider);
            (resumed, provider_expired, resume_all)
        };
        if resumed {
            emit_dual_log!(
                self,
                1,
                "queue",
                "Timed pause expired; global download resumed",
                tracing::info!(
                    component = "queue",
                    scope = "global_timed",
                    provider_expired,
                    reason = "timed_pause_expired",
                    "Timed pause expired; global download resumed"
                )
            );
        } else if provider_expired {
            tracing::debug!(
                component = "queue",
                scope = "global_backoff",
                global_paused = self.global_paused.load(Ordering::SeqCst),
                auth_paused = self.provider_auth_paused.load(Ordering::SeqCst),
                "Global provider backoff timer expired"
            );
        }

        let (expired_entries, expired_servers): (Vec<(String, String)>, Vec<String>) = {
            let now = Instant::now();
            let mut deferred = self.deferred_jobs.lock();
            let mut entries = Vec::new();
            let mut srvs = Vec::new();
            deferred.retain(|nzo_id, wait| {
                if now >= wait.until {
                    entries.push((nzo_id.clone(), wait.server_name.clone()));
                    if !srvs.contains(&wait.server_name) {
                        srvs.push(wait.server_name.clone());
                    }
                    false
                } else {
                    true
                }
            });
            (entries, srvs)
        };
        let deferred_expired = !expired_servers.is_empty();
        if deferred_expired {
            for srv in &expired_servers {
                self.pool.clear_provider_backoff_for_server(srv);
            }
            if self.logging_runtime.lock().is_some() {
                for (nzo_id, srv) in &expired_entries {
                    tracing::info!(
                        component = "queue",
                        nzo_id = %nzo_id,
                        server = %srv,
                        scope = "job_only",
                        reason = "backoff_expired",
                        "Deferred provider wait expired; retrying job"
                    );
                }
            } else {
                self.record_log(
                    1,
                    "queue",
                    &format!(
                        "Deferred provider wait expired for {}; retrying queued job(s)",
                        expired_servers.join(", ")
                    ),
                );
            }
        }

        let recovered_woken = self.wake_deferred_jobs_for_recovered_providers();
        if resume_all || resumed || provider_expired || deferred_expired || recovered_woken {
            self.notify_queue();
            true
        } else {
            false
        }
    }

    pub async fn resume_global(&self) {
        // A manual retry still checks the current floor at the next admission.
        self.download_floor_paused.store(false, Ordering::Release);
        let cleared_quota = self.quota_paused.load(Ordering::SeqCst);
        if self.update_quota(Timestamp::now, 0, false, false) {
            self.clear_queue_pause().await;
            return;
        }
        let cleared_auth = {
            let mut timer = self.user_pause_timer();
            *timer = None;
            self.save_user_pause(0);
            self.global_paused.store(false, Ordering::SeqCst);
            let a = self.provider_auth_paused.swap(false, Ordering::SeqCst);
            *self.provider_limit_backoff_until.lock() = None;
            *self.last_pause_reason.lock() = None;
            a
        };
        *self.last_provider_pause_key.lock() = None;
        self.recorded_provider_warnings.lock().clear();
        self.pp_provider_paused_jobs.lock().clear();
        let cleared_deferred = {
            let mut deferred = self.deferred_jobs.lock();
            let n = deferred.len();
            deferred.clear();
            n
        };
        self.deferred_job_rounds.lock().clear();
        self.pool.reset_provider_failures_on_manual_resume();
        self.notify_queue_resumed_inner(cleared_quota, cleared_auth, cleared_deferred)
            .await;
    }

    async fn notify_queue_resumed(&self) {
        self.notify_queue_resumed_inner(false, false, 0).await;
    }

    async fn notify_queue_resumed_inner(
        &self,
        cleared_quota: bool,
        cleared_auth: bool,
        cleared_deferred: usize,
    ) {
        emit_dual_log!(
            self,
            1,
            "queue",
            "Global download queue resumed",
            tracing::info!(
                component = "queue",
                scope = "global",
                cleared_quota,
                cleared_auth,
                cleared_deferred,
                "Global download queue resumed"
            )
        );
        self.notify_queue();
        let cfg = self.config_snapshot();
        self.notifier
            .dispatch(
                &cfg,
                NotifyEvent::PauseResume,
                "Queue Resumed",
                "Global download queue resumed",
                None,
                None,
            )
            .await;
    }

    pub fn is_quota_paused(&self) -> bool {
        self.quota_paused.load(Ordering::SeqCst)
    }

    pub fn is_global_paused(&self) -> bool {
        self.global_paused.load(Ordering::SeqCst)
            || self.quota_paused.load(Ordering::SeqCst)
            || self.download_floor_paused.load(Ordering::Acquire)
    }

    pub fn set_scan_paused(&self, paused: bool) {
        self.set_pause_flag(&self.scan_paused, paused);
        self.notify_queue();
    }

    pub fn is_scan_paused(&self) -> bool {
        self.scan_paused.load(Ordering::Acquire)
    }

    /// Independent from the download pause, which may include a provider hold.
    pub fn schedule_resume(&self, seconds: u32) {
        *self.scheduled_resume.lock() = (seconds != 0).then(|| {
            Timestamp::from_second(Timestamp::now().as_second() + i64::from(seconds)).unwrap()
        });
        self.notify_queue();
    }

    pub fn scheduled_resume_time(&self) -> Option<i64> {
        self.scheduled_resume.lock().map(|t| t.as_second())
    }

    pub fn pause_pp(&self) {
        self.set_pause_flag(&self.pp_paused, true);
        tracing::info!(
            component = "queue",
            scope = "postproc",
            "Post-processing queue paused"
        );
        self.notify_queue();
    }

    pub fn resume_pp(&self) {
        self.set_pause_flag(&self.pp_paused, false);
        tracing::info!(
            component = "queue",
            scope = "postproc",
            "Post-processing queue resumed"
        );
        self.notify_queue();
    }

    pub fn is_pp_paused(&self) -> bool {
        self.pp_paused.load(Ordering::SeqCst)
    }

    pub fn pause_category(&self, cat: &str) {
        self.paused_categories
            .lock()
            .insert(cat.to_ascii_lowercase());
        self.stop_active_streams_for_category(cat);
        tracing::info!(
            component = "queue",
            scope = "category",
            category = %cat,
            "Paused category downloads"
        );
        self.notify_queue();
    }

    pub fn resume_category(&self, cat: &str) {
        self.paused_categories
            .lock()
            .remove(&cat.to_ascii_lowercase());
        tracing::info!(
            component = "queue",
            scope = "category",
            category = %cat,
            "Resumed category downloads"
        );
        self.notify_queue();
    }

    /// Update active download speed limit in memory only (runtime-only; resets on restart).
    pub fn set_speed_limit(&self, bps: u64) {
        let mut cfg = self.config.lock();
        cfg.bandwidth_limit_bps = bps;
        cfg.speedlimit_percent = None;
        self.pool.set_speed_limit(bps);
        drop(cfg);
        self.config_revision.fetch_add(1, Ordering::SeqCst);
        self.notify_queue();
    }

    /// Update runtime speed limit with optional percentage metadata (runtime-only; resets on restart).
    pub fn set_speed_limit_spec(&self, bps: u64, percent: Option<u8>) {
        let mut cfg = self.config.lock();
        let effective = match percent {
            Some(0) => 0,
            Some(pct) if bps == 0 && cfg.bandwidth_max_bps > 0 => {
                ((cfg.bandwidth_max_bps as u128 * pct.min(100) as u128) / 100) as u64
            }
            _ => bps,
        };
        cfg.bandwidth_limit_bps = effective;
        cfg.speedlimit_percent = percent;
        self.pool.set_speed_limit(effective);
        drop(cfg);
        self.config_revision.fetch_add(1, Ordering::SeqCst);
        self.notify_queue();
    }

    /// Update configured max line bandwidth and recompute active limit immediately
    /// (applying percentage override if active, or 100% of `max_bps` otherwise).
    pub fn set_bandwidth_max(&self, max_bps: u64) {
        {
            let mut cfg = self.config.lock();
            cfg.bandwidth_max_bps = max_bps;
            let eff = match cfg.speedlimit_percent {
                Some(pct) => {
                    if pct == 0 || max_bps == 0 {
                        0
                    } else {
                        ((max_bps as u128 * pct as u128) / 100) as u64
                    }
                }
                None => max_bps,
            };
            cfg.bandwidth_limit_bps = eff;
            self.pool.set_speed_limit(eff);
        }
        let _ = self.persist_config();
        self.config_revision.fetch_add(1, Ordering::SeqCst);
        self.notify_queue();
    }

    pub fn reset_quota(&self) {
        self.update_quota(Timestamp::now, 0, true, true);
        self.pool.reset_quotas();
        for st in self.pool.all_stats() {
            let _ = self.store.upsert_server_stats(&st);
        }
        tracing::info!(component = "queue", scope = "quota", "Quota counters reset");
    }

    pub fn pause_job(&self, nzo_id: &str) -> Result<bool> {
        self.pause_job_impl(nzo_id, false)
    }

    pub(in crate::engine) fn pause_for_held_files(&self, id: &str) -> Result<bool> {
        self.pause_job_impl(id, true)
    }

    fn pause_job_impl(&self, nzo_id: &str, file_stop: bool) -> Result<bool> {
        // A job in post-processing (including one fetching PAR2 volumes) or already terminal
        // has nothing left to pause; flagging it would only leave a stale pause on the finished job.
        if let Some(ref j) = self.store.get_job(nzo_id)? {
            if j.status.is_postproc()
                || matches!(
                    j.status,
                    JobStatus::Completed | JobStatus::Failed | JobStatus::Deleted
                )
            {
                tracing::warn!(
                    component = "queue",
                    nzo_id = %nzo_id,
                    scope = "job",
                    status = %j.status.as_str(),
                    reason = "postproc_or_terminal",
                    "Ignored pause request for job already in post-processing or terminal state"
                );
                return Ok(false);
            }
        }
        self.paused_jobs.lock().insert(nzo_id.to_string());
        self.stop_active_streams_for_job(nzo_id);
        let Some(mut job) = self.store.get_job(nzo_id)? else {
            return Ok(false);
        };
        self.store
            .rpc_set_file_stop(nzo_id, file_stop && !job.paused)?;
        let prev_status = job.status;
        if job.status == JobStatus::Paused && Self::is_disk_pause(&job.fail_message) {
            // An explicit pause takes precedence over automatic recovery.
            job.fail_message.clear();
        }
        job.paused = true;
        if job.status == JobStatus::Queued || job.status == JobStatus::Downloading {
            job.status = JobStatus::Paused;
        }
        self.store.update_job_progress(&job)?;
        tracing::info!(
            component = "queue",
            nzo_id = %nzo_id,
            scope = "job",
            name = %job.name,
            prev_status = %prev_status.as_str(),
            new_status = %job.status.as_str(),
            "Paused job"
        );
        self.notify_queue();
        Ok(true)
    }

    pub(super) fn clear_resume_pause_state(&self, nzo_id: &str) -> Option<String> {
        self.paused_jobs.lock().remove(nzo_id);
        self.deferred_job_rounds.lock().remove(nzo_id);
        if let Some(wait) = self.deferred_jobs.lock().remove(nzo_id) {
            self.pool
                .clear_provider_backoff_for_server(&wait.server_name);
            return Some(wait.server_name);
        }
        None
    }

    fn apply_resume_job(
        &self,
        nzo_id: &str,
        resume_in_postproc: bool,
        whole_group: bool,
    ) -> Result<bool> {
        let resumed = if whole_group {
            self.store.resume_job_tx(nzo_id, resume_in_postproc)?
        } else {
            let include_recovery = {
                let cfg = self.config.lock();
                cfg.enable_all_par || !cfg.enable_par_cleanup
            };
            self.store
                .resume_queue_job_tx(nzo_id, resume_in_postproc, include_recovery)?
        };
        let cleared_server = self.clear_resume_pause_state(nzo_id);
        if !resumed {
            return Ok(false);
        }
        tracing::info!(
            component = "queue",
            nzo_id = %nzo_id,
            server = cleared_server.as_deref().unwrap_or(""),
            scope = "job",
            resume_in_postproc,
            "Resumed job"
        );
        self.queue_was_active.store(true, Ordering::SeqCst);
        self.notify_queue();
        Ok(true)
    }

    pub fn resume_after_file_edit(&self, id: &str) -> Result<bool> {
        if !self.store.resume_after_file_edit(id)? {
            return Ok(false);
        }
        self.clear_resume_pause_state(id);
        self.notify_queue();
        Ok(true)
    }

    pub fn resume_job(&self, nzo_id: &str) -> Result<bool> {
        self.resume_job_with_files(nzo_id, false)
    }

    /// NZBGet GroupResume explicitly releases the complete file group.
    pub fn resume_group(&self, nzo_id: &str) -> Result<bool> {
        self.resume_job_with_files(nzo_id, true)
    }

    fn resume_job_with_files(&self, nzo_id: &str, whole_group: bool) -> Result<bool> {
        let Some(job) = self.store.get_job(nzo_id)? else {
            self.clear_resume_pause_state(nzo_id);
            return Ok(false);
        };
        let resume_in_postproc = if job.status == JobStatus::Paused {
            self.can_resume_in_postproc(&job)?
        } else {
            false
        };
        self.apply_resume_job(nzo_id, resume_in_postproc, whole_group)
    }

    /// Non-blocking async variant of [`Self::resume_job`] for Tokio handlers and async engine
    /// paths: runs on-disk post-processing checkpoint / PAR2 verification on `spawn_blocking`.
    pub async fn resume_job_async(&self, nzo_id: &str) -> Result<bool> {
        let Some(job) = self.store.get_job(nzo_id)? else {
            self.clear_resume_pause_state(nzo_id);
            return Ok(false);
        };
        let resume_in_postproc = if job.status == JobStatus::Paused {
            self.can_resume_in_postproc_async(&job).await?
        } else {
            false
        };
        self.apply_resume_job(nzo_id, resume_in_postproc, false)
    }

    #[inline]
    pub(in crate::engine) fn is_job_cancelled(&self, nzo_id: &str) -> bool {
        self.cancelled_jobs.contains(nzo_id)
    }

    #[inline]
    pub(in crate::engine) fn is_job_paused(&self, nzo_id: &str) -> bool {
        self.paused_jobs.contains(nzo_id)
    }

    pub(super) fn should_pause_download(&self, job: &JobRecord) -> bool {
        if self.download_floor_paused.load(Ordering::Acquire)
            || self.is_quota_paused()
            || self.paused_jobs.contains(&job.nzo_id)
            || self.rpc_draining.contains(&job.nzo_id)
        {
            return true;
        }
        let global_paused = self.is_global_paused() || self.postproc_holds_downloads();
        let has_paused_cats = !self.paused_categories.is_empty();
        if !global_paused && !has_paused_cats {
            return false;
        }
        self.should_pause_download_slow(job, global_paused, has_paused_cats)
    }

    fn should_pause_download_slow(
        &self,
        job: &JobRecord,
        global_paused: bool,
        has_paused_cats: bool,
    ) -> bool {
        {
            let streams = self.active_streams.lock();
            if let Some(entry) = streams.iter().find(|e| e.nzo_id == job.nzo_id) {
                if entry.is_force {
                    return false;
                }
                if global_paused {
                    return true;
                }
                return has_paused_cats
                    && self
                        .paused_categories
                        .contains(entry.category_lower.as_str());
            }
        }
        let (is_force, cat_lower) = self
            .store
            .get_job(&job.nzo_id)
            .ok()
            .flatten()
            .map(|j| {
                (
                    j.priority == Priority::Force,
                    j.category.to_ascii_lowercase(),
                )
            })
            .unwrap_or_else(|| {
                (
                    job.priority == Priority::Force,
                    job.category.to_ascii_lowercase(),
                )
            });
        !is_force
            && (global_paused
                || (has_paused_cats && self.paused_categories.contains(cat_lower.as_str())))
    }
}
