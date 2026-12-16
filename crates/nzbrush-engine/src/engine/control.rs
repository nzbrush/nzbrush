use super::*;

impl NzbEngine {
    // =========================================================================
    // Queue & Control Operations
    // =========================================================================

    fn stop_active_streams_global(&self) {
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
        let global_paused = self.is_global_paused();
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

    pub(super) fn stop_all_active_streams(&self) {
        let streams = self.active_streams.lock();
        for entry in streams.iter() {
            entry.control.request_stop_sending();
        }
        drop(streams);
        self.drain_interrupt_notify.notify_waiters();
    }

    fn abort_all_active_streams(&self) {
        let streams = self.active_streams.lock();
        for entry in streams.iter() {
            entry.control.request_abort();
        }
        drop(streams);
        self.drain_interrupt_notify.notify_waiters();
    }

    pub async fn pause_global(&self, reason: Option<String>) {
        self.pause_global_inner(reason, true, true).await;
    }

    async fn pause_global_inner(
        &self,
        reason: Option<String>,
        emit_notification: bool,
        emit_log: bool,
    ) {
        {
            let mut timer = self.pause_until.lock();
            *timer = None;
            self.global_paused.store(true, Ordering::SeqCst);
            *self.last_pause_reason.lock() = reason.clone();
        }
        self.notify_queue();
        self.stop_active_streams_global();
        if emit_log {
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
            let mut timer = self.pause_until.lock();
            let preserve = respect_existing_longer
                && self.global_paused.load(Ordering::SeqCst)
                && timer.is_none_or(|existing| existing >= until);
            if !preserve {
                *timer = Some(until);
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

    pub(super) fn record_provider_warnings_for_job(
        &self,
        job: &mut JobRecord,
        warnings: &[String],
    ) {
        if warnings.is_empty() {
            return;
        }
        for w in warnings {
            if !job.warnings.iter().any(|existing| existing == w) {
                job.warnings.push(w.clone());
                let _ = self.store.record_warning("WARNING", w);
                emit_dual_log!(
                    self,
                    0,
                    "nntp",
                    w,
                    tracing::warn!(component = "nntp", nzo_id = %job.nzo_id, "{w}")
                );
                self.recorded_provider_warnings.lock().insert(w.clone());
            }
        }
    }

    pub(super) fn record_provider_warnings(&self, warnings: &[String]) {
        if warnings.is_empty() {
            return;
        }
        let mut seen = self.recorded_provider_warnings.lock();
        for w in warnings {
            if seen.insert(w.clone()) {
                let _ = self.store.record_warning("WARNING", w);
                self.record_log(0, "nntp", w);
            }
        }
    }

    pub(super) fn clear_transient_provider_job_warnings(job: &mut JobRecord) {
        if job.fail_message.starts_with("Temporarily paused")
            || job
                .fail_message
                .starts_with("Paused after repeated provider limits")
            || job.fail_message.starts_with("Waiting for provider '")
            || job.fail_message.starts_with("Provider '")
        {
            job.fail_message.clear();
        }
        job.warnings.retain(|w| {
            !w.starts_with("Temporarily paused")
                && !w.starts_with("Paused after repeated provider limits")
                && !w.starts_with("Waiting for provider '")
                && !w.starts_with("Provider '")
        });
    }

    /// Immediately wake any deferred jobs whose waited-on provider has since succeeded on a
    /// connection or article fetch (`provider_success_epoch` advanced).
    pub(super) fn wake_deferred_jobs_for_recovered_providers(&self) -> bool {
        let woken: Vec<(String, String)> = {
            let mut deferred = self.deferred_jobs.lock();
            let mut out = Vec::new();
            deferred.retain(|nzo_id, wait| {
                let keep = self.pool.provider_success_epoch(&wait.server_name)
                    <= wait.server_success_epoch;
                if !keep {
                    out.push((nzo_id.clone(), wait.server_name.clone()));
                }
                keep
            });
            out
        };
        if !woken.is_empty() {
            for (nzo_id, server_name) in &woken {
                tracing::info!(
                    component = "queue",
                    nzo_id = %nzo_id,
                    server = %server_name,
                    scope = "job_only",
                    reason = "provider_recovered",
                    "Woke deferred job after provider recovered"
                );
            }
            self.notify_queue();
            true
        } else {
            false
        }
    }

    fn count_pending_segments_for_job(&self, nzo_id: &str) -> usize {
        let Ok(files) = self.store.get_job_files(nzo_id) else {
            return 0;
        };
        let mut pending = 0usize;
        for f in files.iter().filter(|f| !f.deleted) {
            if let Ok(segs) = self.store.get_file_segments(nzo_id, f.file_index) {
                pending += segs
                    .iter()
                    .filter(|s| s.state == SegmentState::Pending)
                    .count();
            }
        }
        pending
    }

    /// Returns `true` if `nzo_id` is currently waiting on a per-job provider backoff deferral.
    pub fn is_job_provider_deferred(&self, nzo_id: &str) -> bool {
        self.wake_deferred_jobs_for_recovered_providers();
        let now = Instant::now();
        self.deferred_jobs
            .lock()
            .get(nzo_id)
            .is_some_and(|w| now < w.until)
    }

    /// Returns the number of jobs currently waiting on per-job provider backoff deferrals.
    pub fn deferred_job_count(&self) -> usize {
        self.wake_deferred_jobs_for_recovered_providers();
        let now = Instant::now();
        self.deferred_jobs
            .lock()
            .values()
            .filter(|w| now < w.until)
            .count()
    }

    /// Test-only helper that forces all active per-job provider-wait deferrals to expire
    /// immediately through the normal auto-retry path (not for production callers).
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn expire_provider_waits_for_auto_retry(&self) -> bool {
        let now = Instant::now();
        {
            let mut deferred = self.deferred_jobs.lock();
            for wait in deferred.values_mut() {
                wait.until = now;
            }
        }
        self.check_timed_pause_expiry()
    }

    /// Apply a temporary provider unavailability outcome (`GlobalQueue` or `JobOnly`).
    /// Returns `Ok(true)` if the job was finalized as `Failed` (bounded `JobOnly` retries
    /// exhausted), or `Ok(false)` if the job was paused/deferred for retry.
    pub(super) async fn apply_provider_limit_pause(
        &self,
        job: &mut JobRecord,
        tu: TemporaryProviderUnavailable,
        restore_status: JobStatus,
        download_time: u64,
    ) -> Result<bool> {
        let retry_secs = tu.retry_after_secs.max(1);
        if tu.scope == ProviderWaitScope::JobOnly {
            let current_pending = self.count_pending_segments_for_job(&job.nzo_id);
            let job_rounds = {
                let mut map = self.deferred_job_rounds.lock();
                match map.get_mut(&job.nzo_id) {
                    Some(entry) => {
                        if current_pending < entry.2 {
                            entry.0 = 1;
                            entry.1 = tu.wave_id;
                            entry.2 = current_pending;
                        } else {
                            if tu.wave_id == 0 || entry.1 != tu.wave_id {
                                entry.0 += 1;
                                entry.1 = tu.wave_id;
                            }
                            entry.2 = current_pending.min(entry.2);
                        }
                        entry.0
                    }
                    None => {
                        map.insert(job.nzo_id.clone(), (1, tu.wave_id, current_pending));
                        1
                    }
                }
            };
            if job_rounds > ProviderPool::MAX_AUTO_RETRY_ROUNDS {
                self.deferred_jobs.lock().remove(&job.nzo_id);
                self.deferred_job_rounds.lock().remove(&job.nzo_id);
                self.pending_postproc.lock().remove(&job.nzo_id);
                self.clear_clean_resume_cache_for_job(&job.nzo_id);
                tracing::warn!(
                    component = "queue",
                    nzo_id = %job.nzo_id,
                    server = %tu.server_name,
                    scope = "job_only",
                    rounds = job_rounds,
                    max_rounds = ProviderPool::MAX_AUTO_RETRY_ROUNDS,
                    pending_segments = current_pending,
                    reason = %tu.reason,
                    "Failing job after exhausting per-job provider auto-retry rounds"
                );
                let fail_msg = format!(
                    "Download failed - Provider '{}' temporarily unavailable after repeated retries: {}",
                    tu.server_name, tu.reason
                );
                self.finalize_failed_job(job, fail_msg, download_time, 0)
                    .await?;
                return Ok(true);
            }
            let msg = format!(
                "Waiting for provider '{}' (auto-retry): {}",
                tu.server_name, tu.reason
            );
            job.status = restore_status;
            job.paused = false;
            job.fail_message = msg.clone();
            if !job.warnings.iter().any(|w| w == &msg) {
                job.warnings.push(msg.clone());
            }
            self.store.update_job_progress(job)?;
            if self.recorded_provider_warnings.lock().insert(msg.clone()) {
                let _ = self.store.record_warning("WARNING", &msg);
            }
            let until = self
                .pool
                .provider_backoff_until(&tu.server_name)
                .unwrap_or_else(|| Instant::now() + Duration::from_secs(retry_secs));
            let backoff_secs = until
                .saturating_duration_since(Instant::now())
                .as_secs()
                .max(1);
            let server_name = tu.server_name;
            let server_success_epoch = tu.success_epoch_at_failure;
            self.deferred_jobs.lock().insert(
                job.nzo_id.clone(),
                DeferredJobWait {
                    server_name: server_name.clone(),
                    until,
                    server_success_epoch,
                },
            );
            let recovered_immediately =
                self.pool.provider_success_epoch(&server_name) > server_success_epoch;
            if recovered_immediately {
                self.deferred_jobs.lock().remove(&job.nzo_id);
                tracing::info!(
                    component = "queue",
                    nzo_id = %job.nzo_id,
                    server = %server_name,
                    scope = "job_only",
                    backoff_secs = 0u64,
                    round = job_rounds,
                    pending_segments = current_pending,
                    reason = %tu.reason,
                    "Provider recovered during deferral; immediately re-queuing job"
                );
            } else {
                tracing::warn!(
                    component = "queue",
                    nzo_id = %job.nzo_id,
                    server = %server_name,
                    scope = "job_only",
                    backoff_secs,
                    round = job_rounds,
                    max_rounds = ProviderPool::MAX_AUTO_RETRY_ROUNDS,
                    pending_segments = current_pending,
                    reason = %tu.reason,
                    "Deferred job for provider backoff"
                );
            }
            self.notify_queue();
            return Ok(false);
        }

        let msg = if tu.manual_resume_required {
            format!(
                "Paused after repeated provider limits (manual resume required) - provider '{}': {}",
                tu.server_name, tu.reason
            )
        } else if tu.single_retry_only {
            format!(
                "Temporarily paused (auto-retry once) - provider '{}': {}",
                tu.server_name, tu.reason
            )
        } else {
            format!(
                "Temporarily paused (auto-retry) - provider '{}': {}",
                tu.server_name, tu.reason
            )
        };
        let dedup_key = format!(
            "limit|{}|{}|{}",
            tu.server_name, tu.reason, tu.manual_resume_required
        );
        let is_new_event = {
            let mut key_guard = self.last_provider_pause_key.lock();
            if key_guard.as_deref() == Some(dedup_key.as_str()) {
                false
            } else {
                *key_guard = Some(dedup_key);
                true
            }
        };
        job.status = restore_status;
        job.paused = false;
        job.fail_message = msg.clone();
        if !job.warnings.iter().any(|w| w == &msg) {
            job.warnings.push(msg.clone());
        }
        self.store.update_job_progress(job)?;
        if is_new_event {
            let _ = self.store.record_warning("WARNING", &msg);
        }
        if tu.manual_resume_required {
            if is_new_event {
                emit_dual_log!(
                    self,
                    0,
                    "queue",
                    &msg,
                    tracing::warn!(
                        component = "queue",
                        nzo_id = %job.nzo_id,
                        server = %tu.server_name,
                        scope = "global_manual",
                        backoff_secs = 0u64,
                        restore_status = %restore_status.as_str(),
                        reason = %tu.reason,
                        "Paused global queue after repeated provider limits (manual resume required)"
                    )
                );
            } else {
                tracing::debug!(
                    component = "queue",
                    nzo_id = %job.nzo_id,
                    server = %tu.server_name,
                    scope = "global_manual",
                    reason = %tu.reason,
                    "Deduplicated repeated provider manual-pause event"
                );
            }
            *self.provider_limit_backoff_until.lock() = None;
            self.provider_auth_paused.store(true, Ordering::SeqCst);
            self.pause_global_inner(Some(msg), is_new_event, false)
                .await;
        } else {
            if is_new_event {
                emit_dual_log!(
                    self,
                    0,
                    "queue",
                    &msg,
                    tracing::warn!(
                        component = "queue",
                        nzo_id = %job.nzo_id,
                        server = %tu.server_name,
                        scope = "global_backoff",
                        backoff_secs = retry_secs,
                        single_retry_only = tu.single_retry_only,
                        restore_status = %restore_status.as_str(),
                        reason = %tu.reason,
                        "Temporarily paused global queue for provider backoff"
                    )
                );
            } else {
                tracing::debug!(
                    component = "queue",
                    nzo_id = %job.nzo_id,
                    server = %tu.server_name,
                    scope = "global_backoff",
                    backoff_secs = retry_secs,
                    reason = %tu.reason,
                    "Deduplicated repeated provider backoff pause event"
                );
            }
            *self.provider_limit_backoff_until.lock() =
                Some(Timestamp::now() + jiff::SignedDuration::from_secs(retry_secs as i64));
            self.pause_global_for_inner(retry_secs, Some(msg), is_new_event, true, false)
                .await;
        }
        Ok(false)
    }

    pub(super) async fn apply_provider_auth_pause(
        &self,
        job: &mut JobRecord,
        af: ProviderAuthFailure,
        restore_status: JobStatus,
    ) -> Result<()> {
        let msg = format!(
            "Provider '{}' authentication failed: {}",
            af.server_name, af.reason
        );
        let dedup_key = format!("auth|{}|{}", af.server_name, af.reason);
        let is_new_event = {
            let mut key_guard = self.last_provider_pause_key.lock();
            if key_guard.as_deref() == Some(dedup_key.as_str()) {
                false
            } else {
                *key_guard = Some(dedup_key);
                true
            }
        };
        job.status = restore_status;
        job.paused = false;
        job.fail_message = msg.clone();
        if !job.warnings.iter().any(|w| w == &msg) {
            job.warnings.push(msg.clone());
        }
        self.store.update_job_progress(job)?;
        if is_new_event && self.recorded_provider_warnings.lock().insert(msg.clone()) {
            let _ = self.store.record_warning("WARNING", &msg);
        }
        if is_new_event {
            emit_dual_log!(
                self,
                0,
                "queue",
                &msg,
                tracing::warn!(
                    component = "queue",
                    nzo_id = %job.nzo_id,
                    server = %af.server_name,
                    scope = "global_auth",
                    backoff_secs = 0u64,
                    restore_status = %restore_status.as_str(),
                    reason = %af.reason,
                    "Paused global queue due to provider authentication failure"
                )
            );
        } else {
            tracing::debug!(
                component = "queue",
                nzo_id = %job.nzo_id,
                server = %af.server_name,
                scope = "global_auth",
                reason = %af.reason,
                "Deduplicated repeated provider auth pause event"
            );
        }
        self.provider_auth_paused.store(true, Ordering::SeqCst);
        self.pause_global_inner(Some(msg), is_new_event, false)
            .await;
        Ok(())
    }

    pub(super) fn is_provider_fetch_paused(&self) -> bool {
        if self.provider_auth_paused.load(Ordering::SeqCst) {
            return true;
        }
        self.provider_backoff_active() || self.is_global_paused()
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
            let mut timer = self.pause_until.lock();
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
        *self.pause_until.lock() = None;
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
        let (resumed, provider_expired) = {
            let mut timer = self.pause_until.lock();
            let mut provider = self.provider_limit_backoff_until.lock();
            let provider_expired = provider.is_some_and(|until| until <= now);
            if provider_expired {
                *provider = None;
                if !self.provider_auth_paused.load(Ordering::SeqCst) {
                    self.pp_provider_paused_jobs.lock().clear();
                    self.pool.clear_provider_backoffs_for_auto_retry();
                }
            }
            let resumed = timer.is_some_and(|until| until <= now)
                && self.release_user_pause(&mut timer, *provider);
            (resumed, provider_expired)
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
        if resumed || provider_expired || deferred_expired || recovered_woken {
            self.notify_queue();
            true
        } else {
            false
        }
    }

    pub async fn resume_global(&self) {
        let cleared_quota = self.quota_paused.load(Ordering::SeqCst);
        if self.update_quota(Timestamp::now, 0, false, false) {
            self.clear_queue_pause().await;
            return;
        }
        let cleared_auth = {
            let mut timer = self.pause_until.lock();
            *timer = None;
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
        self.global_paused.load(Ordering::SeqCst) || self.quota_paused.load(Ordering::SeqCst)
    }

    pub fn pause_pp(&self) {
        self.pp_paused.store(true, Ordering::SeqCst);
        tracing::info!(
            component = "queue",
            scope = "postproc",
            "Post-processing queue paused"
        );
        self.notify_queue();
    }

    pub fn resume_pp(&self) {
        self.pp_paused.store(false, Ordering::SeqCst);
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
        let prev_status = job.status;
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

    fn apply_resume_job(&self, nzo_id: &str, resume_in_postproc: bool) -> Result<bool> {
        let resumed = self.store.resume_job_tx(nzo_id, resume_in_postproc)?;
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

    pub fn resume_job(&self, nzo_id: &str) -> Result<bool> {
        let Some(job) = self.store.get_job(nzo_id)? else {
            self.clear_resume_pause_state(nzo_id);
            return Ok(false);
        };
        let resume_in_postproc = if job.status == JobStatus::Paused {
            self.can_resume_in_postproc(&job)?
        } else {
            false
        };
        self.apply_resume_job(nzo_id, resume_in_postproc)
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
        self.apply_resume_job(nzo_id, resume_in_postproc)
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
        if self.is_quota_paused() || self.paused_jobs.contains(&job.nzo_id) {
            return true;
        }
        let global_paused = self.is_global_paused();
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

    pub fn request_restart(&self) {
        tracing::info!(component = "engine", scope = "restart", "Restart requested");
        self.restart_requested.store(true, Ordering::SeqCst);
        self.request_shutdown();
        self.restart_notify.notify_waiters();
    }

    pub fn restart_requested(&self) -> bool {
        self.restart_requested.load(Ordering::SeqCst)
    }

    pub async fn wait_for_restart(&self) {
        let notified = self.restart_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.restart_requested.load(Ordering::SeqCst) {
            return;
        }
        notified.await;
    }

    pub async fn wait_restart_requested(&self) {
        self.wait_for_restart().await;
    }

    /// Signal all active download and post-processing workers to stop starting new work,
    /// flush their in-memory article cache to disk, commit pending SQLite updates, and exit cleanly.
    pub fn request_shutdown(&self) {
        tracing::info!(
            component = "engine",
            scope = "shutdown",
            active_downloads = self.active_download_workers.load(Ordering::SeqCst),
            active_postproc = self.active_postproc_workers.load(Ordering::SeqCst),
            "Graceful shutdown requested"
        );
        self.shutdown_requested.store(true, Ordering::SeqCst);
        for (_, c) in self.postproc_cancel.lock().values() {
            c.stop.store(true, Ordering::SeqCst);
        }
        self.stop_all_active_streams();
        self.persist_in_memory_clean_caches();
        self.notify_queue();
        self.shutdown_notify.notify_waiters();
    }

    /// Wait for either shutdown or restart, including a request made before this call.
    pub async fn wait_for_shutdown(&self) {
        let notified = self.shutdown_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if !self.is_shutdown_requested() {
            notified.await;
        }
    }

    fn has_active_workers(&self) -> bool {
        self.active_download_workers.load(Ordering::SeqCst) > 0
            || self.active_postproc_workers.load(Ordering::SeqCst) > 0
    }

    /// Wait up to `timeout` for all active download AND post-processing workers to finish
    /// flushing article cache, completing in-flight post-processing, and committing SQLite state
    /// after `request_shutdown()`.
    pub async fn wait_for_active_flush(&self, timeout: Duration) {
        let start = Instant::now();
        let deadline = start + timeout;
        let abort_after = (timeout / 2).max(Duration::from_millis(250));
        let mut escalated_abort = false;

        while self.has_active_workers() {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            if !escalated_abort
                && self.active_download_workers.load(Ordering::SeqCst) > 0
                && now.duration_since(start) >= abort_after
            {
                escalated_abort = true;
                tracing::warn!(
                    component = "engine",
                    scope = "shutdown",
                    active_downloads = self.active_download_workers.load(Ordering::SeqCst),
                    elapsed_ms = now.duration_since(start).as_millis() as u64,
                    "Escalating shutdown flush: aborting remaining active NNTP streams"
                );
                self.abort_all_active_streams();
            }
            let remaining = deadline.saturating_duration_since(now);
            let notified = self.flush_done_notify.notified();
            if !self.has_active_workers() {
                break;
            }
            let _ = tokio::time::timeout(remaining.min(Duration::from_millis(50)), notified).await;
        }
        if self.has_active_workers() {
            tracing::warn!(
                component = "engine",
                scope = "shutdown",
                active_downloads = self.active_download_workers.load(Ordering::SeqCst),
                active_postproc = self.active_postproc_workers.load(Ordering::SeqCst),
                elapsed_ms = start.elapsed().as_millis() as u64,
                "Shutdown flush timed out with active workers still running"
            );
        }
        // Persist any jobs that finished downloading into `pending_postproc` while shutting down.
        self.persist_in_memory_clean_caches();
        if crate::postproc::pending_async_gc_count() > 0 {
            let gc_budget = deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(250));
            let _ = tokio::time::timeout(
                gc_budget,
                tokio::task::spawn_blocking(crate::postproc::flush_async_gc),
            )
            .await;
        }
    }

    /// Dispatch a daemon startup notification across configured channels.
    pub async fn notify_startup(&self) {
        let cfg = self.config_snapshot();
        self.notifier
            .dispatch(
                &cfg,
                NotifyEvent::Startup,
                "NZBrush Started",
                "NZBrush daemon started",
                None,
                None,
            )
            .await;
    }

    /// Dispatch the initial daemon shutdown notification (before flushing active workers).
    pub async fn notify_shutting_down(&self) {
        let cfg = self.config_snapshot();
        self.notifier
            .dispatch(
                &cfg,
                NotifyEvent::Shutdown,
                "NZBrush: Startup/Shutdown",
                "Shutting down",
                None,
                None,
            )
            .await;
    }

    /// Dispatch the final daemon shutdown notification (after active workers flush cleanly).
    pub async fn notify_shutdown(&self) {
        let cfg = self.config_snapshot();
        self.notifier
            .dispatch(
                &cfg,
                NotifyEvent::Shutdown,
                "NZBrush: Startup/Shutdown",
                "NZBrush shutdown finished",
                None,
                None,
            )
            .await;
    }

    // =========================================================================
    // Ingestion Entrypoints

    pub fn new(cfg: Config) -> Result<Arc<Self>> {
        Self::new_inner(
            cfg,
            None,
            Arc::new(OriginHttpScheduler::default()),
            None,
            None,
        )
    }

    /// Construct an engine bound to a TOML configuration path so runtime config mutations persist
    /// across restarts.
    pub fn with_config_path(cfg: Config, config_path: PathBuf) -> Result<Arc<Self>> {
        Self::with_config_path_and_listener_overrides(cfg, config_path, None, None)
    }

    /// Construct an engine bound to a TOML configuration path while keeping external CLI/env
    /// listener overrides separate from the persisted `Config` values.
    pub fn with_config_path_and_listener_overrides(
        cfg: Config,
        config_path: PathBuf,
        host_override: Option<String>,
        port_override: Option<u16>,
    ) -> Result<Arc<Self>> {
        Self::new_inner(
            cfg,
            Some(config_path),
            Arc::new(OriginHttpScheduler::default()),
            host_override,
            port_override,
        )
    }

    #[cfg(test)]
    pub fn new_with_http_scheduler(
        cfg: Config,
        http_scheduler: Arc<OriginHttpScheduler>,
    ) -> Result<Arc<Self>> {
        Self::new_inner(cfg, None, http_scheduler, None, None)
    }

    fn new_inner(
        mut cfg: Config,
        config_path: Option<PathBuf>,
        http_scheduler: Arc<OriginHttpScheduler>,
        host_override: Option<String>,
        port_override: Option<u16>,
    ) -> Result<Arc<Self>> {
        normalize_loaded_indexers(&mut cfg);
        if cfg.rss_rate_secs.is_none()
            && cfg.rss_rate_mins < nzbrush_core::config::MIN_RECOMMENDED_RSS_RATE_MINS
        {
            tracing::warn!(
                component = "rss",
                rss_rate_mins = cfg.rss_rate_mins,
                recommended_min_mins = nzbrush_core::config::MIN_RECOMMENDED_RSS_RATE_MINS,
                "Configured rss_rate_mins is below the recommended minimum interval; preserving legacy setting"
            );
        }
        cfg.ensure_dirs()?;
        let secret_store = Arc::new(SecretStore::open(&cfg.admin_dir)?);
        let resolved_secrets = resolve_config_secret_refs(&mut cfg, &secret_store)?;
        // Clean up any leftover upload temp files from an abrupt previous shutdown.
        let _ = std::fs::remove_dir_all(cfg.admin_dir.join("upload_tmp"));
        if cfg.bandwidth_limit_bps == 0 && cfg.bandwidth_max_bps > 0 {
            cfg.bandwidth_limit_bps = cfg.bandwidth_max_bps;
        }
        let db_path = cfg.admin_dir.join("nzbrush_state.db");
        let store = Arc::new(StateStore::open_with_secret_store(
            db_path,
            Arc::clone(&secret_store),
        )?);
        for w in &resolved_secrets.warnings {
            tracing::warn!(component = "config", "{w}");
            let _ = store.record_warning("WARNING", w);
        }
        let persisted_stats = store.list_server_stats().unwrap_or_default();
        let pool = Arc::new(ProviderPool::new(
            cfg.servers.clone(),
            cfg.proxy.clone(),
            cfg.articles_per_request,
            cfg.max_art_tries,
            cfg.bandwidth_limit_bps,
            &persisted_stats,
        ));
        let limiter = Arc::new(ResourceLimiter::new(
            cfg.article_cache_limit_bytes,
            cfg.max_inflight_articles,
            cfg.max_open_file_handles,
        ));

        let initial_open_handles = cfg.max_open_file_handles.max(4);
        let open_handles_sem = Arc::new(Semaphore::new(initial_open_handles));
        let initial_log_level = cfg.logging.clamped_log_level();
        let startup_host = cfg.host.trim().to_string();
        let startup_port = cfg.port;
        let startup_url_base = normalize_url_base_str(&cfg.url_base);

        let should_repersist_config = (resolved_secrets.had_plaintext_secrets
            || resolved_secrets.config_needs_repersist)
            && config_path.as_ref().is_some_and(|p| p.is_file());
        let invalidated_secret_refs = resolved_secrets.invalidated_secret_refs;

        let engine = Arc::new(Self {
            config: Arc::new(Mutex::new(cfg)),
            config_write_lock: Mutex::new(()),
            config_path,
            secret_store,
            config_secret_refs: Mutex::new(resolved_secrets.tracked),
            download_quota: Arc::new(quota::Ledger::load(&store)?),
            store,
            pool,
            limiter,
            faults: Arc::new(FaultInjector::new()),
            notifier: Arc::new(Notifier::new()),
            http_scheduler,
            watch_scanner: WatchScanner::new(),
            open_handles_sem,
            open_handles_capacity: AtomicUsize::new(initial_open_handles),
            startup_host,
            startup_port,
            startup_url_base,
            cli_host_override: Mutex::new(host_override),
            cli_port_override: Mutex::new(port_override),
            pending_postproc: Mutex::new(HashMap::new()),
            active_postproc_par2: Mutex::new(HashMap::new()),
            clean_resume_cache: Mutex::new(HashMap::new()),
            clean_par2_cache: Mutex::new(HashMap::new()),
            paused_direct_unpack_cache: Mutex::new(HashMap::new()),
            queue_notify: Arc::new(tokio::sync::Notify::new()),
            config_revision: AtomicU64::new(0),
            auth_epoch: AtomicU64::new(0),
            ui_state_seq: AtomicU64::new(0),
            active_download_ids: Mutex::new(HashSet::new()),
            local_unpack_ids: Mutex::new(HashSet::new()),
            direct_unpack_progress: Mutex::new(HashMap::new()),
            active_postproc_ids: Mutex::new(HashSet::new()),
            postproc_claim_lock: Mutex::new(()),
            next_postproc_claim_token: AtomicU64::new(1),
            publish_lock: Arc::new(Mutex::new(())),
            postproc_cancel: Mutex::new(HashMap::new()),
            global_paused: AtomicBool::new(false),
            pp_paused: AtomicBool::new(false),
            quota_paused: AtomicBool::new(false),
            paused_categories: TrackedStringSet::new(),
            paused_jobs: TrackedStringSet::new(),
            cancelled_jobs: TrackedStringSet::new(),
            cancelled_del_files_jobs: Mutex::new(HashSet::new()),
            last_pause_reason: Mutex::new(None),
            pause_until: Mutex::new(None),
            provider_limit_backoff_until: Mutex::new(None),
            provider_auth_paused: AtomicBool::new(false),
            last_provider_pause_key: Mutex::new(None),
            recorded_provider_warnings: Mutex::new(HashSet::new()),
            pp_provider_paused_jobs: Mutex::new(HashSet::new()),
            deferred_jobs: Mutex::new(HashMap::new()),
            deferred_job_rounds: Mutex::new(HashMap::new()),
            log_level: AtomicU8::new(initial_log_level),
            local_logs: Mutex::new(nzbrush_core::logging::LogRing::default()),
            telemetry_ring: Mutex::new(TelemetryRing::default()),
            live_downloads: live_download::Registry::default(),
            logging_runtime: Mutex::new(None),
            download_dir_bench: Mutex::new(None),
            complete_dir_bench: Mutex::new(None),
            indexer_passwords: Mutex::new(HashMap::new()),
            retry_gate: Mutex::new(HashSet::new()),
            watch_scan_lock: tokio::sync::Mutex::new(()),
            auto_backup_lock: Mutex::new(admin::AutoBackupRunState::default()),
            propagation_post_date_cache: Mutex::new(HashMap::new()),
            propagation_post_date_epoch: AtomicU64::new(0),
            propagation_post_date_warned: Mutex::new(HashSet::new()),
            queue_was_active: AtomicBool::new(false),
            completed_since_idle: AtomicUsize::new(0),
            processed_since_idle: AtomicUsize::new(0),
            restart_requested: AtomicBool::new(false),
            restart_notify: Arc::new(tokio::sync::Notify::new()),
            shutdown_requested: Arc::new(AtomicBool::new(false)),
            shutdown_notify: Arc::new(tokio::sync::Notify::new()),
            drain_interrupt_notify: Arc::new(tokio::sync::Notify::new()),
            active_download_workers: AtomicUsize::new(0),
            active_postproc_workers: AtomicUsize::new(0),
            flush_done_notify: Arc::new(tokio::sync::Notify::new()),
            active_streams: Mutex::new(Vec::new()),
            next_stream_id: AtomicU64::new(1),
            #[cfg(test)]
            retry_pre_apply_hook: Mutex::new(None),
            #[cfg(test)]
            propagation_post_date_post_query_hook: Mutex::new(None),
            #[cfg(test)]
            propagation_post_date_fail_query: AtomicBool::new(false),
            #[cfg(test)]
            direct_unpack_before_volume_hook: Mutex::new(None),
            #[cfg(test)]
            direct_unpack_after_volume_hook: Mutex::new(None),
            #[cfg(test)]
            direct_unpack_fed_log: Arc::new(Mutex::new(Vec::new())),
            #[cfg(test)]
            postproc_before_run_hook: Mutex::new(None),
            #[cfg(test)]
            postproc_claim_after_select_hook: Mutex::new(None),
            #[cfg(test)]
            pause_drain_grace: Mutex::new(None),
        });
        engine.update_quota(Timestamp::now, 0, false, true);

        let mut config_repersist_ok = true;
        if should_repersist_config {
            if let Err(e) = engine.persist_config() {
                config_repersist_ok = false;
                tracing::warn!(
                    component = "config",
                    error = %e,
                    "Failed persisting updated secret references to nzbrush.toml on startup"
                );
            }
        }
        for stale_ref in &invalidated_secret_refs {
            if let Err(e) = engine.secret_store.remove_secret(stale_ref) {
                tracing::warn!(
                    component = "config",
                    error = %e,
                    "Failed removing invalidated indexer secret reference from local secret store"
                );
            }
        }
        if config_repersist_ok {
            engine.prune_orphaned_secrets_on_startup();
        }

        // Apply startup schedule recomputation
        let startup_actions = {
            let c = engine.config.lock();
            startup_effective_actions(&c.schedules, Timestamp::now())
        };
        for act in startup_actions {
            engine.apply_sync_schedule_action(&act);
        }

        Ok(engine)
    }

    /// Conservatively prune `SecretStore` entries that are referenced by neither persisted
    /// `nzbrush.toml` (nor sibling `.bak` copies / live `config_secret_refs`) nor any SQLite table.
    /// Aborts without touching `SecretStore` if config or SQLite cannot be read cleanly.
    fn prune_orphaned_secrets_on_startup(&self) {
        let Some(ref cfg_path) = self.config_path else {
            return;
        };
        let mut live_refs: HashSet<String> = self.config_secret_refs.lock().all_refs().clone();
        if cfg_path.exists() {
            let Ok(raw_toml) = std::fs::read_to_string(cfg_path) else {
                return;
            };
            live_refs.extend(collect_config_secret_refs(&raw_toml));
        }
        let bak_path = PathBuf::from(format!("{}.bak", cfg_path.display()));
        if bak_path.exists() {
            let Ok(bak_toml) = std::fs::read_to_string(&bak_path) else {
                return;
            };
            live_refs.extend(collect_config_secret_refs(&bak_toml));
        }
        let Ok(db_refs) = self.store.collect_all_referenced_secret_refs() else {
            return;
        };
        live_refs.extend(db_refs);
        match self.secret_store.prune_unreferenced_secrets(&live_refs) {
            Ok(pruned) if pruned > 0 => {
                tracing::info!(
                    component = "security",
                    pruned,
                    "Pruned orphaned SecretStore entries on startup"
                );
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(
                    component = "security",
                    error = %e,
                    "Failed pruning orphaned SecretStore entries on startup"
                );
            }
        }
    }

    pub(super) fn apply_sync_schedule_action(&self, action: &ScheduleAction) {
        match action {
            ScheduleAction::PauseDownload => {
                self.global_paused.store(true, Ordering::SeqCst);
                self.drain_interrupt_notify.notify_waiters();
            }
            ScheduleAction::ResumeDownload => {
                self.global_paused.store(false, Ordering::SeqCst);
                self.notify_queue();
            }
            ScheduleAction::PausePostProc => self.pp_paused.store(true, Ordering::SeqCst),
            ScheduleAction::ResumePostProc => {
                self.pp_paused.store(false, Ordering::SeqCst);
                self.notify_queue();
            }
            ScheduleAction::SpeedLimit { bps } => self.set_speed_limit(*bps),
            ScheduleAction::EnableServer { server } => {
                self.pool.set_server_enabled(server, true);
                self.provider_auth_paused.store(false, Ordering::SeqCst);
                *self.provider_limit_backoff_until.lock() = None;
                *self.last_provider_pause_key.lock() = None;
                self.recorded_provider_warnings.lock().clear();
                self.pp_provider_paused_jobs.lock().clear();
                self.deferred_jobs.lock().clear();
                self.deferred_job_rounds.lock().clear();
                tracing::info!(
                    component = "schedule",
                    server = %server,
                    scope = "server",
                    "Enabled NNTP server via schedule"
                );
                self.notify_queue();
            }
            ScheduleAction::DisableServer { server } => {
                self.pool.set_server_enabled(server, false);
                tracing::info!(
                    component = "schedule",
                    server = %server,
                    scope = "server",
                    "Disabled NNTP server via schedule"
                );
            }
            ScheduleAction::PauseCategory { category } => self.pause_category(category),
            ScheduleAction::ResumeCategory { category } => self.resume_category(category),
            ScheduleAction::SetPriority { category, priority } => {
                if let Ok(jobs) = self.store.list_active_jobs() {
                    for j in jobs {
                        if j.category.eq_ignore_ascii_case(category) {
                            let _ = self.change_job_priority(&j.nzo_id, *priority);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_NZB: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="tester@example.com" date="1700000000" subject="&quot;payload.bin&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="512" number="1">seg-1@example.com</segment></segments>
  </file>
</nzb>"#;

    fn build_test_engine() -> (tempfile::TempDir, Arc<NzbEngine>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut cfg = Config::with_base_dir(dir.path());
        cfg.categories.push(CategoryConfig {
            name: "movies".into(),
            ..CategoryConfig::default()
        });
        cfg.categories.push(CategoryConfig {
            name: "tv".into(),
            ..CategoryConfig::default()
        });
        let engine = NzbEngine::new(cfg).expect("engine");
        (dir, engine)
    }

    fn insert_test_job(
        engine: &NzbEngine,
        base_dir: &Path,
        nzo_id: &str,
        category: &str,
        priority: Priority,
    ) -> JobRecord {
        let nzb = parse_nzb(SAMPLE_NZB.as_bytes(), false)
            .expect("parse nzb")
            .document;
        let job = JobRecord {
            nzo_id: nzo_id.to_string(),
            name: format!("job-{nzo_id}"),
            source: JobSource {
                kind: "upload".into(),
                origin: format!("{nzo_id}.nzb"),
                original_filename: None,
            },
            category: category.to_string(),
            priority,
            pp_level: PostProcessLevel::default(),
            script: String::new(),
            password: None,
            status: JobStatus::Queued,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: format!("hash-{nzo_id}"),
            failure_url: None,
            work_dir: base_dir.join("incomplete").join(nzo_id),
            final_dir: None,
            queue_order: 0,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total: 512,
            bytes_downloaded: 0,
            post_date: Some(1_700_000_000),
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        engine.store.insert_job(&job, &nzb).expect("insert job");
        job
    }

    #[tokio::test]
    async fn global_quota_stops_force_streams_and_notifies_once_per_hold() {
        let (dir, engine) = build_test_engine();
        engine.update_config(|cfg| {
            cfg.quota_period = nzbrush_core::config::QuotaPeriod::Day;
            cfg.quota_size_bytes = 100;
            cfg.quota_resume = true;
        });
        let job = insert_test_job(&engine, dir.path(), "forced", "Movies", Priority::Force);
        let control = StreamControl::new();
        engine.active_streams.lock().push(ActiveStreamEntry {
            id: 1,
            nzo_id: job.nzo_id.clone(),
            category_lower: "movies".into(),
            is_force: true,
            control: control.clone(),
        });
        assert!(engine.update_quota(Timestamp::now, 100, false, false));
        assert!(control.is_stop_sending());
        assert!(engine.should_pause_download(&job));
        assert!(engine.select_next_downloadable_job().unwrap().is_none());
        assert!(engine.claim_quota_notification());
        assert!(engine.update_quota(Timestamp::now, 10, false, false));
        assert!(!engine.claim_quota_notification());
        engine.reset_quota();
        assert!(!engine.should_pause_download(&job));
        assert!(engine.update_quota(Timestamp::now, 100, false, false));
        assert!(engine.claim_quota_notification());
    }

    #[tokio::test]
    async fn should_pause_download_covers_fast_path_global_job_category_and_force_modes() {
        let (dir, engine) = build_test_engine();
        let movies_job = insert_test_job(
            &engine,
            dir.path(),
            "nzo_movies",
            "Movies",
            Priority::Normal,
        );
        let tv_job = insert_test_job(&engine, dir.path(), "nzo_tv", "tv", Priority::Normal);
        let force_job =
            insert_test_job(&engine, dir.path(), "nzo_force", "Movies", Priority::Force);

        // 1. Unpaused atomic fast-path: empty sets and global_paused == false.
        assert!(engine.paused_jobs.is_empty());
        assert!(engine.paused_categories.is_empty());
        assert!(engine.cancelled_jobs.is_empty());
        assert!(!engine.should_pause_download(&movies_job));
        assert!(!engine.should_pause_download(&tv_job));
        assert!(!engine.should_pause_download(&force_job));
        assert!(!engine.is_job_paused(&movies_job.nzo_id));
        assert!(!engine.is_job_cancelled(&movies_job.nzo_id));

        // 2. Global pause pauses normal jobs (both stored and live-stream), while Force bypasses.
        engine.pause_global(Some("maintenance".into())).await;
        assert!(engine.should_pause_download(&movies_job));
        assert!(engine.should_pause_download(&tv_job));
        assert!(!engine.should_pause_download(&force_job));

        // Register a live stream for `movies_job` and verify live Force promotion & demotion.
        let ctrl = StreamControl::new();
        engine.active_streams.lock().push(ActiveStreamEntry {
            id: 1,
            nzo_id: movies_job.nzo_id.clone(),
            category_lower: "movies".into(),
            is_force: false,
            control: ctrl.clone(),
        });
        assert!(engine.should_pause_download(&movies_job));
        assert!(engine
            .change_job_priority(&movies_job.nzo_id, Priority::Force)
            .expect("promote to Force"));
        assert!(
            !engine.should_pause_download(&movies_job),
            "live stream promoted to Priority::Force must bypass global pause without DB reload"
        );
        assert!(engine
            .change_job_priority(&movies_job.nzo_id, Priority::Normal)
            .expect("demote to Normal"));
        assert!(
            engine.should_pause_download(&movies_job),
            "live stream demoted from Priority::Force must immediately observe global pause"
        );
        assert!(ctrl.is_stop_sending());
        engine.active_streams.lock().clear();

        engine.resume_global().await;
        assert!(!engine.should_pause_download(&movies_job));

        // 3. Category pause (case-insensitive) pauses matching normal jobs, spares other categories & Force.
        engine.pause_category("MOVIES");
        assert!(!engine.paused_categories.is_empty());
        assert!(engine.should_pause_download(&movies_job));
        assert!(!engine.should_pause_download(&tv_job));
        assert!(!engine.should_pause_download(&force_job));

        // Live category switch on an active stream updates pause decision immediately without cloning sets.
        let tv_ctrl = StreamControl::new();
        engine.active_streams.lock().push(ActiveStreamEntry {
            id: 2,
            nzo_id: tv_job.nzo_id.clone(),
            category_lower: "tv".into(),
            is_force: false,
            control: tv_ctrl.clone(),
        });
        assert!(!engine.should_pause_download(&tv_job));
        engine.refresh_active_streams_for_job(&tv_job.nzo_id, Some("Movies"), Priority::Normal);
        assert!(engine.should_pause_download(&tv_job));
        assert!(tv_ctrl.is_stop_sending());
        engine.active_streams.lock().clear();

        engine.resume_category("movies");
        assert!(engine.paused_categories.is_empty());
        assert!(!engine.should_pause_download(&movies_job));

        // 4. Per-job pause pauses only the targeted job (even if Priority::Force) and restores fast-path on resume.
        assert!(engine
            .pause_job(&movies_job.nzo_id)
            .expect("pause movies job"));
        assert!(!engine.paused_jobs.is_empty());
        assert!(engine.is_job_paused(&movies_job.nzo_id));
        assert!(engine.should_pause_download(&movies_job));
        assert!(!engine.should_pause_download(&tv_job));

        assert!(engine
            .pause_job(&force_job.nzo_id)
            .expect("pause force job"));
        assert!(
            engine.should_pause_download(&force_job),
            "explicit per-job pause must override Priority::Force"
        );

        assert!(engine
            .resume_job(&movies_job.nzo_id)
            .expect("resume movies job"));
        assert!(engine
            .resume_job(&force_job.nzo_id)
            .expect("resume force job"));
        assert!(engine.paused_jobs.is_empty());
        assert!(!engine.should_pause_download(&movies_job));
        assert!(!engine.should_pause_download(&force_job));

        // 5. Cancel tracking maintains accurate atomic emptiness mirror across insert/remove.
        engine
            .cancelled_jobs
            .lock()
            .insert(movies_job.nzo_id.clone());
        assert!(!engine.cancelled_jobs.is_empty());
        assert!(engine.is_job_cancelled(&movies_job.nzo_id));
        assert!(!engine.is_job_cancelled(&tv_job.nzo_id));
        engine.cancelled_jobs.lock().remove(&movies_job.nzo_id);
        assert!(engine.cancelled_jobs.is_empty());
        assert!(!engine.is_job_cancelled(&movies_job.nzo_id));
    }

    #[tokio::test]
    async fn graceful_shutdown_flush_completes_cleanly() {
        let (_dir, engine) = build_test_engine();
        engine.request_shutdown();
        engine
            .wait_for_active_flush(Duration::from_millis(500))
            .await;
        assert!(engine.is_shutdown_requested());
        assert_eq!(crate::postproc::pending_async_gc_count(), 0);
    }
}
