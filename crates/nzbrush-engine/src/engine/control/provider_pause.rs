use super::super::*;

impl NzbEngine {
    pub(in crate::engine) fn record_provider_warnings_for_job(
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

    pub(in crate::engine) fn record_provider_warnings(&self, warnings: &[String]) {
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

    pub(in crate::engine) fn clear_transient_provider_job_warnings(job: &mut JobRecord) {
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
    pub(in crate::engine) fn wake_deferred_jobs_for_recovered_providers(&self) -> bool {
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
    pub(in crate::engine) async fn apply_provider_limit_pause(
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

    pub(in crate::engine) async fn apply_provider_auth_pause(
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

    pub(in crate::engine) fn is_provider_fetch_paused(&self) -> bool {
        if self.provider_auth_paused.load(Ordering::SeqCst) {
            return true;
        }
        self.provider_backoff_active() || self.is_global_paused()
    }
}
