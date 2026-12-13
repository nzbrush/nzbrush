mod par2_fetch;
mod par2_select;
mod perf_telemetry;

use super::checkpoint::{disk_signature_matches, DownloadPhaseOutcome};
use super::*;
use nzbrush_nntp::pool::StatCheckResult;
use nzbrush_nntp::RequiredServerFailure;
use par2_fetch::EnginePar2Fetcher;
use par2_select::{count_par2_sets_in_dir, Par2FetchPause};
#[cfg(test)]
pub(super) use par2_select::{parse_par2_volume_slice_count, select_recovery_volume_batch};
use tracing::Instrument;

/// Clock-skew tolerance for file post timestamps when evaluating propagation delay.
/// Bogus future timestamps beyond this threshold are ignored so they cannot stall a job forever.
const FUTURE_CLOCK_SKEW_TOLERANCE_SECS: i64 = 15 * 60;

/// Releases the schedule loop's in-flight expiry dispatch flag on completion, panic, or abort.
struct ExpiryDispatchGuard(Arc<AtomicBool>);

#[derive(Debug, Clone)]
pub(super) enum PreCheckOutcome {
    Passed,
    FailedEarly,
    RequiredServerFailed(RequiredServerFailure),
    RequiredDeferred(TemporaryProviderUnavailable),
    AbortedRemoved,
    Interrupted,
}

impl Drop for ExpiryDispatchGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl NzbEngine {
    fn load_propagation_job_files(&self, nzo_id: &str) -> Result<Vec<JobFileRecord>> {
        #[cfg(test)]
        if self
            .propagation_post_date_fail_query
            .load(Ordering::Acquire)
        {
            return Err(NzbError::Storage(
                "injected job_files query failure".to_string(),
            ));
        }
        self.store.get_job_files(nzo_id)
    }

    fn clear_propagation_post_date_state(&self) {
        let mut cache = self.propagation_post_date_cache.lock();
        if !cache.is_empty() {
            cache.clear();
        }
        drop(cache);
        let mut warned = self.propagation_post_date_warned.lock();
        if !warned.is_empty() {
            warned.clear();
        }
    }

    fn prune_propagation_post_date_state(&self, jobs: &[JobRecord]) {
        let needs_cache = !self.propagation_post_date_cache.lock().is_empty();
        let needs_warned = !self.propagation_post_date_warned.lock().is_empty();
        if !needs_cache && !needs_warned {
            return;
        }
        let active_ids: HashSet<&str> = jobs.iter().map(|j| j.nzo_id.as_str()).collect();
        if needs_cache {
            self.propagation_post_date_cache
                .lock()
                .retain(|id, _| active_ids.contains(id.as_str()));
        }
        if needs_warned {
            self.propagation_post_date_warned
                .lock()
                .retain(|id| active_ids.contains(id.as_str()));
        }
    }

    pub(super) fn effective_propagation_post_date(&self, job: &JobRecord, now: i64) -> Option<i64> {
        let max_valid = now.saturating_add(FUTURE_CLOCK_SKEW_TOLERANCE_SECS);
        let cached_newest = {
            let cache = self.propagation_post_date_cache.lock();
            cache
                .get(&job.nzo_id)
                .and_then(|(retry_count, bytes_total, dates)| {
                    (*retry_count == job.retry_count && *bytes_total == job.bytes_total).then(
                        || {
                            dates
                                .iter()
                                .copied()
                                .filter(|&d| d > 0 && d <= max_valid)
                                .max()
                        },
                    )
                })
        };

        let newest_file_date = match cached_newest {
            Some(newest) => newest,
            None => {
                let epoch = self.propagation_post_date_epoch.load(Ordering::Acquire);
                let files_res = self.load_propagation_job_files(&job.nzo_id);
                #[cfg(test)]
                if let Some(hook) = self.propagation_post_date_post_query_hook.lock().clone() {
                    hook(&job.nzo_id);
                }
                match files_res {
                    Ok(files) => {
                        let mut warned = self.propagation_post_date_warned.lock();
                        if !warned.is_empty() {
                            warned.remove(&job.nzo_id);
                        }
                        drop(warned);
                        let mut dates: Vec<i64> = files
                            .into_iter()
                            .filter(|f| !f.deleted && f.post_date > 0)
                            .map(|f| f.post_date)
                            .collect();
                        dates.sort_unstable();
                        dates.dedup();
                        let newest = dates.iter().copied().filter(|&d| d <= max_valid).max();
                        let mut cache = self.propagation_post_date_cache.lock();
                        if self.propagation_post_date_epoch.load(Ordering::Acquire) == epoch {
                            cache.insert(
                                job.nzo_id.clone(),
                                (job.retry_count, job.bytes_total, dates),
                            );
                        }
                        newest
                    }
                    Err(e) => {
                        if self
                            .propagation_post_date_warned
                            .lock()
                            .insert(job.nzo_id.clone())
                        {
                            tracing::warn!(
                                component = "pipeline",
                                nzo_id = %job.nzo_id,
                                error = %e,
                                "Failed to query job_files for propagation delay; falling back to job post_date"
                            );
                        }
                        None
                    }
                }
            }
        };

        newest_file_date.or_else(|| job.post_date.filter(|&d| d > 0 && d <= max_valid))
    }

    async fn pause_for_required_server_failure(
        &self,
        job: &mut JobRecord,
        req_fail: RequiredServerFailure,
        elapsed_secs: u64,
        stage: &str,
    ) -> Result<()> {
        let msg = format!(
            "Required server '{}' failed: {}",
            req_fail.server_name, req_fail.reason
        );
        tracing::warn!(
            component = "pipeline",
            nzo_id = %job.nzo_id,
            stage,
            server = %req_fail.server_name,
            reason = %req_fail.reason,
            elapsed_secs,
            "Download paused: required server failed"
        );
        job.status = JobStatus::Queued;
        self.store.update_job_progress(job)?;
        let _ = self.store.record_warning("WARNING", &msg);
        self.provider_auth_paused.store(true, Ordering::SeqCst);
        self.pause_global(Some(msg)).await;
        Ok(())
    }

    /// Pick the next downloadable job respecting global pause, category pause, item pause,
    /// `Force` priority bypass, propagation delay, `top_only`, and jobs already in PP/active download.
    pub(super) fn select_next_downloadable_job(&self) -> Result<Option<JobRecord>> {
        if self.is_shutdown_requested() {
            return Ok(None);
        }
        if self.provider_auth_paused.load(Ordering::SeqCst) {
            return Ok(None);
        }
        if self.provider_backoff_active() {
            return Ok(None);
        }
        let jobs = self.store.list_active_jobs()?;
        if jobs.is_empty() {
            self.clear_propagation_post_date_state();
            return Ok(None);
        }

        let cfg = self.config_snapshot();
        if cfg.propagation_delay_mins == 0 {
            self.clear_propagation_post_date_state();
        } else {
            self.prune_propagation_post_date_state(&jobs);
        }
        let global_paused = self.global_paused.load(Ordering::SeqCst);
        let paused_cats = self.paused_categories.lock().clone();
        let active_dl = self.active_download_ids.lock().clone();
        let active_pp = self.active_postproc_ids.lock().clone();
        let now = Timestamp::now().as_second();

        let mut seen_non_pp = 0usize;
        for job in jobs {
            // Skip jobs that are still fetching an NZB URL, already downloading,
            // or finished downloading and in/awaiting post-processing.
            if matches!(
                job.status,
                JobStatus::Fetching
                    | JobStatus::Downloading
                    | JobStatus::Verifying
                    | JobStatus::Repairing
                    | JobStatus::Unpacking
                    | JobStatus::RunningScript
                    | JobStatus::Moving
            ) {
                continue;
            }
            if active_dl.contains(&job.nzo_id)
                || active_pp.contains(&job.nzo_id)
                || self.is_job_provider_deferred(&job.nzo_id)
            {
                continue;
            }

            let is_top = seen_non_pp == 0;
            seen_non_pp += 1;

            let is_force = job.priority == Priority::Force;

            if job.paused || job.status != JobStatus::Queued || job.priority == Priority::Paused {
                continue;
            }

            if !is_force {
                if global_paused {
                    continue;
                }
                if paused_cats.contains(&job.category.to_ascii_lowercase()) {
                    if cfg.top_only && is_top {
                        return Ok(None);
                    }
                    continue;
                }
                // Propagation delay check: Force skips propagation delay!
                if cfg.propagation_delay_mins > 0 {
                    if let Some(pdate) = self.effective_propagation_post_date(&job, now) {
                        let age_secs = now.saturating_sub(pdate);
                        if age_secs < (cfg.propagation_delay_mins as i64).saturating_mul(60) {
                            if cfg.top_only && is_top {
                                return Ok(None);
                            }
                            continue;
                        }
                    }
                }
            }

            return Ok(Some(job));
        }

        Ok(None)
    }

    /// Pick the next job awaiting post-processing (`JobStatus::Verifying`) when PP is not paused.
    fn select_next_postproc_job(&self) -> Result<Option<JobRecord>> {
        if self.pp_paused.load(Ordering::SeqCst) || self.is_shutdown_requested() {
            return Ok(None);
        }
        let jobs = self.store.list_active_jobs()?;
        if jobs.is_empty() {
            return Ok(None);
        }
        let active_dl = self.active_download_ids.lock().clone();
        let active_pp = self.active_postproc_ids.lock().clone();
        let pp_provider_paused = self.pp_provider_paused_jobs.lock().clone();
        let provider_paused = self.is_provider_fetch_paused();

        for job in jobs {
            if job.status == JobStatus::Verifying
                && !job.paused
                && !active_dl.contains(&job.nzo_id)
                && !active_pp.contains(&job.nzo_id)
                && !self.is_job_provider_deferred(&job.nzo_id)
                && !(provider_paused && pp_provider_paused.contains(&job.nzo_id))
            {
                return Ok(Some(job));
            }
        }
        Ok(None)
    }

    pub(super) async fn run_pre_check(&self, job: &mut JobRecord) -> Result<PreCheckOutcome> {
        let is_removed = || {
            self.cancelled_jobs.lock().contains(&job.nzo_id)
                || matches!(self.store.get_job(&job.nzo_id), Ok(None))
        };
        if is_removed() {
            return Ok(PreCheckOutcome::AbortedRemoved);
        }
        if self.is_shutdown_requested() || self.should_pause_download(job) {
            return Ok(PreCheckOutcome::Interrupted);
        }

        let _ = self
            .store
            .reconcile_par2_recovery_flags(Some(&job.nzo_id))?;
        let files = self.store.get_job_files(&job.nzo_id)?;
        let mut checked = 0usize;
        let mut missing = 0usize;
        for f in files.iter().filter(|f| !f.deleted && !f.is_par2_recovery) {
            if is_removed() {
                return Ok(PreCheckOutcome::AbortedRemoved);
            }
            if self.is_shutdown_requested() || self.should_pause_download(job) {
                return Ok(PreCheckOutcome::Interrupted);
            }
            let segs = self.store.get_file_segments(&job.nzo_id, f.file_index)?;
            let group = f.groups.first().map(|s| s.as_str());
            if let Some(first) = segs.first() {
                checked += 1;
                let bid = format!(
                    "<{}>",
                    first.message_id.trim_matches(|c| c == '<' || c == '>')
                );
                let stat_res = {
                    let shutdown = self.shutdown_notify.notified();
                    tokio::pin!(shutdown);
                    shutdown.as_mut().enable();
                    if self.is_shutdown_requested() {
                        return Ok(PreCheckOutcome::Interrupted);
                    }
                    tokio::select! {
                        res = self.pool.stat_article_checked(&bid, group, f.article_date()) => res,
                        _ = shutdown => return Ok(PreCheckOutcome::Interrupted),
                    }
                };
                if is_removed() {
                    return Ok(PreCheckOutcome::AbortedRemoved);
                }
                if self.is_shutdown_requested() || self.should_pause_download(job) {
                    return Ok(PreCheckOutcome::Interrupted);
                }
                match stat_res {
                    StatCheckResult::Found => {}
                    StatCheckResult::NotFound => {
                        missing += 1;
                    }
                    StatCheckResult::RequiredFailure(rf) => {
                        tracing::warn!(
                            component = "pipeline",
                            nzo_id = %job.nzo_id,
                            server = %rf.server_name,
                            reason = %rf.reason,
                            decision = "pause_required",
                            "Pre-check paused: required server failed"
                        );
                        return Ok(PreCheckOutcome::RequiredServerFailed(rf));
                    }
                    StatCheckResult::RequiredDeferred(tu) => {
                        tracing::warn!(
                            component = "pipeline",
                            nzo_id = %job.nzo_id,
                            server = %tu.server_name,
                            backoff_secs = tu.retry_after_secs,
                            manual_resume = tu.manual_resume_required,
                            reason = %tu.reason,
                            decision = "defer_required_backoff",
                            "Pre-check deferred: required server in temporary backoff"
                        );
                        return Ok(PreCheckOutcome::RequiredDeferred(tu));
                    }
                    StatCheckResult::TemporaryError(err) => {
                        let missing_pct = if checked == 0 {
                            0.0
                        } else {
                            (missing as f64) * 100.0 / (checked as f64)
                        };
                        tracing::warn!(
                            component = "pipeline",
                            nzo_id = %job.nzo_id,
                            checked,
                            missing,
                            missing_pct,
                            decision = "defer",
                            reason = %err,
                            "Pre-check deferred to main download due to provider/network error"
                        );
                        // Any non-required provider, auth, transport, timeout, TLS, or protocol
                        // error is not a confirmed missing article; defer to main download retries
                        // and failover.
                        return Ok(PreCheckOutcome::Passed);
                    }
                }
            }
        }
        if is_removed() {
            return Ok(PreCheckOutcome::AbortedRemoved);
        }
        if self.is_shutdown_requested() || self.should_pause_download(job) {
            return Ok(PreCheckOutcome::Interrupted);
        }
        job.pre_check_done = true;
        self.store.update_job_progress(job)?;
        let has_par2 = files.iter().any(|f| f.is_par2);
        let missing_pct = if checked == 0 {
            0.0
        } else {
            (missing as f64) * 100.0 / (checked as f64)
        };
        let fail_early = checked > 0 && missing == checked && !has_par2;
        let decision = if fail_early { "fail" } else { "pass" };
        if fail_early || missing > 0 {
            tracing::warn!(
                component = "pipeline",
                nzo_id = %job.nzo_id,
                checked,
                missing,
                missing_pct,
                has_par2,
                decision,
                "Pre-check completed"
            );
        } else {
            tracing::info!(
                component = "pipeline",
                nzo_id = %job.nzo_id,
                checked,
                missing,
                missing_pct,
                has_par2,
                decision,
                "Pre-check completed"
            );
        }
        // Fail early if all sampled non-recovery files are missing and no recovery can save them
        if fail_early {
            Ok(PreCheckOutcome::FailedEarly)
        } else {
            Ok(PreCheckOutcome::Passed)
        }
    }

    /// Execute the download phase for the next downloadable job and hand it off to
    /// the concurrent post-processing queue (`JobStatus::Verifying`).
    /// Returns `Ok(true)` if a job was downloaded/handled, `Ok(false)` if none was runnable.
    pub async fn download_next_job(&self) -> Result<bool> {
        let Some(mut job) = self.select_next_downloadable_job()? else {
            self.check_idle_and_end_of_queue().await?;
            return Ok(false);
        };

        // Atomically claim job for download
        {
            let mut active = self.active_download_ids.lock();
            if !active.insert(job.nzo_id.clone()) {
                return Ok(false);
            }
        }
        let _guard = ActiveJobGuard {
            set: &self.active_download_ids,
            nzo_id: job.nzo_id.clone(),
        };
        let _worker_guard =
            ActiveWorkerGuard::enter(&self.active_download_workers, &self.flush_done_notify);

        self.cancelled_jobs.lock().remove(&job.nzo_id);
        self.cancelled_del_files_jobs.lock().remove(&job.nzo_id);
        let dl_start = Instant::now();
        let cfg = self.config_snapshot();
        tracing::info!(
            component = "pipeline",
            nzo_id = %job.nzo_id,
            name = %job.name,
            category = %job.category,
            priority = ?job.priority,
            status = ?job.status,
            bytes_total = job.bytes_total,
            bytes_downloaded = job.bytes_downloaded,
            "Picked job for download"
        );
        let dl_span = tracing::error_span!("download", nzo_id = %job.nzo_id);

        // Optional Pre-Check (STAT sample check before full download)
        if cfg.pre_check
            && !job.pre_check_done
            && !job.recovered_incomplete
            && !self.store.has_resume_progress(&job.nzo_id)?
        {
            match self
                .run_pre_check(&mut job)
                .instrument(dl_span.clone())
                .await?
            {
                PreCheckOutcome::Passed => {}
                PreCheckOutcome::FailedEarly => {
                    let fail_msg =
                        "Pre-check determined job is unrepairable / missing too many articles"
                            .to_string();
                    tracing::warn!(
                        component = "pipeline",
                        nzo_id = %job.nzo_id,
                        name = %job.name,
                        reason = %fail_msg,
                        "Download aborted by pre-check"
                    );
                    self.finalize_failed_job(&mut job, fail_msg, 0, 0).await?;
                    drop(_guard);
                    self.check_idle_and_end_of_queue().await?;
                    return Ok(true);
                }
                PreCheckOutcome::RequiredServerFailed(req_fail) => {
                    for st in self.pool.all_stats() {
                        let _ = self.store.upsert_server_stats(&st);
                    }
                    self.pause_for_required_server_failure(
                        &mut job,
                        req_fail,
                        dl_start.elapsed().as_secs(),
                        "pre_check",
                    )
                    .await?;
                    return Ok(true);
                }
                PreCheckOutcome::RequiredDeferred(tu) => {
                    for st in self.pool.all_stats() {
                        let _ = self.store.upsert_server_stats(&st);
                    }
                    let srv = tu.server_name.clone();
                    let reason = tu.reason.clone();
                    let backoff_secs = tu.retry_after_secs;
                    let scope = tu.scope;
                    let manual_resume = tu.manual_resume_required;
                    let failed = self
                        .apply_provider_limit_pause(&mut job, tu, JobStatus::Queued, 0)
                        .await?;
                    tracing::warn!(
                        component = "pipeline",
                        nzo_id = %job.nzo_id,
                        server = %srv,
                        reason = %reason,
                        backoff_secs,
                        scope = ?scope,
                        manual_resume,
                        exhausted_failed = failed,
                        "Pre-check deferred/paused due to required provider temporary limit"
                    );
                    if failed {
                        drop(_guard);
                        self.check_idle_and_end_of_queue().await?;
                    }
                    return Ok(true);
                }
                PreCheckOutcome::AbortedRemoved => {
                    tracing::info!(
                        component = "pipeline",
                        nzo_id = %job.nzo_id,
                        "Pre-check aborted: job cancelled or deleted"
                    );
                    drop(_guard);
                    self.check_idle_and_end_of_queue().await?;
                    return Ok(true);
                }
                PreCheckOutcome::Interrupted => {
                    if !self.is_shutdown_requested()
                        && self.paused_jobs.lock().contains(&job.nzo_id)
                        && matches!(self.store.get_job(&job.nzo_id), Ok(Some(_)))
                    {
                        job.paused = true;
                        if job.status == JobStatus::Queued {
                            job.status = JobStatus::Paused;
                        }
                        self.store.update_job_progress(&job)?;
                    }
                    tracing::info!(
                        component = "pipeline",
                        nzo_id = %job.nzo_id,
                        shutdown = self.is_shutdown_requested(),
                        "Pre-check interrupted by pause or shutdown"
                    );
                    let was_shutdown = self.is_shutdown_requested();
                    drop(_guard);
                    if !was_shutdown {
                        self.check_idle_and_end_of_queue().await?;
                    }
                    return Ok(!was_shutdown);
                }
            }
        }

        // Download Phase
        job.status = JobStatus::Downloading;
        job.fail_message.clear();
        self.store.update_job_progress(&job)?;

        let dl_res = self.download_job_files(&mut job).instrument(dl_span).await;
        let dl_elapsed = dl_start.elapsed();
        let download_time = dl_elapsed.as_secs();
        let download_duration_ms =
            (dl_elapsed.as_millis() as u64).max(if dl_elapsed.is_zero() { 0 } else { 1 });

        // Sync live provider stats into SQLite (including on error paths).
        for st in self.pool.all_stats() {
            let _ = self.store.upsert_server_stats(&st);
        }

        let is_job_removed = || {
            self.cancelled_jobs.lock().contains(&job.nzo_id)
                || matches!(self.store.get_job(&job.nzo_id), Ok(None))
        };

        let dl_outcome = match dl_res {
            Ok(outcome) => outcome,
            Err(NzbError::Cancelled) => {
                if is_job_removed() {
                    self.cleanup_cancelled_download_dir(&cfg, &job);
                    tracing::info!(
                        component = "pipeline",
                        nzo_id = %job.nzo_id,
                        elapsed_secs = download_time,
                        "Download cancelled"
                    );
                } else {
                    if self.paused_jobs.lock().contains(&job.nzo_id) {
                        job.paused = true;
                        job.status = JobStatus::Paused;
                    } else {
                        job.status = JobStatus::Queued;
                    }
                    self.store.update_job_progress(&job)?;
                    tracing::info!(
                        component = "pipeline",
                        nzo_id = %job.nzo_id,
                        next_status = ?job.status,
                        elapsed_secs = download_time,
                        "Download cancelled before completion; restored job status"
                    );
                }
                drop(_guard);
                self.check_idle_and_end_of_queue().await?;
                return Ok(true);
            }
            Err(NzbError::DiskFull(msg)) => {
                if !is_job_removed() {
                    let clean = sanitize_error_paths_for_config(&msg, &cfg);
                    job.status = JobStatus::Paused;
                    job.paused = true;
                    job.fail_message = clean.clone();
                    if let Err(update_err) = self.store.update_job_progress(&job) {
                        tracing::error!(
                            component = "pipeline",
                            nzo_id = %job.nzo_id,
                            error = %update_err,
                            reason = %clean,
                            "Failed to persist Paused state after disk-full download error"
                        );
                        return Err(NzbError::DiskFull(msg));
                    }
                    tracing::warn!(
                        component = "pipeline",
                        nzo_id = %job.nzo_id,
                        outcome = "Paused",
                        reason = %clean,
                        elapsed_secs = download_time,
                        "Download paused: disk full"
                    );
                    self.notifier
                        .dispatch(
                            &cfg,
                            NotifyEvent::DiskFull,
                            "Disk Full",
                            &clean,
                            Some(&job.category),
                            Some(&job.nzo_id),
                        )
                        .await;
                }
                drop(_guard);
                self.check_idle_and_end_of_queue().await?;
                return Ok(true);
            }
            Err(e) => {
                if !is_job_removed() {
                    let clean = sanitize_error_paths_for_config(&e.to_string(), &cfg);
                    job.status = JobStatus::Paused;
                    job.paused = true;
                    job.fail_message = clean.clone();
                    if let Err(update_err) = self.store.update_job_progress(&job) {
                        tracing::error!(
                            component = "pipeline",
                            nzo_id = %job.nzo_id,
                            error = %update_err,
                            reason = %clean,
                            "Failed to persist Paused state after download error"
                        );
                        return Err(e);
                    }
                    tracing::warn!(
                        component = "pipeline",
                        nzo_id = %job.nzo_id,
                        outcome = "Paused",
                        reason = %clean,
                        elapsed_secs = download_time,
                        "Download paused on recoverable error"
                    );
                    let _ = self.store.record_warning(
                        "WARNING",
                        &format!("Download paused for '{}': {clean}", job.name),
                    );
                }
                drop(_guard);
                self.check_idle_and_end_of_queue().await?;
                return Ok(true);
            }
        };

        match dl_outcome {
            DownloadPhaseOutcome::Cancelled => {
                self.cleanup_cancelled_download_dir(&cfg, &job);
                tracing::info!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    elapsed_secs = download_time,
                    "Download cancelled"
                );
                drop(_guard);
                self.check_idle_and_end_of_queue().await?;
                Ok(true)
            }
            DownloadPhaseOutcome::PausedByUser | DownloadPhaseOutcome::PausedByShutdown => {
                let is_shutdown = matches!(dl_outcome, DownloadPhaseOutcome::PausedByShutdown);
                let job_explicitly_paused = self.paused_jobs.lock().contains(&job.nzo_id);
                if job_explicitly_paused {
                    job.paused = true;
                    job.status = JobStatus::Paused;
                } else {
                    job.status = JobStatus::Queued;
                }
                self.store.update_job_progress(&job)?;
                let pause_reason = if is_shutdown {
                    "shutdown"
                } else if job_explicitly_paused {
                    "user_job_pause"
                } else {
                    "user_queue_or_category_pause"
                };
                tracing::info!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    reason = pause_reason,
                    next_status = ?job.status,
                    elapsed_secs = download_time,
                    "Download paused"
                );
                Ok(true)
            }
            DownloadPhaseOutcome::PausedByRequiredServer(req_fail) => {
                self.pause_for_required_server_failure(
                    &mut job,
                    req_fail,
                    download_time,
                    "download",
                )
                .await?;
                Ok(true)
            }
            DownloadPhaseOutcome::PausedByTemporaryProviderLimit(tu) => {
                let srv = tu.server_name.clone();
                let reason = tu.reason.clone();
                let backoff_secs = tu.retry_after_secs;
                let scope = tu.scope;
                let manual_resume = tu.manual_resume_required;
                let failed = self
                    .apply_provider_limit_pause(&mut job, tu, JobStatus::Queued, download_time)
                    .await?;
                tracing::warn!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    server = %srv,
                    reason = %reason,
                    backoff_secs,
                    scope = ?scope,
                    manual_resume,
                    exhausted_failed = failed,
                    elapsed_secs = download_time,
                    "Download deferred/paused due to temporary provider limit"
                );
                if failed {
                    drop(_guard);
                    self.check_idle_and_end_of_queue().await?;
                }
                Ok(true)
            }
            DownloadPhaseOutcome::PausedByProviderAuth(af) => {
                tracing::warn!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    server = %af.server_name,
                    reason = %af.reason,
                    elapsed_secs = download_time,
                    "Download paused: provider authentication failed"
                );
                self.apply_provider_auth_pause(&mut job, af, JobStatus::Queued)
                    .await?;
                Ok(true)
            }
            DownloadPhaseOutcome::PausedByQuota(reason) => {
                tracing::warn!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    reason = %reason,
                    elapsed_secs = download_time,
                    "Download paused: quota reached"
                );
                job.status = JobStatus::Queued;
                self.store.update_job_progress(&job)?;
                self.quota_paused.store(true, Ordering::SeqCst);
                self.pause_global(Some(reason.clone())).await;
                self.notifier
                    .dispatch(
                        &cfg,
                        NotifyEvent::QuotaReached,
                        "Quota Reached",
                        &reason,
                        Some(&job.category),
                        Some(&job.nzo_id),
                    )
                    .await;
                Ok(true)
            }
            DownloadPhaseOutcome::PausedByDiskFull(msg) => {
                tracing::warn!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    reason = %msg,
                    elapsed_secs = download_time,
                    "Download paused: disk full"
                );
                job.status = JobStatus::Paused;
                job.paused = true;
                job.fail_message = msg.clone();
                self.store.update_job_progress(&job)?;
                self.notifier
                    .dispatch(
                        &cfg,
                        NotifyEvent::DiskFull,
                        "Disk Full",
                        &msg,
                        Some(&job.category),
                        Some(&job.nzo_id),
                    )
                    .await;
                Ok(true)
            }
            DownloadPhaseOutcome::InterruptedForRecovery(msg) => {
                tracing::warn!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    reason = %msg,
                    elapsed_secs = download_time,
                    "Download interrupted for recovery"
                );
                job.status = JobStatus::Paused;
                job.paused = true;
                job.fail_message = msg;
                self.store.update_job_progress(&job)?;
                Ok(true)
            }
            DownloadPhaseOutcome::Failed(reason) => {
                tracing::warn!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    name = %job.name,
                    reason = %reason,
                    elapsed_secs = download_time,
                    "Download failed"
                );
                self.notifier
                    .dispatch(
                        &cfg,
                        NotifyEvent::PostProcessStart,
                        &format!("Post-processing: {}", job.name),
                        "Finalizing failed download",
                        Some(&job.category),
                        Some(&job.nzo_id),
                    )
                    .await;
                self.finalize_failed_job(&mut job, reason, download_time, 0)
                    .await?;
                drop(_guard);
                self.check_idle_and_end_of_queue().await?;
                Ok(true)
            }
            DownloadPhaseOutcome::ReadyForPostProc {
                streaming_par2,
                direct_unpack_report,
                bytes_tried,
                dl_perf,
            } => {
                let du_completed = direct_unpack_report.is_some();
                let streaming_active = streaming_par2.has_registered_specs();
                let streaming_slices = streaming_par2.streaming_verified_slices;
                Self::clear_transient_provider_job_warnings(&mut job);
                self.deferred_jobs.lock().remove(&job.nzo_id);
                self.deferred_job_rounds.lock().remove(&job.nzo_id);
                self.wake_deferred_jobs_for_recovered_providers();
                *self.last_provider_pause_key.lock() = None;
                self.pending_postproc.lock().insert(
                    job.nzo_id.clone(),
                    PendingPostProcData {
                        streaming_par2: Arc::new(*streaming_par2),
                        direct_unpack_report: direct_unpack_report.map(|r| *r),
                        download_time,
                        download_duration_ms,
                        bytes_tried,
                        dl_perf: Some(*dl_perf),
                    },
                );
                job.status = JobStatus::Verifying;
                self.store.update_job_progress(&job)?;
                tracing::info!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    name = %job.name,
                    transition = "Queued -> Verifying",
                    bytes_downloaded = job.bytes_downloaded,
                    bytes_tried,
                    download_secs = download_time,
                    download_ms = download_duration_ms,
                    direct_unpack_completed = du_completed,
                    streaming_par2_active = streaming_active,
                    streaming_verified_slices = streaming_slices,
                    "Download complete; handing off to post-processing"
                );
                // Release download claim before notifying so concurrent PP worker immediately picks up this job
                // while the download worker starts downloading the next job in the queue!
                drop(_guard);
                self.notify_queue();
                Ok(true)
            }
        }
    }

    /// Execute the post-processing phase (verify -> repair -> unpack -> script -> publish)
    /// for the next job waiting in `JobStatus::Verifying`.
    /// Runs independently and concurrently with `download_next_job()`.
    /// Streaming PAR2 state that a clean shutdown saved for a job waiting for
    /// post-processing. Files whose disk signature changed since then lose their state
    /// and are read again by verification.
    fn restore_postproc_par2(&self, job: &JobRecord) -> Option<Arc<StreamingPar2Verifier>> {
        let (clean_files, snap_json) = self.store.take_clean_restart_state(&job.nzo_id).ok()?;
        let cfg = self.config_snapshot();
        if !cfg.par2_streaming_verify {
            return None;
        }
        let snap: StreamingPar2Snapshot = serde_json::from_str(snap_json.as_deref()?).ok()?;
        if cfg.par2_full_md5_verify && !snap.full_md5_verified {
            return None;
        }
        let mut sv = StreamingPar2Verifier::default();
        sv.restore_snapshot(&snap);
        for file in self.store.get_job_files(&job.nzo_id).ok()? {
            if file.deleted || file.is_par2 {
                continue;
            }
            let fpath = job.work_dir.join(&file.filename);
            let clean = clean_files
                .get(&file.file_index)
                .is_some_and(|rec| rec.completed && disk_signature_matches(&fpath, rec));
            if !clean {
                sv.clear_file_state(&file.filename);
            } else {
                sv.record_file_disk_signature(&file.filename, &fpath);
            }
        }
        Some(Arc::new(sv))
    }

    pub async fn postproc_next_job(&self) -> Result<bool> {
        let Some(mut job) = self.select_next_postproc_job()? else {
            self.check_idle_and_end_of_queue().await?;
            return Ok(false);
        };

        struct PostProcCancelGuard<'a> {
            map: &'a Mutex<HashMap<String, PostProcCancel>>,
            nzo_id: String,
        }
        impl Drop for PostProcCancelGuard<'_> {
            fn drop(&mut self) {
                self.map.lock().remove(&self.nzo_id);
            }
        }
        // The cancel handle is registered with the claim, before the History row shows the
        // job as running, so a `cancel_pp` that sees it running always reaches the worker.
        let pp_cancel = PostProcCancel::default();
        {
            let mut active = self.active_postproc_ids.lock();
            if !active.insert(job.nzo_id.clone()) {
                return Ok(false);
            }
            self.postproc_cancel
                .lock()
                .insert(job.nzo_id.clone(), pp_cancel.clone());
        }
        let _pp_cancel_guard = PostProcCancelGuard {
            map: &self.postproc_cancel,
            nzo_id: job.nzo_id.clone(),
        };
        // Claiming and releasing a PP slot changes the History row ("Queued" waiting vs. a
        // running stage) without necessarily writing the job, so bump the update marker on
        // both edges. Declared before `_guard` so it drops after the claim is released.
        struct HistoryUpdateOnDrop<'a>(&'a StateStore);
        impl Drop for HistoryUpdateOnDrop<'_> {
            fn drop(&mut self) {
                let _ = self.0.bump_history_update();
            }
        }
        let _ = self.store.bump_history_update();
        let _history_update = HistoryUpdateOnDrop(&self.store);
        let _guard = ActiveJobGuard {
            set: &self.active_postproc_ids,
            nzo_id: job.nzo_id.clone(),
        };
        let _pp_worker_guard =
            ActiveWorkerGuard::enter(&self.active_postproc_workers, &self.flush_done_notify);

        let handoff = self.pending_postproc.lock().remove(&job.nzo_id);
        // After a restart the handoff is gone; a clean shutdown saved its PAR2 state.
        let restored = handoff
            .is_none()
            .then(|| self.restore_postproc_par2(&job))
            .flatten();
        let (
            streaming_par2,
            direct_unpack_report,
            download_time,
            download_duration_ms,
            bytes_tried,
            dl_perf,
        ) = match handoff {
            Some(d) => (
                Some(d.streaming_par2),
                d.direct_unpack_report,
                d.download_time,
                d.download_duration_ms,
                d.bytes_tried,
                d.dl_perf,
            ),
            None => (
                restored,
                None,
                0,
                0,
                job.bytes_downloaded.max(job.bytes_total),
                None,
            ),
        };
        let retry_streaming_par2 = streaming_par2.clone();
        let retry_direct_unpack_report = direct_unpack_report.clone();
        let retry_dl_perf = dl_perf.clone();
        struct ActivePostProcPar2Guard<'a> {
            map: &'a Mutex<HashMap<String, Arc<StreamingPar2Verifier>>>,
            nzo_id: String,
        }
        impl Drop for ActivePostProcPar2Guard<'_> {
            fn drop(&mut self) {
                self.map.lock().remove(&self.nzo_id);
            }
        }
        if let Some(ref sv) = streaming_par2 {
            self.active_postproc_par2
                .lock()
                .insert(job.nzo_id.clone(), Arc::clone(sv));
        }
        let _active_pp_par2_guard = ActivePostProcPar2Guard {
            map: &self.active_postproc_par2,
            nzo_id: job.nzo_id.clone(),
        };

        // `request_shutdown` raises the flags it finds registered; cover one made just before.
        if self.is_shutdown_requested() {
            pp_cancel.stop.store(true, Ordering::SeqCst);
        }

        let pp_start = Instant::now();
        let cfg = self.config_snapshot();
        let streaming_par2_sets = if streaming_par2
            .as_ref()
            .is_some_and(|sv| sv.has_registered_specs())
        {
            count_par2_sets_in_dir(&job.work_dir)
        } else {
            0
        };
        let streaming_par2_slices = streaming_par2
            .as_ref()
            .map(|sv| sv.streaming_verified_slices)
            .unwrap_or(0);
        let script_label = if job.script.trim().is_empty() {
            "none"
        } else {
            job.script.trim()
        };
        tracing::info!(
            component = "pipeline",
            nzo_id = %job.nzo_id,
            name = %job.name,
            category = %job.category,
            pp_level = ?job.pp_level,
            direct_unpack_completed = direct_unpack_report.is_some(),
            streaming_par2_sets,
            streaming_par2_slices,
            script = %script_label,
            "Post-processing started"
        );
        self.notifier
            .dispatch(
                &cfg,
                NotifyEvent::PostProcessStart,
                &format!("Post-processing: {}", job.name),
                "Starting verification and unpack",
                Some(&job.category),
                Some(&job.nzo_id),
            )
            .await;

        let idx_pw = self
            .indexer_passwords
            .lock()
            .get(&job.nzo_id)
            .cloned()
            .or_else(|| {
                self.store
                    .get_job_indexer_password(&job.nzo_id)
                    .ok()
                    .flatten()
            });
        // Refresh config in case category or settings changed during download
        let pp_cfg = self.config_snapshot();
        let fetcher = EnginePar2Fetcher::new(
            pp_cfg.clone(),
            Arc::clone(&self.store),
            Arc::clone(&self.pool),
            Arc::clone(&self.limiter),
            Arc::clone(&self.faults),
            Arc::clone(&pp_cancel.stop),
            Arc::clone(&pp_cancel.fetch),
            job.nzo_id.clone(),
            job.work_dir.clone(),
        );
        let primary_group = self
            .store
            .get_job_files(&job.nzo_id)
            .ok()
            .and_then(|files| {
                files
                    .into_iter()
                    .find_map(|f| f.groups.into_iter().find(|g| !g.trim().is_empty()))
            })
            .unwrap_or_default();
        let job_id = job.nzo_id.clone();
        self.await_direct_unpack_worker_exit(&job.nzo_id).await;
        let pp_span = tracing::error_span!("postproc", nzo_id = %job_id);
        let pp_outcome = {
            let pp = run_post_processing(
                &pp_cfg,
                &self.store,
                &mut job,
                &primary_group,
                download_time,
                download_duration_ms,
                bytes_tried,
                streaming_par2.clone(),
                direct_unpack_report,
                idx_pw.as_deref(),
                &fetcher,
                &self.faults,
                Arc::clone(&pp_cancel.stop),
            )
            .instrument(pp_span);
            tokio::pin!(pp);
            // The stages poll `stop` themselves; the post-processing script does not, so a
            // `cancel_pp` that arrives while it runs drops the future, which kills the script.
            let mut tick = tokio::time::interval(Duration::from_millis(100));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    res = &mut pp => break res,
                    _ = tick.tick() => {
                        if pp_cancel.user.load(Ordering::SeqCst)
                            && matches!(
                                self.store.get_job(&job_id),
                                Ok(Some(ref j)) if j.status == JobStatus::RunningScript
                            )
                        {
                            break Err(NzbError::Cancelled);
                        }
                    }
                }
            }
        };
        let (par2_warnings, par2_pause, supp_par2_us) = fetcher.into_results();
        if !par2_warnings.is_empty() {
            self.record_provider_warnings(&par2_warnings);
        }
        let finished = matches!(
            pp_outcome,
            Ok(PostProcResult::Completed { .. } | PostProcResult::CompletedPartial { .. })
        );
        if !finished && pp_cancel.user.load(Ordering::SeqCst) && !self.is_shutdown_requested() {
            // `cancel_pp`: whatever stage stopped (or failed because it was stopped), the
            // attempt ends here. A pending provider pause no longer applies.
            drop(par2_pause);
            let (mut stages, script_log) = match pp_outcome {
                Ok(PostProcResult::Failed {
                    stages, script_log, ..
                }) => (stages, script_log),
                Ok(PostProcResult::Paused { stages, .. }) => (stages, None),
                _ => (Vec::new(), None),
            };
            if let Some(ref sl) = script_log {
                let _ = self.store.insert_script_log(sl);
            }
            // Publishing may have committed inside the dropped future.
            if let Ok(Some(stored)) = self.store.get_job(&job_id) {
                if stored.published {
                    job.published = true;
                    job.final_dir = stored.final_dir;
                }
            }
            stages.push(StageLogEntry {
                name: "Abort".into(),
                actions: vec!["Post-processing was aborted by the user".into()],
            });
            job.stage_log.extend(stages);
            job.paused = false;
            let pp_time = pp_start.elapsed().as_secs();
            tracing::warn!(
                component = "pipeline",
                nzo_id = %job.nzo_id,
                outcome = "Aborted",
                reason = "Post-processing was aborted by the user",
                download_secs = download_time,
                postproc_secs = pp_time,
                "Post-processing aborted"
            );
            self.finalize_aborted_job(
                &mut job,
                "Post-processing was aborted".into(),
                download_time,
                pp_time,
            )
            .await?;
            drop(_guard);
            self.check_idle_and_end_of_queue().await?;
            return Ok(true);
        }
        match pp_outcome {
            Ok(PostProcResult::Completed {
                final_dir,
                stages,
                script_log,
                perf: pp_perf,
                ..
            }) => {
                let pp_time = pp_start.elapsed().as_secs();
                let db_t = Instant::now();
                if let Some(ref sl) = script_log {
                    let _ = self.store.insert_script_log(sl);
                }
                Self::clear_transient_provider_job_warnings(&mut job);
                self.pp_provider_paused_jobs.lock().remove(&job.nzo_id);
                self.deferred_jobs.lock().remove(&job.nzo_id);
                self.deferred_job_rounds.lock().remove(&job.nzo_id);
                self.wake_deferred_jobs_for_recovered_providers();
                *self.last_provider_pause_key.lock() = None;
                job.final_dir = Some(final_dir.clone());
                job.published = true;
                job.status = JobStatus::Completed;
                job.completed_at = Some(Timestamp::now().as_second());
                job.stage_log.extend(stages);
                self.refresh_user_editable_job_fields(&mut job);
                self.store.update_job_progress(&job)?;
                self.clear_clean_resume_cache_for_job(&job.nzo_id);
                let _ = self.store.clear_postproc_checkpoint(&job.nzo_id);
                let extra_db_us = duration_to_us(db_t.elapsed());
                let perf = perf_telemetry::build_job_perf_telemetry(
                    dl_perf.as_ref(),
                    &pp_perf,
                    supp_par2_us,
                    pp_start,
                    extra_db_us,
                    true,
                );
                self.record_history_entry_with_perf(
                    &job,
                    download_time,
                    pp_time,
                    Some(perf.clone()),
                )?;
                self.completed_since_idle.fetch_add(1, Ordering::SeqCst);
                self.processed_since_idle.fetch_add(1, Ordering::SeqCst);
                perf_telemetry::log_postproc_completed(
                    &job,
                    &final_dir,
                    download_time,
                    pp_time,
                    &perf,
                );

                self.notifier
                    .dispatch(
                        &pp_cfg,
                        NotifyEvent::Complete,
                        &format!("Completed: {}", job.name),
                        &format!("Published to {}", final_dir.display()),
                        Some(&job.category),
                        Some(&job.nzo_id),
                    )
                    .await;
            }
            Ok(PostProcResult::CompletedPartial {
                final_dir,
                reason,
                stages,
                script_log,
                perf: pp_perf,
                ..
            }) => {
                let pp_time = pp_start.elapsed().as_secs();
                let db_t = Instant::now();
                if let Some(ref sl) = script_log {
                    let _ = self.store.insert_script_log(sl);
                }
                let clean_reason = sanitize_error_paths_for_config(&reason, &pp_cfg);
                job.final_dir = Some(final_dir.clone());
                job.published = true;
                job.status = JobStatus::Failed;
                job.fail_message = clean_reason.clone();
                job.completed_at = Some(Timestamp::now().as_second());
                job.stage_log.extend(stages);
                self.refresh_user_editable_job_fields(&mut job);
                self.store.update_job_progress(&job)?;
                self.clear_clean_resume_cache_for_job(&job.nzo_id);
                let _ = self.store.clear_postproc_checkpoint(&job.nzo_id);
                let extra_db_us = duration_to_us(db_t.elapsed());
                let perf = perf_telemetry::build_job_perf_telemetry(
                    dl_perf.as_ref(),
                    &pp_perf,
                    supp_par2_us,
                    pp_start,
                    extra_db_us,
                    false,
                );
                self.record_history_entry_with_perf(&job, download_time, pp_time, Some(perf))?;
                self.processed_since_idle.fetch_add(1, Ordering::SeqCst);
                tracing::warn!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    outcome = "Failed",
                    partial = true,
                    name = %job.name,
                    reason = %clean_reason,
                    storage = %final_dir.display(),
                    download_secs = download_time,
                    postproc_secs = pp_time,
                    "Post-processing finished with partial/broken output"
                );

                self.notifier
                    .dispatch(
                        &pp_cfg,
                        NotifyEvent::Failed,
                        &format!("Partial/Broken: {}", job.name),
                        &format!("{clean_reason} (published to {})", final_dir.display()),
                        Some(&job.category),
                        Some(&job.nzo_id),
                    )
                    .await;
            }
            Ok(PostProcResult::Paused { reason, stages }) => {
                let clean_reason = sanitize_error_paths_for_config(&reason, &pp_cfg);
                job.status = JobStatus::Paused;
                job.paused = true;
                job.fail_message = clean_reason.clone();
                job.stage_log.extend(stages);
                self.store.update_job_progress(&job)?;
                tracing::warn!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    outcome = "Paused",
                    name = %job.name,
                    reason = %clean_reason,
                    postproc_secs = pp_start.elapsed().as_secs(),
                    "Post-processing paused"
                );
            }
            Ok(PostProcResult::Failed {
                reason,
                stages,
                script_log,
            }) => {
                let pp_time = pp_start.elapsed().as_secs();
                if let Some(ref sl) = script_log {
                    let _ = self.store.insert_script_log(sl);
                }
                tracing::warn!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    outcome = "Failed",
                    name = %job.name,
                    reason = %reason,
                    storage = %job.work_dir.display(),
                    download_secs = download_time,
                    postproc_secs = pp_time,
                    "Post-processing failed"
                );
                job.stage_log.extend(stages);
                self.finalize_failed_job(&mut job, reason, download_time, pp_time)
                    .await?;
            }
            Err(NzbError::Cancelled) => {
                if let Some(pause) = par2_pause {
                    if let Some(sv) = retry_streaming_par2 {
                        self.pending_postproc.lock().insert(
                            job.nzo_id.clone(),
                            PendingPostProcData {
                                streaming_par2: sv,
                                direct_unpack_report: retry_direct_unpack_report,
                                download_time,
                                download_duration_ms,
                                bytes_tried,
                                dl_perf: retry_dl_perf,
                            },
                        );
                    }
                    let mut failed_exhausted = false;
                    let pp_time = pp_start.elapsed().as_secs();
                    match pause {
                        Par2FetchPause::TemporaryLimit(tu) => {
                            let srv = tu.server_name.clone();
                            let reason = tu.reason.clone();
                            let backoff_secs = tu.retry_after_secs;
                            let scope = tu.scope;
                            if tu.scope == ProviderWaitScope::GlobalQueue {
                                self.pp_provider_paused_jobs
                                    .lock()
                                    .insert(job.nzo_id.clone());
                            }
                            failed_exhausted = self
                                .apply_provider_limit_pause(
                                    &mut job,
                                    tu,
                                    JobStatus::Verifying,
                                    download_time,
                                )
                                .await?;
                            tracing::warn!(
                                component = "pipeline",
                                nzo_id = %job.nzo_id,
                                server = %srv,
                                outcome = if failed_exhausted { "Failed" } else { "Paused" },
                                reason = %reason,
                                backoff_secs,
                                scope = ?scope,
                                postproc_secs = pp_time,
                                "Post-processing deferred/paused during PAR2 recovery fetch"
                            );
                        }
                        Par2FetchPause::AuthFailure(af) => {
                            let srv = af.server_name.clone();
                            let reason = af.reason.clone();
                            self.pp_provider_paused_jobs
                                .lock()
                                .insert(job.nzo_id.clone());
                            self.apply_provider_auth_pause(&mut job, af, JobStatus::Verifying)
                                .await?;
                            tracing::warn!(
                                component = "pipeline",
                                nzo_id = %job.nzo_id,
                                server = %srv,
                                outcome = "Paused",
                                reason = %reason,
                                postproc_secs = pp_time,
                                "Post-processing paused during PAR2 recovery fetch: provider auth failed"
                            );
                        }
                        Par2FetchPause::RequiredServer(req_fail) => {
                            tracing::warn!(
                                component = "pipeline",
                                nzo_id = %job.nzo_id,
                                server = %req_fail.server_name,
                                outcome = "Paused",
                                reason = %req_fail.reason,
                                postproc_secs = pp_time,
                                "Post-processing paused during PAR2 recovery fetch: required server failed"
                            );
                            self.pp_provider_paused_jobs
                                .lock()
                                .insert(job.nzo_id.clone());
                            job.status = JobStatus::Verifying;
                            job.paused = false;
                            self.store.update_job_progress(&job)?;
                            self.provider_auth_paused.store(true, Ordering::SeqCst);
                            self.pause_global(Some(format!(
                                "Required server '{}' failed: {}",
                                req_fail.server_name, req_fail.reason
                            )))
                            .await;
                        }
                    }
                    drop(_guard);
                    if failed_exhausted {
                        self.check_idle_and_end_of_queue().await?;
                    }
                    return Ok(true);
                }
                tracing::info!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    outcome = "Aborted",
                    reason = "shutdown",
                    postproc_secs = pp_start.elapsed().as_secs(),
                    "Post-processing interrupted by shutdown"
                );
                // Shutdown interrupted post-processing cleanly before publish; leave job status
                // untouched so `queue_repair` resumes it on restart without marking it Paused.
                drop(_guard);
                return Ok(false);
            }
            Err(NzbError::DiskFull(msg)) => {
                let clean = sanitize_error_paths_for_config(&msg, &pp_cfg);
                job.status = JobStatus::Paused;
                job.paused = true;
                job.fail_message = clean.clone();
                self.store.update_job_progress(&job)?;
                tracing::warn!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    outcome = "Paused",
                    reason = %clean,
                    postproc_secs = pp_start.elapsed().as_secs(),
                    "Post-processing paused: destination disk full"
                );
                self.notifier
                    .dispatch(
                        &pp_cfg,
                        NotifyEvent::DiskFull,
                        "Complete Disk Full",
                        &clean,
                        Some(&job.category),
                        Some(&job.nzo_id),
                    )
                    .await;
            }
            Err(e) => {
                // Recoverable fault (e.g., publish boundary fault): preserve job state!
                let clean = sanitize_error_paths_for_config(&e.to_string(), &pp_cfg);
                job.status = JobStatus::Paused;
                job.paused = true;
                job.fail_message = clean.clone();
                self.store.update_job_progress(&job)?;
                tracing::warn!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    outcome = "Paused",
                    reason = %clean,
                    postproc_secs = pp_start.elapsed().as_secs(),
                    "Post-processing paused on recoverable error"
                );
            }
        }

        drop(_guard);
        self.check_idle_and_end_of_queue().await?;
        Ok(true)
    }

    /// Process a single runnable job step-to-completion synchronously (download + post-process when unpaused).
    /// Returns `Ok(true)` if any work was performed, `Ok(false)` if no runnable download or PP job exists.
    pub async fn process_next_job(&self) -> Result<bool> {
        if self.download_next_job().await? {
            // If post-processing is active, complete the handed-off PP stage immediately for sequential callers
            if !self.pp_paused.load(Ordering::SeqCst) {
                let _ = self.postproc_next_job().await?;
            }
            return Ok(true);
        }
        self.postproc_next_job().await
    }

    /// Process all runnable jobs until the queue has no more runnable download or PP work.
    pub async fn run_until_idle(&self) -> Result<usize> {
        let mut processed = 0usize;
        while self.process_next_job().await? {
            processed += 1;
        }
        Ok(processed)
    }

    async fn check_idle_and_end_of_queue(&self) -> Result<()> {
        if !self.active_download_ids.lock().is_empty()
            || !self.active_postproc_ids.lock().is_empty()
        {
            return Ok(());
        }
        let active = self.store.list_active_jobs()?;
        if active.is_empty() {
            let cfg = self.config_snapshot();
            if cfg.disconnect_on_empty_queue {
                self.pool.disconnect_idle().await;
            }
            if self.queue_was_active.swap(false, Ordering::SeqCst) {
                let completed_cnt = self.completed_since_idle.swap(0, Ordering::SeqCst);
                let processed_cnt = self.processed_since_idle.swap(0, Ordering::SeqCst);
                if processed_cnt > 0 {
                    if let Some(ref eoqs) = cfg.end_queue_script {
                        if !eoqs.trim().is_empty() && !eoqs.eq_ignore_ascii_case("none") {
                            if let Ok(res) =
                                run_end_of_queue_script(&cfg, eoqs, completed_cnt).await
                            {
                                let _ = self.store.insert_script_log(&res.log_record);
                            }
                        }
                    }
                    self.notifier
                        .dispatch(
                            &cfg,
                            NotifyEvent::QueueDone,
                            "Queue Completed",
                            &format!(
                                "Queue finished ({processed_cnt} job(s) processed, {completed_cnt} completed)"
                            ),
                            None,
                            None,
                        )
                        .await;
                }
            }
        }
        Ok(())
    }

    /// Spawn all 5 background daemon loops:
    /// 1. Concurrent download worker
    /// 2. Concurrent post-processing worker (runs in parallel while next job downloads!)
    /// 3. Periodic watch-folder scanner
    /// 4. Periodic RSS poller (honors `rss_rate_secs` or `rss_rate_mins`)
    /// 5. Periodic schedule ticker (fires due schedules promptly when crossing minute boundaries)
    pub fn spawn_background_loops(self: &Arc<Self>) -> BackgroundLoops {
        // Resume or finalize any URL fetch placeholders left in `Fetching` state across restarts.
        self.recover_pending_fetches();

        let mut handles = Vec::new();

        // 1. Download worker loop (event-driven idle wait with 1s safety fallback)
        let dl_eng = self.clone();
        handles.push(tokio::spawn(async move {
            loop {
                if dl_eng.is_shutdown_requested() {
                    break;
                }
                dl_eng.check_timed_pause_expiry();
                let notified = dl_eng.queue_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                match dl_eng.download_next_job().await {
                    Ok(true) => continue,
                    Ok(false) => {
                        let shutdown = dl_eng.shutdown_notify.notified();
                        tokio::pin!(shutdown);
                        shutdown.as_mut().enable();
                        if dl_eng.is_shutdown_requested() {
                            break;
                        }
                        tokio::select! {
                            _ = notified => {}
                            _ = shutdown => break,
                            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                        }
                    }
                    Err(ref err) => {
                        let clean = sanitize_error_paths_for_config(
                            &err.to_string(),
                            &dl_eng.config_snapshot(),
                        );
                        tracing::warn!(
                            component = "pipeline",
                            worker = "download",
                            error = %clean,
                            "Download worker loop error; backing off before retry"
                        );
                        let shutdown = dl_eng.shutdown_notify.notified();
                        tokio::pin!(shutdown);
                        shutdown.as_mut().enable();
                        if dl_eng.is_shutdown_requested() {
                            break;
                        }
                        tokio::select! {
                            _ = shutdown => break,
                            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                        }
                    }
                }
            }
        }));

        // 2. Concurrent Post-Processing worker loop (event-driven idle wait with 1s safety fallback)
        let pp_eng = self.clone();
        handles.push(tokio::spawn(async move {
            loop {
                if pp_eng.is_shutdown_requested() {
                    break;
                }
                pp_eng.check_timed_pause_expiry();
                let notified = pp_eng.queue_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                match pp_eng.postproc_next_job().await {
                    Ok(true) => continue,
                    Ok(false) => {
                        let shutdown = pp_eng.shutdown_notify.notified();
                        tokio::pin!(shutdown);
                        shutdown.as_mut().enable();
                        if pp_eng.is_shutdown_requested() {
                            break;
                        }
                        tokio::select! {
                            _ = notified => {}
                            _ = shutdown => break,
                            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                        }
                    }
                    Err(ref err) => {
                        let clean = sanitize_error_paths_for_config(
                            &err.to_string(),
                            &pp_eng.config_snapshot(),
                        );
                        tracing::warn!(
                            component = "pipeline",
                            worker = "postproc",
                            error = %clean,
                            "Post-processing worker loop error; backing off before retry"
                        );
                        let shutdown = pp_eng.shutdown_notify.notified();
                        tokio::pin!(shutdown);
                        shutdown.as_mut().enable();
                        if pp_eng.is_shutdown_requested() {
                            break;
                        }
                        tokio::select! {
                            _ = shutdown => break,
                            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                        }
                    }
                }
            }
        }));

        // 3. Watch-folder loop
        let w_eng = self.clone();
        handles.push(tokio::spawn(async move {
            loop {
                if w_eng.is_shutdown_requested() {
                    break;
                }
                let notified = w_eng.queue_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let (has_watch, secs) = {
                    let c = w_eng.config.lock();
                    (c.watch_dir.is_some(), c.watch_dir_scan_secs.max(1))
                };
                if has_watch {
                    let _ = w_eng.scan_watch_dir(true).await;
                    let shutdown = w_eng.shutdown_notify.notified();
                    tokio::pin!(shutdown);
                    shutdown.as_mut().enable();
                    if w_eng.is_shutdown_requested() {
                        break;
                    }
                    tokio::select! {
                        _ = shutdown => break,
                        _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
                    }
                } else {
                    let shutdown = w_eng.shutdown_notify.notified();
                    tokio::pin!(shutdown);
                    shutdown.as_mut().enable();
                    if w_eng.is_shutdown_requested() {
                        break;
                    }
                    tokio::select! {
                        _ = notified => {}
                        _ = shutdown => break,
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                    }
                }
            }
        }));

        // 4. Periodic RSS polling loop
        // When an enabled schedule has `ScheduleAction::ReadRss`, scheduled execution owns
        // automatic RSS reads and regular periodic polling is paused (manual `rss_now` still works).
        let rss_eng = self.clone();
        handles.push(tokio::spawn(async move {
            loop {
                if rss_eng.is_shutdown_requested() {
                    break;
                }
                let interval_secs = {
                    let c = rss_eng.config.lock();
                    c.rss_rate_secs
                        .unwrap_or_else(|| c.rss_rate_mins.max(1) * 60)
                        .max(1)
                };
                let shutdown = rss_eng.shutdown_notify.notified();
                tokio::pin!(shutdown);
                shutdown.as_mut().enable();
                if rss_eng.is_shutdown_requested() {
                    break;
                }
                tokio::select! {
                    _ = shutdown => break,
                    _ = tokio::time::sleep(Duration::from_secs(interval_secs)) => {}
                }
                let should_poll = {
                    let c = rss_eng.config.lock();
                    let schedule_owns_rss = c
                        .schedules
                        .iter()
                        .any(|s| s.enabled && matches!(s.action, ScheduleAction::ReadRss));
                    !schedule_owns_rss && !c.rss_feeds.is_empty()
                };
                if should_poll {
                    let _ = rss_eng.poll_rss(false).await;
                }
            }
        }));

        // 5. Periodic Schedule ticker loop (event-driven sleep when idle, minute-boundary ticker when configured)
        let sch_eng = self.clone();
        handles.push(tokio::spawn(async move {
            let mut last_fired_key: Option<(i16, i16, i8, i8)> = None;
            let mut last_expiry_check_key: Option<(i16, i16, i8, i8)> = None;
            let expiry_dispatch_in_flight = Arc::new(AtomicBool::new(false));
            let mut expiry_tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
            loop {
                if sch_eng.is_shutdown_requested() {
                    break;
                }
                let notified = sch_eng.queue_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let now = Timestamp::now();
                let zdt = Offset::UTC.to_datetime(now);
                let key = (zdt.year(), zdt.day_of_year(), zdt.hour(), zdt.minute());
                let (has_schedules, poll_ms) = {
                    let c = sch_eng.config.lock();
                    (!c.schedules.is_empty(), c.schedule_poll_ms.clamp(50, 5000))
                };
                if has_schedules && last_fired_key != Some(key) {
                    last_fired_key = Some(key);
                    let _ = sch_eng.run_schedules_at(now).await;
                }
                while expiry_tasks.try_join_next().is_some() {}
                if last_expiry_check_key != Some(key)
                    && !sch_eng.is_shutdown_requested()
                    && expiry_dispatch_in_flight
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    last_expiry_check_key = Some(key);
                    let expiry_eng = sch_eng.clone();
                    let guard = ExpiryDispatchGuard(Arc::clone(&expiry_dispatch_in_flight));
                    expiry_tasks.spawn(async move {
                        let _guard = guard;
                        let alerts = expiry_eng.check_and_notify_server_expiries().await;
                        for w in alerts {
                            tracing::warn!(component = "nntp", "{w}");
                        }
                    });
                }
                if has_schedules {
                    let shutdown = sch_eng.shutdown_notify.notified();
                    tokio::pin!(shutdown);
                    shutdown.as_mut().enable();
                    if sch_eng.is_shutdown_requested() {
                        break;
                    }
                    tokio::select! {
                        _ = shutdown => break,
                        _ = tokio::time::sleep(Duration::from_millis(poll_ms)) => {}
                    }
                } else {
                    let shutdown = sch_eng.shutdown_notify.notified();
                    tokio::pin!(shutdown);
                    shutdown.as_mut().enable();
                    if sch_eng.is_shutdown_requested() {
                        break;
                    }
                    tokio::select! {
                        _ = notified => {}
                        _ = shutdown => break,
                        _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                    }
                }
            }
        }));

        BackgroundLoops { handles }
    }
}
