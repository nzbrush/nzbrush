mod original_article;
mod par2_fetch;
mod par2_select;
mod perf_telemetry;
mod postproc_lane;
mod postproc_run;
mod selection;

use super::checkpoint::DownloadPhaseOutcome;
use super::control::{DESTINATION_FULL, DOWNLOAD_FULL};
use super::*;
use nzbrush_nntp::RequiredServerFailure;
#[cfg(test)]
pub(super) use par2_select::{parse_par2_volume_slice_count, select_recovery_volume_batch};
use postproc_lane::QueueWorkerKind;
pub(super) use selection::PreCheckOutcome;
use tracing::Instrument;

/// Releases the schedule loop's in-flight expiry dispatch flag on completion, panic, or abort.
struct ExpiryDispatchGuard(Arc<AtomicBool>);

enum ProviderPauseKind {
    RequiredServer(RequiredServerFailure),
    TemporaryLimit(TemporaryProviderUnavailable),
    ProviderAuth(ProviderAuthFailure),
}

impl Drop for ExpiryDispatchGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl NzbEngine {
    pub(super) fn sync_pool_server_stats(&self) {
        for st in self.pool.all_stats() {
            let _ = self.store.upsert_server_stats(&st);
        }
    }

    fn clear_job_provider_deferral_state(&self, job: &mut JobRecord) {
        Self::clear_transient_provider_job_warnings(job);
        self.pp_provider_paused_jobs.lock().remove(&job.nzo_id);
        self.deferred_jobs.lock().remove(&job.nzo_id);
        self.deferred_job_rounds.lock().remove(&job.nzo_id);
        self.wake_deferred_jobs_for_recovered_providers();
        *self.last_provider_pause_key.lock() = None;
    }

    async fn pause_job_on_failure(
        &self,
        cfg: &Config,
        job: &mut JobRecord,
        raw_reason: &str,
        (is_postproc, elapsed_secs): (bool, u64),
        log_msg: &str,
        disk_full_title: Option<&str>,
    ) -> std::result::Result<String, (NzbError, String)> {
        let clean = sanitize_error_paths_for_config(raw_reason, cfg);
        job.status = JobStatus::Paused;
        job.paused = true;
        job.fail_message = match disk_full_title {
            Some(_) if is_postproc => format!("{DESTINATION_FULL}{clean}"),
            Some(_) => format!("{DOWNLOAD_FULL}{clean}"),
            None => clean.clone(),
        };
        if let Err(e) = self.store.update_job_progress(job) {
            return Err((e, clean));
        }
        if is_postproc {
            tracing::warn!(
                component = "pipeline",
                nzo_id = %job.nzo_id,
                outcome = "Paused",
                name = %job.name,
                reason = %clean,
                postproc_secs = elapsed_secs,
                "{log_msg}"
            );
        } else {
            tracing::warn!(
                component = "pipeline",
                nzo_id = %job.nzo_id,
                outcome = "Paused",
                name = %job.name,
                reason = %clean,
                elapsed_secs,
                "{log_msg}"
            );
        }
        if let Some(title) = disk_full_title {
            self.notifier
                .dispatch(
                    cfg,
                    NotifyEvent::DiskFull,
                    title,
                    &clean,
                    Some(&job.category),
                    Some(&job.nzo_id),
                )
                .await;
        }
        Ok(clean)
    }

    async fn handle_provider_pause(
        &self,
        job: &mut JobRecord,
        kind: ProviderPauseKind,
        stage: &'static str,
        next_status: JobStatus,
        download_secs: u64,
        stage_elapsed_secs: u64,
    ) -> Result<bool> {
        let is_postproc = next_status == JobStatus::Verifying;
        match kind {
            ProviderPauseKind::RequiredServer(req_fail) => {
                let msg = format!(
                    "Required server '{}' failed: {}",
                    req_fail.server_name, req_fail.reason
                );
                tracing::warn!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    stage,
                    server = %req_fail.server_name,
                    outcome = "Paused",
                    reason = %req_fail.reason,
                    elapsed_secs = stage_elapsed_secs,
                    "Pipeline paused: required server failed"
                );
                if is_postproc {
                    self.pp_provider_paused_jobs
                        .lock()
                        .insert(job.nzo_id.clone());
                    job.paused = false;
                }
                job.status = next_status;
                self.store.update_job_progress(job)?;
                if !is_postproc {
                    let _ = self.store.record_warning("WARNING", &msg);
                }
                self.provider_auth_paused.store(true, Ordering::SeqCst);
                self.pause_global(Some(msg)).await;
                Ok(false)
            }
            ProviderPauseKind::TemporaryLimit(tu) => {
                let srv = tu.server_name.clone();
                let reason = tu.reason.clone();
                let backoff_secs = tu.retry_after_secs;
                let scope = tu.scope;
                let manual_resume = tu.manual_resume_required;
                if is_postproc && scope == ProviderWaitScope::GlobalQueue {
                    self.pp_provider_paused_jobs
                        .lock()
                        .insert(job.nzo_id.clone());
                }
                let failed = self
                    .apply_provider_limit_pause(job, tu, next_status, download_secs)
                    .await?;
                tracing::warn!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    stage,
                    server = %srv,
                    outcome = if failed { "Failed" } else { "Paused" },
                    reason = %reason,
                    backoff_secs,
                    scope = ?scope,
                    manual_resume,
                    exhausted_failed = failed,
                    elapsed_secs = stage_elapsed_secs,
                    "Pipeline deferred/paused due to temporary provider limit"
                );
                Ok(failed)
            }
            ProviderPauseKind::ProviderAuth(af) => {
                let srv = af.server_name.clone();
                let reason = af.reason.clone();
                if is_postproc {
                    self.pp_provider_paused_jobs
                        .lock()
                        .insert(job.nzo_id.clone());
                }
                self.apply_provider_auth_pause(job, af, next_status).await?;
                tracing::warn!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    stage,
                    server = %srv,
                    outcome = "Paused",
                    reason = %reason,
                    elapsed_secs = stage_elapsed_secs,
                    "Pipeline paused: provider authentication failed"
                );
                Ok(false)
            }
        }
    }

    async fn hold_download_floor(
        &self,
        job: &JobRecord,
        reason: &str,
        dir: &std::path::Path,
        limit: u64,
    ) {
        if limit == 0 {
            return;
        }
        let cfg = self.config_snapshot();
        if cfg.min_free_space_bytes == limit
            && cfg.download_dir == dir
            && !self.download_floor_paused.swap(true, Ordering::AcqRel)
        {
            self.drain_interrupt_notify.notify_waiters();
            self.notify_queue();
            tracing::warn!(component="queue",%reason,"Download queue held for free space");
            self.notifier
                .dispatch(
                    &cfg,
                    NotifyEvent::DiskFull,
                    "Disk Full",
                    reason,
                    Some(&job.category),
                    Some(&job.nzo_id),
                )
                .await;
        }
    }

    /// Execute the download phase for the next downloadable job and hand it off to
    /// the concurrent post-processing queue (`JobStatus::Verifying`).
    /// Returns `Ok(true)` if a job was downloaded/handled, `Ok(false)` if none was runnable.
    pub async fn download_next_job(&self) -> Result<bool> {
        if self.update_quota(Timestamp::now, 0, false, false) {
            return Ok(false);
        }
        let Some((job, guard)) = self.claim_next_downloadable_job()? else {
            self.check_idle_and_end_of_queue().await?;
            return Ok(false);
        };

        // Reserve only an in-memory slot while checking the common volume. No
        // per-job transition, STAT request or directory write before this gate.
        let floor = {
            let cfg = self.config.lock();
            (cfg.min_free_space_bytes > 0)
                .then(|| (cfg.download_dir.clone(), cfg.min_free_space_bytes))
        };
        if let Some((dir, limit)) = floor {
            if let Some(reason) = crate::space_warning(&dir, limit, "Download folder").await {
                Box::pin(self.hold_download_floor(&job, &reason, &dir, limit)).await;
                return Ok(false);
            }
            if self.should_pause_download(&job)
                || self.is_job_cancelled(&job.nzo_id)
                || self.is_shutdown_requested()
            {
                return Ok(false);
            }
        }

        let mut checkpoint = quota::Checkpoint::arm(&self.download_quota, &self.store);
        let outcome = Box::pin(self.download_selected_job(job, guard)).await;
        self.flush_quota_async().await;
        checkpoint.disarm();
        outcome
    }

    async fn download_selected_job(
        &self,
        mut job: JobRecord,
        _guard: ActiveJobGuard<'_>,
    ) -> Result<bool> {
        let _worker_guard =
            ActiveWorkerGuard::enter(&self.active_download_workers, &self.flush_done_notify);
        let _awake = self.wake.enter();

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

        // Optional availability check before full download
        if (cfg.pre_check || (cfg.fast_fail && cfg.fail_hopeless_jobs))
            && !job.pre_check_done
            && !job.recovered_incomplete
            && !self.store.has_resume_progress(&job.nzo_id)?
        {
            match self
                .run_pre_check(&mut job, &cfg)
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
                    self.sync_pool_server_stats();
                    self.handle_provider_pause(
                        &mut job,
                        ProviderPauseKind::RequiredServer(req_fail),
                        "pre_check",
                        JobStatus::Queued,
                        0,
                        dl_start.elapsed().as_secs(),
                    )
                    .await?;
                    return Ok(true);
                }
                PreCheckOutcome::RequiredDeferred(tu) => {
                    self.sync_pool_server_stats();
                    if self
                        .handle_provider_pause(
                            &mut job,
                            ProviderPauseKind::TemporaryLimit(tu),
                            "pre_check",
                            JobStatus::Queued,
                            0,
                            dl_start.elapsed().as_secs(),
                        )
                        .await?
                    {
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
                        && self.is_job_paused(&job.nzo_id)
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

        let mut trace = Vec::new();
        let dl_res = self
            .download_with_trace(&mut job, &mut trace)
            .instrument(dl_span)
            .await;
        let dl_elapsed = dl_start.elapsed();
        let download_time = dl_elapsed.as_secs();
        let download_duration_ms =
            (dl_elapsed.as_millis() as u64).max(if dl_elapsed.is_zero() { 0 } else { 1 });

        // Sync live provider stats into SQLite (including on error paths).
        self.sync_pool_server_stats();

        let is_job_removed = || {
            self.is_job_cancelled(&job.nzo_id)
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
                    if self.is_job_paused(&job.nzo_id) {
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
                    if let Err((update_err, clean)) = self
                        .pause_job_on_failure(
                            &cfg,
                            &mut job,
                            &msg,
                            (false, download_time),
                            "Download paused: disk full",
                            Some("Disk Full"),
                        )
                        .await
                    {
                        tracing::error!(
                            component = "pipeline",
                            nzo_id = %job.nzo_id,
                            error = %update_err,
                            reason = %clean,
                            "Failed to persist Paused state after disk-full download error"
                        );
                        return Err(NzbError::DiskFull(msg));
                    }
                }
                drop(_guard);
                self.check_idle_and_end_of_queue().await?;
                return Ok(true);
            }
            Err(e) => {
                if !is_job_removed() {
                    let clean = match self
                        .pause_job_on_failure(
                            &cfg,
                            &mut job,
                            &e.to_string(),
                            (false, download_time),
                            "Download paused on recoverable error",
                            None,
                        )
                        .await
                    {
                        Ok(clean) => clean,
                        Err((update_err, clean)) => {
                            tracing::error!(
                                component = "pipeline",
                                nzo_id = %job.nzo_id,
                                error = %update_err,
                                reason = %clean,
                                "Failed to persist Paused state after download error"
                            );
                            return Err(e);
                        }
                    };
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

        // Paused data must never be mistaken for completed or missing data.
        if matches!(dl_outcome, DownloadPhaseOutcome::ReadyForPostProc { .. }) {
            let paused = self.store.rpc_paused_files(&job.nzo_id)?;
            if !paused.is_empty()
                && self
                    .store
                    .get_job_files(&job.nzo_id)?
                    .iter()
                    .any(|f| !f.is_par2 && paused.contains(&f.file_index))
            {
                self.pause_for_held_files(&job.nzo_id)?;
                job.paused = true;
                job.status = JobStatus::Paused;
                self.store.update_job_progress(&job)?;
                return Ok(true);
            }
        }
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
            DownloadPhaseOutcome::PausedByUser
            | DownloadPhaseOutcome::PausedByShutdown
            | DownloadPhaseOutcome::PausedBySpaceFloor(_) => {
                if let DownloadPhaseOutcome::PausedBySpaceFloor(reason) = &dl_outcome {
                    Box::pin(self.hold_download_floor(
                        &job,
                        reason,
                        &cfg.download_dir,
                        cfg.min_free_space_bytes,
                    ))
                    .await;
                }
                let is_shutdown = matches!(dl_outcome, DownloadPhaseOutcome::PausedByShutdown);
                let job_explicitly_paused = self.is_job_paused(&job.nzo_id);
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
                } else if matches!(dl_outcome, DownloadPhaseOutcome::PausedBySpaceFloor(_)) {
                    "download_space_floor"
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
                if !is_shutdown
                    && self.should_pause_download(&job)
                    && self.active_streams.lock().is_empty()
                    && self.par2_fetch_progress().is_empty()
                    && (self.is_global_paused()
                        || self.select_next_downloadable_job().ok().flatten().is_none())
                {
                    self.pool.disconnect_idle().await;
                    self.pool.clear_speed_meter();
                }
                drop(_guard);
                self.run_post_job_housekeeping();
                Ok(true)
            }
            DownloadPhaseOutcome::PausedByRequiredServer(req_fail) => {
                self.handle_provider_pause(
                    &mut job,
                    ProviderPauseKind::RequiredServer(req_fail),
                    "download",
                    JobStatus::Queued,
                    download_time,
                    download_time,
                )
                .await?;
                Ok(true)
            }
            DownloadPhaseOutcome::PausedByTemporaryProviderLimit(tu) => {
                if self
                    .handle_provider_pause(
                        &mut job,
                        ProviderPauseKind::TemporaryLimit(tu),
                        "download",
                        JobStatus::Queued,
                        download_time,
                        download_time,
                    )
                    .await?
                {
                    drop(_guard);
                    self.check_idle_and_end_of_queue().await?;
                }
                Ok(true)
            }
            DownloadPhaseOutcome::PausedByProviderAuth(af) => {
                self.handle_provider_pause(
                    &mut job,
                    ProviderPauseKind::ProviderAuth(af),
                    "download",
                    JobStatus::Queued,
                    download_time,
                    download_time,
                )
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
                if !self.update_quota(Timestamp::now, 0, false, false)
                    || !self.claim_quota_notification()
                {
                    return Ok(true);
                }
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
                self.pause_job_on_failure(
                    &cfg,
                    &mut job,
                    &msg,
                    (false, download_time),
                    "Download paused: disk full",
                    Some("Disk Full"),
                )
                .await
                .map_err(|(e, _)| e)?;
                Ok(true)
            }
            DownloadPhaseOutcome::InterruptedForRecovery(msg) => {
                self.pause_job_on_failure(
                    &cfg,
                    &mut job,
                    &msg,
                    (false, download_time),
                    "Download interrupted for recovery",
                    None,
                )
                .await
                .map_err(|(e, _)| e)?;
                Ok(true)
            }
            // Only the existing recovery checks can declare terminal data loss.
            // Never stop a job on the estimated percentage alone.
            DownloadPhaseOutcome::Failed(reason)
                if cfg.pause_on_missing_data
                    && reason == super::download::ARTICLES_MISSING
                    && !self
                        .store
                        .has_ranked_alternative(&job.nzo_id)
                        .unwrap_or(false) =>
            {
                if !is_job_removed() {
                    job.paused = true;
                    job.status = JobStatus::Paused;
                    job.fail_message =
                        "Paused: missing articles with no usable recovery data".into();
                    self.paused_jobs.lock().insert(job.nzo_id.clone());
                    self.store.update_job_progress(&job)?;
                    self.notify_queue();
                }
                drop(_guard);
                self.check_idle_and_end_of_queue().await?;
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
                self.finalize_failed_job_with(&mut job, reason, download_time, 0, true, &trace)
                    .await?;
                drop(_guard);
                self.check_idle_and_end_of_queue().await?;
                Ok(true)
            }
            DownloadPhaseOutcome::ReadyForPostProc {
                streaming_par2,
                direct_unpack_report,
                segments_missing,
                bytes_tried,
                dl_perf,
            } => {
                let du_completed = direct_unpack_report.is_some();
                let streaming_active = streaming_par2.has_registered_specs();
                let streaming_slices = streaming_par2.streaming_verified_slices;
                self.clear_job_provider_deferral_state(&mut job);
                self.pending_postproc.lock().insert(
                    job.nzo_id.clone(),
                    PendingPostProcData {
                        streaming_par2: Arc::new(*streaming_par2),
                        direct_unpack_report: direct_unpack_report.map(|r| *r),
                        segments_missing,
                        download_time,
                        download_duration_ms,
                        bytes_tried,
                        dl_perf: Some(*dl_perf),
                        fast_lane_disqualified: false,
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
                self.run_post_job_housekeeping();
                self.notify_queue();
                Ok(true)
            }
        }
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
        // Keep the full pipeline state machine off the caller’s stack.
        while Box::pin(self.process_next_job()).await? {
            processed += 1;
        }
        Ok(processed)
    }

    pub(super) async fn check_idle_and_end_of_queue(&self) -> Result<()> {
        if !self.active_download_ids.lock().is_empty()
            || !self.active_postproc_ids.lock().is_empty()
        {
            return Ok(());
        }
        let active = self.store.list_active_jobs()?;
        let standby = self.store.standby_candidates()?;
        if active.iter().all(|job| standby.contains(&job.nzo_id)) {
            let cfg = self.config_snapshot();
            if cfg.disconnect_on_empty_queue {
                self.pool.disconnect_idle().await;
            }
            if self.queue_was_active.swap(false, Ordering::SeqCst) {
                self.run_post_job_housekeeping();
                let completed_cnt = self.completed_since_idle.swap(0, Ordering::SeqCst);
                let processed_cnt = self.processed_since_idle.swap(0, Ordering::SeqCst);
                if processed_cnt > 0 {
                    if let Some(ref eoqs) = cfg.end_queue_script {
                        if !eoqs.trim().is_empty()
                            && !eoqs.eq_ignore_ascii_case("none")
                            && self.claim_completion_script(&cfg, eoqs)
                        {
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

    pub(super) async fn sleep_until_shutdown(&self, dur: Duration) -> bool {
        let shutdown = self.shutdown_notify.notified();
        tokio::pin!(shutdown);
        shutdown.as_mut().enable();
        if self.is_shutdown_requested() {
            return true;
        }
        tokio::select! {
            _ = shutdown => true,
            _ = tokio::time::sleep(dur) => false,
        }
    }

    pub(super) async fn wait_notified_or_shutdown(
        &self,
        notified: std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>,
        fallback: Duration,
    ) -> bool {
        let shutdown = self.shutdown_notify.notified();
        tokio::pin!(shutdown);
        shutdown.as_mut().enable();
        if self.is_shutdown_requested() {
            return true;
        }
        tokio::select! {
            _ = notified => false,
            _ = shutdown => true,
            _ = tokio::time::sleep(fallback) => false,
        }
    }

    /// Spawn background daemon loops:
    /// 1. Concurrent download worker
    /// 2. Concurrent post-processing worker (runs in parallel while next job downloads!)
    /// 3. Concurrent fast-lane post-processing worker (bypasses heavy repair/unpack head-of-line blocking)
    /// 4. Periodic watch-folder scanner
    /// 5. Periodic RSS poller (honors `rss_rate_secs` or `rss_rate_mins`)
    /// 6. Periodic schedule ticker (fires due schedules promptly when crossing minute boundaries)
    pub fn spawn_background_loops(self: &Arc<Self>) -> BackgroundLoops {
        // Resume or finalize any URL fetch placeholders left in `Fetching` state across restarts.
        self.recover_pending_fetches();

        let mut loops = BackgroundLoops {
            handles: Vec::new(),
            failed: Arc::new(AtomicBool::new(false)),
        };
        for slot in 0..Config::MAX_DOWNLOAD_JOBS {
            self.supervise(
                &mut loops,
                "download",
                self.clone()
                    .run_queue_worker_loop(QueueWorkerKind::Download(slot)),
            );
        }
        for (kind, name) in [
            (QueueWorkerKind::PostProc, "postproc"),
            (QueueWorkerKind::ParallelPostProc, "parallel_postproc"),
            (QueueWorkerKind::FastPostProc, "fast_postproc"),
        ] {
            self.supervise(&mut loops, name, self.clone().run_queue_worker_loop(kind));
        }

        let disk_eng = self.clone();
        self.supervise(&mut loops, "disk", async move {
            while !disk_eng.sleep_until_shutdown(Duration::from_secs(30)).await {
                if disk_eng.config.lock().fulldisk_autoresume {
                    let engine = disk_eng.clone();
                    if !matches!(
                        tokio::task::spawn_blocking(move || engine.resume_after_disk_pressure())
                            .await,
                        Ok(Ok(()))
                    ) {
                        tracing::warn!("Could not recheck disk-paused jobs");
                    }
                }
            }
        });

        self.supervise(&mut loops, "updates", self.clone().run_update_checks());

        // 3. Watch-folder loop
        let w_eng = self.clone();
        self.supervise(&mut loops, "watch", async move {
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
                    if w_eng.scan_watch_dir(true).await.is_err() {
                        tracing::warn!(
                            component = "watch",
                            "Watch scan failed; retrying on next tick"
                        );
                    }
                    if w_eng.sleep_until_shutdown(Duration::from_secs(secs)).await {
                        break;
                    }
                } else if w_eng
                    .wait_notified_or_shutdown(notified, Duration::from_secs(5))
                    .await
                {
                    break;
                }
            }
        });

        // 4. Periodic RSS polling loop
        // When an enabled schedule has `ScheduleAction::ReadRss`, scheduled execution owns
        // automatic RSS reads and regular periodic polling is paused (manual `rss_now` still works).
        let rss_eng = self.clone();
        self.supervise(&mut loops, "rss", async move {
            let mut last = std::collections::HashMap::new();
            while !rss_eng.is_shutdown_requested() {
                let (wait, batch) = {
                    let cfg = rss_eng.config.lock();
                    let now = tokio::time::Instant::now();
                    let global = cfg
                        .rss_rate_secs
                        .unwrap_or_else(|| cfg.rss_rate_mins.saturating_mul(60));
                    let scheduled = cfg
                        .schedules
                        .iter()
                        .any(|s| s.enabled && matches!(s.action, ScheduleAction::ReadRss));
                    let mut due = Vec::new();
                    let mut wait = Duration::from_secs(5);
                    last.retain(|name, _| {
                        cfg.rss_feeds.iter().any(|f| f.enabled && &f.name == name)
                    });
                    if !scheduled {
                        for f in cfg.rss_feeds.iter().filter(|f| f.enabled) {
                            let elapsed =
                                now.duration_since(*last.entry(f.name.clone()).or_insert(now));
                            let interval = Duration::from_secs(f.interval_secs(global));
                            if elapsed >= interval {
                                due.push(f.clone());
                            } else {
                                wait = wait.min(interval - elapsed);
                            }
                        }
                    } else {
                        // A hot change can release scheduled ownership mid-sleep.
                        // Recheck within the shortest enabled polling interval.
                        last.clear();
                        for feed in cfg.rss_feeds.iter().filter(|f| f.enabled) {
                            wait = wait.min(Duration::from_secs(feed.interval_secs(global)));
                        }
                    }
                    (wait, (!due.is_empty()).then(|| (cfg.clone(), due)))
                };
                if let Some((cfg, due)) = batch {
                    let _ = rss_eng.poll_rss_feeds_list(&cfg, &due, false).await;
                    for f in due {
                        last.insert(f.name, tokio::time::Instant::now());
                    }
                    continue;
                }
                if rss_eng.sleep_until_shutdown(wait).await {
                    break;
                }
            }
        });

        // 5. Periodic Schedule ticker loop (event-driven sleep when idle, minute-boundary ticker when configured)
        let sch_eng = self.clone();
        self.supervise(&mut loops, "scheduler", async move {
            let mut last_fired_key: Option<(i16, i16, i8, i8)> = None;
            let mut last_retention_key = None;
            let mut last_expiry_check_key: Option<(i16, i16, i8, i8)> = None;
            let mut last_auto_backup_check_key: Option<(i16, i16, i8, i8)> = None;
            let mut last_telemetry_sample: Option<Instant> = None;
            let expiry_dispatch_in_flight = Arc::new(AtomicBool::new(false));
            let auto_backup_dispatch_in_flight = Arc::new(AtomicBool::new(false));
            let mut expiry_tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
            let mut auto_backup_tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
            loop {
                if sch_eng.is_shutdown_requested() {
                    break;
                }
                let notified = sch_eng.queue_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if last_telemetry_sample
                    .map(|t| t.elapsed() >= telemetry_ring::TELEMETRY_SAMPLE_INTERVAL)
                    .unwrap_or(true)
                {
                    sch_eng.record_telemetry_sample();
                    last_telemetry_sample = Some(Instant::now());
                }
                let now = Timestamp::now();
                sch_eng.update_quota(Timestamp::now, 0, false, false);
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
                if last_retention_key != Some(key) {
                    use nzbrush_core::config::HistoryRetention;
                    last_retention_key = Some(key);
                    let policy = HistoryRetention::parse(&sch_eng.config.lock().history_retention);
                    if let Some(policy) = policy.filter(|p| *p != HistoryRetention::All) {
                        let eng = sch_eng.clone();
                        let result = tokio::task::spawn_blocking(move || {
                            let _gate = eng.restore_gate.read();
                            let result = eng.store.apply_history_retention(policy, now.as_second());
                            if result.is_ok() {
                                eng.sweep_rpc_retired()?;
                            }
                            result
                        })
                        .await;
                        match result {
                            Ok(Ok(_)) => {}
                            Ok(Err(e)) => tracing::warn!("History retention failed: {e}"),
                            Err(e) => tracing::warn!("History retention worker failed: {e}"),
                        }
                    }
                }
                while expiry_tasks.try_join_next().is_some() {}
                while auto_backup_tasks.try_join_next().is_some() {}
                if last_auto_backup_check_key != Some(key) {
                    let should_check = {
                        let c = sch_eng.config.lock();
                        c.auto_backup.enabled
                            && (c.auto_backup.include_config || c.auto_backup.include_state_db)
                    };
                    if should_check
                        && !sch_eng.is_shutdown_requested()
                        && auto_backup_dispatch_in_flight
                            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                    {
                        last_auto_backup_check_key = Some(key);
                        let backup_eng = sch_eng.clone();
                        let guard =
                            ExpiryDispatchGuard(Arc::clone(&auto_backup_dispatch_in_flight));
                        auto_backup_tasks.spawn(async move {
                            let _guard = guard;
                            let res = tokio::task::spawn_blocking(move || {
                                backup_eng.run_auto_backup_if_due_sync(now)
                            })
                            .await;
                            if let Err(e) = res {
                                tracing::warn!(
                                    component = "auto_backup",
                                    "Auto-backup background worker panicked: {e}"
                                );
                            }
                        });
                    }
                }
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
                // Wake at the next sample even when the scheduler interval
                // (usually 2s) does not divide the 5s telemetry cadence.
                let until_sample = telemetry_ring::TELEMETRY_SAMPLE_INTERVAL
                    .saturating_sub(last_telemetry_sample.map_or(Duration::ZERO, |t| t.elapsed()));
                let stop = if has_schedules {
                    sch_eng
                        .sleep_until_shutdown(Duration::from_millis(poll_ms).min(until_sample))
                        .await
                } else {
                    sch_eng
                        .wait_notified_or_shutdown(
                            notified,
                            Duration::from_secs(2).min(until_sample),
                        )
                        .await
                };
                if stop {
                    break;
                }
            }
        });

        // Keep progress-dependent ordering fresh even without schedules or new jobs.
        // Wait again after each pass so a slow disk cannot queue catch-up writes.
        let sorter = self.clone();
        self.supervise(&mut loops, "sorter", async move {
            while !sorter.sleep_until_shutdown(Duration::from_secs(30)).await {
                if !matches!(
                    sorter.config.lock().auto_sort.as_str(),
                    "remaining asc" | "remaining_bytes asc"
                ) {
                    continue;
                }
                let engine = sorter.clone();
                match tokio::task::spawn_blocking(move || {
                    let _gate = engine.restore_gate.read();
                    let mode = engine.config.lock().auto_sort.clone();
                    engine.store.refresh_progress_order(&mode)
                })
                .await
                {
                    Ok(Ok(true)) => sorter.notify_queue(),
                    Ok(Ok(false)) => {}
                    Ok(Err(e)) => tracing::warn!("Queue progress sort failed: {e}"),
                    Err(e) => tracing::warn!("Queue progress sort worker failed: {e}"),
                }
            }
        });

        loops
    }
}
